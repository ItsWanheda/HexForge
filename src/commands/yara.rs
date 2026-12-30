use crate::output::JsonValue;
use std::error::Error;
use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_RUNTIME: Duration = Duration::from_secs(30);

pub fn run(file: &Path, rules: &Path, engine: &str, json: bool) -> Result<(), Box<dyn Error>> {
    if !file.is_file() {
        return Err(invalid(format!(
            "scan target is not a regular file: {}",
            file.display()
        ))
        .into());
    }
    if !rules.is_file() {
        return Err(invalid(format!(
            "YARA rules file is not a regular file: {}",
            rules.display()
        ))
        .into());
    }
    if engine.trim().is_empty() {
        return Err(invalid("YARA engine path cannot be empty").into());
    }

    let mut child = Command::new(engine)
        .arg(rules)
        .arg(file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!(
                    "cannot start optional YARA engine '{}': {error}; install YARA or pass --engine",
                    engine
                ),
            )
        })?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| invalid("YARA standard output was not piped"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| invalid("YARA standard error was not piped"))?;
    let mut stdout_reader = Some(spawn_reader(stdout));
    let mut stderr_reader = Some(spawn_reader(stderr));
    let deadline = Instant::now() + MAX_RUNTIME;
    let mut stdout_result = None;
    let mut stderr_result = None;

    let status = loop {
        collect_finished(&mut stdout_reader, &mut stdout_result)?;
        collect_finished(&mut stderr_reader, &mut stderr_result)?;
        if stdout_result
            .as_ref()
            .is_some_and(|(_, _, too_large)| *too_large)
            || stderr_result
                .as_ref()
                .is_some_and(|(_, _, too_large)| *too_large)
        {
            terminate(&mut child);
            join_remaining(&mut stdout_reader);
            join_remaining(&mut stderr_reader);
            return Err(invalid(format!(
                "YARA output exceeded the {} MiB per-stream limit",
                MAX_OUTPUT_BYTES / (1024 * 1024)
            ))
            .into());
        }

        if let Some(status) = child.try_wait()? {
            if stdout_result.is_none() {
                stdout_result = Some(join_reader(
                    stdout_reader
                        .take()
                        .expect("stdout reader remains available"),
                )?);
            }
            if stderr_result.is_none() {
                stderr_result = Some(join_reader(
                    stderr_reader
                        .take()
                        .expect("stderr reader remains available"),
                )?);
            }
            break status;
        }
        if Instant::now() >= deadline {
            terminate(&mut child);
            join_remaining(&mut stdout_reader);
            join_remaining(&mut stderr_reader);
            return Err(invalid(format!(
                "YARA scan exceeded the {} second runtime limit",
                MAX_RUNTIME.as_secs()
            ))
            .into());
        }
        thread::sleep(Duration::from_millis(20));
    };

    let (stdout_read, output, stdout_too_large) =
        stdout_result.expect("stdout reader is joined before returning");
    let (stderr_read, stderr_output, stderr_too_large) =
        stderr_result.expect("stderr reader is joined before returning");
    stdout_read?;
    stderr_read?;
    if stdout_too_large || stderr_too_large {
        return Err(invalid("YARA output exceeded the per-stream size limit").into());
    }
    let stderr_text = String::from_utf8_lossy(&stderr_output).into_owned();
    let output_text = String::from_utf8_lossy(&output).into_owned();
    let matches = parse_match_lines(&output_text);
    let status_code = status.code().unwrap_or(-1);
    if !status.success() && status_code != 1 {
        return Err(invalid(format!(
            "YARA engine exited with status {status_code}; see engine diagnostics above"
        ))
        .into());
    }

    if json {
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("yara")),
                ("engine", JsonValue::string(engine)),
                ("rules", JsonValue::string(rules.display().to_string())),
                ("file", JsonValue::string(file.display().to_string())),
                ("scan_completed", JsonValue::Bool(true)),
                ("match_count", JsonValue::U64(matches.len() as u64)),
                (
                    "matches",
                    JsonValue::array(matches.iter().cloned().map(JsonValue::string))
                ),
                ("stderr", JsonValue::string(stderr_text.clone())),
                ("engine_exit_code", JsonValue::I64(status_code as i64)),
                ("sample_executed", JsonValue::Bool(false)),
                ("network_activity", JsonValue::Bool(false)),
            ])
            .to_json()
        );
    } else {
        println!("HexForge - Optional YARA Scan");
        println!("Engine: {engine}");
        println!("Rules: {}", rules.display());
        println!("File: {}", file.display());
        println!("Matches: {}", matches.len());
        for rule in &matches {
            println!("  {rule}");
        }
        if !stderr_text.is_empty() {
            eprintln!("{stderr_text}");
        }
        println!("The file was scanned statically; it was not executed.");
    }
    Ok(())
}

type ReadResult = (io::Result<usize>, Vec<u8>, bool);
type ReaderHandle = JoinHandle<ReadResult>;

fn spawn_reader<R: Read + Send + 'static>(mut reader: R) -> ReaderHandle {
    thread::spawn(move || {
        let mut output = Vec::new();
        let result = reader
            .by_ref()
            .take((MAX_OUTPUT_BYTES + 1) as u64)
            .read_to_end(&mut output);
        let too_large = output.len() > MAX_OUTPUT_BYTES;
        (result, output, too_large)
    })
}

fn collect_finished(
    reader: &mut Option<ReaderHandle>,
    result: &mut Option<ReadResult>,
) -> Result<(), Box<dyn Error>> {
    if result.is_none() && reader.as_ref().is_some_and(|handle| handle.is_finished()) {
        *result = Some(join_reader(
            reader.take().expect("finished reader handle is present"),
        )?);
    }
    Ok(())
}

fn join_reader(reader: ReaderHandle) -> Result<ReadResult, Box<dyn Error>> {
    reader
        .join()
        .map_err(|_| invalid("YARA output reader thread panicked").into())
}

fn join_remaining(reader: &mut Option<ReaderHandle>) {
    if let Some(handle) = reader.take() {
        let _ = handle.join();
    }
}

fn terminate(child: &mut std::process::Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn parse_match_lines(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|rule| !rule.is_empty())
        .map(str::to_string)
        .collect()
}

fn invalid(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::parse_match_lines;

    #[test]
    fn parses_yara_rule_names_from_scanner_output() {
        assert_eq!(
            parse_match_lines("PE_Compiler file.exe\nPackedSample file.exe\n"),
            vec!["PE_Compiler", "PackedSample"]
        );
    }

    #[test]
    fn ignores_empty_scanner_output() {
        assert!(parse_match_lines("").is_empty());
        assert!(parse_match_lines("\n  \n").is_empty());
    }
}
