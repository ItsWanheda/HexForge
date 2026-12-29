use crate::output::JsonValue;
use std::error::Error;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio, Stdio as ProcessStdio};
use std::thread;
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
        .stderr(ProcessStdio::inherit())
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
    let mut reader = Some(thread::spawn(move || {
        let mut output = Vec::new();
        let result = stdout
            .take((MAX_OUTPUT_BYTES + 1) as u64)
            .read_to_end(&mut output);
        let too_large = output.len() > MAX_OUTPUT_BYTES;
        (result, output, too_large)
    }));

    let deadline = Instant::now() + MAX_RUNTIME;
    let mut captured = None;
    let status = loop {
        if captured.is_none() && reader.as_ref().is_some_and(|handle| handle.is_finished()) {
            let handle = reader.take().expect("finished reader handle is present");
            captured = Some(
                handle
                    .join()
                    .map_err(|_| invalid("YARA output reader thread panicked"))?,
            );
        }
        if captured
            .as_ref()
            .is_some_and(|(_, _, too_large)| *too_large)
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(invalid(format!(
                "YARA output exceeded the {} MiB output limit",
                MAX_OUTPUT_BYTES / (1024 * 1024)
            ))
            .into());
        }
        if let Some(status) = child.try_wait()? {
            if captured.is_none() {
                let handle = reader.take().expect("reader handle remains available");
                captured = Some(
                    handle
                        .join()
                        .map_err(|_| invalid("YARA output reader thread panicked"))?,
                );
            }
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(handle) = reader.take() {
                let _ = handle.join();
            }
            return Err(invalid(format!(
                "YARA scan exceeded the {} second runtime limit",
                MAX_RUNTIME.as_secs()
            ))
            .into());
        }
        thread::sleep(Duration::from_millis(20));
    };

    let (read_result, output, too_large) =
        captured.expect("scanner exit captures the bounded output");
    read_result?;

    if too_large {
        return Err(invalid(format!(
            "YARA output exceeded the {} MiB output limit",
            MAX_OUTPUT_BYTES / (1024 * 1024)
        ))
        .into());
    }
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
        println!("The file was scanned statically; it was not executed.");
    }
    Ok(())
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
