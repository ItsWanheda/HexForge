use crate::cli::DebugEngine;
use crate::output::JsonValue;
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_STREAM_BYTES: usize = 2 * 1024 * 1024;
const MAX_TIMEOUT_SECONDS: u64 = 60;

type ReadResult = (io::Result<usize>, Vec<u8>, bool);
type ReaderHandle = JoinHandle<ReadResult>;

pub fn run(
    executable: &Path,
    core: &Path,
    engine: DebugEngine,
    engine_path: Option<&Path>,
    timeout_seconds: u64,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    validate_input(executable, "executable")?;
    validate_input(core, "core dump")?;
    if !(1..=MAX_TIMEOUT_SECONDS).contains(&timeout_seconds) {
        return Err(invalid(format!(
            "debugger timeout must be between 1 and {MAX_TIMEOUT_SECONDS} seconds"
        ))
        .into());
    }
    if let Some(path) = engine_path {
        validate_input(path, "debugger executable")?;
    }

    let program = engine_path.unwrap_or_else(|| Path::new(engine_name(engine)));
    let args = build_args(engine, executable, core);
    let mut child = Command::new(program)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "cannot start optional {} debugger '{}': {error}",
                    engine_name(engine),
                    program.display()
                ),
            )
        })?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| invalid("debugger standard output was not piped"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| invalid("debugger standard error was not piped"))?;
    let mut stdout_reader = Some(spawn_reader(stdout));
    let mut stderr_reader = Some(spawn_reader(stderr));
    let deadline = Instant::now() + Duration::from_secs(timeout_seconds);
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
            return Err(invalid(format!(
                "debugger output exceeded the {} MiB per-stream limit",
                MAX_STREAM_BYTES / (1024 * 1024)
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
                "{} debugger exceeded its {timeout_seconds}-second runtime limit",
                engine_name(engine)
            ))
            .into());
        }
        thread::sleep(Duration::from_millis(20));
    };

    let (stdout_read, stdout_bytes, stdout_too_large) =
        stdout_result.expect("stdout reader is joined before returning");
    let (stderr_read, stderr_bytes, stderr_too_large) =
        stderr_result.expect("stderr reader is joined before returning");
    stdout_read?;
    stderr_read?;
    if stdout_too_large || stderr_too_large {
        return Err(invalid("debugger output exceeded its configured limit").into());
    }

    let stdout_text = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr_text = String::from_utf8_lossy(&stderr_bytes).into_owned();
    let exit_code = status.code().unwrap_or(-1);
    let success = status.success();

    if json {
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("debug")),
                ("engine", JsonValue::string(engine_name(engine))),
                ("executable", JsonValue::string(executable.display().to_string())),
                ("core", JsonValue::string(core.display().to_string())),
                ("completed", JsonValue::Bool(true)),
                ("success", JsonValue::Bool(success)),
                ("exit_code", JsonValue::I64(exit_code as i64)),
                ("stdout", JsonValue::string(stdout_text)),
                ("stderr", JsonValue::string(stderr_text)),
                (
                    "analysis_mode",
                    JsonValue::string("offline post-mortem core inspection; target is not launched and no live process is attached"),
                ),
                (
                    "limits",
                    JsonValue::object([
                        ("timeout_seconds", JsonValue::U64(timeout_seconds)),
                        ("max_output_bytes_per_stream", JsonValue::U64(MAX_STREAM_BYTES as u64)),
                    ]),
                ),
                (
                    "target_execution",
                    JsonValue::object([
                        ("launched", JsonValue::Bool(false)),
                        ("live_process_attached", JsonValue::Bool(false)),
                        ("network_activity", JsonValue::Bool(false)),
                    ]),
                ),
            ])
            .to_json()
        );
    } else {
        println!("HexForge - Post-Mortem Debugger");
        println!("Engine: {}", engine_name(engine));
        println!("Executable: {}", executable.display());
        println!("Core: {}", core.display());
        println!("Exit code: {exit_code}");
        println!("Debugger output:");
        print!("{stdout_text}");
        if !stderr_text.is_empty() {
            eprintln!("{stderr_text}");
        }
        println!("The target was not launched and no live process was attached.");
    }

    if success {
        Ok(())
    } else {
        Err(invalid(format!(
            "{} exited with status {exit_code}; inspect its captured diagnostics",
            engine_name(engine)
        ))
        .into())
    }
}

fn validate_input(path: &Path, label: &str) -> Result<(), Box<dyn Error>> {
    let metadata = fs::metadata(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot access {label} '{}': {error}", path.display()),
        )
    })?;
    if !metadata.is_file() {
        return Err(invalid(format!("{label} must be a regular file")).into());
    }
    Ok(())
}

fn engine_name(engine: DebugEngine) -> &'static str {
    match engine {
        DebugEngine::Gdb => "gdb",
        DebugEngine::Lldb => "lldb",
    }
}

fn build_args(engine: DebugEngine, executable: &Path, core: &Path) -> Vec<OsString> {
    let mut args = Vec::new();
    match engine {
        DebugEngine::Gdb => {
            args.extend([
                OsString::from("--batch"),
                OsString::from("--nx"),
                OsString::from("--quiet"),
                executable.as_os_str().to_os_string(),
                OsString::from("--core"),
                core.as_os_str().to_os_string(),
                OsString::from("-ex"),
                OsString::from("set pagination off"),
                OsString::from("-ex"),
                OsString::from("info threads"),
                OsString::from("-ex"),
                OsString::from("thread apply all bt"),
                OsString::from("-ex"),
                OsString::from("info registers"),
            ]);
        }
        DebugEngine::Lldb => {
            args.extend([
                OsString::from("--batch"),
                OsString::from("--no-lldbinit"),
                OsString::from("--file"),
                executable.as_os_str().to_os_string(),
                OsString::from("--core"),
                core.as_os_str().to_os_string(),
                OsString::from("-o"),
                OsString::from("thread list"),
                OsString::from("-o"),
                OsString::from("thread backtrace all"),
                OsString::from("-o"),
                OsString::from("register read"),
            ]);
        }
    }
    args
}

fn spawn_reader<R: Read + Send + 'static>(mut reader: R) -> ReaderHandle {
    thread::spawn(move || {
        let mut output = Vec::new();
        let result = reader
            .by_ref()
            .take((MAX_STREAM_BYTES + 1) as u64)
            .read_to_end(&mut output);
        let too_large = output.len() > MAX_STREAM_BYTES;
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
        .map_err(|_| invalid("debugger output reader thread panicked").into())
}

fn join_remaining(reader: &mut Option<ReaderHandle>) {
    if let Some(handle) = reader.take() {
        let _ = handle.join();
    }
}

fn terminate(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::build_args;
    use crate::cli::DebugEngine;
    use std::path::Path;

    #[test]
    fn gdb_arguments_are_batch_and_core_only() {
        let args = build_args(
            DebugEngine::Gdb,
            Path::new("program with spaces"),
            Path::new("core dump"),
        );
        let args = args
            .iter()
            .map(|value| value.to_string_lossy())
            .collect::<Vec<_>>();
        assert!(args.contains(&"--batch".into()));
        assert!(args.contains(&"--nx".into()));
        assert!(args.contains(&"program with spaces".into()));
        assert!(args.contains(&"core dump".into()));
        assert!(args.contains(&"thread apply all bt".into()));
        assert!(!args.iter().any(|value| value == "run" || value == "start"));
    }

    #[test]
    fn lldb_arguments_disable_user_initialization_and_do_not_launch_target() {
        let args = build_args(
            DebugEngine::Lldb,
            Path::new("program"),
            Path::new("core.dmp"),
        );
        let args = args
            .iter()
            .map(|value| value.to_string_lossy())
            .collect::<Vec<_>>();
        assert!(args.contains(&"--no-lldbinit".into()));
        assert!(args.contains(&"--core".into()));
        assert!(args.contains(&"thread backtrace all".into()));
        assert!(!args
            .iter()
            .any(|value| value == "run" || value == "process launch"));
    }
}
