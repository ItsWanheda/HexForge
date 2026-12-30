//! Optional offline adapter for Ghidra's mature headless decompiler.
//!
//! The target is imported into a temporary Ghidra project. Ghidra analyzes the
//! image and exports decompiler C text; the original binary is never executed or
//! modified. The adapter is optional and is not a build-time dependency.

use crate::api::decompiler::{DecompilationReport, DecompiledFunction, DECOMPILER_SCHEMA_VERSION};
use crate::disasm::model::AnalysisReport;
use std::env;
use std::error::Error;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub const MAX_GHIDRA_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_GHIDRA_LOG_BYTES: u64 = 1024 * 1024;
static NEXT_WORKSPACE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GhidraError(pub String);

impl fmt::Display for GhidraError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for GhidraError {}

#[derive(Clone, Debug)]
pub struct GhidraDecompiler {
    headless: PathBuf,
}

impl GhidraDecompiler {
    /// Resolve an explicit launcher, HEXFORGE_GHIDRA_HEADLESS, or a PATH entry.
    /// The argument may be the launcher itself or the root of a Ghidra install.
    pub fn discover(explicit: Option<&Path>) -> Result<Self, GhidraError> {
        if let Some(path) = explicit {
            return resolve_launcher(path).map(|headless| Self { headless });
        }
        if let Some(path) = env::var_os("HEXFORGE_GHIDRA_HEADLESS") {
            return resolve_launcher(Path::new(&path)).map(|headless| Self { headless });
        }
        let names: &[&str] = if cfg!(windows) {
            &["analyzeHeadless.bat", "analyzeHeadless.exe"]
        } else {
            &["analyzeHeadless"]
        };
        for directory in env::split_paths(&env::var_os("PATH").unwrap_or_default()) {
            for name in names {
                let candidate = directory.join(name);
                if candidate.is_file() {
                    return Ok(Self {
                        headless: candidate,
                    });
                }
            }
        }
        Err(GhidraError(
            "Ghidra headless launcher was not found; install Ghidra or pass --ghidra-headless (the native decompiler remains available)"
                .to_string(),
        ))
    }

    pub fn headless_path(&self) -> &Path {
        &self.headless
    }

    /// Decompile the file with a temporary project and a bounded child process.
    pub fn decompile(
        &self,
        path: &Path,
        analysis: &AnalysisReport,
        function_address: Option<u64>,
        max_functions: usize,
        timeout_seconds: u64,
    ) -> Result<DecompilationReport, GhidraError> {
        if !path.is_file() {
            return Err(GhidraError(format!(
                "Ghidra input is not a regular file: {}",
                path.display()
            )));
        }
        if max_functions == 0 || max_functions > 16_384 {
            return Err(GhidraError(
                "Ghidra function limit must be between 1 and 16,384".to_string(),
            ));
        }
        if !(1..=600).contains(&timeout_seconds) {
            return Err(GhidraError(
                "Ghidra timeout must be between 1 and 600 seconds".to_string(),
            ));
        }

        let workspace = TemporaryWorkspace::create()?;
        let script_directory = workspace.path.join("scripts");
        fs::create_dir(&script_directory).map_err(io_error)?;
        let script_path = script_directory.join("HexForgeDecompile.java");
        fs::write(
            &script_path,
            include_str!("../../resources/ghidra/HexForgeDecompile.java"),
        )
        .map_err(io_error)?;

        let output_path = workspace.path.join("decompiled.txt");
        let stdout_path = workspace.path.join("stdout.log");
        let stderr_path = workspace.path.join("stderr.log");
        let stdout_file = File::create(&stdout_path).map_err(io_error)?;
        let stderr_file = File::create(&stderr_path).map_err(io_error)?;
        let requested_address = function_address
            .map(|address| format!("{address:X}"))
            .unwrap_or_default();
        let per_function_timeout = timeout_seconds.min(120).to_string();
        let max_functions = max_functions.to_string();
        let timeout_arg = per_function_timeout;

        let mut command = launcher_command(
            &self.headless,
            &[
                workspace.path.as_os_str(),
                OsStr::new("hexforge_tmp"),
                OsStr::new("-import"),
                path.as_os_str(),
                OsStr::new("-overwrite"),
                OsStr::new("-analysisTimeoutPerFile"),
                OsStr::new(&timeout_seconds.to_string()),
                OsStr::new("-scriptPath"),
                script_directory.as_os_str(),
                OsStr::new("-deleteProject"),
                OsStr::new("-postScript"),
                OsStr::new("HexForgeDecompile.java"),
                output_path.as_os_str(),
                OsStr::new(&requested_address),
                OsStr::new(&max_functions),
                OsStr::new(&timeout_arg),
            ],
        );
        command
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file));
        let mut child = command.spawn().map_err(|error| {
            GhidraError(format!(
                "could not launch Ghidra at '{}': {error}",
                self.headless.display()
            ))
        })?;

        let status = wait_bounded(
            &mut child,
            Duration::from_secs(timeout_seconds),
            &stdout_path,
            &stderr_path,
        )?;
        let stderr = read_bounded(&stderr_path, 256 * 1024).unwrap_or_default();
        let stdout = read_bounded(&stdout_path, 64 * 1024).unwrap_or_default();
        if !status.success() {
            return Err(GhidraError(format!(
                "Ghidra exited with {status}; stderr: {}",
                bounded_excerpt(&stderr)
            )));
        }

        let output = read_bounded(&output_path, MAX_GHIDRA_OUTPUT_BYTES)?;
        let functions = parse_ghidra_output(&output)?;
        if functions.is_empty() {
            return Err(GhidraError(format!(
                "Ghidra completed without exporting a function; stdout: {} stderr: {}",
                bounded_excerpt(&stdout),
                bounded_excerpt(&stderr)
            )));
        }

        Ok(DecompilationReport {
            schema_version: DECOMPILER_SCHEMA_VERSION,
            command: "decompile".to_string(),
            source: analysis.path.clone(),
            format: analysis.format.clone(),
            architecture: analysis.architecture.label().to_string(),
            engine: "ghidra-headless".to_string(),
            functions,
            user_structures: Vec::new(),
            diagnostics: vec![
                "Ghidra output is reconstructed pseudocode, not the original source code.".to_string(),
                "Ghidra's analysis settings, language support, and function discovery affect the result.".to_string(),
            ],
            complete: false,
        })
    }
}

fn resolve_launcher(path: &Path) -> Result<PathBuf, GhidraError> {
    let mut candidates = Vec::new();
    if path.is_dir() {
        let support = path.join("support");
        if cfg!(windows) {
            candidates.push(support.join("analyzeHeadless.bat"));
            candidates.push(support.join("analyzeHeadless.exe"));
        } else {
            candidates.push(support.join("analyzeHeadless"));
        }
    }
    candidates.push(path.to_path_buf());
    candidates
        .into_iter()
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| {
            GhidraError(format!(
                "Ghidra headless launcher does not exist: {}",
                path.display()
            ))
        })
}

fn launcher_command(headless: &Path, arguments: &[&OsStr]) -> Command {
    #[cfg(windows)]
    {
        if matches!(
            headless
                .extension()
                .and_then(OsStr::to_str)
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("bat" | "cmd")
        ) {
            let mut line = cmd_quote(headless.as_os_str());
            for argument in arguments {
                line.push(' ');
                line.push_str(&cmd_quote(argument));
            }
            let mut command = Command::new("cmd.exe");
            command.args(["/D", "/S", "/C"]).arg(format!("\"{line}\""));
            return command;
        }
    }
    let mut command = Command::new(headless);
    command.args(arguments);
    command
}

#[cfg(windows)]
fn cmd_quote(value: &OsStr) -> String {
    let value = value.to_string_lossy();
    let escaped = value
        .replace('^', "^^")
        .replace('%', "%%")
        .replace('!', "^!")
        .replace('&', "^&")
        .replace('|', "^|")
        .replace('<', "^<")
        .replace('>', "^>")
        .replace('(', "^(")
        .replace(')', "^)")
        .replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn wait_bounded(
    child: &mut Child,
    timeout: Duration,
    stdout_path: &Path,
    stderr_path: &Path,
) -> Result<std::process::ExitStatus, GhidraError> {
    let started = Instant::now();
    loop {
        if log_exceeds_limit(stdout_path) || log_exceeds_limit(stderr_path) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(GhidraError(format!(
                "Ghidra exceeded the {}-byte combined process-log limit and was terminated",
                MAX_GHIDRA_LOG_BYTES
            )));
        }
        if let Some(status) = child.try_wait().map_err(io_error)? {
            return Ok(status);
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(GhidraError(format!(
                "Ghidra exceeded the {} second execution limit and was terminated",
                timeout.as_secs()
            )));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn log_exceeds_limit(path: &Path) -> bool {
    fs::metadata(path)
        .map(|metadata| metadata.len() > MAX_GHIDRA_LOG_BYTES / 2)
        .unwrap_or(false)
}

fn read_bounded(path: &Path, maximum: u64) -> Result<String, GhidraError> {
    let metadata = fs::metadata(path).map_err(io_error)?;
    if metadata.len() > maximum {
        return Err(GhidraError(format!(
            "Ghidra output exceeded the {} byte limit",
            maximum
        )));
    }
    let file = File::open(path).map_err(io_error)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if bytes.len() as u64 > maximum {
        return Err(GhidraError(format!(
            "Ghidra output exceeded the {} byte limit",
            maximum
        )));
    }
    String::from_utf8(bytes)
        .map_err(|_| GhidraError("Ghidra output was not valid UTF-8".to_string()))
}

fn bounded_excerpt(text: &str) -> String {
    const LIMIT: usize = 2_000;
    let mut excerpt: String = text.chars().take(LIMIT).collect();
    if text.chars().count() > LIMIT {
        excerpt.push_str(" …[truncated]");
    }
    excerpt
}

fn io_error(error: std::io::Error) -> GhidraError {
    GhidraError(error.to_string())
}

struct TemporaryWorkspace {
    path: PathBuf,
}

impl TemporaryWorkspace {
    fn create() -> Result<Self, GhidraError> {
        for _ in 0..32 {
            let sequence = NEXT_WORKSPACE.fetch_add(1, Ordering::Relaxed);
            let path =
                env::temp_dir().join(format!("hexforge-ghidra-{}-{sequence}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(io_error(error)),
            }
        }
        Err(GhidraError(
            "could not allocate a unique Ghidra temporary workspace".to_string(),
        ))
    }
}

impl Drop for TemporaryWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn parse_ghidra_output(text: &str) -> Result<Vec<DecompiledFunction>, GhidraError> {
    let mut functions = Vec::new();
    let mut current: Option<(u64, String, String)> = None;
    let mut in_code = false;
    let mut code = String::new();
    for line in text.lines() {
        if let Some(header) = line.strip_prefix("HEXFORGE_FUNCTION_BEGIN\t") {
            if current.is_some() {
                return Err(GhidraError(
                    "Ghidra output contained a nested function marker".to_string(),
                ));
            }
            let mut fields = header.splitn(2, '\t');
            let address_text = fields.next().unwrap_or_default();
            let name = fields.next().unwrap_or("sub_unknown").to_string();
            let address =
                u64::from_str_radix(address_text.trim_start_matches("0x"), 16).map_err(|_| {
                    GhidraError(format!(
                        "Ghidra emitted an invalid function address: {address_text}"
                    ))
                })?;
            current = Some((address, name, String::new()));
            code.clear();
            in_code = false;
        } else if line == "HEXFORGE_CODE_BEGIN" {
            if current.is_none() || in_code {
                return Err(GhidraError(
                    "Ghidra output had an unexpected code-begin marker".to_string(),
                ));
            }
            in_code = true;
        } else if line == "HEXFORGE_CODE_END" {
            if current.is_none() || !in_code {
                return Err(GhidraError(
                    "Ghidra output had an unexpected code-end marker".to_string(),
                ));
            }
            in_code = false;
        } else if line == "HEXFORGE_FUNCTION_END" {
            if in_code {
                return Err(GhidraError(
                    "Ghidra function ended before its code block was closed".to_string(),
                ));
            }
            if let Some((address, name, _)) = current.take() {
                let first_line = code.lines().next().unwrap_or_default().trim().to_string();
                let signature = if first_line.contains('(') {
                    first_line
                } else {
                    format!("/* Ghidra function: {name} */")
                };
                let pseudocode = format!("{}\n", code.trim_end());
                functions.push(DecompiledFunction {
                    address,
                    name,
                    signature,
                    calling_convention: None,
                    boundary_confidence: "ghidra-analysis".to_string(),
                    pseudocode,
                    llil: None,
                    mlil: None,
                    hlil: None,
                    diagnostics: Vec::new(),
                });
            } else {
                return Err(GhidraError(
                    "Ghidra output had an unmatched function-end marker".to_string(),
                ));
            }
        } else if in_code {
            code.push_str(line);
            code.push('\n');
        }
    }
    if current.is_some() || in_code {
        return Err(GhidraError(
            "Ghidra output ended with incomplete function markers".to_string(),
        ));
    }
    Ok(functions)
}

#[cfg(test)]
mod tests {
    use super::{parse_ghidra_output, GhidraDecompiler};
    #[cfg(unix)]
    use super::wait_bounded;

    #[test]
    fn parses_multiple_headless_decompilation_functions() {
        let text = concat!(
            "HEXFORGE_FUNCTION_BEGIN\t401000\tentry\n",
            "HEXFORGE_CODE_BEGIN\n",
            "int entry(void) {\n",
            "    return 7;\n",
            "}\n",
            "HEXFORGE_CODE_END\n",
            "HEXFORGE_FUNCTION_END\n",
            "HEXFORGE_FUNCTION_BEGIN\t401020\thelper\n",
            "HEXFORGE_CODE_BEGIN\n",
            "void helper(void) {\n",
            "}\n",
            "HEXFORGE_CODE_END\n",
            "HEXFORGE_FUNCTION_END\n",
        );
        let functions = parse_ghidra_output(text).unwrap();
        assert_eq!(functions.len(), 2);
        assert_eq!(functions[0].address, 0x401000);
        assert!(functions[0].pseudocode.contains("return 7"));
        assert_eq!(functions[1].name, "helper");
    }

    #[test]
    fn rejects_incomplete_headless_output() {
        assert!(parse_ghidra_output(
            "HEXFORGE_FUNCTION_BEGIN\t401000\tentry\nHEXFORGE_CODE_BEGIN\nint entry(void) {}\n"
        )
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn terminates_a_headless_process_when_the_wall_clock_limit_is_exceeded() {
        use std::path::Path;
        use std::process::Command;
        use std::time::Duration;

        let mut child = Command::new("sh")
            .args(["-c", "exec sleep 5"])
            .spawn()
            .unwrap();
        let error = wait_bounded(
            &mut child,
            Duration::from_secs(1),
            Path::new("missing-stdout.log"),
            Path::new("missing-stderr.log"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("exceeded the 1 second"));
    }

    #[cfg(unix)]
    #[test]
    fn invokes_bounded_headless_process_and_reads_its_export() {
        use crate::disasm::model::{AnalysisReport, DisasmArchitecture};
        use crate::formats::model::Endianness;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_TEST: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "hexforge-ghidra-adapter-test-{}-{}",
            std::process::id(),
            NEXT_TEST.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&directory).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());

        let target = directory.join("sample.bin");
        fs::write(&target, [0x90_u8, 0xC3]).unwrap();
        let launcher = directory.join("analyzeHeadless");
        fs::write(
            &launcher,
            concat!(
                "#!/bin/sh\n",
                "set -eu\n",
                "while [ \"$#\" -gt 0 ]; do\n",
                "  if [ \"$1\" = \"-postScript\" ]; then\n",
                "    shift\n",
                "    shift\n",
                "    output=\"$1\"\n",
                "    printf 'HEXFORGE_FUNCTION_BEGIN\\t401000\\tmock_fn\\nHEXFORGE_CODE_BEGIN\\nint mock_fn(void) {\\n    return 1;\\n}\\nHEXFORGE_CODE_END\\nHEXFORGE_FUNCTION_END\\n' > \"$output\"\n",
                "    exit 0\n",
                "  fi\n",
                "  shift\n",
                "done\n",
                "exit 9\n"
            ),
        ).unwrap();
        let mut permissions = fs::metadata(&launcher).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&launcher, permissions).unwrap();

        let analysis = AnalysisReport {
            path: target.display().to_string(),
            format: "raw".to_string(),
            architecture: DisasmArchitecture::X86_64,
            endianness: Endianness::Little,
            entrypoint: Some(0x401000),
            functions: Vec::new(),
            cross_references: Vec::new(),
            diagnostics: Vec::new(),
            limits_reached: false,
        };
        let decompiler = GhidraDecompiler::discover(Some(&launcher)).unwrap();
        let report = decompiler
            .decompile(&target, &analysis, None, 16, 5)
            .unwrap();
        assert_eq!(report.engine, "ghidra-headless");
        assert_eq!(report.functions.len(), 1);
        assert!(report.functions[0].pseudocode.contains("return 1"));
    }

    #[test]
    fn rejects_missing_explicit_launcher() {
        assert!(
            GhidraDecompiler::discover(Some(std::path::Path::new("missing-ghidra-launcher")))
                .is_err()
        );
    }
}
