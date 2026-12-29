use crate::output::JsonValue;
use std::error::Error;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{Child, Command, Stdio};
#[cfg(target_os = "linux")]
use std::thread::{self, JoinHandle};
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

const MAX_RUNTIME_SECONDS: u64 = 30;
#[cfg(target_os = "linux")]
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_GUEST_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_GUEST_FILE_BYTES: u64 = 16 * 1024 * 1024;
#[cfg(target_os = "linux")]
const GUEST_TMPFS_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ElfTarget {
    class: u8,
    endian: u8,
    machine: u16,
    emulator: &'static str,
}

pub fn run(
    file: &Path,
    sysroot: Option<&Path>,
    execute: bool,
    timeout_seconds: u64,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    if !(1..=MAX_RUNTIME_SECONDS).contains(&timeout_seconds) {
        return Err(invalid(format!(
            "emulator timeout must be between 1 and {MAX_RUNTIME_SECONDS} seconds"
        ))
        .into());
    }
    let file = canonical_file(file, "ELF executable")?;
    let target = detect_elf_target(&file)?;
    let qemu_name = target.emulator;
    let qemu_available = find_program(qemu_name).is_some();
    let bwrap_available = find_program("bwrap").is_some();
    let prlimit_available = find_program("prlimit").is_some();

    if !execute {
        let sysroot_label = sysroot
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "<provide --sysroot>".to_string());
        let plan = build_qemu_args(&sysroot_label, "/sample");
        let requirements = [
            ("qemu", qemu_available),
            ("bubblewrap", bwrap_available),
            ("prlimit", prlimit_available),
        ];
        if json {
            println!(
                "{}",
                JsonValue::object([
                    ("schema_version", JsonValue::string("1")),
                    ("command", JsonValue::string("emulate")),
                    ("file", JsonValue::string(file.display().to_string())),
                    ("format", JsonValue::string("ELF")),
                    ("elf_class", JsonValue::string(if target.class == 1 { "ELF32" } else { "ELF64" })),
                    ("endianness", JsonValue::string(if target.endian == 1 { "little" } else { "big" })),
                    ("machine", JsonValue::U64(u64::from(target.machine))),
                    ("qemu", JsonValue::string(qemu_name)),
                    ("qemu_available", JsonValue::Bool(qemu_available)),
                    ("sandbox_requirements", JsonValue::object(requirements.map(|(name, available)| (name, JsonValue::Bool(available))))),
                    ("qemu_arguments", JsonValue::array(plan.into_iter().map(|arg| JsonValue::string(arg.to_string_lossy().into_owned())))),
                    ("execution_requested", JsonValue::Bool(false)),
                    ("sandbox_policy", sandbox_policy()),
                    ("notes", JsonValue::array([
                        JsonValue::string("Plan-only by default; no subprocess is started."),
                        JsonValue::string("Execution requires Linux bubblewrap and prlimit plus an explicit --execute flag."),
                        JsonValue::string("A guest sysroot must be supplied for execution and is mounted read-only."),
                    ])),
                ])
                .to_json()
            );
        } else {
            println!("HexForge - QEMU User-Mode Plan");
            println!("ELF: {}", file.display());
            println!(
                "Class: {}",
                if target.class == 1 { "ELF32" } else { "ELF64" }
            );
            println!(
                "Endianness: {}",
                if target.endian == 1 { "little" } else { "big" }
            );
            println!(
                "Emulator: {qemu_name} ({})",
                if qemu_available {
                    "available"
                } else {
                    "not installed"
                }
            );
            println!(
                "Bubblewrap: {}",
                if bwrap_available {
                    "available"
                } else {
                    "not installed"
                }
            );
            println!(
                "prlimit: {}",
                if prlimit_available {
                    "available"
                } else {
                    "not installed"
                }
            );
            println!("Guest sysroot: {sysroot_label}");
            println!("QEMU arguments: {}", display_args(&plan));
            println!("Execution: not requested. No target code was run.");
            println!("Sandbox: network namespace disabled, host system mounts read-only, guest /tmp size-limited.");
        }
        return Ok(());
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, sysroot, qemu_name, timeout_seconds, json);
        return Err(invalid(
            "sandboxed QEMU execution is currently available only on Linux with bubblewrap and prlimit; use the default plan mode on this platform",
        )
        .into());
    }

    #[cfg(target_os = "linux")]
    {
        let sysroot = sysroot.ok_or_else(|| {
            invalid(
                "--sysroot is required with --execute; choose a guest root filesystem explicitly",
            )
        })?;
        let sysroot = canonical_directory(sysroot, "guest sysroot")?;
        let qemu = find_program(qemu_name).ok_or_else(|| {
            invalid(format!(
                "QEMU user-mode emulator '{qemu_name}' is not installed"
            ))
        })?;
        let bwrap = find_program("bwrap")
            .ok_or_else(|| invalid("bubblewrap ('bwrap') is required for sandboxed execution"))?;
        let prlimit = find_program("prlimit").ok_or_else(|| {
            invalid("prlimit is required to cap guest CPU, memory, and file size")
        })?;

        if !qemu.starts_with("/usr/") || !prlimit.starts_with("/usr/") {
            return Err(invalid(
                "QEMU and prlimit must be installed beneath /usr so only standard read-only tool directories need binding",
            )
            .into());
        }

        let args = build_sandbox_args(&file, &sysroot, &qemu, &prlimit, timeout_seconds)?;
        let (status, stdout, stderr) =
            run_bounded(&bwrap, &args, Duration::from_secs(timeout_seconds))?;
        let exit_code = status.code().unwrap_or(-1);
        let success = status.success();

        if json {
            println!(
                "{}",
                JsonValue::object([
                    ("schema_version", JsonValue::string("1")),
                    ("command", JsonValue::string("emulate")),
                    ("file", JsonValue::string(file.display().to_string())),
                    ("sysroot", JsonValue::string(sysroot.display().to_string())),
                    ("qemu", JsonValue::string(qemu_name)),
                    ("completed", JsonValue::Bool(true)),
                    ("success", JsonValue::Bool(success)),
                    ("exit_code", JsonValue::I64(exit_code as i64)),
                    ("stdout", JsonValue::string(stdout)),
                    ("stderr", JsonValue::string(stderr)),
                    ("execution_requested", JsonValue::Bool(true)),
                    ("sandbox", sandbox_policy()),
                    (
                        "limits",
                        JsonValue::object([
                            ("wall_clock_seconds", JsonValue::U64(timeout_seconds)),
                            ("cpu_seconds", JsonValue::U64(10)),
                            (
                                "address_space_bytes",
                                JsonValue::U64(MAX_GUEST_MEMORY_BYTES)
                            ),
                            ("file_size_bytes", JsonValue::U64(MAX_GUEST_FILE_BYTES)),
                            (
                                "temporary_filesystem_bytes",
                                JsonValue::U64(GUEST_TMPFS_BYTES)
                            ),
                            (
                                "output_bytes_per_stream",
                                JsonValue::U64(MAX_OUTPUT_BYTES as u64)
                            ),
                        ])
                    ),
                ])
                .to_json()
            );
        } else {
            println!("HexForge - Sandboxed QEMU Run");
            println!("ELF: {}", file.display());
            println!("QEMU: {qemu_name}");
            println!("Exit code: {exit_code}");
            print!("{stdout}");
            if !stderr.is_empty() {
                eprintln!("{stderr}");
            }
            println!("Sandbox: isolated network, read-only host mounts, bounded /tmp and process limits.");
        }

        if success {
            Ok(())
        } else {
            Err(invalid(format!("sandboxed emulator exited with status {exit_code}")).into())
        }
    }
}

fn detect_elf_target(path: &Path) -> Result<ElfTarget, Box<dyn Error>> {
    let mut bytes = [0_u8; 64];
    let mut file = File::open(path)?;
    file.read_exact(&mut bytes[..20])?;
    if bytes.get(..4) != Some(b"\x7FELF") {
        return Err(invalid("emulator adapter requires an ELF executable").into());
    }
    let class = bytes[4];
    let endian = bytes[5];
    if !matches!(class, 1 | 2) || !matches!(endian, 1 | 2) {
        return Err(invalid("ELF class or byte order is unsupported").into());
    }
    let header_size = if class == 1 { 52 } else { 64 };
    file.read_exact(&mut bytes[20..header_size])?;
    let file_type = read_u16(&bytes, 16, endian)?;
    if !matches!(file_type, 2 | 3) {
        return Err(invalid("QEMU user-mode requires an ELF executable or PIE image").into());
    }
    let entry_width = if class == 1 { 4 } else { 8 };
    if bytes[24..24 + entry_width].iter().all(|byte| *byte == 0) {
        return Err(invalid(
            "ELF image has no entry point; shared-library-only files cannot be emulated as processes",
        )
        .into());
    }
    let machine = read_u16(&bytes, 18, endian)?;
    let flags_offset = if class == 1 { 36 } else { 48 };
    let flags = read_u32(&bytes, flags_offset, endian)?;
    let mips_n32 = flags & 0x20 != 0;
    let emulator = match (machine, class, endian) {
        (3, 1, 1) => "qemu-i386",
        (62, 2, 1) => "qemu-x86_64",
        (40, 1, 1) => "qemu-arm",
        (183, 2, 1) => "qemu-aarch64",
        // Retained by current QEMU as a compatibility alias for big-endian ELF.
        (183, 2, 2) => "qemu-aarch64_be",
        (8, 1, 1) if mips_n32 => "qemu-mipsn32el",
        (8, 1, 2) if mips_n32 => "qemu-mipsn32",
        (8, 1, 1) => "qemu-mipsel",
        (8, 1, 2) => "qemu-mips",
        (8, 2, 1) => "qemu-mips64el",
        (8, 2, 2) => "qemu-mips64",
        (20, 1, 2) => "qemu-ppc",
        (21, 2, 1) => "qemu-ppc64le",
        (21, 2, 2) => "qemu-ppc64",
        (243, 1, 1) => "qemu-riscv32",
        (243, 2, 1) => "qemu-riscv64",
        _ => return Err(invalid(format!(
            "no verified QEMU user-mode mapping for ELF machine {machine}, class {class}, byte order {endian}, flags 0x{flags:X}"
        )).into()),
    };
    Ok(ElfTarget {
        class,
        endian,
        machine,
        emulator,
    })
}

fn read_u32(bytes: &[u8], offset: usize, endian: u8) -> Result<u32, Box<dyn Error>> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| invalid("truncated ELF 32-bit header field"))?;
    let value = [value[0], value[1], value[2], value[3]];
    Ok(if endian == 1 {
        u32::from_le_bytes(value)
    } else {
        u32::from_be_bytes(value)
    })
}

fn read_u16(bytes: &[u8], offset: usize, endian: u8) -> Result<u16, Box<dyn Error>> {
    let value = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| invalid("truncated ELF header field"))?;
    Ok(if endian == 1 {
        u16::from_le_bytes([value[0], value[1]])
    } else {
        u16::from_be_bytes([value[0], value[1]])
    })
}

fn build_qemu_args(sysroot: &str, sample: &str) -> Vec<OsString> {
    vec![
        OsString::from("-L"),
        OsString::from(sysroot),
        OsString::from("-strace"),
        OsString::from(sample),
    ]
}

fn sandbox_policy() -> JsonValue {
    JsonValue::object([
        (
            "network_namespace",
            JsonValue::string("unshared / disabled"),
        ),
        (
            "host_tool_mounts",
            JsonValue::string("read-only /usr, /lib, /lib64"),
        ),
        (
            "guest_sysroot",
            JsonValue::string("read-only bind at /sysroot"),
        ),
        ("sample", JsonValue::string("read-only bind at /sample")),
        (
            "temporary_directory",
            JsonValue::string("16 MiB tmpfs at /tmp"),
        ),
        ("shell", JsonValue::Bool(false)),
        ("automatic_execution", JsonValue::Bool(false)),
    ])
}

fn display_args(args: &[OsString]) -> String {
    args.iter()
        .map(|arg| format!("{:?}", arg.to_string_lossy()))
        .collect::<Vec<_>>()
        .join(" ")
}

fn find_program(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|directory| directory.join(name))
        .find(|candidate| candidate.is_file())
        .and_then(|candidate| candidate.canonicalize().ok())
}

fn canonical_file(path: &Path, label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let canonical = path.canonicalize().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot access {label} '{}': {error}", path.display()),
        )
    })?;
    if !canonical.is_file() {
        return Err(invalid(format!("{label} must be a regular file")).into());
    }
    Ok(canonical)
}

fn canonical_directory(path: &Path, label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let canonical = path.canonicalize().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot access {label} '{}': {error}", path.display()),
        )
    })?;
    if !canonical.is_dir() {
        return Err(invalid(format!("{label} must be a directory")).into());
    }
    Ok(canonical)
}

#[cfg(target_os = "linux")]
fn build_sandbox_args(
    file: &Path,
    sysroot: &Path,
    qemu: &Path,
    prlimit: &Path,
    timeout_seconds: u64,
) -> Result<Vec<OsString>, Box<dyn Error>> {
    let mut args = Vec::new();
    push_args(
        &mut args,
        [
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--ro-bind",
            "/usr",
            "/usr",
        ],
    );
    for directory in ["/lib", "/lib64"] {
        if Path::new(directory).exists() {
            push_args(&mut args, ["--ro-bind", directory, directory]);
        }
    }
    push_args(
        &mut args,
        [
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--size",
            &GUEST_TMPFS_BYTES.to_string(),
            "--tmpfs",
            "/tmp",
            "--dir",
            "/etc",
        ],
    );
    for config in ["/etc/ld.so.cache", "/etc/ld.so.conf"] {
        if Path::new(config).is_file() {
            push_args(&mut args, ["--ro-bind", config, config]);
        }
    }
    args.extend([
        OsString::from("--ro-bind"),
        sysroot.as_os_str().to_os_string(),
        OsString::from("/sysroot"),
        OsString::from("--ro-bind"),
        file.as_os_str().to_os_string(),
        OsString::from("/sample"),
    ]);
    push_args(
        &mut args,
        [
            "--chdir",
            "/tmp",
            "--setenv",
            "HOME",
            "/tmp",
            "--setenv",
            "TMPDIR",
            "/tmp",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--setenv",
            "LC_ALL",
            "C",
            "--",
        ],
    );
    args.extend([
        prlimit.as_os_str().to_os_string(),
        OsString::from(format!("--cpu={}", timeout_seconds.min(10))),
        OsString::from(format!("--as={MAX_GUEST_MEMORY_BYTES}")),
        OsString::from(format!("--fsize={MAX_GUEST_FILE_BYTES}")),
        OsString::from("--nofile=64"),
        OsString::from("--"),
        qemu.as_os_str().to_os_string(),
        OsString::from("-L"),
        OsString::from("/sysroot"),
        OsString::from("-strace"),
        OsString::from("/sample"),
    ]);
    Ok(args)
}

#[cfg(not(target_os = "linux"))]
fn build_sandbox_args(
    _file: &Path,
    _sysroot: &Path,
    _qemu: &Path,
    _prlimit: &Path,
    _timeout_seconds: u64,
) -> Result<Vec<OsString>, Box<dyn Error>> {
    Err(invalid("QEMU execution sandbox requires Linux bubblewrap and prlimit").into())
}

#[cfg(target_os = "linux")]
fn push_args<const N: usize>(args: &mut Vec<OsString>, values: [&str; N]) {
    args.extend(values.into_iter().map(OsString::from));
}

#[cfg(target_os = "linux")]
fn run_bounded(
    program: &Path,
    args: &[OsString],
    timeout: Duration,
) -> Result<(std::process::ExitStatus, String, String), Box<dyn Error>> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| invalid("sandbox stdout pipe unavailable"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| invalid("sandbox stderr pipe unavailable"))?;
    let mut stdout_reader = Some(spawn_reader(stdout));
    let mut stderr_reader = Some(spawn_reader(stderr));
    let deadline = Instant::now() + timeout;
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
            return Err(invalid("sandbox output exceeded 1 MiB per stream").into());
        }
        if let Some(status) = child.try_wait()? {
            if stdout_result.is_none() {
                stdout_result = Some(join_reader(
                    stdout_reader.take().expect("stdout reader present"),
                )?);
            }
            if stderr_result.is_none() {
                stderr_result = Some(join_reader(
                    stderr_reader.take().expect("stderr reader present"),
                )?);
            }
            break status;
        }
        if Instant::now() >= deadline {
            terminate(&mut child);
            join_remaining(&mut stdout_reader);
            join_remaining(&mut stderr_reader);
            return Err(invalid("sandboxed QEMU execution exceeded its wall-clock timeout").into());
        }
        thread::sleep(Duration::from_millis(20));
    };
    let (stdout_read, stdout_bytes, _) = stdout_result.expect("stdout captured");
    let (stderr_read, stderr_bytes, _) = stderr_result.expect("stderr captured");
    stdout_read?;
    stderr_read?;
    Ok((
        status,
        String::from_utf8_lossy(&stdout_bytes).into_owned(),
        String::from_utf8_lossy(&stderr_bytes).into_owned(),
    ))
}

#[cfg(target_os = "linux")]
type ReadResult = (io::Result<usize>, Vec<u8>, bool);
#[cfg(target_os = "linux")]
type ReaderHandle = JoinHandle<ReadResult>;

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
fn join_reader(reader: ReaderHandle) -> Result<ReadResult, Box<dyn Error>> {
    reader
        .join()
        .map_err(|_| invalid("sandbox output reader panicked").into())
}

#[cfg(target_os = "linux")]
fn join_remaining(reader: &mut Option<ReaderHandle>) {
    if let Some(handle) = reader.take() {
        let _ = handle.join();
    }
}

#[cfg(target_os = "linux")]
fn terminate(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use super::build_sandbox_args;
    use super::{build_qemu_args, detect_elf_target};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

    fn elf_fixture(class: u8, endian: u8, machine: u16) -> PathBuf {
        let id = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("hexforge-emulate-{}-{id}.elf", std::process::id()));
        let mut bytes = vec![0_u8; 64];
        bytes[..4].copy_from_slice(b"\x7FELF");
        bytes[4] = class;
        bytes[5] = endian;
        bytes[6] = 1;
        let file_type_bytes = if endian == 1 {
            2_u16.to_le_bytes()
        } else {
            2_u16.to_be_bytes()
        };
        bytes[16..18].copy_from_slice(&file_type_bytes);
        if class == 1 {
            let entry = if endian == 1 {
                0x1000_u32.to_le_bytes()
            } else {
                0x1000_u32.to_be_bytes()
            };
            bytes[24..28].copy_from_slice(&entry);
        } else {
            let entry = if endian == 1 {
                0x1000_u64.to_le_bytes()
            } else {
                0x1000_u64.to_be_bytes()
            };
            bytes[24..32].copy_from_slice(&entry);
        }
        let machine_bytes = if endian == 1 {
            machine.to_le_bytes()
        } else {
            machine.to_be_bytes()
        };
        bytes[18..20].copy_from_slice(&machine_bytes);
        fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn maps_little_and_big_endian_mips_and_powerpc_to_qemu_user_modes() {
        let mips = elf_fixture(1, 1, 8);
        let big_mips = elf_fixture(1, 2, 8);
        let ppc = elf_fixture(1, 2, 20);
        assert_eq!(detect_elf_target(&mips).unwrap().emulator, "qemu-mipsel");
        assert_eq!(detect_elf_target(&big_mips).unwrap().emulator, "qemu-mips");
        assert_eq!(detect_elf_target(&ppc).unwrap().emulator, "qemu-ppc");
        fs::remove_file(mips).unwrap();
        fs::remove_file(big_mips).unwrap();
        fs::remove_file(ppc).unwrap();
    }

    #[test]
    fn maps_mips_n32_and_rejects_unverified_endian_combinations() {
        let n32 = elf_fixture(1, 2, 8);
        let mut bytes = fs::read(&n32).unwrap();
        bytes[36..40].copy_from_slice(&0x20_u32.to_be_bytes());
        fs::write(&n32, bytes).unwrap();
        assert_eq!(detect_elf_target(&n32).unwrap().emulator, "qemu-mipsn32");
        fs::remove_file(n32).unwrap();

        let ppc_little = elf_fixture(1, 1, 20);
        let x86_big = elf_fixture(2, 2, 62);
        let riscv_big = elf_fixture(2, 2, 243);
        assert!(detect_elf_target(&ppc_little).is_err());
        assert!(detect_elf_target(&x86_big).is_err());
        assert!(detect_elf_target(&riscv_big).is_err());
        for path in [ppc_little, x86_big, riscv_big] {
            fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn maps_big_endian_aarch64_to_compatibility_emulator() {
        let little = elf_fixture(2, 1, 183);
        let big = elf_fixture(2, 2, 183);
        assert_eq!(detect_elf_target(&little).unwrap().emulator, "qemu-aarch64");
        assert_eq!(detect_elf_target(&big).unwrap().emulator, "qemu-aarch64_be");
        fs::remove_file(little).unwrap();
        fs::remove_file(big).unwrap();
    }

    #[test]
    fn maps_elf32_and_elf64_x86_and_riscv() {
        let x86 = elf_fixture(1, 1, 3);
        let x64 = elf_fixture(2, 1, 62);
        let rv32 = elf_fixture(1, 1, 243);
        let rv64 = elf_fixture(2, 1, 243);
        assert_eq!(detect_elf_target(&x86).unwrap().emulator, "qemu-i386");
        assert_eq!(detect_elf_target(&x64).unwrap().emulator, "qemu-x86_64");
        assert_eq!(detect_elf_target(&rv32).unwrap().emulator, "qemu-riscv32");
        assert_eq!(detect_elf_target(&rv64).unwrap().emulator, "qemu-riscv64");
        for path in [x86, x64, rv32, rv64] {
            fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn builds_separate_qemu_arguments_for_paths_with_spaces() {
        let args = build_qemu_args("/opt/guest sysroot", "/tmp/sample file");
        let args = args
            .iter()
            .map(|arg| arg.to_string_lossy())
            .collect::<Vec<_>>();
        assert_eq!(
            args,
            vec!["-L", "/opt/guest sysroot", "-strace", "/tmp/sample file"]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sandbox_arguments_disable_network_and_mount_host_inputs_read_only() {
        let args = build_sandbox_args(
            Path::new("/tmp/sample.elf"),
            Path::new("/opt/guest-root"),
            Path::new("/usr/bin/qemu-x86_64"),
            Path::new("/usr/bin/prlimit"),
            10,
        )
        .unwrap();
        let args = args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert!(args.contains(&"--unshare-all".to_string()));
        assert!(!args.iter().any(|arg| arg == "--share-net"));
        assert!(args
            .windows(3)
            .any(|window| { window == ["--ro-bind", "/tmp/sample.elf", "/sample"] }));
        assert!(args
            .windows(3)
            .any(|window| { window == ["--ro-bind", "/opt/guest-root", "/sysroot"] }));
        assert!(args
            .windows(3)
            .any(|window| { window == ["--ro-bind", "/usr", "/usr"] }));
        assert!(args
            .windows(3)
            .any(|window| { window == ["--size", "16777216", "--tmpfs"] }));
        assert!(args.contains(&"--as=536870912".to_string()));
        assert!(args.contains(&"--fsize=16777216".to_string()));
        assert!(args.contains(&"--nofile=64".to_string()));
        assert!(args.contains(&"/usr/bin/qemu-x86_64".to_string()));
    }

    #[test]
    fn rejects_shared_library_without_process_entry_point() {
        let path = elf_fixture(2, 1, 62);
        let mut bytes = fs::read(&path).unwrap();
        bytes[16..18].copy_from_slice(&3_u16.to_le_bytes());
        bytes[24..32].fill(0);
        fs::write(&path, bytes).unwrap();
        assert!(detect_elf_target(&path).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_non_elf_and_unsupported_machine_types() {
        let id = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hexforge-emulate-bad-{}-{id}.elf",
            std::process::id()
        ));
        fs::write(&path, b"not-ELF data that is longer").unwrap();
        assert!(detect_elf_target(&path).is_err());
        fs::remove_file(path).unwrap();
    }
}
