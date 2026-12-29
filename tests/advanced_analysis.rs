use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_FILE: AtomicU64 = AtomicU64::new(0);

fn fixture(bytes: &[u8]) -> PathBuf {
    let id = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("hexforge-advanced-{}-{id}.bin", std::process::id()));
    fs::write(&path, bytes).expect("write fixture");
    path
}

fn path_arg(path: &Path) -> &str {
    path.to_str().expect("temporary path should be UTF-8")
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hexforge"))
        .args(args)
        .output()
        .expect("run HexForge")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[cfg(windows)]
#[test]
fn windows_cli_process_starts_without_stack_overflow() {
    let output = Command::new(env!("CARGO_BIN_EXE_hexforge"))
        .arg("--version")
        .output()
        .expect("start HexForge version command");
    assert!(
        output.status.success(),
        "status: {:?}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn extracts_ascii_strings() {
    let path = fixture(b"\x01hello\x00world\x00");
    let output = run(&[
        "strings",
        path_arg(&path),
        "--encoding",
        "ascii",
        "--min-length",
        "4",
    ]);
    assert!(output.status.success());
    assert!(stdout(&output).contains("hello"));
    assert!(stdout(&output).contains("world"));
    fs::remove_file(path).unwrap();
}

#[test]
fn extracts_utf16le_strings() {
    let path = fixture(&[b'H', 0, b'i', 0, 0, 0]);
    let output = run(&[
        "strings",
        path_arg(&path),
        "--encoding",
        "utf16le",
        "--min-length",
        "2",
    ]);
    assert!(output.status.success());
    assert!(stdout(&output).contains("[UTF-16LE]  Hi"));
    fs::remove_file(path).unwrap();
}

#[test]
fn detects_null_byte_regions() {
    let path = fixture(&[1, 0, 0, 0, 2, 0, 0]);
    let output = run(&["nulls", path_arg(&path), "--min-run", "2"]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("Zero bytes: 5"));
    assert!(text.contains("0x00000001  length: 3"));
    fs::remove_file(path).unwrap();
}

#[test]
fn detects_repeated_fixed_length_patterns() {
    let path = fixture(b"ABCD----ABCD");
    let output = run(&["patterns", path_arg(&path), "--pattern-length", "4"]);
    assert!(output.status.success());
    assert!(stdout(&output).contains("41 42 43 44  occurrences: 2"));
    fs::remove_file(path).unwrap();
}

#[test]
fn renders_binary_histogram() {
    let path = fixture(&[0, 0, 1]);
    let output = run(&["histogram", path_arg(&path), "--width", "10"]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("0x00"));
    assert!(text.contains("0x01"));
    fs::remove_file(path).unwrap();
}

#[test]
fn maps_file_regions_including_partial_final_segment() {
    let path = fixture(&[0, 1, 2, 3, 4]);
    let output = run(&["map", path_arg(&path), "--segment-size", "2"]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("Segments: 3"));
    assert!(text.contains("0x000000000004"));
    fs::remove_file(path).unwrap();
}

#[test]
fn calculates_crc32_and_sha256() {
    let path = fixture(b"123456789");
    let output = run(&["checksum", path_arg(&path)]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("CRC32:  CBF43926"));
    assert!(text.contains("15e2b0d3c33891ebb0f1ef609ec419420c20e320ce94c65fbc8c3312448eb225"));
    fs::remove_file(path).unwrap();
}

#[test]
fn detects_png_structure_fields() {
    let mut png = vec![0_u8; 29];
    png[..8].copy_from_slice(b"\x89PNG\r\n\x1A\n");
    png[8..12].copy_from_slice(&13_u32.to_be_bytes());
    png[12..16].copy_from_slice(b"IHDR");
    png[16..20].copy_from_slice(&640_u32.to_be_bytes());
    png[20..24].copy_from_slice(&480_u32.to_be_bytes());
    png[24] = 8;
    png[25] = 2;
    let path = fixture(&png);

    let output = run(&["structure", path_arg(&path)]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("PNG"));
    assert!(text.contains("640 pixels"));
    assert!(text.contains("480 pixels"));
    fs::remove_file(path).unwrap();
}

#[test]
fn detects_elf_class_and_byte_order() {
    let mut elf = vec![0_u8; 64];
    elf[..4].copy_from_slice(b"\x7FELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
    elf[16..18].copy_from_slice(&2_u16.to_le_bytes());
    elf[18..20].copy_from_slice(&62_u16.to_le_bytes());
    elf[24..32].copy_from_slice(&0x401000_u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
    let path = fixture(&elf);

    let output = run(&["structure", path_arg(&path)]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("ELF"));
    assert!(text.contains("64-bit"));
    assert!(text.contains("0x401000"));
    fs::remove_file(path).unwrap();
}

#[test]
fn structure_json_emits_structured_validation_diagnostics() {
    let path = fixture(b"MZ");
    let output = run(&["structure", path_arg(&path), "--json"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("structure output should be JSON");
    assert_eq!(value["schema_version"], "1");
    assert_eq!(value["command"], "structure");
    assert_eq!(value["diagnostic_count"].as_u64(), Some(1));

    let diagnostic = &value["diagnostics"][0];
    assert_eq!(diagnostic["format"], "MZ executable candidate");
    assert_eq!(diagnostic["code"], "FORMAT_TRUNCATED");
    assert_eq!(diagnostic["severity"], "error");
    assert!(diagnostic["message"]
        .as_str()
        .unwrap()
        .contains("truncated"));
    fs::remove_file(path).unwrap();
}
