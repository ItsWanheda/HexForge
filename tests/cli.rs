use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_file(label: &str, bytes: &[u8]) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock should be after UNIX epoch")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "hexforge-{label}-{}-{nonce}.bin",
        std::process::id()
    ));
    fs::write(&path, bytes).expect("temporary file should be writable");
    path
}

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_hexforge"))
}

#[test]
fn finds_text_and_reports_every_offset() {
    let path = temp_file("search", b"ABxxAB");
    let output = binary()
        .arg(&path)
        .args(["--find-text", "AB"])
        .output()
        .expect("hexforge should run");
    let _ = fs::remove_file(&path);

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("0x00000000"));
    assert!(stdout.contains("0x00000004"));
    assert!(stdout.contains("Matches: 2"));
}

#[test]
fn reads_standard_input_and_searches_hex_patterns() {
    let mut child = binary()
        .args(["-", "--find", "DE AD"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("hexforge should start");
    child
        .stdin
        .take()
        .expect("stdin should be piped")
        .write_all(&[0x00, 0xDE, 0xAD])
        .expect("input should be written");
    let output = child.wait_with_output().expect("process should finish");

    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("0x00000001"));
}

#[test]
fn diff_reports_changed_offsets() {
    let left = temp_file("diff-left", &[0x00, 0x01, 0x02]);
    let right = temp_file("diff-right", &[0x00, 0xFF, 0x02]);
    let output = binary()
        .arg("diff")
        .arg(&left)
        .arg(&right)
        .output()
        .expect("hexforge should run");
    let _ = fs::remove_file(&left);
    let _ = fs::remove_file(&right);

    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("00000001"));
}

#[test]
fn identifies_files_from_signature_bytes() {
    let path = temp_file("identify", b"\x89PNG\r\n\x1A\nrest of image");
    let output = binary()
        .arg(&path)
        .arg("--identify")
        .output()
        .expect("hexforge should run");
    let _ = fs::remove_file(&path);

    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("PNG image"));
}

#[test]
fn interprets_multi_byte_values() {
    let path = temp_file("interpret", &[0x78, 0x56, 0x34, 0x12]);
    let output = binary()
        .arg(&path)
        .args(["--interpret", "u32", "--endian", "little"])
        .output()
        .expect("hexforge should run");
    let _ = fs::remove_file(&path);

    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("305419896"));
}

#[test]
fn offset_limit_and_decimal_offset_output_work_together() {
    let path = temp_file("range", &[0x10, 0x20, 0x30, 0x40]);
    let output = binary()
        .arg(&path)
        .args(["--offset", "1", "--length", "1", "--offset-base", "dec"])
        .output()
        .expect("hexforge should run");
    let _ = fs::remove_file(&path);

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("OFFSET (DEC)"));
    assert!(stdout.contains("20"));
    assert!(stdout.contains("Displayed: 1 bytes"));
}
