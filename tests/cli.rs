use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_FILE: AtomicU64 = AtomicU64::new(0);

fn fixture(bytes: &[u8]) -> PathBuf {
    let id = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("hexforge-test-{}-{id}.bin", std::process::id()));
    fs::write(&path, bytes).expect("write fixture");
    path
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hexforge"))
        .args(args)
        .output()
        .expect("run HexForge")
}

fn stored_zip_entry(name: &str, data: &[u8]) -> Vec<u8> {
    let name = name.as_bytes();
    let crc = crc32fast::hash(data);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"PK\x03\x04");
    bytes.extend_from_slice(&20_u16.to_le_bytes());
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(&crc.to_le_bytes());
    bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(name);
    bytes.extend_from_slice(data);
    let central_offset = bytes.len() as u32;

    bytes.extend_from_slice(b"PK\x01\x02");
    bytes.extend_from_slice(&20_u16.to_le_bytes());
    bytes.extend_from_slice(&20_u16.to_le_bytes());
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(&crc.to_le_bytes());
    bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes.extend_from_slice(name);
    let central_size = bytes.len() as u32 - central_offset;

    bytes.extend_from_slice(b"PK\x05\x06");
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(&1_u16.to_le_bytes());
    bytes.extend_from_slice(&1_u16.to_le_bytes());
    bytes.extend_from_slice(&central_size.to_le_bytes());
    bytes.extend_from_slice(&central_offset.to_le_bytes());
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes
}

fn minimal_minidump() -> Vec<u8> {
    let mut bytes = vec![0_u8; 76];
    bytes[0..4].copy_from_slice(&0x504D_444D_u32.to_le_bytes());
    bytes[8..12].copy_from_slice(&1_u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&32_u32.to_le_bytes());
    bytes[32..36].copy_from_slice(&7_u32.to_le_bytes());
    bytes[36..40].copy_from_slice(&32_u32.to_le_bytes());
    bytes[40..44].copy_from_slice(&44_u32.to_le_bytes());
    bytes[44..46].copy_from_slice(&9_u16.to_le_bytes());
    bytes[52..56].copy_from_slice(&10_u32.to_le_bytes());
    bytes[56..60].copy_from_slice(&2_u32.to_le_bytes());
    bytes[60..64].copy_from_slice(&19045_u32.to_le_bytes());
    bytes
}

fn path_arg(path: &std::path::Path) -> &str {
    path.to_str().expect("temporary path should be UTF-8")
}

#[test]
fn searches_hex_ascii_and_binary_patterns() {
    let mut contents = b"alpha".to_vec();
    contents.extend_from_slice(&[0xDE, 0xAD]);
    contents.extend_from_slice(b"omega");
    contents.extend_from_slice(&[0xDE, 0xAD]);
    let path = fixture(&contents);

    let hex = run(&["search", path_arg(&path), "--hex", "DE AD"]);
    assert!(hex.status.success());
    assert!(String::from_utf8_lossy(&hex.stdout).contains("Matches: 2"));

    let ascii = run(&["search", path_arg(&path), "--ascii", "omega"]);
    assert!(ascii.status.success());
    assert!(String::from_utf8_lossy(&ascii.stdout).contains("Matches: 1"));

    let binary = run(&["search", path_arg(&path), "--binary", "11011110 10101101"]);
    assert!(binary.status.success());
    assert!(String::from_utf8_lossy(&binary.stdout).contains("Matches: 2"));

    fs::remove_file(path).expect("remove fixture file");
}

#[test]
fn compares_files_and_reports_changed_offsets() {
    let original = fixture(&[1, 2, 3]);
    let modified = fixture(&[1, 9, 3, 4]);

    let output = run(&["compare", path_arg(&original), path_arg(&modified)]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Different byte positions: 2"));
    assert!(stdout.contains("0x00000001"));
    assert!(stdout.contains("0x00000003"));

    fs::remove_file(original).expect("remove original fixture");
    fs::remove_file(modified).expect("remove modified fixture");
}

#[test]
fn detects_file_signatures_and_calculates_statistics() {
    let path = fixture(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, b'A', b'A']);

    let signatures = run(&["signatures", path_arg(&path)]);
    assert!(signatures.status.success());
    assert!(String::from_utf8_lossy(&signatures.stdout).contains("PNG"));

    let stats = run(&["stats", path_arg(&path)]);
    assert!(stats.status.success());
    assert!(String::from_utf8_lossy(&stats.stdout).contains("Unique byte values"));

    let entropy = run(&["entropy", path_arg(&path)]);
    assert!(entropy.status.success());
    assert!(String::from_utf8_lossy(&entropy.stdout).contains("bits per byte"));

    fs::remove_file(path).expect("remove fixture file");
}

#[test]
fn interprets_integer_values_with_selected_endianness() {
    let path = fixture(&[0x12, 0x34, 0x56, 0x78]);

    let big = run(&[
        "endian",
        path_arg(&path),
        "--type",
        "u32",
        "--endian",
        "big",
    ]);
    assert!(big.status.success());
    assert!(String::from_utf8_lossy(&big.stdout).contains("0x12345678"));

    let little = run(&[
        "endian",
        path_arg(&path),
        "--type",
        "u32",
        "--endian",
        "little",
    ]);
    assert!(little.status.success());
    assert!(String::from_utf8_lossy(&little.stdout).contains("0x78563412"));

    fs::remove_file(path).expect("remove fixture file");
}

#[test]
fn exports_analysis_to_json_without_overwriting_existing_files() {
    let path = fixture(&[0x00, b'A', b'A']);
    let output_path = std::env::temp_dir().join(format!(
        "hexforge-export-{}-{}.json",
        std::process::id(),
        NEXT_FILE.fetch_add(1, Ordering::Relaxed)
    ));
    let output_arg = output_path
        .to_str()
        .expect("temporary path should be UTF-8");

    let export = run(&[
        "export",
        path_arg(&path),
        "--analysis",
        "stats",
        "--format",
        "json",
        "--output",
        output_arg,
    ]);
    assert!(export.status.success());

    let json = fs::read_to_string(&output_path).expect("read JSON export");
    let report: serde_json::Value =
        serde_json::from_str(&json).expect("exported report must be valid JSON");
    assert_eq!(report["schema_version"], "1");
    assert_eq!(report["statistics"]["unique_values"], 2);

    let second_export = run(&[
        "export",
        path_arg(&path),
        "--analysis",
        "stats",
        "--format",
        "json",
        "--output",
        output_arg,
    ]);
    assert!(!second_export.status.success());

    fs::remove_file(path).expect("remove fixture file");
    fs::remove_file(output_path).expect("remove export file");
}

#[test]
fn preserves_legacy_file_first_inspection_syntax() {
    let path = fixture(b"HEX");
    let output = run(&[path_arg(&path), "--format", "hex"]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("Displayed: 3 bytes"));
    fs::remove_file(path).expect("remove fixture file");
}

#[test]
fn reports_entropy_and_byte_frequencies_for_known_distribution() {
    let path = fixture(&[0xAA, 0xAA, 0xAA, 0x00]);

    let entropy = run(&["entropy", path_arg(&path)]);
    assert!(entropy.status.success());
    assert!(String::from_utf8_lossy(&entropy.stdout).contains("0.811278 bits per byte"));

    let stats = run(&["stats", path_arg(&path)]);
    assert!(stats.status.success());
    let stdout = String::from_utf8_lossy(&stats.stdout);
    assert!(stdout.contains("Unique byte values: 2"));
    assert!(stdout.contains("Zero bytes: 1"));
    assert!(stdout.contains("75.000%"));

    fs::remove_file(path).expect("remove fixture file");
}

#[test]
fn similarity_reports_transparent_scores_and_exact_hashes() {
    let original = fixture(b"PE sample bytes with common content");
    let modified = fixture(b"PE sample bytes with common content!");
    let result = run(&[
        "similarity",
        path_arg(&original),
        path_arg(&modified),
        "--json",
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["command"], "similarity");
    assert_eq!(report["identical"], false);
    assert!(report["score_percent"].as_f64().unwrap() > 0.0);
    assert!(report["components"]["four_byte_shingle_jaccard_percent"].is_number());

    let exact = run(&[
        "similarity",
        path_arg(&original),
        path_arg(&original),
        "--json",
    ]);
    assert!(exact.status.success());
    let exact_report: serde_json::Value = serde_json::from_slice(&exact.stdout).unwrap();
    assert_eq!(exact_report["identical"], true);
    assert_eq!(exact_report["score_percent"], 100.0);

    fs::remove_file(original).unwrap();
    fs::remove_file(modified).unwrap();
}

#[test]
fn recursively_inspects_zip_members_without_extracting_them() {
    let archive_bytes = stored_zip_entry("../sample.exe", b"MZfixture");
    let archive = fixture(&archive_bytes);
    let result = run(&["archive", path_arg(&archive), "--json"]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["command"], "archive");
    assert_eq!(report["entry_count"], 1);
    assert_eq!(report["entries"][0]["crc_status"], "verified");
    assert_eq!(
        report["entries"][0]["detected_format"],
        "PE/DOS executable candidate"
    );
    assert_eq!(report["entries"][0]["path_is_safe"], false);
    assert_eq!(report["execution"]["files_extracted"], false);
    fs::remove_file(archive).unwrap();
}

#[test]
fn summarizes_chrome_trace_event_json_offline() {
    let input = fixture(
        br#"{"traceEvents":[{"name":"open","cat":"file","ph":"X","ts":10,"dur":5,"pid":7,"tid":8,"args":{"ip":"0x1000"}},{"name":"read","cat":"file","ph":"i","ts":20,"pid":7,"tid":8}]}"#,
    );
    let result = run(&["trace", path_arg(&input), "--json"]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["command"], "trace");
    assert_eq!(report["event_count"], 2);
    assert_eq!(report["process_count"], 1);
    assert_eq!(report["thread_count"], 1);
    assert_eq!(report["address_count"], 1);
    assert_eq!(report["duration_sum_us"], 5.0);
    fs::remove_file(input).unwrap();
}

#[test]
fn inspects_minidump_system_stream_without_launching_process() {
    let input = fixture(&minimal_minidump());
    let result = run(&["dump", path_arg(&input), "--json"]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["command"], "dump");
    assert_eq!(report["architecture"], "x86-64");
    assert_eq!(report["stream_count"], 1);
    assert_eq!(report["execution"]["crashed_process_launched"], false);
    fs::remove_file(input).unwrap();
}

#[test]
fn debug_rejects_missing_core_before_starting_optional_engine() {
    let executable = fixture(b"ELF");
    let missing_core = std::env::temp_dir().join(format!(
        "hexforge-missing-core-{}-{}.dmp",
        std::process::id(),
        NEXT_FILE.fetch_add(1, Ordering::Relaxed)
    ));
    let result = run(&[
        "debug",
        path_arg(&executable),
        "--core",
        missing_core.to_str().unwrap(),
        "--engine",
        "gdb",
        "--json",
    ]);
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("cannot access core dump"));
    fs::remove_file(executable).unwrap();
}

#[test]
fn emulator_defaults_to_a_qemu_plan_without_executing_the_sample() {
    let mut elf = vec![0_u8; 64];
    elf[..4].copy_from_slice(b"\x7FELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&2_u16.to_le_bytes());
    elf[18..20].copy_from_slice(&62_u16.to_le_bytes());
    elf[24..32].copy_from_slice(&0x1000_u64.to_le_bytes());
    let input = fixture(&elf);
    let result = run(&["emulate", path_arg(&input), "--json"]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["command"], "emulate");
    assert_eq!(report["qemu"], "qemu-x86_64");
    assert_eq!(report["execution_requested"], false);
    assert_eq!(
        report["sandbox_policy"]["network_namespace"],
        "unshared / disabled"
    );
    fs::remove_file(input).unwrap();
}

#[test]
fn cli_usage_and_invalid_limits_return_exit_code_two() {
    let no_arguments = run(&[]);
    assert_eq!(no_arguments.status.code(), Some(2));

    let path = fixture(b"test");
    let invalid_width = run(&["inspect", path_arg(&path), "--width", "0"]);
    assert_eq!(invalid_width.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&invalid_width.stderr).contains("width must be between 1 and 64")
    );

    fs::remove_file(path).expect("remove fixture file");
}

#[test]
fn disassembles_raw_x86_64_and_emits_function_cfg_and_cross_references() {
    let path = fixture(&[
        0xE8, 0x03, 0x00, 0x00, 0x00, // call 0x1008
        0xC3, // ret
        0x90, 0x90, 0x55, 0x48, 0x89, 0xE5, 0xC3,
    ]);
    let output = run(&[
        "disasm",
        path_arg(&path),
        "--arch",
        "x86-64",
        "--base-address",
        "0x1000",
        "--json",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("disassembly JSON must parse");
    assert_eq!(report["command"], "disasm");
    assert_eq!(report["architecture"], "x86-64");
    assert_eq!(report["function_count"], 2);
    assert_eq!(report["instruction_count"], 5);
    assert!(report["cross_references"]
        .as_array()
        .unwrap()
        .iter()
        .any(|xref| xref["kind"] == "call" && xref["from"] == 0x1000 && xref["to"] == 0x1008));
    assert!(report["functions"][0]["block_count"].as_u64().unwrap() >= 1);
    fs::remove_file(path).expect("remove raw fixture");
}

#[test]
fn disassembly_rejects_raw_input_without_architecture() {
    let path = fixture(&[0x90, 0xC3]);
    let output = run(&["disasm", path_arg(&path), "--json"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("specify --arch"));
    fs::remove_file(path).expect("remove raw fixture");
}

#[test]
fn emits_graphviz_cfg_for_raw_input() {
    let path = fixture(&[0x90, 0xC3]);
    let output = run(&[
        "disasm",
        path_arg(&path),
        "--arch",
        "x86-64",
        "--base-address",
        "0x2000",
        "--dot",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let dot = String::from_utf8_lossy(&output.stdout);
    assert!(dot.contains("digraph HexForgeCFG"));
    assert!(dot.contains("cluster_2000"));
    fs::remove_file(path).expect("remove raw fixture");
}

#[test]
fn emits_assembly_and_call_graph_exports() {
    let path = fixture(&[
        0xE8, 0x03, 0x00, 0x00, 0x00, 0xC3, 0x90, 0x90, 0x55, 0x48, 0x89, 0xE5, 0xC3,
    ]);
    let assembly = run(&[
        "disasm",
        path_arg(&path),
        "--arch",
        "x86-64",
        "--base-address",
        "0x1000",
        "--asm",
    ]);
    assert!(
        assembly.status.success(),
        "{}",
        String::from_utf8_lossy(&assembly.stderr)
    );
    let assembly_text = String::from_utf8_lossy(&assembly.stdout);
    assert!(assembly_text.contains(".intel_syntax noprefix"));
    assert!(assembly_text.contains(".globl entry"));
    assert!(assembly_text.contains("call"));

    let call_graph = run(&[
        "disasm",
        path_arg(&path),
        "--arch",
        "x86-64",
        "--base-address",
        "0x1000",
        "--call-graph-dot",
    ]);
    assert!(
        call_graph.status.success(),
        "{}",
        String::from_utf8_lossy(&call_graph.stderr)
    );
    let dot = String::from_utf8_lossy(&call_graph.stdout);
    assert!(dot.contains("digraph HexForgeCallGraph"));
    assert!(dot.contains("f1000 -> f1008"));

    fs::remove_file(path).expect("remove raw fixture");
}

#[test]
fn edits_bytes_to_a_new_file_and_preserves_the_original() {
    let input = fixture(&[0xAA, 0xBB, 0xCC, 0xDD]);
    let output_path = std::env::temp_dir().join(format!(
        "hexforge-edit-{}-{}.bin",
        std::process::id(),
        NEXT_FILE.fetch_add(1, Ordering::Relaxed)
    ));
    let output_arg = output_path.to_str().unwrap();

    let result = run(&[
        "edit",
        path_arg(&input),
        "--offset",
        "0x1",
        "--bytes",
        "90 C3",
        "--expect",
        "BB CC",
        "--output",
        output_arg,
        "--json",
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["command"], "edit");
    assert_eq!(report["mode"], "bytes");
    assert_eq!(report["changed_bytes"], 2);
    assert_eq!(report["verified"], true);
    assert_eq!(fs::read(&input).unwrap(), vec![0xAA, 0xBB, 0xCC, 0xDD]);
    assert_eq!(
        fs::read(&output_path).unwrap(),
        vec![0xAA, 0x90, 0xC3, 0xDD]
    );

    fs::remove_file(input).unwrap();
    fs::remove_file(output_path).unwrap();
}

#[test]
fn edits_bits_msb_first_and_refuses_to_overwrite_an_existing_destination() {
    let input = fixture(&[0xAA, 0x55]);
    let output_path = std::env::temp_dir().join(format!(
        "hexforge-bit-edit-{}-{}.bin",
        std::process::id(),
        NEXT_FILE.fetch_add(1, Ordering::Relaxed)
    ));
    let output_arg = output_path.to_str().unwrap();

    let result = run(&[
        "patch",
        path_arg(&input),
        "--bit-offset",
        "6",
        "--bits",
        "11100",
        "--output",
        output_arg,
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(&input).unwrap(), vec![0xAA, 0x55]);
    assert_eq!(fs::read(&output_path).unwrap(), vec![0xAB, 0x95]);

    let second = run(&[
        "edit",
        path_arg(&input),
        "--bytes",
        "00",
        "--output",
        output_arg,
    ]);
    assert!(!second.status.success());
    assert_eq!(fs::read(&output_path).unwrap(), vec![0xAB, 0x95]);

    fs::remove_file(input).unwrap();
    fs::remove_file(output_path).unwrap();
}

#[test]
fn edit_expected_bytes_guard_and_dry_run_never_write_files() {
    let input = fixture(&[0x10, 0x20, 0x30]);
    let output_path = std::env::temp_dir().join(format!(
        "hexforge-edit-guard-{}-{}.bin",
        std::process::id(),
        NEXT_FILE.fetch_add(1, Ordering::Relaxed)
    ));
    let output_arg = output_path.to_str().unwrap();

    let guarded = run(&[
        "edit",
        path_arg(&input),
        "--offset",
        "1",
        "--bytes",
        "FF",
        "--expect",
        "00",
        "--output",
        output_arg,
    ]);
    assert!(!guarded.status.success());
    assert!(!output_path.exists());
    assert_eq!(fs::read(&input).unwrap(), vec![0x10, 0x20, 0x30]);

    let dry_run = run(&[
        "edit",
        path_arg(&input),
        "--offset",
        "1",
        "--bytes",
        "FF",
        "--dry-run",
        "--json",
    ]);
    assert!(
        dry_run.status.success(),
        "{}",
        String::from_utf8_lossy(&dry_run.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&dry_run.stdout).unwrap();
    assert_eq!(report["dry_run"], true);
    assert_eq!(report["verified"], false);
    assert_eq!(report["after_sha256"], serde_json::Value::Null);
    assert!(!output_path.exists());
    assert_eq!(fs::read(&input).unwrap(), vec![0x10, 0x20, 0x30]);

    fs::remove_file(input).unwrap();
}

#[test]
fn edits_typed_integer_values_with_width_endianness_and_expected_byte_guard() {
    let input = fixture(&[0xAA, 0xBB, 0xCC, 0xDD]);
    let output_path = std::env::temp_dir().join(format!(
        "hexforge-integer-edit-{}-{}.bin",
        std::process::id(),
        NEXT_FILE.fetch_add(1, Ordering::Relaxed)
    ));
    let result = run(&[
        "edit",
        path_arg(&input),
        "--offset",
        "1",
        "--integer",
        "-2",
        "--type",
        "i16",
        "--endian",
        "big",
        "--expect",
        "BB CC",
        "--output",
        output_path.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["mode"], "integer");
    assert_eq!(report["replacement_hex"], "FFFE");
    assert_eq!(fs::read(&input).unwrap(), vec![0xAA, 0xBB, 0xCC, 0xDD]);
    assert_eq!(
        fs::read(&output_path).unwrap(),
        vec![0xAA, 0xFF, 0xFE, 0xDD]
    );
    fs::remove_file(input).unwrap();
    fs::remove_file(output_path).unwrap();
}

#[test]
fn edits_utf16_text_and_repeated_fill_bytes() {
    let input = fixture(&[0x00; 12]);
    let text_output = std::env::temp_dir().join(format!(
        "hexforge-text-edit-{}-{}.bin",
        std::process::id(),
        NEXT_FILE.fetch_add(1, Ordering::Relaxed)
    ));
    let text_result = run(&[
        "edit",
        path_arg(&input),
        "--offset",
        "2",
        "--text",
        "Hi",
        "--text-encoding",
        "utf16be",
        "--output",
        text_output.to_str().unwrap(),
    ]);
    assert!(
        text_result.status.success(),
        "{}",
        String::from_utf8_lossy(&text_result.stderr)
    );
    let mut expected = vec![0x00; 12];
    expected[2..6].copy_from_slice(&[0x00, b'H', 0x00, b'i']);
    assert_eq!(fs::read(&text_output).unwrap(), expected);

    let fill_output = std::env::temp_dir().join(format!(
        "hexforge-fill-edit-{}-{}.bin",
        std::process::id(),
        NEXT_FILE.fetch_add(1, Ordering::Relaxed)
    ));
    let fill_result = run(&[
        "edit",
        path_arg(&input),
        "--offset",
        "3",
        "--fill-byte",
        "0x90",
        "--fill-count",
        "4",
        "--output",
        fill_output.to_str().unwrap(),
    ]);
    assert!(
        fill_result.status.success(),
        "{}",
        String::from_utf8_lossy(&fill_result.stderr)
    );
    let mut expected_fill = vec![0x00; 12];
    expected_fill[3..7].fill(0x90);
    assert_eq!(fs::read(&fill_output).unwrap(), expected_fill);
    assert_eq!(fs::read(&input).unwrap(), vec![0x00; 12]);

    fs::remove_file(input).unwrap();
    fs::remove_file(text_output).unwrap();
    fs::remove_file(fill_output).unwrap();
}

#[test]
fn rejects_integer_overflow_and_missing_fill_count_without_writing() {
    let input = fixture(&[0x00; 4]);
    let overflow_output = std::env::temp_dir().join(format!(
        "hexforge-integer-overflow-{}-{}.bin",
        std::process::id(),
        NEXT_FILE.fetch_add(1, Ordering::Relaxed)
    ));
    let overflow = run(&[
        "edit",
        path_arg(&input),
        "--integer",
        "256",
        "--type",
        "u8",
        "--output",
        overflow_output.to_str().unwrap(),
    ]);
    assert!(!overflow.status.success());
    assert!(!overflow_output.exists());

    let missing_count = run(&["edit", path_arg(&input), "--fill-byte", "0x90", "--dry-run"]);
    assert!(!missing_count.status.success());
    assert_eq!(fs::read(&input).unwrap(), vec![0x00; 4]);

    fs::remove_file(input).unwrap();
}

#[test]
fn intrusion_audit_alias_is_offline_and_never_executes_or_connects() {
    let input = fixture(&[0x00, 0x01, 0x02, 0x03, 0x04]);
    let result = run(&["intrusion-audit", path_arg(&input), "--json"]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["command"], "surface");
    assert_eq!(report["performed_execution"], false);
    assert_eq!(report["network_activity"], false);
    assert!(report["recognized_formats"].as_array().unwrap().is_empty());
    fs::remove_file(input).unwrap();
}

#[test]
fn spoofs_pe_timestamp_by_name_to_a_guarded_copy() {
    let mut pe = vec![0_u8; 0x300];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x88..0x8C].copy_from_slice(&0x1111_1111_u32.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&240_u16.to_le_bytes());
    pe[0x98..0x9A].copy_from_slice(&0x20B_u16.to_le_bytes());
    let input = fixture(&pe);
    let output_path = std::env::temp_dir().join(format!(
        "hexforge-pe-timestamp-spoof-{}-{}.exe",
        std::process::id(),
        NEXT_FILE.fetch_add(1, Ordering::Relaxed)
    ));
    let result = run(&[
        "spoof",
        path_arg(&input),
        "--field",
        "pe.timestamp",
        "--value",
        "123456",
        "--expect",
        "11 11 11 11",
        "--output",
        output_path.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["mode"], "spoof");
    assert_eq!(report["start_byte"], 0x88);
    assert_eq!(report["replacement_hex"], "40E20100");
    assert_eq!(fs::read(&input).unwrap(), pe);
    let output = fs::read(&output_path).unwrap();
    assert_eq!(&output[0x88..0x8C], &123456_u32.to_le_bytes());
    fs::remove_file(input).unwrap();
    fs::remove_file(output_path).unwrap();
}

#[test]
fn spoof_alias_uses_the_same_guarded_copy_only_edit_contract() {
    let input = fixture(&[0x41, 0x42, 0x43]);
    let output_path = std::env::temp_dir().join(format!(
        "hexforge-spoof-{}-{}.bin",
        std::process::id(),
        NEXT_FILE.fetch_add(1, Ordering::Relaxed)
    ));
    let output_arg = output_path.to_str().unwrap();
    let result = run(&[
        "spoof",
        path_arg(&input),
        "--offset",
        "1",
        "--bytes",
        "58",
        "--expect",
        "42",
        "--output",
        output_arg,
        "--json",
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(&input).unwrap(), vec![0x41, 0x42, 0x43]);
    assert_eq!(fs::read(&output_path).unwrap(), vec![0x41, 0x58, 0x43]);
    fs::remove_file(input).unwrap();
    fs::remove_file(output_path).unwrap();
}
