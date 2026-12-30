use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_FILE: AtomicU64 = AtomicU64::new(0);

fn fixture(bytes: &[u8], label: &str) -> PathBuf {
    let id = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "hexforge-json-{}-{label}-{id}.bin",
        std::process::id()
    ));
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

fn json(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "invalid JSON ({error}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn assert_schema(value: &Value, command: &str) {
    assert_eq!(value["schema_version"], "1");
    assert_eq!(value["command"], command);
}

#[test]
fn every_analysis_command_emits_valid_versioned_json() {
    let data = b"ABCD\0ABCD\0ABCD\0";
    let original = fixture(data, "original");
    let modified = fixture(b"ABCD\0WXYZ\0ABCD", "modified");

    let inspect = json(&run(&[
        "inspect",
        path_arg(&original),
        "--length",
        "8",
        "--json",
    ]));
    assert_schema(&inspect, "inspect");
    assert_eq!(inspect["displayed_bytes"], 8);
    assert_eq!(inspect["rows"][0]["bytes"][0], 65);

    let search = json(&run(&[
        "search",
        path_arg(&original),
        "--hex",
        "41 42",
        "--json",
    ]));
    assert_schema(&search, "search");
    assert_eq!(search["total_matches"], 3);
    assert_eq!(search["offsets"].as_array().unwrap().len(), 3);

    let compare = json(&run(&[
        "compare",
        path_arg(&original),
        path_arg(&modified),
        "--json",
    ]));
    assert_schema(&compare, "compare");
    assert!(compare["different_positions"].as_u64().unwrap() > 0);

    let signatures = json(&run(&["signatures", path_arg(&original), "--json"]));
    assert_schema(&signatures, "signatures");
    assert!(signatures["matches"].is_array());

    let entropy = json(&run(&["entropy", path_arg(&original), "--json"]));
    assert_schema(&entropy, "entropy");
    assert!(entropy["entropy_bits_per_byte"].is_number());

    let stats = json(&run(&["stats", path_arg(&original), "--json"]));
    assert_schema(&stats, "stats");
    assert_eq!(stats["unique_values"], 5);

    let endian = json(&run(&[
        "endian",
        path_arg(&original),
        "--type",
        "u32",
        "--endian",
        "big",
        "--json",
    ]));
    assert_schema(&endian, "endian");
    assert_eq!(endian["value"], 0x41424344_u64);

    let strings = json(&run(&[
        "strings",
        path_arg(&original),
        "--encoding",
        "ascii",
        "--min-length",
        "4",
        "--json",
    ]));
    assert_schema(&strings, "strings");
    assert_eq!(strings["scans"][0]["strings"][0]["value"], "ABCD");

    let nulls = json(&run(&["nulls", path_arg(&original), "--json"]));
    assert_schema(&nulls, "nulls");
    assert_eq!(nulls["zero_bytes"], 3);

    let patterns = json(&run(&[
        "patterns",
        path_arg(&original),
        "--pattern-length",
        "2",
        "--json",
    ]));
    assert_schema(&patterns, "patterns");
    assert!(patterns["patterns"].is_array());

    let histogram = json(&run(&[
        "histogram",
        path_arg(&original),
        "--width",
        "10",
        "--json",
    ]));
    assert_schema(&histogram, "histogram");
    assert!(histogram["frequencies"].is_array());

    let map = json(&run(&[
        "map",
        path_arg(&original),
        "--segment-size",
        "4",
        "--json",
    ]));
    assert_schema(&map, "map");
    assert_eq!(map["total_segments"], 4);

    let checksum = json(&run(&["checksum", path_arg(&original), "--json"]));
    assert_schema(&checksum, "checksum");
    assert_eq!(checksum["sha256"].as_str().unwrap().len(), 64);

    let mut macho_header = vec![0_u8; 32];
    macho_header[..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
    macho_header[4..8].copy_from_slice(&0x01000007_u32.to_le_bytes());
    macho_header[12..16].copy_from_slice(&2_u32.to_le_bytes());
    let macho = fixture(&macho_header, "macho");

    let structure = json(&run(&["structure", path_arg(&macho), "--json"]));
    assert_schema(&structure, "structure");
    assert_eq!(structure["recognized"], true);
    assert_eq!(structure["structures"][0]["format"], "Mach-O 64-bit");

    let export_path = std::env::temp_dir().join(format!(
        "hexforge-json-export-{}-{}.json",
        std::process::id(),
        NEXT_FILE.fetch_add(1, Ordering::Relaxed)
    ));
    let export_path_arg = path_arg(&export_path);
    let export = json(&run(&[
        "export",
        path_arg(&original),
        "--analysis",
        "all",
        "--output",
        export_path_arg,
        "--json",
    ]));
    assert_schema(&export, "export");
    assert_eq!(export["exported"], true);
    let exported: Value =
        serde_json::from_slice(&fs::read(&export_path).expect("read JSON export"))
            .expect("exported report must be valid JSON");
    assert_eq!(exported["size_bytes"], data.len());

    fs::remove_file(original).expect("remove original fixture");
    fs::remove_file(modified).expect("remove modified fixture");
    fs::remove_file(macho).expect("remove Mach-O fixture");
    fs::remove_file(export_path).expect("remove export");
}

#[test]
fn compare_fail_on_diff_uses_exit_code_three_in_text_and_json_modes() {
    let original = fixture(b"same", "diff-original");
    let modified = fixture(b"diff", "diff-modified");

    for mode in [vec![], vec!["--json"]] {
        let mut args = vec![
            "compare",
            path_arg(&original),
            path_arg(&modified),
            "--fail-on-diff",
        ];
        args.extend(mode);
        let output = run(&args);
        assert_eq!(output.status.code(), Some(3));
        if args.contains(&"--json") {
            let value: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(value["different_positions"], 4);
        }
    }

    fs::remove_file(original).expect("remove original fixture");
    fs::remove_file(modified).expect("remove modified fixture");
}
