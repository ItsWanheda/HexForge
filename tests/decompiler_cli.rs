use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "hexforge-decompiler-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn invoke(args: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hexforge"))
        .args(args)
        .output()
        .unwrap()
}

fn arguments(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

fn path_arg(path: &Path) -> String {
    path.to_str()
        .expect("temporary path should be UTF-8")
        .to_string()
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "status: {:?}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn small_x64_function() -> [u8; 8] {
    // mov rax, rdi; add rax, 1; ret
    [0x48, 0x89, 0xF8, 0x48, 0x83, 0xC0, 0x01, 0xC3]
}

#[test]
fn native_decompile_exports_llil_mlil_hlil_and_cfg_preserving_pseudocode() {
    let directory = TestDirectory::new();
    let target = directory.path("function.bin");
    fs::write(&target, small_x64_function()).unwrap();

    let mut args = arguments(&[
        "--json",
        "decompile",
        "--arch",
        "x86-64",
        "--base-address",
        "0x401000",
        "--address",
        "0x401000",
        "--engine",
        "native",
    ]);
    args.push(path_arg(&target));
    let output = invoke(&args);
    assert_success(&output);

    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["command"], "decompile");
    assert_eq!(value["engine"], "native");
    assert_eq!(value["complete"], false);
    assert_eq!(value["functions"].as_array().unwrap().len(), 1);
    let function = &value["functions"][0];
    assert_eq!(function["address"], 0x401000);
    let function_name = function["name"].as_str().unwrap();
    let signature = function["signature"].as_str().unwrap();
    assert!(!function_name.is_empty());
    assert!(signature.contains('('));
    assert!(function["pseudocode"]
        .as_str()
        .unwrap()
        .contains(signature.split('(').next().unwrap()));
    assert!(function["pseudocode"]
        .as_str()
        .unwrap()
        .contains("return reg_rax;"));
    assert!(
        function["llil"]["blocks"][0]["instructions"]
            .as_array()
            .unwrap()
            .len()
            >= 3
    );
    assert!(!function["mlil"]["blocks"].as_array().unwrap().is_empty());
    assert!(!function["hlil"]["blocks"].as_array().unwrap().is_empty());
}

#[test]
fn native_hlil_output_mode_emits_intermediate_representation_json() {
    let directory = TestDirectory::new();
    let target = directory.path("function.bin");
    fs::write(&target, small_x64_function()).unwrap();

    let mut args = arguments(&[
        "decompile",
        "--arch",
        "x86-64",
        "--base-address",
        "0x500000",
        "--address",
        "0x500000",
        "--engine",
        "native",
        "--output",
        "hlil",
    ]);
    args.push(path_arg(&target));
    let output = invoke(&args);
    assert_success(&output);
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value.as_array().unwrap().len(), 1);
    assert_eq!(value[0]["address"], 0x500000);
    assert!(!value[0]["il"]["blocks"].as_array().unwrap().is_empty());
}

#[test]
fn project_prototypes_and_labels_are_consumed_by_decompilation() {
    let directory = TestDirectory::new();
    let target = directory.path("project-target.bin");
    let project = directory.path("analysis.hfp");
    fs::write(&target, small_x64_function()).unwrap();

    let mut create = arguments(&[
        "project",
        "create",
        "--name",
        "decompiler integration",
        "--architecture",
        "x86-64",
        "--base-address",
        "0x600000",
        "--output",
    ]);
    create.push(path_arg(&project));
    create.push(path_arg(&target));
    let output = invoke(&create);
    assert_success(&output);

    let mut label = arguments(&["project", "label"]);
    label.push(path_arg(&project));
    label.extend(arguments(&[
        "--address",
        "0x600000",
        "--name",
        "calculate_value",
    ]));
    assert_success(&invoke(&label));

    let mut prototype = arguments(&["project", "prototype-set"]);
    prototype.push(path_arg(&project));
    prototype.extend(arguments(&[
        "--address",
        "0x600000",
        "--calling-convention",
        "sysv64",
        "--return-type",
        "uint64_t",
        "--parameter",
        "value:uint64_t",
    ]));
    assert_success(&invoke(&prototype));

    let mut decompile = arguments(&["--json", "decompile", "--project"]);
    decompile.push(path_arg(&project));
    decompile.extend(arguments(&["--engine", "native"]));
    let output = invoke(&decompile);
    assert_success(&output);

    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    let function = &value["functions"][0];
    assert_eq!(function["name"], "calculate_value");
    assert!(function["signature"]
        .as_str()
        .unwrap()
        .contains("uint64_t calculate_value(uint64_t value)"));
    assert_eq!(function["calling_convention"], "sysv64");

    let mut show = arguments(&["--json", "project", "show"]);
    show.push(path_arg(&project));
    let show_output = invoke(&show);
    assert_success(&show_output);
    let project_value: Value = serde_json::from_slice(&show_output.stdout).unwrap();
    assert_eq!(project_value["analysis_snapshot_current"], true);
    assert_eq!(project_value["decompilation_snapshot_current"], true);
    assert_eq!(project_value["decompilation_snapshot"]["engine"], "native");
}

#[test]
fn explicit_ghidra_backend_reports_missing_installation_without_falling_back() {
    let directory = TestDirectory::new();
    let target = directory.path("function.bin");
    fs::write(&target, small_x64_function()).unwrap();

    let mut args = arguments(&[
        "decompile",
        "--arch",
        "x86-64",
        "--base-address",
        "0x700000",
        "--address",
        "0x700000",
        "--engine",
        "ghidra",
    ]);
    args.push(path_arg(&target));
    args.extend(arguments(&["--ghidra-headless"]));
    args.push(path_arg(&directory.path("missing-ghidra")));
    let output = invoke(&args);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Ghidra headless launcher"));
}
