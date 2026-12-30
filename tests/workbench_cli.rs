use hexforge::api::ProjectStore;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "hexforge-e4-workbench-{}-{}",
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

fn path_arg(path: &Path) -> String {
    path.to_str()
        .expect("temporary path should be UTF-8")
        .to_string()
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

fn create_project(target: &Path, project: &Path, base: &str) {
    let mut args = arguments(&[
        "project",
        "create",
        "--name",
        "E4 workbench integration",
        "--architecture",
        "x86-64",
        "--base-address",
        base,
        "--output",
    ]);
    args.push(path_arg(project));
    args.push(path_arg(target));
    let output = invoke(&args);
    assert!(
        output.status.success(),
        "project create failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn small_x64_function() -> [u8; 8] {
    // mov rax, rdi; add rax, 1; ret
    [0x48, 0x89, 0xF8, 0x48, 0x83, 0xC0, 0x01, 0xC3]
}

fn run_with_stdin(args: &[String], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_hexforge"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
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

#[test]
fn interactive_workbench_persists_annotations_and_guarded_patch_provenance() {
    let directory = TestDirectory::new();
    let target = directory.path("target.bin");
    let project = directory.path("session.hfp");
    let patched = directory.path("target.patched.bin");
    let structure = directory.path("structure.json");
    fs::write(&target, small_x64_function()).unwrap();
    fs::write(
        &structure,
        serde_json::to_vec(&json!({
            "name": "SampleValue",
            "size_bytes": 8,
            "fields": [{
                "name": "value",
                "offset": 0,
                "size_bytes": 8,
                "type_name": "uint64_t"
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    create_project(&target, &project, "0x401000");

    let mut args = arguments(&["workbench"]);
    args.push(path_arg(&project));
    let input = concat!(
        "functions\n",
        "select 0x401000\n",
        "search add\n",
        "hlil\n",
        "label interactive_transform\n",
        "comment 0x401000 entry-point analysis note\n",
        "bookmark 0x401000 entry verified function entry\n",
        "prototype uint64_t sysv64 value:uint64_t\n",
        "structure "
    );
    let input = format!(
        "{input}{}\nstructures\npatch 0x6 01 02 {}\nsave\nstatus\nquit\n",
        path_arg(&structure),
        path_arg(&patched)
    );
    let output = run_with_stdin(&args, &input);
    assert_success(&output);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("HEXFORGE WORKBENCH"));
    assert!(stdout.contains("Selected sub_401000") || stdout.contains("Selected"));
    assert!(stdout.contains("1 match(es)."));
    assert!(stdout.contains("SampleValue"));
    assert!(stdout.contains("Verified copy created"));
    assert!(stdout.contains("Decompilation snapshot current: true"));

    let original = fs::read(&target).unwrap();
    let copied = fs::read(&patched).unwrap();
    assert_eq!(original, small_x64_function());
    assert_eq!(copied.len(), original.len());
    assert_eq!(copied[6], 0x02);

    let project = ProjectStore::load(&project).unwrap();
    assert_eq!(
        project.annotations().labels[0].name,
        "interactive_transform"
    );
    assert_eq!(project.annotations().comments.len(), 1);
    assert_eq!(project.annotations().comments[0].address, Some(0x401000));
    assert_eq!(project.annotations().bookmarks.len(), 1);
    assert_eq!(project.annotations().prototypes.len(), 1);
    assert_eq!(project.annotations().structures.len(), 1);
    assert_eq!(project.annotations().patch_history.len(), 1);
    assert!(project.analysis_is_current());
    assert!(project.decompilation_is_current());
}

#[test]
fn batch_runner_emits_ndjson_checkpoints_and_resumes_successful_jobs_in_manifest_order() {
    let directory = TestDirectory::new();
    let first = directory.path("first.bin");
    let missing = directory.path("missing.bin");
    let second = directory.path("second.bin");
    let manifest = directory.path("batch.json");
    let report_path = directory.path("batch-report.ndjson");
    let resumed_report_path = directory.path("batch-report-resumed.json");
    let checkpoint = directory.path("batch-checkpoint.ndjson");
    fs::write(&first, small_x64_function()).unwrap();
    fs::write(&second, small_x64_function()).unwrap();

    let manifest_value = json!({
        "schema_version": 1,
        "jobs": [
            {
                "file": "first.bin",
                "analysis": {
                    "architecture": "x86-64",
                    "base_address": 4198400,
                    "entry_points": [4198400]
                }
            },
            {
                "file": "missing.bin",
                "analysis": {
                    "architecture": "x86-64",
                    "base_address": 5242880,
                    "entry_points": [5242880]
                }
            },
            {
                "file": "second.bin",
                "analysis": {
                    "architecture": "x86-64",
                    "base_address": 6291456,
                    "entry_points": [6291456]
                },
                "decompile": false
            }
        ]
    });
    fs::write(
        &manifest,
        serde_json::to_vec_pretty(&manifest_value).unwrap(),
    )
    .unwrap();

    let mut args = arguments(&["--json", "batch"]);
    args.push(path_arg(&manifest));
    args.extend(arguments(&["--workers", "2", "--ndjson", "--output"]));
    args.push(path_arg(&report_path));
    args.extend(arguments(&["--checkpoint"]));
    args.push(path_arg(&checkpoint));
    let output = invoke(&args);
    assert_eq!(output.status.code(), Some(3));

    let stdout = String::from_utf8_lossy(&output.stdout);
    let records = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(records.first().unwrap()["type"], "batch_start");
    assert_eq!(records.first().unwrap()["total_jobs"], 3);
    assert_eq!(records.last().unwrap()["type"], "batch_summary");
    assert_eq!(records.last().unwrap()["successful_jobs"], 2);
    assert_eq!(records.last().unwrap()["failed_jobs"], 1);

    let results = records
        .iter()
        .filter(|record| record["type"] == "job_result")
        .map(|record| &record["result"])
        .collect::<Vec<_>>();
    assert_eq!(results.len(), 3);
    assert_eq!(results[0]["index"], 0);
    assert_eq!(results[1]["index"], 1);
    assert_eq!(results[2]["index"], 2);
    assert_eq!(results[0]["status"], "success");
    assert!(results[0]["decompilation"].is_object());
    assert!(results[0]["source_sha256"].as_str().is_some());
    assert_eq!(results[1]["status"], "failed");
    assert!(results[1]["error"]
        .as_str()
        .unwrap()
        .contains("missing.bin"));
    assert_eq!(results[2]["status"], "success");
    assert!(results[2]["decompilation"].is_null());

    let saved = fs::read(&report_path).unwrap();
    assert_eq!(saved, output.stdout);
    let checkpoint_text = fs::read_to_string(&checkpoint).unwrap();
    assert!(checkpoint_text.lines().count() >= 4);
    assert!(checkpoint_text.contains("hexforge-batch-checkpoint"));

    // Existing report files are never overwritten.
    let overwrite = invoke(&args);
    assert!(!overwrite.status.success());
    assert!(String::from_utf8_lossy(&overwrite.stderr).contains("File exists"));

    // The failed job can now be retried; the two completed jobs are reused
    // only because their current SHA-256 values still match the checkpoint.
    fs::write(&missing, small_x64_function()).unwrap();
    let mut resume_args = arguments(&["--json", "batch"]);
    resume_args.push(path_arg(&manifest));
    resume_args.extend(arguments(&["--workers", "2", "--output"]));
    resume_args.push(path_arg(&resumed_report_path));
    resume_args.extend(arguments(&["--checkpoint"]));
    resume_args.push(path_arg(&checkpoint));
    let resumed = invoke(&resume_args);
    assert_success(&resumed);
    let report: Value = serde_json::from_slice(&resumed.stdout).unwrap();
    assert_eq!(report["total_jobs"], 3);
    assert_eq!(report["successful_jobs"], 3);
    assert_eq!(report["failed_jobs"], 0);
    assert_eq!(report["resumed_jobs"], 2);
    assert!(report["results"]
        .as_array()
        .unwrap()
        .iter()
        .all(|result| { result["status"] == "success" }));
}

#[test]
fn batch_fail_fast_cancels_pending_jobs_and_keeps_cancellation_visible() {
    let directory = TestDirectory::new();
    let manifest = directory.path("fail-fast.json");
    for name in ["one.bin", "two.bin", "three.bin"] {
        fs::write(directory.path(name), small_x64_function()).unwrap();
    }
    let manifest_value = json!({
        "schema_version": 1,
        "jobs": [
            {"file": "missing.bin"},
            {"file": "one.bin", "analysis": {
                "architecture": "x86-64", "base_address": 4198400
            }},
            {"file": "two.bin", "analysis": {
                "architecture": "x86-64", "base_address": 5242880
            }},
            {"file": "three.bin", "analysis": {
                "architecture": "x86-64", "base_address": 6291456
            }}
        ]
    });
    fs::write(&manifest, serde_json::to_vec(&manifest_value).unwrap()).unwrap();

    let mut args = arguments(&["--json", "batch"]);
    args.push(path_arg(&manifest));
    args.extend(arguments(&["--workers", "1", "--fail-fast"]));
    let output = invoke(&args);
    assert_eq!(output.status.code(), Some(3));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["failed_jobs"], 1);
    assert_eq!(report["cancelled_jobs"], 3);
    assert_eq!(report["results"][0]["status"], "failed");
    assert!(report["results"].as_array().unwrap()[1..]
        .iter()
        .all(|result| result["status"] == "cancelled"));
}

#[test]
fn batch_checkpoint_is_rejected_when_manifest_fingerprint_changes() {
    let directory = TestDirectory::new();
    let target = directory.path("target.bin");
    let manifest = directory.path("batch.json");
    let checkpoint = directory.path("checkpoint.ndjson");
    fs::write(&target, small_x64_function()).unwrap();

    let original_manifest = json!({
        "schema_version": 1,
        "jobs": [{
            "file": "target.bin",
            "analysis": {
                "architecture": "x86-64",
                "base_address": 4198400,
                "entry_points": [4198400]
            }
        }]
    });
    fs::write(&manifest, serde_json::to_vec(&original_manifest).unwrap()).unwrap();

    let mut args = arguments(&["--json", "batch"]);
    args.push(path_arg(&manifest));
    args.extend(arguments(&["--workers", "1", "--checkpoint"]));
    args.push(path_arg(&checkpoint));
    let first = invoke(&args);
    assert_success(&first);
    assert!(checkpoint.is_file());

    let changed_manifest = json!({
        "schema_version": 1,
        "jobs": [{
            "file": "target.bin",
            "analysis": {
                "architecture": "x86-64",
                "base_address": 4198400,
                "entry_points": [4198400]
            }
        }, {
            "file": "target.bin",
            "analysis": {
                "architecture": "x86-64",
                "base_address": 5242880,
                "entry_points": [5242880]
            }
        }]
    });
    fs::write(&manifest, serde_json::to_vec(&changed_manifest).unwrap()).unwrap();

    let resumed = invoke(&args);
    assert!(!resumed.status.success());
    assert!(String::from_utf8_lossy(&resumed.stderr)
        .contains("checkpoint does not match this manifest"));
}

#[test]
fn batch_runner_rejects_duplicate_project_targets_and_invalid_manifest_schema() {
    let directory = TestDirectory::new();
    let target = directory.path("project-target.bin");
    let project_path = directory.path("session.hfp");
    let manifest = directory.path("duplicate-projects.json");
    fs::write(&target, small_x64_function()).unwrap();
    create_project(&target, &project_path, "0x710000");

    let duplicate = json!({
        "schema_version": 1,
        "jobs": [
            {"project": "session.hfp"},
            {"project": "./session.hfp"}
        ]
    });
    fs::write(&manifest, serde_json::to_vec(&duplicate).unwrap()).unwrap();
    let mut args = arguments(&["batch"]);
    args.push(path_arg(&manifest));
    let output = invoke(&args);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("same project file more than once"));

    let invalid = json!({
        "schema_version": 99,
        "jobs": [{"project": "session.hfp"}]
    });
    fs::write(&manifest, serde_json::to_vec(&invalid).unwrap()).unwrap();
    let output = invoke(&args);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("unsupported batch manifest schema_version"));
}

#[test]
fn batch_runner_uses_project_settings_and_saves_current_analysis_and_decompilation() {
    let directory = TestDirectory::new();
    let target = directory.path("project-target.bin");
    let project_path = directory.path("project.hfp");
    let manifest = directory.path("manifest.json");
    fs::write(&target, small_x64_function()).unwrap();
    create_project(&target, &project_path, "0x700000");

    let manifest_value = json!({
        "schema_version": 1,
        "jobs": [
            {
                "project": "project.hfp"
            }
        ]
    });
    fs::write(&manifest, serde_json::to_vec(&manifest_value).unwrap()).unwrap();

    let mut args = arguments(&["--json", "batch"]);
    args.push(path_arg(&manifest));
    args.extend(arguments(&["--workers", "1"]));
    let output = invoke(&args);
    assert_success(&output);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["successful_jobs"], 1);
    assert_eq!(report["results"][0]["status"], "success");

    let project = ProjectStore::load(&project_path).unwrap();
    assert!(project.analysis_is_current());
    assert!(project.decompilation_is_current());
}
