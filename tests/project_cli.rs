use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "hexforge-project-cli-{}-{}",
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

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

#[test]
fn project_cli_persists_annotations_and_analysis_snapshot() {
    let directory = TestDirectory::new();
    let target = directory.path("raw.bin");
    let project = directory.path("session.hfp");
    let structure = directory.path("structure.json");
    fs::write(&target, [0xC3, 0x90]).unwrap();
    fs::write(
        &structure,
        br#"{"name":"HEADER","size_bytes":4,"fields":[{"name":"magic","offset":0,"size_bytes":4,"type_name":"u32"}]}"#,
    )
    .unwrap();

    let mut create = strings(&["project", "create", "--name", "CLI workspace", "--output"]);
    create.push(project.display().to_string());
    create.push(target.display().to_string());
    create.extend(strings(&[
        "--architecture",
        "x86-64",
        "--base-address",
        "0x401000",
    ]));
    let output = invoke(&create);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut args = strings(&["project", "label"]);
    args.push(project.display().to_string());
    args.extend(strings(&["--address", "0x401000", "--name", "entry"]));
    let output = invoke(&args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut args = strings(&["project", "comment-add"]);
    args.push(project.display().to_string());
    args.extend(strings(&[
        "--location",
        "0x401000",
        "--text",
        "review this entry",
    ]));
    let output = invoke(&args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut args = strings(&["project", "bookmark"]);
    args.push(project.display().to_string());
    args.extend(strings(&[
        "--address",
        "0x401000",
        "--title",
        "entry bookmark",
    ]));
    let output = invoke(&args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut args = strings(&["project", "prototype-set"]);
    args.push(project.display().to_string());
    args.extend(strings(&[
        "--address",
        "0x401000",
        "--calling-convention",
        "sysv64",
        "--return-type",
        "int",
        "--parameter",
        "count:u32",
    ]));
    let output = invoke(&args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut args = strings(&["project", "structure-set"]);
    args.push(project.display().to_string());
    args.push(structure.display().to_string());
    let output = invoke(&args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut args = strings(&["project", "xref-add"]);
    args.push(project.display().to_string());
    args.extend(strings(&[
        "--from",
        "0x401000",
        "--to",
        "0x401001",
        "--kind",
        "manual-call",
        "--note",
        "confirmed",
    ]));
    let output = invoke(&args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut args = strings(&["project", "analyze"]);
    args.push(project.display().to_string());
    let output = invoke(&args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut args = strings(&["--json", "project", "show"]);
    args.push(project.display().to_string());
    let output = invoke(&args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["name"], "CLI workspace");
    assert_eq!(value["analysis_snapshot_current"], true);
    assert_eq!(value["annotation_counts"]["labels"], 1);
    assert_eq!(value["annotation_counts"]["comments"], 1);
    assert_eq!(value["annotation_counts"]["bookmarks"], 1);
    assert_eq!(value["annotation_counts"]["prototypes"], 1);
    assert_eq!(value["annotation_counts"]["structures"], 1);
    assert_eq!(value["annotation_counts"]["cross_references"], 1);

    let mut args = strings(&["project", "verify"]);
    args.push(project.display().to_string());
    assert!(invoke(&args).status.success());
}

#[test]
fn project_cli_distinguishes_changed_targets_and_supports_explicit_relink_or_acceptance() {
    let directory = TestDirectory::new();
    let target = directory.path("original.bin");
    let moved = directory.path("moved.bin");
    let changed = directory.path("changed.bin");
    let project = directory.path("session.hfp");
    fs::write(&target, b"same bytes").unwrap();

    let mut create = strings(&["project", "create", "--name", "move test", "--output"]);
    create.push(project.display().to_string());
    create.push(target.display().to_string());
    let output = invoke(&create);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    fs::rename(&target, &moved).unwrap();
    let mut relink = strings(&["project", "relink"]);
    relink.push(project.display().to_string());
    relink.push(moved.display().to_string());
    let output = invoke(&relink);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    fs::write(&changed, b"new target bytes").unwrap();
    let mut changed_verify = strings(&["project", "verify"]);
    changed_verify.push(project.display().to_string());
    assert!(invoke(&changed_verify).status.success());

    let mut accept = strings(&["project", "accept-target"]);
    accept.push(project.display().to_string());
    accept.push(changed.display().to_string());
    let output = invoke(&accept);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut show = strings(&["--json", "project", "show"]);
    show.push(project.display().to_string());
    let output = invoke(&show);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["artifact_revisions"], 1);
    assert_eq!(
        value["artifact"]["path"],
        fs::canonicalize(changed).unwrap().display().to_string()
    );
}
