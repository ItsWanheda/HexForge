use hexforge::api::{FunctionLabel, Project, ProjectOptions, ProjectStore, Workbench};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let binary = std::path::Path::new("sample.exe");
    let project_path = std::path::Path::new("sample.hfp");

    let mut project = Project::create_for_file(
        "sample reverse-engineering session",
        binary,
        ProjectOptions::default(),
    )?;
    project.upsert_label(FunctionLabel {
        address: 0x401000,
        name: "application_entry".to_string(),
    })?;

    // Rejects a target that no longer matches the saved SHA-256 fingerprint.
    let result = Workbench::default().analyze_project(&mut project)?;
    println!(
        "Analyzed {} functions in {} completed passes",
        result
            .disassembly
            .as_ref()
            .map_or(0, |report| report.functions.len()),
        result.completed_passes.len()
    );

    ProjectStore::create(project_path, &mut project)?;

    // Reopen the session and continue annotating it in a later process.
    let mut reopened = ProjectStore::load(project_path)?;
    reopened.add_comment(Some(0x401000), None, "Review this function boundary")?;
    ProjectStore::save(project_path, &mut reopened)?;
    Ok(())
}
