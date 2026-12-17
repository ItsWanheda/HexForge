use super::analysis::analyze_file;
use crate::cli::{AnalysisType, ExportFormat};
use crate::output::{analysis_json, analysis_text};
use std::error::Error;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

pub fn run(
    file_path: &Path,
    selection: AnalysisType,
    format: ExportFormat,
    output_path: &Path,
) -> Result<(), Box<dyn Error>> {
    let report = analyze_file(file_path)?;
    let content = match format {
        ExportFormat::Json => analysis_json(&report, selection),
        ExportFormat::Text => analysis_text(&report, selection),
    };

    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output_path)?;
    output.write_all(content.as_bytes())?;

    println!(
        "Exported {} analysis to {}",
        format_label(format),
        output_path.display()
    );
    println!("Existing destination files are never overwritten.");

    Ok(())
}

fn format_label(format: ExportFormat) -> &'static str {
    match format {
        ExportFormat::Json => "JSON",
        ExportFormat::Text => "text",
    }
}
