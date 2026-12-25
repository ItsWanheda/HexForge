use super::analysis::analyze_file;
use crate::cli::{AnalysisType, ExportFormat};
use crate::output::{analysis_json, analysis_text, JsonValue};
use std::error::Error;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

pub fn run(
    file_path: &Path,
    selection: AnalysisType,
    format: ExportFormat,
    output_path: &Path,
    json_status: bool,
) -> Result<(), Box<dyn Error>> {
    let report = analyze_file(file_path)?;
    let content = match format {
        ExportFormat::Json => analysis_json(&report, selection),
        ExportFormat::Text => analysis_text(&report, selection),
    };

    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output_path)
        .map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("cannot create export '{}': {error}", output_path.display()),
            )
        })?;
    output.write_all(content.as_bytes())?;

    if json_status {
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("export")),
                ("exported", JsonValue::Bool(true)),
                (
                    "format",
                    JsonValue::string(match format {
                        ExportFormat::Json => "json",
                        ExportFormat::Text => "text",
                    }),
                ),
                (
                    "output",
                    JsonValue::string(output_path.display().to_string())
                ),
            ])
            .to_json()
        );
    } else {
        println!(
            "Exported {} analysis to {}",
            format_label(format),
            output_path.display()
        );
        println!("Existing destination files are never overwritten.");
    }

    Ok(())
}

fn format_label(format: ExportFormat) -> &'static str {
    match format {
        ExportFormat::Json => "JSON",
        ExportFormat::Text => "text",
    }
}
