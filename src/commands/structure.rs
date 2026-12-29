use crate::formats;
use crate::formats::model::{Diagnostic, DiagnosticSeverity};
use crate::output::JsonValue;
use std::error::Error;
use std::path::Path;

fn severity_label(severity: DiagnosticSeverity) -> &'static str {
    match severity {
        DiagnosticSeverity::Info => "info",
        DiagnosticSeverity::Warning => "warning",
        DiagnosticSeverity::Error => "error",
    }
}

fn diagnostic_json(format: &str, diagnostic: &Diagnostic) -> JsonValue {
    JsonValue::object([
        ("format", JsonValue::string(format)),
        ("code", JsonValue::string(diagnostic.code)),
        (
            "severity",
            JsonValue::string(severity_label(diagnostic.severity)),
        ),
        (
            "file_offset",
            diagnostic
                .file_offset
                .map(|offset| JsonValue::U64(offset.0))
                .unwrap_or(JsonValue::Null),
        ),
        ("message", JsonValue::string(diagnostic.message.clone())),
    ])
}

pub fn run(path: &Path, json: bool) -> Result<(), Box<dyn Error>> {
    let reports = formats::inspect(path)?;

    if json {
        let diagnostics = reports
            .iter()
            .flat_map(|report| {
                report
                    .diagnostics()
                    .into_iter()
                    .map(|diagnostic| diagnostic_json(report.format, &diagnostic))
            })
            .collect::<Vec<_>>();
        let structures = reports.iter().map(|report| {
            let fields = report
                .fields
                .iter()
                .map(|(name, value)| (name.to_string(), JsonValue::string(value)));
            JsonValue::object([
                ("format", JsonValue::string(report.format)),
                ("fields", JsonValue::object(fields)),
            ])
        });
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("structure")),
                ("file", JsonValue::string(path.display().to_string())),
                ("recognized", JsonValue::Bool(!reports.is_empty())),
                ("structures", JsonValue::array(structures)),
                ("diagnostic_count", JsonValue::U64(diagnostics.len() as u64)),
                ("diagnostics", JsonValue::array(diagnostics)),
                ("fully_validated", JsonValue::Bool(false)),
            ])
            .to_json()
        );
        return Ok(());
    }

    println!("HexForge - File Structure Detection");
    println!("File: {}", path.display());
    if reports.is_empty() {
        println!("No supported structure was recognized.");
        println!("Try 'hexforge signatures' for the built-in magic-byte checks.");
        return Ok(());
    }

    for report in &reports {
        println!();
        println!("{}", report.format);
        for (name, value) in &report.fields {
            println!("  {name}: {value}");
        }
        for diagnostic in report.diagnostics() {
            println!(
                "  {} [{}]: {}",
                severity_label(diagnostic.severity).to_ascii_uppercase(),
                diagnostic.code,
                diagnostic.message
            );
        }
    }
    println!();
    println!(
        "Structure detection is partial. It does not fully validate file integrity or safety."
    );
    Ok(())
}
