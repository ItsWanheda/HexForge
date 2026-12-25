use crate::formats;
use crate::output::JsonValue;
use std::error::Error;
use std::path::Path;

pub fn run(path: &Path, json: bool) -> Result<(), Box<dyn Error>> {
    let reports = formats::inspect(path)?;

    if json {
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

    for report in reports {
        println!();
        println!("{}", report.format);
        for (name, value) in report.fields {
            println!("  {name}: {value}");
        }
    }
    println!();
    println!(
        "Structure detection is partial. It does not fully validate file integrity or safety."
    );
    Ok(())
}
