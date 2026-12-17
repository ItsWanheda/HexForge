use crate::formats;
use std::error::Error;
use std::path::Path;

pub fn run(path: &Path) -> Result<(), Box<dyn Error>> {
    let reports = formats::inspect(path)?;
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
