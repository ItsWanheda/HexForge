use super::analysis::analyze_file;
use std::error::Error;
use std::path::Path;

pub fn run(path: &Path, width: usize, all_values: bool) -> Result<(), Box<dyn Error>> {
    if !(1..=120).contains(&width) {
        return Err("histogram width must be between 1 and 120".into());
    }

    let report = analyze_file(path)?;
    let maximum = report
        .statistics
        .frequencies
        .iter()
        .map(|item| item.count)
        .max()
        .unwrap_or(0);

    println!("HexForge - Binary Histogram");
    println!("File: {}", path.display());
    println!("Size: {} bytes", report.size_bytes);
    println!("Each block represents byte frequency; bars are scaled to {width} columns.");
    for item in &report.statistics.frequencies {
        if item.count == 0 && !all_values {
            continue;
        }
        let bar_length = if maximum == 0 {
            0
        } else {
            ((item.count as f64 / maximum as f64) * width as f64).round() as usize
        };
        println!(
            "0x{:02X} ({:3}) | {:>10} | {}",
            item.value,
            item.value,
            item.count,
            "#".repeat(bar_length)
        );
    }
    Ok(())
}
