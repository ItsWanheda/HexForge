use super::analysis::analyze_file;
use crate::output::JsonValue;
use std::error::Error;
use std::path::Path;

pub fn run(path: &Path, width: usize, all_values: bool, json: bool) -> Result<(), Box<dyn Error>> {
    if !(1..=120).contains(&width) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "histogram width must be between 1 and 120",
        )
        .into());
    }

    let report = analyze_file(path)?;
    let maximum = report
        .statistics
        .frequencies
        .iter()
        .map(|item| item.count)
        .max()
        .unwrap_or(0);

    if json {
        let frequencies = report
            .statistics
            .frequencies
            .iter()
            .filter(|item| all_values || item.count > 0)
            .map(|item| {
                let bar_length = if maximum == 0 {
                    0
                } else {
                    ((item.count as f64 / maximum as f64) * width as f64).round() as u64
                };
                JsonValue::object([
                    ("byte", JsonValue::U64(u64::from(item.value))),
                    ("hex", JsonValue::string(format!("0x{:02X}", item.value))),
                    ("count", JsonValue::U64(item.count)),
                    ("percentage", JsonValue::F64(item.percentage)),
                    ("bar_columns", JsonValue::U64(bar_length)),
                ])
            });
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("histogram")),
                ("file", JsonValue::string(report.file)),
                ("size_bytes", JsonValue::U64(report.size_bytes)),
                ("maximum_bar_width", JsonValue::U64(width as u64)),
                ("frequencies", JsonValue::array(frequencies)),
            ])
            .to_json()
        );
        return Ok(());
    }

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
