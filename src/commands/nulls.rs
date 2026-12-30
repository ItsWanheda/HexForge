use crate::io_utils::{open_read, read_retry};
use crate::output::JsonValue;
use std::error::Error;
use std::path::Path;

const BUFFER_SIZE: usize = 64 * 1024;
const MAX_RETAINED_REGIONS: usize = 1_000_000;

#[derive(Debug)]
struct NullRegion {
    start: u64,
    length: u64,
}

pub fn run(
    path: &Path,
    min_run: u64,
    max_regions: usize,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    if min_run == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "minimum null-run length must be greater than zero",
        )
        .into());
    }
    if max_regions > MAX_RETAINED_REGIONS {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("maximum regions cannot exceed {MAX_RETAINED_REGIONS}"),
        )
        .into());
    }

    let mut file = open_read(path)?;
    let mut buffer = [0_u8; BUFFER_SIZE];
    let mut offset = 0_u64;
    let mut zero_bytes = 0_u64;
    let mut run_start = None;
    let mut run_length = 0_u64;
    let mut total_regions = 0_u64;
    let mut regions = Vec::new();

    loop {
        let count = read_retry(&mut file, &mut buffer)?;
        if count == 0 {
            break;
        }
        for byte in &buffer[..count] {
            if *byte == 0 {
                zero_bytes = zero_bytes.saturating_add(1);
                if run_start.is_none() {
                    run_start = Some(offset);
                }
                run_length = run_length.saturating_add(1);
            } else {
                record_region(
                    &mut regions,
                    &mut total_regions,
                    run_start,
                    run_length,
                    min_run,
                    max_regions,
                );
                run_start = None;
                run_length = 0;
            }
            offset = offset.saturating_add(1);
        }
    }
    record_region(
        &mut regions,
        &mut total_regions,
        run_start,
        run_length,
        min_run,
        max_regions,
    );

    if json {
        let entries = regions.iter().map(|region| {
            JsonValue::object([
                ("start_offset", JsonValue::U64(region.start)),
                ("length_bytes", JsonValue::U64(region.length)),
                (
                    "end_offset_inclusive",
                    JsonValue::U64(region.start.saturating_add(region.length.saturating_sub(1))),
                ),
            ])
        });
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("nulls")),
                ("file", JsonValue::string(path.display().to_string())),
                ("size_bytes", JsonValue::U64(offset)),
                ("zero_bytes", JsonValue::U64(zero_bytes)),
                ("minimum_run_bytes", JsonValue::U64(min_run)),
                ("total_regions", JsonValue::U64(total_regions)),
                ("regions", JsonValue::array(entries)),
                (
                    "truncated",
                    JsonValue::Bool(total_regions > regions.len() as u64)
                ),
            ])
            .to_json()
        );
        return Ok(());
    }

    println!("HexForge - Null Byte Analysis");
    println!("File: {}", path.display());
    println!("Size: {offset} bytes");
    println!("Zero bytes: {zero_bytes}");
    println!("Zero-byte regions (minimum length {min_run}): {total_regions}");
    for region in &regions {
        println!("0x{:08X}  length: {}", region.start, region.length);
    }
    if total_regions > regions.len() as u64 {
        println!("Displayed {} of {total_regions} regions.", regions.len());
    }
    Ok(())
}

fn record_region(
    regions: &mut Vec<NullRegion>,
    total_regions: &mut u64,
    start: Option<u64>,
    length: u64,
    min_run: u64,
    max_regions: usize,
) {
    if let Some(start) = start {
        if length >= min_run {
            *total_regions = (*total_regions).saturating_add(1);
            if regions.len() < max_regions {
                regions.push(NullRegion { start, length });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::record_region;

    #[test]
    fn records_only_regions_meeting_minimum_length() {
        let mut regions = Vec::new();
        let mut total = 0;
        record_region(&mut regions, &mut total, Some(4), 3, 2, 10);
        record_region(&mut regions, &mut total, Some(9), 1, 2, 10);
        assert_eq!(total, 1);
        assert_eq!(regions[0].start, 4);
    }

    #[test]
    fn honors_zero_retention_limit_without_losing_total_count() {
        let mut regions = Vec::new();
        let mut total = 0;
        record_region(&mut regions, &mut total, Some(2), 5, 1, 0);
        assert_eq!(total, 1);
        assert!(regions.is_empty());
    }
}
