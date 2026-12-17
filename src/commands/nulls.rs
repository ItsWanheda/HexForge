use std::error::Error;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const BUFFER_SIZE: usize = 64 * 1024;
const MAX_RETAINED_REGIONS: usize = 1_000_000;

#[derive(Debug)]
struct NullRegion {
    start: u64,
    length: u64,
}

pub fn run(path: &Path, min_run: u64, max_regions: usize) -> Result<(), Box<dyn Error>> {
    if min_run == 0 {
        return Err("minimum null-run length must be greater than zero".into());
    }
    if max_regions > MAX_RETAINED_REGIONS {
        return Err(format!("maximum regions cannot exceed {MAX_RETAINED_REGIONS}").into());
    }

    let mut file = File::open(path)?;
    let mut buffer = [0_u8; BUFFER_SIZE];
    let mut offset = 0_u64;
    let mut zero_bytes = 0_u64;
    let mut run_start = None;
    let mut run_length = 0_u64;
    let mut total_regions = 0_u64;
    let mut regions = Vec::new();

    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        for byte in &buffer[..count] {
            if *byte == 0 {
                zero_bytes += 1;
                if run_start.is_none() {
                    run_start = Some(offset);
                }
                run_length += 1;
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
            offset += 1;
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
            *total_regions += 1;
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
}
