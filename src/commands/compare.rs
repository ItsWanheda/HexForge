use std::error::Error;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

const CHUNK_SIZE: usize = 64 * 1024;

#[derive(Debug)]
struct Difference {
    offset: u64,
    original: Option<u8>,
    modified: Option<u8>,
}

pub fn run(
    original_path: &Path,
    modified_path: &Path,
    max_diffs: usize,
) -> Result<(), Box<dyn Error>> {
    let mut original = File::open(original_path)?;
    let mut modified = File::open(modified_path)?;
    let original_size = original.metadata()?.len();
    let modified_size = modified.metadata()?.len();

    let mut original_buffer = vec![0_u8; CHUNK_SIZE];
    let mut modified_buffer = vec![0_u8; CHUNK_SIZE];
    let mut offset = 0_u64;
    let mut total_differences = 0_u64;
    let mut displayed = Vec::new();

    loop {
        let original_count = read_chunk(&mut original, &mut original_buffer)?;
        let modified_count = read_chunk(&mut modified, &mut modified_buffer)?;

        if original_count == 0 && modified_count == 0 {
            break;
        }

        let count = original_count.max(modified_count);
        for index in 0..count {
            let left = if index < original_count {
                Some(original_buffer[index])
            } else {
                None
            };
            let right = if index < modified_count {
                Some(modified_buffer[index])
            } else {
                None
            };

            if left != right {
                total_differences += 1;
                if displayed.len() < max_diffs {
                    displayed.push(Difference {
                        offset: offset + index as u64,
                        original: left,
                        modified: right,
                    });
                }
            }
        }

        offset += count as u64;
    }

    println!("HexForge - File Comparison");
    println!("Original: {}", original_path.display());
    println!("Modified: {}", modified_path.display());
    println!("Original size: {original_size} bytes");
    println!("Modified size: {modified_size} bytes");
    println!("Different byte positions: {total_differences}");
    println!();

    if total_differences == 0 {
        println!("Files are identical.");
        return Ok(());
    }

    println!("OFFSET       ORIGINAL    MODIFIED");
    println!("----------------------------------");
    for difference in &displayed {
        println!(
            "0x{:08X}   {:>8}    {:>8}",
            difference.offset,
            format_byte(difference.original),
            format_byte(difference.modified)
        );
    }

    if total_differences > displayed.len() as u64 {
        println!(
            "Displayed {} of {} differences (use --max-diffs to show more).",
            displayed.len(),
            total_differences
        );
    }

    Ok(())
}

fn read_chunk<R: Read>(reader: &mut R, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        let count = reader.read(&mut buffer[filled..])?;
        if count == 0 {
            break;
        }
        filled += count;
    }
    Ok(filled)
}

fn format_byte(value: Option<u8>) -> String {
    value.map_or_else(|| "<EOF>".to_string(), |byte| format!("0x{byte:02X}"))
}
