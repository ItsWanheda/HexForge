use crate::io_utils::{open_read, read_up_to};
use crate::output::JsonValue;
use std::error::Error;
use std::path::Path;

const MAX_RETAINED_DIFFERENCES: usize = 1_000_000;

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
    json: bool,
    fail_on_diff: bool,
) -> Result<(), Box<dyn Error>> {
    if max_diffs > MAX_RETAINED_DIFFERENCES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("--max-diffs cannot exceed {MAX_RETAINED_DIFFERENCES}"),
        )
        .into());
    }

    let mut original = open_read(original_path)?;
    let mut modified = open_read(modified_path)?;
    let original_size = original.metadata()?.len();
    let modified_size = modified.metadata()?.len();

    let mut original_buffer = vec![0_u8; CHUNK_SIZE];
    let mut modified_buffer = vec![0_u8; CHUNK_SIZE];
    let mut offset = 0_u64;
    let mut total_differences = 0_u64;
    let mut displayed = Vec::new();

    loop {
        let original_count = read_up_to(&mut original, &mut original_buffer)?;
        let modified_count = read_up_to(&mut modified, &mut modified_buffer)?;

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
                total_differences = total_differences.saturating_add(1);
                if displayed.len() < max_diffs {
                    displayed.push(Difference {
                        offset: offset.saturating_add(index as u64),
                        original: left,
                        modified: right,
                    });
                }
            }
        }

        offset = offset.saturating_add(count as u64);
    }

    if json {
        let differences = displayed.iter().map(|difference| {
            JsonValue::object([
                ("offset", JsonValue::U64(difference.offset)),
                (
                    "original",
                    difference
                        .original
                        .map_or(JsonValue::Null, |value| JsonValue::U64(u64::from(value))),
                ),
                (
                    "modified",
                    difference
                        .modified
                        .map_or(JsonValue::Null, |value| JsonValue::U64(u64::from(value))),
                ),
            ])
        });
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("compare")),
                (
                    "original_file",
                    JsonValue::string(original_path.display().to_string()),
                ),
                (
                    "modified_file",
                    JsonValue::string(modified_path.display().to_string()),
                ),
                ("original_size_bytes", JsonValue::U64(original_size)),
                ("modified_size_bytes", JsonValue::U64(modified_size)),
                ("different_positions", JsonValue::U64(total_differences)),
                ("displayed_differences", JsonValue::array(differences)),
                (
                    "truncated",
                    JsonValue::Bool(total_differences > displayed.len() as u64),
                ),
            ])
            .to_json()
        );
        if fail_on_diff && total_differences > 0 {
            return Err(Box::new(super::CommandExitError::new(
                format!("{total_differences} differing byte positions found"),
                3,
            )));
        }
        return Ok(());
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

    if fail_on_diff && total_differences > 0 {
        return Err(Box::new(super::CommandExitError::new(
            format!("{total_differences} differing byte positions found"),
            3,
        )));
    }

    Ok(())
}

const CHUNK_SIZE: usize = 64 * 1024;

fn format_byte(value: Option<u8>) -> String {
    value.map_or_else(|| "null/EOF".to_string(), |byte| format!("0x{byte:02X}"))
}
