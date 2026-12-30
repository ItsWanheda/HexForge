use crate::binary::{parse_binary_pattern, parse_hex_pattern, search_bytes};
use crate::cli::SearchArgs;
use crate::io_utils::open_read;
use crate::output::JsonValue;
use std::error::Error;
use std::io;

const MAX_RETAINED_MATCHES: usize = 1_000_000;
const MAX_PATTERN_BYTES: usize = 1024 * 1024;

pub fn run(args: SearchArgs, json: bool) -> Result<(), Box<dyn Error>> {
    let SearchArgs {
        file: path,
        hex,
        ascii,
        binary,
        max_matches,
    } = args;

    if max_matches > MAX_RETAINED_MATCHES {
        return Err(invalid_input(format!(
            "--max-matches cannot exceed {MAX_RETAINED_MATCHES}"
        ))
        .into());
    }

    let supplied_patterns = [hex.is_some(), ascii.is_some(), binary.is_some()]
        .into_iter()
        .filter(|present| *present)
        .count();
    if supplied_patterns != 1 {
        return Err(invalid_input("provide exactly one of --hex, --ascii, or --binary").into());
    }

    let (label, pattern) = if let Some(value) = hex {
        (
            "hexadecimal",
            parse_hex_pattern(&value).map_err(invalid_input)?,
        )
    } else if let Some(value) = ascii {
        if value.is_empty() {
            return Err(invalid_input("ASCII search pattern cannot be empty").into());
        }
        if value.len() > MAX_PATTERN_BYTES {
            return Err(invalid_input(format!(
                "pattern exceeds the {MAX_PATTERN_BYTES}-byte limit"
            ))
            .into());
        }
        ("ASCII", value.into_bytes())
    } else if let Some(value) = binary {
        (
            "binary",
            parse_binary_pattern(&value).map_err(invalid_input)?,
        )
    } else {
        return Err(invalid_input("provide exactly one of --hex, --ascii, or --binary").into());
    };

    let file = open_read(&path)?;
    let results = search_bytes(file, &pattern, max_matches)?;

    if json {
        let offsets = results
            .displayed_offsets
            .iter()
            .copied()
            .map(JsonValue::U64);
        let pattern_hex = pattern
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join("");
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("search")),
                ("file", JsonValue::string(path.display().to_string())),
                ("pattern_encoding", JsonValue::string(label)),
                ("pattern_hex", JsonValue::string(pattern_hex)),
                ("pattern_bytes", JsonValue::U64(pattern.len() as u64)),
                ("total_matches", JsonValue::U64(results.total_matches)),
                ("offsets", JsonValue::array(offsets)),
                (
                    "truncated",
                    JsonValue::Bool(results.total_matches > results.displayed_offsets.len() as u64),
                ),
            ])
            .to_json()
        );
        return Ok(());
    }

    println!("HexForge - Search");
    println!("File:    {}", path.display());
    println!("Pattern: {label} ({} bytes)", pattern.len());
    println!("Matches: {}", results.total_matches);

    for offset in &results.displayed_offsets {
        println!("0x{offset:08X} ({offset})");
    }

    if results.total_matches == 0 {
        println!("No matches found.");
    } else if results.total_matches > results.displayed_offsets.len() as u64 {
        println!(
            "Displayed {} of {} matches (use --max-matches to show more).",
            results.displayed_offsets.len(),
            results.total_matches
        );
    }

    Ok(())
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}
