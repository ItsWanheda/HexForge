use crate::binary::{parse_binary_pattern, parse_hex_pattern, search_bytes};
use crate::cli::SearchArgs;
use std::error::Error;
use std::fs::File;

pub fn run(args: SearchArgs) -> Result<(), Box<dyn Error>> {
    let SearchArgs {
        file: path,
        hex,
        ascii,
        binary,
        max_matches,
    } = args;

    let supplied_patterns = [hex.is_some(), ascii.is_some(), binary.is_some()]
        .into_iter()
        .filter(|present| *present)
        .count();
    if supplied_patterns != 1 {
        return Err("provide exactly one of --hex, --ascii, or --binary".into());
    }

    let (label, pattern) = if let Some(value) = hex {
        ("hexadecimal", parse_hex_pattern(&value)?)
    } else if let Some(value) = ascii {
        if value.is_empty() {
            return Err("ASCII search pattern cannot be empty".into());
        }
        ("ASCII", value.into_bytes())
    } else if let Some(value) = binary {
        ("binary", parse_binary_pattern(&value)?)
    } else {
        return Err("provide exactly one of --hex, --ascii, or --binary".into());
    };

    let file = File::open(&path)?;
    let results = search_bytes(file, &pattern, max_matches)?;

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
