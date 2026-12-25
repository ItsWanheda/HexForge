use crate::io_utils::{open_read, read_retry};
use crate::output::JsonValue;
use std::collections::HashMap;
use std::error::Error;
use std::io::{self, Read};
use std::path::Path;

const READ_BUFFER_SIZE: usize = 64 * 1024;
const MAX_TRACKED_PATTERNS: usize = 100_000;
const MAX_RETAINED_OFFSETS: usize = 4;

#[derive(Debug)]
struct PatternOccurrence {
    count: u64,
    offsets: Vec<u64>,
}

pub fn run(
    path: &Path,
    pattern_length: usize,
    min_occurrences: u64,
    max_patterns: usize,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    if !(2..=64).contains(&pattern_length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pattern length must be between 2 and 64 bytes",
        )
        .into());
    }
    if min_occurrences < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "minimum occurrences must be at least two",
        )
        .into());
    }
    if max_patterns > MAX_TRACKED_PATTERNS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("maximum patterns cannot exceed {MAX_TRACKED_PATTERNS}"),
        )
        .into());
    }

    let file = open_read(path)?;
    let (patterns, total_windows, tracking_truncated) = detect_repeats(file, pattern_length)?;
    let mut repeated: Vec<_> = patterns
        .into_iter()
        .filter(|(_, occurrence)| occurrence.count >= min_occurrences)
        .collect();
    repeated.sort_by(|left, right| {
        right
            .1
            .count
            .cmp(&left.1.count)
            .then_with(|| left.0.cmp(&right.0))
    });

    let displayed = repeated.iter().take(max_patterns);
    if json {
        let entries = displayed.map(|(pattern, occurrence)| {
            let offsets = occurrence.offsets.iter().copied().map(JsonValue::U64);
            JsonValue::object([
                (
                    "pattern_hex",
                    JsonValue::string(
                        pattern
                            .iter()
                            .map(|byte| format!("{byte:02X}"))
                            .collect::<Vec<_>>()
                            .join(" "),
                    ),
                ),
                ("occurrences", JsonValue::U64(occurrence.count)),
                ("example_offsets", JsonValue::array(offsets)),
            ])
        });
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("patterns")),
                ("file", JsonValue::string(path.display().to_string())),
                (
                    "pattern_length_bytes",
                    JsonValue::U64(pattern_length as u64)
                ),
                ("minimum_occurrences", JsonValue::U64(min_occurrences)),
                ("candidate_windows_scanned", JsonValue::U64(total_windows)),
                (
                    "repeated_patterns_found",
                    JsonValue::U64(repeated.len() as u64)
                ),
                ("patterns", JsonValue::array(entries)),
                ("tracking_truncated", JsonValue::Bool(tracking_truncated)),
                (
                    "display_truncated",
                    JsonValue::Bool(repeated.len() > max_patterns)
                ),
            ])
            .to_json()
        );
        return Ok(());
    }

    println!("HexForge - Repeating Byte Patterns");
    println!("File: {}", path.display());
    println!("Pattern length: {pattern_length} bytes");
    println!("Candidate windows scanned: {total_windows}");
    println!("Repeated patterns: {}", repeated.len());
    for (pattern, occurrence) in repeated.iter().take(max_patterns) {
        let hex = pattern
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        let offsets = occurrence
            .offsets
            .iter()
            .map(|offset| format!("0x{offset:X}"))
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "{hex}  occurrences: {}  offsets: {offsets}",
            occurrence.count
        );
    }
    if repeated.len() > max_patterns {
        println!(
            "Displayed {max_patterns} of {} repeated patterns.",
            repeated.len()
        );
    }
    if tracking_truncated {
        println!(
            "Warning: the {MAX_TRACKED_PATTERNS} unique-pattern tracking limit was reached; \
             additional previously unseen candidates were skipped."
        );
    }
    Ok(())
}

fn detect_repeats<R: Read>(
    mut reader: R,
    pattern_length: usize,
) -> io::Result<(HashMap<Vec<u8>, PatternOccurrence>, u64, bool)> {
    let mut patterns: HashMap<Vec<u8>, PatternOccurrence> = HashMap::new();
    let mut chunk = vec![0_u8; READ_BUFFER_SIZE];
    let mut carry = Vec::with_capacity(pattern_length - 1);
    let mut consumed = 0_u64;
    let mut total_windows = 0_u64;
    let mut truncated = false;

    loop {
        let count = read_retry(&mut reader, &mut chunk)?;
        if count == 0 {
            break;
        }
        let base_offset = consumed - carry.len() as u64;
        let mut window = Vec::with_capacity(carry.len() + count);
        window.extend_from_slice(&carry);
        window.extend_from_slice(&chunk[..count]);

        if window.len() >= pattern_length {
            for (index, bytes) in window.windows(pattern_length).enumerate() {
                total_windows = total_windows.saturating_add(1);
                let offset = base_offset.saturating_add(index as u64);
                if let Some(occurrence) = patterns.get_mut(bytes) {
                    occurrence.count = occurrence.count.saturating_add(1);
                    if occurrence.offsets.len() < MAX_RETAINED_OFFSETS {
                        occurrence.offsets.push(offset);
                    }
                } else if patterns.len() < MAX_TRACKED_PATTERNS {
                    patterns.insert(
                        bytes.to_vec(),
                        PatternOccurrence {
                            count: 1,
                            offsets: vec![offset],
                        },
                    );
                } else {
                    truncated = true;
                }
            }
        }

        consumed = consumed.saturating_add(count as u64);
        let keep = (pattern_length - 1).min(window.len());
        carry.clear();
        carry.extend_from_slice(&window[window.len() - keep..]);
    }

    Ok((patterns, total_windows, truncated))
}

#[cfg(test)]
mod tests {
    use super::detect_repeats;

    #[test]
    fn finds_repeated_sequences_across_buffer_boundaries() {
        let mut data = vec![0x41; 64 * 1024 - 2];
        data.extend_from_slice(b"DEADDEAD");
        let (found, _, _) = detect_repeats(&data[..], 4).unwrap();
        assert!(found
            .get(b"DEAD".as_slice())
            .is_some_and(|entry| entry.count >= 2));
    }

    #[test]
    fn counts_overlapping_fixed_length_windows() {
        let (found, windows, _) = detect_repeats(&b"AAAA"[..], 2).unwrap();
        assert_eq!(windows, 3);
        assert_eq!(found.get(b"AA".as_slice()).unwrap().count, 3);
    }
}
