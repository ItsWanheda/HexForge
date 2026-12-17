use std::collections::{hash_map::Entry, HashMap};
use std::error::Error;
use std::fs::File;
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
) -> Result<(), Box<dyn Error>> {
    if !(2..=64).contains(&pattern_length) {
        return Err("pattern length must be between 2 and 64 bytes".into());
    }
    if min_occurrences < 2 {
        return Err("minimum occurrences must be at least two".into());
    }

    let file = File::open(path)?;
    let (mut patterns, total_windows, truncated) = detect_repeats(file, pattern_length)?;
    let mut repeated: Vec<_> = patterns
        .drain()
        .filter(|(_, occurrence)| occurrence.count >= min_occurrences)
        .collect();
    repeated.sort_by(|left, right| {
        right
            .1
            .count
            .cmp(&left.1.count)
            .then_with(|| left.0.cmp(&right.0))
    });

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
    if truncated {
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
        let count = reader.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        let base_offset = consumed - carry.len() as u64;
        let mut window = Vec::with_capacity(carry.len() + count);
        window.extend_from_slice(&carry);
        window.extend_from_slice(&chunk[..count]);

        if window.len() >= pattern_length {
            for (index, bytes) in window.windows(pattern_length).enumerate() {
                total_windows += 1;
                let offset = base_offset + index as u64;
                let tracking_limit_reached = patterns.len() >= MAX_TRACKED_PATTERNS;
                match patterns.entry(bytes.to_vec()) {
                    Entry::Occupied(mut entry) => {
                        let occurrence = entry.get_mut();
                        occurrence.count = occurrence.count.saturating_add(1);
                        if occurrence.offsets.len() < MAX_RETAINED_OFFSETS {
                            occurrence.offsets.push(offset);
                        }
                    }
                    Entry::Vacant(entry) if !tracking_limit_reached => {
                        entry.insert(PatternOccurrence {
                            count: 1,
                            offsets: vec![offset],
                        });
                    }
                    Entry::Vacant(_) => truncated = true,
                }
            }
        }

        consumed += count as u64;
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
}
