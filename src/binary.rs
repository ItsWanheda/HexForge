use crate::io_utils::read_retry;
use std::io::{self, Read};

const MAX_PATTERN_BYTES: usize = 1024 * 1024;
const MAX_RETAINED_MATCHES: usize = 1_000_000;
const CHUNK_SIZE: usize = 64 * 1024;

#[derive(Debug)]
pub struct SearchResults {
    pub total_matches: u64,
    pub displayed_offsets: Vec<u64>,
}

pub fn parse_hex_pattern(input: &str) -> Result<Vec<u8>, String> {
    let compact: String = input
        .chars()
        .filter(|character| {
            !character.is_ascii_whitespace()
                && *character != ':'
                && *character != '-'
                && *character != '_'
        })
        .collect();

    let compact = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
        .unwrap_or(&compact);

    if compact.is_empty() {
        return Err("hexadecimal pattern cannot be empty".to_string());
    }
    if !compact.len().is_multiple_of(2) {
        return Err("hexadecimal patterns must contain complete bytes".to_string());
    }
    if compact.len() / 2 > MAX_PATTERN_BYTES {
        return Err(format!(
            "pattern exceeds the {MAX_PATTERN_BYTES}-byte limit"
        ));
    }

    let mut bytes = Vec::with_capacity(compact.len() / 2);
    for pair in compact.as_bytes().chunks_exact(2) {
        let pair = std::str::from_utf8(pair)
            .map_err(|_| "hexadecimal pattern is not valid ASCII".to_string())?;
        let byte = u8::from_str_radix(pair, 16)
            .map_err(|_| format!("invalid hexadecimal byte: {pair}"))?;
        bytes.push(byte);
    }

    Ok(bytes)
}

pub fn parse_binary_pattern(input: &str) -> Result<Vec<u8>, String> {
    let compact: String = input
        .chars()
        .filter(|character| !character.is_ascii_whitespace() && *character != '_')
        .collect();

    let compact = compact
        .strip_prefix("0b")
        .or_else(|| compact.strip_prefix("0B"))
        .unwrap_or(&compact);

    if compact.is_empty() {
        return Err("binary pattern cannot be empty".to_string());
    }
    if !compact.len().is_multiple_of(8) {
        return Err("binary patterns must contain complete 8-bit bytes".to_string());
    }
    if compact.len() / 8 > MAX_PATTERN_BYTES {
        return Err(format!(
            "pattern exceeds the {MAX_PATTERN_BYTES}-byte limit"
        ));
    }

    let mut bytes = Vec::with_capacity(compact.len() / 8);
    for octet in compact.as_bytes().chunks_exact(8) {
        let mut value = 0_u8;
        for bit in octet {
            value <<= 1;
            match bit {
                b'0' => {}
                b'1' => value |= 1,
                _ => return Err("binary patterns may contain only 0 and 1".to_string()),
            }
        }
        bytes.push(value);
    }

    Ok(bytes)
}

/// Search a reader without loading the complete file into memory.
/// Matches may overlap; only the first requested number of offsets are retained.
pub fn search_bytes<R: Read>(
    mut reader: R,
    pattern: &[u8],
    max_matches: usize,
) -> io::Result<SearchResults> {
    if pattern.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "search pattern cannot be empty",
        ));
    }
    if pattern.len() > MAX_PATTERN_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "search pattern exceeds the 1 MiB limit",
        ));
    }
    if max_matches > MAX_RETAINED_MATCHES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "maximum retained search offsets cannot exceed 1,000,000",
        ));
    }

    let overlap = pattern.len().saturating_sub(1);
    let mut carry = Vec::with_capacity(overlap);
    let mut chunk = vec![0_u8; CHUNK_SIZE];
    let mut consumed = 0_u64;
    let mut results = SearchResults {
        total_matches: 0,
        displayed_offsets: Vec::new(),
    };

    loop {
        let count = read_retry(&mut reader, &mut chunk)?;
        if count == 0 {
            break;
        }

        let base_offset = consumed - carry.len() as u64;
        let mut window = Vec::with_capacity(carry.len() + count);
        window.extend_from_slice(&carry);
        window.extend_from_slice(&chunk[..count]);

        if window.len() >= pattern.len() {
            for (index, candidate) in window.windows(pattern.len()).enumerate() {
                if candidate == pattern {
                    results.total_matches = results.total_matches.saturating_add(1);
                    if results.displayed_offsets.len() < max_matches {
                        results.displayed_offsets.push(base_offset + index as u64);
                    }
                }
            }
        }

        consumed = consumed.saturating_add(count as u64);
        let keep = overlap.min(window.len());
        carry.clear();
        if keep > 0 {
            carry.extend_from_slice(&window[window.len() - keep..]);
        }
    }

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::{parse_binary_pattern, parse_hex_pattern, search_bytes};

    #[test]
    fn parses_spaced_and_compact_hex_patterns() {
        assert_eq!(parse_hex_pattern("48 8B FF").unwrap(), [0x48, 0x8B, 0xFF]);
        assert_eq!(parse_hex_pattern("488bff").unwrap(), [0x48, 0x8B, 0xFF]);
    }

    #[test]
    fn parses_binary_bytes() {
        assert_eq!(
            parse_binary_pattern("01001000 11111111").unwrap(),
            [0x48, 0xFF]
        );
    }

    #[test]
    fn rejects_incomplete_or_invalid_patterns() {
        assert!(parse_hex_pattern("ABC").is_err());
        assert!(parse_hex_pattern("GG").is_err());
        assert!(parse_binary_pattern("101").is_err());
        assert!(parse_binary_pattern("0000000X").is_err());
    }

    #[test]
    fn finds_overlapping_matches_and_tracks_offsets() {
        let result = search_bytes(&b"AAAA"[..], b"AA", 10).unwrap();
        assert_eq!(result.total_matches, 3);
        assert_eq!(result.displayed_offsets, [0, 1, 2]);
    }

    #[test]
    fn rejects_unbounded_retained_offset_requests() {
        let error = search_bytes(&b"data"[..], b"a", usize::MAX).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn finds_patterns_across_chunk_boundaries() {
        let mut data = vec![0x41; 64 * 1024 - 1];
        data.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let result = search_bytes(&data[..], &[0xDE, 0xAD, 0xBE, 0xEF], 10).unwrap();
        assert_eq!(result.displayed_offsets, [64 * 1024 - 1]);
    }
}
