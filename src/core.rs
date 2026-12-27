use std::io::{self, Read};

pub const READ_CHUNK_SIZE: usize = 64 * 1024;

pub fn parse_hex_pattern(input: &str) -> Result<Vec<u8>, String> {
    let mut compact = input
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace() && !matches!(ch, ':' | '-' | '_'))
        .collect::<String>();

    if let Some(value) = compact.strip_prefix("0x").or_else(|| compact.strip_prefix("0X")) {
        compact = value.to_owned();
    }

    if compact.is_empty() {
        return Err("hexadecimal pattern cannot be empty".to_owned());
    }
    if compact.len() % 2 != 0 {
        return Err("hexadecimal pattern must contain complete byte pairs".to_owned());
    }

    let mut bytes = Vec::with_capacity(compact.len() / 2);
    for pair in compact.as_bytes().chunks_exact(2) {
        let pair = std::str::from_utf8(pair)
            .map_err(|_| "pattern is not valid ASCII hexadecimal text".to_owned())?;
        let byte = u8::from_str_radix(pair, 16)
            .map_err(|_| format!("invalid hexadecimal byte: {pair}"))?;
        bytes.push(byte);
    }
    Ok(bytes)
}

/// Search a reader without buffering the complete input. The KMP state is kept
/// across reads, so matches spanning chunk boundaries and overlapping matches
/// are both reported. Return false from the callback to stop early.
pub fn search_reader<R, F>(
    reader: &mut R,
    pattern: &[u8],
    start_offset: u64,
    limit: Option<u64>,
    ascii_case_insensitive: bool,
    mut on_match: F,
) -> io::Result<u64>
where
    R: Read + ?Sized,
    F: FnMut(u64) -> bool,
{
    if pattern.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "search pattern cannot be empty",
        ));
    }

    let normalized_pattern = if ascii_case_insensitive {
        pattern.iter().map(u8::to_ascii_lowercase).collect::<Vec<_>>()
    } else {
        pattern.to_vec()
    };

    let mut prefix = vec![0usize; normalized_pattern.len()];
    let mut matched = 0usize;
    for index in 1..normalized_pattern.len() {
        while matched > 0 && normalized_pattern[index] != normalized_pattern[matched] {
            matched = prefix[matched - 1];
        }
        if normalized_pattern[index] == normalized_pattern[matched] {
            matched += 1;
        }
        prefix[index] = matched;
    }

    let mut buffer = vec![0u8; READ_CHUNK_SIZE];
    let mut consumed = 0u64;
    let mut total_matches = 0u64;

    loop {
        let remaining = limit.map(|value| value.saturating_sub(consumed));
        if remaining == Some(0) {
            break;
        }
        let requested = remaining
            .map(|value| value.min(buffer.len() as u64) as usize)
            .unwrap_or(buffer.len());

        let count = match reader.read(&mut buffer[..requested]) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };

        for (index, byte) in buffer[..count].iter().copied().enumerate() {
            let byte = if ascii_case_insensitive {
                byte.to_ascii_lowercase()
            } else {
                byte
            };

            while matched > 0 && byte != normalized_pattern[matched] {
                matched = prefix[matched - 1];
            }
            if byte == normalized_pattern[matched] {
                matched += 1;
            }

            if matched == normalized_pattern.len() {
                let relative_end = consumed + index as u64 + 1;
                let absolute_offset = start_offset + relative_end - pattern.len() as u64;
                total_matches += 1;
                if !on_match(absolute_offset) {
                    return Ok(total_matches);
                }
                matched = prefix[matched - 1];
            }
        }

        consumed += count as u64;
    }

    Ok(total_matches)
}

pub fn identify_signature(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"\x7FELF") {
        "ELF executable or object"
    } else if bytes.starts_with(b"\x89PNG\r\n\x1A\n") {
        "PNG image"
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "JPEG image"
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        "GIF image"
    } else if bytes.starts_with(b"%PDF-") {
        "PDF document"
    } else if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        "ZIP archive"
    } else if bytes.starts_with(&[0x1F, 0x8B]) {
        "GZIP compressed data"
    } else if bytes.starts_with(b"7z\xBC\xAF\x27\x1C") {
        "7-Zip archive"
    } else if bytes.starts_with(b"Rar!\x1A\x07") {
        "RAR archive"
    } else if bytes.starts_with(b"SQLite format 3\0") {
        "SQLite database"
    } else if bytes.starts_with(b"\0asm") {
        "WebAssembly module"
    } else if bytes.starts_with(b"OggS") {
        "Ogg media container"
    } else if bytes.starts_with(b"fLaC") {
        "FLAC audio"
    } else if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        "WebP image"
    } else if bytes.starts_with(b"RIFF") {
        "RIFF container"
    } else if bytes.starts_with(b"MZ") {
        "DOS/Windows executable candidate (MZ signature)"
    } else if bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
        || bytes.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
        || bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || bytes.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
    {
        "Mach-O executable or object"
    } else {
        "Unknown signature"
    }
}

#[cfg(test)]
mod tests {
    use super::{identify_signature, parse_hex_pattern, search_reader};
    use std::io::Cursor;

    #[test]
    fn parses_hex_patterns_with_common_separators() {
        assert_eq!(parse_hex_pattern("DE AD:BE-EF").unwrap(), [0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(parse_hex_pattern("0xCAFE").unwrap(), [0xCA, 0xFE]);
        assert!(parse_hex_pattern("ABC").is_err());
        assert!(parse_hex_pattern("GG").is_err());
    }

    #[test]
    fn finds_overlapping_matches() {
        let mut input = Cursor::new(b"aaaa".to_vec());
        let mut offsets = Vec::new();
        let count = search_reader(&mut input, b"aa", 0, None, false, |offset| {
            offsets.push(offset);
            true
        })
        .unwrap();
        assert_eq!(count, 3);
        assert_eq!(offsets, [0, 1, 2]);
    }

    #[test]
    fn searches_across_read_boundaries_and_honors_limits() {
        let input = vec![b'x'; 65_535]
            .into_iter()
            .chain(b"ABCD".iter().copied())
            .collect::<Vec<_>>();
        let mut reader = Cursor::new(input);
        let mut offsets = Vec::new();
        let count = search_reader(&mut reader, b"ABCD", 10, Some(65_539), false, |offset| {
            offsets.push(offset);
            true
        })
        .unwrap();
        assert_eq!(count, 1);
        assert_eq!(offsets, [65_545]);
    }

    #[test]
    fn performs_ascii_case_insensitive_search() {
        let mut reader = Cursor::new(b"Password".to_vec());
        let mut found = Vec::new();
        search_reader(&mut reader, b"password", 0, None, true, |offset| {
            found.push(offset);
            true
        })
        .unwrap();
        assert_eq!(found, [0]);
    }

    #[test]
    fn identifies_common_file_signatures() {
        assert_eq!(identify_signature(b"\x7FELFmore"), "ELF executable or object");
        assert_eq!(identify_signature(b"%PDF-1.7"), "PDF document");
        assert_eq!(identify_signature(b"not a binary format"), "Unknown signature");
    }
}
