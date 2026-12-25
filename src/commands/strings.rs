use crate::cli::StringEncoding;
use crate::io_utils::{open_read, read_retry};
use crate::output::JsonValue;
use std::error::Error;
use std::io::{self, Read};
use std::path::Path;

const READ_BUFFER_SIZE: usize = 64 * 1024;
const MAX_STRING_BYTES: usize = 16 * 1024 * 1024;
const MAX_RETAINED_STRINGS: usize = 100_000;
const MAX_TOTAL_RETAINED_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug)]
struct ExtractedString {
    offset: u64,
    encoding: &'static str,
    value: String,
    truncated: bool,
}

struct Extraction {
    entries: Vec<ExtractedString>,
    total_found: u64,
    retained_bytes: usize,
}

#[derive(Clone, Copy)]
struct RetentionLimits {
    min_length: usize,
    max_strings: usize,
    max_total_retained_bytes: usize,
}

pub fn run(
    path: &Path,
    encoding: StringEncoding,
    min_length: usize,
    max_strings: usize,
    max_string_bytes: usize,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    if min_length == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "minimum string length must be greater than zero",
        )
        .into());
    }
    if max_strings > MAX_RETAINED_STRINGS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("maximum strings cannot exceed {MAX_RETAINED_STRINGS}"),
        )
        .into());
    }
    if max_string_bytes == 0 || max_string_bytes > MAX_STRING_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("maximum string bytes must be between 1 and {MAX_STRING_BYTES}"),
        )
        .into());
    }

    let scan_count = if matches!(encoding, StringEncoding::All) {
        3
    } else {
        1
    };
    let per_scan_budget = MAX_TOTAL_RETAINED_BYTES / scan_count;
    let mut extractions = Vec::with_capacity(scan_count);
    match encoding {
        StringEncoding::Ascii => extractions.push(extract_ascii(
            open_read(path)?,
            min_length,
            max_strings,
            max_string_bytes,
            per_scan_budget,
        )?),
        StringEncoding::Utf16Le => extractions.push(extract_utf16(
            open_read(path)?,
            true,
            min_length,
            max_strings,
            max_string_bytes,
            per_scan_budget,
        )?),
        StringEncoding::Utf16Be => extractions.push(extract_utf16(
            open_read(path)?,
            false,
            min_length,
            max_strings,
            max_string_bytes,
            per_scan_budget,
        )?),
        StringEncoding::All => {
            extractions.push(extract_ascii(
                open_read(path)?,
                min_length,
                max_strings,
                max_string_bytes,
                per_scan_budget,
            )?);
            extractions.push(extract_utf16(
                open_read(path)?,
                true,
                min_length,
                max_strings,
                max_string_bytes,
                per_scan_budget,
            )?);
            extractions.push(extract_utf16(
                open_read(path)?,
                false,
                min_length,
                max_strings,
                max_string_bytes,
                per_scan_budget,
            )?);
        }
    }

    if json {
        let total_retained_bytes = extractions
            .iter()
            .map(|extraction| extraction.retained_bytes as u64)
            .sum();
        let scans = extractions.iter().map(|extraction| {
            let entries = extraction.entries.iter().map(|item| {
                JsonValue::object([
                    ("offset", JsonValue::U64(item.offset)),
                    ("encoding", JsonValue::string(item.encoding)),
                    ("value", JsonValue::string(item.value.clone())),
                    ("truncated", JsonValue::Bool(item.truncated)),
                ])
            });
            JsonValue::object([
                ("total_found", JsonValue::U64(extraction.total_found)),
                ("displayed", JsonValue::U64(extraction.entries.len() as u64)),
                (
                    "retained_bytes",
                    JsonValue::U64(extraction.retained_bytes as u64),
                ),
                (
                    "retention_limited",
                    JsonValue::Bool(extraction.total_found > extraction.entries.len() as u64),
                ),
                ("strings", JsonValue::array(entries)),
            ])
        });
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("strings")),
                ("file", JsonValue::string(path.display().to_string())),
                ("minimum_characters", JsonValue::U64(min_length as u64)),
                (
                    "maximum_strings_per_scan",
                    JsonValue::U64(max_strings as u64)
                ),
                (
                    "maximum_string_bytes",
                    JsonValue::U64(max_string_bytes as u64)
                ),
                (
                    "maximum_total_retained_bytes",
                    JsonValue::U64(MAX_TOTAL_RETAINED_BYTES as u64),
                ),
                ("total_retained_bytes", JsonValue::U64(total_retained_bytes)),
                ("scans", JsonValue::array(scans)),
            ])
            .to_json()
        );
        return Ok(());
    }

    println!("HexForge - String Extraction");
    println!("File: {}", path.display());
    println!("Minimum decoded characters: {min_length}");
    println!("Maximum retained bytes per string: {max_string_bytes}");
    println!("Maximum retained string data: {MAX_TOTAL_RETAINED_BYTES} bytes");
    for extraction in &extractions {
        println!();
        for item in &extraction.entries {
            println!(
                "0x{:08X}  [{}]  {}{}",
                item.offset,
                item.encoding,
                item.value,
                if item.truncated { " [truncated]" } else { "" }
            );
        }
        println!(
            "{} strings found; displayed {}.",
            extraction.total_found,
            extraction.entries.len()
        );
        if extraction.total_found > extraction.entries.len() as u64 {
            println!("Some strings were omitted by the output or memory-retention limits.");
        }
    }
    println!(
        "UTF-16 scans are aligned to the beginning of the file; odd trailing bytes are ignored."
    );
    Ok(())
}

fn extract_ascii<R: Read>(
    mut reader: R,
    min_length: usize,
    max_strings: usize,
    max_string_bytes: usize,
    max_total_retained_bytes: usize,
) -> io::Result<Extraction> {
    let mut result = Extraction {
        entries: Vec::new(),
        total_found: 0,
        retained_bytes: 0,
    };
    let mut buffer = [0_u8; READ_BUFFER_SIZE];
    let mut offset = 0_u64;
    let mut start = 0_u64;
    let mut current = Vec::new();
    let mut truncated = false;

    loop {
        let count = read_retry(&mut reader, &mut buffer)?;
        if count == 0 {
            break;
        }
        for byte in &buffer[..count] {
            if (0x20..=0x7E).contains(byte) {
                if current.is_empty() {
                    start = offset;
                }
                if current.len() < max_string_bytes {
                    current.push(*byte);
                } else {
                    truncated = true;
                }
            } else {
                flush_ascii(
                    &mut result,
                    &mut current,
                    start,
                    min_length,
                    max_strings,
                    truncated,
                    max_total_retained_bytes,
                );
                truncated = false;
            }
            offset = offset.saturating_add(1);
        }
    }
    flush_ascii(
        &mut result,
        &mut current,
        start,
        min_length,
        max_strings,
        truncated,
        max_total_retained_bytes,
    );
    Ok(result)
}

fn flush_ascii(
    result: &mut Extraction,
    current: &mut Vec<u8>,
    start: u64,
    min_length: usize,
    max_strings: usize,
    truncated: bool,
    max_total_retained_bytes: usize,
) {
    if current.len() >= min_length {
        result.total_found = result.total_found.saturating_add(1);
        let value = String::from_utf8_lossy(current).into_owned();
        if result.entries.len() < max_strings
            && result.retained_bytes.saturating_add(value.len()) <= max_total_retained_bytes
        {
            result.retained_bytes += value.len();
            result.entries.push(ExtractedString {
                offset: start,
                encoding: "ASCII",
                value,
                truncated,
            });
        }
    }
    current.clear();
}

fn extract_utf16<R: Read>(
    mut reader: R,
    little_endian: bool,
    min_length: usize,
    max_strings: usize,
    max_string_bytes: usize,
    max_total_retained_bytes: usize,
) -> io::Result<Extraction> {
    let encoding = if little_endian {
        "UTF-16LE"
    } else {
        "UTF-16BE"
    };
    let mut result = Extraction {
        entries: Vec::new(),
        total_found: 0,
        retained_bytes: 0,
    };
    let mut buffer = [0_u8; READ_BUFFER_SIZE];
    let mut offset = 0_u64;
    let mut pending: Option<(u8, u64)> = None;
    let mut start = 0_u64;
    let mut current: Vec<u16> = Vec::new();
    let mut retained_bytes = 0_usize;
    let mut truncated = false;

    loop {
        let count = read_retry(&mut reader, &mut buffer)?;
        if count == 0 {
            break;
        }
        for byte in &buffer[..count] {
            if let Some((first, first_offset)) = pending.take() {
                let unit = if little_endian {
                    u16::from_le_bytes([first, *byte])
                } else {
                    u16::from_be_bytes([first, *byte])
                };
                let is_control = unit == 0
                    || char::from_u32(u32::from(unit))
                        .is_some_and(|character| character.is_control());
                if !is_control {
                    if current.is_empty() {
                        start = first_offset;
                    }
                    if retained_bytes.saturating_add(2) <= max_string_bytes {
                        current.push(unit);
                        retained_bytes += 2;
                    } else {
                        truncated = true;
                    }
                } else {
                    flush_utf16(
                        &mut result,
                        &mut current,
                        start,
                        encoding,
                        truncated,
                        RetentionLimits {
                            min_length,
                            max_strings,
                            max_total_retained_bytes,
                        },
                    );
                    retained_bytes = 0;
                    truncated = false;
                }
            } else {
                pending = Some((*byte, offset));
            }
            offset = offset.saturating_add(1);
        }
    }

    flush_utf16(
        &mut result,
        &mut current,
        start,
        encoding,
        truncated,
        RetentionLimits {
            min_length,
            max_strings,
            max_total_retained_bytes,
        },
    );
    Ok(result)
}

fn flush_utf16(
    result: &mut Extraction,
    current: &mut Vec<u16>,
    start: u64,
    encoding: &'static str,
    truncated: bool,
    limits: RetentionLimits,
) {
    if !current.is_empty() {
        let value = String::from_utf16_lossy(current);
        if value.chars().count() >= limits.min_length {
            result.total_found = result.total_found.saturating_add(1);
            if result.entries.len() < limits.max_strings
                && result.retained_bytes.saturating_add(value.len())
                    <= limits.max_total_retained_bytes
            {
                result.retained_bytes += value.len();
                result.entries.push(ExtractedString {
                    offset: start,
                    encoding,
                    value,
                    truncated,
                });
            }
        }
        current.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::{extract_ascii, extract_utf16, MAX_TOTAL_RETAINED_BYTES};

    #[test]
    fn extracts_ascii_and_utf16_strings() {
        let ascii = extract_ascii(
            &b"\x01\x02hello\0world"[..],
            4,
            10,
            128,
            MAX_TOTAL_RETAINED_BYTES,
        )
        .unwrap();
        assert_eq!(ascii.entries.len(), 2);
        assert_eq!(ascii.entries[0].offset, 2);

        let utf16 = [b'h', 0, b'i', 0, 0, 0];
        let found = extract_utf16(&utf16[..], true, 2, 10, 128, MAX_TOTAL_RETAINED_BYTES).unwrap();
        assert_eq!(found.entries[0].value, "hi");
    }

    #[test]
    fn caps_retained_string_output_bytes() {
        let data = b"first\0second\0third";
        let result = extract_ascii(data.as_slice(), 1, 10, 128, 7).unwrap();
        assert!(result.retained_bytes <= 7);
        assert_eq!(result.total_found, 3);
        assert!(result.entries.len() < result.total_found as usize);
    }

    #[test]
    fn extracts_utf16_strings_after_a_read_buffer_boundary() {
        let mut data = vec![0_u8; super::READ_BUFFER_SIZE];
        for unit in "ABCD".encode_utf16() {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        data.extend_from_slice(&[0, 0]);

        let found =
            super::extract_utf16(&data[..], true, 4, 10, 128, super::MAX_TOTAL_RETAINED_BYTES)
                .unwrap();

        assert_eq!(found.entries[0].value, "ABCD");
        assert_eq!(found.entries[0].offset, super::READ_BUFFER_SIZE as u64);
    }

    struct OneByteReader<'a> {
        bytes: &'a [u8],
        offset: usize,
    }

    impl std::io::Read for OneByteReader<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.offset >= self.bytes.len() || buffer.is_empty() {
                return Ok(0);
            }
            buffer[0] = self.bytes[self.offset];
            self.offset += 1;
            Ok(1)
        }
    }

    #[test]
    fn preserves_utf16_pairs_across_short_reads() {
        let data = [b'a', 0, b'b', 0, 0, 0];
        let reader = OneByteReader {
            bytes: &data,
            offset: 0,
        };
        let found = extract_utf16(reader, true, 2, 10, 128, MAX_TOTAL_RETAINED_BYTES).unwrap();
        assert_eq!(found.entries[0].value, "ab");
    }
}
