use crate::cli::StringEncoding;
use std::error::Error;
use std::fs::File;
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

pub fn run(
    path: &Path,
    encoding: StringEncoding,
    min_length: usize,
    max_strings: usize,
    max_string_bytes: usize,
) -> Result<(), Box<dyn Error>> {
    if min_length == 0 {
        return Err("minimum string length must be greater than zero".into());
    }
    if max_strings > MAX_RETAINED_STRINGS {
        return Err(format!("maximum strings cannot exceed {MAX_RETAINED_STRINGS}").into());
    }
    if max_string_bytes == 0 || max_string_bytes > MAX_STRING_BYTES {
        return Err(
            format!("maximum string bytes must be between 1 and {MAX_STRING_BYTES}").into(),
        );
    }

    let mut extractions = Vec::new();
    match encoding {
        StringEncoding::Ascii => extractions.push(extract_ascii(
            File::open(path)?,
            min_length,
            max_strings,
            max_string_bytes,
        )?),
        StringEncoding::Utf16Le => extractions.push(extract_utf16(
            File::open(path)?,
            true,
            min_length,
            max_strings,
            max_string_bytes,
        )?),
        StringEncoding::Utf16Be => extractions.push(extract_utf16(
            File::open(path)?,
            false,
            min_length,
            max_strings,
            max_string_bytes,
        )?),
        StringEncoding::All => {
            extractions.push(extract_ascii(
                File::open(path)?,
                min_length,
                max_strings,
                max_string_bytes,
            )?);
            extractions.push(extract_utf16(
                File::open(path)?,
                true,
                min_length,
                max_strings,
                max_string_bytes,
            )?);
            extractions.push(extract_utf16(
                File::open(path)?,
                false,
                min_length,
                max_strings,
                max_string_bytes,
            )?);
        }
    }

    println!("HexForge - String Extraction");
    println!("File: {}", path.display());
    println!("Minimum decoded characters: {min_length}");
    println!("Maximum retained bytes per string: {max_string_bytes}");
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
        if extraction.retained_bytes >= MAX_TOTAL_RETAINED_BYTES {
            println!("The 64 MiB total retained-string output limit was reached.");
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
        let count = reader.read(&mut buffer)?;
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
                );
                truncated = false;
            }
            offset += 1;
        }
    }
    flush_ascii(
        &mut result,
        &mut current,
        start,
        min_length,
        max_strings,
        truncated,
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
) {
    if current.len() >= min_length {
        result.total_found += 1;
        let value = String::from_utf8_lossy(current).into_owned();
        if result.entries.len() < max_strings
            && result.retained_bytes.saturating_add(value.len()) <= MAX_TOTAL_RETAINED_BYTES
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
        let count = reader.read(&mut buffer)?;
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
                let is_control =
                    unit == 0 || char::from_u32(u32::from(unit)).is_some_and(char::is_control);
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
                        min_length,
                        max_strings,
                        truncated,
                    );
                    retained_bytes = 0;
                    truncated = false;
                }
            } else {
                pending = Some((*byte, offset));
            }
            offset += 1;
        }
    }

    flush_utf16(
        &mut result,
        &mut current,
        start,
        encoding,
        min_length,
        max_strings,
        truncated,
    );
    Ok(result)
}

fn flush_utf16(
    result: &mut Extraction,
    current: &mut Vec<u16>,
    start: u64,
    encoding: &'static str,
    min_length: usize,
    max_strings: usize,
    truncated: bool,
) {
    if !current.is_empty() {
        let value = String::from_utf16_lossy(current);
        if value.chars().count() >= min_length {
            result.total_found += 1;
            if result.entries.len() < max_strings
                && result.retained_bytes.saturating_add(value.len()) <= MAX_TOTAL_RETAINED_BYTES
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
    use super::{extract_ascii, extract_utf16};

    #[test]
    fn extracts_ascii_and_utf16_strings() {
        let ascii = extract_ascii(&b"\x01\x02hello\0world"[..], 4, 10, 128).unwrap();
        assert_eq!(ascii.entries.len(), 2);
        assert_eq!(ascii.entries[0].offset, 2);

        let utf16 = [b'h', 0, b'i', 0, 0, 0];
        let found = extract_utf16(&utf16[..], true, 2, 10, 128).unwrap();
        assert_eq!(found.entries[0].value, "hi");
    }
}
