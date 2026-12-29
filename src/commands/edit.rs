use crate::output::JsonValue;
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

const MAX_EDIT_PAYLOAD: usize = 1024 * 1024;

#[derive(Debug)]
struct EditPlan {
    mode: &'static str,
    start_byte: u64,
    replacement: Vec<u8>,
    changed_bytes: usize,
    changed_bits: u64,
    payload_length: usize,
}

pub struct EditOptions<'a> {
    pub offset: Option<u64>,
    pub bytes: Option<&'a str>,
    pub bits: Option<&'a str>,
    pub bit_offset: Option<u64>,
    pub expected: Option<&'a str>,
    pub output_path: Option<&'a Path>,
    pub dry_run: bool,
    pub json: bool,
}

pub fn run(input_path: &Path, options: EditOptions<'_>) -> Result<(), Box<dyn Error>> {
    let EditOptions {
        offset,
        bytes,
        bits,
        bit_offset,
        expected,
        output_path,
        dry_run,
        json,
    } = options;
    if dry_run && output_path.is_some() {
        return Err(invalid("--dry-run cannot be combined with --output"));
    }
    if !dry_run && output_path.is_none() {
        return Err(invalid("provide --output or use --dry-run"));
    }
    if bytes.is_some() == bits.is_some() {
        return Err(invalid("provide exactly one of --bytes or --bits"));
    }
    if let Some(output) = output_path {
        if output.exists() {
            return Err(invalid(format!(
                "destination '{}' already exists; existing files are never overwritten",
                output.display()
            )));
        }
    }

    let mut input = File::open(input_path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot open input '{}': {error}", input_path.display()),
        )
    })?;
    let metadata = input.metadata()?;
    if !metadata.is_file() {
        return Err(invalid("input must be a regular file"));
    }
    let file_length = metadata.len();
    let plan = if let Some(hex) = bytes {
        if bit_offset.is_some() {
            return Err(invalid("--bit-offset is only valid with --bits"));
        }
        let replacement = parse_hex_bytes(hex)?;
        if replacement.is_empty() {
            return Err(invalid("--bytes must contain at least one byte"));
        }
        if replacement.len() > MAX_EDIT_PAYLOAD {
            return Err(invalid(format!(
                "edit payload exceeds the {}-byte limit",
                MAX_EDIT_PAYLOAD
            )));
        }
        let start = offset.unwrap_or(0);
        let end = start
            .checked_add(replacement.len() as u64)
            .ok_or_else(|| invalid("byte edit range overflows"))?;
        if end > file_length {
            return Err(invalid(format!(
                "byte edit range 0x{start:X}..0x{end:X} exceeds file length 0x{file_length:X}; edits cannot extend or truncate files"
            )));
        }
        let original = read_range(&mut input, start, replacement.len())?;
        if let Some(expected_hex) = expected {
            let expected_bytes = parse_hex_bytes(expected_hex)?;
            if expected_bytes.len() != original.len() || expected_bytes != original {
                return Err(invalid(format!(
                    "expected-old-bytes guard failed at offset 0x{start:X}; input was not modified"
                )));
            }
        }
        make_plan(
            "bytes",
            start,
            replacement.clone(),
            original,
            replacement.len(),
        )
    } else {
        if offset.is_some() {
            return Err(invalid(
                "--offset is only valid with --bytes; use --bit-offset",
            ));
        }
        if expected.is_some() {
            return Err(invalid("--expect is only valid with --bytes"));
        }
        let bit_string = parse_bits(bits.expect("validated exactly one edit payload"))?;
        if bit_string.is_empty() {
            return Err(invalid("--bits must contain at least one bit"));
        }
        if bit_string.len() > MAX_EDIT_PAYLOAD.saturating_mul(8) {
            return Err(invalid(format!(
                "bit edit payload exceeds the {}-byte limit",
                MAX_EDIT_PAYLOAD
            )));
        }
        let start_bit = bit_offset.unwrap_or(0);
        let file_bits = file_length
            .checked_mul(8)
            .ok_or_else(|| invalid("input file bit length overflows"))?;
        let end_bit = start_bit
            .checked_add(bit_string.len() as u64)
            .ok_or_else(|| invalid("bit edit range overflows"))?;
        if end_bit > file_bits {
            return Err(invalid(format!(
                "bit edit range {start_bit}..{end_bit} exceeds file bit length {file_bits}; edits cannot extend or truncate files"
            )));
        }
        let start_byte = start_bit / 8;
        let first_bit_in_byte = (start_bit % 8) as usize;
        let affected_length = (first_bit_in_byte + bit_string.len()).div_ceil(8);
        let original = read_range(&mut input, start_byte, affected_length)?;
        let replacement = apply_bit_sequence(&original, first_bit_in_byte, &bit_string);
        make_plan("bits", start_byte, replacement, original, bit_string.len())
    };

    let before_hash = hash_file(input_path)?;
    let mut output_hash = None;
    let mut verified = false;
    if !dry_run {
        let destination = output_path.expect("non-dry-run requires output path");
        write_copy_with_patch(&mut input, input_path, destination, &plan)?;
        let written = read_range_path(destination, plan.start_byte, plan.replacement.len())?;
        if written != plan.replacement {
            let _ = fs::remove_file(destination);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "post-write verification failed; partial output was removed",
            )
            .into());
        }
        output_hash = Some(hash_file(destination)?);
        verified = true;
    }

    if json {
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("edit")),
                ("mode", JsonValue::string(plan.mode)),
                ("input", JsonValue::string(input_path.display().to_string())),
                (
                    "output",
                    output_path
                        .map(|path| JsonValue::string(path.display().to_string()))
                        .unwrap_or(JsonValue::Null),
                ),
                ("dry_run", JsonValue::Bool(dry_run)),
                ("verified", JsonValue::Bool(verified)),
                ("start_byte", JsonValue::U64(plan.start_byte)),
                (
                    "start_bit",
                    if plan.mode == "bits" {
                        JsonValue::U64(bit_offset.unwrap_or(0))
                    } else {
                        JsonValue::U64(plan.start_byte.saturating_mul(8))
                    },
                ),
                ("payload_length", JsonValue::U64(plan.payload_length as u64)),
                (
                    "affected_bytes",
                    JsonValue::U64(plan.replacement.len() as u64),
                ),
                ("changed_bytes", JsonValue::U64(plan.changed_bytes as u64)),
                ("changed_bits", JsonValue::U64(plan.changed_bits)),
                ("before_sha256", JsonValue::string(before_hash)),
                (
                    "after_sha256",
                    output_hash
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "replacement_hex",
                    JsonValue::string(hex_string(&plan.replacement)),
                ),
            ])
            .to_json()
        );
    } else {
        println!(
            "{} edit validated: {} affected bytes, {} changed bytes, {} changed bits",
            if dry_run { "Dry-run" } else { "Edit" },
            plan.replacement.len(),
            plan.changed_bytes,
            plan.changed_bits
        );
        println!("Input: {}", input_path.display());
        println!("Mode: {}", plan.mode);
        println!("Start byte: 0x{:X}", plan.start_byte);
        println!("Before SHA-256: {before_hash}");
        if let Some(hash) = output_hash {
            println!("Output: {}", output_path.unwrap().display());
            println!("After SHA-256: {hash}");
            println!("Post-write verification: passed");
        } else {
            println!("No file was written (--dry-run).");
        }
        println!("The input file was not modified.");
    }
    Ok(())
}

fn make_plan(
    mode: &'static str,
    start_byte: u64,
    replacement: Vec<u8>,
    original: Vec<u8>,
    payload_length: usize,
) -> EditPlan {
    let mut changed_bytes = 0_usize;
    let mut changed_bits = 0_u64;
    for (before, after) in original.iter().zip(&replacement) {
        if before != after {
            changed_bytes += 1;
            changed_bits += u64::from((before ^ after).count_ones());
        }
    }
    EditPlan {
        mode,
        start_byte,
        payload_length,
        replacement,
        changed_bytes,
        changed_bits,
    }
}

fn apply_bit_sequence(original: &[u8], first_bit_in_byte: usize, bits: &str) -> Vec<u8> {
    let mut replacement = original.to_vec();
    for (index, bit) in bits.bytes().enumerate() {
        let relative = first_bit_in_byte + index;
        let byte_index = relative / 8;
        let shift = 7 - (relative % 8);
        let mask = 1_u8 << shift;
        match bit {
            b'0' => replacement[byte_index] &= !mask,
            b'1' => replacement[byte_index] |= mask,
            _ => unreachable!("parse_bits returns only binary digits"),
        }
    }
    replacement
}

fn parse_hex_bytes(input: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let compact = input
        .chars()
        .filter(|character| !character.is_whitespace() && !matches!(character, ':' | ',' | '_'))
        .collect::<String>();
    if compact.is_empty() || compact.len() % 2 != 0 {
        return Err(invalid(
            "hex bytes must contain an even number of hexadecimal digits",
        ));
    }
    let mut bytes = Vec::with_capacity(compact.len() / 2);
    for pair in compact.as_bytes().chunks_exact(2) {
        let pair = std::str::from_utf8(pair)?;
        bytes.push(
            u8::from_str_radix(pair, 16)
                .map_err(|_| invalid("invalid hexadecimal byte sequence"))?,
        );
    }
    Ok(bytes)
}

fn parse_bits(input: &str) -> Result<String, Box<dyn Error>> {
    let bits = input
        .chars()
        .filter(|character| !character.is_whitespace() && *character != '_')
        .collect::<String>();
    if !bits.bytes().all(|byte| matches!(byte, b'0' | b'1')) {
        return Err(invalid(
            "bit payload may contain only 0, 1, whitespace, and underscores",
        ));
    }
    Ok(bits)
}

fn read_range(file: &mut File, offset: u64, length: usize) -> io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = vec![0_u8; length];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_range_path(path: &Path, offset: u64, length: usize) -> io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    read_range(&mut file, offset, length)
}

fn write_copy_with_patch(
    input: &mut File,
    input_path: &Path,
    output_path: &Path,
    plan: &EditPlan,
) -> Result<(), Box<dyn Error>> {
    if output_path.exists() {
        return Err(invalid(format!(
            "destination '{}' already exists; refusing to overwrite",
            output_path.display()
        )));
    }
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output_path)
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "cannot create destination '{}': {error}",
                    output_path.display()
                ),
            )
        })?;
    let write_result = (|| -> io::Result<()> {
        input.seek(SeekFrom::Start(0))?;
        io::copy(input, &mut output)?;
        output.seek(SeekFrom::Start(plan.start_byte))?;
        output.write_all(&plan.replacement)?;
        output.flush()?;
        output.sync_all()?;
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_file(output_path);
        return Err(io::Error::new(
            error.kind(),
            format!(
                "cannot write edited copy of '{}': {error}; partial output was removed",
                input_path.display()
            ),
        )
        .into());
    }
    Ok(())
}

fn hash_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn hex_string(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

fn invalid(message: impl Into<String>) -> Box<dyn Error> {
    io::Error::new(io::ErrorKind::InvalidInput, message.into()).into()
}

#[cfg(test)]
mod tests {
    use super::{apply_bit_sequence, parse_bits, parse_hex_bytes};

    #[test]
    fn parses_compact_and_separated_hex_bytes() {
        assert_eq!(parse_hex_bytes("90 90:c3").unwrap(), vec![0x90, 0x90, 0xC3]);
    }

    #[test]
    fn parses_msb_first_bit_payloads() {
        assert_eq!(parse_bits("1011_0010").unwrap(), "10110010");
    }

    #[test]
    fn applies_unaligned_bit_edits_and_preserves_surrounding_bits() {
        assert_eq!(
            apply_bit_sequence(&[0b1010_1010, 0b0101_0101], 3, "11100"),
            vec![0b1011_1100, 0b0101_0101]
        );
    }

    #[test]
    fn applies_bit_edits_from_high_bit_to_low_bit() {
        assert_eq!(
            apply_bit_sequence(&[0b0000_0000], 0, "10000001"),
            vec![0b1000_0001]
        );
    }
}
