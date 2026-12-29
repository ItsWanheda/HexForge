use crate::cli::{EditTextEncoding, Endian, IntegerType, SpoofField};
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
    pub integer: Option<&'a str>,
    pub integer_type: IntegerType,
    pub endian: Endian,
    pub text: Option<&'a str>,
    pub text_encoding: EditTextEncoding,
    pub fill_byte: Option<u64>,
    pub fill_count: Option<u64>,
    pub field: Option<SpoofField>,
    pub field_value: Option<&'a str>,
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
        integer,
        integer_type,
        endian,
        text,
        text_encoding,
        fill_byte,
        fill_count,
        field,
        field_value,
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
    let payload_modes = [
        bytes.is_some(),
        bits.is_some(),
        integer.is_some(),
        text.is_some(),
        fill_byte.is_some(),
        field.is_some(),
    ]
    .into_iter()
    .filter(|selected| *selected)
    .count();
    if payload_modes != 1 {
        return Err(invalid(
            "provide exactly one of --bytes, --bits, --integer, --text, --fill-byte, or --field",
        ));
    }
    if field.is_some() != field_value.is_some() {
        return Err(invalid("--field and --value must be supplied together"));
    }
    if offset.is_some() && bit_offset.is_some() {
        return Err(invalid("--offset and --bit-offset cannot be combined"));
    }
    if bits.is_none() && bit_offset.is_some() {
        return Err(invalid("--bit-offset is only valid with --bits"));
    }
    if fill_byte.is_some() != fill_count.is_some() {
        return Err(invalid(
            "--fill-byte and --fill-count must be supplied together",
        ));
    }
    if fill_byte.is_some_and(|value| value > u8::MAX as u64) {
        return Err(invalid("--fill-byte must be between 0 and 255"));
    }
    if let Some(output) = output_path {
        if output.exists() {
            return Err(invalid(format!(
                "destination '{}' already exists; existing files are never overwritten",
                output.display()
            )));
        }
        if output == input_path {
            return Err(invalid("output path must be different from the input path"));
        }
    }

    let mut input_file = File::open(input_path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot open input '{}': {error}", input_path.display()),
        )
    })?;
    let metadata = input_file.metadata()?;
    if !metadata.is_file() {
        return Err(invalid("input must be a regular file"));
    }
    let file_length = metadata.len();

    let (mode, start_byte, replacement, payload_length) = if let Some(hex) = bytes {
        let replacement = parse_hex_bytes(hex)?;
        if replacement.is_empty() {
            return Err(invalid("--bytes must contain at least one byte"));
        }
        (
            "bytes",
            offset.unwrap_or(0),
            replacement.clone(),
            replacement.len(),
        )
    } else if let Some(bit_payload) = bits {
        if offset.is_some() {
            return Err(invalid(
                "--offset is not valid with --bits; use --bit-offset",
            ));
        }
        let bit_string = parse_bits(bit_payload)?;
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
        let original = read_range(&mut input_file, start_byte, affected_length)?;
        let replacement = apply_bit_sequence(&original, first_bit_in_byte, &bit_string);
        ("bits", start_byte, replacement, bit_string.len())
    } else if let Some(value) = integer {
        if bit_offset.is_some() {
            return Err(invalid("--bit-offset is only valid with --bits"));
        }
        let replacement = encode_integer(value, integer_type, endian)?;
        (
            "integer",
            offset.unwrap_or(0),
            replacement.clone(),
            replacement.len(),
        )
    } else if let Some(value) = text {
        if bit_offset.is_some() {
            return Err(invalid("--bit-offset is only valid with --bits"));
        }
        let replacement = encode_text(value, text_encoding);
        if replacement.is_empty() {
            return Err(invalid("--text must encode to at least one byte"));
        }
        (
            "text",
            offset.unwrap_or(0),
            replacement.clone(),
            replacement.len(),
        )
    } else if let Some(field) = field {
        if bit_offset.is_some() || offset.is_some() {
            return Err(invalid(
                "byte and bit offsets cannot be combined with --field",
            ));
        }
        let value = field_value.ok_or_else(|| invalid("--field requires --value"))?;
        let (field_offset, replacement) =
            resolve_spoof_field(&mut input_file, file_length, field, value)?;
        (
            "spoof",
            field_offset,
            replacement.clone(),
            replacement.len(),
        )
    } else {
        if bit_offset.is_some() {
            return Err(invalid("--bit-offset is only valid with --bits"));
        }
        let count = usize::try_from(fill_count.unwrap_or(0))
            .map_err(|_| invalid("--fill-count does not fit this platform"))?;
        if count == 0 {
            return Err(invalid("--fill-count must be greater than zero"));
        }
        if count > MAX_EDIT_PAYLOAD {
            return Err(invalid(format!(
                "fill payload exceeds the {}-byte limit",
                MAX_EDIT_PAYLOAD
            )));
        }
        (
            "fill",
            offset.unwrap_or(0),
            vec![fill_byte.unwrap_or(0) as u8; count],
            count,
        )
    };

    if replacement.len() > MAX_EDIT_PAYLOAD {
        return Err(invalid(format!(
            "edit payload exceeds the {}-byte limit",
            MAX_EDIT_PAYLOAD
        )));
    }
    let end = start_byte
        .checked_add(replacement.len() as u64)
        .ok_or_else(|| invalid("edit range overflows"))?;
    if end > file_length {
        return Err(invalid(format!(
            "edit range 0x{start_byte:X}..0x{end:X} exceeds file length 0x{file_length:X}; edits cannot extend or truncate files"
        )));
    }

    let original = read_range(&mut input_file, start_byte, replacement.len())?;
    if let Some(expected_hex) = expected {
        let expected_bytes = parse_hex_bytes(expected_hex)?;
        if expected_bytes.len() != original.len() || expected_bytes != original {
            return Err(invalid(format!(
                "expected-old-bytes guard failed at offset 0x{start_byte:X}; input was not modified"
            )));
        }
    }
    let plan = make_plan(mode, start_byte, replacement, original, payload_length);

    let before_hash = hash_file(input_path)?;
    let mut output_hash = None;
    let mut verified = false;
    if !dry_run {
        let destination = output_path.expect("non-dry-run requires output path");
        write_copy_with_patch(&mut input_file, input_path, destination, &plan)?;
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

fn encode_integer(
    input: &str,
    integer_type: IntegerType,
    endian: Endian,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let width = integer_type.byte_width();
    let bit_width = (width * 8) as u32;
    let value = if integer_type.is_signed() {
        let value = parse_signed_integer(input)?;
        let minimum = -(1_i128 << (bit_width - 1));
        let maximum = (1_i128 << (bit_width - 1)) - 1;
        if !(minimum..=maximum).contains(&value) {
            return Err(invalid(format!(
                "{value} is outside the range for {}",
                integer_type.label()
            )));
        }
        value as u64
    } else {
        let value = parse_unsigned_integer(input)?;
        let maximum = (1_u128 << bit_width) - 1;
        if value > maximum {
            return Err(invalid(format!(
                "{value} is outside the range for {}",
                integer_type.label()
            )));
        }
        value as u64
    };

    let encoded = match endian {
        Endian::Little => value.to_le_bytes()[..width].to_vec(),
        Endian::Big => value.to_be_bytes()[8 - width..].to_vec(),
    };
    Ok(encoded)
}

fn parse_unsigned_integer(input: &str) -> Result<u128, Box<dyn Error>> {
    let input = input.trim();
    if input.starts_with('-') {
        return Err(invalid("unsigned integer values cannot be negative"));
    }
    let digits = input.strip_prefix('+').unwrap_or(input);
    let parsed = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        u128::from_str_radix(hex, 16)
    } else {
        digits.parse::<u128>()
    };
    parsed.map_err(|_| invalid("invalid unsigned integer value"))
}

fn parse_signed_integer(input: &str) -> Result<i128, Box<dyn Error>> {
    let input = input.trim();
    let (negative, digits) = if let Some(value) = input.strip_prefix('-') {
        (true, value)
    } else {
        (false, input.strip_prefix('+').unwrap_or(input))
    };
    let magnitude = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        u128::from_str_radix(hex, 16)
    } else {
        digits.parse::<u128>()
    }
    .map_err(|_| invalid("invalid signed integer value"))?;
    let magnitude =
        i128::try_from(magnitude).map_err(|_| invalid("signed integer value overflows"))?;
    if negative {
        magnitude
            .checked_neg()
            .ok_or_else(|| invalid("signed integer value overflows"))
    } else {
        Ok(magnitude)
    }
}

fn encode_text(value: &str, encoding: EditTextEncoding) -> Vec<u8> {
    match encoding {
        EditTextEncoding::Utf8 => value.as_bytes().to_vec(),
        EditTextEncoding::Utf16Le => value.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        EditTextEncoding::Utf16Be => value.encode_utf16().flat_map(u16::to_be_bytes).collect(),
    }
}

fn resolve_spoof_field(
    file: &mut File,
    file_length: u64,
    field: SpoofField,
    value: &str,
) -> Result<(u64, Vec<u8>), Box<dyn Error>> {
    match field {
        SpoofField::PeTimestamp | SpoofField::PeSubsystem | SpoofField::PeDllCharacteristics => {
            let dos_header = read_range(file, 0, 64)?;
            if dos_header.get(..2) != Some(b"MZ") {
                return Err(invalid(
                    "selected PE metadata field requires an MZ/PE executable",
                ));
            }
            let pe_offset = u64::from(u32::from_le_bytes(
                dos_header[0x3C..0x40]
                    .try_into()
                    .expect("fixed DOS header range"),
            ));
            let signature = read_range(file, pe_offset, 4)?;
            if signature.as_slice() != b"PE\0\0" {
                return Err(invalid(
                    "selected PE metadata field requires a valid PE signature",
                ));
            }

            match field {
                SpoofField::PeTimestamp => {
                    let timestamp =
                        u32::try_from(parse_unsigned_integer(value)?).map_err(|_| {
                            invalid("PE timestamp must fit in an unsigned 32-bit value")
                        })?;
                    Ok((pe_offset + 8, timestamp.to_le_bytes().to_vec()))
                }
                SpoofField::PeSubsystem | SpoofField::PeDllCharacteristics => {
                    let optional_size = read_range(file, pe_offset + 20, 2)?;
                    let optional_size =
                        u16::from_le_bytes(optional_size.try_into().expect("two-byte size")) as u64;
                    if optional_size < 72 {
                        return Err(invalid(
                            "PE optional header is too short for the selected metadata field",
                        ));
                    }
                    let optional = pe_offset
                        .checked_add(24)
                        .ok_or_else(|| invalid("PE optional-header offset overflows"))?;
                    let magic = read_range(file, optional, 2)?;
                    if !matches!(
                        u16::from_le_bytes(magic.try_into().expect("two-byte PE magic")),
                        0x10B | 0x20B
                    ) {
                        return Err(invalid("unsupported PE optional-header magic"));
                    }
                    let replacement =
                        u16::try_from(parse_unsigned_integer(value)?).map_err(|_| {
                            invalid("PE metadata value must fit in an unsigned 16-bit value")
                        })?;
                    let field_offset = optional
                        + match field {
                            SpoofField::PeSubsystem => 68,
                            SpoofField::PeDllCharacteristics => 70,
                            _ => unreachable!("outer match limits PE optional fields"),
                        };
                    Ok((field_offset, replacement.to_le_bytes().to_vec()))
                }
                _ => unreachable!("outer match limits PE metadata fields"),
            }
        }
        SpoofField::ElfOsAbi | SpoofField::ElfAbiVersion => {
            let ident = read_range(file, 0, 16)?;
            if ident.get(..4) != Some(b"\x7FELF") {
                return Err(invalid(
                    "selected ELF metadata field requires an ELF header",
                ));
            }
            let replacement = u8::try_from(parse_unsigned_integer(value)?)
                .map_err(|_| invalid("ELF identification value must fit in an unsigned byte"))?;
            let field_offset = match field {
                SpoofField::ElfOsAbi => 7,
                SpoofField::ElfAbiVersion => 8,
                _ => unreachable!("outer match limits ELF identification fields"),
            };
            Ok((field_offset, vec![replacement]))
        }
        SpoofField::MachoUuid => {
            let magic = read_range(file, 0, 4)?;
            let (little, is_64) = match magic.as_slice() {
                [0xCE, 0xFA, 0xED, 0xFE] => (true, false),
                [0xCF, 0xFA, 0xED, 0xFE] => (true, true),
                [0xFE, 0xED, 0xFA, 0xCE] => (false, false),
                [0xFE, 0xED, 0xFA, 0xCF] => (false, true),
                [0xCA, 0xFE, 0xBA, 0xBE]
                | [0xBE, 0xBA, 0xFE, 0xCA]
                | [0xCA, 0xFE, 0xBA, 0xBF]
                | [0xBF, 0xBA, 0xFE, 0xCA] => {
                    return Err(invalid(
                        "macho.uuid spoofing requires a thin Mach-O slice; select and extract a slice first",
                    ));
                }
                _ => {
                    return Err(invalid(
                        "selected Mach-O metadata field requires a thin Mach-O header",
                    ));
                }
            };
            let replacement = parse_hex_bytes(value)?;
            if replacement.len() != 16 {
                return Err(invalid(
                    "Mach-O UUID replacement must contain exactly 16 bytes",
                ));
            }

            let header_size = if is_64 { 32_u64 } else { 28_u64 };
            let counts = read_range(file, 16, 8)?;
            let command_count = read_u32_endian(&counts[..4], little)? as usize;
            let command_bytes = read_u32_endian(&counts[4..8], little)? as u64;
            if command_count > 4096 || command_bytes > 16 * 1024 * 1024 {
                return Err(invalid(
                    "Mach-O load-command table exceeds spoof parser limits",
                ));
            }
            let command_end = header_size
                .checked_add(command_bytes)
                .ok_or_else(|| invalid("Mach-O load-command table range overflows"))?;
            if command_end > file_length {
                return Err(invalid("Mach-O load-command table exceeds file bounds"));
            }
            let commands = read_range(
                file,
                header_size,
                usize::try_from(command_bytes)
                    .map_err(|_| invalid("Mach-O command table does not fit this platform"))?,
            )?;
            let mut cursor = 0_usize;
            for index in 0..command_count {
                let command = read_u32_endian(
                    commands.get(cursor..cursor + 4).ok_or_else(|| {
                        invalid(format!("Mach-O load command {index} is truncated"))
                    })?,
                    little,
                )?;
                let size = read_u32_endian(
                    commands.get(cursor + 4..cursor + 8).ok_or_else(|| {
                        invalid(format!("Mach-O load command {index} is truncated"))
                    })?,
                    little,
                )? as usize;
                if size < 8
                    || cursor
                        .checked_add(size)
                        .is_none_or(|end| end > commands.len())
                {
                    return Err(invalid(format!(
                        "Mach-O load command {index} has an invalid size"
                    )));
                }
                if command == 0x1B {
                    if size < 24 {
                        return Err(invalid("Mach-O LC_UUID command is shorter than 24 bytes"));
                    }
                    let uuid_offset = header_size
                        .checked_add(cursor as u64)
                        .and_then(|offset| offset.checked_add(8))
                        .ok_or_else(|| invalid("Mach-O UUID file offset overflows"))?;
                    return Ok((uuid_offset, replacement));
                }
                cursor += size;
            }
            Err(invalid("Mach-O file does not contain an LC_UUID command"))
        }
    }
}

fn read_u32_endian(bytes: &[u8], little: bool) -> Result<u32, Box<dyn Error>> {
    let value: [u8; 4] = bytes
        .get(..4)
        .ok_or_else(|| invalid("truncated 32-bit metadata value"))?
        .try_into()
        .expect("validated four-byte slice");
    Ok(if little {
        u32::from_le_bytes(value)
    } else {
        u32::from_be_bytes(value)
    })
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
    use super::{apply_bit_sequence, parse_bits, parse_hex_bytes, resolve_spoof_field};
    use crate::cli::SpoofField;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

    fn write_fixture(bytes: &[u8], name: &str) -> PathBuf {
        let id = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hexforge-{name}-{}-{id}.bin",
            std::process::id()
        ));
        fs::write(&path, bytes).unwrap();
        path
    }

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
    fn encodes_unsigned_and_signed_integer_values_with_selected_endianness() {
        use super::encode_integer;
        use crate::cli::{Endian, IntegerType};

        assert_eq!(
            encode_integer("0x1234", IntegerType::U16, Endian::Big).unwrap(),
            vec![0x12, 0x34]
        );
        assert_eq!(
            encode_integer("0x1234", IntegerType::U16, Endian::Little).unwrap(),
            vec![0x34, 0x12]
        );
        assert_eq!(
            encode_integer("-2", IntegerType::I32, Endian::Little).unwrap(),
            vec![0xFE, 0xFF, 0xFF, 0xFF]
        );
        assert!(encode_integer("256", IntegerType::U8, Endian::Little).is_err());
        assert!(encode_integer("-1", IntegerType::U8, Endian::Little).is_err());
    }

    #[test]
    fn encodes_utf8_and_utf16_text_without_terminators() {
        use super::encode_text;
        use crate::cli::EditTextEncoding;

        assert_eq!(encode_text("Hi", EditTextEncoding::Utf8), b"Hi");
        assert_eq!(
            encode_text("A", EditTextEncoding::Utf16Le),
            vec![0x41, 0x00]
        );
        assert_eq!(
            encode_text("A", EditTextEncoding::Utf16Be),
            vec![0x00, 0x41]
        );
    }

    #[test]
    fn resolves_pe_timestamp_subsystem_and_dll_characteristics_fields() {
        let mut bytes = vec![0_u8; 0x300];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\\0\\0");
        bytes[0x94..0x96].copy_from_slice(&240_u16.to_le_bytes());
        bytes[0x98..0x9A].copy_from_slice(&0x20B_u16.to_le_bytes());

        let path = write_fixture(&bytes, "spoof-pe");
        let mut file = fs::File::open(&path).unwrap();

        let (timestamp_offset, timestamp) = resolve_spoof_field(
            &mut file,
            bytes.len() as u64,
            SpoofField::PeTimestamp,
            "123456",
        )
        .unwrap();
        assert_eq!(timestamp_offset, 0x88);
        assert_eq!(timestamp, 123456_u32.to_le_bytes());

        let (subsystem_offset, subsystem) = resolve_spoof_field(
            &mut file,
            bytes.len() as u64,
            SpoofField::PeSubsystem,
            "3",
        )
        .unwrap();
        assert_eq!(subsystem_offset, 0x98 + 68);
        assert_eq!(subsystem, 3_u16.to_le_bytes());

        let (dll_offset, dll_characteristics) = resolve_spoof_field(
            &mut file,
            bytes.len() as u64,
            SpoofField::PeDllCharacteristics,
            "0x160",
        )
        .unwrap();
        assert_eq!(dll_offset, 0x98 + 70);
        assert_eq!(dll_characteristics, 0x160_u16.to_le_bytes());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn resolves_elf_osabi_and_abi_version_fields() {
        let mut bytes = vec![0_u8; 64];
        bytes[..4].copy_from_slice(b"\\x7FELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        let path = write_fixture(&bytes, "spoof-elf");
        let mut file = fs::File::open(&path).unwrap();

        let (osabi_offset, osabi) = resolve_spoof_field(
            &mut file,
            bytes.len() as u64,
            SpoofField::ElfOsAbi,
            "3",
        )
        .unwrap();
        assert_eq!(osabi_offset, 7);
        assert_eq!(osabi, vec![3]);

        let (version_offset, version) = resolve_spoof_field(
            &mut file,
            bytes.len() as u64,
            SpoofField::ElfAbiVersion,
            "2",
        )
        .unwrap();
        assert_eq!(version_offset, 8);
        assert_eq!(version, vec![2]);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn resolves_thin_macho_uuid_and_rejects_universal_uuid_guessing() {
        let mut bytes = vec![0_u8; 56];
        bytes[..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        bytes[16..20].copy_from_slice(&1_u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&24_u32.to_le_bytes());
        bytes[32..36].copy_from_slice(&0x1B_u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&24_u32.to_le_bytes());
        let path = write_fixture(&bytes, "spoof-macho");
        let mut file = fs::File::open(&path).unwrap();

        let uuid_hex = "00112233445566778899AABBCCDDEEFF";
        let (uuid_offset, uuid) = resolve_spoof_field(
            &mut file,
            bytes.len() as u64,
            SpoofField::MachoUuid,
            uuid_hex,
        )
        .unwrap();
        assert_eq!(uuid_offset, 40);
        assert_eq!(
            uuid,
            vec![
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,
                0xCC, 0xDD, 0xEE, 0xFF
            ]
        );
        fs::remove_file(path).unwrap();

        let fat = write_fixture(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 0], "spoof-fat-macho");
        let mut file = fs::File::open(&fat).unwrap();
        assert!(resolve_spoof_field(&mut file, 8, SpoofField::MachoUuid, uuid_hex).is_err());
        fs::remove_file(fat).unwrap();
    }

    #[test]
    fn applies_bit_edits_from_high_bit_to_low_bit() {
        assert_eq!(
            apply_bit_sequence(&[0b0000_0000], 0, "10000001"),
            vec![0b1000_0001]
        );
    }
}
