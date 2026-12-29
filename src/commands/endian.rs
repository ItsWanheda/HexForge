use crate::cli::{Endian, IntegerType};
use crate::io_utils::{open_read, read_up_to};
use crate::output::JsonValue;
use std::error::Error;
use std::io::Seek;
use std::path::Path;

pub fn run(
    path: &Path,
    offset: u64,
    integer_type: IntegerType,
    endian: Endian,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    let width = integer_type.byte_width();
    let mut file = open_read(path)?;
    file.seek(std::io::SeekFrom::Start(offset))?;

    let mut bytes = vec![0_u8; width];
    let count = read_up_to(&mut file, &mut bytes)?;
    if count != width {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("not enough bytes at offset 0x{offset:X}: expected {width}, found {count}"),
        )
        .into());
    }

    let raw = decode_raw(&bytes, endian);
    let signed = matches!(
        integer_type,
        IntegerType::I8 | IntegerType::I16 | IntegerType::I32 | IntegerType::I64
    );
    let decimal = match integer_type {
        IntegerType::U8 | IntegerType::U16 | IntegerType::U32 | IntegerType::U64 => {
            raw.to_string()
        }
        IntegerType::I8 => (raw as u8 as i8).to_string(),
        IntegerType::I16 => (raw as u16 as i16).to_string(),
        IntegerType::I32 => (raw as u32 as i32).to_string(),
        IntegerType::I64 => (raw as i64).to_string(),
    };

    if json {
        let value = if signed {
            match integer_type {
                IntegerType::I8 => JsonValue::I64((raw as u8 as i8) as i64),
                IntegerType::I16 => JsonValue::I64((raw as u16 as i16) as i64),
                IntegerType::I32 => JsonValue::I64((raw as u32 as i32) as i64),
                IntegerType::I64 => JsonValue::I64(raw as i64),
                _ => JsonValue::Null,
            }
        } else {
            JsonValue::U64(raw)
        };
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("endian")),
                ("file", JsonValue::string(path.display().to_string())),
                ("offset", JsonValue::U64(offset)),
                ("type", JsonValue::string(integer_type.label())),
                ("endianness", JsonValue::string(endian.label())),
                (
                    "bytes_hex",
                    JsonValue::string(
                        bytes
                            .iter()
                            .map(|byte| format!("{byte:02X}"))
                            .collect::<Vec<_>>()
                            .join(" ")
                    ),
                ),
                ("value", value),
                ("raw_unsigned_value", JsonValue::U64(raw)),
                (
                    "hex",
                    JsonValue::string(format!("0x{:0width$X}", raw, width = width * 2))
                ),
                (
                    "binary",
                    JsonValue::string(format!("{:0bit_width$b}", raw, bit_width = width * 8))
                ),
            ])
            .to_json()
        );
        return Ok(());
    }

    println!("HexForge - Endianness Interpreter");
    println!("File: {}", path.display());
    println!("Offset: 0x{offset:X} ({offset})");
    println!("Type: {}", integer_type.label());
    println!("Endianness: {}", endian.label());
    println!(
        "Bytes: {}",
        bytes
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(" ")
    );
    println!("Decimal: {decimal}");
    println!("Hex: 0x{:0width$X}", raw, width = width * 2);
    println!("Binary: {:0bit_width$b}", raw, bit_width = width * 8);

    Ok(())
}

fn decode_raw(bytes: &[u8], endian: Endian) -> u64 {
    match endian {
        Endian::Big => bytes
            .iter()
            .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte)),
        Endian::Little => bytes
            .iter()
            .enumerate()
            .fold(0_u64, |value, (index, byte)| {
                value | (u64::from(*byte) << (index * 8))
            }),
    }
}

#[cfg(test)]
mod tests {
    use super::decode_raw;
    use crate::cli::Endian;

    #[test]
    fn interprets_big_endian_values() {
        assert_eq!(decode_raw(&[0x12, 0x34], Endian::Big), 0x1234);
    }

    #[test]
    fn interprets_little_endian_values() {
        assert_eq!(decode_raw(&[0x12, 0x34], Endian::Little), 0x3412);
    }

    #[test]
    fn interprets_one_byte_signed_and_unsigned_values() {
        assert_eq!(decode_raw(&[0xFE], Endian::Big), 0xFE);
        assert_eq!(decode_raw(&[0xFE], Endian::Little), 0xFE);
    }

    #[test]
    fn interprets_eight_byte_values() {
        assert_eq!(
            decode_raw(&[1, 2, 3, 4, 5, 6, 7, 8], Endian::Big),
            0x0102_0304_0506_0708
        );
    }
}
