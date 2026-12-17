use crate::cli::{Endian, IntegerType};
use std::error::Error;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

pub fn run(
    path: &Path,
    offset: u64,
    integer_type: IntegerType,
    endian: Endian,
) -> Result<(), Box<dyn Error>> {
    let width = integer_type.byte_width();
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;

    let mut bytes = vec![0_u8; width];
    file.read_exact(&mut bytes)?;

    let raw = decode_raw(&bytes, endian);
    let decimal = match integer_type {
        IntegerType::U16 | IntegerType::U32 | IntegerType::U64 => raw.to_string(),
        IntegerType::I16 => (raw as u16 as i16).to_string(),
        IntegerType::I32 => (raw as u32 as i32).to_string(),
        IntegerType::I64 => (raw as i64).to_string(),
    };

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
    fn interprets_eight_byte_values() {
        assert_eq!(
            decode_raw(&[1, 2, 3, 4, 5, 6, 7, 8], Endian::Big),
            0x0102_0304_0506_0708
        );
    }
}
