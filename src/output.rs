use crate::cli::{ColorChoice, Endian, InterpretType, OffsetBase, OutputFormat};
use std::io::IsTerminal;

pub fn color_enabled(choice: ColorChoice) -> bool {
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => std::io::stdout().is_terminal(),
    }
}

pub fn print_header(
    format: OutputFormat,
    width: usize,
    offset_base: OffsetBase,
    group_size: usize,
    interpret: Option<(InterpretType, Endian)>,
) {
    let offset_label = match offset_base {
        OffsetBase::Hex => "OFFSET (HEX)",
        OffsetBase::Dec => "OFFSET (DEC)",
    };
    print!("{offset_label:>12}  ");

    match format {
        OutputFormat::Hex => print!("{:width$}", "HEX BYTES", width = column_width(width, 2, group_size)),
        OutputFormat::Decimal => print!(
            "{:width$}",
            "DECIMAL BYTE VALUES",
            width = column_width(width, 3, group_size)
        ),
        OutputFormat::Binary => print!(
            "{:width$}",
            "BINARY BYTE VALUES",
            width = column_width(width, 8, group_size)
        ),
        OutputFormat::All => {
            print!("{:width$}", "HEX BYTES", width = column_width(width, 2, group_size));
            print!(" | ");
            print!("{:width$}", "DECIMAL", width = column_width(width, 3, group_size));
            print!(" | ");
            print!("{:width$}", "BINARY", width = column_width(width, 8, group_size));
        }
    }

    print!("  ASCII");
    if let Some((kind, endian)) = interpret {
        print!("  {} ({})", kind.label(), endian_label(endian));
    }
    println!();
}

pub fn print_row(
    offset: u64,
    bytes: &[u8],
    width: usize,
    format: OutputFormat,
    offset_base: OffsetBase,
    group_size: usize,
    color: bool,
    interpret: Option<(InterpretType, Endian)>,
) {
    let offset_text = match offset_base {
        OffsetBase::Hex => format!("{offset:08X}"),
        OffsetBase::Dec => format!("{offset:>10}"),
    };
    print!("{offset_text:>12}  ");

    match format {
        OutputFormat::Hex => print!("{}", byte_column(bytes, width, 2, group_size, color, 16)),
        OutputFormat::Decimal => print!("{}", byte_column(bytes, width, 3, group_size, color, 10)),
        OutputFormat::Binary => print!("{}", byte_column(bytes, width, 8, group_size, color, 2)),
        OutputFormat::All => {
            print!("{}", byte_column(bytes, width, 2, group_size, color, 16));
            print!(" | ");
            print!("{}", byte_column(bytes, width, 3, group_size, color, 10));
            print!(" | ");
            print!("{}", byte_column(bytes, width, 8, group_size, color, 2));
        }
    }

    print!("  |{}|", ascii_view(bytes));
    if let Some((kind, endian)) = interpret {
        print!("  {}", interpreted_values(bytes, kind, endian));
    }
    println!();
}

fn column_width(width: usize, digits: usize, group_size: usize) -> usize {
    let separators = width.saturating_sub(1);
    let group_separators = if group_size > 1 {
        separators / group_size
    } else {
        0
    };
    width * digits + separators + group_separators
}

fn byte_column(
    bytes: &[u8],
    width: usize,
    digits: usize,
    group_size: usize,
    color: bool,
    radix: u32,
) -> String {
    let mut output = String::new();
    for index in 0..width {
        if let Some(byte) = bytes.get(index) {
            let value = match radix {
                2 => format!("{byte:08b}"),
                10 => format!("{byte:03}"),
                _ => format!("{byte:02X}"),
            };
            if color {
                let code = if *byte == 0 {
                    "2"
                } else if byte.is_ascii_graphic() {
                    "36"
                } else {
                    "35"
                };
                output.push_str(&format!("\x1b[{code}m{value}\x1b[0m"));
            } else {
                output.push_str(&value);
            }
        } else {
            output.push_str(&" ".repeat(digits));
        }

        if index + 1 < width {
            output.push(' ');
            if group_size > 1 && (index + 1) % group_size == 0 {
                output.push(' ');
            }
        }
    }
    output
}

fn ascii_view(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                char::from(*byte)
            } else {
                '.'
            }
        })
        .collect()
}

fn endian_label(endian: Endian) -> &'static str {
    match endian {
        Endian::Little => "little-endian",
        Endian::Big => "big-endian",
    }
}

fn interpreted_values(bytes: &[u8], kind: InterpretType, endian: Endian) -> String {
    let size = kind.byte_width();
    bytes
        .chunks(size)
        .map(|chunk| {
            if chunk.len() != size {
                return "<partial>".to_owned();
            }

            let mut storage = [0u8; 8];
            match endian {
                Endian::Little => storage[..size].copy_from_slice(chunk),
                Endian::Big => storage[8 - size..].copy_from_slice(chunk),
            }
            let bits = match endian {
                Endian::Little => u64::from_le_bytes(storage),
                Endian::Big => u64::from_be_bytes(storage),
            };

            match kind {
                InterpretType::U16 => format!("{} (0x{:04X})", bits as u16, bits as u16),
                InterpretType::U32 => format!("{} (0x{:08X})", bits as u32, bits as u32),
                InterpretType::U64 => format!("{} (0x{:016X})", bits, bits),
                InterpretType::I16 => format!("{}", bits as u16 as i16),
                InterpretType::I32 => format!("{}", bits as u32 as i32),
                InterpretType::I64 => format!("{}", bits as i64),
                InterpretType::F32 => format!("{}", f32::from_bits(bits as u32)),
                InterpretType::F64 => format!("{}", f64::from_bits(bits)),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::interpreted_values;
    use crate::cli::{Endian, InterpretType};

    #[test]
    fn interprets_integer_values_with_selected_endianness() {
        assert_eq!(
            interpreted_values(&[0x78, 0x56, 0x34, 0x12], InterpretType::U32, Endian::Little),
            "305419896 (0x12345678)"
        );
        assert_eq!(
            interpreted_values(&[0x12, 0x34, 0x56, 0x78], InterpretType::U32, Endian::Big),
            "305419896 (0x12345678)"
        );
    }

    #[test]
    fn marks_incomplete_interpretation_groups() {
        assert_eq!(
            interpreted_values(&[0x01, 0x02, 0x03], InterpretType::U16, Endian::Little),
            "513 (0x0201) <partial>"
        );
    }
}
