use crate::cli::OutputFormat;
use std::error::Error;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

pub fn run(
    path: &Path,
    offset: u64,
    length: Option<u64>,
    width: usize,
    format: OutputFormat,
) -> Result<(), Box<dyn Error>> {
    if !(1..=64).contains(&width) {
        return Err(invalid_input("width must be between 1 and 64").into());
    }

    let mut file = File::open(path)?;
    let file_size = file.metadata()?.len();

    if offset > file_size {
        return Err(invalid_input(format!(
            "offset 0x{offset:X} is beyond the file size ({file_size} bytes)"
        ))
        .into());
    }

    let available = file_size - offset;
    let bytes_to_read = length.unwrap_or(available).min(available);
    file.seek(SeekFrom::Start(offset))?;

    println!("HexForge v{}", env!("CARGO_PKG_VERSION"));
    println!("File:   {}", path.display());
    println!("Size:   {file_size} bytes");
    println!("Offset: 0x{offset:X} ({offset})");
    println!();

    if bytes_to_read == 0 {
        println!("No bytes to display.");
        return Ok(());
    }

    print_header(format);

    let mut reader = file.take(bytes_to_read);
    let mut buffer = vec![0_u8; width];
    let mut current_offset = offset;
    let mut displayed = 0_u64;

    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }

        print_row(current_offset, &buffer[..count], width, format);
        current_offset += count as u64;
        displayed += count as u64;
    }

    println!();
    println!("Displayed: {displayed} bytes");
    Ok(())
}

fn print_header(format: OutputFormat) {
    match format {
        OutputFormat::Hex => {
            println!("OFFSET       HEX BYTES                                             ASCII")
        }
        OutputFormat::Decimal => {
            println!("OFFSET       DECIMAL BYTE VALUES                                  ASCII")
        }
        OutputFormat::Binary => {
            println!("OFFSET       BINARY BYTE VALUES                                   ASCII")
        }
        OutputFormat::All => {
            println!("OFFSET       HEX BYTES       DECIMAL VALUES       BINARY VALUES       ASCII")
        }
    }
}

fn print_row(offset: u64, bytes: &[u8], width: usize, format: OutputFormat) {
    print!("{offset:08X}  ");

    match format {
        OutputFormat::Hex => {
            for byte in bytes {
                print!("{byte:02X} ");
            }
            print!("{}", "   ".repeat(width - bytes.len()));
        }
        OutputFormat::Decimal => {
            for byte in bytes {
                print!("{byte:03} ");
            }
            print!("{}", "    ".repeat(width - bytes.len()));
        }
        OutputFormat::Binary => {
            for byte in bytes {
                print!("{byte:08b} ");
            }
            print!("{}", "         ".repeat(width - bytes.len()));
        }
        OutputFormat::All => {
            for byte in bytes {
                print!("{byte:02X} ");
            }
            print!("{} ", "   ".repeat(width - bytes.len()));

            for byte in bytes {
                print!("{byte:03} ");
            }
            print!("{} ", "    ".repeat(width - bytes.len()));

            for byte in bytes {
                print!("{byte:08b} ");
            }
            print!("{}", "         ".repeat(width - bytes.len()));
        }
    }

    println!(" |{}|", ascii_view(bytes));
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

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

#[cfg(test)]
mod tests {
    use super::ascii_view;

    #[test]
    fn preserves_printable_ascii_and_replaces_other_bytes() {
        assert_eq!(ascii_view(&[b'H', b'i', b' ', 0x00, 0xFF]), "Hi ..");
    }
}
