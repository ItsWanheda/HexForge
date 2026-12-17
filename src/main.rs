use clap::{Parser, ValueEnum};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "hexforge",
    version,
    about = "Inspect files as hexadecimal, decimal, binary, and ASCII bytes."
)]
struct Args {
    #[arg(value_name = "FILE", help = "File to inspect")]
    file: PathBuf,

    #[arg(
        long,
        value_parser = parse_number,
        default_value = "0",
        help = "Starting byte offset (decimal or 0x-prefixed hexadecimal)"
    )]
    offset: usize,

    #[arg(
        long,
        value_parser = parse_number,
        help = "Maximum number of bytes to display (decimal or 0x-prefixed hexadecimal)"
    )]
    length: Option<usize>,

    #[arg(
        long,
        default_value_t = 16,
        help = "Bytes per row (1-64)"
    )]
    width: usize,

    #[arg(
        long,
        value_enum,
        default_value = "hex",
        help = "Byte representation to display"
    )]
    format: OutputFormat,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum OutputFormat {
    Hex,
    Decimal,
    Binary,
    All,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("hexforge: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    if !(1..=64).contains(&args.width) {
        return Err(invalid_input("width must be between 1 and 64").into());
    }

    let mut file = File::open(&args.file)?;
    let file_size = file.metadata()?.len();

    let offset = u64::try_from(args.offset)
        .map_err(|_| invalid_input("offset is too large for this platform"))?;

    if offset > file_size {
        return Err(invalid_input(format!(
            "offset 0x{offset:X} is beyond the file size ({} bytes)",
            file_size
        ))
        .into());
    }

    let available = file_size - offset;
    let requested = match args.length {
        Some(length) => u64::try_from(length)
            .map_err(|_| invalid_input("length is too large for this platform"))?,
        None => available,
    };
    let bytes_to_read = requested.min(available);

    file.seek(SeekFrom::Start(offset))?;

    println!("HexForge v{}", env!("CARGO_PKG_VERSION"));
    println!("File:   {}", args.file.display());
    println!("Size:   {file_size} bytes");
    println!("Offset: 0x{offset:X} ({offset})");
    println!();

    if bytes_to_read == 0 {
        println!("No bytes to display.");
        return Ok(());
    }

    print_header(args.format);

    let mut reader = file.take(bytes_to_read);
    let mut buffer = vec![0_u8; args.width];
    let mut current_offset = offset;
    let mut displayed = 0_u64;

    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }

        print_row(current_offset, &buffer[..count], args.width, args.format);
        current_offset += count as u64;
        displayed += count as u64;
    }

    println!();
    println!("Displayed: {displayed} bytes");
    Ok(())
}

fn print_header(format: OutputFormat) {
    match format {
        OutputFormat::Hex => println!("OFFSET       HEX BYTES                                             ASCII"),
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

fn parse_number(value: &str) -> Result<usize, String> {
    if let Some(hex_value) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        usize::from_str_radix(hex_value, 16)
            .map_err(|_| format!("invalid hexadecimal value: {value}"))
    } else {
        value
            .parse::<usize>()
            .map_err(|_| format!("invalid decimal value: {value}"))
    }
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

#[cfg(test)]
mod tests {
    use super::{ascii_view, parse_number};

    #[test]
    fn parses_decimal_numbers() {
        assert_eq!(parse_number("255").unwrap(), 255);
    }

    #[test]
    fn parses_hexadecimal_numbers() {
        assert_eq!(parse_number("0xFF").unwrap(), 255);
        assert_eq!(parse_number("0X10").unwrap(), 16);
    }

    #[test]
    fn rejects_invalid_numbers() {
        assert!(parse_number("not-a-number").is_err());
        assert!(parse_number("0xGG").is_err());
    }

    #[test]
    fn converts_non_printable_bytes_to_dots() {
        assert_eq!(ascii_view(&[b'H', b'i', 0x00, 0xFF]), "Hi..");
    }
}
