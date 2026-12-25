use crate::cli::OutputFormat;
use crate::io_utils::{open_read, read_up_to};
use crate::output::JsonValue;
use std::error::Error;
use std::io::{self, BufWriter, Seek, SeekFrom, Write};
use std::path::Path;

pub fn run(
    path: &Path,
    offset: u64,
    length: Option<u64>,
    width: usize,
    format: OutputFormat,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    if !(1..=64).contains(&width) {
        return Err(invalid_input("width must be between 1 and 64").into());
    }

    let mut file = open_read(path)?;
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

    if json {
        return print_json_rows(
            &mut file,
            JsonInspectRequest {
                path,
                file_size,
                offset,
                requested_length: length,
                bytes_to_read,
                width,
                format,
            },
        );
    }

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

    let mut remaining = bytes_to_read;
    let mut buffer = vec![0_u8; width];
    let mut current_offset = offset;
    let mut displayed = 0_u64;

    while remaining > 0 {
        let target = remaining.min(width as u64) as usize;
        let count = read_up_to(&mut file, &mut buffer[..target])?;
        if count == 0 {
            break;
        }

        print_row(current_offset, &buffer[..count], width, format);
        current_offset = current_offset.saturating_add(count as u64);
        displayed = displayed.saturating_add(count as u64);
        remaining -= count as u64;
    }

    println!();
    println!("Displayed: {displayed} bytes");
    Ok(())
}

struct JsonInspectRequest<'a> {
    path: &'a Path,
    file_size: u64,
    offset: u64,
    requested_length: Option<u64>,
    bytes_to_read: u64,
    width: usize,
    format: OutputFormat,
}

fn print_json_rows(
    file: &mut std::fs::File,
    request: JsonInspectRequest<'_>,
) -> Result<(), Box<dyn Error>> {
    let JsonInspectRequest {
        path,
        file_size,
        offset,
        requested_length,
        bytes_to_read,
        width,
        format,
    } = request;
    let stdout = io::stdout();
    let mut writer = BufWriter::new(stdout.lock());
    write!(
        writer,
        "{{\"schema_version\":\"1\",\"command\":\"inspect\",\"file\":{},\"size_bytes\":{},\"start_offset\":{},\"requested_length\":{},\"display_format\":{},\"rows\":[",
        JsonValue::string(path.display().to_string()).to_json(),
        file_size,
        offset,
        requested_length.map_or(JsonValue::Null, JsonValue::U64).to_json(),
        JsonValue::string(format_label(format)).to_json(),
    )?;

    let mut remaining = bytes_to_read;
    let mut current_offset = offset;
    let mut displayed = 0_u64;
    let mut first = true;
    let mut buffer = vec![0_u8; width];

    while remaining > 0 {
        let target = remaining.min(width as u64) as usize;
        let count = read_up_to(file, &mut buffer[..target])?;
        if count == 0 {
            break;
        }

        if !first {
            writer.write_all(b",")?;
        }
        first = false;
        let row = JsonValue::object([
            ("offset", JsonValue::U64(current_offset)),
            (
                "bytes",
                JsonValue::array(
                    buffer[..count]
                        .iter()
                        .map(|byte| JsonValue::U64(u64::from(*byte))),
                ),
            ),
            (
                "hex",
                JsonValue::string(
                    buffer[..count]
                        .iter()
                        .map(|byte| format!("{byte:02X}"))
                        .collect::<Vec<_>>()
                        .join(" "),
                ),
            ),
            (
                "decimal",
                JsonValue::array(
                    buffer[..count]
                        .iter()
                        .map(|byte| JsonValue::U64(u64::from(*byte))),
                ),
            ),
            (
                "binary",
                JsonValue::array(
                    buffer[..count]
                        .iter()
                        .map(|byte| JsonValue::string(format!("{byte:08b}"))),
                ),
            ),
            ("ascii", JsonValue::string(ascii_view(&buffer[..count]))),
        ]);
        writer.write_all(row.to_json().as_bytes())?;
        current_offset = current_offset.saturating_add(count as u64);
        displayed = displayed.saturating_add(count as u64);
        remaining -= count as u64;
    }

    let truncated_by_eof = displayed < bytes_to_read
        || requested_length.is_some_and(|requested| requested > bytes_to_read);
    writeln!(
        writer,
        "],\"displayed_bytes\":{},\"truncated_by_eof\":{}}}",
        displayed, truncated_by_eof
    )?;
    writer.flush()?;
    Ok(())
}

fn format_label(format: OutputFormat) -> &'static str {
    match format {
        OutputFormat::Hex => "hex",
        OutputFormat::Decimal => "decimal",
        OutputFormat::Binary => "binary",
        OutputFormat::All => "all",
    }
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
    use super::{ascii_view, format_label};
    use crate::cli::OutputFormat;

    #[test]
    fn preserves_printable_ascii_and_replaces_other_bytes() {
        assert_eq!(ascii_view(&[b'H', b'i', b' ', 0x00, 0xFF]), "Hi ..");
    }

    #[test]
    fn labels_all_output_formats() {
        assert_eq!(format_label(OutputFormat::Hex), "hex");
        assert_eq!(format_label(OutputFormat::All), "all");
    }
}
