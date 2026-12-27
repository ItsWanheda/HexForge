mod cli;
mod core;
mod output;
mod tui;

use clap::Parser;
use cli::{Cli, Command, OffsetBase};
use core::{identify_signature, parse_hex_pattern, search_reader};
use output::{color_enabled, print_header, print_row};
use std::fs::File;
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::path::Path;

fn main() {
    if let Err(error) = run() {
        eprintln!("hexforge: {error}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = Cli::parse();
    match args.command {
        Some(Command::Diff(args)) => run_diff(&args.left, &args.right, args.max_diffs)?,
        Some(Command::Tui(args)) => tui::run(&args.file)?,
        None => run_view(args)?,
    }
    Ok(())
}

fn run_view(args: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let path = args
        .file
        .as_deref()
        .ok_or_else(|| invalid_input("FILE is required unless a subcommand is used"))?;

    if !(1..=64).contains(&args.width) {
        return Err(invalid_input("--width must be between 1 and 64").into());
    }
    if !(1..=args.width.min(16)).contains(&args.group_size) {
        return Err(invalid_input("--group-size must be between 1 and min(width, 16)").into());
    }
    if args.ignore_case && args.find_text.is_none() {
        return Err(invalid_input("--ignore-case requires --find-text").into());
    }
    if args.interpret.is_some() && (args.find.is_some() || args.find_text.is_some()) {
        return Err(invalid_input("--interpret cannot be combined with search mode").into());
    }

    let (mut reader, file_size) = open_input(path, args.offset, args.identify)?;
    let available = file_size.map(|size| size.saturating_sub(args.offset));
    let effective_limit = match (args.length, available) {
        (Some(length), Some(available)) => Some(length.min(available)),
        (Some(length), None) => Some(length),
        (None, available) => available,
    };

    let mut reader: Box<dyn Read> = match effective_limit {
        Some(limit) => Box::new(reader.take(limit)),
        None => reader,
    };

    println!("HexForge v{}", env!("CARGO_PKG_VERSION"));
    println!("File:   {}", path.display());
    if let Some(size) = file_size {
        println!("Size:   {size} bytes");
    } else {
        println!("Size:   stream (unknown)");
    }
    println!("Offset: {}", format_offset(args.offset, args.offset_base));
    println!();

    if let Some(hex_pattern) = args.find.as_deref() {
        let pattern = parse_hex_pattern(hex_pattern).map_err(invalid_input)?;
        println!("Searching for hex pattern: {hex_pattern}");
        return print_search_results(
            &mut reader,
            &pattern,
            args.offset,
            args.offset_base,
            false,
        );
    }

    if let Some(text_pattern) = args.find_text.as_deref() {
        if text_pattern.is_empty() {
            return Err(invalid_input("--find-text cannot be empty").into());
        }
        println!("Searching for UTF-8 text: {text_pattern:?}");
        let pattern = text_pattern.as_bytes().to_vec();
        return print_search_results(
            &mut reader,
            &pattern,
            args.offset,
            args.offset_base,
            args.ignore_case,
        );
    }

    let use_color = color_enabled(args.color);
    print_header(
        args.format,
        args.width,
        args.offset_base,
        args.group_size,
        args.interpret.map(|kind| (kind, args.endian)),
    );

    let mut buffer = vec![0u8; args.width];
    let mut current_offset = args.offset;
    let mut displayed = 0u64;
    loop {
        let count = read_row(&mut reader, &mut buffer)?;
        if count == 0 {
            break;
        }
        print_row(
            current_offset,
            &buffer[..count],
            args.width,
            args.format,
            args.offset_base,
            args.group_size,
            use_color,
            args.interpret.map(|kind| (kind, args.endian)),
        );
        current_offset = current_offset.saturating_add(count as u64);
        displayed += count as u64;
    }

    println!();
    println!("Displayed: {displayed} bytes");
    Ok(())
}

fn print_search_results(
    reader: &mut dyn Read,
    pattern: &[u8],
    start_offset: u64,
    offset_base: OffsetBase,
    ignore_case: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut printed = 0u64;
    let count = search_reader(reader, pattern, start_offset, None, ignore_case, |offset| {
        println!("Match at {}", format_offset(offset, offset_base));
        printed += 1;
        true
    })?;
    if count == 0 {
        println!("No matches found.");
    }
    println!("Matches: {printed}");
    Ok(())
}

fn open_input(
    path: &Path,
    offset: u64,
    identify: bool,
) -> io::Result<(Box<dyn Read>, Option<u64>)> {
    if path == Path::new("-") {
        let mut stdin = io::stdin();
        if identify {
            let mut prefix = [0u8; 32];
            let count = read_prefix(&mut stdin, &mut prefix)?;
            println!("File type: {}", identify_signature(&prefix[..count]));
            let chained = Cursor::new(prefix[..count].to_vec()).chain(stdin);
            let mut reader: Box<dyn Read> = Box::new(chained);
            skip_bytes(reader.as_mut(), offset)?;
            Ok((reader, None))
        } else {
            skip_bytes(&mut stdin, offset)?;
            Ok((Box::new(stdin), None))
        }
    } else {
        let mut file = File::open(path)?;
        let size = file.metadata()?.len();
        if identify {
            let mut prefix = [0u8; 32];
            let count = read_prefix(&mut file, &mut prefix)?;
            println!("File type: {}", identify_signature(&prefix[..count]));
            file.seek(SeekFrom::Start(0))?;
        }
        if offset > size {
            return Err(invalid_input(format!(
                "offset 0x{offset:X} is beyond the file size ({size} bytes)"
            )));
        }
        file.seek(SeekFrom::Start(offset))?;
        Ok((Box::new(file), Some(size)))
    }
}

fn read_prefix<R: Read>(reader: &mut R, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

fn skip_bytes<R: Read + ?Sized>(reader: &mut R, mut count: u64) -> io::Result<()> {
    let mut buffer = [0u8; 8192];
    while count > 0 {
        let requested = count.min(buffer.len() as u64) as usize;
        let read = match reader.read(&mut buffer[..requested]) {
            Ok(0) => {
                return Err(invalid_input("offset is beyond the end of standard input"));
            }
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        count -= read as u64;
    }
    Ok(())
}

fn read_row<R: Read + ?Sized>(reader: &mut R, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

fn run_diff(left_path: &Path, right_path: &Path, max_diffs: usize) -> io::Result<()> {
    let mut left = File::open(left_path)?;
    let mut right = File::open(right_path)?;
    let mut left_buffer = vec![0u8; core::READ_CHUNK_SIZE];
    let mut right_buffer = vec![0u8; core::READ_CHUNK_SIZE];
    let mut offset = 0u64;
    let mut differences = 0usize;

    println!("Comparing {} and {}", left_path.display(), right_path.display());
    println!("OFFSET       LEFT       RIGHT");

    loop {
        let left_count = read_row(&mut left, &mut left_buffer)?;
        let right_count = read_row(&mut right, &mut right_buffer)?;
        if left_count == 0 && right_count == 0 {
            break;
        }

        let count = left_count.max(right_count);
        for index in 0..count {
            let left_byte = (index < left_count).then_some(left_buffer[index]);
            let right_byte = (index < right_count).then_some(right_buffer[index]);
            if left_byte != right_byte {
                println!(
                    "{:08X}    {:>6}     {:>6}",
                    offset + index as u64,
                    left_byte.map(|byte| format!("{byte:02X}")).unwrap_or_else(|| "EOF".to_owned()),
                    right_byte.map(|byte| format!("{byte:02X}")).unwrap_or_else(|| "EOF".to_owned())
                );
                differences += 1;
                if max_diffs > 0 && differences >= max_diffs {
                    println!("Stopped after {differences} differences (--max-diffs).");
                    return Ok(());
                }
            }
        }

        offset += count as u64;
        if left_count < left_buffer.len() && right_count < right_buffer.len() {
            break;
        }
    }

    if differences == 0 {
        println!("Files are identical.");
    } else {
        println!("Differences: {differences}");
    }
    Ok(())
}

fn format_offset(offset: u64, base: OffsetBase) -> String {
    match base {
        OffsetBase::Hex => format!("0x{offset:08X}"),
        OffsetBase::Dec => offset.to_string(),
    }
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}
