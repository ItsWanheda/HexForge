use crate::cli::parse_number;
use crate::core::{parse_hex_pattern, search_reader};
use crossterm::{
    cursor::{Hide, MoveTo, Show},
    event::{self, Event, KeyCode},
    execute, queue,
    style::{Color, Print, ResetColor, SetForegroundColor},
    terminal::{
        disable_raw_mode, enable_raw_mode, size, Clear, ClearType, EnterAlternateScreen,
        LeaveAlternateScreen,
    },
};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub fn run(path: &Path) -> io::Result<()> {
    let mut file = File::open(path)?;
    let file_size = file.metadata()?.len();
    let mut offset = 0u64;
    let mut search_pattern: Option<Vec<u8>> = None;
    let mut match_offset: Option<u64> = None;

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    if let Err(error) = execute!(stdout, EnterAlternateScreen, Hide) {
        let _ = disable_raw_mode();
        return Err(error);
    }

    let result = (|| -> io::Result<()> {
        loop {
            let (columns, rows) = size()?;
            let visible_rows = rows.saturating_sub(3).max(1) as usize;
            render(
                &mut stdout,
                &mut file,
                path,
                file_size,
                offset,
                visible_rows,
                columns,
                search_pattern.as_deref(),
                match_offset,
            )?;

            match event::read()? {
                Event::Key(key) => match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => break,
                    KeyCode::Up => offset = offset.saturating_sub(16),
                    KeyCode::Down => offset = offset.saturating_add(16).min(file_size),
                    KeyCode::Left => offset = offset.saturating_sub(1),
                    KeyCode::Right => offset = offset.saturating_add(1).min(file_size),
                    KeyCode::PageUp => {
                        offset = offset.saturating_sub((visible_rows * 16) as u64);
                    }
                    KeyCode::PageDown => {
                        offset = offset
                            .saturating_add((visible_rows * 16) as u64)
                            .min(file_size);
                    }
                    KeyCode::Home => offset = 0,
                    KeyCode::End => {
                        offset = file_size.saturating_sub((visible_rows * 16) as u64);
                    }
                    KeyCode::Char('g') => {
                        if let Some(value) = prompt(&mut stdout, "Go to offset (decimal or 0x...): ")? {
                            if let Ok(value) = parse_number(&value) {
                                offset = value.min(file_size);
                                match_offset = None;
                            }
                        }
                    }
                    KeyCode::Char('/') => {
                        if let Some(value) = prompt(&mut stdout, "Search hex bytes: ")? {
                            match parse_hex_pattern(&value) {
                                Ok(pattern) => {
                                    search_pattern = Some(pattern);
                                    match_offset = find_next(
                                        &mut file,
                                        offset,
                                        search_pattern.as_deref().unwrap_or_default(),
                                    )?;
                                    if let Some(found) = match_offset {
                                        offset = found;
                                    }
                                }
                                Err(_) => {
                                    search_pattern = None;
                                    match_offset = None;
                                }
                            }
                        }
                    }
                    KeyCode::Char('n') => {
                        if let Some(pattern) = search_pattern.as_deref() {
                            match_offset = find_next(
                                &mut file,
                                offset.saturating_add(1),
                                pattern,
                            )?;
                            if let Some(found) = match_offset {
                                offset = found;
                            }
                        }
                    }
                    _ => {}
                },
                Event::Resize(_, _) => {}
                _ => {}
            }
        }
        Ok(())
    })();

    let restore_result = execute!(stdout, Show, LeaveAlternateScreen);
    let raw_result = disable_raw_mode();
    result?;
    restore_result?;
    raw_result?;
    Ok(())
}

fn render(
    stdout: &mut io::Stdout,
    file: &mut File,
    path: &Path,
    file_size: u64,
    offset: u64,
    visible_rows: usize,
    columns: u16,
    pattern: Option<&[u8]>,
    match_offset: Option<u64>,
) -> io::Result<()> {
    queue!(stdout, Clear(ClearType::All), MoveTo(0, 0))?;
    queue!(
        stdout,
        SetForegroundColor(Color::Cyan),
        Print("HexForge — Read-only binary viewer"),
        ResetColor
    )?;
    queue!(stdout, MoveTo(0, 1), Print(format!(
        "{} | {} bytes | offset 0x{:X}",
        path.display(), file_size, offset
    )))?;

    file.seek(SeekFrom::Start(offset))?;
    let mut current = offset;
    let mut bytes = [0u8; 16];

    for row in 0..visible_rows {
        let count = read_row(file, &mut bytes)?;
        if count == 0 {
            break;
        }
        let y = (row + 2).min(u16::MAX as usize) as u16;
        queue!(stdout, MoveTo(0, y), Print(format!("{current:08X}  ")))?;

        for (index, byte) in bytes[..count].iter().copied().enumerate() {
            let absolute = current + index as u64;
            let highlighted = match (match_offset, pattern) {
                (Some(start), Some(pattern)) => absolute >= start && absolute < start + pattern.len() as u64,
                _ => false,
            };
            if highlighted {
                queue!(stdout, SetForegroundColor(Color::Yellow))?;
            } else {
                queue!(stdout, SetForegroundColor(Color::White))?;
            }
            queue!(stdout, Print(format!("{byte:02X} ")))?;
        }
        queue!(stdout, ResetColor, Print("   "))?;

        for byte in &bytes[..count] {
            let character = if byte.is_ascii_graphic() || *byte == b' ' {
                char::from(*byte)
            } else {
                '.'
            };
            queue!(stdout, Print(character))?;
        }
        current += count as u64;
    }

    let status_y = rows_status_y(visible_rows);
    queue!(
        stdout,
        MoveTo(0, status_y),
        SetForegroundColor(Color::DarkGrey),
        Print("Arrows: navigate | PgUp/PgDn: page | g: jump | /: search hex | n: next | q: quit"),
        ResetColor
    )?;
    if columns < 45 {
        queue!(stdout, MoveTo(0, status_y.saturating_add(1)), Print("Terminal is narrow; resize for a full view."))?;
    }
    stdout.flush()
}

fn rows_status_y(visible_rows: usize) -> u16 {
    (visible_rows + 2).min(u16::MAX as usize) as u16
}

fn read_row<R: Read>(reader: &mut R, buffer: &mut [u8]) -> io::Result<usize> {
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

fn prompt(stdout: &mut io::Stdout, label: &str) -> io::Result<Option<String>> {
    let mut value = String::new();
    loop {
        let (_, rows) = size()?;
        queue!(
            stdout,
            MoveTo(0, rows.saturating_sub(1)),
            Clear(ClearType::CurrentLine),
            Print(format!("{label}{value}"))
        )?;
        stdout.flush()?;

        if let Event::Key(key) = event::read()? {
            match key.code {
                KeyCode::Enter => return Ok(Some(value)),
                KeyCode::Esc => return Ok(None),
                KeyCode::Backspace => {
                    value.pop();
                }
                KeyCode::Char(character) => value.push(character),
                _ => {}
            }
        }
    }
}

fn find_next(file: &mut File, start: u64, pattern: &[u8]) -> io::Result<Option<u64>> {
    if start >= file.metadata()?.len() {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(start))?;
    let mut found = None;
    search_reader(file, pattern, start, None, false, |offset| {
        found = Some(offset);
        false
    })?;
    Ok(found)
}
