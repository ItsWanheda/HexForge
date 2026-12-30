use crate::output::JsonValue;
use crc32fast::hash as crc32;
use flate2::read::DeflateDecoder;
use std::borrow::Cow;
use std::error::Error;
use std::fs;
use std::io::{self, Read};
use std::path::Path;

const EOCD_SIGNATURE: &[u8; 4] = b"PK\x05\x06";
const CENTRAL_SIGNATURE: &[u8; 4] = b"PK\x01\x02";
const LOCAL_SIGNATURE: &[u8; 4] = b"PK\x03\x04";
const MAX_ARCHIVE_BYTES: usize = 128 * 1024 * 1024;
const MAX_ENTRIES: usize = 4096;
const MAX_DEPTH: usize = 4;
const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TOTAL_DECLARED_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug)]
struct Entry {
    path: String,
    depth: usize,
    compressed_size: u64,
    uncompressed_size: u64,
    method: u16,
    crc32: u32,
    crc_status: &'static str,
    detected_format: Option<&'static str>,
    nested_archive: bool,
    path_is_safe: bool,
}

#[derive(Default)]
struct ScanState {
    entries: Vec<Entry>,
    diagnostics: Vec<String>,
    total_declared_bytes: u64,
    archive_count: usize,
}

struct ArchiveEntrySource<'a> {
    local_offset: u64,
    central_offset: usize,
    central_name: &'a [u8],
    flags: u16,
    central_method: u16,
    compressed_size: u64,
    uncompressed_size: u64,
}

pub fn run(path: &Path, json: bool) -> Result<(), Box<dyn Error>> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_ARCHIVE_BYTES as u64 {
        return Err(invalid(format!(
            "archive exceeds the {} MiB inspection limit",
            MAX_ARCHIVE_BYTES / (1024 * 1024)
        ))
        .into());
    }
    let bytes = fs::read(path)?;
    let mut state = ScanState::default();
    scan_zip(&bytes, "", 0, &mut state)?;
    state.archive_count += 1;

    if json {
        let entries = state.entries.iter().map(|entry| {
            JsonValue::object([
                ("path", JsonValue::string(&entry.path)),
                ("depth", JsonValue::U64(entry.depth as u64)),
                ("compressed_size", JsonValue::U64(entry.compressed_size)),
                ("uncompressed_size", JsonValue::U64(entry.uncompressed_size)),
                ("compression", JsonValue::string(method_name(entry.method))),
                ("crc32", JsonValue::string(format!("{:08X}", entry.crc32))),
                ("crc_status", JsonValue::string(entry.crc_status)),
                (
                    "detected_format",
                    entry
                        .detected_format
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                ("nested_archive", JsonValue::Bool(entry.nested_archive)),
                ("path_is_safe", JsonValue::Bool(entry.path_is_safe)),
            ])
        });
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("archive")),
                ("file", JsonValue::string(path.display().to_string())),
                ("archive_count", JsonValue::U64(state.archive_count as u64)),
                ("entry_count", JsonValue::U64(state.entries.len() as u64)),
                (
                    "declared_uncompressed_bytes",
                    JsonValue::U64(state.total_declared_bytes)
                ),
                ("entries", JsonValue::array(entries)),
                (
                    "diagnostics",
                    JsonValue::array(state.diagnostics.iter().cloned().map(JsonValue::string))
                ),
                (
                    "limits",
                    JsonValue::object([
                        ("max_depth", JsonValue::U64(MAX_DEPTH as u64)),
                        ("max_entries", JsonValue::U64(MAX_ENTRIES as u64)),
                        ("max_entry_bytes", JsonValue::U64(MAX_ENTRY_BYTES)),
                        (
                            "max_total_declared_bytes",
                            JsonValue::U64(MAX_TOTAL_DECLARED_BYTES)
                        ),
                    ]),
                ),
                (
                    "execution",
                    JsonValue::object([
                        ("samples_executed", JsonValue::Bool(false)),
                        ("files_extracted", JsonValue::Bool(false)),
                        ("network_activity", JsonValue::Bool(false)),
                    ]),
                ),
            ])
            .to_json()
        );
    } else {
        println!("HexForge - Bounded Archive Inspection");
        println!("File: {}", path.display());
        println!("Archives visited: {}", state.archive_count);
        println!("Entries inspected: {}", state.entries.len());
        println!(
            "Declared uncompressed bytes: {}",
            state.total_declared_bytes
        );
        for entry in &state.entries {
            println!(
                "{}{} | {} | {} -> {} bytes | CRC {}",
                "  ".repeat(entry.depth),
                entry.path,
                method_name(entry.method),
                entry.compressed_size,
                entry.uncompressed_size,
                entry.crc_status
            );
            if let Some(format) = entry.detected_format {
                println!("{}detected: {format}", "  ".repeat(entry.depth + 1));
            }
            if !entry.path_is_safe {
                println!(
                    "{}unsafe archive path (not extracted)",
                    "  ".repeat(entry.depth + 1)
                );
            }
        }
        for diagnostic in &state.diagnostics {
            println!("warning: {diagnostic}");
        }
        println!("No files were extracted and no content was executed.");
    }
    Ok(())
}

fn scan_zip(
    bytes: &[u8],
    prefix: &str,
    depth: usize,
    state: &mut ScanState,
) -> Result<(), Box<dyn Error>> {
    if depth > MAX_DEPTH {
        state.diagnostics.push(format!(
            "nested archive depth limit {MAX_DEPTH} reached at {prefix}"
        ));
        return Ok(());
    }
    let (central_offset, central_size, entry_count, eocd_offset) = locate_central_directory(bytes)?;
    if entry_count > MAX_ENTRIES.saturating_sub(state.entries.len()) {
        state.diagnostics.push(format!(
            "entry limit {MAX_ENTRIES} reached at {prefix}; remaining entries skipped"
        ));
        return Ok(());
    }
    let central_end = central_offset
        .checked_add(central_size)
        .ok_or_else(|| invalid("ZIP central-directory range overflows"))?;
    if central_end > bytes.len() || central_end > eocd_offset {
        return Err(invalid(
            "ZIP central directory exceeds file bounds or overlaps the end record",
        )
        .into());
    }

    let mut cursor = central_offset;
    for _ in 0..entry_count {
        let header = bytes
            .get(cursor..cursor + 46)
            .ok_or_else(|| invalid("ZIP central-directory entry is truncated"))?;
        if header.get(..4) != Some(CENTRAL_SIGNATURE) {
            return Err(invalid("ZIP central-directory entry has an invalid signature").into());
        }
        let flags = u16_at(header, 8)?;
        let method = u16_at(header, 10)?;
        let expected_crc = u32_at(header, 16)?;
        let compressed_size = u32_at(header, 20)? as u64;
        let uncompressed_size = u32_at(header, 24)? as u64;
        let name_length = u16_at(header, 28)? as usize;
        let extra_length = u16_at(header, 30)? as usize;
        let comment_length = u16_at(header, 32)? as usize;
        let disk_number = u16_at(header, 34)?;
        let local_offset = u32_at(header, 42)? as u64;
        if disk_number != 0 {
            return Err(invalid("multi-disk ZIP entries are not supported").into());
        }
        if compressed_size == u32::MAX as u64
            || uncompressed_size == u32::MAX as u64
            || local_offset == u32::MAX as u64
        {
            state
                .diagnostics
                .push("ZIP64 entry metadata encountered; entry content not followed".to_string());
        }
        let record_size = 46_usize
            .checked_add(name_length)
            .and_then(|size| size.checked_add(extra_length))
            .and_then(|size| size.checked_add(comment_length))
            .ok_or_else(|| invalid("ZIP central-directory entry size overflows"))?;
        let record = bytes
            .get(cursor..cursor + record_size)
            .ok_or_else(|| invalid("ZIP central-directory variable fields exceed bounds"))?;
        let name_bytes = &record[46..46 + name_length];
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let full_path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}!/{name}")
        };
        let path_is_safe = safe_archive_name(&name);
        let is_directory = name.ends_with('/');
        let mut entry = Entry {
            path: full_path.clone(),
            depth,
            compressed_size,
            uncompressed_size,
            method,
            crc32: expected_crc,
            crc_status: "not_checked",
            detected_format: None,
            nested_archive: false,
            path_is_safe,
        };

        state.total_declared_bytes = state
            .total_declared_bytes
            .checked_add(uncompressed_size)
            .ok_or_else(|| invalid("aggregate uncompressed-size total overflows"))?;
        if state.total_declared_bytes > MAX_TOTAL_DECLARED_BYTES {
            state.diagnostics.push(format!(
                "aggregate declared uncompressed-size limit reached at {full_path}"
            ));
            break;
        }
        if !is_directory && uncompressed_size <= MAX_ENTRY_BYTES {
            if let Some(payload) = archive_entry_payload(
                bytes,
                ArchiveEntrySource {
                    local_offset,
                    central_offset,
                    central_name: name_bytes,
                    flags,
                    central_method: method,
                    compressed_size,
                    uncompressed_size,
                },
            )? {
                if crc32(payload.as_ref()) == expected_crc {
                    entry.crc_status = "verified";
                    entry.detected_format = detect_format(payload.as_ref());
                    if payload.starts_with(b"PK\x03\x04") && depth < MAX_DEPTH {
                        entry.nested_archive = true;
                        scan_zip(payload.as_ref(), &full_path, depth + 1, state)?;
                        state.archive_count += 1;
                    }
                } else {
                    entry.crc_status = "mismatch";
                    state.diagnostics.push(format!(
                        "CRC32 mismatch; embedded content not followed: {full_path}"
                    ));
                }
            } else if flags & 0x41 != 0 {
                state
                    .diagnostics
                    .push(format!("encrypted ZIP member not inspected: {full_path}"));
            } else if method != 0 && method != 8 {
                state.diagnostics.push(format!(
                    "compression method {} is not supported; metadata only: {full_path}",
                    method_name(method)
                ));
            }
        } else if uncompressed_size > MAX_ENTRY_BYTES {
            state.diagnostics.push(format!(
                "entry exceeds {} MiB content inspection limit: {full_path}",
                MAX_ENTRY_BYTES / (1024 * 1024)
            ));
        }
        state.entries.push(entry);
        cursor = cursor
            .checked_add(record_size)
            .ok_or_else(|| invalid("ZIP central-directory cursor overflows"))?;
    }
    if cursor > central_end {
        return Err(invalid("ZIP central-directory entries exceed declared directory size").into());
    }
    Ok(())
}

fn locate_central_directory(bytes: &[u8]) -> Result<(usize, usize, usize, usize), Box<dyn Error>> {
    if bytes.len() < 22 {
        return Err(invalid("truncated ZIP end-of-central-directory record").into());
    }
    let search_start = bytes.len().saturating_sub(22 + u16::MAX as usize);
    let eocd = (search_start..=bytes.len() - 22)
        .rev()
        .find(|offset| bytes.get(*offset..*offset + 4) == Some(EOCD_SIGNATURE))
        .ok_or_else(|| invalid("ZIP end-of-central-directory record not found"))?;
    let disk = u16_at(bytes, eocd + 4)?;
    let central_disk = u16_at(bytes, eocd + 6)?;
    let entries_on_disk = u16_at(bytes, eocd + 8)?;
    let entries_total = u16_at(bytes, eocd + 10)?;
    let central_size = u32_at(bytes, eocd + 12)?;
    let central_offset = u32_at(bytes, eocd + 16)?;
    let comment_length = u16_at(bytes, eocd + 20)? as usize;
    let eocd_end = eocd
        .checked_add(22 + comment_length)
        .ok_or_else(|| invalid("ZIP end record range overflows"))?;
    if eocd_end > bytes.len() {
        return Err(invalid("ZIP end-record comment exceeds file bounds").into());
    }
    if disk != 0 || central_disk != 0 || entries_on_disk != entries_total {
        return Err(invalid("multi-disk ZIP archives are not supported").into());
    }
    if entries_total == u16::MAX || central_size == u32::MAX || central_offset == u32::MAX {
        return Err(invalid("ZIP64 archives are not supported by this bounded reader").into());
    }
    let central_offset = central_offset as usize;
    let central_size = central_size as usize;
    let central_end = central_offset
        .checked_add(central_size)
        .ok_or_else(|| invalid("ZIP central-directory range overflows"))?;
    if central_end > eocd {
        return Err(invalid("ZIP central directory overlaps its end record").into());
    }
    Ok((central_offset, central_size, entries_total as usize, eocd))
}

fn archive_entry_payload<'a>(
    bytes: &'a [u8],
    entry: ArchiveEntrySource<'a>,
) -> Result<Option<Cow<'a, [u8]>>, Box<dyn Error>> {
    let ArchiveEntrySource {
        local_offset,
        central_offset,
        central_name,
        flags,
        central_method,
        compressed_size,
        uncompressed_size,
    } = entry;
    if flags & 0x41 != 0 || !matches!(central_method, 0 | 8) {
        return Ok(None);
    }
    if uncompressed_size > MAX_ENTRY_BYTES {
        return Ok(None);
    }
    let offset = usize::try_from(local_offset)
        .map_err(|_| invalid("ZIP local-header offset does not fit this platform"))?;
    let local_header_end = offset
        .checked_add(30)
        .ok_or_else(|| invalid("ZIP local-header range overflows"))?;
    let local = bytes
        .get(offset..local_header_end)
        .ok_or_else(|| invalid("ZIP local file header exceeds file bounds"))?;
    if local.get(..4) != Some(LOCAL_SIGNATURE) {
        return Err(invalid("ZIP local file header has an invalid signature").into());
    }
    let local_flags = u16_at(local, 6)?;
    let local_method = u16_at(local, 8)?;
    let name_length = u16_at(local, 26)? as usize;
    let extra_length = u16_at(local, 28)? as usize;
    if local_flags & 0x41 != flags & 0x41 || local_method != central_method {
        return Ok(None);
    }
    let local_name_start = offset
        .checked_add(30)
        .ok_or_else(|| invalid("ZIP local filename offset overflows"))?;
    let local_name_end = local_name_start
        .checked_add(name_length)
        .ok_or_else(|| invalid("ZIP local filename range overflows"))?;
    let local_name = bytes
        .get(local_name_start..local_name_end)
        .ok_or_else(|| invalid("ZIP local filename exceeds file bounds"))?;
    if local_name != central_name {
        return Err(
            invalid("ZIP local filename does not match its central-directory entry").into(),
        );
    }
    let payload_start = local_name_end
        .checked_add(extra_length)
        .ok_or_else(|| invalid("ZIP local payload offset overflows"))?;
    let payload_size = usize::try_from(compressed_size)
        .map_err(|_| invalid("ZIP payload size does not fit this platform"))?;
    let payload_end = payload_start
        .checked_add(payload_size)
        .ok_or_else(|| invalid("ZIP local payload range overflows"))?;
    if payload_end > central_offset {
        return Err(invalid("ZIP local payload overlaps the central directory").into());
    }
    let compressed = bytes
        .get(payload_start..payload_end)
        .ok_or_else(|| invalid("ZIP local payload exceeds file bounds"))?;

    match central_method {
        0 => {
            if compressed_size != uncompressed_size {
                return Err(invalid(
                    "stored ZIP member has inconsistent compressed and uncompressed sizes",
                )
                .into());
            }
            Ok(Some(Cow::Borrowed(compressed)))
        }
        8 => {
            let mut decoder = DeflateDecoder::new(compressed);
            let mut output = Vec::with_capacity(
                usize::try_from(uncompressed_size)
                    .unwrap_or(MAX_ENTRY_BYTES as usize)
                    .min(1024 * 1024),
            );
            decoder
                .by_ref()
                .take(MAX_ENTRY_BYTES + 1)
                .read_to_end(&mut output)?;
            if output.len() as u64 > MAX_ENTRY_BYTES {
                return Err(invalid("DEFLATE output exceeds per-entry inspection limit").into());
            }
            if output.len() as u64 != uncompressed_size {
                return Err(invalid(format!(
                    "DEFLATE size mismatch: declared {uncompressed_size}, decoded {}",
                    output.len()
                ))
                .into());
            }
            Ok(Some(Cow::Owned(output)))
        }
        _ => Ok(None),
    }
}

fn safe_archive_name(name: &str) -> bool {
    if name.starts_with('/') || name.starts_with('\\') || name.as_bytes().get(1) == Some(&b':') {
        return false;
    }
    !name.split(['/', '\\']).any(|component| component == "..")
}

fn detect_format(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"MZ") {
        Some("PE/DOS executable candidate")
    } else if bytes.starts_with(b"\x7FELF") {
        Some("ELF")
    } else if matches!(
        bytes.get(..4),
        Some([0xCE, 0xFA, 0xED, 0xFE])
            | Some([0xCF, 0xFA, 0xED, 0xFE])
            | Some([0xFE, 0xED, 0xFA, 0xCE])
            | Some([0xFE, 0xED, 0xFA, 0xCF])
            | Some([0xCA, 0xFE, 0xBA, 0xBE])
            | Some([0xCA, 0xFE, 0xBA, 0xBF])
    ) {
        Some("Mach-O")
    } else if bytes.starts_with(b"\x89PNG\r\n\x1A\n") {
        Some("PNG")
    } else if bytes.starts_with(b"%PDF-") {
        Some("PDF")
    } else if bytes.starts_with(b"PK\x03\x04") {
        Some("ZIP")
    } else {
        None
    }
}

fn method_name(method: u16) -> &'static str {
    match method {
        0 => "stored",
        8 => "deflate",
        9 => "deflate64",
        12 => "bzip2",
        14 => "LZMA",
        93 => "Zstandard",
        _ => "unsupported",
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> io::Result<u16> {
    let value = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| invalid("truncated ZIP 16-bit field"))?;
    Ok(u16::from_le_bytes([value[0], value[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> io::Result<u32> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| invalid("truncated ZIP 32-bit field"))?;
    Ok(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::{scan_zip, ScanState, MAX_ENTRY_BYTES};
    use crc32fast::hash;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn stored_zip(name: &str, data: &[u8]) -> Vec<u8> {
        let name_bytes = name.as_bytes();
        let crc = hash(data);
        let mut bytes = Vec::new();

        bytes.extend_from_slice(b"PK\x03\x04");
        bytes.extend_from_slice(&20_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&crc.to_le_bytes());
        bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(name_bytes);
        bytes.extend_from_slice(data);
        let central_offset = bytes.len() as u32;

        bytes.extend_from_slice(b"PK\x01\x02");
        bytes.extend_from_slice(&20_u16.to_le_bytes());
        bytes.extend_from_slice(&20_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&crc.to_le_bytes());
        bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(name_bytes);
        let central_size = bytes.len() as u32 - central_offset;

        bytes.extend_from_slice(b"PK\x05\x06");
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&1_u16.to_le_bytes());
        bytes.extend_from_slice(&1_u16.to_le_bytes());
        bytes.extend_from_slice(&central_size.to_le_bytes());
        bytes.extend_from_slice(&central_offset.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes
    }

    fn deflated_zip(name: &str, data: &[u8]) -> Vec<u8> {
        let name_bytes = name.as_bytes();
        let crc = hash(data);
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut bytes = Vec::new();

        bytes.extend_from_slice(b"PK\x03\x04");
        bytes.extend_from_slice(&20_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&8_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&crc.to_le_bytes());
        bytes.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(name_bytes);
        bytes.extend_from_slice(&compressed);
        let central_offset = bytes.len() as u32;

        bytes.extend_from_slice(b"PK\x01\x02");
        bytes.extend_from_slice(&20_u16.to_le_bytes());
        bytes.extend_from_slice(&20_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&8_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&crc.to_le_bytes());
        bytes.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(name_bytes);
        let central_size = bytes.len() as u32 - central_offset;

        bytes.extend_from_slice(b"PK\x05\x06");
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&1_u16.to_le_bytes());
        bytes.extend_from_slice(&1_u16.to_le_bytes());
        bytes.extend_from_slice(&central_size.to_le_bytes());
        bytes.extend_from_slice(&central_offset.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes
    }

    #[test]
    fn verifies_stored_entry_crc_and_detects_embedded_executable() {
        let payload = b"MZfixture";
        let zip = stored_zip("../sample.exe", payload);
        let mut state = ScanState::default();
        scan_zip(&zip, "", 0, &mut state).unwrap();
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.entries[0].crc_status, "verified");
        assert_eq!(
            state.entries[0].detected_format,
            Some("PE/DOS executable candidate")
        );
        assert!(!state.entries[0].path_is_safe);
    }

    #[test]
    fn recursively_inspects_nested_stored_zip_files() {
        let inner = stored_zip("nested.bin", b"\x7FELFsample");
        let outer = stored_zip("inner.zip", &inner);
        let mut state = ScanState::default();
        scan_zip(&outer, "", 0, &mut state).unwrap();
        assert_eq!(state.archive_count, 1);
        assert_eq!(state.entries.len(), 2);
        assert!(state.entries.iter().any(|entry| entry.depth == 1));
        assert!(state
            .entries
            .iter()
            .any(|entry| entry.detected_format == Some("ELF")));
    }

    #[test]
    fn recursively_inspects_deflated_nested_archives_after_crc_validation() {
        let inner = stored_zip("nested.bin", b"\x7FELFsample");
        let outer = deflated_zip("inner.zip", &inner);
        let mut state = ScanState::default();
        scan_zip(&outer, "", 0, &mut state).unwrap();
        assert_eq!(state.entries.len(), 2);
        assert!(state.entries.iter().any(|entry| entry.depth == 1));
        assert!(state.entries.iter().any(|entry| {
            entry.path == "inner.zip" && entry.crc_status == "verified" && entry.nested_archive
        }));
        assert!(state
            .entries
            .iter()
            .any(|entry| entry.detected_format == Some("ELF")));
    }

    fn first_central_entry(bytes: &[u8]) -> usize {
        bytes
            .windows(4)
            .position(|window| window == b"PK\x01\x02")
            .expect("central directory entry exists")
    }

    #[test]
    fn rejects_deflate_size_mismatch_and_local_name_mismatch() {
        let mut size_mismatch = deflated_zip("member.bin", b"bounded deflate payload");
        let central = first_central_entry(&size_mismatch);
        let declared = u32::from_le_bytes(
            size_mismatch[central + 24..central + 28]
                .try_into()
                .unwrap(),
        );
        size_mismatch[central + 24..central + 28].copy_from_slice(&(declared + 1).to_le_bytes());
        let mut state = ScanState::default();
        assert!(scan_zip(&size_mismatch, "", 0, &mut state).is_err());

        let mut name_mismatch = deflated_zip("member.bin", b"payload");
        name_mismatch[30] = b'X';
        let mut state = ScanState::default();
        assert!(scan_zip(&name_mismatch, "", 0, &mut state).is_err());
    }

    #[test]
    fn does_not_follow_nested_archive_after_crc_mismatch() {
        let inner = stored_zip("nested.bin", b"\x7FELFsample");
        let mut outer = deflated_zip("inner.zip", &inner);
        let central = first_central_entry(&outer);
        outer[central + 16] ^= 0x80;
        let mut state = ScanState::default();
        scan_zip(&outer, "", 0, &mut state).unwrap();
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.entries[0].crc_status, "mismatch");
        assert!(!state.entries[0].nested_archive);
        assert!(state
            .diagnostics
            .iter()
            .any(|message| message.contains("CRC32 mismatch")));
    }

    #[test]
    fn skips_entries_that_exceed_the_declared_uncompressed_limit() {
        let mut zip = deflated_zip("large.bin", b"tiny");
        let central = first_central_entry(&zip);
        zip[central + 24..central + 28]
            .copy_from_slice(&((MAX_ENTRY_BYTES + 1) as u32).to_le_bytes());
        let mut state = ScanState::default();
        scan_zip(&zip, "", 0, &mut state).unwrap();
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.entries[0].crc_status, "not_checked");
        assert!(state
            .diagnostics
            .iter()
            .any(|message| message.contains("content inspection limit")));
    }

    #[test]
    fn rejects_truncated_zip_and_central_directory_ranges() {
        let mut state = ScanState::default();
        assert!(scan_zip(b"PK\x03\x04", "", 0, &mut state).is_err());
    }
}
