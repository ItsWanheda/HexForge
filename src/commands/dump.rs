use crate::output::JsonValue;
use std::error::Error;
use std::fs;
use std::path::Path;

const MINIDUMP_SIGNATURE: u32 = 0x504D_444D;
const MAX_DUMP_BYTES: usize = 512 * 1024 * 1024;
const MAX_STREAMS: usize = 4096;
const MAX_ITEMS: usize = 100_000;
const MAX_NAME_BYTES: usize = 4096;

#[derive(Default)]
struct DumpSummary {
    streams: Vec<(u32, &'static str, u32, u32)>,
    architecture: Option<&'static str>,
    os_version: Option<String>,
    thread_ids: Vec<u32>,
    module_names: Vec<String>,
    exception: Option<(u32, u32, u64)>,
    memory_ranges: u64,
    diagnostics: Vec<String>,
}

pub fn run(path: &Path, json: bool) -> Result<(), Box<dyn Error>> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_DUMP_BYTES as u64 {
        return Err(invalid(format!(
            "minidump exceeds the {} MiB inspection limit",
            MAX_DUMP_BYTES / (1024 * 1024)
        )).into());
    }
    let bytes = fs::read(path)?;
    let summary = parse_minidump(&bytes)?;

    if json {
        let streams = summary.streams.iter().map(|(kind, name, size, rva)| {
            JsonValue::object([
                ("type", JsonValue::U64(u64::from(*kind))),
                ("name", JsonValue::string(*name)),
                ("size", JsonValue::U64(u64::from(*size))),
                ("rva", JsonValue::U64(u64::from(*rva))),
            ])
        });
        let threads = summary
            .thread_ids
            .iter()
            .take(256)
            .map(|id| JsonValue::U64(u64::from(*id)));
        let modules = summary
            .module_names
            .iter()
            .take(256)
            .map(|name| JsonValue::string(name));
        let exception = summary
            .exception
            .map(|(thread, code, address)| {
                JsonValue::object([
                    ("thread_id", JsonValue::U64(u64::from(thread))),
                    ("exception_code", JsonValue::string(format!("0x{code:08X}"))),
                    (
                        "exception_address",
                        JsonValue::string(format!("0x{address:X}")),
                    ),
                ])
            })
            .unwrap_or(JsonValue::Null);
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("dump")),
                ("file", JsonValue::string(path.display().to_string())),
                ("file_size_bytes", JsonValue::U64(bytes.len() as u64)),
                (
                    "architecture",
                    summary
                        .architecture
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null)
                ),
                (
                    "os_version",
                    summary
                        .os_version
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null)
                ),
                ("stream_count", JsonValue::U64(summary.streams.len() as u64)),
                ("streams", JsonValue::array(streams)),
                (
                    "thread_count",
                    JsonValue::U64(summary.thread_ids.len() as u64)
                ),
                ("threads_preview", JsonValue::array(threads)),
                (
                    "module_count",
                    JsonValue::U64(summary.module_names.len() as u64)
                ),
                ("modules_preview", JsonValue::array(modules)),
                ("memory_range_count", JsonValue::U64(summary.memory_ranges)),
                ("exception", exception),
                (
                    "diagnostics",
                    JsonValue::array(summary.diagnostics.into_iter().map(JsonValue::string))
                ),
                (
                    "execution",
                    JsonValue::object([
                        ("crashed_process_launched", JsonValue::Bool(false)),
                        ("process_attached", JsonValue::Bool(false)),
                        ("network_activity", JsonValue::Bool(false)),
                    ]),
                ),
            ])
            .to_json()
        );
    } else {
        println!("HexForge - Windows Minidump Inspection");
        println!("File: {}", path.display());
        println!("Size: {} bytes", bytes.len());
        println!(
            "Architecture: {}",
            summary.architecture.unwrap_or("not recorded")
        );
        if let Some(version) = summary.os_version {
            println!("OS version: {version}");
        }
        println!("Streams: {}", summary.streams.len());
        for (_, name, size, rva) in &summary.streams {
            println!("  {name}: {size} bytes at RVA 0x{rva:X}");
        }
        println!("Threads: {}", summary.thread_ids.len());
        for thread in summary.thread_ids.iter().take(256) {
            println!("  thread {thread}");
        }
        println!("Modules: {}", summary.module_names.len());
        for module in summary.module_names.iter().take(256) {
            println!("  {module}");
        }
        println!("Memory ranges: {}", summary.memory_ranges);
        if let Some((thread, code, address)) = summary.exception {
            println!("Exception: thread {thread}, code 0x{code:08X}, address 0x{address:X}");
        }
        for diagnostic in summary.diagnostics {
            println!("warning: {diagnostic}");
        }
        println!("The dump was parsed offline; the crashed process was not launched or attached.");
    }
    Ok(())
}

fn parse_minidump(bytes: &[u8]) -> Result<DumpSummary, Box<dyn Error>> {
    if bytes.len() < 32 {
        return Err(invalid("minidump header is truncated").into());
    }
    if u32_at(bytes, 0)? != MINIDUMP_SIGNATURE {
        return Err(invalid("input does not have the MDMP signature").into());
    }
    let stream_count = u32_at(bytes, 8)? as usize;
    let directory_rva = u32_at(bytes, 12)? as usize;
    if stream_count > MAX_STREAMS {
        return Err(invalid(format!(
            "minidump stream count exceeds limit {MAX_STREAMS}"
        )).into());
    }
    let directory_size = stream_count
        .checked_mul(12)
        .ok_or_else(|| invalid("stream directory size overflows"))?;
    let directory = range(bytes, directory_rva, directory_size, "stream directory")?;
    let mut summary = DumpSummary::default();

    for index in 0..stream_count {
        let offset = index * 12;
        let kind = u32_at(directory, offset)?;
        let size = u32_at(directory, offset + 4)?;
        let rva = u32_at(directory, offset + 8)?;
        range(bytes, rva as usize, size as usize, "minidump stream data")?;
        summary.streams.push((kind, stream_name(kind), size, rva));
        match kind {
            3 => parse_thread_list(bytes, rva as usize, size as usize, &mut summary)?,
            4 => parse_module_list(bytes, rva as usize, size as usize, &mut summary)?,
            5 => parse_memory_list(bytes, rva as usize, size as usize, &mut summary)?,
            6 => parse_exception_stream(bytes, rva as usize, size as usize, &mut summary)?,
            7 => parse_system_info(bytes, rva as usize, size as usize, &mut summary)?,
            9 => parse_memory64_list(bytes, rva as usize, size as usize, &mut summary)?,
            _ => {}
        }
    }
    Ok(summary)
}

fn parse_system_info(
    bytes: &[u8],
    rva: usize,
    size: usize,
    summary: &mut DumpSummary,
) -> Result<(), Box<dyn Error>> {
    if size < 32 {
        return Err(invalid(
            "minidump system-info stream is shorter than 32 bytes",
        ).into());
    }
    let stream = range(bytes, rva, size, "system-info stream")?;
    summary.architecture = Some(match u16_at(stream, 0)? {
        0 => "x86",
        5 => "ARM",
        6 => "Intel Itanium",
        9 => "x86-64",
        12 => "ARM64",
        0xFFFF => "unknown",
        _ => "other",
    });
    let major = u32_at(stream, 8)?;
    let minor = u32_at(stream, 12)?;
    let build = u32_at(stream, 16)?;
    let platform = u32_at(stream, 20)?;
    summary.os_version = Some(format!(
        "platform {platform}, version {major}.{minor}, build {build}"
    ));
    Ok(())
}

fn parse_thread_list(
    bytes: &[u8],
    rva: usize,
    size: usize,
    summary: &mut DumpSummary,
) -> Result<(), Box<dyn Error>> {
    let stream = range(bytes, rva, size, "thread-list stream")?;
    if stream.len() < 4 {
        return Err(invalid("minidump thread-list stream is truncated").into());
    }
    let count = u32_at(stream, 0)? as usize;
    if count > MAX_ITEMS {
        return Err(invalid(format!(
            "minidump thread count exceeds limit {MAX_ITEMS}"
        )).into());
    }
    let required = 4_usize
        .checked_add(
            count
                .checked_mul(48)
                .ok_or_else(|| invalid("thread-list size overflows"))?,
        )
        .ok_or_else(|| invalid("thread-list range overflows"))?;
    if required > stream.len() {
        return Err(invalid("minidump thread records exceed stream bounds").into());
    }
    for index in 0..count {
        let record = 4 + index * 48;
        let id = u32_at(stream, record)?;
        summary.thread_ids.push(id);
        let stack_size = u32_at(stream, record + 32)?;
        let stack_rva = u32_at(stream, record + 36)?;
        if stack_size > 0 {
            range(
                bytes,
                stack_rva as usize,
                stack_size as usize,
                "thread stack memory",
            )?;
        }
        let context_size = u32_at(stream, record + 40)?;
        let context_rva = u32_at(stream, record + 44)?;
        if context_size > 0 {
            range(
                bytes,
                context_rva as usize,
                context_size as usize,
                "thread context",
            )?;
        }
    }
    Ok(())
}

fn parse_module_list(
    bytes: &[u8],
    rva: usize,
    size: usize,
    summary: &mut DumpSummary,
) -> Result<(), Box<dyn Error>> {
    let stream = range(bytes, rva, size, "module-list stream")?;
    if stream.len() < 4 {
        return Err(invalid("minidump module-list stream is truncated").into());
    }
    let count = u32_at(stream, 0)? as usize;
    if count > MAX_ITEMS {
        return Err(invalid(format!(
            "minidump module count exceeds limit {MAX_ITEMS}"
        )).into());
    }
    let required = 4_usize
        .checked_add(
            count
                .checked_mul(108)
                .ok_or_else(|| invalid("module-list size overflows"))?,
        )
        .ok_or_else(|| invalid("module-list range overflows"))?;
    if required > stream.len() {
        return Err(invalid("minidump module records exceed stream bounds").into());
    }
    for index in 0..count {
        let record = 4 + index * 108;
        let name_rva = u32_at(stream, record + 20)? as usize;
        if name_rva == 0 {
            continue;
        }
        match minidump_string(bytes, name_rva) {
            Ok(name) => summary.module_names.push(name),
            Err(error) => summary
                .diagnostics
                .push(format!("module {index} name: {error}")),
        }
    }
    Ok(())
}

fn parse_memory_list(
    bytes: &[u8],
    rva: usize,
    size: usize,
    summary: &mut DumpSummary,
) -> Result<(), Box<dyn Error>> {
    let stream = range(bytes, rva, size, "memory-list stream")?;
    if stream.len() < 4 {
        return Err(invalid("minidump memory-list stream is truncated").into());
    }
    let count = u32_at(stream, 0)? as usize;
    if count > MAX_ITEMS {
        return Err(invalid(format!(
            "minidump memory range count exceeds limit {MAX_ITEMS}"
        )).into());
    }
    let required = 4_usize
        .checked_add(
            count
                .checked_mul(16)
                .ok_or_else(|| invalid("memory-list size overflows"))?,
        )
        .ok_or_else(|| invalid("memory-list range overflows"))?;
    if required > stream.len() {
        return Err(invalid("minidump memory descriptors exceed stream bounds").into());
    }
    for index in 0..count {
        let record = 4 + index * 16;
        let data_size = u32_at(stream, record + 8)? as usize;
        let data_rva = u32_at(stream, record + 12)? as usize;
        if data_size > 0 {
            range(bytes, data_rva, data_size, "memory-list payload")?;
        }
    }
    summary.memory_ranges = summary.memory_ranges.saturating_add(count as u64);
    Ok(())
}

fn parse_memory64_list(
    bytes: &[u8],
    rva: usize,
    size: usize,
    summary: &mut DumpSummary,
) -> Result<(), Box<dyn Error>> {
    let stream = range(bytes, rva, size, "memory64-list stream")?;
    if stream.len() < 16 {
        return Err(invalid("minidump memory64-list stream is truncated").into());
    }
    let count = u64_at(stream, 0)?;
    let base_rva = u64_at(stream, 8)?;
    let count = usize::try_from(count)
        .map_err(|_| invalid("memory64 range count does not fit this platform"))?;
    if count > MAX_ITEMS {
        return Err(invalid(format!(
            "minidump memory64 range count exceeds limit {MAX_ITEMS}"
        )).into());
    }
    let required = 16_usize
        .checked_add(
            count
                .checked_mul(16)
                .ok_or_else(|| invalid("memory64 descriptor size overflows"))?,
        )
        .ok_or_else(|| invalid("memory64 descriptor range overflows"))?;
    if required > stream.len() {
        return Err(invalid(
            "minidump memory64 descriptors exceed stream bounds",
        ).into());
    }
    let mut payload_size = 0_u64;
    for index in 0..count {
        let record = 16 + index * 16;
        payload_size = payload_size
            .checked_add(u64_at(stream, record + 8)?)
            .ok_or_else(|| invalid("memory64 payload size overflows"))?;
    }
    let payload_start = usize::try_from(base_rva)
        .map_err(|_| invalid("memory64 base RVA does not fit this platform"))?;
    let payload_size = usize::try_from(payload_size)
        .map_err(|_| invalid("memory64 payload does not fit this platform"))?;
    range(bytes, payload_start, payload_size, "memory64 payload")?;
    summary.memory_ranges = summary.memory_ranges.saturating_add(count as u64);
    Ok(())
}

fn parse_exception_stream(
    bytes: &[u8],
    rva: usize,
    size: usize,
    summary: &mut DumpSummary,
) -> Result<(), Box<dyn Error>> {
    if size < 168 {
        summary.diagnostics.push(
            "exception stream is shorter than the standard MINIDUMP_EXCEPTION_STREAM".to_string(),
        );
        return Ok(());
    }
    let stream = range(bytes, rva, size, "exception stream")?;
    let thread_id = u32_at(stream, 0)?;
    let exception_code = u32_at(stream, 8)?;
    let exception_address = u64_at(stream, 24)?;
    let context_size = u32_at(stream, 160)? as usize;
    let context_rva = u32_at(stream, 164)? as usize;
    if context_size > 0 {
        range(bytes, context_rva, context_size, "exception thread context")?;
    }
    summary.exception = Some((thread_id, exception_code, exception_address));
    Ok(())
}

fn minidump_string(bytes: &[u8], rva: usize) -> Result<String, Box<dyn Error>> {
    let byte_length = u32_at(bytes, rva)? as usize;
    if byte_length > MAX_NAME_BYTES || byte_length % 2 != 0 {
        return Err(invalid(
            "minidump UTF-16 string length is invalid or exceeds limit",
        ).into());
    }
    let start = rva
        .checked_add(4)
        .ok_or_else(|| invalid("minidump string offset overflows"))?;
    let encoded = range(bytes, start, byte_length, "minidump string")?;
    let units = encoded
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
    Ok(char::decode_utf16(units)
        .map(|result| result.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect())
}

fn range<'a>(bytes: &'a [u8], offset: usize, length: usize, label: &str) -> Result<&'a [u8], Box<dyn Error>> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| invalid(format!("{label} range overflows")))?;
    bytes
        .get(offset..end)
        .ok_or_else(|| invalid(format!("{label} exceeds file bounds")).into())
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, Box<dyn Error>> {
    let value = range(bytes, offset, 2, "u16 field")?;
    Ok(u16::from_le_bytes([value[0], value[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, Box<dyn Error>> {
    let value = range(bytes, offset, 4, "u32 field")?;
    Ok(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
}

fn u64_at(bytes: &[u8], offset: usize) -> Result<u64, Box<dyn Error>> {
    let value = range(bytes, offset, 8, "u64 field")?;
    Ok(u64::from_le_bytes(
        value.try_into().expect("checked eight-byte range"),
    ))
}

fn stream_name(kind: u32) -> &'static str {
    match kind {
        3 => "ThreadListStream",
        4 => "ModuleListStream",
        5 => "MemoryListStream",
        6 => "ExceptionStream",
        7 => "SystemInfoStream",
        9 => "Memory64ListStream",
        15 => "HandleDataStream",
        16 => "FunctionTableStream",
        17 => "UnloadedModuleListStream",
        19 => "MemoryInfoListStream",
        24 => "ThreadInfoListStream",
        25 => "HandleOperationListStream",
        _ => "UnknownStream",
    }
}

fn invalid(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::{parse_minidump, MINIDUMP_SIGNATURE};

    fn minimal_minidump() -> Vec<u8> {
        let mut bytes = vec![0_u8; 32 + 12 + 32];
        bytes[0..4].copy_from_slice(&MINIDUMP_SIGNATURE.to_le_bytes());
        bytes[8..12].copy_from_slice(&1_u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&32_u32.to_le_bytes());
        bytes[32..36].copy_from_slice(&7_u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&32_u32.to_le_bytes());
        bytes[40..44].copy_from_slice(&44_u32.to_le_bytes());
        bytes[44..46].copy_from_slice(&9_u16.to_le_bytes());
        bytes[52..56].copy_from_slice(&10_u32.to_le_bytes());
        bytes[56..60].copy_from_slice(&2_u32.to_le_bytes());
        bytes[60..64].copy_from_slice(&19045_u32.to_le_bytes());
        bytes[64..68].copy_from_slice(&2_u32.to_le_bytes());
        bytes
    }

    #[test]
    fn parses_system_info_architecture_and_version() {
        let report = parse_minidump(&minimal_minidump()).unwrap();
        assert_eq!(report.architecture, Some("x86-64"));
        assert!(report.os_version.unwrap().contains("10.2"));
    }

    #[test]
    fn rejects_wrong_signature_and_truncated_stream_directory() {
        assert!(parse_minidump(b"not-a-dump").is_err());
        let mut bytes = minimal_minidump();
        bytes[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_minidump(&bytes).is_err());
    }
}
