pub mod elf;
pub mod macho;
pub mod pe;
pub mod png;
pub mod zip;

use crate::io_utils::{open_read, read_up_to};
use std::io;
use std::path::Path;

#[derive(Debug)]
pub struct StructureReport {
    pub format: &'static str,
    pub fields: Vec<(&'static str, String)>,
}

pub fn inspect(path: &Path) -> io::Result<Vec<StructureReport>> {
    let mut file = open_read(path)?;
    let mut prefix = [0_u8; 64];
    let count = read_up_to(&mut file, &mut prefix)?;
    let header = &prefix[..count];

    let mut reports = Vec::new();
    if let Some(report) = elf::inspect(header) {
        reports.push(report);
    }
    if let Some(report) = macho::inspect(header) {
        reports.push(report);
    }
    if let Some(report) = pe::inspect(&mut file, header)? {
        reports.push(report);
    }
    if let Some(report) = png::inspect(header) {
        reports.push(report);
    }
    if let Some(report) = zip::inspect(header) {
        reports.push(report);
    }
    if header.starts_with(b"%PDF-") {
        let version = header
            .get(5..8)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .unwrap_or("unknown");
        reports.push(StructureReport {
            format: "PDF",
            fields: vec![
                ("version", version.to_string()),
                (
                    "header",
                    "PDF header recognized; document objects are not parsed".to_string(),
                ),
            ],
        });
    }
    Ok(reports)
}

pub(crate) fn read_u16(bytes: &[u8], offset: usize, little: bool) -> Option<u16> {
    let pair: [u8; 2] = bytes.get(offset..offset + 2)?.try_into().ok()?;
    Some(if little {
        u16::from_le_bytes(pair)
    } else {
        u16::from_be_bytes(pair)
    })
}

pub(crate) fn read_u32(bytes: &[u8], offset: usize, little: bool) -> Option<u32> {
    let part: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(if little {
        u32::from_le_bytes(part)
    } else {
        u32::from_be_bytes(part)
    })
}

pub(crate) fn read_u64(bytes: &[u8], offset: usize, little: bool) -> Option<u64> {
    let part: [u8; 8] = bytes.get(offset..offset + 8)?.try_into().ok()?;
    Some(if little {
        u64::from_le_bytes(part)
    } else {
        u64::from_be_bytes(part)
    })
}
