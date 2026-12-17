use super::{read_u16, StructureReport};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

pub fn inspect(file: &mut File, prefix: &[u8]) -> io::Result<Option<StructureReport>> {
    if !prefix.starts_with(b"MZ") {
        return Ok(None);
    }

    let mut fields = vec![("DOS header", "MZ signature found".to_string())];
    let Some(offset_bytes) = prefix.get(0x3C..0x40) else {
        fields.push(("validation", "truncated DOS header".to_string()));
        return Ok(Some(StructureReport {
            format: "MZ executable candidate",
            fields,
        }));
    };
    let pe_offset = u64::from(u32::from_le_bytes([
        offset_bytes[0],
        offset_bytes[1],
        offset_bytes[2],
        offset_bytes[3],
    ]));

    file.seek(SeekFrom::Start(pe_offset))?;
    let mut header = [0_u8; 24];
    if let Err(error) = file.read_exact(&mut header) {
        if error.kind() != io::ErrorKind::UnexpectedEof {
            return Err(error);
        }
        fields.push((
            "PE signature",
            "truncated at the declared DOS header offset".to_string(),
        ));
        return Ok(Some(StructureReport {
            format: "MZ executable candidate",
            fields,
        }));
    }
    if !header.starts_with(b"PE\0\0") {
        fields.push((
            "PE signature",
            "not found at the DOS header offset".to_string(),
        ));
        return Ok(Some(StructureReport {
            format: "MZ executable candidate",
            fields,
        }));
    }

    let machine = read_u16(&header, 4, true).unwrap_or(0);
    let sections = read_u16(&header, 6, true).unwrap_or(0);
    let optional_size = read_u16(&header, 20, true).unwrap_or(0);
    let characteristics = read_u16(&header, 22, true).unwrap_or(0);
    fields.clear();
    fields.push(("PE header offset", format!("0x{pe_offset:X}")));
    fields.push(("machine", format!("0x{machine:04X}")));
    fields.push(("sections", sections.to_string()));
    fields.push(("optional header size", format!("{optional_size} bytes")));
    fields.push(("characteristics", format!("0x{characteristics:04X}")));
    Ok(Some(StructureReport {
        format: "PE",
        fields,
    }))
}
