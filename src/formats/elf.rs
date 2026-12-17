use super::{read_u16, read_u32, read_u64, StructureReport};

pub fn inspect(bytes: &[u8]) -> Option<StructureReport> {
    if !bytes.starts_with(b"\x7FELF") {
        return None;
    }

    let class = *bytes.get(4)?;
    let data = *bytes.get(5)?;
    let little = data == 1;
    let class_name = match class {
        1 => "32-bit",
        2 => "64-bit",
        _ => "unknown class",
    };
    let endian_name = match data {
        1 => "little-endian",
        2 => "big-endian",
        _ => "unknown byte order",
    };

    let mut fields = vec![
        ("class", class_name.to_string()),
        ("byte order", endian_name.to_string()),
    ];
    if !(class == 1 || class == 2) || !(data == 1 || data == 2) {
        fields.push((
            "validation",
            "unsupported ELF class or byte-order marker".to_string(),
        ));
        return Some(StructureReport {
            format: "ELF",
            fields,
        });
    }

    if bytes.len() < if class == 1 { 52 } else { 64 } {
        fields.push(("validation", "truncated ELF header".to_string()));
        return Some(StructureReport {
            format: "ELF",
            fields,
        });
    }

    let file_type = read_u16(bytes, 16, little)?;
    let machine = read_u16(bytes, 18, little)?;
    let entry = if class == 1 {
        u64::from(read_u32(bytes, 24, little)?)
    } else {
        read_u64(bytes, 24, little)?
    };
    let header_size = read_u16(bytes, if class == 1 { 40 } else { 52 }, little)?;

    fields.push(("type", format!("0x{file_type:04X}")));
    fields.push(("machine", format!("0x{machine:04X}")));
    fields.push(("entry point", format!("0x{entry:X}")));
    fields.push(("header size", format!("{header_size} bytes")));
    Some(StructureReport {
        format: "ELF",
        fields,
    })
}
