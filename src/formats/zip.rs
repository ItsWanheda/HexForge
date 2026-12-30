use super::{read_u16, read_u32, StructureReport};

pub fn inspect(bytes: &[u8]) -> Option<StructureReport> {
    let mut fields = Vec::new();
    let format = if bytes.starts_with(b"PK\x03\x04") {
        fields.push(("record", "local file header".to_string()));
        if bytes.len() >= 30 {
            fields.push((
                "version needed",
                read_u16(bytes, 4, true).unwrap_or(0).to_string(),
            ));
            fields.push((
                "compression method",
                read_u16(bytes, 8, true).unwrap_or(0).to_string(),
            ));
            fields.push((
                "compressed size",
                read_u32(bytes, 18, true).unwrap_or(0).to_string(),
            ));
            fields.push((
                "uncompressed size",
                read_u32(bytes, 22, true).unwrap_or(0).to_string(),
            ));
            fields.push((
                "filename length",
                read_u16(bytes, 26, true).unwrap_or(0).to_string(),
            ));
            fields.push((
                "extra field length",
                read_u16(bytes, 28, true).unwrap_or(0).to_string(),
            ));
        } else {
            fields.push(("validation", "truncated ZIP local file header".to_string()));
        }
        "ZIP"
    } else if bytes.starts_with(b"PK\x05\x06") {
        fields.push(("record", "end of central directory".to_string()));
        "ZIP"
    } else if bytes.starts_with(b"PK\x07\x08") {
        fields.push(("record", "data descriptor".to_string()));
        "ZIP"
    } else {
        return None;
    };
    Some(StructureReport { format, fields })
}
