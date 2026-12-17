use super::{read_u32, StructureReport};

pub fn inspect(bytes: &[u8]) -> Option<StructureReport> {
    const PNG: &[u8] = b"\x89PNG\r\n\x1A\n";
    if !bytes.starts_with(PNG) {
        return None;
    }

    let mut fields = vec![("signature", "PNG signature found".to_string())];
    if bytes.len() < 29 || bytes.get(12..16) != Some(&b"IHDR"[..]) {
        fields.push((
            "validation",
            "truncated or missing initial IHDR chunk".to_string(),
        ));
        return Some(StructureReport {
            format: "PNG",
            fields,
        });
    }
    if read_u32(bytes, 8, false) != Some(13) {
        fields.push(("validation", "unexpected IHDR chunk length".to_string()));
        return Some(StructureReport {
            format: "PNG",
            fields,
        });
    }

    let width = read_u32(bytes, 16, false)?;
    let height = read_u32(bytes, 20, false)?;
    fields.push(("width", format!("{width} pixels")));
    fields.push(("height", format!("{height} pixels")));
    fields.push(("bit depth", bytes[24].to_string()));
    fields.push(("color type", bytes[25].to_string()));
    fields.push((
        "note",
        "header fields only; chunk CRC and image data are not validated".to_string(),
    ));
    Some(StructureReport {
        format: "PNG",
        fields,
    })
}
