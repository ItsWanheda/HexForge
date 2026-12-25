use super::{read_u32, StructureReport};

pub fn inspect(bytes: &[u8]) -> Option<StructureReport> {
    let magic: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    match magic {
        [0xCE, 0xFA, 0xED, 0xFE] => thin(bytes, true, false),
        [0xFE, 0xED, 0xFA, 0xCE] => thin(bytes, false, false),
        [0xCF, 0xFA, 0xED, 0xFE] => thin(bytes, true, true),
        [0xFE, 0xED, 0xFA, 0xCF] => thin(bytes, false, true),
        [0xCA, 0xFE, 0xBA, 0xBE] => universal(bytes, false, false),
        [0xBE, 0xBA, 0xFE, 0xCA] => universal(bytes, true, false),
        [0xCA, 0xFE, 0xBA, 0xBF] => universal(bytes, false, true),
        [0xBF, 0xBA, 0xFE, 0xCA] => universal(bytes, true, true),
        _ => None,
    }
}

fn thin(bytes: &[u8], little: bool, is_64: bool) -> Option<StructureReport> {
    let header_size = if is_64 { 32 } else { 28 };
    let format = if is_64 {
        "Mach-O 64-bit"
    } else {
        "Mach-O 32-bit"
    };
    let mut fields = vec![
        (
            "architecture width",
            if is_64 { "64-bit" } else { "32-bit" }.to_string(),
        ),
        (
            "byte order",
            if little {
                "little-endian"
            } else {
                "big-endian"
            }
            .to_string(),
        ),
    ];

    if bytes.len() < header_size {
        fields.push(("validation", "truncated Mach-O header".to_string()));
        return Some(StructureReport { format, fields });
    }

    let cpu_type = read_u32(bytes, 4, little)?;
    let cpu_subtype = read_u32(bytes, 8, little)?;
    let file_type = read_u32(bytes, 12, little)?;
    let load_commands = read_u32(bytes, 16, little)?;
    let load_command_bytes = read_u32(bytes, 20, little)?;
    let flags = read_u32(bytes, 24, little)?;

    fields.extend([
        ("CPU type", format!("0x{cpu_type:08X}")),
        ("CPU subtype", format!("0x{cpu_subtype:08X}")),
        ("file type", format!("0x{file_type:08X}")),
        ("load commands", load_commands.to_string()),
        ("load-command bytes", load_command_bytes.to_string()),
        ("flags", format!("0x{flags:08X}")),
    ]);
    if is_64 {
        let reserved = read_u32(bytes, 28, little)?;
        fields.push(("reserved", format!("0x{reserved:08X}")));
    }

    Some(StructureReport { format, fields })
}

fn universal(bytes: &[u8], little: bool, is_64: bool) -> Option<StructureReport> {
    let format = if is_64 {
        "Mach-O Universal Binary (64-bit table)"
    } else {
        "Mach-O Universal Binary"
    };
    let mut fields = vec![
        (
            "byte order",
            if little {
                "little-endian"
            } else {
                "big-endian"
            }
            .to_string(),
        ),
        (
            "architecture table entry size",
            if is_64 { "32 bytes" } else { "20 bytes" }.to_string(),
        ),
        (
            "note",
            "architecture table entries and embedded slices are not fully validated".to_string(),
        ),
    ];
    if bytes.len() < 8 {
        fields.push((
            "validation",
            "truncated universal-binary header".to_string(),
        ));
    } else {
        let architecture_count = read_u32(bytes, 4, little)?;
        fields.push(("architecture count", architecture_count.to_string()));
    }
    Some(StructureReport { format, fields })
}

#[cfg(test)]
mod tests {
    use super::inspect;

    #[test]
    fn recognizes_little_endian_64_bit_mach_o() {
        let mut header = vec![0_u8; 32];
        header[..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        header[4..8].copy_from_slice(&0x01000007_u32.to_le_bytes());
        header[12..16].copy_from_slice(&2_u32.to_le_bytes());
        let report = inspect(&header).unwrap();
        assert_eq!(report.format, "Mach-O 64-bit");
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| { *name == "CPU type" && value == "0x01000007" }));
    }

    #[test]
    fn recognizes_big_endian_32_bit_mach_o() {
        let mut header = vec![0_u8; 28];
        header[..4].copy_from_slice(&[0xFE, 0xED, 0xFA, 0xCE]);
        let report = inspect(&header).unwrap();
        assert_eq!(report.format, "Mach-O 32-bit");
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| { *name == "byte order" && value == "big-endian" }));
    }

    #[test]
    fn reports_truncated_mach_o_candidates() {
        let report = inspect(&[0xCF, 0xFA, 0xED, 0xFE]).unwrap();
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| { *name == "validation" && value.contains("truncated") }));
    }

    #[test]
    fn reports_truncated_universal_binary_headers() {
        let report = inspect(&[0xCA, 0xFE, 0xBA, 0xBE]).unwrap();
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| { *name == "validation" && value.contains("truncated") }));
    }

    #[test]
    fn recognizes_universal_binary_headers() {
        let report = inspect(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 2]).unwrap();
        assert_eq!(report.format, "Mach-O Universal Binary");
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| { *name == "architecture count" && value == "2" }));
    }
}
