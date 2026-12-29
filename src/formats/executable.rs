use super::model::{
    AddressMap, AddressMapping, FileOffset, RelativeVirtualAddress, ResourceLimits,
};
use super::StructureReport;
use std::io::{self, Read, Seek, SeekFrom};

const LIMITS: ResourceLimits = ResourceLimits {
    max_table_entries: 4096,
    max_table_bytes: 16 * 1024 * 1024,
    max_string_bytes: 4096,
    max_macho_architectures: 128,
};
const MAX_TABLE_ENTRIES: usize = LIMITS.max_table_entries;
const MAX_STRING_BYTES: usize = LIMITS.max_string_bytes;
const MAX_TABLE_BYTES: usize = LIMITS.max_table_bytes;

#[derive(Clone, Debug)]
struct PeSection {
    name: String,
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_offset: u32,
    characteristics: u32,
}

#[derive(Clone, Debug)]
struct ElfSection {
    name_offset: u32,
    section_type: u32,
    address: u64,
    offset: u64,
    size: u64,
    link: u32,
    entry_size: u64,
}

fn read_at<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    offset: u64,
    length: usize,
) -> io::Result<Option<Vec<u8>>> {
    let Some(end) = offset.checked_add(length as u64) else {
        return Ok(None);
    };
    if end > file_size || length > MAX_TABLE_BYTES {
        return Ok(None);
    }

    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = vec![0_u8; length];
    match file.read_exact(&mut bytes) {
        Ok(()) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(error) => Err(error),
    }
}

fn u16_at(bytes: &[u8], offset: usize, little: bool) -> Option<u16> {
    let value: [u8; 2] = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(if little {
        u16::from_le_bytes(value)
    } else {
        u16::from_be_bytes(value)
    })
}

fn u32_at(bytes: &[u8], offset: usize, little: bool) -> Option<u32> {
    let value: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(if little {
        u32::from_le_bytes(value)
    } else {
        u32::from_be_bytes(value)
    })
}

fn u64_at(bytes: &[u8], offset: usize, little: bool) -> Option<u64> {
    let value: [u8; 8] = bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(if little {
        u64::from_le_bytes(value)
    } else {
        u64::from_be_bytes(value)
    })
}

fn fixed_name(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

fn read_c_string<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    offset: u64,
) -> io::Result<Option<String>> {
    if offset >= file_size {
        return Ok(None);
    }
    let length = usize::try_from((file_size - offset).min(MAX_STRING_BYTES as u64))
        .unwrap_or(MAX_STRING_BYTES);
    let Some(bytes) = read_at(file, file_size, offset, length)? else {
        return Ok(None);
    };
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    Ok(Some(String::from_utf8_lossy(&bytes[..end]).into_owned()))
}

fn hex(value: u64) -> String {
    format!("0x{value:X}")
}

pub fn inspect<R: Read + Seek>(
    file: &mut R,
    prefix: &[u8],
    file_size: u64,
) -> io::Result<Option<StructureReport>> {
    if prefix.starts_with(b"MZ") {
        return inspect_pe(file, file_size).map(Some);
    }
    if prefix.starts_with(b"\x7FELF") {
        return inspect_elf(file, file_size).map(Some);
    }
    let Some(magic) = prefix.get(..4) else {
        return Ok(None);
    };
    match magic {
        [0xCE, 0xFA, 0xED, 0xFE]
        | [0xFE, 0xED, 0xFA, 0xCE]
        | [0xCF, 0xFA, 0xED, 0xFE]
        | [0xFE, 0xED, 0xFA, 0xCF]
        | [0xCA, 0xFE, 0xBA, 0xBE]
        | [0xBE, 0xBA, 0xFE, 0xCA]
        | [0xCA, 0xFE, 0xBA, 0xBF]
        | [0xBF, 0xBA, 0xFE, 0xCA] => inspect_macho(file, prefix, file_size).map(Some),
        _ => Ok(None),
    }
}

fn inspect_pe<R: Read + Seek>(file: &mut R, file_size: u64) -> io::Result<StructureReport> {
    let mut fields = Vec::new();
    let Some(dos) = read_at(file, file_size, 0, 64)? else {
        fields.push(("validation", "truncated DOS header".to_string()));
        return Ok(StructureReport {
            format: "MZ executable candidate",
            fields,
        });
    };
    if !dos.starts_with(b"MZ") {
        return Ok(StructureReport {
            format: "MZ executable candidate",
            fields: vec![("validation", "missing DOS signature".to_string())],
        });
    }

    let pe_offset = u32_at(&dos, 0x3C, true).unwrap_or(u32::MAX) as u64;
    fields.push(("DOS header", "MZ signature recognized".to_string()));
    fields.push(("PE header offset", hex(pe_offset)));
    let Some(coff) = read_at(file, file_size, pe_offset, 24)? else {
        fields.push((
            "validation",
            "PE/COFF header is outside the file or truncated".to_string(),
        ));
        return Ok(StructureReport {
            format: "MZ executable candidate",
            fields,
        });
    };
    if coff.get(..4) != Some(b"PE\0\0") {
        fields.push((
            "validation",
            "PE signature not found at e_lfanew".to_string(),
        ));
        return Ok(StructureReport {
            format: "MZ executable candidate",
            fields,
        });
    }

    let machine = u16_at(&coff, 4, true).unwrap_or(0);
    let section_count = usize::from(u16_at(&coff, 6, true).unwrap_or(0));
    let timestamp = u32_at(&coff, 8, true).unwrap_or(0);
    let symbol_table = u32_at(&coff, 12, true).unwrap_or(0);
    let symbol_count = u32_at(&coff, 16, true).unwrap_or(0);
    let optional_size = usize::from(u16_at(&coff, 20, true).unwrap_or(0));
    let characteristics = u16_at(&coff, 22, true).unwrap_or(0);

    fields.push((
        "machine",
        format!("{} ({})", hex(u64::from(machine)), pe_machine(machine)),
    ));
    fields.push(("COFF sections", section_count.to_string()));
    fields.push(("timestamp", hex(u64::from(timestamp))));
    fields.push((
        "COFF symbol table",
        format!(
            "offset {}, {} symbols (legacy COFF)",
            hex(u64::from(symbol_table)),
            symbol_count
        ),
    ));
    fields.push(("characteristics", hex(u64::from(characteristics))));
    if section_count > MAX_TABLE_ENTRIES {
        fields.push((
            "validation",
            format!(
                "section count {section_count} exceeds the parser limit of {MAX_TABLE_ENTRIES}"
            ),
        ));
        return Ok(StructureReport {
            format: "PE",
            fields,
        });
    }

    let optional_offset = pe_offset.saturating_add(24);
    let Some(optional) = read_at(file, file_size, optional_offset, optional_size)? else {
        fields.push((
            "validation",
            "optional header is truncated or outside the file".to_string(),
        ));
        return Ok(StructureReport {
            format: "PE",
            fields,
        });
    };
    let magic = u16_at(&optional, 0, true).unwrap_or(0);
    let is_64 = magic == 0x20B;
    let is_32 = magic == 0x10B;
    if !is_32 && !is_64 {
        fields.push((
            "validation",
            format!(
                "unsupported optional-header magic {}",
                hex(u64::from(magic))
            ),
        ));
        return Ok(StructureReport {
            format: "PE",
            fields,
        });
    }

    let directory_offset = if is_64 { 112 } else { 96 };
    let directory_count_offset = if is_64 { 108 } else { 92 };
    let entry_point = u32_at(&optional, 16, true).unwrap_or(0);
    let image_base = if is_64 {
        u64_at(&optional, 24, true).unwrap_or(0)
    } else {
        u64::from(u32_at(&optional, 28, true).unwrap_or(0))
    };
    let section_alignment = u32_at(&optional, 32, true).unwrap_or(0);
    let file_alignment = u32_at(&optional, 36, true).unwrap_or(0);
    let size_image = u32_at(&optional, 56, true).unwrap_or(0);
    let size_headers = u32_at(&optional, 60, true).unwrap_or(0);
    let subsystem = u16_at(&optional, 68, true).unwrap_or(0);
    let dll_characteristics = u16_at(&optional, 70, true).unwrap_or(0);

    fields.push((
        "optional header",
        if is_64 {
            "PE32+ (64-bit)".to_string()
        } else {
            "PE32 (32-bit)".to_string()
        },
    ));
    fields.push(("entry point RVA", hex(u64::from(entry_point))));
    fields.push(("image base", hex(image_base)));
    fields.push(("section alignment", section_alignment.to_string()));
    fields.push(("file alignment", file_alignment.to_string()));
    fields.push(("image size", format!("{} bytes", size_image)));
    fields.push(("header size", format!("{} bytes", size_headers)));
    fields.push((
        "subsystem",
        format!("{} ({})", subsystem, pe_subsystem(subsystem)),
    ));
    fields.push(("DLL characteristics", hex(u64::from(dll_characteristics))));

    let section_table_offset = optional_offset.saturating_add(optional_size as u64);
    let section_table_length = match section_count.checked_mul(40) {
        Some(length) => length,
        None => {
            fields.push(("validation", "section table length overflow".to_string()));
            return Ok(StructureReport {
                format: "PE",
                fields,
            });
        }
    };
    let sections_bytes = read_at(file, file_size, section_table_offset, section_table_length)?;
    let mut sections = Vec::new();
    let mut section_lines = Vec::new();
    if let Some(table) = sections_bytes {
        for index in 0..section_count {
            let at = index * 40;
            let name = fixed_name(&table[at..at + 8]);
            let section = PeSection {
                virtual_size: u32_at(&table, at + 8, true).unwrap_or(0),
                virtual_address: u32_at(&table, at + 12, true).unwrap_or(0),
                raw_size: u32_at(&table, at + 16, true).unwrap_or(0),
                raw_offset: u32_at(&table, at + 20, true).unwrap_or(0),
                characteristics: u32_at(&table, at + 36, true).unwrap_or(0),
                name: if name.is_empty() {
                    format!("<section-{index}>")
                } else {
                    name
                },
            };
            section_lines.push(format!(
                "{}: RVA {} | virtual {} | file {} + {} | flags {}",
                section.name,
                hex(u64::from(section.virtual_address)),
                section.virtual_size,
                hex(u64::from(section.raw_offset)),
                section.raw_size,
                hex(u64::from(section.characteristics))
            ));
            sections.push(section);
        }
    } else {
        fields.push((
            "validation",
            "section table is truncated or outside the file".to_string(),
        ));
    }
    fields.push((
        "sections",
        if section_lines.is_empty() {
            "none".to_string()
        } else {
            section_lines.join("\n")
        },
    ));

    let advertised_directories =
        u32_at(&optional, directory_count_offset, true).unwrap_or(0) as usize;
    let available_directories = optional.len().saturating_sub(directory_offset) / 8;
    let directory_count = advertised_directories.min(available_directories).min(16);
    let directory_names = [
        "export",
        "import",
        "resource",
        "exception",
        "security",
        "base relocation",
        "debug",
        "architecture",
        "global pointer",
        "TLS",
        "load configuration",
        "bound import",
        "IAT",
        "delay import",
        "CLR",
        "reserved",
    ];
    let mut directories = Vec::new();
    let mut directory_values = Vec::new();
    for (index, directory_name) in directory_names.iter().enumerate().take(directory_count) {
        let at = directory_offset + index * 8;
        let address = u32_at(&optional, at, true).unwrap_or(0);
        let size = u32_at(&optional, at + 4, true).unwrap_or(0);
        if address != 0 || size != 0 {
            directory_values.push((address, size));
            directories.push(format!(
                "{}: {} / {} bytes",
                directory_name,
                hex(u64::from(address)),
                size
            ));
        } else {
            directory_values.push((0, 0));
        }
    }
    fields.push((
        "data directories",
        if directories.is_empty() {
            "none advertised".to_string()
        } else {
            directories.join("\n")
        },
    ));

    let address_map = AddressMap::new(
        u64::from(size_headers),
        file_size,
        sections
            .iter()
            .map(|section| AddressMapping {
                virtual_start: u64::from(section.virtual_address),
                memory_size: u64::from(section.virtual_size.max(section.raw_size)),
                file_start: FileOffset(u64::from(section.raw_offset)),
                file_size: u64::from(section.raw_size),
            })
            .collect(),
    );
    let map_rva = |rva: u32, length: usize| -> Option<u64> {
        address_map
            .rva_to_file_offset(RelativeVirtualAddress(u64::from(rva)), length as u64)
            .map(|offset| offset.0)
    };

    let mut import_lines = Vec::new();
    let mut import_total = 0_usize;
    if let Some((import_rva, import_size)) = directory_values.get(1).copied() {
        if import_rva != 0 && import_size != 0 {
            if let Some(import_offset) = map_rva(import_rva, 20) {
                for descriptor_index in 0..(u64::from(import_size) / 20).min(1024) {
                    let Some(descriptor_offset) = import_offset.checked_add(descriptor_index * 20)
                    else {
                        break;
                    };
                    let Some(descriptor) = read_at(file, file_size, descriptor_offset, 20)? else {
                        break;
                    };
                    if descriptor.iter().all(|byte| *byte == 0) {
                        break;
                    }
                    let lookup_rva = u32_at(&descriptor, 0, true).unwrap_or(0);
                    let name_rva = u32_at(&descriptor, 12, true).unwrap_or(0);
                    let first_thunk = u32_at(&descriptor, 16, true).unwrap_or(0);
                    let dll_name = map_rva(name_rva, 1)
                        .map(|offset| read_c_string(file, file_size, offset))
                        .transpose()?
                        .flatten()
                        .unwrap_or_else(|| "<unreadable DLL name>".to_string());
                    let thunk_rva = if lookup_rva != 0 {
                        lookup_rva
                    } else {
                        first_thunk
                    };
                    let width = if is_64 { 8 } else { 4 };
                    let mut names = Vec::new();
                    if let Some(mut thunk_offset) = map_rva(thunk_rva, width) {
                        for _ in 0..2048 {
                            let Some(thunk) = read_at(file, file_size, thunk_offset, width)? else {
                                break;
                            };
                            let value = if is_64 {
                                u64_at(&thunk, 0, true).unwrap_or(0)
                            } else {
                                u64::from(u32_at(&thunk, 0, true).unwrap_or(0))
                            };
                            if value == 0 {
                                break;
                            }
                            let ordinal_flag = if is_64 { 1_u64 << 63 } else { 1_u64 << 31 };
                            if value & ordinal_flag != 0 {
                                names.push(format!("ordinal {}", value & 0xFFFF));
                            } else if value <= u64::from(u32::MAX) {
                                if let Some(name_offset) = map_rva(value as u32, 3) {
                                    if let Some(name_record) =
                                        read_at(file, file_size, name_offset, 2)?
                                    {
                                        if let Some(name) =
                                            read_c_string(file, file_size, name_offset + 2)?
                                        {
                                            let hint = u16_at(&name_record, 0, true).unwrap_or(0);
                                            names.push(format!("{name} (hint {hint})"));
                                        }
                                    }
                                }
                            }
                            import_total += 1;
                            thunk_offset = match thunk_offset.checked_add(width as u64) {
                                Some(value) => value,
                                None => break,
                            };
                        }
                    }
                    let preview = names
                        .iter()
                        .take(16)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ");
                    import_lines.push(format!(
                        "{dll_name}: {} imports{}",
                        names.len(),
                        if preview.is_empty() {
                            String::new()
                        } else {
                            format!(" [{preview}]")
                        }
                    ));
                }
            } else {
                fields.push((
                    "imports validation",
                    "import directory RVA cannot be mapped to file data".to_string(),
                ));
            }
        }
    }
    fields.push((
        "imports",
        if import_lines.is_empty() {
            "none parsed (directory absent or empty)".to_string()
        } else {
            format!(
                "{} imported symbols across libraries\n{}",
                import_total,
                import_lines.join("\n")
            )
        },
    ));

    let mut export_lines = Vec::new();
    if let Some((export_rva, export_size)) = directory_values.first().copied() {
        if export_rva != 0 && export_size >= 40 {
            if let Some(export_offset) = map_rva(export_rva, 40) {
                if let Some(directory) = read_at(file, file_size, export_offset, 40)? {
                    let function_count = u32_at(&directory, 20, true).unwrap_or(0);
                    let name_count = u32_at(&directory, 24, true).unwrap_or(0);
                    let names_rva = u32_at(&directory, 32, true).unwrap_or(0);
                    let ordinals_rva = u32_at(&directory, 36, true).unwrap_or(0);
                    export_lines.push(format!(
                        "{function_count} functions, {name_count} named exports"
                    ));
                    for index in 0..name_count.min(64) {
                        let name_entry =
                            map_rva(names_rva.saturating_add(index.saturating_mul(4)), 4);
                        let ordinal_entry =
                            map_rva(ordinals_rva.saturating_add(index.saturating_mul(2)), 2);
                        let (Some(name_entry), Some(ordinal_entry)) = (name_entry, ordinal_entry)
                        else {
                            break;
                        };
                        let (Some(name_bytes), Some(ordinal_bytes)) = (
                            read_at(file, file_size, name_entry, 4)?,
                            read_at(file, file_size, ordinal_entry, 2)?,
                        ) else {
                            break;
                        };
                        let name_rva = u32_at(&name_bytes, 0, true).unwrap_or(0);
                        let ordinal = u16_at(&ordinal_bytes, 0, true).unwrap_or(0);
                        if let Some(name_offset) = map_rva(name_rva, 1) {
                            if let Some(name) = read_c_string(file, file_size, name_offset)? {
                                export_lines.push(format!("{}: {name}", ordinal));
                            }
                        }
                    }
                }
            }
        }
    }
    fields.push((
        "exports",
        if export_lines.is_empty() {
            "none parsed (directory absent or empty)".to_string()
        } else {
            export_lines.join("\n")
        },
    ));

    let mut validation = Vec::new();
    for section in &sections {
        let raw_end = u64::from(section.raw_offset).checked_add(u64::from(section.raw_size));
        if raw_end.is_none_or(|end| end > file_size) {
            validation.push(format!(
                "section '{}' raw range exceeds file bounds",
                section.name
            ));
        }
    }
    if optional_size < directory_offset {
        validation.push("optional header is shorter than its fixed fields".to_string());
    }
    if !validation.is_empty() {
        fields.push(("validation", validation.join("; ")));
    } else {
        fields.push((
            "validation",
            "header and advertised section ranges passed basic bounds checks".to_string(),
        ));
    }

    Ok(StructureReport {
        format: "PE",
        fields,
    })
}

fn pe_machine(machine: u16) -> &'static str {
    match machine {
        0x014C => "x86",
        0x8664 => "x86-64",
        0x01C0 | 0x01C4 => "ARM",
        0xAA64 => "ARM64",
        0x0200 => "IA-64",
        0x5032 => "RISC-V 32",
        0x5064 => "RISC-V 64",
        _ => "unknown",
    }
}

fn pe_subsystem(subsystem: u16) -> &'static str {
    match subsystem {
        1 => "native",
        2 => "Windows GUI",
        3 => "Windows console",
        7 => "POSIX console",
        9 => "Windows CE GUI",
        10 => "EFI application",
        11 => "EFI boot service driver",
        12 => "EFI runtime driver",
        13 => "EFI ROM",
        14 => "Xbox",
        16 => "Windows boot application",
        _ => "unknown",
    }
}

fn inspect_elf<R: Read + Seek>(file: &mut R, file_size: u64) -> io::Result<StructureReport> {
    let mut fields = Vec::new();
    let Some(ident) = read_at(file, file_size, 0, 16)? else {
        return Ok(StructureReport {
            format: "ELF",
            fields: vec![("validation", "truncated ELF identification".to_string())],
        });
    };
    let class = ident[4];
    let encoding = ident[5];
    let little = encoding == 1;
    let is_64 = class == 2;
    if class != 1 && class != 2 {
        return Ok(StructureReport {
            format: "ELF",
            fields: vec![("validation", format!("unsupported ELF class {class}"))],
        });
    }
    if encoding != 1 && encoding != 2 {
        return Ok(StructureReport {
            format: "ELF",
            fields: vec![(
                "validation",
                format!("unsupported ELF data encoding {encoding}"),
            )],
        });
    }
    let header_size = if is_64 { 64 } else { 52 };
    let Some(header) = read_at(file, file_size, 0, header_size)? else {
        return Ok(StructureReport {
            format: "ELF",
            fields: vec![("validation", "truncated ELF header".to_string())],
        });
    };

    let file_type = u16_at(&header, 16, little).unwrap_or(0);
    let machine = u16_at(&header, 18, little).unwrap_or(0);
    let entry = if is_64 {
        u64_at(&header, 24, little).unwrap_or(0)
    } else {
        u64::from(u32_at(&header, 24, little).unwrap_or(0))
    };
    let phoff = if is_64 {
        u64_at(&header, 32, little).unwrap_or(0)
    } else {
        u64::from(u32_at(&header, 28, little).unwrap_or(0))
    };
    let shoff = if is_64 {
        u64_at(&header, 40, little).unwrap_or(0)
    } else {
        u64::from(u32_at(&header, 32, little).unwrap_or(0))
    };
    let phentsize = usize::from(u16_at(&header, if is_64 { 54 } else { 42 }, little).unwrap_or(0));
    let phnum = usize::from(u16_at(&header, if is_64 { 56 } else { 44 }, little).unwrap_or(0));
    let shentsize = usize::from(u16_at(&header, if is_64 { 58 } else { 46 }, little).unwrap_or(0));
    let shnum = usize::from(u16_at(&header, if is_64 { 60 } else { 48 }, little).unwrap_or(0));
    let shstrndx = usize::from(u16_at(&header, if is_64 { 62 } else { 50 }, little).unwrap_or(0));

    fields.push((
        "class",
        if is_64 {
            "64-bit (ELF64)".to_string()
        } else {
            "32-bit (ELF32)".to_string()
        },
    ));
    fields.push((
        "byte order",
        if little {
            "little-endian".to_string()
        } else {
            "big-endian".to_string()
        },
    ));
    fields.push((
        "type",
        format!("{} ({})", hex(u64::from(file_type)), elf_type(file_type)),
    ));
    fields.push((
        "machine",
        format!("{} ({})", hex(u64::from(machine)), elf_machine(machine)),
    ));
    fields.push(("entry point", hex(entry)));
    fields.push((
        "program headers",
        format!("{} entries at {}", phnum, hex(phoff)),
    ));
    fields.push((
        "section headers",
        format!("{} entries at {}", shnum, hex(shoff)),
    ));

    if phnum > MAX_TABLE_ENTRIES || shnum > MAX_TABLE_ENTRIES {
        fields.push((
            "validation",
            format!("program or section header count exceeds parser limit {MAX_TABLE_ENTRIES}"),
        ));
        return Ok(StructureReport {
            format: "ELF",
            fields,
        });
    }

    let ph_required = if is_64 { 56 } else { 32 };
    let mut segments = Vec::new();
    let mut segment_lines = Vec::new();
    if phnum > 0 {
        if phentsize < ph_required {
            fields.push((
                "program header validation",
                format!("entry size {phentsize} is smaller than required {ph_required}"),
            ));
        } else if let Some(table_len) = phentsize
            .checked_mul(phnum)
            .filter(|len| *len <= MAX_TABLE_BYTES)
        {
            if let Some(table) = read_at(file, file_size, phoff, table_len)? {
                for index in 0..phnum {
                    let at = index * phentsize;
                    let kind = u32_at(&table, at, little).unwrap_or(0);
                    let (flags, offset, address, file_bytes, memory_bytes, alignment) = if is_64 {
                        (
                            u32_at(&table, at + 4, little).unwrap_or(0),
                            u64_at(&table, at + 8, little).unwrap_or(0),
                            u64_at(&table, at + 16, little).unwrap_or(0),
                            u64_at(&table, at + 32, little).unwrap_or(0),
                            u64_at(&table, at + 40, little).unwrap_or(0),
                            u64_at(&table, at + 48, little).unwrap_or(0),
                        )
                    } else {
                        (
                            u32_at(&table, at + 24, little).unwrap_or(0),
                            u64::from(u32_at(&table, at + 4, little).unwrap_or(0)),
                            u64::from(u32_at(&table, at + 8, little).unwrap_or(0)),
                            u64::from(u32_at(&table, at + 16, little).unwrap_or(0)),
                            u64::from(u32_at(&table, at + 20, little).unwrap_or(0)),
                            u64::from(u32_at(&table, at + 28, little).unwrap_or(0)),
                        )
                    };
                    segments.push((kind, offset, address, file_bytes, memory_bytes));
                    segment_lines.push(format!(
                        "{}: type {} | flags {} | VA {} | file {} + {} | memory {} | align {}",
                        index,
                        elf_segment_type(kind),
                        hex(u64::from(flags)),
                        hex(address),
                        hex(offset),
                        file_bytes,
                        memory_bytes,
                        alignment
                    ));
                }
            } else {
                fields.push((
                    "program header validation",
                    "program header table is outside file bounds".to_string(),
                ));
            }
        } else {
            fields.push((
                "program header validation",
                "program header table size exceeds parser limit".to_string(),
            ));
        }
    }
    fields.push((
        "segments",
        if segment_lines.is_empty() {
            "none".to_string()
        } else {
            segment_lines.join("\n")
        },
    ));

    let sh_required = if is_64 { 64 } else { 40 };
    let mut sections = Vec::new();
    if shnum > 0 {
        if shentsize < sh_required {
            fields.push((
                "section header validation",
                format!("entry size {shentsize} is smaller than required {sh_required}"),
            ));
        } else if let Some(table_len) = shentsize
            .checked_mul(shnum)
            .filter(|len| *len <= MAX_TABLE_BYTES)
        {
            if let Some(table) = read_at(file, file_size, shoff, table_len)? {
                for index in 0..shnum {
                    let at = index * shentsize;
                    let (address, offset, size, link, entry_size) = if is_64 {
                        (
                            u64_at(&table, at + 16, little).unwrap_or(0),
                            u64_at(&table, at + 24, little).unwrap_or(0),
                            u64_at(&table, at + 32, little).unwrap_or(0),
                            u32_at(&table, at + 40, little).unwrap_or(0),
                            u64_at(&table, at + 56, little).unwrap_or(0),
                        )
                    } else {
                        (
                            u64::from(u32_at(&table, at + 12, little).unwrap_or(0)),
                            u64::from(u32_at(&table, at + 16, little).unwrap_or(0)),
                            u64::from(u32_at(&table, at + 20, little).unwrap_or(0)),
                            u32_at(&table, at + 24, little).unwrap_or(0),
                            u64::from(u32_at(&table, at + 36, little).unwrap_or(0)),
                        )
                    };
                    sections.push(ElfSection {
                        name_offset: u32_at(&table, at, little).unwrap_or(0),
                        section_type: u32_at(&table, at + 4, little).unwrap_or(0),
                        address,
                        offset,
                        size,
                        link,
                        entry_size,
                    });
                }
            } else {
                fields.push((
                    "section header validation",
                    "section header table is outside file bounds".to_string(),
                ));
            }
        } else {
            fields.push((
                "section header validation",
                "section header table size exceeds parser limit".to_string(),
            ));
        }
    }

    let names = sections
        .get(shstrndx)
        .and_then(|section| {
            usize::try_from(section.size)
                .ok()
                .filter(|len| *len <= MAX_TABLE_BYTES)
                .and_then(|len| read_at(file, file_size, section.offset, len).ok().flatten())
        })
        .unwrap_or_default();
    let section_name = |offset: u32| -> String {
        let start = offset as usize;
        if start >= names.len() {
            return "<invalid-name>".to_string();
        }
        let tail = &names[start..];
        let end = tail
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(tail.len());
        String::from_utf8_lossy(&tail[..end]).into_owned()
    };
    let mut section_lines = Vec::new();
    for (index, section) in sections.iter().enumerate() {
        let name = section_name(section.name_offset);
        section_lines.push(format!(
            "{}: {} | type {} | VA {} | file {} + {} | link {} | entsize {}",
            index,
            name,
            elf_section_type(section.section_type),
            hex(section.address),
            hex(section.offset),
            section.size,
            section.link,
            section.entry_size
        ));
    }
    fields.push((
        "sections",
        if section_lines.is_empty() {
            "none".to_string()
        } else {
            section_lines.join("\n")
        },
    ));

    let mut symbol_tables = Vec::new();
    let mut symbol_count = 0_u64;
    let mut symbol_preview = Vec::new();
    let mut relocation_count = 0_u64;
    let mut needed = Vec::new();
    for section in &sections {
        if section.section_type == 2 || section.section_type == 11 {
            let symbol_width = if is_64 { 24_usize } else { 16_usize };
            let entry_width = usize::try_from(section.entry_size).unwrap_or(symbol_width);
            if entry_width < symbol_width || section.link as usize >= sections.len() {
                continue;
            }
            let count = section.size / entry_width as u64;
            symbol_count = symbol_count.saturating_add(count);
            let string_section = &sections[section.link as usize];
            let string_bytes = usize::try_from(string_section.size)
                .ok()
                .filter(|len| *len <= MAX_TABLE_BYTES)
                .and_then(|len| {
                    read_at(file, file_size, string_section.offset, len)
                        .ok()
                        .flatten()
                })
                .unwrap_or_default();
            if let Some(bytes) = read_at(
                file,
                file_size,
                section.offset,
                usize::try_from(section.size.min(MAX_TABLE_BYTES as u64)).unwrap_or(0),
            )? {
                for index in 0..count.min(64) {
                    let at = index as usize * entry_width;
                    if at + symbol_width > bytes.len() {
                        break;
                    }
                    let name_offset = u32_at(&bytes, at, little).unwrap_or(0) as usize;
                    if name_offset < string_bytes.len() {
                        let tail = &string_bytes[name_offset..];
                        let end = tail
                            .iter()
                            .position(|byte| *byte == 0)
                            .unwrap_or(tail.len());
                        let name = String::from_utf8_lossy(&tail[..end]).into_owned();
                        if !name.is_empty() {
                            symbol_preview.push(name);
                        }
                    }
                }
            }
            symbol_tables.push(format!(
                "{}: {} entries ({})",
                section_name(section.name_offset),
                count,
                if section.section_type == 11 {
                    "dynamic"
                } else {
                    "static"
                }
            ));
        } else if section.section_type == 4 || section.section_type == 9 {
            let width = usize::try_from(section.entry_size).unwrap_or(0);
            if width > 0 {
                relocation_count = relocation_count.saturating_add(section.size / width as u64);
            }
        } else if section.section_type == 6 && (section.link as usize) < sections.len() {
            let strings_section = &sections[section.link as usize];
            let strings = usize::try_from(strings_section.size)
                .ok()
                .filter(|len| *len <= MAX_TABLE_BYTES)
                .and_then(|len| {
                    read_at(file, file_size, strings_section.offset, len)
                        .ok()
                        .flatten()
                })
                .unwrap_or_default();
            let entry_width =
                usize::try_from(section.entry_size).unwrap_or(if is_64 { 16 } else { 8 });
            if entry_width == 0 {
                continue;
            }
            if let Some(dynamic) = read_at(
                file,
                file_size,
                section.offset,
                usize::try_from(section.size.min(MAX_TABLE_BYTES as u64)).unwrap_or(0),
            )? {
                for at in (0..dynamic.len()).step_by(entry_width) {
                    if at + entry_width > dynamic.len() {
                        break;
                    }
                    let tag = if is_64 {
                        u64_at(&dynamic, at, little).unwrap_or(0)
                    } else {
                        u64::from(u32_at(&dynamic, at, little).unwrap_or(0))
                    };
                    let value = if is_64 {
                        u64_at(&dynamic, at + 8, little).unwrap_or(0)
                    } else {
                        u64::from(u32_at(&dynamic, at + 4, little).unwrap_or(0))
                    };
                    if tag == 0 {
                        break;
                    }
                    if tag == 1 && value < strings.len() as u64 {
                        let tail = &strings[value as usize..];
                        let end = tail
                            .iter()
                            .position(|byte| *byte == 0)
                            .unwrap_or(tail.len());
                        needed.push(String::from_utf8_lossy(&tail[..end]).into_owned());
                    }
                }
            }
        }
    }
    fields.push((
        "symbol tables",
        if symbol_tables.is_empty() {
            "none found".to_string()
        } else {
            format!(
                "{}\nTotal symbols: {}\nNames: {}",
                symbol_tables.join("\n"),
                symbol_count,
                symbol_preview.join(", ")
            )
        },
    ));
    fields.push((
        "relocations",
        format!("{relocation_count} relocation entries across REL/RELA sections"),
    ));
    fields.push((
        "shared-library dependencies",
        if needed.is_empty() {
            "none parsed".to_string()
        } else {
            needed.join(", ")
        },
    ));

    let mut validation = Vec::new();
    for segment in &segments {
        if segment
            .1
            .checked_add(segment.3)
            .is_none_or(|end| end > file_size)
        {
            validation.push(format!("segment at {} exceeds file bounds", hex(segment.1)));
        }
    }
    for section in &sections {
        if section.section_type != 8
            && section
                .offset
                .checked_add(section.size)
                .is_none_or(|end| end > file_size)
        {
            validation.push(format!(
                "section at {} exceeds file bounds",
                hex(section.offset)
            ));
        }
    }
    fields.push((
        "validation",
        if validation.is_empty() {
            "parsed tables passed basic file-range checks".to_string()
        } else {
            validation.join("; ")
        },
    ));

    Ok(StructureReport {
        format: "ELF",
        fields,
    })
}

fn elf_type(value: u16) -> &'static str {
    match value {
        1 => "relocatable",
        2 => "executable",
        3 => "shared object",
        4 => "core",
        _ => "unknown",
    }
}
fn elf_machine(value: u16) -> &'static str {
    match value {
        3 => "x86",
        40 => "ARM",
        62 => "x86-64",
        183 => "AArch64",
        243 => "RISC-V",
        8 => "MIPS",
        20 => "PowerPC",
        21 => "PowerPC64",
        _ => "unknown",
    }
}
fn elf_segment_type(value: u32) -> &'static str {
    match value {
        0 => "NULL",
        1 => "LOAD",
        2 => "DYNAMIC",
        3 => "INTERP",
        4 => "NOTE",
        5 => "SHLIB",
        6 => "PHDR",
        7 => "TLS",
        0x6474_E550 => "GNU_EH_FRAME",
        0x6474_E551 => "GNU_STACK",
        0x6474_E552 => "GNU_RELRO",
        _ => "OTHER",
    }
}
fn elf_section_type(value: u32) -> &'static str {
    match value {
        0 => "NULL",
        1 => "PROGBITS",
        2 => "SYMTAB",
        3 => "STRTAB",
        4 => "RELA",
        5 => "HASH",
        6 => "DYNAMIC",
        7 => "NOTE",
        8 => "NOBITS",
        9 => "REL",
        11 => "DYNSYM",
        14 => "INIT_ARRAY",
        15 => "FINI_ARRAY",
        16 => "PREINIT_ARRAY",
        17 => "GROUP",
        18 => "SYMTAB_SHNDX",
        _ => "OTHER",
    }
}

fn inspect_macho<R: Read + Seek>(
    file: &mut R,
    prefix: &[u8],
    file_size: u64,
) -> io::Result<StructureReport> {
    let magic: [u8; 4] = prefix[..4].try_into().unwrap_or([0; 4]);
    let fat = matches!(
        magic,
        [0xCA, 0xFE, 0xBA, 0xBE]
            | [0xBE, 0xBA, 0xFE, 0xCA]
            | [0xCA, 0xFE, 0xBA, 0xBF]
            | [0xBF, 0xBA, 0xFE, 0xCA]
    );
    if fat {
        return inspect_macho_fat(file, magic, file_size);
    }
    let little = matches!(magic, [0xCE, 0xFA, 0xED, 0xFE] | [0xCF, 0xFA, 0xED, 0xFE]);
    let is_64 = matches!(magic, [0xCF, 0xFA, 0xED, 0xFE] | [0xFE, 0xED, 0xFA, 0xCF]);
    let header_size = if is_64 { 32 } else { 28 };
    let mut fields = Vec::new();
    let Some(header) = read_at(file, file_size, 0, header_size)? else {
        return Ok(StructureReport {
            format: "Mach-O candidate",
            fields: vec![("validation", "truncated Mach-O header".to_string())],
        });
    };
    let cpu_type = u32_at(&header, 4, little).unwrap_or(0);
    let cpu_subtype = u32_at(&header, 8, little).unwrap_or(0);
    let file_type = u32_at(&header, 12, little).unwrap_or(0);
    let command_count = u32_at(&header, 16, little).unwrap_or(0) as usize;
    let command_bytes = u32_at(&header, 20, little).unwrap_or(0) as usize;
    let flags = u32_at(&header, 24, little).unwrap_or(0);
    fields.push((
        "architecture width",
        if is_64 {
            "64-bit".to_string()
        } else {
            "32-bit".to_string()
        },
    ));
    fields.push((
        "byte order",
        if little {
            "little-endian".to_string()
        } else {
            "big-endian".to_string()
        },
    ));
    fields.push((
        "CPU",
        format!("{} ({})", hex(u64::from(cpu_type)), macho_cpu(cpu_type)),
    ));
    fields.push(("CPU subtype", hex(u64::from(cpu_subtype))));
    fields.push((
        "file type",
        format!(
            "{} ({})",
            hex(u64::from(file_type)),
            macho_file_type(file_type)
        ),
    ));
    fields.push(("load commands", command_count.to_string()));
    fields.push(("load-command bytes", command_bytes.to_string()));
    fields.push(("flags", hex(u64::from(flags))));
    if command_count > MAX_TABLE_ENTRIES || command_bytes > MAX_TABLE_BYTES {
        fields.push((
            "validation",
            "load-command table exceeds parser resource limits".to_string(),
        ));
        return Ok(StructureReport {
            format: if is_64 {
                "Mach-O 64-bit"
            } else {
                "Mach-O 32-bit"
            },
            fields,
        });
    }
    let Some(commands) = read_at(file, file_size, header_size as u64, command_bytes)? else {
        fields.push((
            "validation",
            "load-command region is outside file bounds".to_string(),
        ));
        return Ok(StructureReport {
            format: if is_64 {
                "Mach-O 64-bit"
            } else {
                "Mach-O 32-bit"
            },
            fields,
        });
    };

    let mut cursor = 0_usize;
    let mut command_lines = Vec::new();
    let mut segment_lines = Vec::new();
    let mut section_count = 0_u64;
    let mut dylibs = Vec::new();
    let mut symtab: Option<(u32, u32, u32, u32)> = None;
    let mut code_signature = None;
    let mut entry_point = None;
    let mut export_trie = None;
    let mut command_errors = Vec::new();

    for index in 0..command_count {
        if cursor.checked_add(8).is_none_or(|end| end > commands.len()) {
            command_errors.push(format!("command {index} header exceeds command region"));
            break;
        }
        let command = u32_at(&commands, cursor, little).unwrap_or(0);
        let size = u32_at(&commands, cursor + 4, little).unwrap_or(0) as usize;
        if size < 8
            || cursor
                .checked_add(size)
                .is_none_or(|end| end > commands.len())
        {
            command_errors.push(format!("command {index} has invalid cmdsize {size}"));
            break;
        }
        let cmd = &commands[cursor..cursor + size];
        command_lines.push(format!(
            "{}: {} ({})",
            index,
            hex(u64::from(command)),
            macho_command(command)
        ));
        match command {
            0x1 | 0x19 => {
                let segment_name = fixed_name(cmd.get(8..24).unwrap_or(&[]));
                let (
                    vm_address,
                    vm_size,
                    file_offset,
                    file_bytes,
                    nsects,
                    sections_start,
                    section_width,
                ) = if command == 0x19 {
                    (
                        u64_at(cmd, 24, little).unwrap_or(0),
                        u64_at(cmd, 32, little).unwrap_or(0),
                        u64_at(cmd, 40, little).unwrap_or(0),
                        u64_at(cmd, 48, little).unwrap_or(0),
                        u32_at(cmd, 64, little).unwrap_or(0) as usize,
                        72,
                        80,
                    )
                } else {
                    (
                        u64::from(u32_at(cmd, 24, little).unwrap_or(0)),
                        u64::from(u32_at(cmd, 28, little).unwrap_or(0)),
                        u64::from(u32_at(cmd, 32, little).unwrap_or(0)),
                        u64::from(u32_at(cmd, 36, little).unwrap_or(0)),
                        u32_at(cmd, 48, little).unwrap_or(0) as usize,
                        56,
                        68,
                    )
                };
                segment_lines.push(format!(
                    "{segment_name}: VA {} | VM size {} | file {} + {}",
                    hex(vm_address),
                    vm_size,
                    hex(file_offset),
                    file_bytes
                ));
                if file_offset
                    .checked_add(file_bytes)
                    .is_none_or(|end| end > file_size)
                {
                    command_errors.push(format!(
                        "segment {segment_name} file range exceeds file bounds"
                    ));
                }
                if nsects > MAX_TABLE_ENTRIES {
                    command_errors
                        .push(format!("{segment_name} section count exceeds parser limit"));
                } else {
                    for section_index in 0..nsects {
                        let at = sections_start + section_index * section_width;
                        if at
                            .checked_add(section_width)
                            .is_none_or(|end| end > cmd.len())
                        {
                            command_errors
                                .push(format!("{segment_name} section table is truncated"));
                            break;
                        }
                        let section_name = fixed_name(&cmd[at..at + 16]);
                        let section_segment = fixed_name(&cmd[at + 16..at + 32]);
                        let (address, section_size, offset, relocations, section_flags) =
                            if command == 0x19 {
                                (
                                    u64_at(cmd, at + 32, little).unwrap_or(0),
                                    u64_at(cmd, at + 40, little).unwrap_or(0),
                                    u64::from(u32_at(cmd, at + 48, little).unwrap_or(0)),
                                    u32_at(cmd, at + 60, little).unwrap_or(0),
                                    u32_at(cmd, at + 64, little).unwrap_or(0),
                                )
                            } else {
                                (
                                    u64::from(u32_at(cmd, at + 32, little).unwrap_or(0)),
                                    u64::from(u32_at(cmd, at + 36, little).unwrap_or(0)),
                                    u64::from(u32_at(cmd, at + 40, little).unwrap_or(0)),
                                    u32_at(cmd, at + 52, little).unwrap_or(0),
                                    u32_at(cmd, at + 56, little).unwrap_or(0),
                                )
                            };
                        segment_lines.push(format!("  {section_segment},{section_name}: VA {} | size {} | file {} | relocations {} | flags {}", hex(address), section_size, hex(offset), relocations, hex(u64::from(section_flags))));
                        let section_type = section_flags & 0xFF;
                        if !matches!(section_type, 0x01 | 0x0C | 0x12)
                            && offset
                                .checked_add(section_size)
                                .is_none_or(|end| end > file_size)
                        {
                            command_errors.push(format!("section {section_segment},{section_name} file range exceeds file bounds"));
                        }
                        section_count += 1;
                    }
                }
            }
            0xC | 0x8000_0018 | 0x8000_001F | 0x8000_0023 => {
                let name_offset = u32_at(cmd, 8, little).unwrap_or(0) as usize;
                if name_offset < cmd.len() {
                    let name = fixed_name(&cmd[name_offset..]);
                    if !name.is_empty() {
                        dylibs.push(name);
                    }
                }
            }
            0x2 if size >= 24 => {
                symtab = Some((
                    u32_at(cmd, 8, little).unwrap_or(0),
                    u32_at(cmd, 12, little).unwrap_or(0),
                    u32_at(cmd, 16, little).unwrap_or(0),
                    u32_at(cmd, 20, little).unwrap_or(0),
                ));
            }
            0x1D if size >= 16 => {
                code_signature = Some((
                    u32_at(cmd, 8, little).unwrap_or(0),
                    u32_at(cmd, 12, little).unwrap_or(0),
                ));
            }
            0x8000_0028 if size >= 24 => {
                entry_point = Some(u64_at(cmd, 8, little).unwrap_or(0));
            }
            0x8000_0033 if size >= 16 => {
                export_trie = Some((
                    u32_at(cmd, 8, little).unwrap_or(0),
                    u32_at(cmd, 12, little).unwrap_or(0),
                ));
            }
            _ => {}
        }
        cursor += size;
    }
    fields.push(("load-command list", command_lines.join("\n")));
    fields.push((
        "segments and sections",
        if segment_lines.is_empty() {
            "none parsed".to_string()
        } else {
            segment_lines.join("\n")
        },
    ));
    fields.push(("section count", section_count.to_string()));
    fields.push((
        "linked dylibs",
        if dylibs.is_empty() {
            "none parsed".to_string()
        } else {
            dylibs.join("\n")
        },
    ));
    if let Some(entry) = entry_point {
        fields.push(("entry-point file offset", hex(entry)));
    }
    if let Some((offset, size)) = code_signature {
        fields.push((
            "code signature",
            format!("file offset {} | {} bytes", hex(u64::from(offset)), size),
        ));
    }
    if let Some((offset, size)) = export_trie {
        fields.push((
            "export trie",
            format!("file offset {} | {} bytes", hex(u64::from(offset)), size),
        ));
    }

    if let Some((symbol_offset, symbol_count, string_offset, string_size)) = symtab {
        let width = if is_64 { 16_usize } else { 12_usize };
        let count = usize::try_from(symbol_count)
            .unwrap_or(MAX_TABLE_ENTRIES * 16)
            .min(MAX_TABLE_ENTRIES * 16);
        let bytes_to_read = count.saturating_mul(width);
        let symbols = read_at(file, file_size, u64::from(symbol_offset), bytes_to_read)?;
        let strings = read_at(
            file,
            file_size,
            u64::from(string_offset),
            (string_size as usize).min(MAX_TABLE_BYTES),
        )?;
        let mut names = Vec::new();
        if let (Some(symbols), Some(strings)) = (symbols, strings) {
            for index in 0..count.min(128) {
                let at = index * width;
                let name_index = u32_at(&symbols, at, little).unwrap_or(0) as usize;
                if name_index == 0 || name_index >= strings.len() {
                    continue;
                }
                let tail = &strings[name_index..];
                let end = tail
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(tail.len());
                let name = String::from_utf8_lossy(&tail[..end]).into_owned();
                if !name.is_empty() {
                    names.push(name);
                }
            }
        }
        fields.push((
            "symbol table",
            format!("{symbol_count} symbols; names: {}", names.join(", ")),
        ));
    } else {
        fields.push(("symbol table", "LC_SYMTAB not present".to_string()));
    }
    fields.push((
        "validation",
        if command_errors.is_empty() {
            "load-command boundaries passed basic bounds checks".to_string()
        } else {
            command_errors.join("; ")
        },
    ));
    Ok(StructureReport {
        format: if is_64 {
            "Mach-O 64-bit"
        } else {
            "Mach-O 32-bit"
        },
        fields,
    })
}

fn inspect_macho_fat<R: Read + Seek>(
    file: &mut R,
    magic: [u8; 4],
    file_size: u64,
) -> io::Result<StructureReport> {
    let little = matches!(magic, [0xBE, 0xBA, 0xFE, 0xCA] | [0xBF, 0xBA, 0xFE, 0xCA]);
    let is_64 = matches!(magic, [0xCA, 0xFE, 0xBA, 0xBF] | [0xBF, 0xBA, 0xFE, 0xCA]);
    let mut fields = Vec::new();
    let Some(header) = read_at(file, file_size, 0, 8)? else {
        return Ok(StructureReport {
            format: "Mach-O Universal Binary",
            fields: vec![("validation", "truncated fat header".to_string())],
        });
    };
    let count = u32_at(&header, 4, little).unwrap_or(0) as usize;
    let entry_width = if is_64 { 32_usize } else { 20_usize };
    fields.push(("architecture count", count.to_string()));
    fields.push((
        "architecture table",
        if is_64 {
            "fat_arch_64".to_string()
        } else {
            "fat_arch".to_string()
        },
    ));
    if count > 128 {
        fields.push((
            "validation",
            "universal architecture count exceeds limit 128".to_string(),
        ));
        return Ok(StructureReport {
            format: "Mach-O Universal Binary",
            fields,
        });
    }
    let table_len = count.saturating_mul(entry_width);
    let Some(table) = read_at(file, file_size, 8, table_len)? else {
        fields.push((
            "validation",
            "universal architecture table is truncated".to_string(),
        ));
        return Ok(StructureReport {
            format: "Mach-O Universal Binary",
            fields,
        });
    };
    let mut architectures = Vec::new();
    let mut validation = Vec::new();
    for index in 0..count {
        let at = index * entry_width;
        let cpu = u32_at(&table, at, little).unwrap_or(0);
        let subtype = u32_at(&table, at + 4, little).unwrap_or(0);
        let (offset, size) = if is_64 {
            (
                u64_at(&table, at + 8, little).unwrap_or(0),
                u64_at(&table, at + 16, little).unwrap_or(0),
            )
        } else {
            (
                u64::from(u32_at(&table, at + 8, little).unwrap_or(0)),
                u64::from(u32_at(&table, at + 12, little).unwrap_or(0)),
            )
        };
        if offset.checked_add(size).is_none_or(|end| end > file_size) {
            validation.push(format!("architecture slice {index} exceeds file bounds"));
        }
        architectures.push(format!(
            "{}: {} ({}) | subtype {} | offset {} | size {}",
            index,
            macho_cpu(cpu),
            hex(u64::from(cpu)),
            hex(u64::from(subtype)),
            hex(offset),
            size
        ));
    }
    fields.push(("architectures", architectures.join("\n")));
    fields.push((
        "validation",
        if validation.is_empty() {
            "architecture slices passed basic file-range checks".to_string()
        } else {
            validation.join("; ")
        },
    ));
    Ok(StructureReport {
        format: "Mach-O Universal Binary",
        fields,
    })
}

fn macho_cpu(value: u32) -> &'static str {
    match value {
        7 => "x86",
        0x0100_0007 => "x86-64",
        12 => "ARM",
        0x0100_000C => "ARM64",
        18 => "PowerPC",
        0x0100_0012 => "PowerPC64",
        _ => "unknown",
    }
}
fn macho_file_type(value: u32) -> &'static str {
    match value {
        1 => "object",
        2 => "executable",
        3 => "fixed VM library",
        4 => "core",
        5 => "preload",
        6 => "dylib",
        7 => "dynamic linker",
        8 => "bundle",
        9 => "dylib stub",
        10 => "DSYM",
        11 => "kext bundle",
        _ => "unknown",
    }
}
fn macho_command(value: u32) -> &'static str {
    match value & 0x7FFF_FFFF {
        1 => "LC_SEGMENT",
        2 => "LC_SYMTAB",
        3 => "LC_SYMSEG",
        4 => "LC_THREAD",
        5 => "LC_UNIXTHREAD",
        6 => "LC_LOADFVMLIB",
        7 => "LC_IDFVMLIB",
        8 => "LC_IDENT",
        9 => "LC_FVMFILE",
        10 => "LC_PREPAGE",
        11 => "LC_DYSYMTAB",
        12 => "LC_LOAD_DYLIB",
        13 => "LC_ID_DYLIB",
        14 => "LC_LOAD_DYLINKER",
        15 => "LC_ID_DYLINKER",
        16 => "LC_PREBOUND_DYLIB",
        17 => "LC_ROUTINES",
        18 => "LC_SUB_FRAMEWORK",
        19 => "LC_SUB_UMBRELLA",
        20 => "LC_SUB_CLIENT",
        21 => "LC_SUB_LIBRARY",
        22 => "LC_TWOLEVEL_HINTS",
        23 => "LC_PREBIND_CKSUM",
        25 => "LC_SEGMENT_64",
        27 => "LC_UUID",
        29 => "LC_CODE_SIGNATURE",
        30 => "LC_SEGMENT_SPLIT_INFO",
        32 => "LC_REEXPORT_DYLIB",
        33 => "LC_LAZY_LOAD_DYLIB",
        34 => "LC_ENCRYPTION_INFO",
        36 => "LC_DYLD_INFO",
        38 => "LC_VERSION_MIN_MACOSX",
        39 => "LC_VERSION_MIN_IPHONEOS",
        40 => "LC_FUNCTION_STARTS",
        42 => "LC_DATA_IN_CODE",
        43 => "LC_SOURCE_VERSION",
        50 => "LC_BUILD_VERSION",
        _ => "LC_OTHER",
    }
}

#[cfg(test)]
mod tests {
    use super::{inspect, read_at};
    use std::fs::{self, File};
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temporary_file(bytes: &[u8]) -> (PathBuf, File) {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hexforge-executable-{}-{id}.bin",
            std::process::id()
        ));
        let mut output = File::create(&path).expect("create fixture");
        output.write_all(bytes).expect("write fixture");
        drop(output);
        let input = File::open(&path).expect("open fixture");
        (path, input)
    }

    #[test]
    fn pe32_plus_reports_sections_and_checked_metadata() {
        let mut bytes = vec![0_u8; 0x400];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
        bytes[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&240_u16.to_le_bytes());
        let optional = 0x98;
        bytes[optional..optional + 2].copy_from_slice(&0x20B_u16.to_le_bytes());
        bytes[optional + 16..optional + 20].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[optional + 24..optional + 32].copy_from_slice(&0x140000000_u64.to_le_bytes());
        bytes[optional + 32..optional + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[optional + 36..optional + 40].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[optional + 56..optional + 60].copy_from_slice(&0x2000_u32.to_le_bytes());
        bytes[optional + 60..optional + 64].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[optional + 108..optional + 112].copy_from_slice(&16_u32.to_le_bytes());
        let section = optional + 240;
        bytes[section..section + 8].copy_from_slice(b".text\0\0\0");
        bytes[section + 8..section + 12].copy_from_slice(&0x100_u32.to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section + 36..section + 40].copy_from_slice(&0x60000020_u32.to_le_bytes());
        let prefix = bytes[..64].to_vec();
        let size = bytes.len() as u64;
        let (path, mut file) = temporary_file(&bytes);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();
        assert_eq!(report.format, "PE");
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| *name == "optional header" && value.contains("PE32+")));
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| *name == "sections" && value.contains(".text")));
        drop(file);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn parses_elf64_program_and_section_headers() {
        let mut bytes = vec![0_u8; 0x200];
        bytes[..4].copy_from_slice(b"\x7FELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x401000_u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
        bytes[40..48].copy_from_slice(&120_u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());
        bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());
        bytes[60..62].copy_from_slice(&1_u16.to_le_bytes());
        bytes[64..68].copy_from_slice(&1_u32.to_le_bytes());
        bytes[68..72].copy_from_slice(&5_u32.to_le_bytes());
        bytes[72..80].copy_from_slice(&0_u64.to_le_bytes());
        bytes[80..88].copy_from_slice(&0x400000_u64.to_le_bytes());
        bytes[96..104].copy_from_slice(&0x200_u64.to_le_bytes());
        bytes[104..112].copy_from_slice(&0x200_u64.to_le_bytes());
        bytes[112..120].copy_from_slice(&0x1000_u64.to_le_bytes());
        let prefix = bytes[..64].to_vec();
        let size = bytes.len() as u64;
        let (path, mut file) = temporary_file(&bytes);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();
        assert_eq!(report.format, "ELF");
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| *name == "segments" && value.contains("LOAD")));
        drop(file);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_reads_that_cross_file_bounds() {
        let bytes = b"abc";
        let (path, mut file) = temporary_file(bytes);
        assert!(read_at(&mut file, 3, 2, 2).unwrap().is_none());
        drop(file);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn malformed_pe_candidate_returns_validation_instead_of_panicking() {
        let bytes = b"MZ";
        let prefix = bytes.to_vec();
        let (path, mut file) = temporary_file(bytes);
        let report = inspect(&mut file, &prefix, bytes.len() as u64)
            .unwrap()
            .unwrap();
        assert!(report.fields.iter().any(|(name, _)| *name == "validation"));
        drop(file);
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn rejects_malformed_macho_load_command_sizes() {
        let mut bytes = vec![0_u8; 40];
        bytes[..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        bytes[4..8].copy_from_slice(&0x01000007_u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&2_u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&1_u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&8_u32.to_le_bytes());
        bytes[32..36].copy_from_slice(&1_u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&4_u32.to_le_bytes());
        let prefix = bytes[..bytes.len().min(64)].to_vec();
        let size = bytes.len() as u64;
        let (path, mut file) = temporary_file(&bytes);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();
        assert_eq!(report.format, "Mach-O 64-bit");
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| *name == "validation" && value.contains("invalid cmdsize")));
        drop(file);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn parses_universal_macho_architecture_slices() {
        let mut bytes = vec![0_u8; 0x60];
        bytes[..4].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
        bytes[4..8].copy_from_slice(&1_u32.to_be_bytes());
        bytes[8..12].copy_from_slice(&0x01000007_u32.to_be_bytes());
        bytes[12..16].copy_from_slice(&3_u32.to_be_bytes());
        bytes[16..20].copy_from_slice(&0x40_u32.to_be_bytes());
        bytes[20..24].copy_from_slice(&0x20_u32.to_be_bytes());
        let prefix = bytes[..64].to_vec();
        let size = bytes.len() as u64;
        let (path, mut file) = temporary_file(&bytes);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();
        assert_eq!(report.format, "Mach-O Universal Binary");
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| *name == "architectures" && value.contains("x86-64")));
        drop(file);
        fs::remove_file(path).unwrap();
    }
}
