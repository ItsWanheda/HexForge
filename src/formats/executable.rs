use super::model::{
    AddressMap, AddressMapping, FileOffset, RelativeVirtualAddress, ResourceLimits,
};
use super::StructureReport;
use std::collections::HashSet;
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
const MAX_DETAILED_TABLE_BYTES: usize = 4 * 1024 * 1024;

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
    info: u32,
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
        .unwrap_or(bytes.len())
        .min(MAX_STRING_BYTES);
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
    if let Some(expected_64) = pe_machine_expected_class(machine) {
        if expected_64 != is_64 {
            fields.push((
                "validation",
                format!(
                    "{} machine is inconsistent with {} optional-header class",
                    pe_machine(machine),
                    if is_64 { "PE32+" } else { "PE32" }
                ),
            ));
            return Ok(StructureReport {
                format: "PE",
                fields,
            });
        }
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
    let mut import_budget = 8192_usize;
    if let Some((import_rva, import_size)) = directory_values.get(1).copied() {
        if import_rva != 0 && import_size != 0 {
            if map_rva(import_rva, 20).is_some() {
                for descriptor_index in 0..(u64::from(import_size) / 20).min(1024) {
                    let Some(descriptor_rva) = descriptor_index
                        .checked_mul(20)
                        .and_then(|delta| u64::from(import_rva).checked_add(delta))
                        .and_then(|value| u32::try_from(value).ok())
                    else {
                        break;
                    };
                    let Some(descriptor_offset) = map_rva(descriptor_rva, 20) else {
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
                    if map_rva(thunk_rva, width).is_some() {
                        for thunk_index in 0..2048.min(import_budget) {
                            let Some(current_thunk_rva) = u64::from(thunk_rva)
                                .checked_add((thunk_index * width) as u64)
                                .and_then(|value| u32::try_from(value).ok())
                            else {
                                break;
                            };
                            let Some(thunk_offset) = map_rva(current_thunk_rva, width) else {
                                break;
                            };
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
                            import_budget = import_budget.saturating_sub(1);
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
                    let ordinal_base = u32_at(&directory, 16, true).unwrap_or(0);
                    let function_count = u32_at(&directory, 20, true).unwrap_or(0);
                    let name_count = u32_at(&directory, 24, true).unwrap_or(0);
                    let names_rva = u32_at(&directory, 32, true).unwrap_or(0);
                    let ordinals_rva = u32_at(&directory, 36, true).unwrap_or(0);
                    export_lines.push(format!(
                        "{function_count} functions, {name_count} named exports"
                    ));
                    for index in 0..name_count.min(64) {
                        let Some(name_entry_rva) = index
                            .checked_mul(4)
                            .and_then(|delta| names_rva.checked_add(delta))
                        else {
                            export_lines.push("export name-table RVA overflow".to_string());
                            break;
                        };
                        let Some(ordinal_entry_rva) = index
                            .checked_mul(2)
                            .and_then(|delta| ordinals_rva.checked_add(delta))
                        else {
                            export_lines.push("export ordinal-table RVA overflow".to_string());
                            break;
                        };
                        let name_entry = map_rva(name_entry_rva, 4);
                        let ordinal_entry = map_rva(ordinal_entry_rva, 2);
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
                                if u32::from(ordinal) >= function_count {
                                    export_lines.push(format!(
                                        "invalid ordinal index {} (function count {})",
                                        ordinal, function_count
                                    ));
                                } else {
                                    if let Some(export_ordinal) =
                                        ordinal_base.checked_add(u32::from(ordinal))
                                    {
                                        export_lines.push(format!("{export_ordinal}: {name}"));
                                    } else {
                                        export_lines.push(format!(
                                            "export ordinal overflow for name {name}"
                                        ));
                                    }
                                }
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

    let mut directory_validation = Vec::new();
    if let Some((resource_rva, resource_size)) = directory_values.get(2).copied() {
        if resource_rva != 0 && resource_size != 0 {
            let (resources, errors) =
                pe_resource_report(file, file_size, &address_map, resource_rva, resource_size)?;
            fields.push((
                "resources",
                if resources.is_empty() {
                    "resource directory present; no leaf entries parsed".to_string()
                } else {
                    resources.join("\n")
                },
            ));
            directory_validation.extend(errors);
        }
    }

    if let Some((certificate_offset, certificate_size)) = directory_values.get(4).copied() {
        if certificate_offset != 0 && certificate_size != 0 {
            let (certificates, errors) =
                pe_certificate_report(file, file_size, certificate_offset, certificate_size)?;
            fields.push((
                "certificates",
                if certificates.is_empty() {
                    "certificate table present; no entries parsed".to_string()
                } else {
                    certificates.join("\n")
                },
            ));
            directory_validation.extend(errors);
        }
    }

    if let Some((relocation_rva, relocation_size)) = directory_values.get(5).copied() {
        if relocation_rva != 0 && relocation_size != 0 {
            let (count, preview, errors) = pe_relocation_report(
                file,
                file_size,
                &address_map,
                relocation_rva,
                relocation_size,
            )?;
            fields.push((
                "base relocations",
                format!(
                    "{count} non-ABSOLUTE entries{}",
                    if preview.is_empty() {
                        String::new()
                    } else {
                        format!("\n{}", preview.join("\n"))
                    }
                ),
            ));
            directory_validation.extend(errors);
        }
    }

    if let Some((debug_rva, debug_size)) = directory_values.get(6).copied() {
        if debug_rva != 0 && debug_size != 0 {
            let (debug_entries, errors) =
                pe_debug_report(file, file_size, &address_map, debug_rva, debug_size)?;
            fields.push((
                "debug directory",
                if debug_entries.is_empty() {
                    "debug directory present; no entries parsed".to_string()
                } else {
                    debug_entries.join("\n")
                },
            ));
            directory_validation.extend(errors);
        }
    }

    if let Some((tls_rva, tls_size)) = directory_values.get(9).copied() {
        if tls_rva != 0 && tls_size != 0 {
            let (tls_entries, errors) = pe_tls_report(
                file,
                file_size,
                &address_map,
                tls_rva,
                tls_size,
                is_64,
                image_base,
            )?;
            fields.push((
                "TLS",
                if tls_entries.is_empty() {
                    "TLS directory present; no fields parsed".to_string()
                } else {
                    tls_entries.join("\n")
                },
            ));
            directory_validation.extend(errors);
        }
    }

    if let Some((load_config_rva, load_config_size)) = directory_values.get(10).copied() {
        if load_config_rva != 0 && load_config_size != 0 {
            let (config_entries, errors) = pe_load_config_report(
                file,
                file_size,
                &address_map,
                load_config_rva,
                load_config_size,
                is_64,
            )?;
            fields.push((
                "load configuration",
                if config_entries.is_empty() {
                    "load-configuration directory present; no fields parsed".to_string()
                } else {
                    config_entries.join("\n")
                },
            ));
            directory_validation.extend(errors);
        }
    }

    if let Some((exception_rva, exception_size)) = directory_values.get(3).copied() {
        if exception_rva != 0 && exception_size != 0 {
            let (entries, errors) = pe_exception_report(
                file,
                file_size,
                &address_map,
                exception_rva,
                exception_size,
                machine,
            )?;
            fields.push((
                "exception and unwind data",
                if entries.is_empty() {
                    "exception directory present; no records parsed".to_string()
                } else {
                    entries.join("\n")
                },
            ));
            directory_validation.extend(errors);
        }
    }

    if let Some((bound_rva, bound_size)) = directory_values.get(11).copied() {
        if bound_rva != 0 && bound_size != 0 {
            let (entries, errors) =
                pe_bound_import_report(file, file_size, &address_map, bound_rva, bound_size)?;
            fields.push((
                "bound imports",
                if entries.is_empty() {
                    "bound-import directory present; no entries parsed".to_string()
                } else {
                    entries.join("\n")
                },
            ));
            directory_validation.extend(errors);
        }
    }

    if let Some((delay_rva, delay_size)) = directory_values.get(13).copied() {
        if delay_rva != 0 && delay_size != 0 {
            let (entries, errors) = pe_delay_import_report(
                file,
                file_size,
                &address_map,
                delay_rva,
                delay_size,
                is_64,
                image_base,
            )?;
            fields.push((
                "delay imports",
                if entries.is_empty() {
                    "delay-import directory present; no entries parsed".to_string()
                } else {
                    entries.join("\n")
                },
            ));
            directory_validation.extend(errors);
        }
    }

    if let Some((clr_rva, clr_size)) = directory_values.get(14).copied() {
        if clr_rva != 0 && clr_size != 0 {
            let (entries, errors) =
                pe_clr_report(file, file_size, &address_map, clr_rva, clr_size)?;
            fields.push((
                "CLR metadata",
                if entries.is_empty() {
                    "CLR directory present; no header fields parsed".to_string()
                } else {
                    entries.join("\n")
                },
            ));
            directory_validation.extend(errors);
        }
    }

    let (rich_entries, rich_errors) = pe_rich_header_report(file, file_size, pe_offset)?;
    if !rich_entries.is_empty() || !rich_errors.is_empty() {
        fields.push((
            "Rich header",
            if rich_entries.is_empty() {
                "no Rich header entries parsed".to_string()
            } else {
                rich_entries.join("\n")
            },
        ));
    }
    directory_validation.extend(rich_errors);

    let certificate_range = directory_values
        .get(4)
        .copied()
        .filter(|(offset, size)| *offset != 0 && *size != 0);
    let (overlay, overlay_errors) =
        pe_overlay_report(file_size, size_headers, &sections, certificate_range);
    fields.push(("overlay", overlay));
    directory_validation.extend(overlay_errors);

    let mut validation = directory_validation;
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

fn read_pe_rva<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    address_map: &AddressMap,
    rva: u32,
    length: usize,
) -> io::Result<Option<Vec<u8>>> {
    let Some(offset) =
        address_map.rva_to_file_offset(RelativeVirtualAddress(u64::from(rva)), length as u64)
    else {
        return Ok(None);
    };
    read_at(file, file_size, offset.0, length)
}

fn pe_resource_id(value: u16, is_root: bool) -> String {
    if !is_root {
        return format!("#{value}");
    }
    match value {
        1 => "CURSOR".to_string(),
        2 => "BITMAP".to_string(),
        3 => "ICON".to_string(),
        4 => "MENU".to_string(),
        5 => "DIALOG".to_string(),
        6 => "STRING".to_string(),
        7 => "FONTDIR".to_string(),
        8 => "FONT".to_string(),
        9 => "ACCELERATOR".to_string(),
        10 => "RCDATA".to_string(),
        11 => "MESSAGETABLE".to_string(),
        12 => "GROUP_CURSOR".to_string(),
        14 => "GROUP_ICON".to_string(),
        16 => "VERSION".to_string(),
        17 => "DLGINCLUDE".to_string(),
        19 => "PLUGPLAY".to_string(),
        20 => "VXD".to_string(),
        21 => "ANICURSOR".to_string(),
        22 => "ANIICON".to_string(),
        23 => "HTML".to_string(),
        24 => "MANIFEST".to_string(),
        _ => format!("#{value}"),
    }
}

fn pe_resource_name<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    address_map: &AddressMap,
    root_rva: u32,
    resource_size: u32,
    value: u32,
    is_root: bool,
) -> io::Result<String> {
    if value & 0x8000_0000 == 0 {
        return Ok(pe_resource_id((value & 0xFFFF) as u16, is_root));
    }

    let relative = value & 0x7FFF_FFFF;
    if u64::from(relative).saturating_add(2) > u64::from(resource_size) {
        return Ok("<invalid resource name>".to_string());
    }
    let Some(string_rva) = root_rva.checked_add(relative) else {
        return Ok("<overflowing resource name>".to_string());
    };
    let Some(length_bytes) = read_pe_rva(file, file_size, address_map, string_rva, 2)? else {
        return Ok("<unmapped resource name>".to_string());
    };
    let character_count = usize::from(u16_at(&length_bytes, 0, true).unwrap_or(0));
    if character_count > 256 {
        return Ok("<resource name exceeds 256 UTF-16 units>".to_string());
    }
    let byte_length = character_count.saturating_mul(2);
    if u64::from(relative)
        .checked_add(2)
        .and_then(|value| value.checked_add(byte_length as u64))
        .is_none_or(|end| end > u64::from(resource_size))
    {
        return Ok("<resource name exceeds directory bounds>".to_string());
    }
    let Some(data_rva) = string_rva.checked_add(2) else {
        return Ok("<overflowing resource name>".to_string());
    };
    let Some(bytes) = read_pe_rva(file, file_size, address_map, data_rva, byte_length)? else {
        return Ok("<unmapped resource name>".to_string());
    };
    let units = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect::<Vec<_>>();
    Ok(String::from_utf16_lossy(&units))
}

struct PeResourceWalker<'a, R> {
    file: &'a mut R,
    file_size: u64,
    address_map: &'a AddressMap,
    root_rva: u32,
    resource_size: u32,
    visited: HashSet<u32>,
    total_entries: usize,
    output: Vec<String>,
    errors: Vec<String>,
}

impl<R: Read + Seek> PeResourceWalker<'_, R> {
    fn visit(&mut self, relative: u32, depth: usize, path: &mut Vec<String>) -> io::Result<()> {
        if depth > 3 || self.output.len() >= 128 {
            return Ok(());
        }
        if !self.visited.insert(relative) {
            self.errors.push(format!(
                "resource directory cycle or duplicate at {}",
                hex(u64::from(relative))
            ));
            return Ok(());
        }
        if u64::from(relative).saturating_add(16) > u64::from(self.resource_size) {
            self.errors
                .push("resource directory header exceeds directory bounds".to_string());
            return Ok(());
        }
        let Some(directory_rva) = self.root_rva.checked_add(relative) else {
            self.errors
                .push("resource directory RVA overflow".to_string());
            return Ok(());
        };
        let Some(header) = read_pe_rva(
            self.file,
            self.file_size,
            self.address_map,
            directory_rva,
            16,
        )?
        else {
            self.errors
                .push("resource directory header cannot be mapped".to_string());
            return Ok(());
        };
        let named = usize::from(u16_at(&header, 12, true).unwrap_or(0));
        let ids = usize::from(u16_at(&header, 14, true).unwrap_or(0));
        let count = named.saturating_add(ids);
        let allowed = MAX_TABLE_ENTRIES
            .saturating_sub(self.total_entries)
            .min(count);
        if allowed < count {
            self.errors
                .push("resource directory traversal reached the 4096-entry limit".to_string());
        }

        for index in 0..allowed {
            let Some(entry_relative) = relative
                .checked_add(16)
                .and_then(|value| value.checked_add((index as u32).saturating_mul(8)))
            else {
                self.errors
                    .push("resource entry offset overflow".to_string());
                break;
            };
            if u64::from(entry_relative).saturating_add(8) > u64::from(self.resource_size) {
                self.errors
                    .push("resource entry exceeds directory bounds".to_string());
                break;
            }
            let Some(entry_rva) = self.root_rva.checked_add(entry_relative) else {
                self.errors.push("resource entry RVA overflow".to_string());
                break;
            };
            let Some(entry) =
                read_pe_rva(self.file, self.file_size, self.address_map, entry_rva, 8)?
            else {
                self.errors
                    .push("resource entry cannot be mapped".to_string());
                break;
            };
            let name_value = u32_at(&entry, 0, true).unwrap_or(0);
            let target = u32_at(&entry, 4, true).unwrap_or(0);
            let name = pe_resource_name(
                self.file,
                self.file_size,
                self.address_map,
                self.root_rva,
                self.resource_size,
                name_value,
                depth == 0,
            )?;
            self.total_entries = self.total_entries.saturating_add(1);
            path.push(name);

            let target_relative = target & 0x7fff_ffff;
            if target & 0x8000_0000 != 0 {
                self.visit(target_relative, depth + 1, path)?;
            } else if u64::from(target_relative).saturating_add(16) > u64::from(self.resource_size)
            {
                self.errors.push(format!(
                    "resource data entry for {} exceeds directory bounds",
                    path.join("/")
                ));
            } else if let Some(data_entry_rva) = self.root_rva.checked_add(target_relative) {
                if let Some(data_entry) = read_pe_rva(
                    self.file,
                    self.file_size,
                    self.address_map,
                    data_entry_rva,
                    16,
                )? {
                    let data_rva = u32_at(&data_entry, 0, true).unwrap_or(0);
                    let data_size = u32_at(&data_entry, 4, true).unwrap_or(0);
                    let code_page = u32_at(&data_entry, 8, true).unwrap_or(0);
                    let mapped = data_size == 0
                        || self
                            .address_map
                            .rva_to_file_offset(
                                RelativeVirtualAddress(u64::from(data_rva)),
                                u64::from(data_size),
                            )
                            .is_some();
                    self.output.push(format!(
                        "{} -> RVA {} | {} bytes | code page {}{}",
                        path.join("/"),
                        hex(u64::from(data_rva)),
                        data_size,
                        code_page,
                        if mapped {
                            ""
                        } else {
                            " | data RVA is not file-backed"
                        }
                    ));
                    if !mapped {
                        self.errors.push(format!(
                            "resource data RVA {} is not file-backed",
                            hex(u64::from(data_rva))
                        ));
                    }
                } else {
                    self.errors
                        .push("resource data entry cannot be mapped".to_string());
                }
            }

            path.pop();
            if self.output.len() >= 128 {
                break;
            }
        }
        Ok(())
    }
}

fn pe_resource_report<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    address_map: &AddressMap,
    root_rva: u32,
    resource_size: u32,
) -> io::Result<(Vec<String>, Vec<String>)> {
    let mut walker = PeResourceWalker {
        file,
        file_size,
        address_map,
        root_rva,
        resource_size: resource_size.min(MAX_TABLE_BYTES as u32),
        visited: HashSet::new(),
        total_entries: 0,
        output: Vec::new(),
        errors: Vec::new(),
    };
    if resource_size as usize > MAX_TABLE_BYTES {
        walker.errors.push(format!(
            "resource directory size exceeds {} byte parser limit",
            MAX_TABLE_BYTES
        ));
    }
    walker.visit(0, 0, &mut Vec::new())?;
    Ok((walker.output, walker.errors))
}

fn pe_relocation_report<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    address_map: &AddressMap,
    rva: u32,
    directory_size: u32,
) -> io::Result<(u64, Vec<String>, Vec<String>)> {
    let mut count = 0_u64;
    let mut preview = Vec::new();
    let mut errors = Vec::new();
    let Some(mut offset) = address_map
        .rva_to_file_offset(RelativeVirtualAddress(u64::from(rva)), 8)
        .map(|value| value.0)
    else {
        errors.push("base-relocation directory RVA cannot be mapped".to_string());
        return Ok((count, preview, errors));
    };
    let mut remaining = u64::from(directory_size);
    let mut blocks = 0;
    while remaining >= 8 && blocks < 2048 && count < 65_536 {
        let Some(header) = read_at(file, file_size, offset, 8)? else {
            errors.push("base-relocation block header is truncated".to_string());
            break;
        };
        let page_rva = u32_at(&header, 0, true).unwrap_or(0);
        let block_size = u32_at(&header, 4, true).unwrap_or(0);
        if block_size < 8 || block_size % 2 != 0 || u64::from(block_size) > remaining {
            errors.push(format!("invalid base-relocation block size {block_size}"));
            break;
        }
        let entry_count = (block_size as usize - 8) / 2;
        let Some(entries_offset) = offset.checked_add(8) else {
            errors.push("base-relocation entry offset overflow".to_string());
            break;
        };
        let Some(entries) = read_at(
            file,
            file_size,
            entries_offset,
            entry_count.saturating_mul(2),
        )?
        else {
            errors.push("base-relocation entries are truncated".to_string());
            break;
        };
        for index in 0..entry_count {
            let item = u16_at(&entries, index * 2, true).unwrap_or(0);
            let kind = item >> 12;
            let delta = u32::from(item & 0x0FFF);
            if kind == 0 {
                continue;
            }
            count = count.saturating_add(1);
            if preview.len() < 64 {
                let target = page_rva.checked_add(delta);
                preview.push(format!(
                    "{} at {}",
                    pe_relocation_type(kind),
                    target
                        .map(|value| hex(u64::from(value)))
                        .unwrap_or_else(|| "<overflow>".to_string())
                ));
            }
        }
        offset = match offset.checked_add(u64::from(block_size)) {
            Some(value) => value,
            None => {
                errors.push("base-relocation block offset overflow".to_string());
                break;
            }
        };
        remaining -= u64::from(block_size);
        blocks += 1;
    }
    if blocks >= 2048 || count >= 65_536 {
        errors.push("base-relocation traversal reached its safety limit".to_string());
    }
    Ok((count, preview, errors))
}

fn pe_relocation_type(value: u16) -> &'static str {
    match value {
        1 => "HIGH",
        2 => "LOW",
        3 => "HIGHLOW",
        4 => "HIGHADJ",
        5 => "MIPS_JMPADDR/ARM_MOV32",
        7 => "THUMB_MOV32",
        10 => "DIR64",
        _ => "UNKNOWN",
    }
}

fn pe_certificate_report<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    offset: u32,
    size: u32,
) -> io::Result<(Vec<String>, Vec<String>)> {
    let mut entries = Vec::new();
    let mut errors = Vec::new();
    let mut cursor = u64::from(offset);
    let mut remaining = u64::from(size);
    for index in 0..128 {
        if remaining < 8 {
            break;
        }
        let Some(header) = read_at(file, file_size, cursor, 8)? else {
            errors.push("WIN_CERTIFICATE header is outside file bounds".to_string());
            break;
        };
        let length = u64::from(u32_at(&header, 0, true).unwrap_or(0));
        let revision = u16_at(&header, 4, true).unwrap_or(0);
        let certificate_type = u16_at(&header, 6, true).unwrap_or(0);
        if length < 8 || length > remaining {
            errors.push(format!("invalid WIN_CERTIFICATE length {length}"));
            break;
        }
        entries.push(format!(
            "{}: {} bytes | revision {} | type {} ({})",
            index,
            length,
            hex(u64::from(revision)),
            hex(u64::from(certificate_type)),
            match certificate_type {
                1 => "X.509",
                2 => "PKCS#7 signed data",
                _ => "unknown",
            }
        ));
        let aligned = length.saturating_add(7) & !7;
        if aligned > remaining {
            if length == remaining {
                break;
            }
            errors.push("WIN_CERTIFICATE alignment exceeds certificate table".to_string());
            break;
        }
        cursor = match cursor.checked_add(aligned) {
            Some(value) => value,
            None => {
                errors.push("certificate offset overflow".to_string());
                break;
            }
        };
        remaining -= aligned;
    }
    if remaining > 0 && entries.len() == 128 {
        errors.push("certificate table traversal reached 128-entry limit".to_string());
    }
    Ok((entries, errors))
}

fn pe_debug_report<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    address_map: &AddressMap,
    rva: u32,
    size: u32,
) -> io::Result<(Vec<String>, Vec<String>)> {
    let mut lines = Vec::new();
    let mut errors = Vec::new();
    let entries = (size as usize / 28).min(128);
    if size as usize / 28 > 128 {
        errors.push("debug directory exceeds 128-entry preview limit".to_string());
    }
    let Some(offset) = address_map
        .rva_to_file_offset(RelativeVirtualAddress(u64::from(rva)), 28)
        .map(|value| value.0)
    else {
        errors.push("debug directory RVA cannot be mapped".to_string());
        return Ok((lines, errors));
    };
    for index in 0..entries {
        let Some(entry_offset) = offset.checked_add((index * 28) as u64) else {
            errors.push("debug directory offset overflow".to_string());
            break;
        };
        let Some(entry) = read_at(file, file_size, entry_offset, 28)? else {
            errors.push("debug directory entry is truncated".to_string());
            break;
        };
        let timestamp = u32_at(&entry, 4, true).unwrap_or(0);
        let kind = u32_at(&entry, 12, true).unwrap_or(0);
        let data_size = u32_at(&entry, 16, true).unwrap_or(0);
        let data_rva = u32_at(&entry, 20, true).unwrap_or(0);
        let raw_offset = u32_at(&entry, 24, true).unwrap_or(0);
        let mut detail = format!(
            "type {} | {} bytes | timestamp {}",
            kind,
            data_size,
            hex(u64::from(timestamp))
        );
        if kind == 2 && data_size >= 24 {
            if let Some(codeview) = read_at(
                file,
                file_size,
                u64::from(raw_offset),
                (data_size as usize).min(MAX_STRING_BYTES),
            )? {
                if codeview.starts_with(b"RSDS") && codeview.len() >= 24 {
                    let age = u32_at(&codeview, 20, true).unwrap_or(0);
                    let path = fixed_name(&codeview[24..]);
                    detail.push_str(&format!(" | CodeView RSDS age {age} | PDB {path}"));
                } else if codeview.starts_with(b"NB10") && codeview.len() >= 16 {
                    let age = u32_at(&codeview, 12, true).unwrap_or(0);
                    let path = fixed_name(&codeview[16..]);
                    detail.push_str(&format!(" | CodeView NB10 age {age} | PDB {path}"));
                }
            } else {
                errors.push("CodeView debug payload exceeds file bounds".to_string());
            }
        } else if data_size > 0
            && data_rva != 0
            && address_map
                .rva_to_file_offset(RelativeVirtualAddress(u64::from(data_rva)), 1)
                .is_none()
        {
            errors.push("debug payload RVA is not file-backed".to_string());
        }
        lines.push(detail);
    }
    Ok((lines, errors))
}

fn pe_tls_report<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    address_map: &AddressMap,
    rva: u32,
    size: u32,
    is_64: bool,
    image_base: u64,
) -> io::Result<(Vec<String>, Vec<String>)> {
    let mut lines = Vec::new();
    let mut errors = Vec::new();
    let required = if is_64 { 40 } else { 24 };
    if size < required {
        errors.push(format!("TLS directory is shorter than {required} bytes"));
        return Ok((lines, errors));
    }
    let Some(directory) = read_pe_rva(file, file_size, address_map, rva, required as usize)? else {
        errors.push("TLS directory RVA cannot be mapped".to_string());
        return Ok((lines, errors));
    };
    let pointer = |bytes: &[u8], offset: usize| -> u64 {
        if is_64 {
            u64_at(bytes, offset, true).unwrap_or(0)
        } else {
            u64::from(u32_at(bytes, offset, true).unwrap_or(0))
        }
    };
    let raw_start = pointer(&directory, 0);
    let raw_end = pointer(&directory, if is_64 { 8 } else { 4 });
    let index_va = pointer(&directory, if is_64 { 16 } else { 8 });
    let callbacks_va = pointer(&directory, if is_64 { 24 } else { 12 });
    let zero_fill = u32_at(&directory, if is_64 { 32 } else { 16 }, true).unwrap_or(0);
    let characteristics = u32_at(&directory, if is_64 { 36 } else { 20 }, true).unwrap_or(0);
    lines.push(format!(
        "raw data VA {}..{} | index VA {} | zero fill {} | characteristics {}",
        hex(raw_start),
        hex(raw_end),
        hex(index_va),
        zero_fill,
        hex(u64::from(characteristics))
    ));
    if callbacks_va != 0 {
        let Some(callback_rva) = callbacks_va
            .checked_sub(image_base)
            .and_then(|value| u32::try_from(value).ok())
        else {
            errors.push("TLS callback array VA cannot be converted to an image RVA".to_string());
            return Ok((lines, errors));
        };
        let width = if is_64 { 8 } else { 4 };
        let Some(mut offset) = address_map
            .rva_to_file_offset(RelativeVirtualAddress(u64::from(callback_rva)), width)
            .map(|value| value.0)
        else {
            errors.push("TLS callback array cannot be mapped".to_string());
            return Ok((lines, errors));
        };
        let mut callbacks = Vec::new();
        for _ in 0..128 {
            let Some(bytes) = read_at(file, file_size, offset, width as usize)? else {
                errors.push("TLS callback array is truncated".to_string());
                break;
            };
            let callback_va = if is_64 {
                u64_at(&bytes, 0, true).unwrap_or(0)
            } else {
                u64::from(u32_at(&bytes, 0, true).unwrap_or(0))
            };
            if callback_va == 0 {
                break;
            }
            callbacks.push(hex(callback_va));
            offset = match offset.checked_add(width) {
                Some(value) => value,
                None => {
                    errors.push("TLS callback array offset overflow".to_string());
                    break;
                }
            };
        }
        if !callbacks.is_empty() {
            lines.push(format!("callbacks: {}", callbacks.join(", ")));
        }
    }
    Ok((lines, errors))
}

fn pe_load_config_report<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    address_map: &AddressMap,
    rva: u32,
    size: u32,
    is_64: bool,
) -> io::Result<(Vec<String>, Vec<String>)> {
    let mut lines = Vec::new();
    let mut errors = Vec::new();
    let read_size = (size as usize).min(256);
    let Some(config) = read_pe_rva(file, file_size, address_map, rva, read_size)? else {
        errors.push("load-configuration directory cannot be mapped".to_string());
        return Ok((lines, errors));
    };
    if config.len() < 4 {
        errors.push("load-configuration directory is truncated".to_string());
        return Ok((lines, errors));
    }
    let declared_size = u32_at(&config, 0, true).unwrap_or(0) as usize;
    lines.push(format!("declared structure size: {declared_size} bytes"));
    let (cookie_offset, guard_flags_offset, pointer_width) =
        if is_64 { (88, 144, 8) } else { (60, 88, 4) };
    if config.len() >= cookie_offset + pointer_width {
        let cookie = if is_64 {
            u64_at(&config, cookie_offset, true).unwrap_or(0)
        } else {
            u64::from(u32_at(&config, cookie_offset, true).unwrap_or(0))
        };
        lines.push(format!("security cookie VA: {}", hex(cookie)));
    }
    if config.len() >= guard_flags_offset + 4 {
        let guard_flags = u32_at(&config, guard_flags_offset, true).unwrap_or(0);
        lines.push(format!("GuardFlags: {}", hex(u64::from(guard_flags))));
    }
    if declared_size > size as usize {
        errors.push("declared load-configuration size exceeds data-directory size".to_string());
    }
    Ok((lines, errors))
}

fn pe_bound_import_report<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    address_map: &AddressMap,
    root_rva: u32,
    directory_size: u32,
) -> io::Result<(Vec<String>, Vec<String>)> {
    let mut lines = Vec::new();
    let mut errors = Vec::new();
    let mut cursor = 0_u32;
    for descriptor_index in 0..256 {
        if u64::from(cursor).saturating_add(8) > u64::from(directory_size) {
            break;
        }
        let Some(descriptor_rva) = root_rva.checked_add(cursor) else {
            errors.push("bound-import descriptor RVA overflow".to_string());
            break;
        };
        let Some(descriptor) = read_pe_rva(file, file_size, address_map, descriptor_rva, 8)? else {
            errors.push("bound-import descriptor cannot be mapped".to_string());
            break;
        };
        let timestamp = u32_at(&descriptor, 0, true).unwrap_or(0);
        let name_offset = u32::from(u16_at(&descriptor, 4, true).unwrap_or(0));
        let forwarder_count = u32::from(u16_at(&descriptor, 6, true).unwrap_or(0));
        if timestamp == 0 && name_offset == 0 && forwarder_count == 0 {
            break;
        }
        let Some(name_rva) = root_rva.checked_add(name_offset) else {
            errors.push("bound-import module name RVA overflow".to_string());
            break;
        };
        let name = map_rva_string(file, file_size, address_map, name_rva)?
            .unwrap_or_else(|| "<unreadable bound module>".to_string());
        lines.push(format!(
            "{name}: timestamp {} | {} forwarder references",
            hex(u64::from(timestamp)),
            forwarder_count
        ));
        cursor = cursor.saturating_add(8);
        for forwarder_index in 0..forwarder_count.min(256) {
            if u64::from(cursor).saturating_add(8) > u64::from(directory_size) {
                errors.push("bound-import forwarder table exceeds directory size".to_string());
                break;
            }
            let Some(forwarder_rva) = root_rva.checked_add(cursor) else {
                errors.push("bound-import forwarder RVA overflow".to_string());
                break;
            };
            let Some(forwarder) = read_pe_rva(file, file_size, address_map, forwarder_rva, 8)?
            else {
                errors.push("bound-import forwarder cannot be mapped".to_string());
                break;
            };
            let forwarder_timestamp = u32_at(&forwarder, 0, true).unwrap_or(0);
            let forwarder_name = u32::from(u16_at(&forwarder, 4, true).unwrap_or(0));
            let Some(forwarder_name_rva) = root_rva.checked_add(forwarder_name) else {
                errors.push("bound-import forwarder name RVA overflow".to_string());
                break;
            };
            let forwarder_name = map_rva_string(file, file_size, address_map, forwarder_name_rva)?
                .unwrap_or_else(|| "<unreadable forwarder>".to_string());
            lines.push(format!(
                "  forwarder {forwarder_index}: {forwarder_name} | timestamp {}",
                hex(u64::from(forwarder_timestamp))
            ));
            cursor = cursor.saturating_add(8);
        }
        if forwarder_count > 256 {
            errors.push("bound-import forwarder count exceeds parser limit".to_string());
            break;
        }
        if descriptor_index == 255 {
            errors.push("bound-import table reached 256-descriptor limit".to_string());
        }
    }
    Ok((lines, errors))
}

fn map_rva_string<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    address_map: &AddressMap,
    rva: u32,
) -> io::Result<Option<String>> {
    let mut bytes = Vec::new();
    for index in 0..MAX_STRING_BYTES {
        let Some(current_rva) = u64::from(rva)
            .checked_add(index as u64)
            .and_then(|value| u32::try_from(value).ok())
        else {
            return Ok(None);
        };
        let Some(offset) =
            address_map.rva_to_file_offset(RelativeVirtualAddress(u64::from(current_rva)), 1)
        else {
            return Ok(None);
        };
        let Some(byte) = read_at(file, file_size, offset.0, 1)? else {
            return Ok(None);
        };
        if byte[0] == 0 {
            return Ok(Some(String::from_utf8_lossy(&bytes).into_owned()));
        }
        bytes.push(byte[0]);
    }
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

fn pe_pointer_to_rva(value: u32, rva_based: bool, image_base: u64) -> Option<u32> {
    if value == 0 {
        return Some(0);
    }
    if rva_based {
        Some(value)
    } else {
        u64::from(value)
            .checked_sub(image_base)
            .and_then(|rva| u32::try_from(rva).ok())
    }
}

fn pe_delay_import_report<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    address_map: &AddressMap,
    root_rva: u32,
    directory_size: u32,
    is_64: bool,
    image_base: u64,
) -> io::Result<(Vec<String>, Vec<String>)> {
    let mut lines = Vec::new();
    let mut errors = Vec::new();
    let mut total_imports = 0_usize;
    let width = if is_64 { 8_usize } else { 4_usize };
    for descriptor_index in 0..128_u32 {
        let relative = match descriptor_index.checked_mul(32) {
            Some(value) => value,
            None => break,
        };
        if relative.saturating_add(32) > directory_size {
            break;
        }
        let Some(descriptor_rva) = root_rva.checked_add(relative) else {
            errors.push("delay-import descriptor RVA overflow".to_string());
            break;
        };
        let Some(descriptor) = read_pe_rva(file, file_size, address_map, descriptor_rva, 32)?
        else {
            errors.push("delay-import descriptor cannot be mapped".to_string());
            break;
        };
        if descriptor.iter().all(|byte| *byte == 0) {
            break;
        }
        let attributes = u32_at(&descriptor, 0, true).unwrap_or(0);
        let rva_based = attributes & 1 != 0;
        let name_value = u32_at(&descriptor, 4, true).unwrap_or(0);
        let int_value = u32_at(&descriptor, 16, true).unwrap_or(0);
        let iat_value = u32_at(&descriptor, 12, true).unwrap_or(0);
        let Some(name_rva) = pe_pointer_to_rva(name_value, rva_based, image_base) else {
            errors.push("delay-import module name VA cannot be converted to an RVA".to_string());
            continue;
        };
        let dll_name = map_rva_string(file, file_size, address_map, name_rva)?
            .unwrap_or_else(|| "<unreadable delay-import module>".to_string());
        let thunk_rva = pe_pointer_to_rva(
            if int_value != 0 { int_value } else { iat_value },
            rva_based,
            image_base,
        );
        let mut names = Vec::new();
        if let Some(thunk_rva) = thunk_rva.filter(|value| *value != 0) {
            for thunk_index in 0..512_u32 {
                if total_imports >= 4096 {
                    errors.push("delay-import traversal reached 4096-symbol limit".to_string());
                    break;
                }
                let delta = u64::from(thunk_index).saturating_mul(width as u64);
                let Some(current_rva) = u64::from(thunk_rva)
                    .checked_add(delta)
                    .and_then(|value| u32::try_from(value).ok())
                else {
                    errors.push("delay-import thunk RVA overflow".to_string());
                    break;
                };
                let Some(offset) = address_map.rva_to_file_offset(
                    RelativeVirtualAddress(u64::from(current_rva)),
                    width as u64,
                ) else {
                    errors.push("delay-import thunk table cannot be mapped".to_string());
                    break;
                };
                let Some(thunk) = read_at(file, file_size, offset.0, width)? else {
                    errors.push("delay-import thunk is outside file bounds".to_string());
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
                } else if let Ok(name_rva) = u32::try_from(value) {
                    if let Some(name_offset) = address_map
                        .rva_to_file_offset(RelativeVirtualAddress(u64::from(name_rva)), 3)
                    {
                        if let Some(hint) = read_at(file, file_size, name_offset.0, 2)? {
                            let name = read_c_string(file, file_size, name_offset.0 + 2)?
                                .unwrap_or_else(|| "<unreadable import name>".to_string());
                            names.push(format!(
                                "{name} (hint {})",
                                u16_at(&hint, 0, true).unwrap_or(0)
                            ));
                        }
                    }
                }
                total_imports = total_imports.saturating_add(1);
            }
        }
        let preview = names
            .iter()
            .take(16)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!(
            "{dll_name}: {} delay imports{}",
            names.len(),
            if preview.is_empty() {
                String::new()
            } else {
                format!(" [{preview}]")
            }
        ));
    }
    Ok((lines, errors))
}

fn pe_exception_report<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    address_map: &AddressMap,
    rva: u32,
    size: u32,
    machine: u16,
) -> io::Result<(Vec<String>, Vec<String>)> {
    let mut lines = Vec::new();
    let mut errors = Vec::new();
    if machine != 0x8664 {
        lines.push(format!(
            "exception directory present for {}; architecture-specific unwind format not decoded",
            pe_machine(machine)
        ));
        return Ok((lines, errors));
    }
    if size % 12 != 0 {
        errors.push("PE32+ runtime-function directory size is not a multiple of 12".to_string());
    }
    let entries = (size as usize / 12).min(MAX_TABLE_ENTRIES);
    if size as usize / 12 > MAX_TABLE_ENTRIES {
        errors.push("runtime-function table exceeds parser entry limit".to_string());
    }
    for index in 0..entries {
        let delta = (index as u32).saturating_mul(12);
        let Some(entry_rva) = rva.checked_add(delta) else {
            errors.push("runtime-function entry RVA overflow".to_string());
            break;
        };
        let Some(entry_offset) =
            address_map.rva_to_file_offset(RelativeVirtualAddress(u64::from(entry_rva)), 12)
        else {
            errors.push("runtime-function entry cannot be mapped".to_string());
            break;
        };
        let Some(entry) = read_at(file, file_size, entry_offset.0, 12)? else {
            errors.push("runtime-function entry exceeds file bounds".to_string());
            break;
        };
        let begin = u32_at(&entry, 0, true).unwrap_or(0);
        let end = u32_at(&entry, 4, true).unwrap_or(0);
        let unwind = u32_at(&entry, 8, true).unwrap_or(0);
        if begin >= end {
            errors.push(format!(
                "runtime-function entry {index} has invalid code range"
            ));
        }
        if address_map
            .rva_to_file_offset(RelativeVirtualAddress(u64::from(unwind)), 4)
            .is_none()
        {
            errors.push(format!(
                "runtime-function entry {index} unwind RVA is not file-backed"
            ));
        }
        lines.push(format!(
            "{}: {}..{} | unwind {}",
            index,
            hex(u64::from(begin)),
            hex(u64::from(end)),
            hex(u64::from(unwind))
        ));
    }
    Ok((lines, errors))
}

fn pe_clr_report<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    address_map: &AddressMap,
    rva: u32,
    size: u32,
) -> io::Result<(Vec<String>, Vec<String>)> {
    let mut lines = Vec::new();
    let mut errors = Vec::new();
    if size < 72 {
        errors.push("CLR header is shorter than 72 bytes".to_string());
        return Ok((lines, errors));
    }
    let Some(header) = read_pe_rva(file, file_size, address_map, rva, 72)? else {
        errors.push("CLR header RVA cannot be mapped".to_string());
        return Ok((lines, errors));
    };
    let cb = u32_at(&header, 0, true).unwrap_or(0);
    let major = u16_at(&header, 4, true).unwrap_or(0);
    let minor = u16_at(&header, 6, true).unwrap_or(0);
    let metadata_rva = u32_at(&header, 8, true).unwrap_or(0);
    let metadata_size = u32_at(&header, 12, true).unwrap_or(0);
    let flags = u32_at(&header, 16, true).unwrap_or(0);
    let entry_point = u32_at(&header, 20, true).unwrap_or(0);
    let resources_rva = u32_at(&header, 24, true).unwrap_or(0);
    let resources_size = u32_at(&header, 28, true).unwrap_or(0);
    let strong_name_rva = u32_at(&header, 32, true).unwrap_or(0);
    let strong_name_size = u32_at(&header, 36, true).unwrap_or(0);
    let native_header_rva = u32_at(&header, 64, true).unwrap_or(0);
    let native_header_size = u32_at(&header, 68, true).unwrap_or(0);
    lines.push(format!(
        "header size {cb} | runtime {major}.{minor} | flags {} | entry point {}",
        hex(u64::from(flags)),
        hex(u64::from(entry_point))
    ));
    lines.push(format!(
        "metadata RVA {} / {} bytes | resources RVA {} / {} bytes | strong-name RVA {} / {} bytes",
        hex(u64::from(metadata_rva)),
        metadata_size,
        hex(u64::from(resources_rva)),
        resources_size,
        hex(u64::from(strong_name_rva)),
        strong_name_size
    ));
    lines.push(format!(
        "native header RVA {} / {} bytes",
        hex(u64::from(native_header_rva)),
        native_header_size
    ));
    if cb < 72 || cb > size {
        errors.push(format!("CLR header declares invalid structure size {cb}"));
    }
    for (name, data_rva, data_size) in [
        ("metadata", metadata_rva, metadata_size),
        ("resources", resources_rva, resources_size),
        ("strong-name signature", strong_name_rva, strong_name_size),
        ("native header", native_header_rva, native_header_size),
    ] {
        if data_size > 0
            && address_map
                .rva_to_file_offset(
                    RelativeVirtualAddress(u64::from(data_rva)),
                    u64::from(data_size),
                )
                .is_none()
        {
            errors.push(format!("CLR {name} range is not file-backed"));
        }
    }
    Ok((lines, errors))
}

fn pe_rich_header_report<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    pe_offset: u64,
) -> io::Result<(Vec<String>, Vec<String>)> {
    let mut lines = Vec::new();
    let mut errors = Vec::new();
    if pe_offset <= 0x40 {
        return Ok((lines, errors));
    }
    let search_size =
        usize::try_from(pe_offset.saturating_sub(0x40).min(64 * 1024)).unwrap_or(64 * 1024);
    let search_offset = pe_offset.saturating_sub(search_size as u64);
    let Some(stub) = read_at(file, file_size, search_offset, search_size)? else {
        errors.push("DOS stub range for Rich header is outside file bounds".to_string());
        return Ok((lines, errors));
    };
    let Some(rich_relative) = stub.windows(4).rposition(|window| window == b"Rich") else {
        lines.push("Rich header not present".to_string());
        return Ok((lines, errors));
    };
    let Some(key_bytes) = stub.get(rich_relative + 4..rich_relative + 8) else {
        errors.push("Rich header XOR key is truncated".to_string());
        return Ok((lines, errors));
    };
    let key = u32::from_le_bytes(key_bytes.try_into().unwrap_or([0; 4]));
    let mut dans_relative = None;
    let mut cursor = rich_relative;
    while cursor >= 4 {
        cursor -= 4;
        let Some(value) = u32_at(&stub, cursor, true) else {
            break;
        };
        if value ^ key == 0x536E_6144 {
            dans_relative = Some(cursor);
            break;
        }
    }
    let Some(dans_relative) = dans_relative else {
        errors.push("Rich marker found but matching DanS signature was not found".to_string());
        return Ok((lines, errors));
    };
    let entries_start = dans_relative.saturating_add(16);
    if entries_start > rich_relative || (rich_relative - entries_start) % 8 != 0 {
        errors.push("Rich header entry region has an invalid length".to_string());
        return Ok((lines, errors));
    }
    lines.push(format!("Rich header XOR key: {}", hex(u64::from(key))));
    let entries = (rich_relative - entries_start) / 8;
    for index in 0..entries.min(256) {
        let at = entries_start + index * 8;
        let product_build = u32_at(&stub, at, true).unwrap_or(0) ^ key;
        let uses = u32_at(&stub, at + 4, true).unwrap_or(0) ^ key;
        let product = product_build >> 16;
        let build = product_build & 0xFFFF;
        lines.push(format!("product {product} | build {build} | count {uses}"));
    }
    if entries > 256 {
        errors.push("Rich header entry preview capped at 256 entries".to_string());
    }
    Ok((lines, errors))
}

fn pe_overlay_report(
    file_size: u64,
    header_size: u32,
    sections: &[PeSection],
    certificate: Option<(u32, u32)>,
) -> (String, Vec<String>) {
    let mut errors = Vec::new();
    let mut image_end = u64::from(header_size);
    for section in sections {
        let Some(end) = u64::from(section.raw_offset).checked_add(u64::from(section.raw_size))
        else {
            errors.push(format!("section '{}' raw range overflows", section.name));
            continue;
        };
        image_end = image_end.max(end);
    }
    if let Some((certificate_offset, certificate_size)) = certificate {
        let Some(certificate_end) =
            u64::from(certificate_offset).checked_add(u64::from(certificate_size))
        else {
            errors.push("certificate range overflows".to_string());
            return ("overlay range unavailable".to_string(), errors);
        };
        if certificate_end > file_size {
            errors.push("certificate range exceeds file size".to_string());
        } else if u64::from(certificate_offset) >= image_end {
            image_end = image_end.max(certificate_end);
        }
    }
    if image_end > file_size {
        errors.push("PE headers or section data extend beyond file size".to_string());
        return ("overlay range unavailable".to_string(), errors);
    }
    let overlay_size = file_size - image_end;
    (
        format!("offset {} | {} bytes", hex(image_end), overlay_size),
        errors,
    )
}

fn pe_machine_expected_class(machine: u16) -> Option<bool> {
    match machine {
        0x014C | 0x0166 | 0x01C0 | 0x01C2 | 0x01C4 | 0x01F0 | 0x01F1 | 0x5032 => Some(false),
        0x0200 | 0x8664 | 0xAA64 | 0xA641 | 0xA64E | 0x5064 => Some(true),
        _ => None,
    }
}

fn pe_machine(machine: u16) -> &'static str {
    match machine {
        0x014C => "x86",
        0x0166 => "MIPS R4000",
        0x01C0 => "ARM",
        0x01C2 => "Thumb",
        0x01C4 => "ARMNT (Thumb-2)",
        0x01F0 => "PowerPC",
        0x01F1 => "PowerPC with floating-point support",
        0x0200 => "IA-64",
        0x8664 => "x86-64",
        0xAA64 => "ARM64",
        0xA641 => "ARM64EC",
        0xA64E => "ARM64X",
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
    let raw_phnum = u16_at(&header, if is_64 { 56 } else { 44 }, little).unwrap_or(0);
    let mut phnum = usize::from(raw_phnum);
    let shentsize = usize::from(u16_at(&header, if is_64 { 58 } else { 46 }, little).unwrap_or(0));
    let raw_shnum = u16_at(&header, if is_64 { 60 } else { 48 }, little).unwrap_or(0);
    let mut shnum = usize::from(raw_shnum);
    let raw_shstrndx = u16_at(&header, if is_64 { 62 } else { 50 }, little).unwrap_or(0);
    let mut shstrndx = usize::from(raw_shstrndx);
    let mut extended_numbering_errors = Vec::new();
    if let Some(expected_64) = elf_machine_expected_class(machine) {
        if expected_64 != is_64 {
            extended_numbering_errors.push(format!(
                "{} machine is incompatible with ELFCLASS{}",
                elf_machine(machine),
                if is_64 { 64 } else { 32 }
            ));
        }
    }
    if ident[6] != 1 {
        extended_numbering_errors.push(format!(
            "invalid ELF identification version {}; expected 1",
            ident[6]
        ));
    }
    let elf_version = u32_at(&header, 20, little).unwrap_or(0);
    if elf_version != 1 {
        extended_numbering_errors.push(format!(
            "invalid ELF header version {elf_version}; expected 1"
        ));
    }
    let needs_section_zero =
        raw_phnum == 0xFFFF || (raw_shnum == 0 && shoff != 0) || raw_shstrndx == 0xFFFF;
    if needs_section_zero {
        let minimum_section_size = if is_64 { 64 } else { 40 };
        if shoff == 0 || shentsize < minimum_section_size {
            extended_numbering_errors
                .push("ELF extended numbering requires a valid section header zero".to_string());
            if raw_phnum == 0xFFFF {
                phnum = 0;
            }
            if raw_shstrndx == 0xFFFF {
                shstrndx = 0;
            }
        } else if let Some(section_zero) = read_at(file, file_size, shoff, minimum_section_size)? {
            if raw_shnum == 0 && shoff != 0 {
                let extended_count = if is_64 {
                    u64_at(&section_zero, 32, little).unwrap_or(0)
                } else {
                    u64::from(u32_at(&section_zero, 20, little).unwrap_or(0))
                };
                match usize::try_from(extended_count) {
                    Ok(value) => shnum = value,
                    Err(_) => extended_numbering_errors
                        .push("ELF extended section count does not fit this platform".to_string()),
                }
            }
            if raw_phnum == 0xFFFF {
                phnum = u32_at(&section_zero, if is_64 { 44 } else { 28 }, little)
                    .unwrap_or(u32::MAX) as usize;
            }
            if raw_shstrndx == 0xFFFF {
                shstrndx = u32_at(&section_zero, if is_64 { 40 } else { 24 }, little)
                    .unwrap_or(u32::MAX) as usize;
            }
        } else {
            extended_numbering_errors
                .push("ELF section header zero is outside file bounds".to_string());
            if raw_phnum == 0xFFFF {
                phnum = 0;
            }
            if raw_shstrndx == 0xFFFF {
                shstrndx = 0;
            }
        }
    }
    let declared_header_size =
        usize::from(u16_at(&header, if is_64 { 52 } else { 40 }, little).unwrap_or(0));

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
    fields.push(("ELF header size", format!("{declared_header_size} bytes")));
    fields.push(("ELF ABI version", ident[7].to_string()));
    if declared_header_size != header_size {
        extended_numbering_errors.push(format!(
            "invalid ELF header size {declared_header_size}; expected {header_size}"
        ));
    }
    fields.push((
        "program headers",
        format!("{} entries at {}", phnum, hex(phoff)),
    ));
    fields.push((
        "section headers",
        format!("{} entries at {}", shnum, hex(shoff)),
    ));

    if phnum > MAX_TABLE_ENTRIES || shnum > MAX_TABLE_ENTRIES {
        extended_numbering_errors.push(format!(
            "program or section header count exceeds parser limit {MAX_TABLE_ENTRIES}"
        ));
        fields.push(("validation", extended_numbering_errors.join("; ")));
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
                    let (address, offset, size, link, info, entry_size) = if is_64 {
                        (
                            u64_at(&table, at + 16, little).unwrap_or(0),
                            u64_at(&table, at + 24, little).unwrap_or(0),
                            u64_at(&table, at + 32, little).unwrap_or(0),
                            u32_at(&table, at + 40, little).unwrap_or(0),
                            u32_at(&table, at + 44, little).unwrap_or(0),
                            u64_at(&table, at + 56, little).unwrap_or(0),
                        )
                    } else {
                        (
                            u64::from(u32_at(&table, at + 12, little).unwrap_or(0)),
                            u64::from(u32_at(&table, at + 16, little).unwrap_or(0)),
                            u64::from(u32_at(&table, at + 20, little).unwrap_or(0)),
                            u32_at(&table, at + 24, little).unwrap_or(0),
                            u32_at(&table, at + 28, little).unwrap_or(0),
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
                        info,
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

    if shstrndx != 0 && shstrndx >= sections.len() {
        extended_numbering_errors.push(format!(
            "ELF section-name string table index {shstrndx} is outside the section table"
        ));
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

    let mut note_ranges = segments
        .iter()
        .filter(|(kind, _, _, file_bytes, _)| *kind == 4 && *file_bytes > 0)
        .map(|(_, offset, _, file_bytes, _)| (*offset, *file_bytes))
        .collect::<Vec<_>>();
    if note_ranges.is_empty() {
        note_ranges.extend(
            sections
                .iter()
                .filter(|section| section.section_type == 7 && section.size > 0)
                .map(|section| (section.offset, section.size)),
        );
    }
    let mut notes = Vec::new();
    let mut note_errors = Vec::new();
    for (offset, size) in note_ranges.into_iter().take(8) {
        let (parsed, errors) = elf_note_report(file, file_size, offset, size, little)?;
        notes.extend(parsed);
        note_errors.extend(errors);
    }
    fields.push((
        "notes and build IDs",
        if notes.is_empty() {
            "no note records parsed".to_string()
        } else {
            notes.join("\\n")
        },
    ));

    let mut symbol_tables = Vec::new();
    let mut symbol_count = 0_u64;
    let mut symbol_preview = Vec::new();
    let mut dynamic_imports = Vec::new();
    let mut dynamic_exports = Vec::new();
    let mut relocation_count = 0_u64;
    let mut relocation_preview = Vec::new();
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
                usize::try_from(section.size.min(MAX_DETAILED_TABLE_BYTES as u64)).unwrap_or(0),
            )? {
                for index in 0..count.min(64) {
                    if symbol_preview.len() >= 256
                        && dynamic_imports.len() >= 128
                        && dynamic_exports.len() >= 128
                    {
                        break;
                    }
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
                            symbol_preview.push(name.clone());
                            if section.section_type == 11 {
                                let (symbol_info, section_index, symbol_value) = if is_64 {
                                    (
                                        bytes.get(at + 4).copied().unwrap_or(0),
                                        u16_at(&bytes, at + 6, little).unwrap_or(0),
                                        u64_at(&bytes, at + 8, little).unwrap_or(0),
                                    )
                                } else {
                                    (
                                        bytes.get(at + 12).copied().unwrap_or(0),
                                        u16_at(&bytes, at + 14, little).unwrap_or(0),
                                        u64::from(u32_at(&bytes, at + 4, little).unwrap_or(0)),
                                    )
                                };
                                let binding = symbol_info >> 4;
                                if section_index == 0 && (binding == 1 || binding == 2) {
                                    dynamic_imports.push(name);
                                } else if section_index != 0 && (binding == 1 || binding == 2) {
                                    dynamic_exports.push(format!("{name} @ {}", hex(symbol_value)));
                                }
                            }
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
            let with_addend = section.section_type == 4;
            let expected_width = match (is_64, with_addend) {
                (true, true) => 24_usize,
                (true, false) => 16_usize,
                (false, true) => 12_usize,
                (false, false) => 8_usize,
            };
            let width = usize::try_from(section.entry_size).unwrap_or(expected_width);
            if width < expected_width {
                continue;
            }
            let count = section.size / width as u64;
            relocation_count = relocation_count.saturating_add(count);
            let table_bytes =
                usize::try_from(section.size.min(MAX_TABLE_BYTES as u64)).unwrap_or(0);
            if let Some(relocations) = read_at(file, file_size, section.offset, table_bytes)? {
                for index in 0..count.min(64) {
                    let at = index as usize * width;
                    if at + expected_width > relocations.len() {
                        break;
                    }
                    let (target, info) = if is_64 {
                        (
                            u64_at(&relocations, at, little).unwrap_or(0),
                            u64_at(&relocations, at + 8, little).unwrap_or(0),
                        )
                    } else {
                        (
                            u64::from(u32_at(&relocations, at, little).unwrap_or(0)),
                            u64::from(u32_at(&relocations, at + 4, little).unwrap_or(0)),
                        )
                    };
                    let symbol_index = if is_64 { info >> 32 } else { info >> 8 };
                    let relocation_type = if is_64 {
                        info as u32
                    } else {
                        (info & 0xFF) as u32
                    };
                    let target_section = sections
                        .get(section.info as usize)
                        .map(|target| section_name(target.name_offset))
                        .unwrap_or_else(|| "<unknown target section>".to_string());
                    let addend = if with_addend {
                        if is_64 {
                            format!(
                                ", addend {}",
                                u64_at(&relocations, at + 16, little).unwrap_or(0) as i64
                            )
                        } else {
                            format!(
                                ", addend {}",
                                u32_at(&relocations, at + 8, little).unwrap_or(0) as i32
                            )
                        }
                    } else {
                        String::new()
                    };
                    if relocation_preview.len() < 64 {
                        relocation_preview.push(format!(
                            "{} -> {} at {}: type {} ({}), symbol #{}{}",
                            section_name(section.name_offset),
                            target_section,
                            hex(target),
                            relocation_type,
                            elf_relocation_type(machine, relocation_type),
                            symbol_index,
                            addend
                        ));
                    }
                }
            } else {
                note_errors.push(format!(
                    "relocation table at {} is outside file bounds",
                    hex(section.offset)
                ));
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
                usize::try_from(section.size.min(MAX_DETAILED_TABLE_BYTES as u64)).unwrap_or(0),
            )? {
                for at in
                    (0..dynamic.len().min(entry_width.saturating_mul(4096))).step_by(entry_width)
                {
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
                    if tag == 1 && value < strings.len() as u64 && needed.len() < 128 {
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
    if needed.is_empty() {
        for (_, dynamic_offset, _, dynamic_size, _) in segments
            .iter()
            .filter(|(kind, _, _, _, _)| *kind == 2)
            .take(4)
        {
            let entry_width = if is_64 { 16_usize } else { 8_usize };
            let table_size =
                usize::try_from((*dynamic_size).min(MAX_TABLE_BYTES as u64)).unwrap_or(0);
            let Some(dynamic) = read_at(file, file_size, *dynamic_offset, table_size)? else {
                continue;
            };
            let mut string_table_address = 0_u64;
            let mut string_table_size = 0_u64;
            let mut needed_offsets = Vec::new();
            for at in (0..dynamic.len().min(entry_width.saturating_mul(4096))).step_by(entry_width)
            {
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
                match tag {
                    0 => break,
                    1 if needed_offsets.len() < 128 => needed_offsets.push(value),
                    5 => string_table_address = value,
                    10 => string_table_size = value,
                    _ => {}
                }
            }
            if string_table_address == 0 || string_table_size == 0 {
                continue;
            }
            let Some(string_offset) = elf_virtual_to_file_offset(
                &segments,
                string_table_address,
                string_table_size.min(MAX_TABLE_BYTES as u64),
                file_size,
            ) else {
                continue;
            };
            let string_length =
                usize::try_from(string_table_size.min(MAX_TABLE_BYTES as u64)).unwrap_or(0);
            let Some(strings) = read_at(file, file_size, string_offset, string_length)? else {
                continue;
            };
            for needed_offset in needed_offsets.into_iter().take(128) {
                if needed.len() >= 128 || needed_offset >= strings.len() as u64 {
                    continue;
                }
                let tail = &strings[needed_offset as usize..];
                let end = tail
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(tail.len());
                needed.push(String::from_utf8_lossy(&tail[..end]).into_owned());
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
        "dynamic imports",
        if dynamic_imports.is_empty() {
            "none parsed".to_string()
        } else {
            dynamic_imports
                .iter()
                .take(128)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        },
    ));
    fields.push((
        "dynamic exports",
        if dynamic_exports.is_empty() {
            "none parsed".to_string()
        } else {
            dynamic_exports
                .iter()
                .take(128)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        },
    ));
    fields.push((
        "relocations",
        format!(
            "{relocation_count} relocation entries across REL/RELA sections{}",
            if relocation_preview.is_empty() {
                String::new()
            } else {
                format!("\n{}", relocation_preview.join("\n"))
            }
        ),
    ));
    fields.push((
        "shared-library dependencies",
        if needed.is_empty() {
            "none parsed".to_string()
        } else {
            needed.join(", ")
        },
    ));

    let mut validation = extended_numbering_errors;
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
    validation.extend(note_errors);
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

fn elf_note_report<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    offset: u64,
    size: u64,
    little: bool,
) -> io::Result<(Vec<String>, Vec<String>)> {
    let mut lines = Vec::new();
    let mut errors = Vec::new();
    let read_size = usize::try_from(size.min(MAX_TABLE_BYTES as u64)).unwrap_or(0);
    let Some(bytes) = read_at(file, file_size, offset, read_size)? else {
        errors.push("ELF note region is outside file bounds".to_string());
        return Ok((lines, errors));
    };
    let mut cursor = 0_usize;
    let mut notes = 0_usize;
    while cursor.checked_add(12).is_some_and(|end| end <= bytes.len()) && notes < 256 {
        let name_size = u32_at(&bytes, cursor, little).unwrap_or(0) as usize;
        let description_size = u32_at(&bytes, cursor + 4, little).unwrap_or(0) as usize;
        let note_type = u32_at(&bytes, cursor + 8, little).unwrap_or(0);
        cursor += 12;
        let name_end = cursor.checked_add(name_size);
        let Some(name_end) = name_end.filter(|end| *end <= bytes.len()) else {
            errors.push("ELF note name exceeds note region".to_string());
            break;
        };
        let name = String::from_utf8_lossy(&bytes[cursor..name_end])
            .trim_end_matches('\0')
            .to_string();
        let Some(description_start) = name_end.checked_add(3).map(|value| value & !3) else {
            errors.push("ELF note description offset overflow".to_string());
            break;
        };
        let description_end = description_start.checked_add(description_size);
        let Some(description_end) = description_end.filter(|end| *end <= bytes.len()) else {
            errors.push("ELF note description exceeds note region".to_string());
            break;
        };
        let description = &bytes[description_start..description_end];
        if name == "GNU" && note_type == 3 {
            lines.push(format!(
                "GNU build ID: {}",
                bytes_to_hex(&description[..description.len().min(64)])
            ));
        } else if name == "GNU" && note_type == 1 && description.len() >= 16 {
            let os = u32_at(description, 0, little).unwrap_or(0);
            let major = u32_at(description, 4, little).unwrap_or(0);
            let minor = u32_at(description, 8, little).unwrap_or(0);
            let patch = u32_at(description, 12, little).unwrap_or(0);
            lines.push(format!(
                "GNU ABI tag: OS {os}, version {major}.{minor}.{patch}"
            ));
        } else {
            lines.push(format!(
                "note: owner {name:?}, type {}, description {} bytes",
                hex(u64::from(note_type)),
                description_size
            ));
        }
        let Some(next) = description_end.checked_add(3).map(|value| value & !3) else {
            errors.push("ELF note cursor overflow".to_string());
            break;
        };
        if next <= cursor {
            errors.push("ELF note parser made no forward progress".to_string());
            break;
        }
        cursor = next;
        notes += 1;
    }
    if notes == 256 {
        errors.push("ELF note traversal reached 256-entry limit".to_string());
    }
    if size > MAX_TABLE_BYTES as u64 {
        errors.push(format!(
            "ELF note region truncated to {} bytes by parser limit",
            MAX_TABLE_BYTES
        ));
    }
    Ok((lines, errors))
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn elf_virtual_to_file_offset(
    segments: &[(u32, u64, u64, u64, u64)],
    address: u64,
    length: u64,
    file_size: u64,
) -> Option<u64> {
    let end = address.checked_add(length)?;
    for (kind, offset, virtual_address, file_size_segment, _) in segments {
        if *kind != 1 {
            continue;
        }
        let segment_end = virtual_address.checked_add(*file_size_segment)?;
        if address < *virtual_address || end > segment_end {
            continue;
        }
        let delta = address.checked_sub(*virtual_address)?;
        let file_offset = offset.checked_add(delta)?;
        if file_offset.checked_add(length)? <= file_size {
            return Some(file_offset);
        }
    }
    None
}

fn elf_relocation_type(machine: u16, value: u32) -> &'static str {
    match machine {
        3 => match value {
            1 => "R_386_32",
            2 => "R_386_PC32",
            6 => "R_386_GLOB_DAT",
            7 => "R_386_JMP_SLOT",
            8 => "R_386_RELATIVE",
            _ => "R_386_OTHER",
        },
        62 => match value {
            1 => "R_X86_64_64",
            2 => "R_X86_64_PC32",
            6 => "R_X86_64_GLOB_DAT",
            7 => "R_X86_64_JUMP_SLOT",
            8 => "R_X86_64_RELATIVE",
            10 => "R_X86_64_32",
            11 => "R_X86_64_32S",
            _ => "R_X86_64_OTHER",
        },
        40 => match value {
            2 => "R_ARM_ABS32",
            3 => "R_ARM_REL32",
            21 => "R_ARM_GLOB_DAT",
            22 => "R_ARM_JUMP_SLOT",
            23 => "R_ARM_RELATIVE",
            _ => "R_ARM_OTHER",
        },
        183 => match value {
            257 => "R_AARCH64_ABS64",
            258 => "R_AARCH64_ABS32",
            260 => "R_AARCH64_PREL64",
            1025 => "R_AARCH64_GLOB_DAT",
            1026 => "R_AARCH64_JUMP_SLOT",
            1027 => "R_AARCH64_RELATIVE",
            _ => "R_AARCH64_OTHER",
        },
        243 => match value {
            1 => "R_RISCV_32",
            2 => "R_RISCV_64",
            3 => "R_RISCV_RELATIVE",
            5 => "R_RISCV_JUMP_SLOT",
            _ => "R_RISCV_OTHER",
        },
        _ => "architecture-specific relocation",
    }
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
fn elf_machine_expected_class(machine: u16) -> Option<bool> {
    match machine {
        3 | 40 | 20 => Some(false),
        183 | 21 => Some(true),
        // EM_X86_64 also identifies the x32 ABI (ELFCLASS32).
        // MIPS and RISC-V have valid 32-bit and 64-bit ELF variants.
        62 | 8 | 243 => None,
        _ => None,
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

fn read_uleb128(bytes: &[u8], cursor: &mut usize) -> Option<u64> {
    let mut value = 0_u64;
    let mut shift = 0_u32;
    for _ in 0..10 {
        let byte = *bytes.get(*cursor)?;
        *cursor = cursor.checked_add(1)?;
        let payload = u64::from(byte & 0x7f);
        if shift >= 64 || payload > (u64::MAX >> shift) {
            return None;
        }
        value |= payload << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift = shift.checked_add(7)?;
    }
    None
}

fn read_blob_c_string(bytes: &[u8], cursor: &mut usize) -> Option<String> {
    let start = *cursor;
    let end_limit = start.checked_add(MAX_STRING_BYTES)?.min(bytes.len());
    let relative_end = bytes
        .get(start..end_limit)?
        .iter()
        .position(|byte| *byte == 0)?;
    let end = start.checked_add(relative_end)?;
    *cursor = end.checked_add(1)?;
    Some(String::from_utf8_lossy(&bytes[start..end]).into_owned())
}

fn macho_export_trie_report<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    offset: u32,
    size: u32,
) -> io::Result<(Vec<String>, Vec<String>)> {
    fn visit(
        bytes: &[u8],
        node_offset: usize,
        prefix: &str,
        depth: usize,
        active: &mut HashSet<usize>,
        exports: &mut Vec<String>,
        errors: &mut Vec<String>,
    ) {
        if depth > 128 || exports.len() >= 256 || active.len() >= MAX_TABLE_ENTRIES {
            return;
        }
        if node_offset >= bytes.len() || !active.insert(node_offset) {
            errors.push(format!(
                "export trie node {node_offset} is invalid or cyclic"
            ));
            return;
        }

        let mut cursor = node_offset;
        let terminal_size =
            read_uleb128(bytes, &mut cursor).and_then(|value| usize::try_from(value).ok());
        let Some(terminal_size) = terminal_size else {
            errors.push(format!(
                "export trie terminal size at {node_offset} is malformed"
            ));
            active.remove(&node_offset);
            return;
        };
        let Some(terminal_end) = cursor
            .checked_add(terminal_size)
            .filter(|end| *end <= bytes.len())
        else {
            errors.push(format!(
                "export trie terminal at {node_offset} exceeds data bounds"
            ));
            active.remove(&node_offset);
            return;
        };

        if terminal_size > 0 {
            let mut terminal_cursor = cursor;
            let Some(flags) = read_uleb128(bytes, &mut terminal_cursor) else {
                errors.push(format!("export trie flags at {node_offset} are malformed"));
                active.remove(&node_offset);
                return;
            };
            let detail = if flags & 0x08 != 0 {
                let Some(ordinal) = read_uleb128(bytes, &mut terminal_cursor) else {
                    errors.push(format!(
                        "export trie re-export ordinal at {node_offset} is malformed"
                    ));
                    active.remove(&node_offset);
                    return;
                };
                let imported = read_blob_c_string(bytes, &mut terminal_cursor).unwrap_or_default();
                format!("re-export ordinal {ordinal} as {imported:?}")
            } else {
                let Some(address) = read_uleb128(bytes, &mut terminal_cursor) else {
                    errors.push(format!("export trie address at {node_offset} is malformed"));
                    active.remove(&node_offset);
                    return;
                };
                let resolver = if flags & 0x10 != 0 {
                    match read_uleb128(bytes, &mut terminal_cursor) {
                        Some(value) => format!(" | resolver {}", hex(value)),
                        None => {
                            errors.push(format!(
                                "export trie resolver at {node_offset} is malformed"
                            ));
                            active.remove(&node_offset);
                            return;
                        }
                    }
                } else {
                    String::new()
                };
                format!(
                    "flags {} | address {}{}",
                    hex(flags),
                    hex(address),
                    resolver
                )
            };
            exports.push(format!("{prefix}: {detail}"));
        }

        cursor = terminal_end;
        let Some(child_count) = bytes.get(cursor).copied() else {
            errors.push(format!(
                "export trie child count at {node_offset} is missing"
            ));
            active.remove(&node_offset);
            return;
        };
        cursor += 1;
        for _ in 0..usize::from(child_count) {
            let Some(edge) = read_blob_c_string(bytes, &mut cursor) else {
                errors.push(format!("export trie edge at {node_offset} is malformed"));
                break;
            };
            let Some(child_offset) =
                read_uleb128(bytes, &mut cursor).and_then(|value| usize::try_from(value).ok())
            else {
                errors.push(format!(
                    "export trie child offset at {node_offset} is malformed"
                ));
                break;
            };
            visit(
                bytes,
                child_offset,
                &format!("{prefix}{edge}"),
                depth + 1,
                active,
                exports,
                errors,
            );
            if exports.len() >= 256 {
                break;
            }
        }
        active.remove(&node_offset);
    }

    let mut exports = Vec::new();
    let mut errors = Vec::new();
    let read_size = (size as usize).min(MAX_TABLE_BYTES);
    let Some(bytes) = read_at(file, file_size, u64::from(offset), read_size)? else {
        errors.push("Mach-O export trie exceeds file bounds".to_string());
        return Ok((exports, errors));
    };
    let mut active = HashSet::new();
    visit(&bytes, 0, "", 0, &mut active, &mut exports, &mut errors);
    if size as usize > MAX_TABLE_BYTES {
        errors.push("Mach-O export trie truncated to parser byte limit".to_string());
    }
    Ok((exports, errors))
}

fn macho_code_signature_report<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    offset: u32,
    size: u32,
) -> io::Result<(Vec<String>, Vec<String>)> {
    let mut lines = Vec::new();
    let mut errors = Vec::new();
    let Some(bytes) = read_at(
        file,
        file_size,
        u64::from(offset),
        (size as usize).min(MAX_TABLE_BYTES),
    )?
    else {
        errors.push("Mach-O code-signature blob exceeds file bounds".to_string());
        return Ok((lines, errors));
    };
    let Some(magic) = u32_at(&bytes, 0, false) else {
        errors.push("Mach-O code-signature blob is truncated".to_string());
        return Ok((lines, errors));
    };
    let parse_code_directory = |blob: &[u8]| -> Option<String> {
        if blob.len() < 40 || u32_at(blob, 0, false)? != 0xFADE_0C02 {
            return None;
        }
        let length = u32_at(blob, 4, false)? as usize;
        if length > blob.len() || length < 40 {
            return None;
        }
        let version = u32_at(blob, 8, false)?;
        let flags = u32_at(blob, 12, false)?;
        let hash_offset = u32_at(blob, 16, false)?;
        let identifier_offset = u32_at(blob, 20, false)? as usize;
        let special_slots = u32_at(blob, 24, false)?;
        let code_slots = u32_at(blob, 28, false)?;
        let code_limit = u32_at(blob, 32, false)?;
        let hash_size = blob[36];
        let hash_type = blob[37];
        let platform = blob[38];
        let identifier = if identifier_offset < length {
            fixed_name(&blob[identifier_offset..length])
        } else {
            "<invalid identifier offset>".to_string()
        };
        Some(format!(
            "CodeDirectory: version {} | flags {} | hash offset {} | hash size {} | hash type {} | platform {} | special slots {} | code slots {} | code limit {} | identifier {}",
            hex(u64::from(version)),
            hex(u64::from(flags)),
            hash_offset,
            hash_size,
            hash_type,
            platform,
            special_slots,
            code_slots,
            code_limit,
            identifier
        ))
    };

    match magic {
        0xFADE_0CC0 => {
            let blob_length = u32_at(&bytes, 4, false).unwrap_or(0) as usize;
            let count = (u32_at(&bytes, 8, false).unwrap_or(0) as usize).min(128);
            lines.push(format!(
                "embedded signature SuperBlob: {count} indexed blobs"
            ));
            for index in 0..count {
                let at = 12 + index * 8;
                if at + 8 > bytes.len() || at + 8 > blob_length {
                    errors.push("code-signature index table is truncated".to_string());
                    break;
                }
                let slot_type = u32_at(&bytes, at, false).unwrap_or(0);
                let child_offset = u32_at(&bytes, at + 4, false).unwrap_or(0) as usize;
                if child_offset
                    .checked_add(8)
                    .is_none_or(|end| end > bytes.len())
                {
                    errors.push("code-signature child blob offset is invalid".to_string());
                    continue;
                }
                let child_magic = u32_at(&bytes, child_offset, false).unwrap_or(0);
                let child_length = u32_at(&bytes, child_offset + 4, false).unwrap_or(0) as usize;
                lines.push(format!(
                    "slot {} -> blob magic {} | {} bytes",
                    slot_type,
                    hex(u64::from(child_magic)),
                    child_length
                ));
                if child_length <= bytes.len().saturating_sub(child_offset) {
                    if let Some(directory) =
                        parse_code_directory(&bytes[child_offset..child_offset + child_length])
                    {
                        lines.push(directory);
                    }
                } else {
                    errors.push("code-signature child blob exceeds data bounds".to_string());
                }
            }
        }
        0xFADE_0C02 => {
            if let Some(directory) = parse_code_directory(&bytes) {
                lines.push(directory);
            } else {
                errors.push("CodeDirectory header is malformed".to_string());
            }
        }
        _ => lines.push(format!(
            "unrecognized code-signature blob magic {}",
            hex(u64::from(magic))
        )),
    }
    if size as usize > MAX_TABLE_BYTES {
        errors.push("code-signature blob truncated to parser byte limit".to_string());
    }
    Ok((lines, errors))
}

fn macho_relocation_type(cpu_type: u32, kind: u8) -> &'static str {
    match cpu_type {
        0x0100_0007 => match kind {
            0 => "X86_64_RELOC_UNSIGNED",
            1 => "X86_64_RELOC_SIGNED",
            2 => "X86_64_RELOC_BRANCH",
            3 => "X86_64_RELOC_GOT_LOAD",
            4 => "X86_64_RELOC_GOT",
            5 => "X86_64_RELOC_SUBTRACTOR",
            6 => "X86_64_RELOC_SIGNED_1",
            7 => "X86_64_RELOC_SIGNED_2",
            8 => "X86_64_RELOC_SIGNED_4",
            9 => "X86_64_RELOC_TLV",
            _ => "X86_64_RELOC_OTHER",
        },
        0x0100_000C => match kind {
            0 => "ARM64_RELOC_UNSIGNED",
            1 => "ARM64_RELOC_SUBTRACTOR",
            2 => "ARM64_RELOC_BRANCH26",
            3 => "ARM64_RELOC_PAGE21",
            4 => "ARM64_RELOC_PAGEOFF12",
            5 => "ARM64_RELOC_GOT_LOAD_PAGE21",
            6 => "ARM64_RELOC_GOT_LOAD_PAGEOFF12",
            7 => "ARM64_RELOC_POINTER_TO_GOT",
            8 => "ARM64_RELOC_TLVP_LOAD_PAGE21",
            9 => "ARM64_RELOC_TLVP_LOAD_PAGEOFF12",
            10 => "ARM64_RELOC_ADDEND",
            11 => "ARM64_RELOC_AUTHENTICATED_POINTER",
            _ => "ARM64_RELOC_OTHER",
        },
        7 => match kind {
            0 => "GENERIC_RELOC_VANILLA",
            1 => "GENERIC_RELOC_PAIR",
            2 => "GENERIC_RELOC_SECTDIFF",
            3 => "GENERIC_RELOC_PB_LA_PTR",
            4 => "GENERIC_RELOC_LOCAL_SECTDIFF",
            5 => "GENERIC_RELOC_TLV",
            _ => "GENERIC_RELOC_OTHER",
        },
        _ => "MACHO_RELOC_OTHER",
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
    inspect_macho_thin(file, prefix, file_size)
}

fn inspect_macho_thin<R: Read + Seek>(
    file: &mut R,
    prefix: &[u8],
    file_size: u64,
) -> io::Result<StructureReport> {
    let magic: [u8; 4] = prefix[..4].try_into().unwrap_or([0; 4]);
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
    let mut relocation_lines = Vec::new();
    let mut relocation_count = 0_u64;
    let mut section_count = 0_u64;
    let mut dylibs = Vec::new();
    let mut symtab: Option<(u32, u32, u32, u32)> = None;
    let mut code_signature = None;
    let mut entry_point = None;
    let mut export_trie = None;
    let mut dyld_export = None;
    let mut uuid = None;
    let mut build_version = None;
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
        let minimum_segment_size = match command {
            0x1 => Some(56),
            0x19 => Some(72),
            _ => None,
        };
        if let Some(minimum_size) = minimum_segment_size {
            if size < minimum_size {
                command_errors.push(format!(
                    "segment load command {index} is shorter than its {minimum_size}-byte header"
                ));
                cursor += size;
                continue;
            }
        }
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
                let maximum_protection =
                    u32_at(cmd, if command == 0x19 { 56 } else { 40 }, little).unwrap_or(0);
                let initial_protection =
                    u32_at(cmd, if command == 0x19 { 60 } else { 44 }, little).unwrap_or(0);
                segment_lines.push(format!(
                    "{segment_name}: VA {} | VM size {} | file {} + {} | maxprot {} | initprot {}",
                    hex(vm_address),
                    vm_size,
                    hex(file_offset),
                    file_bytes,
                    hex(u64::from(maximum_protection)),
                    hex(u64::from(initial_protection))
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
                        if section_count >= MAX_TABLE_ENTRIES as u64 {
                            command_errors.push(
                                "Mach-O total section count exceeds parser limit".to_string(),
                            );
                            break;
                        }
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
                        let (
                            address,
                            section_size,
                            offset,
                            relocation_offset,
                            relocations,
                            section_flags,
                        ) = if command == 0x19 {
                            (
                                u64_at(cmd, at + 32, little).unwrap_or(0),
                                u64_at(cmd, at + 40, little).unwrap_or(0),
                                u64::from(u32_at(cmd, at + 48, little).unwrap_or(0)),
                                u32_at(cmd, at + 56, little).unwrap_or(0),
                                u32_at(cmd, at + 60, little).unwrap_or(0),
                                u32_at(cmd, at + 64, little).unwrap_or(0),
                            )
                        } else {
                            (
                                u64::from(u32_at(cmd, at + 32, little).unwrap_or(0)),
                                u64::from(u32_at(cmd, at + 36, little).unwrap_or(0)),
                                u64::from(u32_at(cmd, at + 40, little).unwrap_or(0)),
                                u32_at(cmd, at + 48, little).unwrap_or(0),
                                u32_at(cmd, at + 52, little).unwrap_or(0),
                                u32_at(cmd, at + 56, little).unwrap_or(0),
                            )
                        };
                        segment_lines.push(format!("  {section_segment},{section_name}: VA {} | size {} | file {} | relocations {} at {} | flags {}", hex(address), section_size, hex(offset), relocations, hex(u64::from(relocation_offset)), hex(u64::from(section_flags))));
                        let section_type = section_flags & 0xFF;
                        if !matches!(section_type, 0x01 | 0x0C | 0x12)
                            && offset
                                .checked_add(section_size)
                                .is_none_or(|end| end > file_size)
                        {
                            command_errors.push(format!("section {section_segment},{section_name} file range exceeds file bounds"));
                        }
                        section_count += 1;
                        relocation_count = relocation_count.saturating_add(u64::from(relocations));
                        if relocations > 0 {
                            if relocations as usize > MAX_TABLE_ENTRIES {
                                command_errors.push(format!("section {section_segment},{section_name} relocation count exceeds parser limit"));
                            } else if let Some(relocation_bytes) = read_at(
                                file,
                                file_size,
                                u64::from(relocation_offset),
                                (relocations.min(256) as usize).saturating_mul(8),
                            )? {
                                if relocations > 256 {
                                    command_errors.push(format!("section {section_segment},{section_name} relocation preview capped at 256 entries"));
                                }
                                for relocation_index in 0..(relocations as usize).min(16) {
                                    let relocation_at = relocation_index * 8;
                                    if relocation_at + 8 > relocation_bytes.len() {
                                        break;
                                    }
                                    let raw_address =
                                        u32_at(&relocation_bytes, relocation_at, little)
                                            .unwrap_or(0);
                                    let info = u32_at(&relocation_bytes, relocation_at + 4, little)
                                        .unwrap_or(0);
                                    let scattered = raw_address & 0x8000_0000 != 0;
                                    let (address_value, symbol, kind, pcrel, length, external) =
                                        if scattered {
                                            (
                                                raw_address & 0x00FF_FFFF,
                                                0,
                                                ((raw_address >> 24) & 0x0F) as u8,
                                                raw_address & (1 << 30) != 0,
                                                ((raw_address >> 28) & 0x03) as u8,
                                                false,
                                            )
                                        } else {
                                            (
                                                raw_address,
                                                info & 0x00FF_FFFF,
                                                ((info >> 28) & 0x0F) as u8,
                                                info & (1 << 24) != 0,
                                                ((info >> 25) & 0x03) as u8,
                                                info & (1 << 27) != 0,
                                            )
                                        };
                                    if relocation_lines.len() < 128 {
                                        relocation_lines.push(format!(
                                            "{section_segment},{section_name}: address {} | {} | symbol {}{} | pcrel {} | width {}",
                                            hex(u64::from(address_value)),
                                            macho_relocation_type(cpu_type, kind),
                                            symbol,
                                            if external { " (external)" } else { "" },
                                            pcrel,
                                            1_u8 << length
                                        ));
                                    }
                                }
                            } else {
                                command_errors.push(format!("relocation table for {section_segment},{section_name} exceeds file bounds"));
                            }
                        }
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
            0x22 | 0x8000_0022 if size >= 48 => {
                dyld_export = Some((
                    u32_at(cmd, 40, little).unwrap_or(0),
                    u32_at(cmd, 44, little).unwrap_or(0),
                ));
            }
            0x1B if size >= 24 => {
                uuid = Some(bytes_to_hex(&cmd[8..24]));
            }
            0x32 if size >= 24 => {
                build_version = Some((
                    u32_at(cmd, 8, little).unwrap_or(0),
                    u32_at(cmd, 12, little).unwrap_or(0),
                    u32_at(cmd, 16, little).unwrap_or(0),
                    u32_at(cmd, 20, little).unwrap_or(0),
                ));
            }
            _ => {}
        }
        cursor += size;
    }
    if cursor < commands.len() {
        let trailing = &commands[cursor..];
        if trailing.iter().any(|byte| *byte != 0) {
            command_errors.push(format!(
                "{} unconsumed non-zero bytes remain in the load-command region",
                trailing.len()
            ));
        }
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
    if let Some(value) = uuid {
        fields.push(("UUID", value));
    }
    if let Some((platform, minimum, sdk, tools)) = build_version {
        fields.push((
            "build version",
            format!(
                "platform {} | minimum {}.{}.{} | SDK {}.{}.{} | tools {}",
                macho_platform(platform),
                minimum >> 16,
                (minimum >> 8) & 0xff,
                minimum & 0xff,
                sdk >> 16,
                (sdk >> 8) & 0xff,
                sdk & 0xff,
                tools
            ),
        ));
    }

    let export_location = export_trie.or(dyld_export);
    let mut extra_errors = Vec::new();
    if let Some((offset, size)) = export_location {
        let (exports, errors) = macho_export_trie_report(file, file_size, offset, size)?;
        fields.push((
            "exports",
            if exports.is_empty() {
                "export trie present; no symbol entries decoded".to_string()
            } else {
                exports.join("\n")
            },
        ));
        extra_errors.extend(errors);
    } else {
        fields.push(("exports", "no export trie load command found".to_string()));
    }
    fields.push((
        "relocations",
        format!(
            "{relocation_count} section relocation entries{}",
            if relocation_lines.is_empty() {
                String::new()
            } else {
                format!("\n{}", relocation_lines.join("\n"))
            }
        ),
    ));
    if let Some((offset, size)) = code_signature {
        let (signature, errors) = macho_code_signature_report(file, file_size, offset, size)?;
        fields.push((
            "code-signature metadata",
            if signature.is_empty() {
                "signature blob present; no metadata decoded".to_string()
            } else {
                signature.join("\n")
            },
        ));
        extra_errors.extend(errors);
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
        let mut imports = Vec::new();
        let mut exports = Vec::new();
        if let (Some(symbols), Some(strings)) = (symbols, strings) {
            for index in 0..count.min(256) {
                let at = index * width;
                let name_index = u32_at(&symbols, at, little).unwrap_or(0) as usize;
                let symbol_type = symbols.get(at + 4).copied().unwrap_or(0);
                let section_index = symbols.get(at + 5).copied().unwrap_or(0);
                let value = if is_64 {
                    u64_at(&symbols, at + 8, little).unwrap_or(0)
                } else {
                    u64::from(u32_at(&symbols, at + 8, little).unwrap_or(0))
                };
                if name_index == 0 || name_index >= strings.len() {
                    continue;
                }
                let tail = &strings[name_index..];
                let end = tail
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(tail.len());
                let name = String::from_utf8_lossy(&tail[..end]).into_owned();
                if name.is_empty() {
                    continue;
                }
                names.push(name.clone());
                let is_external = symbol_type & 0x01 != 0;
                let basic_type = symbol_type & 0x0e;
                if is_external && section_index == 0 && matches!(basic_type, 0x00 | 0x0c) {
                    if imports.len() < 128 {
                        imports.push(name);
                    }
                } else if is_external
                    && section_index > 0
                    && matches!(basic_type, 0x02 | 0x0a | 0x0e)
                    && exports.len() < 128
                {
                    exports.push(format!("{name} @ {}", hex(value)));
                }
            }
        }
        fields.push((
            "symbol table",
            format!("{symbol_count} symbols; names: {}", names.join(", ")),
        ));
        fields.push((
            "symbol imports",
            if imports.is_empty() {
                "none parsed".to_string()
            } else {
                imports.join(", ")
            },
        ));
        fields.push((
            "symbol exports",
            if exports.is_empty() {
                "none parsed".to_string()
            } else {
                exports.join(", ")
            },
        ));
    } else {
        fields.push(("symbol table", "LC_SYMTAB not present".to_string()));
    }
    command_errors.extend(extra_errors);
    fields.push((
        "validation",
        if command_errors.is_empty() {
            "load-command, segment, section, relocation, and export-table boundaries passed basic bounds checks".to_string()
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

struct BoundedSliceReader<'a, R> {
    source: &'a mut R,
    base: u64,
    length: u64,
    position: u64,
}

impl<'a, R: Read + Seek> BoundedSliceReader<'a, R> {
    fn new(source: &'a mut R, base: u64, length: u64) -> Self {
        Self {
            source,
            base,
            length,
            position: 0,
        }
    }
}

impl<R: Read + Seek> Read for BoundedSliceReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.position >= self.length || buffer.is_empty() {
            return Ok(0);
        }
        let remaining = self.length - self.position;
        let allowed = buffer
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let absolute = self
            .base
            .checked_add(self.position)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "slice offset overflow"))?;
        self.source.seek(SeekFrom::Start(absolute))?;
        let read = self.source.read(&mut buffer[..allowed])?;
        self.position = self
            .position
            .checked_add(read as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "slice position overflow"))?;
        Ok(read)
    }
}

impl<R: Read + Seek> Seek for BoundedSliceReader<'_, R> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        let target = match position {
            SeekFrom::Start(value) => i128::from(value),
            SeekFrom::Current(delta) => i128::from(self.position) + i128::from(delta),
            SeekFrom::End(delta) => i128::from(self.length) + i128::from(delta),
        };
        if target < 0 || target > i128::from(self.length) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek outside bounded Mach-O slice",
            ));
        }
        let target = target as u64;
        let absolute = self
            .base
            .checked_add(target)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "slice seek overflow"))?;
        self.source.seek(SeekFrom::Start(absolute))?;
        self.position = target;
        Ok(target)
    }
}

fn is_thin_macho_magic(magic: &[u8]) -> bool {
    matches!(
        magic,
        [0xCE, 0xFA, 0xED, 0xFE]
            | [0xFE, 0xED, 0xFA, 0xCE]
            | [0xCF, 0xFA, 0xED, 0xFE]
            | [0xFE, 0xED, 0xFA, 0xCF]
    )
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
    let table_end = 8_u64.saturating_add(table_len as u64);
    let mut architectures = Vec::new();
    let mut slice_details = Vec::new();
    let mut validation = Vec::new();
    let mut slice_ranges = Vec::new();

    for index in 0..count {
        let at = index * entry_width;
        let cpu = u32_at(&table, at, little).unwrap_or(0);
        let subtype = u32_at(&table, at + 4, little).unwrap_or(0);
        let (offset, size, alignment) = if is_64 {
            (
                u64_at(&table, at + 8, little).unwrap_or(0),
                u64_at(&table, at + 16, little).unwrap_or(0),
                u32_at(&table, at + 24, little).unwrap_or(u32::MAX),
            )
        } else {
            (
                u64::from(u32_at(&table, at + 8, little).unwrap_or(0)),
                u64::from(u32_at(&table, at + 12, little).unwrap_or(0)),
                u32_at(&table, at + 16, little).unwrap_or(u32::MAX),
            )
        };
        let end = offset.checked_add(size);
        if end.is_none_or(|value| value > file_size) {
            validation.push(format!("architecture slice {index} exceeds file bounds"));
        } else {
            if offset < table_end {
                validation.push(format!(
                    "architecture slice {index} overlaps the universal header/table"
                ));
            }
            slice_ranges.push((offset, end.unwrap_or(offset), index));
        }
        if alignment >= 64 {
            validation.push(format!(
                "architecture slice {index} has invalid alignment exponent {alignment}"
            ));
        } else {
            let alignment_bytes = 1_u64 << alignment;
            if offset % alignment_bytes != 0 {
                validation.push(format!(
                    "architecture slice {index} offset {} violates {}-byte alignment",
                    hex(offset),
                    alignment_bytes
                ));
            }
        }
        architectures.push(format!(
            "{}: {} ({}) | subtype {} | offset {} | size {} | align {}",
            index,
            macho_cpu(cpu),
            hex(u64::from(cpu)),
            hex(u64::from(subtype)),
            hex(offset),
            size,
            alignment
        ));

        if let Some(slice_end) = end.filter(|value| *value <= file_size) {
            if size >= 4 {
                if let Some(slice_magic) = read_at(file, file_size, offset, 4)? {
                    if is_thin_macho_magic(&slice_magic) {
                        let prefix_length = usize::try_from(size.min(64)).unwrap_or(64);
                        if let Some(slice_prefix) = read_at(file, file_size, offset, prefix_length)?
                        {
                            let mut bounded = BoundedSliceReader::new(file, offset, size);
                            let report = inspect_macho_thin(&mut bounded, &slice_prefix, size)?;
                            let image_format = report.format;
                            let mut summary = Vec::new();
                            for (name, value) in report.fields {
                                if matches!(
                                    name,
                                    "architecture width"
                                        | "CPU"
                                        | "file type"
                                        | "segments and sections"
                                        | "linked dylibs"
                                        | "symbol table"
                                        | "symbol imports"
                                        | "symbol exports"
                                        | "exports"
                                        | "relocations"
                                        | "validation"
                                ) && !value.is_empty()
                                {
                                    let compact =
                                        value.lines().take(8).collect::<Vec<_>>().join("; ");
                                    if !compact.is_empty() {
                                        summary.push(format!("{name}: {compact}"));
                                    }
                                }
                            }
                            slice_details.push(format!(
                                "slice {index} ({}; {image_format}): {}",
                                macho_cpu(cpu),
                                summary.join(" | ")
                            ));
                        }
                    }
                }
            } else {
                validation.push(format!(
                    "architecture slice {index} is too short to contain a Mach-O magic"
                ));
            }
            if slice_end <= offset {
                validation.push(format!(
                    "architecture slice {index} has an invalid empty range"
                ));
            }
        }
    }

    slice_ranges.sort_unstable_by_key(|range| range.0);
    for pair in slice_ranges.windows(2) {
        if pair[1].0 < pair[0].1 {
            validation.push(format!(
                "architecture slices {} and {} overlap",
                pair[0].2, pair[1].2
            ));
        }
    }

    fields.push(("architectures", architectures.join("\n")));
    fields.push((
        "slice analysis",
        if slice_details.is_empty() {
            "no thin Mach-O architecture slices were parsed".to_string()
        } else {
            slice_details.join("\n")
        },
    ));
    fields.push((
        "validation",
        if validation.is_empty() {
            "architecture table, alignment, slice ranges and thin images passed basic bounds checks"
                .to_string()
        } else {
            validation.join("; ")
        },
    ));
    Ok(StructureReport {
        format: "Mach-O Universal Binary",
        fields,
    })
}

fn macho_platform(value: u32) -> &'static str {
    match value {
        1 => "macOS",
        2 => "iOS",
        3 => "tvOS",
        4 => "watchOS",
        5 => "bridgeOS",
        6 => "macCatalyst",
        7 => "iOS Simulator",
        8 => "tvOS Simulator",
        9 => "watchOS Simulator",
        10 => "DriverKit",
        11 => "visionOS",
        12 => "visionOS Simulator",
        _ => "unknown",
    }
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
        24 => "LC_LOAD_WEAK_DYLIB",
        25 => "LC_SEGMENT_64",
        27 => "LC_UUID",
        28 => "LC_RPATH",
        29 => "LC_CODE_SIGNATURE",
        30 => "LC_SEGMENT_SPLIT_INFO",
        31 => "LC_REEXPORT_DYLIB",
        32 => "LC_LAZY_LOAD_DYLIB",
        33 => "LC_ENCRYPTION_INFO",
        34 => "LC_DYLD_INFO",
        35 => "LC_LOAD_UPWARD_DYLIB",
        36 => "LC_VERSION_MIN_MACOSX",
        37 => "LC_VERSION_MIN_IPHONEOS",
        38 => "LC_FUNCTION_STARTS",
        41 => "LC_DATA_IN_CODE",
        42 => "LC_SOURCE_VERSION",
        50 => "LC_BUILD_VERSION",
        51 => "LC_DYLD_EXPORTS_TRIE",
        52 => "LC_DYLD_CHAINED_FIXUPS",
        _ => "LC_OTHER",
    }
}

#[cfg(test)]
mod tests {
    use super::{
        inspect, pe_bound_import_report, pe_clr_report, pe_delay_import_report,
        pe_exception_report, pe_machine, pe_machine_expected_class, pe_rich_header_report, read_at,
        AddressMap, AddressMapping, BoundedSliceReader, FileOffset,
    };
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
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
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
    fn reports_pe_machine_and_optional_header_class_mismatch() {
        let mut bytes = vec![0_u8; 0x200];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&224_u16.to_le_bytes());
        bytes[0x98..0x9A].copy_from_slice(&0x10B_u16.to_le_bytes());

        let prefix = bytes[..64].to_vec();
        let size = bytes.len() as u64;
        let (path, mut file) = temporary_file(&bytes);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();
        assert_eq!(report.format, "PE");
        assert!(report.fields.iter().any(|(name, value)| {
            *name == "validation" && value.contains("x86-64 machine is inconsistent with PE32")
        }));
        drop(file);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn names_supported_and_metadata_only_pe_machine_variants() {
        let cases = [
            (0x014C, "x86", Some(false)),
            (0x0166, "MIPS R4000", Some(false)),
            (0x01C0, "ARM", Some(false)),
            (0x01C2, "Thumb", Some(false)),
            (0x01C4, "ARMNT (Thumb-2)", Some(false)),
            (0x01F0, "PowerPC", Some(false)),
            (0x01F1, "PowerPC with floating-point support", Some(false)),
            (0x0200, "IA-64", Some(true)),
            (0x8664, "x86-64", Some(true)),
            (0xAA64, "ARM64", Some(true)),
            (0xA641, "ARM64EC", Some(true)),
            (0xA64E, "ARM64X", Some(true)),
            (0x5032, "RISC-V 32", Some(false)),
            (0x5064, "RISC-V 64", Some(true)),
        ];

        for (machine, expected_name, expected_class) in cases {
            assert_eq!(pe_machine(machine), expected_name, "machine {machine:#06X}");
            assert_eq!(
                pe_machine_expected_class(machine),
                expected_class,
                "machine {machine:#06X}"
            );
        }
        assert_eq!(pe_machine(0xFFFF), "unknown");
        assert_eq!(pe_machine_expected_class(0xFFFF), None);
    }

    #[test]
    fn rejects_adversarial_pe_offsets_counts_and_truncated_tables() {
        let inspect_bytes = |bytes: &[u8]| {
            let prefix = bytes[..bytes.len().min(64)].to_vec();
            let (path, mut file) = temporary_file(bytes);
            let report = inspect(&mut file, &prefix, bytes.len() as u64)
                .unwrap()
                .unwrap();
            drop(file);
            fs::remove_file(path).unwrap();
            report
        };

        let mut outside_offset = vec![0_u8; 64];
        outside_offset[..2].copy_from_slice(b"MZ");
        outside_offset[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        let report = inspect_bytes(&outside_offset);
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| { *name == "validation" && value.contains("outside the file") }));

        let mut excessive_sections = vec![0_u8; 0x100];
        excessive_sections[..2].copy_from_slice(b"MZ");
        excessive_sections[0x3C..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
        excessive_sections[0x40..0x44].copy_from_slice(b"PE\0\0");
        excessive_sections[0x44..0x46].copy_from_slice(&0x014C_u16.to_le_bytes());
        excessive_sections[0x46..0x48].copy_from_slice(&4097_u16.to_le_bytes());
        let report = inspect_bytes(&excessive_sections);
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| { *name == "validation" && value.contains("parser limit") }));

        let mut truncated_optional = vec![0_u8; 0x80];
        truncated_optional[..2].copy_from_slice(b"MZ");
        truncated_optional[0x3C..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
        truncated_optional[0x40..0x44].copy_from_slice(b"PE\0\0");
        truncated_optional[0x44..0x46].copy_from_slice(&0x014C_u16.to_le_bytes());
        truncated_optional[0x54..0x56].copy_from_slice(&224_u16.to_le_bytes());
        let report = inspect_bytes(&truncated_optional);
        assert!(report.fields.iter().any(|(name, value)| {
            *name == "validation" && value.contains("optional header is truncated")
        }));

        let mut truncated_sections = vec![0_u8; 0x58 + 224 + 20];
        truncated_sections[..2].copy_from_slice(b"MZ");
        truncated_sections[0x3C..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
        truncated_sections[0x40..0x44].copy_from_slice(b"PE\0\0");
        truncated_sections[0x44..0x46].copy_from_slice(&0x014C_u16.to_le_bytes());
        truncated_sections[0x46..0x48].copy_from_slice(&1_u16.to_le_bytes());
        truncated_sections[0x54..0x56].copy_from_slice(&224_u16.to_le_bytes());
        truncated_sections[0x58..0x5A].copy_from_slice(&0x10B_u16.to_le_bytes());
        let report = inspect_bytes(&truncated_sections);
        assert!(report.fields.iter().any(|(name, value)| {
            *name == "validation" && value.contains("section table is truncated")
        }));
    }

    #[test]
    fn reports_elf_machine_and_class_mismatch_but_preserves_x32() {
        let mut mismatched = vec![0_u8; 64];
        mismatched[..4].copy_from_slice(b"\x7FELF");
        mismatched[4] = 1;
        mismatched[5] = 1;
        mismatched[6] = 1;
        mismatched[16..18].copy_from_slice(&2_u16.to_le_bytes());
        mismatched[18..20].copy_from_slice(&183_u16.to_le_bytes());
        mismatched[20..24].copy_from_slice(&1_u32.to_le_bytes());
        mismatched[40..42].copy_from_slice(&52_u16.to_le_bytes());

        let prefix = mismatched[..64].to_vec();
        let size = mismatched.len() as u64;
        let (path, mut file) = temporary_file(&mismatched);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();
        assert!(report.fields.iter().any(|(name, value)| {
            *name == "validation"
                && value.contains("AArch64 machine is incompatible with ELFCLASS32")
        }));
        drop(file);
        fs::remove_file(path).unwrap();

        let mut x32 = mismatched;
        x32[18..20].copy_from_slice(&62_u16.to_le_bytes());
        let prefix = x32[..64].to_vec();
        let size = x32.len() as u64;
        let (path, mut file) = temporary_file(&x32);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();
        assert!(!report
            .fields
            .iter()
            .any(|(name, value)| { *name == "validation" && value.contains("ELFCLASS32") }));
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
    fn bounded_macho_slice_reader_confines_reads_and_seeks() {
        let mut source = std::io::Cursor::new(b"prefixSLICEtail".to_vec());
        let mut bounded = BoundedSliceReader::new(&mut source, 6, 5);
        let mut buffer = [0_u8; 10];

        assert_eq!(std::io::Read::read(&mut bounded, &mut buffer).unwrap(), 5);
        assert_eq!(&buffer[..5], b"SLICE");
        assert_eq!(std::io::Read::read(&mut bounded, &mut buffer).unwrap(), 0);
        assert_eq!(
            std::io::Seek::seek(&mut bounded, std::io::SeekFrom::End(0)).unwrap(),
            5
        );
        assert!(std::io::Seek::seek(&mut bounded, std::io::SeekFrom::Start(6)).is_err());
        assert!(std::io::Seek::seek(&mut bounded, std::io::SeekFrom::Current(1)).is_err());
        assert_eq!(
            std::io::Seek::seek(&mut bounded, std::io::SeekFrom::Start(0)).unwrap(),
            0
        );
        assert_eq!(std::io::Read::read(&mut bounded, &mut buffer).unwrap(), 5);
        assert_eq!(&buffer[..5], b"SLICE");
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
        bytes[24..28].copy_from_slice(&4_u32.to_be_bytes());
        // The declared 64-bit x86 slice is a complete thin Mach-O header.
        bytes[0x40..0x44].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        bytes[0x44..0x48].copy_from_slice(&0x01000007_u32.to_le_bytes());
        bytes[0x48..0x4C].copy_from_slice(&3_u32.to_le_bytes());
        bytes[0x4C..0x50].copy_from_slice(&2_u32.to_le_bytes());
        let prefix = bytes[..64].to_vec();
        let size = bytes.len() as u64;
        let (path, mut file) = temporary_file(&bytes);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();
        assert_eq!(report.format, "Mach-O Universal Binary");
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| *name == "architectures" && value.contains("x86-64")));
        assert!(report.fields.iter().any(|(name, value)| {
            *name == "slice analysis" && value.contains("64-bit") && value.contains("Mach-O")
        }));
        drop(file);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn parses_pe_resources_relocations_and_certificate_metadata() {
        let mut bytes = vec![0_u8; 0x600];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
        bytes[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&240_u16.to_le_bytes());
        let optional = 0x98;
        bytes[optional..optional + 2].copy_from_slice(&0x20B_u16.to_le_bytes());
        bytes[optional + 24..optional + 32].copy_from_slice(&0x140000000_u64.to_le_bytes());
        bytes[optional + 32..optional + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[optional + 36..optional + 40].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[optional + 56..optional + 60].copy_from_slice(&0x400_u32.to_le_bytes());
        bytes[optional + 60..optional + 64].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[optional + 108..optional + 112].copy_from_slice(&16_u32.to_le_bytes());
        let directories = optional + 112;
        bytes[directories + 2 * 8..directories + 2 * 8 + 4]
            .copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[directories + 2 * 8 + 4..directories + 2 * 8 + 8]
            .copy_from_slice(&0x50_u32.to_le_bytes());
        bytes[directories + 4 * 8..directories + 4 * 8 + 4]
            .copy_from_slice(&0x500_u32.to_le_bytes());
        bytes[directories + 4 * 8 + 4..directories + 4 * 8 + 8]
            .copy_from_slice(&8_u32.to_le_bytes());
        bytes[directories + 5 * 8..directories + 5 * 8 + 4]
            .copy_from_slice(&0x1080_u32.to_le_bytes());
        bytes[directories + 5 * 8 + 4..directories + 5 * 8 + 8]
            .copy_from_slice(&10_u32.to_le_bytes());

        let section = optional + 240;
        bytes[section..section + 8].copy_from_slice(b".rsrc\0\0\0");
        bytes[section + 8..section + 12].copy_from_slice(&0x400_u32.to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&0x400_u32.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section + 36..section + 40].copy_from_slice(&0x40000040_u32.to_le_bytes());

        // Root resource directory: RCDATA -> resource ID 1 -> data entry.
        bytes[0x20E..0x210].copy_from_slice(&1_u16.to_le_bytes());
        bytes[0x210..0x214].copy_from_slice(&10_u32.to_le_bytes());
        bytes[0x214..0x218].copy_from_slice(&0x80000018_u32.to_le_bytes());
        bytes[0x226..0x228].copy_from_slice(&1_u16.to_le_bytes());
        bytes[0x228..0x22C].copy_from_slice(&1_u32.to_le_bytes());
        bytes[0x22C..0x230].copy_from_slice(&0x30_u32.to_le_bytes());
        bytes[0x230..0x234].copy_from_slice(&0x1100_u32.to_le_bytes());
        bytes[0x234..0x238].copy_from_slice(&4_u32.to_le_bytes());
        bytes[0x238..0x23C].copy_from_slice(&1200_u32.to_le_bytes());
        bytes[0x300..0x304].copy_from_slice(b"DATA");

        // One HIGHLOW base-relocation entry at RVA 0x1080.
        bytes[0x280..0x284].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[0x284..0x288].copy_from_slice(&10_u32.to_le_bytes());
        bytes[0x288..0x28A].copy_from_slice(&0x3000_u16.to_le_bytes());

        // A metadata-only WIN_CERTIFICATE record (no signature verification).
        bytes[0x500..0x504].copy_from_slice(&8_u32.to_le_bytes());
        bytes[0x504..0x506].copy_from_slice(&0x0200_u16.to_le_bytes());
        bytes[0x506..0x508].copy_from_slice(&2_u16.to_le_bytes());

        let prefix = bytes[..64].to_vec();
        let size = bytes.len() as u64;
        let (path, mut file) = temporary_file(&bytes);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();
        assert!(report.fields.iter().any(|(name, value)| {
            *name == "resources" && value.contains("RCDATA/#1") && value.contains("4 bytes")
        }));
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| { *name == "base relocations" && value.contains("HIGHLOW") }));
        assert!(report.fields.iter().any(|(name, value)| {
            *name == "certificates" && value.contains("PKCS#7 signed data")
        }));
        drop(file);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn parses_remaining_pe_directories_and_rich_header_metadata() {
        let mut bytes = vec![0_u8; 0x1100];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
        bytes[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&240_u16.to_le_bytes());

        // PE32+ optional header and all 16 data-directory slots.
        let optional = 0x98;
        bytes[optional..optional + 2].copy_from_slice(&0x20B_u16.to_le_bytes());
        bytes[optional + 24..optional + 32].copy_from_slice(&0x140000000_u64.to_le_bytes());
        bytes[optional + 32..optional + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[optional + 36..optional + 40].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[optional + 56..optional + 60].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[optional + 60..optional + 64].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[optional + 108..optional + 112].copy_from_slice(&16_u32.to_le_bytes());
        let directories = optional + 112;
        for (index, rva, size) in [
            (3_usize, 0x1100_u32, 12_u32),
            (4, 0x1000, 8), // Security directory uses a file offset, not an RVA.
            (11, 0x1200, 24),
            (13, 0x1300, 64),
            (14, 0x1400, 72),
        ] {
            let at = directories + index * 8;
            bytes[at..at + 4].copy_from_slice(&rva.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
        }

        // A single section backs RVAs 0x1000..0x1E00 at raw offset 0x200.
        let section = optional + 240;
        bytes[section..section + 8].copy_from_slice(b".rdata\0\0");
        bytes[section + 8..section + 12].copy_from_slice(&0xE00_u32.to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&0xE00_u32.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section + 36..section + 40].copy_from_slice(&0x40000040_u32.to_le_bytes());

        // DanS + XOR-encoded padding, one product/build pair, Rich marker and key.
        let rich_key = 0x12345678_u32;
        bytes[0x44..0x48].copy_from_slice(&(0x536E6144_u32 ^ rich_key).to_le_bytes());
        for at in [0x48_usize, 0x4C, 0x50] {
            bytes[at..at + 4].copy_from_slice(&rich_key.to_le_bytes());
        }
        bytes[0x54..0x58].copy_from_slice(&(0x00010002_u32 ^ rich_key).to_le_bytes());
        bytes[0x58..0x5C].copy_from_slice(&(3_u32 ^ rich_key).to_le_bytes());
        bytes[0x5C..0x60].copy_from_slice(b"Rich");
        bytes[0x60..0x64].copy_from_slice(&rich_key.to_le_bytes());

        // IMAGE_RUNTIME_FUNCTION_ENTRY at RVA 0x1100.
        bytes[0x300..0x304].copy_from_slice(&0x1500_u32.to_le_bytes());
        bytes[0x304..0x308].copy_from_slice(&0x1510_u32.to_le_bytes());
        bytes[0x308..0x30C].copy_from_slice(&0x1600_u32.to_le_bytes());

        // Bound-import descriptor, null terminator, then its module-name string.
        bytes[0x400..0x404].copy_from_slice(&0x11111111_u32.to_le_bytes());
        bytes[0x404..0x406].copy_from_slice(&16_u16.to_le_bytes());
        bytes[0x410..0x41A].copy_from_slice(b"bound.dll\0");

        // Delay-import descriptor with RVA-based name and INT/IAT references.
        bytes[0x500..0x504].copy_from_slice(&1_u32.to_le_bytes());
        bytes[0x504..0x508].copy_from_slice(&0x1340_u32.to_le_bytes());
        bytes[0x50C..0x510].copy_from_slice(&0x1360_u32.to_le_bytes());
        bytes[0x510..0x514].copy_from_slice(&0x1350_u32.to_le_bytes());
        bytes[0x540..0x54A].copy_from_slice(b"delay.dll\0");
        bytes[0x550..0x558].copy_from_slice(&0x1380_u64.to_le_bytes());
        bytes[0x580..0x582].copy_from_slice(&7_u16.to_le_bytes());
        bytes[0x582..0x58C].copy_from_slice(b"DelayFunc\0");

        // CLR header, with all advertised data ranges backed by the section.
        bytes[0x600..0x604].copy_from_slice(&72_u32.to_le_bytes());
        bytes[0x604..0x606].copy_from_slice(&2_u16.to_le_bytes());
        bytes[0x606..0x608].copy_from_slice(&5_u16.to_le_bytes());
        bytes[0x608..0x60C].copy_from_slice(&0x1700_u32.to_le_bytes());
        bytes[0x60C..0x610].copy_from_slice(&16_u32.to_le_bytes());
        bytes[0x610..0x614].copy_from_slice(&1_u32.to_le_bytes());
        bytes[0x618..0x61C].copy_from_slice(&0x1710_u32.to_le_bytes());
        bytes[0x61C..0x620].copy_from_slice(&8_u32.to_le_bytes());
        bytes[0x620..0x624].copy_from_slice(&0x1720_u32.to_le_bytes());
        bytes[0x624..0x628].copy_from_slice(&8_u32.to_le_bytes());
        bytes[0x640..0x644].copy_from_slice(&0x1730_u32.to_le_bytes());
        bytes[0x644..0x648].copy_from_slice(&8_u32.to_le_bytes());

        // Metadata and the three other CLR payload ranges.
        bytes[0x900..0x910].fill(0x41);
        bytes[0x910..0x918].fill(0x42);
        bytes[0x920..0x928].fill(0x43);
        bytes[0x930..0x938].fill(0x44);

        // A certificate record is outside the section data; overlay starts after it.
        bytes[0x1000..0x1004].copy_from_slice(&8_u32.to_le_bytes());
        bytes[0x1004..0x1006].copy_from_slice(&0x0200_u16.to_le_bytes());
        bytes[0x1006..0x1008].copy_from_slice(&2_u16.to_le_bytes());

        let prefix = bytes[..64].to_vec();
        let size = bytes.len() as u64;
        let (path, mut file) = temporary_file(&bytes);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();

        let value = |field: &str| {
            report
                .fields
                .iter()
                .find(|(name, _)| *name == field)
                .map(|(_, value)| value.as_str())
                .unwrap_or_default()
        };
        assert!(value("exception and unwind data").contains("0x1500..0x1510"));
        assert!(value("bound imports").contains("bound.dll"));
        assert!(
            value("delay imports").contains("delay.dll")
                && value("delay imports").contains("DelayFunc")
        );
        assert!(
            value("CLR metadata").contains("runtime 2.5")
                && value("CLR metadata").contains("metadata RVA 0x1700")
        );
        assert!(
            value("Rich header").contains("Rich header XOR key")
                && value("Rich header").contains("product 1 | build 2 | count 3")
        );
        assert_eq!(value("overlay"), "offset 0x1008 | 248 bytes");
        assert!(
            !value("validation").contains("cannot be mapped")
                && !value("validation").contains("not file-backed")
                && !value("validation").contains("outside file bounds"),
            "unexpected PE validation errors: {}",
            value("validation")
        );

        drop(file);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn parses_elf64_extended_numbering_from_section_header_zero() {
        let mut bytes = vec![0_u8; 0x200];
        bytes[..4].copy_from_slice(b"\x7FELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x401000_u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
        bytes[40..48].copy_from_slice(&120_u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&u16::MAX.to_le_bytes());
        bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());
        bytes[60..62].copy_from_slice(&0_u16.to_le_bytes());
        bytes[62..64].copy_from_slice(&u16::MAX.to_le_bytes());

        // One PT_LOAD entry; extended e_phnum is stored in shdr[0].sh_info.
        bytes[64..68].copy_from_slice(&1_u32.to_le_bytes());
        bytes[68..72].copy_from_slice(&5_u32.to_le_bytes());
        bytes[80..88].copy_from_slice(&0x400000_u64.to_le_bytes());
        bytes[120 + 32..120 + 40].copy_from_slice(&1_u64.to_le_bytes());
        bytes[120 + 44..120 + 48].copy_from_slice(&1_u32.to_le_bytes());

        let prefix = bytes[..64].to_vec();
        let size = bytes.len() as u64;
        let (path, mut file) = temporary_file(&bytes);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();

        assert_eq!(report.format, "ELF");
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| { *name == "program headers" && value.contains("1 entries") }));
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| { *name == "section headers" && value.contains("1 entries") }));
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| { *name == "ELF header size" && value == "64 bytes" }));
        let validation = report
            .fields
            .iter()
            .find(|(name, _)| *name == "validation")
            .map(|(_, value)| value.as_str())
            .unwrap_or_default();
        assert!(
            !validation.contains("extended numbering"),
            "unexpected extended-numbering validation: {validation}"
        );

        drop(file);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn reports_missing_elf_section_zero_and_incorrect_header_size() {
        let mut bytes = vec![0_u8; 64];
        bytes[..4].copy_from_slice(b"\x7FELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[52..54].copy_from_slice(&63_u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&u16::MAX.to_le_bytes());
        bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());

        let prefix = bytes.clone();
        let size = bytes.len() as u64;
        let (path, mut file) = temporary_file(&bytes);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();
        let validation = report
            .fields
            .iter()
            .find(|(name, _)| *name == "validation")
            .map(|(_, value)| value.as_str())
            .unwrap_or_default();

        assert!(validation.contains("ELF extended numbering requires a valid section header zero"));
        assert!(validation.contains("invalid ELF header size 63; expected 64"));

        drop(file);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn parses_elf_gnu_build_id_from_note_segment() {
        let mut bytes = vec![0_u8; 0x140];
        bytes[..4].copy_from_slice(b"\x7FELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x401000_u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());
        bytes[64..68].copy_from_slice(&4_u32.to_le_bytes()); // PT_NOTE
        bytes[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
        bytes[96..104].copy_from_slice(&20_u64.to_le_bytes());
        bytes[104..112].copy_from_slice(&20_u64.to_le_bytes());
        bytes[112..120].copy_from_slice(&4_u64.to_le_bytes());
        bytes[0x100..0x104].copy_from_slice(&4_u32.to_le_bytes());
        bytes[0x104..0x108].copy_from_slice(&4_u32.to_le_bytes());
        bytes[0x108..0x10C].copy_from_slice(&3_u32.to_le_bytes());
        bytes[0x10C..0x110].copy_from_slice(b"GNU\0");
        bytes[0x110..0x114].copy_from_slice(&[1, 2, 3, 4]);

        let prefix = bytes[..64].to_vec();
        let size = bytes.len() as u64;
        let (path, mut file) = temporary_file(&bytes);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();
        assert!(report.fields.iter().any(|(name, value)| {
            *name == "notes and build IDs" && value.contains("GNU build ID: 01020304")
        }));
        drop(file);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn decodes_macho_export_trie_leaf() {
        let mut bytes = vec![0_u8; 0x100];
        bytes[..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        bytes[4..8].copy_from_slice(&0x01000007_u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&2_u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&1_u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&16_u32.to_le_bytes());
        bytes[32..36].copy_from_slice(&0x80000033_u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&16_u32.to_le_bytes());
        bytes[40..44].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[44..48].copy_from_slice(&11_u32.to_le_bytes());
        bytes[0x80..0x8B].copy_from_slice(&[0, 1, b'f', b'o', b'o', 0, 7, 2, 0, 0x10, 0]);

        let prefix = bytes[..64].to_vec();
        let size = bytes.len() as u64;
        let (path, mut file) = temporary_file(&bytes);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();
        assert!(report.fields.iter().any(|(name, value)| {
            *name == "exports" && value.contains("foo:") && value.contains("address 0x10")
        }));
        drop(file);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn decodes_macho_section_relocation_entries() {
        let mut bytes = vec![0_u8; 0x200];
        bytes[..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        bytes[4..8].copy_from_slice(&0x01000007_u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&2_u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&1_u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&152_u32.to_le_bytes());

        let command = 32;
        bytes[command..command + 4].copy_from_slice(&0x19_u32.to_le_bytes());
        bytes[command + 4..command + 8].copy_from_slice(&152_u32.to_le_bytes());
        bytes[command + 8..command + 14].copy_from_slice(b"__TEXT");
        bytes[command + 24..command + 32].copy_from_slice(&0x100000000_u64.to_le_bytes());
        bytes[command + 32..command + 40].copy_from_slice(&0x100_u64.to_le_bytes());
        bytes[command + 40..command + 48].copy_from_slice(&0x100_u64.to_le_bytes());
        bytes[command + 48..command + 56].copy_from_slice(&0x40_u64.to_le_bytes());
        bytes[command + 64..command + 68].copy_from_slice(&1_u32.to_le_bytes());

        let section = command + 72;
        bytes[section..section + 6].copy_from_slice(b"__text");
        bytes[section + 16..section + 22].copy_from_slice(b"__TEXT");
        bytes[section + 32..section + 40].copy_from_slice(&0x100000000_u64.to_le_bytes());
        bytes[section + 40..section + 48].copy_from_slice(&0x40_u64.to_le_bytes());
        bytes[section + 48..section + 52].copy_from_slice(&0x100_u32.to_le_bytes());
        bytes[section + 56..section + 60].copy_from_slice(&0x180_u32.to_le_bytes());
        bytes[section + 60..section + 64].copy_from_slice(&1_u32.to_le_bytes());
        bytes[0x180..0x184].copy_from_slice(&0x10_u32.to_le_bytes());
        bytes[0x184..0x188].copy_from_slice(&0x0D000123_u32.to_le_bytes());

        let prefix = bytes[..64].to_vec();
        let size = bytes.len() as u64;
        let (path, mut file) = temporary_file(&bytes);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();
        assert!(report.fields.iter().any(|(name, value)| {
            *name == "relocations" && value.contains("X86_64_RELOC_UNSIGNED")
        }));
        drop(file);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn malformed_macho_export_trie_is_reported_without_panicking() {
        let mut bytes = vec![0_u8; 0x90];
        bytes[..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        bytes[4..8].copy_from_slice(&0x01000007_u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&2_u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&1_u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&16_u32.to_le_bytes());
        bytes[32..36].copy_from_slice(&0x80000033_u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&16_u32.to_le_bytes());
        bytes[40..44].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[44..48].copy_from_slice(&1_u32.to_le_bytes());
        bytes[0x80] = 0x80;
        let prefix = bytes[..64].to_vec();
        let (path, mut file) = temporary_file(&bytes);
        let report = inspect(&mut file, &prefix, bytes.len() as u64)
            .unwrap()
            .unwrap();
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| { *name == "validation" && value.contains("export trie") }));
        drop(file);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn resolves_elf_extended_program_section_and_string_table_counts() {
        let mut bytes = vec![0_u8; 0x200];
        bytes[..4].copy_from_slice(b"\x7FELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x401000_u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
        bytes[40..48].copy_from_slice(&0x120_u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&0xFFFF_u16.to_le_bytes());
        bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());
        bytes[60..62].copy_from_slice(&0_u16.to_le_bytes());
        bytes[62..64].copy_from_slice(&0xFFFF_u16.to_le_bytes());

        // Section header zero carries the true table counts and string-table index.
        bytes[0x120 + 32..0x120 + 40].copy_from_slice(&2_u64.to_le_bytes());
        bytes[0x120 + 40..0x120 + 44].copy_from_slice(&1_u32.to_le_bytes());
        bytes[0x120 + 44..0x120 + 48].copy_from_slice(&1_u32.to_le_bytes());

        // A single, empty PT_LOAD program header.
        bytes[64..68].copy_from_slice(&1_u32.to_le_bytes());
        bytes[68..72].copy_from_slice(&4_u32.to_le_bytes());
        bytes[72..80].copy_from_slice(&0_u64.to_le_bytes());
        bytes[80..88].copy_from_slice(&0x400000_u64.to_le_bytes());
        bytes[96..104].copy_from_slice(&0_u64.to_le_bytes());
        bytes[104..112].copy_from_slice(&0_u64.to_le_bytes());
        bytes[112..120].copy_from_slice(&1_u64.to_le_bytes());

        // Section one is the string table referenced by e_shstrndx.
        let section_one = 0x120 + 64;
        bytes[section_one + 4..section_one + 8].copy_from_slice(&3_u32.to_le_bytes());
        bytes[section_one + 24..section_one + 32].copy_from_slice(&0x1C0_u64.to_le_bytes());
        bytes[section_one + 32..section_one + 40].copy_from_slice(&1_u64.to_le_bytes());
        bytes[0x1C0] = 0;

        let prefix = bytes[..64].to_vec();
        let size = bytes.len() as u64;
        let (path, mut file) = temporary_file(&bytes);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| { *name == "program headers" && value.starts_with("1 entries") }));
        assert!(report
            .fields
            .iter()
            .any(|(name, value)| { *name == "section headers" && value.starts_with("2 entries") }));
        assert!(!report.fields.iter().any(|(name, value)| {
            *name == "validation" && value.contains("extended numbering")
        }));
        drop(file);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn maps_pe_import_descriptors_across_noncontiguous_section_raw_ranges() {
        let mut bytes = vec![0_u8; 0x900];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
        bytes[0x86..0x88].copy_from_slice(&2_u16.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&240_u16.to_le_bytes());

        let optional = 0x98;
        bytes[optional..optional + 2].copy_from_slice(&0x20B_u16.to_le_bytes());
        bytes[optional + 24..optional + 32].copy_from_slice(&0x140000000_u64.to_le_bytes());
        bytes[optional + 32..optional + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[optional + 36..optional + 40].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[optional + 56..optional + 60].copy_from_slice(&0x3000_u32.to_le_bytes());
        bytes[optional + 60..optional + 64].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[optional + 108..optional + 112].copy_from_slice(&16_u32.to_le_bytes());
        let import_directory = optional + 112 + 8;
        bytes[import_directory..import_directory + 4].copy_from_slice(&0x11EC_u32.to_le_bytes());
        bytes[import_directory + 4..import_directory + 8].copy_from_slice(&60_u32.to_le_bytes());

        let section_table = optional + 240;
        bytes[section_table..section_table + 8].copy_from_slice(b".one\0\0\0\0");
        bytes[section_table + 8..section_table + 12].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section_table + 12..section_table + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[section_table + 16..section_table + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section_table + 20..section_table + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section_table + 36..section_table + 40]
            .copy_from_slice(&0x40000040_u32.to_le_bytes());

        let second_section = section_table + 40;
        bytes[second_section..second_section + 8].copy_from_slice(b".two\0\0\0\0");
        bytes[second_section + 8..second_section + 12].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[second_section + 12..second_section + 16].copy_from_slice(&0x1200_u32.to_le_bytes());
        bytes[second_section + 16..second_section + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[second_section + 20..second_section + 24].copy_from_slice(&0x600_u32.to_le_bytes());
        bytes[second_section + 36..second_section + 40]
            .copy_from_slice(&0x40000040_u32.to_le_bytes());

        // First descriptor ends exactly at the first section's virtual boundary.
        bytes[0x3EC + 12..0x3EC + 16].copy_from_slice(&0x1230_u32.to_le_bytes());
        bytes[0x3EC + 16..0x3EC + 20].copy_from_slice(&0x1238_u32.to_le_bytes());
        // Second descriptor must be remapped into the noncontiguous second raw range.
        bytes[0x600 + 12..0x600 + 16].copy_from_slice(&0x1240_u32.to_le_bytes());
        bytes[0x600 + 16..0x600 + 20].copy_from_slice(&0x1248_u32.to_le_bytes());
        bytes[0x630..0x63A].copy_from_slice(b"first.dll\0");
        bytes[0x640..0x64B].copy_from_slice(b"second.dll\0");

        let prefix = bytes[..64].to_vec();
        let size = bytes.len() as u64;
        let (path, mut file) = temporary_file(&bytes);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();
        assert!(report.fields.iter().any(|(name, value)| {
            *name == "imports" && value.contains("first.dll") && value.contains("second.dll")
        }));
        drop(file);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_undersized_macho_segment_load_command() {
        let mut bytes = vec![0_u8; 40];
        bytes[..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        bytes[4..8].copy_from_slice(&0x01000007_u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&2_u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&1_u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&8_u32.to_le_bytes());
        bytes[32..36].copy_from_slice(&1_u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&8_u32.to_le_bytes());

        let prefix = bytes[..bytes.len().min(64)].to_vec();
        let size = bytes.len() as u64;
        let (path, mut file) = temporary_file(&bytes);
        let report = inspect(&mut file, &prefix, size).unwrap().unwrap();
        assert!(report.fields.iter().any(|(name, value)| {
            *name == "validation" && value.contains("shorter than its 56-byte header")
        }));
        drop(file);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn parses_pe_bound_import_module_names() {
        let mut bytes = vec![0_u8; 0x300];
        bytes[0x100..0x104].copy_from_slice(&0x12345678_u32.to_le_bytes());
        bytes[0x104..0x106].copy_from_slice(&0x20_u16.to_le_bytes());
        bytes[0x106..0x108].copy_from_slice(&0_u16.to_le_bytes());
        bytes[0x120..0x12A].copy_from_slice(b"bound.dll\0");
        let size = bytes.len() as u64;
        let map = AddressMap::new(
            0x100,
            size,
            vec![AddressMapping {
                virtual_start: 0x1000,
                memory_size: 0x200,
                file_start: FileOffset(0x100),
                file_size: 0x200,
            }],
        );
        let mut reader = std::io::Cursor::new(bytes);
        let (lines, errors) = pe_bound_import_report(&mut reader, size, &map, 0x1000, 16).unwrap();
        assert!(errors.is_empty());
        assert!(lines.iter().any(|line| line.contains("bound.dll")));
    }

    #[test]
    fn parses_pe_delay_import_descriptors() {
        let mut bytes = vec![0_u8; 0x300];
        bytes[0x100..0x104].copy_from_slice(&1_u32.to_le_bytes());
        bytes[0x104..0x108].copy_from_slice(&0x1040_u32.to_le_bytes());
        bytes[0x10C..0x110].copy_from_slice(&0x1050_u32.to_le_bytes());
        bytes[0x140..0x14A].copy_from_slice(b"delay.dll\0");
        let size = bytes.len() as u64;
        let map = AddressMap::new(
            0x100,
            size,
            vec![AddressMapping {
                virtual_start: 0x1000,
                memory_size: 0x200,
                file_start: FileOffset(0x100),
                file_size: 0x200,
            }],
        );
        let mut reader = std::io::Cursor::new(bytes);
        let (lines, errors) =
            pe_delay_import_report(&mut reader, size, &map, 0x1000, 64, false, 0x400000).unwrap();
        assert!(errors.is_empty());
        assert!(lines.iter().any(|line| line.contains("delay.dll")));
    }

    #[test]
    fn parses_pe_clr_header_and_checks_metadata_range() {
        let mut bytes = vec![0_u8; 0x300];
        bytes[0x100..0x104].copy_from_slice(&72_u32.to_le_bytes());
        bytes[0x104..0x106].copy_from_slice(&2_u16.to_le_bytes());
        bytes[0x106..0x108].copy_from_slice(&5_u16.to_le_bytes());
        bytes[0x108..0x10C].copy_from_slice(&0x1060_u32.to_le_bytes());
        bytes[0x10C..0x110].copy_from_slice(&4_u32.to_le_bytes());
        bytes[0x110..0x114].copy_from_slice(&1_u32.to_le_bytes());
        let size = bytes.len() as u64;
        let map = AddressMap::new(
            0x100,
            size,
            vec![AddressMapping {
                virtual_start: 0x1000,
                memory_size: 0x200,
                file_start: FileOffset(0x100),
                file_size: 0x200,
            }],
        );
        let mut reader = std::io::Cursor::new(bytes);
        let (lines, errors) = pe_clr_report(&mut reader, size, &map, 0x1000, 72).unwrap();
        assert!(errors.is_empty());
        assert!(lines.iter().any(|line| line.contains("runtime 2.5")));
        assert!(lines
            .iter()
            .any(|line| line.contains("metadata RVA 0x1060")));
    }

    #[test]
    fn parses_pe_rich_header_product_build_records() {
        let mut bytes = vec![0_u8; 0x100];
        let key = 0x12345678_u32;
        bytes[0x50..0x54].copy_from_slice(&(0x536E6144_u32 ^ key).to_le_bytes());
        for offset in [0x54, 0x58, 0x5C] {
            bytes[offset..offset + 4].copy_from_slice(&key.to_le_bytes());
        }
        bytes[0x60..0x64].copy_from_slice(&(0x00100002_u32 ^ key).to_le_bytes());
        bytes[0x64..0x68].copy_from_slice(&(10_u32 ^ key).to_le_bytes());
        bytes[0x68..0x6C].copy_from_slice(b"Rich");
        bytes[0x6C..0x70].copy_from_slice(&key.to_le_bytes());
        let size = bytes.len() as u64;
        let mut reader = std::io::Cursor::new(bytes);
        let (lines, errors) = pe_rich_header_report(&mut reader, size, 0x100).unwrap();
        assert!(errors.is_empty());
        assert!(lines
            .iter()
            .any(|line| line.contains("product 16 | build 2 | count 10")));
    }

    #[test]
    fn parses_pe_amd64_runtime_function_entries() {
        let mut bytes = vec![0_u8; 0x300];
        bytes[0x100..0x104].copy_from_slice(&0x1080_u32.to_le_bytes());
        bytes[0x104..0x108].copy_from_slice(&0x1090_u32.to_le_bytes());
        bytes[0x108..0x10C].copy_from_slice(&0x10A0_u32.to_le_bytes());
        let size = bytes.len() as u64;
        let map = AddressMap::new(
            0x100,
            size,
            vec![AddressMapping {
                virtual_start: 0x1000,
                memory_size: 0x200,
                file_start: FileOffset(0x100),
                file_size: 0x200,
            }],
        );
        let mut reader = std::io::Cursor::new(bytes);
        let (lines, errors) =
            pe_exception_report(&mut reader, size, &map, 0x1000, 12, 0x8664).unwrap();
        assert!(errors.is_empty());
        assert!(lines.iter().any(|line| line.contains("0x1080..0x1090")));
    }
}
