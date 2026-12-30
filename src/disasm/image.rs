use super::model::{CodeRegion, DataSymbol, DisasmArchitecture, ExecutableImage, FunctionSymbol};
use crate::formats::model::Endianness;
use std::fs;
use std::path::Path;

const MAX_IMAGE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_REGIONS: usize = 4096;
const MAX_SYMBOLS: usize = 16_384;
const MAX_TABLE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, Default)]
pub struct ImageOptions {
    pub architecture: Option<DisasmArchitecture>,
    pub endianness: Option<Endianness>,
    pub base_address: Option<u64>,
    pub file_offset: Option<u64>,
    pub length: Option<u64>,
    pub slice_index: usize,
}


const MAX_STRING_SCAN_BYTES: usize = 64 * 1024 * 1024;
const MAX_STRING_CANDIDATES: usize = 8192;
const MAX_STRING_BYTES: usize = 4096;
const MIN_STRING_CHARS: usize = 4;

/// Recover bounded printable UTF-8/ASCII and UTF-16 strings from a
/// file-backed region whose virtual-address mapping is known.
fn scan_string_symbols(bytes: &[u8], virtual_address: u64, budget: usize) -> Vec<DataSymbol> {
    if budget == 0 || bytes.is_empty() {
        return Vec::new();
    }

    let scan = &bytes[..bytes.len().min(MAX_STRING_SCAN_BYTES)];
    let limit = budget.min(MAX_STRING_CANDIDATES);
    let mut found = std::collections::BTreeMap::<u64, DataSymbol>::new();

    let mut index = 0_usize;
    while index < scan.len() && found.len() < limit {
        if !is_utf8_string_byte(scan[index]) {
            index += 1;
            continue;
        }
        let start = index;
        while index < scan.len()
            && is_utf8_string_byte(scan[index])
            && index.saturating_sub(start) <= MAX_STRING_BYTES
        {
            index += 1;
        }
        let length = index.saturating_sub(start);
        if length == 0 {
            continue;
        }
        if length > MAX_STRING_BYTES {
            // Reject the whole overlong run rather than recovering an arbitrary
            // suffix as a separate string candidate.
            while index < scan.len() && is_utf8_string_byte(scan[index]) {
                index += 1;
            }
            continue;
        }
        if let Ok(value) = std::str::from_utf8(&scan[start..index]) {
            if is_recovered_string(value) {
                if let Some(address) = virtual_address.checked_add(start as u64) {
                    found.entry(address).or_insert_with(|| DataSymbol {
                        address,
                        name: format!("string:{value}"),
                        size: Some(length as u64),
                    });
                }
            }
        }
    }

    for little_endian in [true, false] {
        let mut start = 0_usize;
        while start.saturating_add(1) < scan.len() && found.len() < limit {
            let mut cursor = start;
            let mut units = Vec::new();
            let mut expected_byte_order_pairs = 0_usize;
            while cursor.saturating_add(1) < scan.len()
                && units.len() < MAX_STRING_BYTES / 2
            {
                let pair = [scan[cursor], scan[cursor + 1]];
                let unit = if little_endian {
                    u16::from_le_bytes(pair)
                } else {
                    u16::from_be_bytes(pair)
                };
                if unit == 0 {
                    break;
                }
                let Some(character) = char::from_u32(u32::from(unit)) else {
                    break;
                };
                if character.is_control() {
                    break;
                }
                let (text_byte, quiet_byte) = if little_endian {
                    (pair[0], pair[1])
                } else {
                    (pair[1], pair[0])
                };
                if (0x20..=0x7E).contains(&text_byte) && quiet_byte < 0x20 {
                    expected_byte_order_pairs += 1;
                }
                units.push(unit);
                cursor += 2;
            }

            let mut oversized_utf16 = false;
            let reached_utf16_limit = units.len() == MAX_STRING_BYTES / 2;
            if reached_utf16_limit {
                while cursor.saturating_add(1) < scan.len() {
                    let pair = [scan[cursor], scan[cursor + 1]];
                    let unit = if little_endian {
                        u16::from_le_bytes(pair)
                    } else {
                        u16::from_be_bytes(pair)
                    };
                    if unit == 0
                        || char::from_u32(u32::from(unit))
                            .is_none_or(|character| character.is_control())
                    {
                        break;
                    }
                    oversized_utf16 = true;
                    cursor += 2;
                }
            }

            let plausible_utf16 = !units.is_empty()
                && expected_byte_order_pairs.saturating_mul(2) >= units.len();
            if !oversized_utf16
                && plausible_utf16
                && units.len() >= MIN_STRING_CHARS
            {
                if let Ok(value) = String::from_utf16(&units) {
                    if is_recovered_string(&value) {
                        if let Some(address) = virtual_address.checked_add(start as u64) {
                            found.entry(address).or_insert_with(|| DataSymbol {
                                address,
                                name: format!("string:{value}"),
                                size: Some((units.len() * 2) as u64),
                            });
                        }
                    }
                }
            }
            // Consume the whole candidate run (and its delimiter) rather than
            // rescanning every interior character as a new candidate.
            start = if cursor > start {
                cursor.saturating_add(2)
            } else {
                start.saturating_add(2)
            };
        }
    }

    found.into_values().take(limit).collect()
}

fn is_utf8_string_byte(byte: u8) -> bool {
    (0x20..=0x7E).contains(&byte) || byte >= 0x80
}

fn is_recovered_string(value: &str) -> bool {
    let characters = value.chars().collect::<Vec<_>>();
    characters.len() >= MIN_STRING_CHARS
        && characters.len() <= MAX_STRING_BYTES
        && characters.iter().any(|character| character.is_alphanumeric())
        && characters.iter().all(|character| !character.is_control())
}


pub fn load_image(path: &Path, options: &ImageOptions) -> Result<ExecutableImage, String> {
    let metadata =
        fs::metadata(path).map_err(|error| format!("cannot read '{}': {error}", path.display()))?;
    if metadata.len() > MAX_IMAGE_BYTES {
        return Err(format!(
            "input is {} bytes; disassembly input limit is {} bytes",
            metadata.len(),
            MAX_IMAGE_BYTES
        ));
    }
    let bytes =
        fs::read(path).map_err(|error| format!("cannot read '{}': {error}", path.display()))?;
    load_image_from_bytes(path, &bytes, options)
}

/// Load and map an executable image from an in-memory byte slice.
///
/// This is the same parser path used by the CLI and is public so tests and fuzzers
/// can exercise the complete image parser without temporary files.
pub fn load_image_from_bytes(
    path: &Path,
    bytes: &[u8],
    options: &ImageOptions,
) -> Result<ExecutableImage, String> {
    if bytes.is_empty() {
        return Err("cannot disassemble an empty file".to_string());
    }
    if bytes.len() as u64 > MAX_IMAGE_BYTES {
        return Err(format!(
            "input is {} bytes; disassembly input limit is {} bytes",
            bytes.len(),
            MAX_IMAGE_BYTES
        ));
    }

    let mut image = if bytes.starts_with(b"MZ") {
        parse_pe(path, bytes)?
    } else if bytes.starts_with(b"\x7FELF") {
        parse_elf(path, bytes)?
    } else if is_macho_magic(bytes) {
        parse_macho(path, bytes, options.slice_index)?
    } else {
        let architecture = options.architecture.ok_or_else(|| {
            "raw input is not PE/ELF/Mach-O; specify --arch and optionally --base-address"
                .to_string()
        })?;
        let offset = options.file_offset.unwrap_or(0);
        let end = offset
            .checked_add(
                options
                    .length
                    .unwrap_or((bytes.len() as u64).saturating_sub(offset)),
            )
            .ok_or_else(|| "raw input range overflows".to_string())?;
        if end > bytes.len() as u64 || offset >= end {
            return Err("raw input offset/length is outside file bounds or empty".to_string());
        }
        let start =
            usize::try_from(offset).map_err(|_| "raw file offset does not fit this platform")?;
        let finish = usize::try_from(end).map_err(|_| "raw file end does not fit this platform")?;
        let region = CodeRegion {
            name: "raw".to_string(),
            file_offset: offset,
            virtual_address: options.base_address.unwrap_or(offset),
            bytes: bytes[start..finish].to_vec(),
        };
        ExecutableImage {
            path: path.display().to_string(),
            format: "raw".to_string(),
            architecture,
            endianness: options.endianness.unwrap_or(Endianness::Little),
            entrypoint: Some(options.base_address.unwrap_or(offset)),
            entrypoint_architecture: None,
            regions: vec![region],
            symbols: Vec::new(),
            data_symbols: Vec::new(),
            warnings: vec![
                "raw input has no executable metadata; address and architecture are user-supplied"
                    .to_string(),
            ],
        }
    };

    if let Some(architecture) = options.architecture {
        image.architecture = architecture;
        image.warnings.push(format!(
            "architecture overridden by user: {}",
            architecture.label()
        ));
    }
    if let Some(endianness) = options.endianness {
        image.endianness = endianness;
    }
    if image.format == "raw" {
        if let Some(base) = options.base_address {
            if let Some(region) = image.regions.first_mut() {
                region.virtual_address = base;
            }
            image.entrypoint = Some(base);
        }
    } else if options.base_address.is_some() {
        image.warnings.push("--base-address is ignored for executable formats; their image virtual addresses are used".to_string());
    }

    if image.format != "raw" && (options.file_offset.is_some() || options.length.is_some()) {
        filter_regions(
            &mut image,
            options.file_offset.unwrap_or(0),
            options.length.unwrap_or(u64::MAX),
        )?;
    }
    if image.regions.is_empty() {
        return Err("no executable code region was found in the selected input range".to_string());
    }
    if image.format == "raw" && image.data_symbols.is_empty() {
        for region in &image.regions {
            if image.data_symbols.len() >= MAX_STRING_CANDIDATES {
                break;
            }
            let remaining = MAX_STRING_CANDIDATES.saturating_sub(image.data_symbols.len());
            image.data_symbols.extend(scan_string_symbols(
                &region.bytes,
                region.virtual_address,
                remaining,
            ));
        }
    }
    image.symbols.retain(|symbol| {
        image
            .regions
            .iter()
            .any(|region| region.contains(symbol.address))
    });
    if image
        .entrypoint
        .is_some_and(|entry| !image.regions.iter().any(|region| region.contains(entry)))
    {
        image
            .warnings
            .push("entry point is not inside the selected executable code regions".to_string());
    }
    Ok(image)
}

fn filter_regions(
    image: &mut ExecutableImage,
    requested_start: u64,
    requested_length: u64,
) -> Result<(), String> {
    let requested_end = if requested_length == u64::MAX {
        u64::MAX
    } else {
        requested_start
            .checked_add(requested_length)
            .ok_or_else(|| "selected file range overflows".to_string())?
    };
    let mut filtered = Vec::new();
    for region in &image.regions {
        let region_start = region.file_offset;
        let region_end = region_start
            .checked_add(region.bytes.len() as u64)
            .ok_or_else(|| format!("{} file range overflows", region.name))?;
        let start = region_start.max(requested_start);
        let end = region_end.min(requested_end);
        if start >= end {
            continue;
        }
        let local_start = usize::try_from(start - region_start)
            .map_err(|_| "region start does not fit this platform")?;
        let local_end = usize::try_from(end - region_start)
            .map_err(|_| "region end does not fit this platform")?;
        let virtual_address = region
            .virtual_address
            .checked_add(start - region_start)
            .ok_or_else(|| format!("{} virtual address overflows", region.name))?;
        filtered.push(CodeRegion {
            name: region.name.clone(),
            file_offset: start,
            virtual_address,
            bytes: region.bytes[local_start..local_end].to_vec(),
        });
    }
    image.regions = filtered;
    Ok(())
}

fn parse_pe(path: &Path, data: &[u8]) -> Result<ExecutableImage, String> {
    if data.len() < 64 {
        return Err("truncated PE DOS header".to_string());
    }
    let pe_offset = u32le(data, 0x3C).ok_or("missing PE e_lfanew")? as usize;
    let coff = data
        .get(
            pe_offset
                ..pe_offset
                    .checked_add(24)
                    .ok_or("PE header offset overflow")?,
        )
        .filter(|header| header.starts_with(b"PE\0\0"))
        .ok_or("invalid or truncated PE signature/COFF header")?;
    let machine = u16le(coff, 4).unwrap_or(0);
    let section_count = usize::from(u16le(coff, 6).unwrap_or(0));
    if section_count > MAX_REGIONS {
        return Err(format!("PE section count exceeds limit {MAX_REGIONS}"));
    }
    let optional_size = usize::from(u16le(coff, 20).unwrap_or(0));
    let optional_offset = pe_offset
        .checked_add(24)
        .ok_or("PE optional-header offset overflow")?;
    let optional = data
        .get(
            optional_offset
                ..optional_offset
                    .checked_add(optional_size)
                    .ok_or("PE optional-header size overflow")?,
        )
        .ok_or("PE optional header is truncated")?;
    let magic = u16le(optional, 0).unwrap_or(0);
    let is_64 = magic == 0x20B;
    if !is_64 && magic != 0x10B {
        return Err(format!("unsupported PE optional header magic 0x{magic:X}"));
    }
    let architecture = pe_architecture(machine, is_64)
        .ok_or_else(|| format!("unsupported PE machine 0x{machine:X}"))?;
    let image_base = if is_64 {
        u64le(optional, 24).ok_or("truncated PE32+ image base")?
    } else {
        u64::from(u32le(optional, 28).ok_or("truncated PE32 image base")?)
    };
    let entry_rva = u32le(optional, 16).unwrap_or(0);
    let entrypoint = image_base.checked_add(u64::from(entry_rva));
    let header_size = u32le(optional, 60).unwrap_or(0);
    let directory_offset = if is_64 { 112 } else { 96 };
    let export_rva = u32le(optional, directory_offset).unwrap_or(0);
    let export_size = u32le(optional, directory_offset + 4).unwrap_or(0);

    let section_table = optional_offset
        .checked_add(optional_size)
        .ok_or("PE section-table offset overflow")?;
    let table_size = section_count
        .checked_mul(40)
        .ok_or("PE section-table size overflow")?;
    let table = data
        .get(
            section_table
                ..section_table
                    .checked_add(table_size)
                    .ok_or("PE section-table end overflow")?,
        )
        .ok_or("PE section table is truncated")?;

    let mut regions = Vec::new();
    let mut section_maps = Vec::new();
    let mut data_symbols = Vec::new();
    for index in 0..section_count {
        let at = index * 40;
        let name = fixed_name(&table[at..at + 8]);
        let virtual_size = u32le(table, at + 8).unwrap_or(0);
        let virtual_address = u32le(table, at + 12).unwrap_or(0);
        let raw_size = u32le(table, at + 16).unwrap_or(0);
        let raw_offset = u32le(table, at + 20).unwrap_or(0);
        let characteristics = u32le(table, at + 36).unwrap_or(0);
        section_maps.push((
            virtual_address,
            virtual_size.max(raw_size),
            raw_offset,
            raw_size,
        ));
        if raw_size == 0 {
            continue;
        }
        let start = usize::try_from(raw_offset)
            .map_err(|_| "PE section offset does not fit this platform")?;
        let end = start
            .checked_add(raw_size as usize)
            .ok_or("PE section raw range overflow")?;
        let bytes = data
            .get(start..end)
            .ok_or_else(|| format!("PE section '{}' exceeds file bounds", name))?;
        let section_address = image_base
            .checked_add(u64::from(virtual_address))
            .ok_or_else(|| format!("PE section '{}' virtual address overflow", name))?;
        if characteristics & 0x2000_0000 != 0 {
            regions.push(CodeRegion {
                name: if name.is_empty() {
                    format!("section-{index}")
                } else {
                    name
                },
                file_offset: u64::from(raw_offset),
                virtual_address: section_address,
                bytes: bytes.to_vec(),
            });
        } else if data_symbols.len() < MAX_STRING_CANDIDATES {
            let remaining = MAX_STRING_CANDIDATES.saturating_sub(data_symbols.len());
            data_symbols.extend(scan_string_symbols(bytes, section_address, remaining));
        }
    }
    if regions.is_empty() {
        return Err("PE contains no file-backed executable sections".to_string());
    }

    let mut symbols = Vec::new();
    let import_rva = u32le(optional, directory_offset + 8).unwrap_or(0);
    let import_size = u32le(optional, directory_offset + 12).unwrap_or(0);
    if import_rva != 0 && import_size >= 20 {
        let width = if is_64 { 8_usize } else { 4_usize };
        let ordinal_flag = if is_64 { 1_u64 << 63 } else { 1_u64 << 31 };
        let descriptor_count = (import_size as usize / 20).min(1024);
        let mut total_imports = 0_usize;
        for descriptor_index in 0..descriptor_count {
            let Some(descriptor_rva) = (descriptor_index as u32)
                .checked_mul(20)
                .and_then(|delta| import_rva.checked_add(delta))
            else {
                break;
            };
            let Some(descriptor_offset) = pe_rva_to_offset(
                descriptor_rva,
                20,
                header_size,
                data.len() as u64,
                &section_maps,
            ) else {
                break;
            };
            let Some(descriptor) = data.get(descriptor_offset..descriptor_offset + 20) else {
                break;
            };
            let original_thunk = u32le(descriptor, 0).unwrap_or(0);
            let name_rva = u32le(descriptor, 12).unwrap_or(0);
            let first_thunk = u32le(descriptor, 16).unwrap_or(0);
            if original_thunk == 0 && name_rva == 0 && first_thunk == 0 {
                break;
            }
            let Some(dll_name) = read_pe_rva_c_string(data, name_rva, header_size, &section_maps)
            else {
                continue;
            };
            let lookup_rva = if original_thunk != 0 {
                original_thunk
            } else {
                first_thunk
            };
            if lookup_rva == 0 || first_thunk == 0 {
                continue;
            }
            for thunk_index in 0..4096_usize {
                if total_imports >= 8192 {
                    break;
                }
                let delta = (thunk_index as u64).saturating_mul(width as u64);
                let Some(current_lookup_rva) = u64::from(lookup_rva)
                    .checked_add(delta)
                    .and_then(|value| u32::try_from(value).ok())
                else {
                    break;
                };
                let Some(lookup_offset) = pe_rva_to_offset(
                    current_lookup_rva,
                    width,
                    header_size,
                    data.len() as u64,
                    &section_maps,
                ) else {
                    break;
                };
                let value = if is_64 {
                    u64le(data, lookup_offset).unwrap_or(0)
                } else {
                    u64::from(u32le(data, lookup_offset).unwrap_or(0))
                };
                if value == 0 {
                    break;
                }
                let import_name = if value & ordinal_flag != 0 {
                    format!("ordinal_{}", value & 0xFFFF)
                } else {
                    let Ok(name_rva) = u32::try_from(value) else {
                        break;
                    };
                    let Some(name_data_rva) = name_rva.checked_add(2) else {
                        break;
                    };
                    read_pe_rva_c_string(data, name_data_rva, header_size, &section_maps)
                        .unwrap_or_else(|| format!("unresolved_{thunk_index}"))
                };
                let Some(iat_rva) = u64::from(first_thunk)
                    .checked_add(delta)
                    .and_then(|value| u32::try_from(value).ok())
                else {
                    break;
                };
                if let Some(address) = image_base.checked_add(u64::from(iat_rva)) {
                    data_symbols.push(DataSymbol {
                        address,
                        name: format!("{dll_name}!{import_name}"),
                        size: None,
                    });
                }
                total_imports = total_imports.saturating_add(1);
            }
            if total_imports >= 8192 {
                break;
            }
        }
    }
    if export_rva != 0 && export_size >= 40 {
        if let Some(export_offset) = pe_rva_to_offset(
            export_rva,
            40,
            header_size,
            data.len() as u64,
            &section_maps,
        ) {
            if let Some(directory) = data.get(export_offset..export_offset + 40) {
                let function_count = u32le(directory, 20).unwrap_or(0);
                let name_count = u32le(directory, 24).unwrap_or(0).min(MAX_SYMBOLS as u32);
                let functions_rva = u32le(directory, 28).unwrap_or(0);
                let names_rva = u32le(directory, 32).unwrap_or(0);
                let ordinals_rva = u32le(directory, 36).unwrap_or(0);
                for index in 0..name_count {
                    let Some(name_entry_rva) = names_rva.checked_add(index.saturating_mul(4))
                    else {
                        break;
                    };
                    let Some(ordinal_entry_rva) = ordinals_rva.checked_add(index.saturating_mul(2))
                    else {
                        break;
                    };
                    let Some(name_entry) = pe_rva_to_offset(
                        name_entry_rva,
                        4,
                        header_size,
                        data.len() as u64,
                        &section_maps,
                    ) else {
                        break;
                    };
                    let Some(ordinal_entry) = pe_rva_to_offset(
                        ordinal_entry_rva,
                        2,
                        header_size,
                        data.len() as u64,
                        &section_maps,
                    ) else {
                        break;
                    };
                    let name_rva = u32le(data, name_entry).unwrap_or(0);
                    let ordinal = u16le(data, ordinal_entry).unwrap_or(u16::MAX);
                    let Some(function_rva_entry) = u64::from(ordinal)
                        .checked_mul(4)
                        .and_then(|delta| u64::from(functions_rva).checked_add(delta))
                        .and_then(|value| u32::try_from(value).ok())
                    else {
                        continue;
                    };
                    if u32::from(ordinal) >= function_count {
                        continue;
                    }
                    let Some(function_entry) = pe_rva_to_offset(
                        function_rva_entry,
                        4,
                        header_size,
                        data.len() as u64,
                        &section_maps,
                    ) else {
                        continue;
                    };
                    let function_rva = u32le(data, function_entry).unwrap_or(0);
                    let Some(name_offset) = pe_rva_to_offset(
                        name_rva,
                        1,
                        header_size,
                        data.len() as u64,
                        &section_maps,
                    ) else {
                        continue;
                    };
                    let name = read_c_string(data, name_offset);
                    if let Some(address) = image_base.checked_add(u64::from(function_rva)) {
                        if !name.is_empty() {
                            symbols.push(FunctionSymbol {
                                address,
                                name,
                                size: None,
                                architecture: Some(architecture).filter(|mode| {
                                    matches!(
                                        mode,
                                        DisasmArchitecture::Arm | DisasmArchitecture::Thumb
                                    )
                                }),
                            });
                        }
                    }
                    if symbols.len() >= MAX_SYMBOLS {
                        break;
                    }
                }
            }
        }
    }

    let mut warnings = Vec::new();
    if symbols.is_empty() {
        warnings.push(
            "PE export directory provided no named function seeds; entry/call targets will be used"
                .to_string(),
        );
    }
    Ok(ExecutableImage {
        path: path.display().to_string(),
        format: "PE".to_string(),
        architecture,
        endianness: Endianness::Little,
        entrypoint,
        entrypoint_architecture: matches!(
            architecture,
            DisasmArchitecture::Arm | DisasmArchitecture::Thumb
        )
        .then_some(architecture),
        regions,
        symbols,
        data_symbols,
        warnings,
    })
}

fn pe_architecture(machine: u16, is_64: bool) -> Option<DisasmArchitecture> {
    match (machine, is_64) {
        (0x014C, false) => Some(DisasmArchitecture::X86_32),
        (0x8664, true) => Some(DisasmArchitecture::X86_64),
        (0x01C0, false) => Some(DisasmArchitecture::Arm),
        (0x01C2 | 0x01C4, false) => Some(DisasmArchitecture::Thumb),
        (0xAA64, true) => Some(DisasmArchitecture::Aarch64),
        (0x5032, false) => Some(DisasmArchitecture::RiscV32),
        (0x5064, true) => Some(DisasmArchitecture::RiscV64),
        (0x0166, false) => Some(DisasmArchitecture::Mips32),
        (0x01F0 | 0x01F1, false) => Some(DisasmArchitecture::PowerPc32),
        // ARM64EC, MIPS16, PowerPC64 PE, and mixed-mode images need
        // architecture-specific mode selection that PE headers alone cannot
        // safely provide. Refuse to guess rather than silently misdecode.
        _ => None,
    }
}

fn read_pe_rva_c_string(
    data: &[u8],
    rva: u32,
    header_size: u32,
    sections: &[(u32, u32, u32, u32)],
) -> Option<String> {
    let mut bytes = Vec::new();
    for index in 0..4096_u32 {
        let current_rva = rva.checked_add(index)?;
        let offset = pe_rva_to_offset(current_rva, 1, header_size, data.len() as u64, sections)?;
        let byte = *data.get(offset)?;
        if byte == 0 {
            return Some(String::from_utf8_lossy(&bytes).into_owned());
        }
        bytes.push(byte);
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn pe_rva_to_offset(
    rva: u32,
    length: usize,
    header_size: u32,
    file_size: u64,
    sections: &[(u32, u32, u32, u32)],
) -> Option<usize> {
    let end = u64::from(rva).checked_add(length as u64)?;
    if rva < header_size && end <= u64::from(header_size) && end <= file_size {
        return usize::try_from(rva).ok();
    }
    for (virtual_address, virtual_size, raw_offset, raw_size) in sections {
        let start = u64::from(*virtual_address);
        let raw_end = start.checked_add(u64::from(*raw_size))?;
        let virtual_end = start.checked_add(u64::from(*virtual_size))?;
        if u64::from(rva) >= start && end <= raw_end && end <= virtual_end.max(raw_end) {
            let offset = u64::from(*raw_offset).checked_add(u64::from(rva) - start)?;
            if offset.checked_add(length as u64)? <= file_size {
                return usize::try_from(offset).ok();
            }
        }
    }
    None
}

fn parse_elf(path: &Path, data: &[u8]) -> Result<ExecutableImage, String> {
    if data.len() < 52 {
        return Err("truncated ELF header".to_string());
    }
    let class = data[4];
    let endianness = match data[5] {
        1 => Endianness::Little,
        2 => Endianness::Big,
        other => return Err(format!("unsupported ELF byte order {other}")),
    };
    let little = endianness == Endianness::Little;
    let is_64 = class == 2;
    if !is_64 && class != 1 {
        return Err(format!("unsupported ELF class {class}"));
    }
    let header_size = if is_64 { 64 } else { 52 };
    if data.len() < header_size {
        return Err("truncated ELF header".to_string());
    }
    let machine = read_u16(data, 18, little).unwrap_or(0);
    let e_flags = read_u32(data, if is_64 { 48 } else { 36 }, little).unwrap_or(0);
    let architecture = elf_architecture_with_flags(machine, is_64, e_flags)
        .ok_or_else(|| format!("unsupported ELF machine {machine}"))?;
    let raw_entrypoint = if is_64 {
        read_u64(data, 24, little)
    } else {
        read_u32(data, 24, little).map(u64::from)
    };
    let entrypoint_architecture =
        if machine == 40 && raw_entrypoint.is_some_and(|address| address & 1 != 0) {
            Some(DisasmArchitecture::Thumb)
        } else {
            None
        };
    let entrypoint =
        raw_entrypoint.map(|address| if machine == 40 { address & !1 } else { address });
    let phoff = if is_64 {
        read_u64(data, 32, little).unwrap_or(0)
    } else {
        u64::from(read_u32(data, 28, little).unwrap_or(0))
    };
    let shoff = if is_64 {
        read_u64(data, 40, little).unwrap_or(0)
    } else {
        u64::from(read_u32(data, 32, little).unwrap_or(0))
    };
    let phentsize = usize::from(read_u16(data, if is_64 { 54 } else { 42 }, little).unwrap_or(0));
    let mut phnum = usize::from(read_u16(data, if is_64 { 56 } else { 44 }, little).unwrap_or(0));
    let shentsize = usize::from(read_u16(data, if is_64 { 58 } else { 46 }, little).unwrap_or(0));
    let mut shnum = usize::from(read_u16(data, if is_64 { 60 } else { 48 }, little).unwrap_or(0));
    let raw_shstrndx = read_u16(data, if is_64 { 62 } else { 50 }, little).unwrap_or(0);
    if phnum == 0xFFFF || (shnum == 0 && shoff != 0) || raw_shstrndx == 0xFFFF {
        if shoff == 0 || shentsize < if is_64 { 64 } else { 40 } {
            return Err("ELF extended numbering requires section header zero".to_string());
        }
        let zero_offset =
            usize::try_from(shoff).map_err(|_| "ELF section offset does not fit this platform")?;
        if is_64 {
            shnum = if shnum == 0 {
                usize::try_from(read_u64(data, zero_offset.saturating_add(32), little).unwrap_or(0))
                    .unwrap_or(usize::MAX)
            } else {
                shnum
            };
            phnum = if phnum == 0xFFFF {
                read_u32(data, zero_offset.saturating_add(44), little).unwrap_or(u32::MAX) as usize
            } else {
                phnum
            };
        } else {
            shnum = if shnum == 0 {
                read_u32(data, zero_offset.saturating_add(20), little).unwrap_or(u32::MAX) as usize
            } else {
                shnum
            };
            phnum = if phnum == 0xFFFF {
                read_u32(data, zero_offset.saturating_add(28), little).unwrap_or(u32::MAX) as usize
            } else {
                phnum
            };
        }
    }
    if phnum > MAX_REGIONS || shnum > MAX_REGIONS * 4 {
        return Err("ELF header table count exceeds disassembly parser limits".to_string());
    }

    let mut regions = Vec::new();
    let mut data_symbols = Vec::new();
    if phnum > 0 {
        let required = if is_64 { 56 } else { 32 };
        if phentsize < required {
            return Err("ELF program header entry is too small".to_string());
        }
        let length = phentsize
            .checked_mul(phnum)
            .filter(|length| *length <= MAX_TABLE_BYTES)
            .ok_or("ELF program header table exceeds parser limit")?;
        let offset = usize::try_from(phoff)
            .map_err(|_| "ELF program header offset does not fit this platform")?;
        let table = data
            .get(
                offset
                    ..offset
                        .checked_add(length)
                        .ok_or("ELF program header table overflow")?,
            )
            .ok_or("ELF program header table is truncated")?;
        for index in 0..phnum {
            let at = index * phentsize;
            let kind = read_u32(table, at, little).unwrap_or(0);
            let flags = if is_64 {
                read_u32(table, at + 4, little).unwrap_or(0)
            } else {
                read_u32(table, at + 24, little).unwrap_or(0)
            };
            if kind != 1 {
                continue;
            }
            let (file_offset, virtual_address, file_bytes) = if is_64 {
                (
                    read_u64(table, at + 8, little).unwrap_or(0),
                    read_u64(table, at + 16, little).unwrap_or(0),
                    read_u64(table, at + 32, little).unwrap_or(0),
                )
            } else {
                (
                    u64::from(read_u32(table, at + 4, little).unwrap_or(0)),
                    u64::from(read_u32(table, at + 8, little).unwrap_or(0)),
                    u64::from(read_u32(table, at + 16, little).unwrap_or(0)),
                )
            };
            if file_bytes == 0 {
                continue;
            }
            let start = usize::try_from(file_offset)
                .map_err(|_| "ELF PT_LOAD segment offset does not fit this platform")?;
            let end = file_offset
                .checked_add(file_bytes)
                .ok_or("ELF PT_LOAD segment range overflow")?;
            let finish = usize::try_from(end)
                .map_err(|_| "ELF PT_LOAD segment end does not fit this platform")?;
            let segment_bytes = data
                .get(start..finish)
                .ok_or("ELF PT_LOAD segment exceeds file bounds")?;
            if flags & 1 != 0 {
                regions.push(CodeRegion {
                    name: format!("PT_LOAD-{index}"),
                    file_offset,
                    virtual_address,
                    bytes: segment_bytes.to_vec(),
                });
                if regions.len() >= MAX_REGIONS {
                    break;
                }
            } else if flags & 4 != 0 && data_symbols.len() < MAX_STRING_CANDIDATES {
                // PT_LOAD segments without PF_X still have runtime virtual
                // addresses and remain useful when section headers are stripped.
                let remaining = MAX_STRING_CANDIDATES.saturating_sub(data_symbols.len());
                data_symbols.extend(scan_string_symbols(
                    segment_bytes,
                    virtual_address,
                    remaining,
                ));
            }
        }
    }

    let symbols =
        parse_elf_function_symbols(data, is_64, little, machine, shoff, shentsize, shnum)?;
    data_symbols.extend(parse_elf_data_symbols(
        data, is_64, little, shoff, shentsize, shnum,
    )?);
    data_symbols.sort_by_key(|symbol| symbol.address);
    data_symbols.dedup_by_key(|symbol| symbol.address);
    data_symbols.truncate(MAX_STRING_CANDIDATES);
    if regions.is_empty() {
        return Err("ELF contains no file-backed executable PT_LOAD segment".to_string());
    }
    let mut warnings = Vec::new();
    if architecture == DisasmArchitecture::Mips64R6 {
        warnings.push(
            "Capstone 0.14 exposes MIPS32R6 but not MIPS64R6 mode; MIPS64R6 is decoded with the MIPS64 backend, so unrecognized Release 6 compact encodings remain unresolved rather than being inferred"
                .to_string(),
        );
    }
    if symbols.is_empty() {
        warnings.push("no named STT_FUNC symbols were found; entry/call targets are used for function discovery".to_string());
    }
    Ok(ExecutableImage {
        path: path.display().to_string(),
        format: "ELF".to_string(),
        architecture,
        endianness,
        entrypoint,
        entrypoint_architecture,
        regions,
        symbols,
        data_symbols,
        warnings,
    })
}

fn parse_elf_data_symbols(
    data: &[u8],
    is_64: bool,
    little: bool,
    shoff: u64,
    shentsize: usize,
    shnum: usize,
) -> Result<Vec<DataSymbol>, String> {
    let minimum_width = if is_64 { 64 } else { 40 };
    if shnum == 0 || shentsize < minimum_width {
        return Ok(Vec::new());
    }
    let table_offset = usize::try_from(shoff)
        .map_err(|_| "ELF section header offset does not fit this platform")?;
    let table_size = shentsize
        .checked_mul(shnum)
        .filter(|size| *size <= MAX_TABLE_BYTES)
        .ok_or("ELF section header table exceeds parser limit")?;
    let table_end = table_offset
        .checked_add(table_size)
        .ok_or("ELF section table overflow")?;
    let table = data
        .get(table_offset..table_end)
        .ok_or("ELF section header table is truncated")?;

    let mut strings = Vec::new();
    for index in 0..shnum {
        if strings.len() >= MAX_STRING_CANDIDATES {
            break;
        }
        let at = index * shentsize;
        let section_type = read_u32(table, at + 4, little).unwrap_or(0);
        let (flags, address, offset, size) = if is_64 {
            (
                read_u64(table, at + 8, little).unwrap_or(0),
                read_u64(table, at + 16, little).unwrap_or(0),
                read_u64(table, at + 24, little).unwrap_or(0),
                read_u64(table, at + 32, little).unwrap_or(0),
            )
        } else {
            (
                u64::from(read_u32(table, at + 8, little).unwrap_or(0)),
                u64::from(read_u32(table, at + 12, little).unwrap_or(0)),
                u64::from(read_u32(table, at + 16, little).unwrap_or(0)),
                u64::from(read_u32(table, at + 20, little).unwrap_or(0)),
            )
        };
        // Only allocated, file-backed PROGBITS which are not executable are
        // searched. This excludes debug/string tables without runtime addresses.
        if section_type != 1 || flags & 0x2 == 0 || flags & 0x4 != 0 || size == 0 {
            continue;
        }
        let start = usize::try_from(offset)
            .map_err(|_| "ELF data section offset does not fit this platform")?;
        let length = usize::try_from(size.min(MAX_STRING_SCAN_BYTES as u64))
            .map_err(|_| "ELF data section size does not fit this platform")?;
        let end = start
            .checked_add(length)
            .ok_or("ELF data section range overflow")?;
        let bytes = data
            .get(start..end)
            .ok_or("ELF data section exceeds file bounds")?;
        let remaining = MAX_STRING_CANDIDATES.saturating_sub(strings.len());
        strings.extend(scan_string_symbols(bytes, address, remaining));
    }
    strings.sort_by_key(|symbol| symbol.address);
    strings.dedup_by_key(|symbol| symbol.address);
    Ok(strings)
}

fn parse_elf_function_symbols(
    data: &[u8],
    is_64: bool,
    little: bool,
    machine: u16,
    shoff: u64,
    shentsize: usize,
    shnum: usize,
) -> Result<Vec<FunctionSymbol>, String> {
    if shnum == 0 || shentsize < if is_64 { 64 } else { 40 } {
        return Ok(Vec::new());
    }
    let table_offset = usize::try_from(shoff)
        .map_err(|_| "ELF section header offset does not fit this platform")?;
    let table_size = shentsize
        .checked_mul(shnum)
        .filter(|size| *size <= MAX_TABLE_BYTES)
        .ok_or("ELF section header table exceeds parser limit")?;
    let table = data
        .get(
            table_offset
                ..table_offset
                    .checked_add(table_size)
                    .ok_or("ELF section table overflow")?,
        )
        .ok_or("ELF section header table is truncated")?;
    let mut sections = Vec::with_capacity(shnum);
    for index in 0..shnum {
        let at = index * shentsize;
        sections.push(if is_64 {
            ElfSection {
                section_type: read_u32(table, at + 4, little).unwrap_or(0),
                offset: read_u64(table, at + 24, little).unwrap_or(0),
                size: read_u64(table, at + 32, little).unwrap_or(0),
                link: read_u32(table, at + 40, little).unwrap_or(0),
                entry_size: read_u64(table, at + 56, little).unwrap_or(0),
            }
        } else {
            ElfSection {
                section_type: read_u32(table, at + 4, little).unwrap_or(0),
                offset: u64::from(read_u32(table, at + 16, little).unwrap_or(0)),
                size: u64::from(read_u32(table, at + 20, little).unwrap_or(0)),
                link: read_u32(table, at + 24, little).unwrap_or(0),
                entry_size: u64::from(read_u32(table, at + 36, little).unwrap_or(0)),
            }
        });
    }

    let mut symbols = Vec::new();
    for section in sections
        .iter()
        .filter(|section| section.section_type == 2 || section.section_type == 11)
    {
        let Some(strings_section) = sections.get(section.link as usize) else {
            continue;
        };
        let string_size =
            usize::try_from(strings_section.size.min(MAX_TABLE_BYTES as u64)).unwrap_or(0);
        let string_offset = usize::try_from(strings_section.offset)
            .map_err(|_| "ELF symbol string table offset overflow")?;
        let strings = data
            .get(
                string_offset
                    ..string_offset
                        .checked_add(string_size)
                        .ok_or("ELF string table end overflow")?,
            )
            .ok_or("ELF symbol string table is truncated")?;
        let symbol_width = usize::try_from(section.entry_size).unwrap_or(0);
        let minimum_width = if is_64 { 24 } else { 16 };
        if symbol_width < minimum_width || section.size > MAX_TABLE_BYTES as u64 {
            continue;
        }
        let offset =
            usize::try_from(section.offset).map_err(|_| "ELF symbol table offset overflow")?;
        let size = usize::try_from(section.size).map_err(|_| "ELF symbol table size overflow")?;
        let table = data
            .get(
                offset
                    ..offset
                        .checked_add(size)
                        .ok_or("ELF symbol table end overflow")?,
            )
            .ok_or("ELF symbol table is truncated")?;
        let count = size / symbol_width;
        for index in 0..count {
            let at = index * symbol_width;
            let (name_offset, value, symbol_size, info, section_index) = if is_64 {
                (
                    read_u32(table, at, little).unwrap_or(0),
                    read_u64(table, at + 8, little).unwrap_or(0),
                    read_u64(table, at + 16, little).unwrap_or(0),
                    table.get(at + 4).copied().unwrap_or(0),
                    read_u16(table, at + 6, little).unwrap_or(0),
                )
            } else {
                (
                    read_u32(table, at, little).unwrap_or(0),
                    u64::from(read_u32(table, at + 4, little).unwrap_or(0)),
                    u64::from(read_u32(table, at + 8, little).unwrap_or(0)),
                    table.get(at + 12).copied().unwrap_or(0),
                    read_u16(table, at + 14, little).unwrap_or(0),
                )
            };
            if !matches!(info & 0x0F, 2 | 10)
                || section_index == 0
                || name_offset as usize >= strings.len()
            {
                continue;
            }
            let name = read_c_string(strings, name_offset as usize);
            if name.is_empty() || value == 0 {
                continue;
            }
            let is_thumb = machine == 40 && value & 1 != 0;
            symbols.push(FunctionSymbol {
                address: if machine == 40 { value & !1 } else { value },
                name,
                size: (symbol_size > 0).then_some(symbol_size),
                architecture: is_thumb.then_some(DisasmArchitecture::Thumb),
            });
            if symbols.len() >= MAX_SYMBOLS {
                return Ok(symbols);
            }
        }
    }
    symbols.sort_by_key(|symbol| symbol.address);
    symbols.dedup_by_key(|symbol| symbol.address);
    Ok(symbols)
}

struct ElfSection {
    section_type: u32,
    offset: u64,
    size: u64,
    link: u32,
    entry_size: u64,
}

fn elf_architecture_with_flags(
    machine: u16,
    is_64: bool,
    e_flags: u32,
) -> Option<DisasmArchitecture> {
    if machine == 8 {
        match (e_flags & 0xF000_0000, is_64) {
            (0x9000_0000, false) => return Some(DisasmArchitecture::Mips32R6),
            (0xA000_0000, true) => return Some(DisasmArchitecture::Mips64R6),
            _ => {}
        }
    }
    elf_architecture(machine, is_64)
}

fn elf_architecture(machine: u16, is_64: bool) -> Option<DisasmArchitecture> {
    match (machine, is_64) {
        (3, false) => Some(DisasmArchitecture::X86_32),
        // EM_X86_64 also identifies the x32 ABI (ELFCLASS32) which uses
        // the 64-bit instruction set with a 32-bit data model.
        (62, _) => Some(DisasmArchitecture::X86_64),
        (40, false) => Some(DisasmArchitecture::Arm),
        (183, true) => Some(DisasmArchitecture::Aarch64),
        (8, false) => Some(DisasmArchitecture::Mips32),
        (8, true) => Some(DisasmArchitecture::Mips64),
        (20, false) => Some(DisasmArchitecture::PowerPc32),
        (21, true) => Some(DisasmArchitecture::PowerPc64),
        (243, false) => Some(DisasmArchitecture::RiscV32),
        (243, true) => Some(DisasmArchitecture::RiscV64),
        _ => None,
    }
}

fn parse_macho(path: &Path, data: &[u8], slice_index: usize) -> Result<ExecutableImage, String> {
    let magic = data.get(..4).ok_or("truncated Mach-O magic")?;
    let fat = matches!(
        magic,
        [0xCA, 0xFE, 0xBA, 0xBE]
            | [0xBE, 0xBA, 0xFE, 0xCA]
            | [0xCA, 0xFE, 0xBA, 0xBF]
            | [0xBF, 0xBA, 0xFE, 0xCA]
    );
    if !fat {
        if slice_index != 0 {
            return Err("--slice-index is only valid for a universal Mach-O file".to_string());
        }
        return parse_macho_thin(path, data, 0);
    }

    let little = matches!(magic, [0xBE, 0xBA, 0xFE, 0xCA] | [0xBF, 0xBA, 0xFE, 0xCA]);
    let fat64 = matches!(magic, [0xCA, 0xFE, 0xBA, 0xBF] | [0xBF, 0xBA, 0xFE, 0xCA]);
    let count = read_u32(data, 4, little).unwrap_or(0) as usize;
    if count == 0 || count > 128 || slice_index >= count {
        return Err(format!(
            "universal Mach-O slice index {slice_index} is invalid (slice count {count})"
        ));
    }
    let width = if fat64 { 32_usize } else { 20_usize };
    let table_bytes = count
        .checked_mul(width)
        .ok_or("fat architecture table size overflow")?;
    let table_end = 8_usize
        .checked_add(table_bytes)
        .ok_or("fat architecture table end overflow")?;
    let table = data
        .get(8..table_end)
        .ok_or("universal Mach-O architecture table is truncated")?;

    let mut slices = Vec::with_capacity(count);
    for index in 0..count {
        let at = index * width;
        let cpu = read_u32(table, at, little).unwrap_or(0);
        let subtype = read_u32(table, at + 4, little).unwrap_or(0);
        let (offset, size, alignment) = if fat64 {
            (
                read_u64(table, at + 8, little).unwrap_or(0),
                read_u64(table, at + 16, little).unwrap_or(0),
                read_u32(table, at + 24, little).unwrap_or(u32::MAX),
            )
        } else {
            (
                u64::from(read_u32(table, at + 8, little).unwrap_or(0)),
                u64::from(read_u32(table, at + 12, little).unwrap_or(0)),
                read_u32(table, at + 16, little).unwrap_or(u32::MAX),
            )
        };
        if alignment >= 64 {
            return Err(format!(
                "universal Mach-O slice {index} has invalid alignment exponent {alignment}"
            ));
        }
        let alignment_bytes = 1_u64 << alignment;
        if offset % alignment_bytes != 0 {
            return Err(format!(
                "universal Mach-O slice {index} offset 0x{offset:X} violates {alignment_bytes}-byte alignment"
            ));
        }
        if offset < table_end as u64 {
            return Err(format!(
                "universal Mach-O slice {index} overlaps its architecture table"
            ));
        }
        if size < 4 {
            return Err(format!(
                "universal Mach-O slice {index} is empty or too short"
            ));
        }
        let end = offset
            .checked_add(size)
            .ok_or_else(|| format!("universal Mach-O slice {index} range overflows"))?;
        if end > data.len() as u64 {
            return Err(format!(
                "universal Mach-O slice {index} exceeds file bounds"
            ));
        }
        slices.push((offset, end, cpu, subtype, index));
    }

    let mut ordered = slices.clone();
    ordered.sort_unstable_by_key(|slice| slice.0);
    for pair in ordered.windows(2) {
        if pair[1].0 < pair[0].1 {
            return Err(format!(
                "universal Mach-O slices {} and {} overlap",
                pair[0].4, pair[1].4
            ));
        }
    }

    // The fat header describes each slice by its exact CPU type/subtype pair.
    // Validate every member, not only the selected slice, so an invalid descriptor
    // cannot be hidden by choosing a different --slice-index.
    for (offset, end, descriptor_cpu, descriptor_subtype, index) in &slices {
        let start = usize::try_from(*offset)
            .map_err(|_| format!("Mach-O slice {index} offset does not fit this platform"))?;
        let finish = usize::try_from(*end)
            .map_err(|_| format!("Mach-O slice {index} end does not fit this platform"))?;
        let slice = data
            .get(start..finish)
            .ok_or_else(|| format!("universal Mach-O slice {index} exceeds file bounds"))?;
        validate_macho_slice_header(slice, *descriptor_cpu, *descriptor_subtype, *index)?;
    }

    let (offset, end, descriptor_cpu, _descriptor_subtype, _) = slices[slice_index];
    let start =
        usize::try_from(offset).map_err(|_| "Mach-O slice offset does not fit this platform")?;
    let finish = usize::try_from(end).map_err(|_| "Mach-O slice end does not fit this platform")?;
    let slice = data
        .get(start..finish)
        .ok_or("universal Mach-O slice exceeds file bounds")?;
    let image = parse_macho_thin(path, slice, offset)?;
    let expected_architecture = macho_architecture(descriptor_cpu)
        .ok_or_else(|| format!("unsupported universal Mach-O CPU type 0x{descriptor_cpu:X}"))?;
    if image.architecture != expected_architecture {
        return Err(format!(
            "universal Mach-O slice {slice_index} CPU descriptor ({}) does not match thin image architecture ({})",
            expected_architecture.label(),
            image.architecture.label()
        ));
    }
    Ok(image)
}
fn validate_macho_slice_header(
    slice: &[u8],
    descriptor_cpu: u32,
    descriptor_subtype: u32,
    slice_index: usize,
) -> Result<(), String> {
    let magic = slice
        .get(..4)
        .ok_or_else(|| format!("universal Mach-O slice {slice_index} has a truncated header"))?;
    let is_little_endian = matches!(magic, [0xCE, 0xFA, 0xED, 0xFE] | [0xCF, 0xFA, 0xED, 0xFE]);
    let is_64_bit = matches!(magic, [0xCF, 0xFA, 0xED, 0xFE] | [0xFE, 0xED, 0xFA, 0xCF]);
    if !matches!(
        magic,
        [0xCE, 0xFA, 0xED, 0xFE]
            | [0xFE, 0xED, 0xFA, 0xCE]
            | [0xCF, 0xFA, 0xED, 0xFE]
            | [0xFE, 0xED, 0xFA, 0xCF]
    ) {
        return Err(format!(
            "universal Mach-O slice {slice_index} does not contain a thin Mach-O header"
        ));
    }
    let header_size = if is_64_bit { 32 } else { 28 };
    if slice.len() < header_size {
        return Err(format!(
            "universal Mach-O slice {slice_index} has a truncated {header_size}-byte thin header"
        ));
    }
    let thin_cpu = read_u32(slice, 4, is_little_endian)
        .ok_or_else(|| format!("universal Mach-O slice {slice_index} has no CPU type"))?;
    let thin_subtype = read_u32(slice, 8, is_little_endian)
        .ok_or_else(|| format!("universal Mach-O slice {slice_index} has no CPU subtype"))?;
    if thin_cpu != descriptor_cpu {
        return Err(format!(
            "universal Mach-O slice {slice_index} CPU type descriptor (0x{descriptor_cpu:X}) does not match thin header (0x{thin_cpu:X})"
        ));
    }
    if thin_subtype != descriptor_subtype {
        return Err(format!(
            "universal Mach-O slice {slice_index} CPU subtype descriptor (0x{descriptor_subtype:X}) does not match thin header (0x{thin_subtype:X})"
        ));
    }
    Ok(())
}

fn parse_macho_thin(path: &Path, data: &[u8], file_base: u64) -> Result<ExecutableImage, String> {
    let magic = data.get(..4).ok_or("truncated Mach-O magic")?;
    let little = matches!(magic, [0xCE, 0xFA, 0xED, 0xFE] | [0xCF, 0xFA, 0xED, 0xFE]);
    let is_64 = matches!(magic, [0xCF, 0xFA, 0xED, 0xFE] | [0xFE, 0xED, 0xFA, 0xCF]);
    if !is_macho_magic(data)
        || matches!(
            magic,
            [0xCA, 0xFE, 0xBA, 0xBE]
                | [0xBE, 0xBA, 0xFE, 0xCA]
                | [0xCA, 0xFE, 0xBA, 0xBF]
                | [0xBF, 0xBA, 0xFE, 0xCA]
        )
    {
        return Err("unrecognized thin Mach-O header".to_string());
    }
    let header_size = if is_64 { 32 } else { 28 };
    if data.len() < header_size {
        return Err("truncated Mach-O header".to_string());
    }
    let cpu = read_u32(data, 4, little).unwrap_or(0);
    let architecture =
        macho_architecture(cpu).ok_or_else(|| format!("unsupported Mach-O CPU type 0x{cpu:X}"))?;
    let command_count = read_u32(data, 16, little).unwrap_or(0) as usize;
    let command_bytes = read_u32(data, 20, little).unwrap_or(0) as usize;
    if command_count > MAX_REGIONS || command_bytes > MAX_TABLE_BYTES {
        return Err("Mach-O load-command table exceeds parser limits".to_string());
    }
    let commands = data
        .get(
            header_size
                ..header_size
                    .checked_add(command_bytes)
                    .ok_or("Mach-O load-command end overflow")?,
        )
        .ok_or("Mach-O load-command region is truncated")?;
    let mut regions = Vec::new();
    let mut symbols = Vec::new();
    let mut data_symbols = Vec::new();
    let mut entry_offset = None;
    let mut symtab = None;
    let mut command_at = 0_usize;
    for index in 0..command_count {
        let command = read_u32(commands, command_at, little).unwrap_or(0);
        let size = read_u32(commands, command_at + 4, little).unwrap_or(0) as usize;
        if size < 8 {
            return Err(format!("Mach-O load command {index} has invalid size"));
        }
        let command_end = command_at
            .checked_add(size)
            .ok_or("Mach-O command end overflow")?;
        let cmd = commands
            .get(command_at..command_end)
            .ok_or_else(|| format!("Mach-O load command {index} is truncated"))?;
        match command {
            0x1 | 0x19 => {
                let is_segment64 = command == 0x19;
                let minimum_size = if is_segment64 { 72 } else { 56 };
                if size < minimum_size {
                    return Err(format!(
                        "Mach-O segment command {index} is shorter than its {minimum_size}-byte header"
                    ));
                }
                let segment_name = fixed_name(&cmd[8..24]);
                let init_protection =
                    read_u32(cmd, if is_segment64 { 60 } else { 44 }, little).unwrap_or(0);
                let (
                    vm_address,
                    file_offset,
                    file_size,
                    section_count,
                    sections_offset,
                    section_width,
                ) = if is_segment64 {
                    (
                        read_u64(cmd, 24, little).unwrap_or(0),
                        read_u64(cmd, 40, little).unwrap_or(0),
                        read_u64(cmd, 48, little).unwrap_or(0),
                        read_u32(cmd, 64, little).unwrap_or(0) as usize,
                        72_usize,
                        80_usize,
                    )
                } else {
                    (
                        u64::from(read_u32(cmd, 24, little).unwrap_or(0)),
                        u64::from(read_u32(cmd, 32, little).unwrap_or(0)),
                        u64::from(read_u32(cmd, 36, little).unwrap_or(0)),
                        read_u32(cmd, 48, little).unwrap_or(0) as usize,
                        56_usize,
                        68_usize,
                    )
                };
                if init_protection & 4 != 0 && file_size > 0 {
                    let start = usize::try_from(file_offset)
                        .map_err(|_| "Mach-O executable segment offset overflow")?;
                    let end = file_offset
                        .checked_add(file_size)
                        .ok_or("Mach-O executable segment end overflow")?;
                    let finish = usize::try_from(end)
                        .map_err(|_| "Mach-O executable segment end does not fit this platform")?;
                    let bytes = data.get(start..finish).ok_or_else(|| {
                        format!(
                            "Mach-O executable segment '{}' exceeds file bounds",
                            segment_name
                        )
                    })?;
                    regions.push(CodeRegion {
                        name: if segment_name.is_empty() {
                            format!("segment-{index}")
                        } else {
                            segment_name
                        },
                        file_offset: file_base
                            .checked_add(file_offset)
                            .ok_or("Mach-O absolute file offset overflow")?,
                        virtual_address: vm_address,
                        bytes: bytes.to_vec(),
                    });
                }
                if section_count > MAX_REGIONS {
                    return Err("Mach-O section count exceeds parser limit".to_string());
                }
                if section_count > 0
                    && sections_offset
                        .checked_add(section_count.saturating_mul(section_width))
                        .is_none_or(|end| end > cmd.len())
                {
                    return Err("Mach-O segment section table is truncated".to_string());
                }
                // Non-executable file-backed sections are common homes for
                // __cstring, __cfstring, and read-only application data.
                if section_count > 0 {
                    for section_index in 0..section_count {
                        if data_symbols.len() >= MAX_STRING_CANDIDATES {
                            break;
                        }
                        let section_at = sections_offset + section_index * section_width;
                        let section = &cmd[section_at..section_at + section_width];
                        let (section_address, section_size, section_file_offset, section_flags) =
                            if is_segment64 {
                                (
                                    read_u64(section, 32, little).unwrap_or(0),
                                    read_u64(section, 40, little).unwrap_or(0),
                                    u64::from(read_u32(section, 48, little).unwrap_or(0)),
                                    read_u32(section, 64, little).unwrap_or(0),
                                )
                            } else {
                                (
                                    u64::from(read_u32(section, 32, little).unwrap_or(0)),
                                    u64::from(read_u32(section, 36, little).unwrap_or(0)),
                                    u64::from(read_u32(section, 40, little).unwrap_or(0)),
                                    read_u32(section, 56, little).unwrap_or(0),
                                )
                            };
                        let section_type = section_flags & 0xFF;
                        let section_contains_instructions =
                            section_flags & (0x8000_0000 | 0x0000_0400) != 0;
                        if section_type == 1
                            || section_type == 0xC
                            || section_type == 0x12
                            || section_contains_instructions
                            || section_size == 0
                        {
                            continue;
                        }
                        let start = usize::try_from(section_file_offset)
                            .map_err(|_| "Mach-O data section offset overflow")?;
                        let length = usize::try_from(section_size.min(MAX_STRING_SCAN_BYTES as u64))
                            .map_err(|_| "Mach-O data section size overflow")?;
                        let end = start
                            .checked_add(length)
                            .ok_or("Mach-O data section range overflow")?;
                        let Some(section_bytes) = data.get(start..end) else {
                            continue;
                        };
                        let remaining = MAX_STRING_CANDIDATES.saturating_sub(data_symbols.len());
                        data_symbols.extend(scan_string_symbols(
                            section_bytes,
                            section_address,
                            remaining,
                        ));
                    }
                }
            }
            0x2 if size >= 24 => {
                symtab = Some((
                    read_u32(cmd, 8, little).unwrap_or(0),
                    read_u32(cmd, 12, little).unwrap_or(0),
                    read_u32(cmd, 16, little).unwrap_or(0),
                    read_u32(cmd, 20, little).unwrap_or(0),
                ));
            }
            0x8000_0028 if size >= 24 => {
                entry_offset = Some(read_u64(cmd, 8, little).unwrap_or(0));
            }
            _ => {}
        }
        command_at = command_end;
    }
    if command_at < commands.len() && commands[command_at..].iter().any(|byte| *byte != 0) {
        return Err("Mach-O load-command region contains unconsumed non-zero bytes".to_string());
    }

    let mut entrypoint = None;
    if let Some(entryoff) = entry_offset {
        for region in &regions {
            let local_file = region.file_offset.saturating_sub(file_base);
            let region_end = local_file.saturating_add(region.bytes.len() as u64);
            if entryoff >= local_file && entryoff < region_end {
                entrypoint = region.virtual_address.checked_add(entryoff - local_file);
                break;
            }
        }
    }

    if let Some((symbol_offset, symbol_count, string_offset, string_size)) = symtab {
        let width = if is_64 { 16_usize } else { 12_usize };
        let count = (symbol_count as usize).min(MAX_SYMBOLS);
        let symbol_bytes = (count
            .checked_mul(width)
            .ok_or("Mach-O symbol table size overflow")?)
        .min(MAX_TABLE_BYTES);
        let symbol_start =
            usize::try_from(symbol_offset).map_err(|_| "Mach-O symbol offset overflow")?;
        let symbol_table = data
            .get(
                symbol_start
                    ..symbol_start
                        .checked_add(symbol_bytes)
                        .ok_or("Mach-O symbol table end overflow")?,
            )
            .ok_or("Mach-O symbol table is truncated")?;
        let string_start =
            usize::try_from(string_offset).map_err(|_| "Mach-O string table offset overflow")?;
        let string_bytes = (string_size as usize).min(MAX_TABLE_BYTES);
        let strings = data
            .get(
                string_start
                    ..string_start
                        .checked_add(string_bytes)
                        .ok_or("Mach-O string table end overflow")?,
            )
            .ok_or("Mach-O string table is truncated")?;
        for index in 0..count {
            let at = index * width;
            let string_index = read_u32(symbol_table, at, little).unwrap_or(0) as usize;
            let symbol_type = symbol_table.get(at + 4).copied().unwrap_or(0);
            let section_index = symbol_table.get(at + 5).copied().unwrap_or(0);
            let value = if is_64 {
                read_u64(symbol_table, at + 8, little).unwrap_or(0)
            } else {
                u64::from(read_u32(symbol_table, at + 8, little).unwrap_or(0))
            };
            if symbol_type & 0xE0 != 0
                || symbol_type & 0x0E != 0x0E
                || section_index == 0
                || string_index >= strings.len()
                || value == 0
            {
                continue;
            }
            let name = read_c_string(strings, string_index);
            if name.is_empty() {
                continue;
            }
            if regions.iter().any(|region| region.contains(value)) {
                symbols.push(FunctionSymbol {
                    address: value,
                    name,
                    size: None,
                    architecture: None,
                });
            }
            if symbols.len() >= MAX_SYMBOLS {
                break;
            }
        }
    }
    if regions.is_empty() {
        return Err("Mach-O contains no file-backed executable segments".to_string());
    }
    let mut warnings = Vec::new();
    if entrypoint.is_none() {
        warnings.push(
            "no LC_MAIN entry point was decoded; symbol and call targets seed functions"
                .to_string(),
        );
    }
    if symbols.is_empty() {
        warnings.push("no external section symbols were found in executable segments".to_string());
    }
    Ok(ExecutableImage {
        path: path.display().to_string(),
        format: "Mach-O".to_string(),
        architecture,
        endianness: if little {
            Endianness::Little
        } else {
            Endianness::Big
        },
        entrypoint,
        entrypoint_architecture: None,
        regions,
        symbols,
        data_symbols,
        warnings,
    })
}

fn macho_architecture(cpu: u32) -> Option<DisasmArchitecture> {
    match cpu {
        7 => Some(DisasmArchitecture::X86_32),
        0x0100_0007 => Some(DisasmArchitecture::X86_64),
        12 => Some(DisasmArchitecture::Arm),
        0x0100_000C => Some(DisasmArchitecture::Aarch64),
        18 => Some(DisasmArchitecture::PowerPc32),
        0x0100_0012 => Some(DisasmArchitecture::PowerPc64),
        _ => None,
    }
}

fn is_macho_magic(data: &[u8]) -> bool {
    matches!(
        data.get(..4),
        Some([0xCE, 0xFA, 0xED, 0xFE])
            | Some([0xFE, 0xED, 0xFA, 0xCE])
            | Some([0xCF, 0xFA, 0xED, 0xFE])
            | Some([0xFE, 0xED, 0xFA, 0xCF])
            | Some([0xCA, 0xFE, 0xBA, 0xBE])
            | Some([0xBE, 0xBA, 0xFE, 0xCA])
            | Some([0xCA, 0xFE, 0xBA, 0xBF])
            | Some([0xBF, 0xBA, 0xFE, 0xCA])
    )
}

fn fixed_name(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

fn read_c_string(bytes: &[u8], offset: usize) -> String {
    if offset >= bytes.len() {
        return String::new();
    }
    let tail = &bytes[offset..bytes.len().min(offset.saturating_add(4096))];
    let end = tail
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(tail.len());
    String::from_utf8_lossy(&tail[..end]).into_owned()
}

fn u16le(bytes: &[u8], offset: usize) -> Option<u16> {
    read_u16(bytes, offset, true)
}
fn u32le(bytes: &[u8], offset: usize) -> Option<u32> {
    read_u32(bytes, offset, true)
}
fn u64le(bytes: &[u8], offset: usize) -> Option<u64> {
    read_u64(bytes, offset, true)
}
fn read_u16(bytes: &[u8], offset: usize, little: bool) -> Option<u16> {
    let pair: [u8; 2] = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(if little {
        u16::from_le_bytes(pair)
    } else {
        u16::from_be_bytes(pair)
    })
}
fn read_u32(bytes: &[u8], offset: usize, little: bool) -> Option<u32> {
    let part: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(if little {
        u32::from_le_bytes(part)
    } else {
        u32::from_be_bytes(part)
    })
}
fn read_u64(bytes: &[u8], offset: usize, little: bool) -> Option<u64> {
    let part: [u8; 8] = bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(if little {
        u64::from_le_bytes(part)
    } else {
        u64::from_be_bytes(part)
    })
}

#[cfg(test)]
mod tests {
    use super::{load_image, load_image_from_bytes, ImageOptions};
    use crate::disasm::cfg::analyze_image;
    use crate::disasm::model::{AnalysisLimits, DisasmArchitecture, XrefKind};
    use std::path::Path;

    #[test]
    fn rejects_raw_file_without_explicit_architecture() {
        let path = Path::new("not-used-by-this-unit-test.bin");
        let result = load_image(path, &ImageOptions::default());
        assert!(result.is_err());
    }

    #[test]
    fn maps_pe_executable_sections_and_export_seeds() {
        let mut bytes = vec![0_u8; 0x600];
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
        bytes[optional + 60..optional + 64].copy_from_slice(&0x200_u32.to_le_bytes());
        let section = optional + 240;
        bytes[section..section + 8].copy_from_slice(b".text\0\0\0");
        bytes[section + 8..section + 12].copy_from_slice(&0x100_u32.to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section + 36..section + 40].copy_from_slice(&0x60000020_u32.to_le_bytes());
        bytes[0x200..0x204].copy_from_slice(&[0x55, 0x48, 0x89, 0xE5]);
        let file =
            std::env::temp_dir().join(format!("hexforge-image-pe-{}.exe", std::process::id()));
        std::fs::write(&file, &bytes).unwrap();
        let image = load_image(&file, &ImageOptions::default()).unwrap();
        assert_eq!(image.architecture, DisasmArchitecture::X86_64);
        assert_eq!(image.entrypoint, Some(0x140001000));
        assert_eq!(image.regions.len(), 1);
        assert_eq!(image.regions[0].name, ".text");
        std::fs::remove_file(file).unwrap();
    }

    #[test]
    fn rejects_malformed_pe_during_disassembly_image_loading() {
        let options = ImageOptions::default();

        let truncated_dos = b"MZ";
        let error = load_image_from_bytes(Path::new("truncated-pe-dos"), truncated_dos, &options)
            .unwrap_err();
        assert!(error.contains("truncated PE DOS header"));

        let mut outside_header = vec![0_u8; 64];
        outside_header[..2].copy_from_slice(b"MZ");
        outside_header[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        let error = load_image_from_bytes(
            Path::new("pe-header-outside-file"),
            &outside_header,
            &options,
        )
        .unwrap_err();
        assert!(error.contains("invalid or truncated PE signature/COFF header"));

        let mut truncated_sections = vec![0_u8; 0x58 + 240 + 20];
        truncated_sections[..2].copy_from_slice(b"MZ");
        truncated_sections[0x3C..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
        truncated_sections[0x40..0x44].copy_from_slice(b"PE\0\0");
        truncated_sections[0x44..0x46].copy_from_slice(&0x8664_u16.to_le_bytes());
        truncated_sections[0x46..0x48].copy_from_slice(&1_u16.to_le_bytes());
        truncated_sections[0x54..0x56].copy_from_slice(&240_u16.to_le_bytes());
        truncated_sections[0x58..0x5A].copy_from_slice(&0x20B_u16.to_le_bytes());
        let error = load_image_from_bytes(
            Path::new("pe-truncated-section-table"),
            &truncated_sections,
            &options,
        )
        .unwrap_err();
        assert!(error.contains("PE section table is truncated"));
    }

    fn write_thin_x86_64_macho(bytes: &mut [u8], start: usize, subtype: u32) {
        let thin = &mut bytes[start..start + 104];
        thin[..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        thin[4..8].copy_from_slice(&0x0100_0007_u32.to_le_bytes());
        thin[8..12].copy_from_slice(&subtype.to_le_bytes());
        thin[12..16].copy_from_slice(&2_u32.to_le_bytes());
        thin[16..20].copy_from_slice(&1_u32.to_le_bytes());
        thin[20..24].copy_from_slice(&72_u32.to_le_bytes());

        thin[32..36].copy_from_slice(&0x19_u32.to_le_bytes());
        thin[36..40].copy_from_slice(&72_u32.to_le_bytes());
        thin[40..46].copy_from_slice(b"__TEXT");
        thin[56..64].copy_from_slice(&0x1_0000_0000_u64.to_le_bytes());
        thin[80..88].copy_from_slice(&104_u64.to_le_bytes());
        thin[92..96].copy_from_slice(&5_u32.to_le_bytes());
    }

    fn universal_macho_with_subtypes(descriptor_subtype: u32, thin_subtype: u32) -> Vec<u8> {
        let mut bytes = vec![0_u8; 136];
        bytes[..4].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
        bytes[4..8].copy_from_slice(&1_u32.to_be_bytes());
        bytes[8..12].copy_from_slice(&0x0100_0007_u32.to_be_bytes());
        bytes[12..16].copy_from_slice(&descriptor_subtype.to_be_bytes());
        bytes[16..20].copy_from_slice(&32_u32.to_be_bytes());
        bytes[20..24].copy_from_slice(&104_u32.to_be_bytes());
        bytes[24..28].copy_from_slice(&2_u32.to_be_bytes());
        write_thin_x86_64_macho(&mut bytes, 32, thin_subtype);
        bytes
    }

    #[test]
    fn validates_universal_macho_cpu_type_and_subtype_against_thin_header() {
        let bytes = universal_macho_with_subtypes(3, 3);
        let image = load_image_from_bytes(
            Path::new("matching-universal-macho"),
            &bytes,
            &ImageOptions::default(),
        )
        .unwrap();
        assert_eq!(image.architecture, DisasmArchitecture::X86_64);

        let mismatched_subtype = universal_macho_with_subtypes(8, 3);
        let error = load_image_from_bytes(
            Path::new("mismatched-universal-macho"),
            &mismatched_subtype,
            &ImageOptions::default(),
        )
        .unwrap_err();
        assert!(error.contains("CPU subtype descriptor"));
    }

    #[test]
    fn validates_unselected_universal_macho_slice_descriptors() {
        let mut bytes = vec![0_u8; 256];
        bytes[..4].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
        bytes[4..8].copy_from_slice(&2_u32.to_be_bytes());

        for index in 0..2 {
            let at = 8 + index * 20;
            bytes[at..at + 4].copy_from_slice(&0x0100_0007_u32.to_be_bytes());
            let subtype = if index == 0 { 3_u32 } else { 8_u32 };
            bytes[at + 4..at + 8].copy_from_slice(&subtype.to_be_bytes());
            let offset = if index == 0 { 48_u32 } else { 152_u32 };
            bytes[at + 8..at + 12].copy_from_slice(&offset.to_be_bytes());
            bytes[at + 12..at + 16].copy_from_slice(&104_u32.to_be_bytes());
            bytes[at + 16..at + 20].copy_from_slice(&3_u32.to_be_bytes());
            write_thin_x86_64_macho(&mut bytes, offset as usize, 3);
        }

        let options = ImageOptions {
            slice_index: 0,
            ..ImageOptions::default()
        };
        let error = load_image_from_bytes(
            Path::new("invalid-unselected-universal-macho"),
            &bytes,
            &options,
        )
        .unwrap_err();
        assert!(error.contains("slice 1 CPU subtype descriptor"));
    }

    #[test]
    fn rejects_undersized_macho_segment_commands_without_panicking() {
        let mut bytes = vec![0_u8; 48];
        bytes[..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        bytes[4..8].copy_from_slice(&0x01000007_u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&2_u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&1_u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&16_u32.to_le_bytes());
        bytes[32..36].copy_from_slice(&0x19_u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&8_u32.to_le_bytes());
        let result = super::load_image_from_bytes(
            Path::new("malformed-macho"),
            &bytes,
            &ImageOptions::default(),
        );
        assert!(result
            .unwrap_err()
            .contains("shorter than its 72-byte header"));
    }

    #[test]
    fn rejects_inconsistent_executable_machine_and_class_combinations() {
        use super::{elf_architecture, elf_architecture_with_flags, pe_architecture};
        use crate::disasm::model::DisasmArchitecture;

        assert_eq!(
            pe_architecture(0x014C, false),
            Some(DisasmArchitecture::X86_32)
        );
        assert_eq!(pe_architecture(0x014C, true), None);
        assert_eq!(
            pe_architecture(0x8664, true),
            Some(DisasmArchitecture::X86_64)
        );
        assert_eq!(pe_architecture(0x8664, false), None);
        assert_eq!(
            pe_architecture(0x01C0, false),
            Some(DisasmArchitecture::Arm)
        );
        assert_eq!(
            pe_architecture(0x01C2, false),
            Some(DisasmArchitecture::Thumb)
        );
        assert_eq!(
            pe_architecture(0x01C4, false),
            Some(DisasmArchitecture::Thumb)
        );
        assert_eq!(
            pe_architecture(0xAA64, true),
            Some(DisasmArchitecture::Aarch64)
        );
        assert_eq!(pe_architecture(0xAA64, false), None);
        assert_eq!(
            pe_architecture(0x0166, false),
            Some(DisasmArchitecture::Mips32)
        );
        assert_eq!(
            pe_architecture(0x01F0, false),
            Some(DisasmArchitecture::PowerPc32)
        );
        assert_eq!(
            pe_architecture(0x01F1, false),
            Some(DisasmArchitecture::PowerPc32)
        );
        assert_eq!(
            pe_architecture(0x5032, false),
            Some(DisasmArchitecture::RiscV32)
        );
        assert_eq!(
            pe_architecture(0x5064, true),
            Some(DisasmArchitecture::RiscV64)
        );
        assert_eq!(pe_architecture(0xA641, true), None);
        assert_eq!(pe_architecture(0xA64E, true), None);
        assert_eq!(pe_architecture(0x01F2, true), None);

        assert_eq!(elf_architecture(3, false), Some(DisasmArchitecture::X86_32));
        assert_eq!(elf_architecture(3, true), None);
        assert_eq!(elf_architecture(62, true), Some(DisasmArchitecture::X86_64));
        assert_eq!(elf_architecture(40, true), None);
        assert_eq!(elf_architecture(183, false), None);
        assert_eq!(
            elf_architecture(183, true),
            Some(DisasmArchitecture::Aarch64)
        );
        assert_eq!(elf_architecture(20, true), None);
        assert_eq!(elf_architecture(21, false), None);
        assert_eq!(
            elf_architecture_with_flags(8, false, 0x9000_0000),
            Some(DisasmArchitecture::Mips32R6)
        );
        assert_eq!(
            elf_architecture_with_flags(8, true, 0xA000_0000),
            Some(DisasmArchitecture::Mips64R6)
        );
        assert_eq!(
            elf_architecture_with_flags(8, false, 0x7000_0000),
            Some(DisasmArchitecture::Mips32)
        );
        assert_eq!(
            elf_architecture_with_flags(8, true, 0x8000_0000),
            Some(DisasmArchitecture::Mips64)
        );
    }

    #[test]
    fn resolves_pe_import_names_through_iat_and_disassembly_cross_references() {
        let mut bytes = vec![0_u8; 0x700];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
        bytes[0x86..0x88].copy_from_slice(&2_u16.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&240_u16.to_le_bytes());

        let optional = 0x98;
        bytes[optional..optional + 2].copy_from_slice(&0x20B_u16.to_le_bytes());
        bytes[optional + 16..optional + 20].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[optional + 24..optional + 32].copy_from_slice(&0x140000000_u64.to_le_bytes());
        bytes[optional + 32..optional + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[optional + 36..optional + 40].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[optional + 56..optional + 60].copy_from_slice(&0x3000_u32.to_le_bytes());
        bytes[optional + 60..optional + 64].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[optional + 108..optional + 112].copy_from_slice(&16_u32.to_le_bytes());
        let import_directory = optional + 112 + 8;
        bytes[import_directory..import_directory + 4].copy_from_slice(&0x2000_u32.to_le_bytes());
        bytes[import_directory + 4..import_directory + 8].copy_from_slice(&40_u32.to_le_bytes());

        let section_table = optional + 240;
        bytes[section_table..section_table + 8].copy_from_slice(b".text\0\0\0");
        bytes[section_table + 8..section_table + 12].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section_table + 12..section_table + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[section_table + 16..section_table + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section_table + 20..section_table + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section_table + 36..section_table + 40]
            .copy_from_slice(&0x60000020_u32.to_le_bytes());

        let idata = section_table + 40;
        bytes[idata..idata + 8].copy_from_slice(b".idata\0\0");
        bytes[idata + 8..idata + 12].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[idata + 12..idata + 16].copy_from_slice(&0x2000_u32.to_le_bytes());
        bytes[idata + 16..idata + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[idata + 20..idata + 24].copy_from_slice(&0x400_u32.to_le_bytes());
        bytes[idata + 36..idata + 40].copy_from_slice(&0xC0000040_u32.to_le_bytes());

        // x86-64: call qword ptr [rip + 0x104A], targeting IAT slot 0x140002050.
        bytes[0x200..0x206].copy_from_slice(&[0xFF, 0x15, 0x4A, 0x10, 0x00, 0x00]);
        bytes[0x206] = 0xC3;

        // Import descriptor: OriginalFirstThunk 0x2040, DLL name 0x2060, IAT 0x2050.
        bytes[0x400..0x404].copy_from_slice(&0x2040_u32.to_le_bytes());
        bytes[0x40C..0x410].copy_from_slice(&0x2060_u32.to_le_bytes());
        bytes[0x410..0x414].copy_from_slice(&0x2050_u32.to_le_bytes());
        bytes[0x440..0x448].copy_from_slice(&0x2070_u64.to_le_bytes());
        bytes[0x450..0x458].copy_from_slice(&0x2070_u64.to_le_bytes());
        bytes[0x460..0x46D].copy_from_slice(b"KERNEL32.dll\0");
        bytes[0x470..0x472].copy_from_slice(&7_u16.to_le_bytes());
        bytes[0x472..0x47E].copy_from_slice(b"CreateFileW\0");

        let image = load_image_from_bytes(
            Path::new("imported-pe.exe"),
            &bytes,
            &ImageOptions::default(),
        )
        .unwrap();
        assert!(image.data_symbols.iter().any(|symbol| {
            symbol.address == 0x140002050 && symbol.name == "KERNEL32.dll!CreateFileW"
        }));

        let report = analyze_image(image, &[], AnalysisLimits::default()).unwrap();
        assert!(report.cross_references.iter().any(|xref| {
            xref.kind == XrefKind::Import
                && xref.to == 0x140002050
                && xref.target_name.as_deref() == Some("KERNEL32.dll!CreateFileW")
        }));
        assert!(report.call_graph_dot().contains("KERNEL32.dll!CreateFileW"));
    }
}


#[cfg(test)]
mod string_scanner_tests {
    use super::*;

    #[test]
    fn recovers_ascii_and_utf8_strings_with_virtual_addresses() {
        let bytes = b"\0This is a mapped string\0caf\xc3\xa9 configuration\0".to_vec();
        let symbols = scan_string_symbols(&bytes, 0x5000, 100);

        assert!(symbols.iter().any(|symbol| {
            symbol.address == 0x5001
                && symbol.name == "string:This is a mapped string"
                && symbol.size == Some(23)
        }));
        assert!(symbols
            .iter()
            .any(|symbol| symbol.name == "string:caf\u{e9} configuration"));
    }

    #[test]
    fn recovers_utf16_little_and_big_endian_strings() {
        let little = "Wide string value"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .chain([0, 0])
            .collect::<Vec<_>>();
        let big = "Another wide value"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .chain([0, 0])
            .collect::<Vec<_>>();
        let little_symbols = scan_string_symbols(&little, 0x6000, 100);
        let big_symbols = scan_string_symbols(&big, 0x7000, 100);

        assert!(little_symbols
            .iter()
            .any(|symbol| symbol.address == 0x6000 && symbol.name == "string:Wide string value"));
        assert!(big_symbols
            .iter()
            .any(|symbol| symbol.address == 0x7000 && symbol.name == "string:Another wide value"));
    }

    #[test]
    fn rejects_short_control_only_and_unterminated_oversized_runs() {
        let mut bytes = b"abc\0\0\0\0".to_vec();
        bytes.extend(std::iter::repeat(b'A').take(MAX_STRING_BYTES + 32));
        let symbols = scan_string_symbols(&bytes, 0x8000, 100);
        assert!(symbols.is_empty());
    }

    #[test]
    fn scans_read_only_elf_load_segments_without_section_headers() {
        fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
            bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }

        let mut bytes = vec![0_u8; 0x240];
        bytes[..4].copy_from_slice(b"\x7FELF");
        bytes[4] = 2; // ELFCLASS64
        bytes[5] = 1; // little endian
        bytes[6] = 1; // current version
        put_u16(&mut bytes, 16, 2);
        put_u16(&mut bytes, 18, 62); // x86-64
        put_u32(&mut bytes, 20, 1);
        put_u64(&mut bytes, 24, 0x1000);
        put_u64(&mut bytes, 32, 64);
        put_u16(&mut bytes, 52, 64);
        put_u16(&mut bytes, 54, 56);
        put_u16(&mut bytes, 56, 2);
        // No section table: this models stripped ELF metadata.
        put_u64(&mut bytes, 64, 1); // executable PT_LOAD
        put_u32(&mut bytes, 68, 5); // PF_R | PF_X
        put_u64(&mut bytes, 72, 0x100);
        put_u64(&mut bytes, 80, 0x1000);
        put_u64(&mut bytes, 96, 1);
        put_u64(&mut bytes, 104, 1);
        put_u32(&mut bytes, 120, 1); // read-only PT_LOAD
        put_u32(&mut bytes, 124, 4); // PF_R, no PF_X
        put_u64(&mut bytes, 128, 0x200);
        put_u64(&mut bytes, 136, 0x2000);
        let text = b"\0ELF read-only mapped text\0";
        put_u64(&mut bytes, 152, text.len() as u64);
        put_u64(&mut bytes, 160, text.len() as u64);
        bytes[0x100] = 0xC3;
        bytes[0x200..0x200 + text.len()].copy_from_slice(text);

        let image = load_image_from_bytes(
            Path::new("stripped-elf64"),
            &bytes,
            &ImageOptions::default(),
        )
        .unwrap();

        assert!(image.data_symbols.iter().any(|symbol| {
            symbol.address == 0x2001
                && symbol.name == "string:ELF read-only mapped text"
        }));
    }

    #[test]
    fn scans_pe_non_executable_sections_with_image_base_mapping() {
        fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
            bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }

        let mut bytes = vec![0_u8; 0x400];
        bytes[..2].copy_from_slice(b"MZ");
        put_u32(&mut bytes, 0x3C, 0x80);
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        put_u16(&mut bytes, 0x84, 0x8664);
        put_u16(&mut bytes, 0x86, 2);
        put_u16(&mut bytes, 0x94, 0xF0);
        let optional = 0x98;
        put_u16(&mut bytes, optional, 0x20B);
        put_u32(&mut bytes, optional + 16, 0x1000);
        put_u64(&mut bytes, optional + 24, 0x1400_0000_0);
        put_u32(&mut bytes, optional + 60, 0x200);

        let sections = 0x188;
        bytes[sections..sections + 5].copy_from_slice(b".text");
        put_u32(&mut bytes, sections + 8, 1);
        put_u32(&mut bytes, sections + 12, 0x1000);
        put_u32(&mut bytes, sections + 16, 1);
        put_u32(&mut bytes, sections + 20, 0x300);
        put_u32(&mut bytes, sections + 36, 0x6000_0020);
        let data_section = sections + 40;
        bytes[data_section..data_section + 6].copy_from_slice(b".rdata");
        let text = b"\0PE mapped data string\0";
        put_u32(&mut bytes, data_section + 8, text.len() as u32);
        put_u32(&mut bytes, data_section + 12, 0x2000);
        put_u32(&mut bytes, data_section + 16, text.len() as u32);
        put_u32(&mut bytes, data_section + 20, 0x320);
        put_u32(&mut bytes, data_section + 36, 0x4000_0040);
        bytes[0x300] = 0xC3;
        bytes[0x320..0x320 + text.len()].copy_from_slice(text);

        let image = load_image_from_bytes(
            Path::new("mapped-strings.exe"),
            &bytes,
            &ImageOptions::default(),
        )
        .unwrap();
        assert!(image.data_symbols.iter().any(|symbol| {
            symbol.address == 0x1400_0020_01
                && symbol.name == "string:PE mapped data string"
        }));
    }

    #[test]
    fn scans_macho_cstring_section_inside_executable_text_segment() {
        fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }

        let mut bytes = vec![0_u8; 0x400];
        bytes[..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]); // MH_MAGIC_64
        put_u32(&mut bytes, 4, 0x0100_0007); // CPU_TYPE_X86_64
        put_u32(&mut bytes, 8, 3);
        put_u32(&mut bytes, 12, 2); // MH_EXECUTE
        put_u32(&mut bytes, 16, 1);
        let command_size = 72 + 2 * 80;
        put_u32(&mut bytes, 20, command_size as u32);

        let command = 32;
        put_u32(&mut bytes, command, 0x19); // LC_SEGMENT_64
        put_u32(&mut bytes, command + 4, command_size as u32);
        bytes[command + 8..command + 14].copy_from_slice(b"__TEXT");
        put_u64(&mut bytes, command + 24, 0x1_0000_0000);
        put_u64(&mut bytes, command + 32, 0x400);
        put_u64(&mut bytes, command + 40, 0);
        put_u64(&mut bytes, command + 48, 0x400);
        put_u32(&mut bytes, command + 56, 7);
        put_u32(&mut bytes, command + 60, 5); // VM_PROT_READ | VM_PROT_EXECUTE
        put_u32(&mut bytes, command + 64, 2);

        let text_section = command + 72;
        bytes[text_section..text_section + 6].copy_from_slice(b"__text");
        bytes[text_section + 16..text_section + 22].copy_from_slice(b"__TEXT");
        put_u64(&mut bytes, text_section + 32, 0x1_0000_0300);
        put_u64(&mut bytes, text_section + 40, 1);
        put_u32(&mut bytes, text_section + 48, 0x300);
        put_u32(&mut bytes, text_section + 64, 0x8000_0400); // instruction section

        let cstring_section = text_section + 80;
        bytes[cstring_section..cstring_section + 8].copy_from_slice(b"__cstring");
        bytes[cstring_section + 16..cstring_section + 22].copy_from_slice(b"__TEXT");
        let text = b"\0Mach-O cstring literal\0";
        put_u64(&mut bytes, cstring_section + 32, 0x1_0000_0320);
        put_u64(&mut bytes, cstring_section + 40, text.len() as u64);
        put_u32(&mut bytes, cstring_section + 48, 0x320);
        put_u32(&mut bytes, cstring_section + 64, 0x2); // S_CSTRING_LITERALS
        bytes[0x300] = 0xC3;
        bytes[0x320..0x320 + text.len()].copy_from_slice(text);

        let image = load_image_from_bytes(
            Path::new("mapped-strings.macho"),
            &bytes,
            &ImageOptions::default(),
        )
        .unwrap();
        assert!(image.data_symbols.iter().any(|symbol| {
            symbol.address == 0x1_0000_0321
                && symbol.name == "string:Mach-O cstring literal"
        }));
    }

    #[test]
    fn raw_image_string_addresses_use_the_selected_base_address() {
        let bytes = b"\x90\x90\x90\x90\0raw string payload\0\xc3";
        let options = ImageOptions {
            architecture: Some(DisasmArchitecture::X86_64),
            base_address: Some(0x9000),
            ..ImageOptions::default()
        };
        let image = load_image_from_bytes(Path::new("strings.raw"), bytes, &options).unwrap();
        assert!(image.data_symbols.iter().any(|symbol| {
            symbol.address == 0x9005 && symbol.name == "string:raw string payload"
        }));
    }
}
