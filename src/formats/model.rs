//! Shared address, range, architecture, and diagnostic primitives for binary analysis.

use std::fmt;

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct FileOffset(pub u64);

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct RelativeVirtualAddress(pub u64);

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct VirtualAddress(pub u64);

/// A checked half-open range within the inspected file.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ByteRange {
    pub offset: FileOffset,
    pub size: u64,
}

impl ByteRange {
    pub const fn new(offset: FileOffset, size: u64) -> Self {
        Self { offset, size }
    }

    pub fn end_exclusive(self) -> Option<FileOffset> {
        self.offset.0.checked_add(self.size).map(FileOffset)
    }

    pub fn contains(self, offset: FileOffset, length: u64) -> bool {
        let Some(range_end) = self.end_exclusive() else {
            return false;
        };
        let Some(candidate_end) = offset.0.checked_add(length).map(FileOffset) else {
            return false;
        };
        offset >= self.offset && candidate_end <= range_end
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AddressMapping {
    pub virtual_start: u64,
    pub memory_size: u64,
    pub file_start: FileOffset,
    pub file_size: u64,
}

/// Checked mapping between image RVAs and file offsets.
#[derive(Clone, Debug)]
pub struct AddressMap {
    header_size: u64,
    file_size: u64,
    mappings: Vec<AddressMapping>,
}

impl AddressMap {
    pub fn new(header_size: u64, file_size: u64, mappings: Vec<AddressMapping>) -> Self {
        Self {
            header_size,
            file_size,
            mappings,
        }
    }

    pub fn rva_to_file_offset(
        &self,
        address: RelativeVirtualAddress,
        length: u64,
    ) -> Option<FileOffset> {
        let rva = address.0;
        let rva_end = rva.checked_add(length)?;

        if rva < self.header_size && rva_end <= self.header_size && rva_end <= self.file_size {
            return Some(FileOffset(rva));
        }

        for mapping in &self.mappings {
            let virtual_end = mapping.virtual_start.checked_add(mapping.memory_size)?;
            if rva < mapping.virtual_start || rva_end > virtual_end {
                continue;
            }
            let delta = rva.checked_sub(mapping.virtual_start)?;
            let delta_end = delta.checked_add(length)?;
            if delta_end > mapping.file_size {
                return None;
            }
            let offset = mapping.file_start.0.checked_add(delta)?;
            let end = offset.checked_add(length)?;
            if end <= self.file_size {
                return Some(FileOffset(offset));
            }
            return None;
        }
        None
    }

    pub fn file_size(&self) -> u64 {
        self.file_size
    }

    pub fn mappings(&self) -> &[AddressMapping] {
        &self.mappings
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Endianness {
    Little,
    Big,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Architecture {
    X86,
    X86_64,
    Arm,
    Aarch64,
    Mips,
    PowerPc,
    PowerPc64,
    RiscV32,
    RiscV64,
    Unknown,
}

impl fmt::Display for Architecture {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86-64",
            Self::Arm => "ARM",
            Self::Aarch64 => "AArch64",
            Self::Mips => "MIPS",
            Self::PowerPc => "PowerPC",
            Self::PowerPc64 => "PowerPC64",
            Self::RiscV32 => "RISC-V 32",
            Self::RiscV64 => "RISC-V 64",
            Self::Unknown => "unknown",
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Error,
}

/// Evidence-backed parser diagnostic; a diagnostic does not imply maliciousness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub severity: DiagnosticSeverity,
    pub file_offset: Option<FileOffset>,
    pub message: String,
}

impl Diagnostic {
    pub fn warning(
        code: &'static str,
        file_offset: Option<FileOffset>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            severity: DiagnosticSeverity::Warning,
            file_offset,
            message: message.into(),
        }
    }

    pub fn error(
        code: &'static str,
        file_offset: Option<FileOffset>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            severity: DiagnosticSeverity::Error,
            file_offset,
            message: message.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceLimits {
    pub max_table_entries: usize,
    pub max_table_bytes: usize,
    pub max_string_bytes: usize,
    pub max_macho_architectures: usize,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_table_entries: 4096,
            max_table_bytes: 16 * 1024 * 1024,
            max_string_bytes: 4096,
            max_macho_architectures: 128,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AddressMap, AddressMapping, ByteRange, FileOffset, RelativeVirtualAddress};

    #[test]
    fn translates_rvas_into_raw_section_bytes() {
        let map = AddressMap::new(
            0x400,
            0x1000,
            vec![AddressMapping {
                virtual_start: 0x1000,
                memory_size: 0x800,
                file_start: FileOffset(0x400),
                file_size: 0x600,
            }],
        );
        assert_eq!(
            map.rva_to_file_offset(RelativeVirtualAddress(0x1120), 0x20),
            Some(FileOffset(0x520))
        );
        assert_eq!(
            map.rva_to_file_offset(RelativeVirtualAddress(0x100), 0x10),
            Some(FileOffset(0x100))
        );
    }

    #[test]
    fn refuses_virtual_zero_fill_and_overflow() {
        let map = AddressMap::new(
            0x200,
            0x800,
            vec![AddressMapping {
                virtual_start: 0x1000,
                memory_size: 0x1000,
                file_start: FileOffset(0x200),
                file_size: 0x100,
            }],
        );
        assert_eq!(
            map.rva_to_file_offset(RelativeVirtualAddress(0x1100), 1),
            None
        );
        assert_eq!(
            map.rva_to_file_offset(RelativeVirtualAddress(u64::MAX), 2),
            None
        );
    }

    #[test]
    fn byte_ranges_are_checked_and_half_open() {
        let range = ByteRange::new(FileOffset(10), 5);
        assert!(range.contains(FileOffset(10), 5));
        assert!(range.contains(FileOffset(14), 1));
        assert!(!range.contains(FileOffset(15), 1));
        assert!(!ByteRange::new(FileOffset(u64::MAX), 2).contains(FileOffset(u64::MAX), 1));
    }


    #[test]
    fn byte_range_membership_matches_checked_reference_model() {
        for range_offset in 0..24_u64 {
            for range_size in 0..12_u64 {
                let range = ByteRange::new(FileOffset(range_offset), range_size);
                let range_end = range_offset.checked_add(range_size);

                for candidate_offset in 0..36_u64 {
                    for candidate_size in 0..12_u64 {
                        let expected = match (
                            range_end,
                            candidate_offset.checked_add(candidate_size),
                        ) {
                            (Some(end), Some(candidate_end)) => {
                                candidate_offset >= range_offset && candidate_end <= end
                            }
                            _ => false,
                        };

                        assert_eq!(
                            range.contains(FileOffset(candidate_offset), candidate_size),
                            expected,
                            "range ({range_offset}, {range_size}) and candidate ({candidate_offset}, {candidate_size})"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn rva_mapping_matches_file_backing_reference_model() {
        const VIRTUAL_START: u64 = 0x1000;
        const FILE_START: u64 = 32;

        for memory_size in 0..16_u64 {
            for raw_size in 0..16_u64 {
                let map = AddressMap::new(
                    0,
                    64,
                    vec![AddressMapping {
                        virtual_start: VIRTUAL_START,
                        memory_size,
                        file_start: FileOffset(FILE_START),
                        file_size: raw_size,
                    }],
                );

                for rva in 0x0ff8_u64..0x1028 {
                    for length in 0..8_u64 {
                        let delta = rva.saturating_sub(VIRTUAL_START);
                        let expected = if rva >= VIRTUAL_START
                            && rva + length <= VIRTUAL_START + memory_size
                            && delta + length <= raw_size
                        {
                            Some(FileOffset(FILE_START + delta))
                        } else {
                            None
                        };

                        assert_eq!(
                            map.rva_to_file_offset(RelativeVirtualAddress(rva), length),
                            expected,
                            "RVA {rva:#x}, length {length}, memory size {memory_size}, raw size {raw_size}"
                        );
                    }
                }
            }
        }
    }
}
