pub mod elf;
pub mod executable;
pub mod macho;
pub mod model;
pub mod pe;
pub mod png;
pub mod zip;

use self::model::{Diagnostic, DiagnosticSeverity};
use crate::io_utils::{open_read, read_up_to};
use std::io;
use std::path::Path;

#[derive(Debug)]
pub struct StructureReport {
    pub format: &'static str,
    pub fields: Vec<(&'static str, String)>,
}

impl StructureReport {
    /// Convert parser validation notes into stable, machine-readable diagnostics.
    ///
    /// The human-readable fields remain unchanged for compatibility. Diagnostics are
    /// intentionally conservative: they describe parser evidence, not file safety.
    pub fn diagnostics(&self) -> Vec<Diagnostic> {
        self.fields
            .iter()
            .filter(|(name, _)| name.to_ascii_lowercase().contains("validation"))
            .filter_map(|(_, message)| {
                let normalized = message.to_ascii_lowercase();
                if normalized.trim().is_empty()
                    || normalized.contains("passed basic bounds checks")
                    || normalized == "none"
                {
                    return None;
                }

                let is_truncated = normalized.contains("truncated");
                let is_out_of_bounds = normalized.contains("outside file")
                    || normalized.contains("outside the file")
                    || normalized.contains("outside the section table")
                    || normalized.contains("not file-backed")
                    || normalized.contains("exceeds file bounds")
                    || normalized.contains("out of bounds")
                    || normalized.contains("overlaps the universal header")
                    || normalized.contains("overlaps another architecture slice");
                let is_overflow = normalized.contains("overflow");
                let is_limit = normalized.contains("parser limit")
                    || normalized.contains("exceeds limit")
                    || normalized.contains("exceeds the limit");
                let is_invalid = normalized.contains("invalid")
                    || normalized.contains("malformed")
                    || normalized.contains("missing")
                    || normalized.contains("not found")
                    || normalized.contains("requires a valid")
                    || normalized.contains("shorter than")
                    || normalized.contains("smaller than")
                    || normalized.contains("undersized")
                    || normalized.contains("violates alignment");

                let code = if is_limit {
                    "PARSER_RESOURCE_LIMIT"
                } else if is_truncated {
                    "FORMAT_TRUNCATED"
                } else if is_out_of_bounds || is_overflow {
                    "FORMAT_RANGE_INVALID"
                } else if is_invalid {
                    "FORMAT_STRUCTURE_INVALID"
                } else {
                    "FORMAT_VALIDATION_NOTE"
                };
                let severity = if is_truncated || is_out_of_bounds || is_overflow || is_invalid {
                    DiagnosticSeverity::Error
                } else {
                    DiagnosticSeverity::Warning
                };

                Some(Diagnostic {
                    code,
                    severity,
                    file_offset: None,
                    message: message.to_string(),
                })
            })
            .collect()
    }
}

pub fn inspect(path: &Path) -> io::Result<Vec<StructureReport>> {
    let mut file = open_read(path)?;
    let mut prefix = [0_u8; 64];
    let count = read_up_to(&mut file, &mut prefix)?;
    let header = &prefix[..count];

    let mut reports = Vec::new();
    let file_size = file.metadata()?.len();
    if let Some(report) = executable::inspect(&mut file, header, file_size)? {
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

#[cfg(test)]
mod diagnostic_tests {
    use super::StructureReport;
    use crate::formats::model::DiagnosticSeverity;

    #[test]
    fn converts_truncation_into_a_stable_error_diagnostic() {
        let report = StructureReport {
            format: "PE",
            fields: vec![(
                "validation",
                "PE/COFF header is outside the file or truncated".to_string(),
            )],
        };
        let diagnostics = report.diagnostics();
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, "FORMAT_TRUNCATED");
        assert_eq!(diagnostics[0].severity, DiagnosticSeverity::Error);
        assert_eq!(diagnostics[0].file_offset, None);
    }

    #[test]
    fn keeps_resource_limits_as_warnings() {
        let report = StructureReport {
            format: "ELF",
            fields: vec![(
                "section header validation",
                "section header count exceeds parser limit 4096".to_string(),
            )],
        };
        let diagnostics = report.diagnostics();
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, "PARSER_RESOURCE_LIMIT");
        assert_eq!(diagnostics[0].severity, DiagnosticSeverity::Warning);
    }

    #[test]
    fn classifies_extended_numbering_and_short_load_commands_as_errors() {
        let report = StructureReport {
            format: "ELF and Mach-O",
            fields: vec![
                (
                    "validation",
                    "ELF extended numbering requires a valid section header zero".to_string(),
                ),
                (
                    "validation",
                    "Mach-O segment command is shorter than its 72-byte header".to_string(),
                ),
            ],
        };
        let diagnostics = report.diagnostics();
        assert_eq!(diagnostics.len(), 2);
        assert!(diagnostics
            .iter()
            .all(|diagnostic| diagnostic.code == "FORMAT_STRUCTURE_INVALID"));
        assert!(diagnostics
            .iter()
            .all(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error));
    }

    #[test]
    fn classifies_unbacked_rva_ranges_as_range_errors() {
        let report = StructureReport {
            format: "PE",
            fields: vec![(
                "validation",
                "CLR metadata range is not file-backed".to_string(),
            )],
        };
        let diagnostics = report.diagnostics();
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, "FORMAT_RANGE_INVALID");
        assert_eq!(diagnostics[0].severity, DiagnosticSeverity::Error);
    }

    #[test]
    fn does_not_report_successful_validation_as_a_finding() {
        let report = StructureReport {
            format: "Mach-O",
            fields: vec![(
                "validation",
                "load-command and section boundaries passed basic bounds checks".to_string(),
            )],
        };
        assert!(report.diagnostics().is_empty());
    }
}
