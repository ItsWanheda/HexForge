//! Versioned report serialization contracts.

use crate::disasm::model::AnalysisReport;
use crate::formats::StructureReport;
use crate::output::JsonValue;

/// Common serialization surface for reports returned by the public API.
///
/// JSON schemas are independently versioned by their report implementations. A
/// consumer should inspect the report's schema version before persisting it.
pub trait WorkbenchReport {
    fn schema_version(&self) -> u32 {
        1
    }

    fn to_json(&self) -> String;

    fn to_text(&self) -> String;
}

impl WorkbenchReport for AnalysisReport {
    fn to_json(&self) -> String {
        self.json().to_json()
    }

    fn to_text(&self) -> String {
        self.text()
    }
}

impl WorkbenchReport for StructureReport {
    fn to_json(&self) -> String {
        let fields = self
            .fields
            .iter()
            .map(|(name, value)| (*name, JsonValue::string(value.clone())))
            .collect::<Vec<_>>();
        let diagnostics = self
            .diagnostics()
            .into_iter()
            .map(|diagnostic| {
                JsonValue::object([
                    ("code", JsonValue::string(diagnostic.code)),
                    (
                        "severity",
                        JsonValue::string(match diagnostic.severity {
                            crate::formats::model::DiagnosticSeverity::Info => "info",
                            crate::formats::model::DiagnosticSeverity::Warning => "warning",
                            crate::formats::model::DiagnosticSeverity::Error => "error",
                        }),
                    ),
                    (
                        "file_offset",
                        diagnostic
                            .file_offset
                            .map(|offset| JsonValue::U64(offset.0))
                            .unwrap_or(JsonValue::Null),
                    ),
                    ("message", JsonValue::string(diagnostic.message)),
                ])
            })
            .collect::<Vec<_>>();
        JsonValue::object([
            (
                "schema_version",
                JsonValue::U64(u64::from(self.schema_version())),
            ),
            ("format", JsonValue::string(self.format)),
            (
                "fields",
                JsonValue::Object(
                    fields
                        .into_iter()
                        .map(|(key, value)| (key.to_string(), value))
                        .collect(),
                ),
            ),
            ("diagnostics", JsonValue::array(diagnostics)),
        ])
        .to_json()
    }

    fn to_text(&self) -> String {
        let mut output = format!("{}\n", self.format);
        for (name, value) in &self.fields {
            output.push_str(&format!("{name}: {value}\n"));
        }
        output
    }
}
