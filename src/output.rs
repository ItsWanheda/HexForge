use crate::cli::AnalysisType;
use crate::commands::analysis::FileAnalysis;
use std::fmt::Write as _;

macro_rules! push_line {
    ($output:expr, $($arg:tt)*) => {
        writeln!($output, $($arg)*).expect("writing to a String cannot fail")
    };
}

#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    U64(u64),
    I64(i64),
    F64(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub fn string(value: impl Into<String>) -> Self {
        Self::String(value.into())
    }

    pub fn object<K, I>(fields: I) -> Self
    where
        K: Into<String>,
        I: IntoIterator<Item = (K, JsonValue)>,
    {
        Self::Object(
            fields
                .into_iter()
                .map(|(key, value)| (key.into(), value))
                .collect(),
        )
    }

    pub fn array(values: impl IntoIterator<Item = JsonValue>) -> Self {
        Self::Array(values.into_iter().collect())
    }

    pub fn to_json(&self) -> String {
        let mut output = String::new();
        self.write_json(&mut output)
            .expect("writing JSON to a String cannot fail");
        output
    }

    fn write_json(&self, output: &mut String) -> std::fmt::Result {
        match self {
            Self::Null => output.push_str("null"),
            Self::Bool(value) => output.push_str(if *value { "true" } else { "false" }),
            Self::U64(value) => write!(output, "{value}")?,
            Self::I64(value) => write!(output, "{value}")?,
            Self::F64(value) if value.is_finite() => write!(output, "{value}")?,
            Self::F64(_) => output.push_str("null"),
            Self::String(value) => write_json_string(output, value)?,
            Self::Array(values) => {
                output.push('[');
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        output.push(',');
                    }
                    value.write_json(output)?;
                }
                output.push(']');
            }
            Self::Object(fields) => {
                output.push('{');
                for (index, (key, value)) in fields.iter().enumerate() {
                    if index > 0 {
                        output.push(',');
                    }
                    write_json_string(output, key)?;
                    output.push(':');
                    value.write_json(output)?;
                }
                output.push('}');
            }
        }
        Ok(())
    }
}

fn write_json_string(output: &mut String, value: &str) -> std::fmt::Result {
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character <= '\u{001F}' => {
                write!(output, "\\u{:04X}", character as u32)?;
            }
            character => output.push(character),
        }
    }
    output.push('"');
    Ok(())
}

pub fn analysis_text(report: &FileAnalysis, selection: AnalysisType) -> String {
    let mut output = String::new();

    push_line!(output, "HexForge - File Analysis");
    push_line!(output, "File: {}", report.file);
    push_line!(output, "Size: {} bytes", report.size_bytes);

    if matches!(selection, AnalysisType::All | AnalysisType::Entropy) {
        push_line!(
            output,
            "Shannon entropy: {:.6} bits per byte",
            report.entropy_bits_per_byte
        );
    }

    if matches!(selection, AnalysisType::All | AnalysisType::Stats) {
        push_line!(
            output,
            "Unique byte values: {}",
            report.statistics.unique_values
        );
        push_line!(output, "Zero bytes: {}", report.statistics.zero_bytes);
        push_line!(
            output,
            "Printable ASCII bytes: {}",
            report.statistics.printable_ascii_bytes
        );
        push_line!(output, "Byte frequencies (non-zero values):");
        for item in report
            .statistics
            .frequencies
            .iter()
            .filter(|item| item.count > 0)
        {
            push_line!(
                output,
                "  0x{:02X} ({:3})  {:>10}  {:>8.3}%",
                item.value,
                item.value,
                item.count,
                item.percentage
            );
        }
    }

    if matches!(selection, AnalysisType::All | AnalysisType::Signatures) {
        push_line!(output, "Recognized signatures:");
        if report.signatures.is_empty() {
            push_line!(output, "  none");
        } else {
            for item in &report.signatures {
                push_line!(
                    output,
                    "  {} at 0x{:X}: {}",
                    item.format,
                    item.offset,
                    item.description
                );
            }
        }
        push_line!(
            output,
            "Note: signatures are indicators, not proof of file safety or validity."
        );
    }

    output
}

pub fn analysis_json(report: &FileAnalysis, selection: AnalysisType) -> String {
    let mut fields = vec![
        ("schema_version", JsonValue::string("1")),
        ("command", JsonValue::string("analysis-report")),
        ("file", JsonValue::string(&report.file)),
        ("size_bytes", JsonValue::U64(report.size_bytes)),
    ];

    if matches!(selection, AnalysisType::All | AnalysisType::Entropy) {
        fields.push((
            "entropy_bits_per_byte",
            JsonValue::F64(report.entropy_bits_per_byte),
        ));
    }

    if matches!(selection, AnalysisType::All | AnalysisType::Stats) {
        let frequencies = report.statistics.frequencies.iter().map(|item| {
            JsonValue::object([
                ("byte", JsonValue::U64(u64::from(item.value))),
                ("hex", JsonValue::string(format!("0x{:02X}", item.value))),
                ("count", JsonValue::U64(item.count)),
                ("percentage", JsonValue::F64(item.percentage)),
            ])
        });
        fields.push((
            "statistics",
            JsonValue::object([
                (
                    "unique_values",
                    JsonValue::U64(report.statistics.unique_values as u64),
                ),
                ("zero_bytes", JsonValue::U64(report.statistics.zero_bytes)),
                (
                    "printable_ascii_bytes",
                    JsonValue::U64(report.statistics.printable_ascii_bytes),
                ),
                ("frequencies", JsonValue::array(frequencies)),
            ]),
        ));
    }

    if matches!(selection, AnalysisType::All | AnalysisType::Signatures) {
        let signatures = report.signatures.iter().map(|item| {
            JsonValue::object([
                ("format", JsonValue::string(item.format)),
                ("description", JsonValue::string(item.description)),
                ("offset", JsonValue::U64(item.offset)),
            ])
        });
        fields.push(("signatures", JsonValue::array(signatures)));
    }

    JsonValue::object(fields).to_json()
}

pub fn json_string(value: &str) -> String {
    let mut output = String::new();
    write_json_string(&mut output, value).expect("writing JSON to a String cannot fail");
    output
}

#[cfg(test)]
mod tests {
    use super::{json_string, JsonValue};

    #[test]
    fn escapes_json_control_characters() {
        assert_eq!(json_string("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
    }

    #[test]
    fn serializes_nested_json_values_and_unicode() {
        let value = JsonValue::object([
            ("name", JsonValue::string("HexForge")),
            ("enabled", JsonValue::Bool(true)),
            (
                "items",
                JsonValue::array([JsonValue::U64(7), JsonValue::Null]),
            ),
            ("unicode", JsonValue::string("Δ bytes")),
        ]);
        assert_eq!(
            value.to_json(),
            r#"{"name":"HexForge","enabled":true,"items":[7,null],"unicode":"Δ bytes"}"#
        );
    }

    #[test]
    fn non_finite_floats_become_json_null() {
        assert_eq!(JsonValue::F64(f64::NAN).to_json(), "null");
    }
}
