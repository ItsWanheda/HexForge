use crate::cli::AnalysisType;
use crate::commands::analysis::FileAnalysis;
use std::fmt::Write as _;

macro_rules! push_line {
    ($output:expr, $($arg:tt)*) => {
        writeln!($output, $($arg)*).expect("writing to a String cannot fail")
    };
}

macro_rules! push_format {
    ($output:expr, $($arg:tt)*) => {
        write!($output, $($arg)*).expect("writing to a String cannot fail")
    };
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
    let mut output = String::new();
    push_format!(
        output,
        "{{\n  \"file\": {},\n  \"size_bytes\": {}",
        json_string(&report.file),
        report.size_bytes
    );

    if matches!(selection, AnalysisType::All | AnalysisType::Entropy) {
        push_format!(
            output,
            ",\n  \"entropy_bits_per_byte\": {:.8}",
            report.entropy_bits_per_byte
        );
    }

    if matches!(selection, AnalysisType::All | AnalysisType::Stats) {
        push_format!(
            output,
            ",\n  \"statistics\": {{\n    \"unique_values\": {},\n    \"zero_bytes\": {},\n    \"printable_ascii_bytes\": {},\n    \"frequencies\": [",
            report.statistics.unique_values,
            report.statistics.zero_bytes,
            report.statistics.printable_ascii_bytes
        );

        for (index, item) in report.statistics.frequencies.iter().enumerate() {
            if index > 0 {
                output.push(',');
            }
            push_format!(
                output,
                "\n      {{\"byte\": {}, \"hex\": \"0x{:02X}\", \"count\": {}, \"percentage\": {:.8}}}",
                item.value,
                item.value,
                item.count,
                item.percentage
            );
        }
        output.push_str("\n    ]\n  }");
    }

    if matches!(selection, AnalysisType::All | AnalysisType::Signatures) {
        output.push_str(",\n  \"signatures\": [");
        for (index, item) in report.signatures.iter().enumerate() {
            if index > 0 {
                output.push(',');
            }
            push_format!(
                output,
                "\n    {{\"format\": {}, \"description\": {}, \"offset\": {}}}",
                json_string(item.format),
                json_string(item.description),
                item.offset
            );
        }
        if !report.signatures.is_empty() {
            output.push('\n');
        }
        output.push_str("  ]");
    }

    output.push_str("\n}\n");
    output
}

fn json_string(value: &str) -> String {
    let mut escaped = String::from("\"");
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            character if character <= '\u{001F}' => {
                push_format!(escaped, "\\u{:04X}", character as u32);
            }
            character => escaped.push(character),
        }
    }
    escaped.push('"');
    escaped
}

#[cfg(test)]
mod tests {
    use super::json_string;

    #[test]
    fn escapes_json_control_characters() {
        assert_eq!(json_string("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
    }
}
