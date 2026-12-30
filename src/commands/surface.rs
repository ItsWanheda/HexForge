use crate::formats::{self, StructureReport};
use crate::output::JsonValue;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::path::Path;

#[derive(Default)]
struct SurfaceAnalysis {
    formats: BTreeSet<&'static str>,
    imported_symbols: BTreeSet<String>,
    findings: BTreeMap<&'static str, BTreeSet<String>>,
    permission_regions_available: bool,
}

const CAPABILITY_RULES: &[(&str, &[&str])] = &[
    (
        "process-memory-manipulation",
        &[
            "WriteProcessMemory",
            "ReadProcessMemory",
            "VirtualAllocEx",
            "VirtualProtectEx",
            "CreateRemoteThread",
            "NtWriteVirtualMemory",
            "NtAllocateVirtualMemory",
            "Process32First",
            "Process32Next",
            "ptrace",
            "process_vm_writev",
        ],
    ),
    (
        "process-execution",
        &[
            "CreateProcessA",
            "CreateProcessW",
            "CreateProcessAsUserA",
            "CreateProcessAsUserW",
            "ShellExecuteA",
            "ShellExecuteW",
            "WinExec",
            "execve",
            "execv",
            "posix_spawn",
            "system",
        ],
    ),
    (
        "network-io",
        &[
            "socket",
            "connect",
            "bind",
            "listen",
            "accept",
            "send",
            "recv",
            "sendto",
            "recvfrom",
            "InternetOpenA",
            "InternetOpenW",
            "InternetConnectA",
            "InternetConnectW",
            "WinHttpOpen",
            "WinHttpConnect",
            "curl_easy_perform",
        ],
    ),
    (
        "dynamic-loading",
        &[
            "LoadLibraryA",
            "LoadLibraryW",
            "GetProcAddress",
            "LdrLoadDll",
            "LdrGetProcedureAddress",
            "dlopen",
            "dlsym",
        ],
    ),
    (
        "persistence-and-service-control",
        &[
            "RegCreateKeyExA",
            "RegCreateKeyExW",
            "RegSetValueExA",
            "RegSetValueExW",
            "CreateServiceA",
            "CreateServiceW",
            "StartServiceA",
            "StartServiceW",
        ],
    ),
    (
        "filesystem-modification",
        &[
            "CreateFileA",
            "CreateFileW",
            "WriteFile",
            "DeleteFileA",
            "DeleteFileW",
            "MoveFileA",
            "MoveFileW",
            "fopen",
            "open",
            "unlink",
            "rename",
            "chmod",
        ],
    ),
    (
        "cryptography",
        &[
            "BCryptEncrypt",
            "BCryptDecrypt",
            "CryptEncrypt",
            "CryptDecrypt",
            "EVP_EncryptInit_ex",
            "EVP_DecryptInit_ex",
            "AES_encrypt",
            "AES_decrypt",
        ],
    ),
];

pub fn run(path: &Path, json: bool) -> Result<(), Box<dyn Error>> {
    let reports = formats::inspect(path)?;
    let analysis = analyze_reports(&reports);

    if json {
        let findings = analysis.findings.iter().map(|(category, evidence)| {
            JsonValue::object([
                ("category", JsonValue::string(*category)),
                (
                    "evidence",
                    JsonValue::array(evidence.iter().cloned().map(JsonValue::string)),
                ),
            ])
        });
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("surface")),
                ("file", JsonValue::string(path.display().to_string())),
                (
                    "recognized_formats",
                    JsonValue::array(
                        analysis
                            .formats
                            .iter()
                            .copied()
                            .map(JsonValue::string)
                    ),
                ),
                (
                    "imported_symbol_count",
                    JsonValue::U64(analysis.imported_symbols.len() as u64),
                ),
                (
                    "imported_symbols",
                    JsonValue::array(
                        analysis
                            .imported_symbols
                            .iter()
                            .cloned()
                            .map(JsonValue::string)
                    ),
                ),
                (
                    "permission_regions_available",
                    JsonValue::Bool(analysis.permission_regions_available),
                ),
                ("findings", JsonValue::array(findings)),
                (
                    "interpretation",
                    JsonValue::string(
                        "Static import and memory-permission indicators only; not proof of runtime behavior or maliciousness.",
                    ),
                ),
                ("performed_execution", JsonValue::Bool(false)),
                ("network_activity", JsonValue::Bool(false)),
            ])
            .to_json()
        );
        return Ok(());
    }

    println!("HexForge - Static Attack Surface");
    println!("File: {}", path.display());
    if analysis.formats.is_empty() {
        println!("No supported executable structure was recognized.");
        return Ok(());
    }
    println!(
        "Recognized formats: {}",
        analysis
            .formats
            .iter()
            .copied()
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!(
        "Imported symbols inspected: {}",
        analysis.imported_symbols.len()
    );
    println!(
        "Permission metadata available: {}",
        analysis.permission_regions_available
    );
    if analysis.findings.is_empty() {
        println!("No indicators from the built-in capability categories were found.");
    } else {
        for (category, evidence) in &analysis.findings {
            println!("\n{category}:");
            for item in evidence {
                println!("  {item}");
            }
        }
    }
    println!(
        "\nStatic indicators only. HexForge did not execute the sample or make network connections."
    );
    println!("An import indicates a linked capability, not proof that the code uses it.");
    Ok(())
}

fn analyze_reports(reports: &[StructureReport]) -> SurfaceAnalysis {
    let mut analysis = SurfaceAnalysis::default();
    for report in reports {
        if matches!(
            report.format,
            "PE" | "ELF" | "Mach-O 32-bit" | "Mach-O 64-bit"
        ) {
            analysis.formats.insert(report.format);
        }
        for (field, value) in &report.fields {
            let field_name = field.to_ascii_lowercase();
            if matches!(
                field_name.as_str(),
                "imports" | "dynamic imports" | "symbol imports"
            ) {
                for symbol in imported_symbols(value) {
                    analysis.imported_symbols.insert(symbol.clone());
                    let normalized = normalize_symbol(&symbol);
                    for (category, candidates) in CAPABILITY_RULES {
                        if candidates
                            .iter()
                            .any(|candidate| normalized == candidate.to_ascii_lowercase())
                        {
                            analysis
                                .findings
                                .entry(*category)
                                .or_default()
                                .insert(format!("{} import: {symbol}", report.format));
                        }
                    }
                }
            }
        }
        collect_writable_executable_regions(report, &mut analysis);
    }
    analysis
}

fn imported_symbols(value: &str) -> BTreeSet<String> {
    let mut symbols = BTreeSet::new();
    for token in
        value.split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
    {
        let normalized = normalize_symbol(token);
        if normalized.len() > 2
            && normalized
                .chars()
                .any(|character| character.is_ascii_alphabetic())
            && !normalized
                .chars()
                .any(|character| character.is_ascii_digit())
            && !matches!(
                normalized.as_str(),
                "dll"
                    | "dylib"
                    | "imports"
                    | "import"
                    | "ordinal"
                    | "hint"
                    | "library"
                    | "libraries"
            )
        {
            symbols.insert(token.trim_matches('_').to_string());
        }
    }
    symbols
}

fn normalize_symbol(symbol: &str) -> String {
    let mut value = symbol.trim_matches('_');
    value = value.strip_prefix("imp_").unwrap_or(value);
    value.to_ascii_lowercase()
}

fn collect_writable_executable_regions(report: &StructureReport, analysis: &mut SurfaceAnalysis) {
    let format = report.format;
    let (field_name, write_mask, execute_mask, permission_name) = match format {
        "PE" => (
            "sections",
            0x8000_0000,
            0x2000_0000,
            "section characteristics",
        ),
        "ELF" => ("segments", 0x2, 0x1, "program-header flags"),
        "Mach-O 32-bit" | "Mach-O 64-bit" => (
            "segments and sections",
            0x2,
            0x4,
            "initial segment protection",
        ),
        _ => return,
    };
    let Some((_, value)) = report.fields.iter().find(|(name, _)| *name == field_name) else {
        return;
    };
    analysis.permission_regions_available = true;
    for line in value.lines() {
        let permission_value = if format.starts_with("Mach-O") {
            parse_hex_marker(line, "initprot")
        } else {
            parse_hex_marker(line, "flags")
        };
        let Some(flags) = permission_value else {
            continue;
        };
        if flags & write_mask != 0 && flags & execute_mask != 0 {
            analysis
                .findings
                .entry("writable-executable-memory")
                .or_default()
                .insert(format!("{} {permission_name}: {}", format, line.trim()));
        }
    }
}

fn parse_hex_marker(value: &str, marker: &str) -> Option<u64> {
    let (_, tail) = value.split_once(marker)?;
    let token = tail
        .trim_start()
        .chars()
        .take_while(|character| character.is_ascii_hexdigit() || matches!(*character, 'x' | 'X'))
        .collect::<String>();
    let digits = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))?;
    u64::from_str_radix(digits, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::analyze_reports;
    use crate::formats::StructureReport;

    #[test]
    fn reports_imported_capabilities_and_writable_executable_regions() {
        let report = StructureReport {
            format: "PE",
            fields: vec![
                (
                    "imports",
                    "KERNEL32.dll: 3 imports [CreateRemoteThread, WriteProcessMemory, CreateFileW]"
                        .to_string(),
                ),
                (
                    "sections",
                    ".text: RVA 0x1000 | virtual 4096 | file 0x200 + 512 | flags 0xE0000020"
                        .to_string(),
                ),
            ],
        };
        let analysis = analyze_reports(&[report]);
        assert_eq!(analysis.imported_symbols.len(), 3);
        assert!(analysis
            .findings
            .contains_key("process-memory-manipulation"));
        assert!(analysis.findings.contains_key("filesystem-modification"));
        assert!(analysis.findings.contains_key("writable-executable-memory"));
    }

    #[test]
    fn reports_dynamic_library_import_categories_without_malware_verdicts() {
        let report = StructureReport {
            format: "ELF",
            fields: vec![
                (
                    "dynamic imports",
                    "socket, connect, dlopen, EVP_EncryptInit_ex".to_string(),
                ),
                ("segments", "0: LOAD | flags 0x7 | VA 0x1000".to_string()),
            ],
        };
        let analysis = analyze_reports(&[report]);
        assert!(analysis.findings.contains_key("network-io"));
        assert!(analysis.findings.contains_key("dynamic-loading"));
        assert!(analysis.findings.contains_key("cryptography"));
        assert!(analysis.findings.contains_key("writable-executable-memory"));
    }

    #[test]
    fn ignores_unsupported_formats_and_unrecognized_symbols() {
        let report = StructureReport {
            format: "ZIP",
            fields: vec![("entries", "socket connect".to_string())],
        };
        let analysis = analyze_reports(&[report]);
        assert!(analysis.formats.is_empty());
        assert!(analysis.findings.is_empty());
    }
}
