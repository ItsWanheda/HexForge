//! D7 cross-layer validation for static-analysis results.
//!
//! Validation checks consistency between decoded instructions, recovered functions,
//! data-flow facts, xrefs, and D6 confidence output. It does not repair or guess
//! analysis results. Findings are deterministic and retain the addresses involved.

use super::confidence::AnalysisConfidenceReport;
use super::dataflow::DataFlowReport;
use super::model::{AnalysisReport, FlowKind, XrefKind};
use super::xref::CrossReferenceReport;
use crate::output::JsonValue;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValidationSeverity {
    Error,
    Warning,
    Info,
}

impl ValidationSeverity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ValidationFinding {
    pub code: String,
    pub severity: ValidationSeverity,
    pub address: Option<u64>,
    pub related_address: Option<u64>,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct ValidationSummary {
    pub checked_functions: usize,
    pub checked_instructions: usize,
    pub checked_dataflow_functions: usize,
    pub checked_xrefs: usize,
    pub checked_confidence_functions: usize,
    pub checked_confidence_references: usize,
    pub errors: usize,
    pub warnings: usize,
    pub truncated: bool,
}

#[derive(Clone, Debug)]
pub struct AnalysisValidationReport {
    pub methodology_version: &'static str,
    pub summary: ValidationSummary,
    pub findings: Vec<ValidationFinding>,
}

impl AnalysisValidationReport {
    pub fn is_consistent(&self) -> bool {
        self.summary.errors == 0
    }

    pub fn json(&self) -> JsonValue {
        JsonValue::object([
            ("schema_version", JsonValue::U64(1)),
            ("methodology_version", JsonValue::string(self.methodology_version)),
            ("is_consistent", JsonValue::Bool(self.is_consistent())),
            ("summary", JsonValue::object([
                ("checked_functions", JsonValue::U64(self.summary.checked_functions as u64)),
                ("checked_instructions", JsonValue::U64(self.summary.checked_instructions as u64)),
                ("checked_dataflow_functions", JsonValue::U64(self.summary.checked_dataflow_functions as u64)),
                ("checked_xrefs", JsonValue::U64(self.summary.checked_xrefs as u64)),
                ("checked_confidence_functions", JsonValue::U64(self.summary.checked_confidence_functions as u64)),
                ("checked_confidence_references", JsonValue::U64(self.summary.checked_confidence_references as u64)),
                ("errors", JsonValue::U64(self.summary.errors as u64)),
                ("warnings", JsonValue::U64(self.summary.warnings as u64)),
                ("truncated", JsonValue::Bool(self.summary.truncated)),
            ])),
            ("findings", JsonValue::array(self.findings.iter().map(|finding| JsonValue::object([
                ("code", JsonValue::string(finding.code.clone())),
                ("severity", JsonValue::string(finding.severity.label())),
                ("address", finding.address.map(JsonValue::U64).unwrap_or(JsonValue::Null)),
                ("related_address", finding.related_address.map(JsonValue::U64).unwrap_or(JsonValue::Null)),
                ("detail", JsonValue::string(finding.detail.clone())),
            ])))),
        ])
    }

    pub fn text_summary(&self) -> String {
        format!(
            "Cross-layer validation: {} functions, {} instructions, {} data-flow functions, {} xrefs, {} confidence functions and {} confidence references checked; {} errors, {} warnings{}.",
            self.summary.checked_functions,
            self.summary.checked_instructions,
            self.summary.checked_dataflow_functions,
            self.summary.checked_xrefs,
            self.summary.checked_confidence_functions,
            self.summary.checked_confidence_references,
            self.summary.errors,
            self.summary.warnings,
            if self.summary.truncated { " | partial" } else { "" },
        )
    }
}

/// Validate invariants across independently produced analysis layers.
/// All checks are observational: no target is inferred and no finding is rewritten.
pub fn validate(
    report: &AnalysisReport,
    data_flow: &DataFlowReport,
    xrefs: &CrossReferenceReport,
    confidence: &AnalysisConfidenceReport,
) -> AnalysisValidationReport {
    let mut findings = Vec::new();
    let mut instruction_by_address = BTreeMap::new();
    let mut function_addresses = BTreeSet::new();
    let mut instruction_owners: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    let mut instruction_count = 0usize;

    for function in &report.functions {
        function_addresses.insert(function.address);
        for instruction in function.blocks.iter().flat_map(|block| &block.instructions) {
            instruction_count += 1;
            instruction_by_address.entry(instruction.address).or_insert(instruction);
            instruction_owners.entry(instruction.address).or_default().insert(function.address);
            if instruction.size == 0 || instruction.bytes.len() != usize::from(instruction.size) {
                findings.push(ValidationFinding {
                    code: "instruction_extent_mismatch".into(),
                    severity: ValidationSeverity::Error,
                    address: Some(instruction.address),
                    related_address: Some(function.address),
                    detail: format!("decoded size {} does not match {} stored bytes", instruction.size, instruction.bytes.len()),
                });
            }
        }
    }

    for edge in &xrefs.edges {
        let instruction = instruction_by_address.get(&edge.from);
        if instruction.is_none() {
            findings.push(ValidationFinding {
                code: "xref_source_instruction_missing".into(),
                severity: ValidationSeverity::Error,
                address: Some(edge.from),
                related_address: Some(edge.to),
                detail: "xref source does not map to a decoded instruction".into(),
            });
            continue;
        }
        let instruction = instruction.expect("checked above");
        let flow_matches = match edge.kind {
            XrefKind::Call | XrefKind::Import => instruction.flow == FlowKind::Call,
            XrefKind::TailCall | XrefKind::Branch => matches!(instruction.flow, FlowKind::Jump | FlowKind::ConditionalJump),
            XrefKind::Data => instruction.flow != FlowKind::Invalid,
        };
        if !flow_matches {
            findings.push(ValidationFinding {
                code: "xref_instruction_flow_conflict".into(),
                severity: ValidationSeverity::Error,
                address: Some(edge.from),
                related_address: Some(edge.to),
                detail: format!("{} xref conflicts with decoded {} flow", edge.kind.label(), instruction.flow.label()),
            });
        }
        if let Some(target_function) = edge.target_function {
            if target_function != edge.to || !function_addresses.contains(&target_function) {
                findings.push(ValidationFinding {
                    code: "xref_target_function_mismatch".into(),
                    severity: ValidationSeverity::Error,
                    address: Some(edge.from),
                    related_address: Some(target_function),
                    detail: "xref target_function must equal the destination and a recovered function entry".into(),
                });
            }
        }
        if instruction_owners.get(&edge.from).is_some_and(|owners| owners.len() > 1) {
            findings.push(ValidationFinding {
                code: "xref_source_has_ambiguous_ownership".into(),
                severity: ValidationSeverity::Warning,
                address: Some(edge.from),
                related_address: Some(edge.to),
                detail: "xref source instruction belongs to multiple recovered functions".into(),
            });
        }
    }

    for function in &data_flow.functions {
        if !function_addresses.contains(&function.function_address) {
            findings.push(ValidationFinding {
                code: "dataflow_function_missing".into(),
                severity: ValidationSeverity::Error,
                address: Some(function.function_address),
                related_address: None,
                detail: "data-flow result references a function absent from the analysis report".into(),
            });
        }
        for fact in &function.constant_values {
            if !instruction_by_address.contains_key(&fact.instruction_address) {
                findings.push(ValidationFinding {
                    code: "constant_fact_site_missing".into(),
                    severity: ValidationSeverity::Error,
                    address: Some(fact.instruction_address),
                    related_address: Some(function.function_address),
                    detail: "constant fact has no corresponding decoded instruction".into(),
                });
            }
        }
        for access in &function.memory_accesses {
            if !instruction_by_address.contains_key(&access.instruction_address) {
                findings.push(ValidationFinding {
                    code: "memory_fact_site_missing".into(),
                    severity: ValidationSeverity::Error,
                    address: Some(access.instruction_address),
                    related_address: Some(function.function_address),
                    detail: "memory access fact has no corresponding decoded instruction".into(),
                });
            }
        }
    }

    let confidence_functions: BTreeSet<u64> = confidence.function_findings.iter().map(|finding| finding.address).collect();
    for address in &function_addresses {
        if !confidence_functions.contains(address) {
            findings.push(ValidationFinding {
                code: "function_confidence_missing".into(),
                severity: ValidationSeverity::Warning,
                address: Some(*address),
                related_address: None,
                detail: "recovered function has no D6 confidence finding".into(),
            });
        }
    }
    for finding in &confidence.function_findings {
        if !function_addresses.contains(&finding.address) {
            findings.push(ValidationFinding {
                code: "confidence_function_missing".into(),
                severity: ValidationSeverity::Error,
                address: Some(finding.address),
                related_address: None,
                detail: "D6 confidence finding references an absent function".into(),
            });
        }
    }

    let xref_keys: BTreeSet<(u64, u64, XrefKind)> = xrefs.edges.iter().map(|edge| (edge.from, edge.to, edge.kind)).collect();
    for finding in &confidence.reference_findings {
        if finding.resolved {
            if let (Some(to), Some(kind)) = (finding.to, finding.kind) {
                if !xref_keys.contains(&(finding.from, to, kind)) {
                    findings.push(ValidationFinding {
                        code: "confidence_reference_missing_xref".into(),
                        severity: ValidationSeverity::Error,
                        address: Some(finding.from),
                        related_address: Some(to),
                        detail: "resolved D6 reference has no matching xref edge".into(),
                    });
                }
            } else {
                findings.push(ValidationFinding {
                    code: "resolved_confidence_reference_incomplete".into(),
                    severity: ValidationSeverity::Error,
                    address: Some(finding.from),
                    related_address: finding.to,
                    detail: "resolved D6 reference is missing its destination or reference kind".into(),
                });
            }
        } else if finding.score.is_some() {
            findings.push(ValidationFinding {
                code: "unresolved_reference_has_numeric_score".into(),
                severity: ValidationSeverity::Error,
                address: Some(finding.from),
                related_address: finding.to,
                detail: "unresolved reference must not receive a numeric confidence score".into(),
            });
        }
    }

    let errors = findings.iter().filter(|finding| finding.severity == ValidationSeverity::Error).count();
    let warnings = findings.iter().filter(|finding| finding.severity == ValidationSeverity::Warning).count();
    AnalysisValidationReport {
        methodology_version: "d7-cross-layer-v1",
        summary: ValidationSummary {
            checked_functions: report.functions.len(),
            checked_instructions: instruction_count,
            checked_dataflow_functions: data_flow.functions.len(),
            checked_xrefs: xrefs.edges.len(),
            checked_confidence_functions: confidence.function_findings.len(),
            checked_confidence_references: confidence.reference_findings.len(),
            errors,
            warnings,
            truncated: report.limits_reached || data_flow.truncated || xrefs.truncated,
        },
        findings,
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::model::{DisasmArchitecture, Endianness};

    fn empty_report() -> AnalysisReport {
        AnalysisReport {
            path: "d7-empty-fixture".into(),
            format: "raw".into(),
            architecture: DisasmArchitecture::X86_64,
            endianness: Endianness::Little,
            entrypoint: None,
            functions: Vec::new(),
            cross_references: Vec::new(),
            diagnostics: Vec::new(),
            limits_reached: false,
        }
    }

    #[test]
    fn empty_analysis_layers_validate_without_false_findings() {
        let report = empty_report();
        let data_flow = super::super::dataflow::analyze(&report);
        let xrefs = super::super::xref::analyze(&report, &data_flow);
        let confidence = super::super::confidence::analyze(&report, &data_flow, &xrefs);
        let validation = validate(&report, &data_flow, &xrefs, &confidence);

        assert!(validation.is_consistent());
        assert_eq!(validation.summary.checked_functions, 0);
        assert_eq!(validation.summary.checked_xrefs, 0);
        assert_eq!(validation.summary.errors, 0);
        assert!(validation.findings.is_empty());
    }

    #[test]
    fn validation_json_exposes_versioned_consistency_and_counts() {
        let report = empty_report();
        let data_flow = super::super::dataflow::analyze(&report);
        let xrefs = super::super::xref::analyze(&report, &data_flow);
        let confidence = super::super::confidence::analyze(&report, &data_flow, &xrefs);
        let validation = validate(&report, &data_flow, &xrefs, &confidence);
        let json = validation.json().to_string();

        assert!(json.contains("d7-cross-layer-v1"));
        assert!(json.contains("\\\"is_consistent\\\":true"));
        assert!(json.contains("\\\"checked_xrefs\\\":0"));
    }

    #[test]
    fn validation_report_marks_resource_limited_analysis_as_partial() {
        let mut report = empty_report();
        report.limits_reached = true;
        let data_flow = super::super::dataflow::analyze(&report);
        let xrefs = super::super::xref::analyze(&report, &data_flow);
        let confidence = super::super::confidence::analyze(&report, &data_flow, &xrefs);
        let validation = validate(&report, &data_flow, &xrefs, &confidence);

        assert!(validation.summary.truncated);
        assert!(validation.is_consistent());
    }
}
