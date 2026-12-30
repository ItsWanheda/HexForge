//! Evidence-based confidence analysis for recovered functions and references.
//!
//! Scores are deterministic evidence-strength indices, not probabilities. Each
//! contribution names its evidence source, its polarity, and the points actually
//! applied after a per-category cap. Correlated observations share caps so a
//! repeated copy of the same signal cannot inflate confidence without bound.

use super::dataflow::DataFlowReport;
use super::model::{AnalysisReport, FlowKind, Function, Instruction, XrefKind};
use super::xref::{CrossReferenceReport, ReferenceEdge, ReferenceNodeKind};
use crate::output::JsonValue;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ConfidenceLevel {
    High,
    Medium,
    Low,
    Unknown,
}

impl ConfidenceLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_score(score: u8, has_evidence: bool) -> Self {
        if !has_evidence {
            Self::Unknown
        } else {
            match score {
                80..=100 => Self::High,
                50..=79 => Self::Medium,
                _ => Self::Low,
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidencePolarity {
    Supporting,
    Contradicting,
    Limiting,
}

impl EvidencePolarity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Supporting => "supporting",
            Self::Contradicting => "contradicting",
            Self::Limiting => "limiting",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ConfidenceEvidence {
    pub code: String,
    pub polarity: EvidencePolarity,
    /// Requested weight before category/correlation caps.
    pub requested_points: i16,
    /// Points actually applied after category/correlation caps.
    pub points: i16,
    /// True when the cap reduced the requested contribution.
    pub cap_limited: bool,
    pub observations: usize,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct FunctionConfidence {
    pub address: u64,
    pub name: String,
    pub discovery_source: String,
    pub score: u8,
    pub level: ConfidenceLevel,
    pub observed_instruction_count: usize,
    pub invalid_instruction_count: usize,
    /// All unique call/tail-call sites that point at this function entry.
    pub incoming_call_site_count: usize,
    /// Unique sites whose source function origin and decoded instruction were corroborated.
    pub corroborating_call_site_count: usize,
    /// All distinct recovered functions containing an incoming site.
    pub observed_caller_count: usize,
    /// Distinct symbol/entry/user-anchored caller functions with a valid decoded site.
    pub independent_caller_count: usize,
    pub declared_extent_consistent: Option<bool>,
    pub evidence: Vec<ConfidenceEvidence>,
}

#[derive(Clone, Debug)]
pub struct ReferenceConfidence {
    pub from: u64,
    pub to: Option<u64>,
    pub kind: Option<XrefKind>,
    pub source_functions: Vec<u64>,
    pub target_kind: Option<ReferenceNodeKind>,
    pub score: Option<u8>,
    pub level: ConfidenceLevel,
    pub resolved: bool,
    pub evidence: Vec<ConfidenceEvidence>,
}

#[derive(Clone, Debug, Default)]
pub struct ConfidenceSummary {
    pub function_count: usize,
    pub function_high: usize,
    pub function_medium: usize,
    pub function_low: usize,
    pub function_unknown: usize,
    /// Total reference findings, including unresolved/unknown targets.
    pub reference_count: usize,
    pub resolved_reference_count: usize,
    pub reference_high: usize,
    pub reference_medium: usize,
    pub reference_low: usize,
    pub reference_unknown: usize,
    pub unresolved_control_flow_count: usize,
    pub unresolved_memory_reference_count: usize,
    pub mean_function_score: Option<u8>,
    pub mean_reference_score: Option<u8>,
    pub observed_instruction_count: usize,
    pub invalid_instruction_count: usize,
    pub truncated: bool,
}

#[derive(Clone, Debug)]
pub struct AnalysisConfidenceReport {
    pub methodology_version: String,
    pub score_semantics: String,
    pub function_findings: Vec<FunctionConfidence>,
    pub reference_findings: Vec<ReferenceConfidence>,
    pub summary: ConfidenceSummary,
}

impl AnalysisConfidenceReport {
    pub fn json(&self) -> JsonValue {
        JsonValue::object([
            ("methodology_version", JsonValue::string(self.methodology_version.clone())),
            ("score_semantics", JsonValue::string(self.score_semantics.clone())),
            ("summary", summary_json(&self.summary)),
            (
                "functions",
                JsonValue::array(self.function_findings.iter().map(function_confidence_json)),
            ),
            (
                "references",
                JsonValue::array(self.reference_findings.iter().map(reference_confidence_json)),
            ),
        ])
    }

    pub fn text_summary(&self) -> String {
        format!(
            "Evidence confidence: {} functions ({} high / {} medium / {} low / {} unknown), {} reference findings ({} resolved; {} high / {} medium / {} low / {} unknown), {} unresolved control-flow targets, {} unresolved memory references{}.\n",
            self.summary.function_count,
            self.summary.function_high,
            self.summary.function_medium,
            self.summary.function_low,
            self.summary.function_unknown,
            self.summary.reference_count,
            self.summary.resolved_reference_count,
            self.summary.reference_high,
            self.summary.reference_medium,
            self.summary.reference_low,
            self.summary.reference_unknown,
            self.summary.unresolved_control_flow_count,
            self.summary.unresolved_memory_reference_count,
            if self.summary.truncated { " | evidence coverage partial" } else { "" }
        )
    }

    /// Render a bounded, fully explainable text view of function and reference findings.
    /// The limit is applied separately to functions and references; JSON remains complete.
    pub fn text_details(&self, max_findings_per_kind: usize) -> String {
        let mut output = format!(
            "D6 detailed evidence ({}):\n",
            self.methodology_version
        );
        let function_limit = max_findings_per_kind.min(self.function_findings.len());
        output.push_str(&format!(
            "Function findings: showing {} of {}\n",
            function_limit,
            self.function_findings.len()
        ));
        for finding in self.function_findings.iter().take(function_limit) {
            output.push_str(&format!(
                "  Function {} (0x{:X}): {}/100 ({})\n",
                finding.name,
                finding.address,
                finding.score,
                finding.level.label()
            ));
            for evidence in &finding.evidence {
                append_evidence_text(&mut output, evidence);
            }
        }

        let reference_limit = max_findings_per_kind.min(self.reference_findings.len());
        output.push_str(&format!(
            "Reference findings: showing {} of {}\n",
            reference_limit,
            self.reference_findings.len()
        ));
        for finding in self.reference_findings.iter().take(reference_limit) {
            let destination = finding
                .to
                .map(|address| format!("0x{address:X}"))
                .unwrap_or_else(|| "unresolved".to_string());
            let kind = finding
                .kind
                .map(|kind| kind.label())
                .unwrap_or("unknown");
            let score = finding
                .score
                .map(|score| format!("{score}/100 ({})", finding.level.label()))
                .unwrap_or_else(|| "unknown".to_string());
            output.push_str(&format!(
                "  Reference 0x{:X} -> {} [{}]: {}\n",
                finding.from,
                destination,
                kind,
                score
            ));
            for evidence in &finding.evidence {
                append_evidence_text(&mut output, evidence);
            }
        }

        let omitted_functions = self.function_findings.len().saturating_sub(function_limit);
        let omitted_references = self.reference_findings.len().saturating_sub(reference_limit);
        if omitted_functions > 0 || omitted_references > 0 {
            output.push_str(&format!(
                "  Detailed text truncated: {} function finding(s), {} reference finding(s) omitted; complete evidence is available in JSON.\n",
                omitted_functions,
                omitted_references
            ));
        }
        output
    }

    pub fn function(&self, address: u64) -> Option<&FunctionConfidence> {
        self.function_findings.iter().find(|finding| finding.address == address)
    }

    pub fn reference(&self, from: u64, to: u64, kind: XrefKind) -> Option<&ReferenceConfidence> {
        self.reference_findings
            .iter()
            .find(|finding| finding.from == from && finding.to == Some(to) && finding.kind == Some(kind))
    }
}

/// Compute confidence from the decoded result, source metadata, CFG shape,
/// symbol/call corroboration, and cross-reference provenance.
pub fn analyze(
    report: &AnalysisReport,
    data_flow: &DataFlowReport,
    xrefs: &CrossReferenceReport,
) -> AnalysisConfidenceReport {
    let mut instruction_owners = BTreeMap::<u64, BTreeSet<u64>>::new();
    let mut instruction_map = BTreeMap::<u64, &Instruction>::new();
    for function in &report.functions {
        for block in &function.blocks {
            for instruction in &block.instructions {
                instruction_owners
                    .entry(instruction.address)
                    .or_default()
                    .insert(function.address);
                instruction_map.entry(instruction.address).or_insert(instruction);
            }
        }
    }

    let function_map = report
        .functions
        .iter()
        .map(|function| (function.address, function))
        .collect::<BTreeMap<_, _>>();

    // Build interprocedural indexes once. Avoid rescanning every xref for every
    // function, or every source function's blocks for each incoming call site.
    let mut incoming_calls = BTreeMap::<u64, Vec<&ReferenceEdge>>::new();
    for edge in &xrefs.edges {
        if matches!(edge.kind, XrefKind::Call | XrefKind::TailCall) {
            if let Some(target_function) = edge.target_function {
                incoming_calls.entry(target_function).or_default().push(edge);
            }
        }
    }
    let mut memory_fact_counts = BTreeMap::<(u64, u64), usize>::new();
    for function in &data_flow.functions {
        for access in &function.memory_accesses {
            if let Some(target) = access.target {
                *memory_fact_counts
                    .entry((access.instruction_address, target))
                    .or_default() += 1;
            }
        }
    }

    let mut function_findings = report
        .functions
        .iter()
        .map(|function| {
            score_function(
                report,
                function,
                &incoming_calls,
                &instruction_map,
                &instruction_owners,
                &function_map,
                report.entrypoint,
                xrefs.truncated,
                data_flow.truncated,
            )
        })
        .collect::<Vec<_>>();
    function_findings.sort_by_key(|finding| finding.address);

    let mut reference_findings = xrefs
        .edges
        .iter()
        .map(|edge| {
            score_reference(
                edge,
                &instruction_map,
                &function_map,
                report.entrypoint,
                &memory_fact_counts,
                data_flow.truncated,
            )
        })
        .collect::<Vec<_>>();

    // A targetless indirect call/branch is not assigned a fabricated target or
    // a numeric resolved-reference score. It remains a first-class unknown.
    for unresolved in &xrefs.unresolved_control_flow {
        let detail = format!(
            "{} at 0x{:X} has no resolved destination; target confidence is unknown",
            unresolved.mnemonic, unresolved.instruction_address
        );
        reference_findings.push(ReferenceConfidence {
            from: unresolved.instruction_address,
            to: None,
            kind: match unresolved.flow {
                FlowKind::Call => Some(XrefKind::Call),
                FlowKind::Jump | FlowKind::ConditionalJump => Some(XrefKind::Branch),
                FlowKind::Normal | FlowKind::Return | FlowKind::Trap | FlowKind::Invalid => None,
            },
            source_functions: unresolved.function_addresses.clone(),
            target_kind: None,
            score: None,
            level: ConfidenceLevel::Unknown,
            resolved: false,
            evidence: vec![ConfidenceEvidence {
                code: "unresolved_control_flow_target".to_string(),
                polarity: EvidencePolarity::Limiting,
                requested_points: 0,
                points: 0,
                cap_limited: false,
                observations: 1,
                detail,
            }],
        });
    }
    for unresolved in &xrefs.unresolved_memory_references {
        reference_findings.push(ReferenceConfidence {
            from: unresolved.instruction_address,
            to: None,
            kind: Some(XrefKind::Data),
            source_functions: vec![unresolved.function_address],
            target_kind: None,
            score: None,
            level: ConfidenceLevel::Unknown,
            resolved: false,
            evidence: vec![ConfidenceEvidence {
                code: "unresolved_memory_target".to_string(),
                polarity: EvidencePolarity::Limiting,
                requested_points: 0,
                points: 0,
                cap_limited: false,
                observations: 1,
                detail: format!(
                    "{} memory access in '{}' has no resolved absolute target ({})",
                    unresolved.operation, unresolved.region, unresolved.evidence
                ),
            }],
        });
    }
    reference_findings.sort_by_key(|finding| (finding.from, finding.to, finding.kind));

    let mut summary = ConfidenceSummary {
        function_count: function_findings.len(),
        reference_count: reference_findings.len(),
        resolved_reference_count: reference_findings.iter().filter(|finding| finding.resolved).count(),
        unresolved_control_flow_count: xrefs.unresolved_control_flow.len(),
        unresolved_memory_reference_count: xrefs.unresolved_memory_references.len(),
        observed_instruction_count: report.instruction_count(),
        invalid_instruction_count: report
            .functions
            .iter()
            .flat_map(|function| function.blocks.iter())
            .flat_map(|block| block.instructions.iter())
            .filter(|instruction| {
                instruction.flow == FlowKind::Invalid
                    || instruction.size == 0
                    || instruction.bytes.len() != usize::from(instruction.size)
            })
            .count(),
        truncated: report.limits_reached || data_flow.truncated || xrefs.truncated,
        ..ConfidenceSummary::default()
    };

    let mut function_score_total = 0_u64;
    for finding in &function_findings {
        function_score_total += u64::from(finding.score);
        match finding.level {
            ConfidenceLevel::High => summary.function_high += 1,
            ConfidenceLevel::Medium => summary.function_medium += 1,
            ConfidenceLevel::Low => summary.function_low += 1,
            ConfidenceLevel::Unknown => summary.function_unknown += 1,
        }
    }
    if !function_findings.is_empty() {
        summary.mean_function_score =
            Some((function_score_total / function_findings.len() as u64) as u8);
    }

    let mut reference_score_total = 0_u64;
    let mut scored_reference_count = 0_usize;
    for finding in &reference_findings {
        if finding.resolved {
            if let Some(score) = finding.score {
                reference_score_total += u64::from(score);
                scored_reference_count += 1;
            }
        }
        match finding.level {
            ConfidenceLevel::High => summary.reference_high += 1,
            ConfidenceLevel::Medium => summary.reference_medium += 1,
            ConfidenceLevel::Low => summary.reference_low += 1,
            ConfidenceLevel::Unknown => summary.reference_unknown += 1,
        }
    }
    if scored_reference_count > 0 {
        summary.mean_reference_score =
            Some((reference_score_total / scored_reference_count as u64) as u8);
    }

    AnalysisConfidenceReport {
        methodology_version: "d6-evidence-v1".to_string(),
        score_semantics: "0-100 deterministic evidence-strength index; not a probability; unknown targets have no numeric score".to_string(),
        function_findings,
        reference_findings,
        summary,
    }
}

fn score_function(
    report: &AnalysisReport,
    function: &Function,
    incoming_calls: &BTreeMap<u64, Vec<&ReferenceEdge>>,
    instruction_map: &BTreeMap<u64, &Instruction>,
    instruction_owners: &BTreeMap<u64, BTreeSet<u64>>,
    function_map: &BTreeMap<u64, &Function>,
    entrypoint: Option<u64>,
    xrefs_truncated: bool,
    data_flow_truncated: bool,
) -> FunctionConfidence {
    let mut score = ScoreAccumulator::default();
    let incoming = incoming_calls
        .get(&function.address)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut decoded_call_sites = BTreeSet::new();
    let mut propagated_call_sites = BTreeSet::new();
    let mut observed_call_sites = BTreeSet::new();
    let mut corroborating_call_sites = BTreeSet::new();
    let mut callers = BTreeSet::new();
    let mut independent_callers = BTreeSet::new();
    let mut unanchored_callers = BTreeSet::new();
    for edge in incoming {
        callers.extend(edge.source_functions.iter().copied());
        observed_call_sites.insert(edge.from);

        // A call site only corroborates the target boundary when it belongs to
        // exactly one recovered caller with a non-heuristic origin and its own
        // decoded instruction agrees with the xref kind.
        if edge.source_functions.len() != 1 {
            continue;
        }
        let caller_address = edge.source_functions[0];
        let Some(caller) = function_map.get(&caller_address).copied() else {
            continue;
        };
        let source_is_anchored = match caller.source.as_str() {
            "entry-point" => entrypoint == Some(caller.address),
            "symbol" | "symbol-call" | "symbol-indirect-call" | "user-entry" => true,
            _ => false,
        };
        let source_instruction = instruction_map.get(&edge.from).copied();
        let source_is_owned_by_caller = instruction_owners
            .get(&edge.from)
            .is_some_and(|owners| owners.contains(&caller_address));
        let edge_has_decoded_target_evidence = matches!(
            edge.evidence.as_str(),
            "decoded_control_flow" | "constant_propagation"
        );
        let source_site_is_valid = source_is_owned_by_caller
            && edge_has_decoded_target_evidence
            && source_instruction.is_some_and(|instruction| {
                instruction.size > 0
                    && instruction.bytes.len() == usize::from(instruction.size)
                    && match edge.kind {
                        XrefKind::Call => instruction.flow == FlowKind::Call,
                        XrefKind::TailCall => {
                            matches!(instruction.flow, FlowKind::Jump | FlowKind::ConditionalJump)
                        }
                        _ => false,
                    }
                    && match edge.evidence.as_str() {
                        "decoded_control_flow" => instruction.target == Some(edge.to),
                        "constant_propagation" => true,
                        _ => false,
                    }
            });
        if source_is_anchored && source_site_is_valid {
            corroborating_call_sites.insert(edge.from);
            independent_callers.insert(caller_address);
            match edge.evidence.as_str() {
                "constant_propagation" => {
                    propagated_call_sites.insert(edge.from);
                }
                "decoded_control_flow" => {
                    decoded_call_sites.insert(edge.from);
                }
                _ => {}
            }
        } else if source_site_is_valid {
            // Heuristic, call-derived, and mismatched-entrypoint callers can
            // contain valid call instructions without independently anchoring
            // the caller function boundary.
            unanchored_callers.insert(caller_address);
        }
    }

    match function.source.as_str() {
        "entry-point" if report.entrypoint == Some(function.address) => score.add(
            "format_entry_point",
            "origin",
            EvidencePolarity::Supporting,
            38,
            38,
            1,
            "function begins at the executable format's declared entry point",
        ),
        "entry-point" => score.add(
            "entry_point_mismatch",
            "contradiction",
            EvidencePolarity::Contradicting,
            -18,
            18,
            1,
            "discovery source says entry point, but the report entry point does not match this address",
        ),
        "symbol" => score.add(
            "function_symbol",
            "origin",
            EvidencePolarity::Supporting,
            32,
            34,
            1,
            "function was seeded from a parsed function symbol",
        ),
        "symbol-call" | "symbol-indirect-call" => {
            score.add(
                "symbol_backed_function_seed",
                "origin",
                EvidencePolarity::Supporting,
                28,
                34,
                1,
                "function seed is backed by parsed function-symbol metadata",
            );
            score.add(
                "call_derived_symbol_seed",
                "call_corroboration",
                EvidencePolarity::Supporting,
                4,
                18,
                1,
                "the symbol-backed function was also reached through a decoded call reference",
            );
        }
        "user-entry" => score.add(
            "explicit_user_entry",
            "origin",
            EvidencePolarity::Supporting,
            20,
            24,
            1,
            "function starts at an explicitly supplied user entry address; this is user evidence, not format validation",
        ),
        "direct-call" | "mips-r6-conditional-compact-call" => score.add(
            "decoded_call_seed",
            "call_corroboration",
            EvidencePolarity::Supporting,
            6,
            18,
            1,
            "function was seeded from a decoded direct call target; grouped with its call-site evidence to limit double counting",
        ),
        "indirect-register-call" | "cfg-constant-indirect-call" => score.add(
            "constant_resolved_call_seed",
            "call_corroboration",
            EvidencePolarity::Supporting,
            4,
            18,
            1,
            "function was seeded from a register/CFG constant-resolved indirect call; grouped with call-site evidence to limit double counting",
        ),
        "prologue-heuristic" => {
            score.add(
                "prologue_pattern_only",
                "origin",
                EvidencePolarity::Supporting,
                4,
                8,
                1,
                "architecture-specific prologue pattern and bounded sequential decode are heuristic boundary evidence",
            );
            score.add(
                "heuristic_without_independent_anchor",
                "heuristic_limit",
                EvidencePolarity::Limiting,
                -8,
                12,
                1,
                "prologue-only discovery has no symbol or declared entry-point guarantee",
            );
        }
        other => score.add(
            "unclassified_discovery_source",
            "source_limit",
            EvidencePolarity::Limiting,
            0,
            0,
            1,
            format!("discovery source '{other}' has no calibrated D6 origin weight"),
        ),
    }

    let is_call_derived_seed = matches!(
        function.source.as_str(),
        "direct-call"
            | "mips-r6-conditional-compact-call"
            | "indirect-register-call"
            | "cfg-constant-indirect-call"
            | "symbol-call"
            | "symbol-indirect-call"
    );
    if is_call_derived_seed && corroborating_call_sites.is_empty() {
        score.add(
            "call_seed_without_independent_site",
            "call_corroboration",
            EvidencePolarity::Limiting,
            -4,
            18,
            observed_call_sites.len(),
            "the function was seeded from a call, but no incoming site has an independently anchored caller and consistent decoded call instruction",
        );
    }

    if !decoded_call_sites.is_empty() || !propagated_call_sites.is_empty() {
        let direct_points = if decoded_call_sites.is_empty() {
            0
        } else {
            6 + decoded_call_sites.len().saturating_sub(1).min(4) as i16 * 2
        };
        let constant_points = if propagated_call_sites.is_empty() {
            0
        } else {
            4 + propagated_call_sites.len().saturating_sub(1).min(2) as i16 * 2
        };
        score.add(
            "incoming_call_site_corroboration",
            "call_corroboration",
            EvidencePolarity::Supporting,
            direct_points + constant_points,
            18,
            decoded_call_sites.union(&propagated_call_sites).count(),
            format!(
                "{} decoded direct and {} constant-resolved call sites reach this exact function entry",
                decoded_call_sites.len(),
                propagated_call_sites.len()
            ),
        );
    }
    if !independent_callers.is_empty() {
        score.add(
            "independent_callers",
            "caller_diversity",
            EvidencePolarity::Supporting,
            independent_callers.len().min(3) as i16 * 2,
            6,
            independent_callers.len(),
            format!(
                "{} distinct non-heuristic caller functions with valid decoded call sites reference this entry",
                independent_callers.len()
            ),
        );
    }
    if !unanchored_callers.is_empty() {
        score.add(
            "unanchored_incoming_callers",
            "caller_quality",
            EvidencePolarity::Limiting,
            -(2 * unanchored_callers.len().min(3) as i16),
            6,
            unanchored_callers.len(),
            format!(
                "{} distinct heuristic or call-derived caller functions have decoded sites here; they are observed but not counted as independent corroboration",
                unanchored_callers.len()
            ),
        );
    }

    let instructions = function
        .blocks
        .iter()
        .flat_map(|block| block.instructions.iter())
        .collect::<Vec<_>>();
    let instruction_count = instructions.len();
    let invalid_count = instructions
        .iter()
        .filter(|instruction| {
            instruction.flow == FlowKind::Invalid
                || instruction.size == 0
                || instruction.bytes.len() != usize::from(instruction.size)
        })
        .count();
    let mut unique_addresses = BTreeSet::new();
    let duplicate_addresses = instructions
        .iter()
        .filter(|instruction| !unique_addresses.insert(instruction.address))
        .count();

    if instruction_count == 0 {
        score.add(
            "no_decoded_instructions",
            "decode_integrity",
            EvidencePolarity::Contradicting,
            -18,
            24,
            1,
            "function candidate has no successfully decoded instructions",
        );
    } else if invalid_count == 0 {
        score.add(
            "validated_instruction_bytes",
            "decode_integrity",
            EvidencePolarity::Supporting,
            12,
            16,
            instruction_count,
            format!(
                "all {instruction_count} decoded instructions have nonzero sizes, matching byte lengths, and non-invalid flow classification"
            ),
        );
    } else {
        score.add(
            "invalid_or_inconsistent_instructions",
            "decode_integrity",
            EvidencePolarity::Contradicting,
            -(4 * invalid_count.min(4) as i16),
            16,
            invalid_count,
            format!(
                "{invalid_count} instructions are invalid, zero-sized, or have byte lengths inconsistent with their decoded size"
            ),
        );
    }

    if instruction_count >= 3 {
        score.add(
            "multi_instruction_sequence",
            "decode_depth",
            EvidencePolarity::Supporting,
            3,
            5,
            instruction_count,
            format!("{instruction_count} instructions form a decoded sequence, beyond a single candidate opcode"),
        );
    }
    if instruction_count >= 10 {
        score.add(
            "substantial_decoded_sequence",
            "decode_depth",
            EvidencePolarity::Supporting,
            2,
            5,
            instruction_count,
            format!("{instruction_count} instructions were decoded across this function"),
        );
    }

    if duplicate_addresses > 0 {
        score.add(
            "duplicate_instruction_addresses",
            "decode_anomaly",
            EvidencePolarity::Contradicting,
            -12,
            16,
            duplicate_addresses,
            format!("{duplicate_addresses} duplicate instruction addresses occur inside the same recovered function"),
        );
    }

    if !function.blocks.is_empty() {
        let block_starts = function.blocks.iter().map(|block| block.start).collect::<BTreeSet<_>>();
        let coherent_blocks = function.blocks.iter().all(|block| {
            let Some(first) = block.instructions.first() else {
                return false;
            };
            let Some(last) = block.instructions.last() else {
                return false;
            };
            block.start == first.address
                && block
                    .instructions
                    .windows(2)
                    .all(|pair| pair[0].next_address() == Some(pair[1].address))
                && last.next_address() == Some(block.end)
        });
        if coherent_blocks {
            score.add(
                "coherent_basic_block_extents",
                "cfg_integrity",
                EvidencePolarity::Supporting,
                4,
                7,
                function.blocks.len(),
                format!("{} basic blocks have consistent starts, contiguous instructions and exact decoded end extents", function.blocks.len()),
            );
        } else {
            score.add(
                "inconsistent_basic_block_extents",
                "cfg_integrity",
                EvidencePolarity::Contradicting,
                -6,
                10,
                1,
                "one or more basic-block starts, instruction sequences, or end extents disagree with decoded instructions",
            );
        }

        let has_decoded_entry_block = function.blocks.iter().any(|block| {
            block.start == function.address
                && block
                    .instructions
                    .first()
                    .is_some_and(|instruction| instruction.address == function.address)
        });
        if has_decoded_entry_block {
            score.add(
                "function_entry_has_decoded_block",
                "cfg_integrity",
                EvidencePolarity::Supporting,
                5,
                7,
                1,
                "a recovered basic block begins with a decoded instruction at the reported function entry address",
            );
        } else {
            score.add(
                "function_entry_has_no_decoded_block",
                "cfg_integrity",
                EvidencePolarity::Contradicting,
                -8,
                10,
                1,
                "no recovered basic block begins with a decoded instruction at the reported function entry address",
            );
        }

        let successor_count = function.blocks.iter().map(|block| block.successors.len()).sum::<usize>();
        if successor_count > 0 {
            let valid_successors = function
                .blocks
                .iter()
                .flat_map(|block| block.successors.iter())
                .filter(|successor| block_starts.contains(successor))
                .count();
            if valid_successors == successor_count {
                score.add(
                    "cfg_successors_resolve",
                    "cfg_integrity",
                    EvidencePolarity::Supporting,
                    4,
                    6,
                    successor_count,
                    format!("{successor_count} CFG successor edges point to recovered basic-block starts"),
                );
            } else {
                score.add(
                    "cfg_successors_unresolved",
                    "cfg_integrity",
                    EvidencePolarity::Limiting,
                    -3,
                    8,
                    successor_count - valid_successors,
                    format!(
                        "{} of {successor_count} CFG successor edges do not map to a recovered block start",
                        successor_count - valid_successors
                    ),
                );
            }
        }
    }

    let declared_extent_consistent = function.declared_size.and_then(|size| {
        if size == 0 {
            return Some(false);
        }
        let Some(declared_end) = function.address.checked_add(size) else {
            return Some(false);
        };
        let Some(decoded_end) = function.decoded_end_address() else {
            // No observed decoded extent means the declaration cannot yet be
            // confirmed or contradicted.
            return None;
        };
        Some(decoded_end <= declared_end)
    });
    if let Some(consistent) = declared_extent_consistent {
        if consistent {
            score.add(
                "declared_size_contains_decoded_extent",
                "declared_extent",
                EvidencePolarity::Supporting,
                5,
                8,
                1,
                "all observed decoded instructions fit within the declared function size",
            );
        } else {
            score.add(
                "declared_size_conflicts_with_decoded_extent",
                "declared_extent",
                EvidencePolarity::Contradicting,
                -9,
                12,
                1,
                "declared function extent is zero, overflows, or is shorter than the observed decoded instruction extent",
            );
        }
    }

    let overlapping_sites = instructions
        .iter()
        .filter(|instruction| {
            instruction_owners
                .get(&instruction.address)
                .is_some_and(|owners| owners.iter().any(|owner| *owner != function.address))
        })
        .map(|instruction| instruction.address)
        .collect::<BTreeSet<_>>();
    if !overlapping_sites.is_empty() {
        score.add(
            "instruction_owned_by_multiple_functions",
            "ownership_ambiguity",
            EvidencePolarity::Limiting,
            -3 * overlapping_sites.len().min(3) as i16,
            9,
            overlapping_sites.len(),
            format!(
                "{} instruction addresses are also included in another recovered function; shared tails/aliases may be legitimate",
                overlapping_sites.len()
            ),
        );
    }

    if report.limits_reached {
        score.add(
            "function_discovery_limits_reached",
            "analysis_coverage",
            EvidencePolarity::Limiting,
            -6,
            10,
            1,
            "function/block/instruction analysis reached a configured resource limit; unobserved evidence may be missing",
        );
    }
    if xrefs_truncated {
        score.add(
            "cross_reference_analysis_truncated",
            "analysis_coverage",
            EvidencePolarity::Limiting,
            -4,
            10,
            1,
            "cross-reference collection is partial, so corroborating call sites may be absent",
        );
    }
    if data_flow_truncated {
        score.add(
            "data_flow_analysis_truncated",
            "analysis_coverage",
            EvidencePolarity::Limiting,
            -3,
            10,
            1,
            "data-flow analysis is partial, so constant-resolved control-flow corroboration may be missing",
        );
    }

    let (score_value, evidence) = score.finish();
    FunctionConfidence {
        address: function.address,
        name: function.name.clone(),
        discovery_source: function.source.clone(),
        score: score_value,
        level: ConfidenceLevel::from_score(score_value, !evidence.is_empty()),
        observed_instruction_count: instruction_count,
        invalid_instruction_count: invalid_count,
        incoming_call_site_count: observed_call_sites.len(),
        corroborating_call_site_count: corroborating_call_sites.len(),
        observed_caller_count: callers.len(),
        independent_caller_count: independent_callers.len(),
        declared_extent_consistent,
        evidence,
    }
}

fn score_reference(
    edge: &ReferenceEdge,
    instruction_map: &BTreeMap<u64, &Instruction>,
    function_map: &BTreeMap<u64, &Function>,
    entrypoint: Option<u64>,
    memory_fact_counts: &BTreeMap<(u64, u64), usize>,
    data_flow_truncated: bool,
) -> ReferenceConfidence {
    let mut score = ScoreAccumulator::default();
    let instruction = instruction_map.get(&edge.from).copied();
    let source_functions = edge.source_functions.clone();
    let target_name_present = edge
        .target_kind
        .eq(&ReferenceNodeKind::Import)
        || edge.target_kind.eq(&ReferenceNodeKind::String)
        || edge.target_kind.eq(&ReferenceNodeKind::Symbol);

    match edge.evidence.as_str() {
        "decoded_control_flow" => score.add(
            "decoded_control_flow_target",
            "resolution_provenance",
            EvidencePolarity::Supporting,
            34,
            38,
            1,
            "the destination was decoded directly from an instruction's control-flow operand",
        ),
        "constant_propagation" => score.add(
            "constant_propagation_target",
            "resolution_provenance",
            EvidencePolarity::Supporting,
            27,
            38,
            1,
            "the destination was resolved from tracked register constants / agreed CFG values",
        ),
        "import_thunk_reference" => score.add(
            "parsed_import_thunk",
            "resolution_provenance",
            EvidencePolarity::Supporting,
            38,
            38,
            1,
            "the destination is backed by parsed import-thunk metadata",
        ),
        "decoded_memory_reference" => score.add(
            "decoded_memory_operand",
            "resolution_provenance",
            EvidencePolarity::Supporting,
            29,
            38,
            1,
            "the destination was extracted from a decoded memory operand",
        ),
        "dataflow_symbol_resolution" => score.add(
            "dataflow_symbol_resolution",
            "resolution_provenance",
            EvidencePolarity::Supporting,
            32,
            38,
            1,
            "data-flow analysis resolved the memory access to a named symbol",
        ),
        "dataflow_address_resolution" => score.add(
            "dataflow_address_resolution",
            "resolution_provenance",
            EvidencePolarity::Supporting,
            23,
            38,
            1,
            "data-flow analysis resolved an absolute effective address",
        ),
        other => score.add(
            "unclassified_reference_provenance",
            "resolution_provenance",
            EvidencePolarity::Limiting,
            -6,
            12,
            1,
            format!("reference provenance '{other}' is not calibrated by this methodology version"),
        ),
    }

    match edge.target_kind {
        ReferenceNodeKind::Function => score.add(
            "target_matches_function_entry",
            "target_identity",
            EvidencePolarity::Supporting,
            22,
            24,
            1,
            "destination address exactly matches a recovered function entry",
        ),
        ReferenceNodeKind::Import => score.add(
            "target_matches_import_metadata",
            "target_identity",
            EvidencePolarity::Supporting,
            24,
            24,
            1,
            "destination address matches parsed import metadata",
        ),
        ReferenceNodeKind::Symbol | ReferenceNodeKind::String => score.add(
            "target_has_data_symbol",
            "target_identity",
            EvidencePolarity::Supporting,
            16,
            24,
            1,
            "destination is associated with a parsed or recovered data symbol/string",
        ),
        ReferenceNodeKind::CodeAddress => score.add(
            "target_is_code_address",
            "target_identity",
            EvidencePolarity::Supporting,
            8,
            24,
            1,
            "destination is classified as a code address but not a recovered function entry",
        ),
        ReferenceNodeKind::DataAddress => score.add(
            "target_is_data_address",
            "target_identity",
            EvidencePolarity::Supporting,
            7,
            24,
            1,
            "destination is classified as a data address without a resolved symbol",
        ),
        ReferenceNodeKind::Unknown | ReferenceNodeKind::Instruction => score.add(
            "target_identity_unclassified",
            "target_identity",
            EvidencePolarity::Limiting,
            -8,
            12,
            1,
            "destination has no strong function/import/symbol identity",
        ),
    }

    if source_functions.is_empty() {
        score.add(
            "source_function_unresolved",
            "source_ownership",
            EvidencePolarity::Limiting,
            -5,
            8,
            1,
            "reference instruction is not owned by a recovered function",
        );
    } else if source_functions.len() == 1 {
        score.add(
            "source_function_owned",
            "source_ownership",
            EvidencePolarity::Supporting,
            5,
            8,
            1,
            "reference instruction is owned by exactly one recovered function",
        );
    } else {
        score.add(
            "source_instruction_has_overlapping_function_owners",
            "source_ownership",
            EvidencePolarity::Limiting,
            -4,
            8,
            source_functions.len(),
            format!("reference instruction is shared by {} recovered functions, so its source boundary is ambiguous", source_functions.len()),
        );
    }
    {
        let source_origin_support = source_functions.len() == 1 && source_functions.iter().any(|address| {
            function_map.get(address).is_some_and(|function| match function.source.as_str() {
                "entry-point" => entrypoint == Some(function.address),
                "symbol" | "symbol-call" | "symbol-indirect-call" | "user-entry" => true,
                _ => false,
            })
        });
        let source_entrypoint_mismatch = source_functions.iter().any(|address| {
            function_map.get(address).is_some_and(|function| {
                function.source == "entry-point" && entrypoint != Some(function.address)
            })
        });
        let source_origins = source_functions
            .iter()
            .filter_map(|address| function_map.get(address).map(|function| function.source.as_str()))
            .collect::<Vec<_>>();
        let source_is_heuristic_only = !source_origins.is_empty()
            && source_origins.iter().all(|source| *source == "prologue-heuristic");
        let source_is_call_derived_only = !source_origins.is_empty()
            && source_origins.iter().all(|source| {
                matches!(
                    *source,
                    "direct-call"
                        | "indirect-register-call"
                        | "cfg-constant-indirect-call"
                        | "mips-r6-conditional-compact-call"
                )
            });
        let source_origin_is_unclassified = !source_origins.is_empty()
            && source_origins.iter().all(|source| {
                !matches!(
                    *source,
                    "entry-point"
                        | "symbol"
                        | "symbol-call"
                        | "symbol-indirect-call"
                        | "user-entry"
                        | "prologue-heuristic"
                        | "direct-call"
                        | "indirect-register-call"
                        | "cfg-constant-indirect-call"
                        | "mips-r6-conditional-compact-call"
                )
            });
        if source_origin_support {
            score.add(
                "source_function_has_independent_origin",
                "source_origin",
                EvidencePolarity::Supporting,
                5,
                8,
                1,
                "the unique source function is anchored by a verified image entry, parsed function symbol, or explicit user entry",
            );
        } else if source_is_heuristic_only {
            score.add(
                "source_function_is_heuristic_only",
                "source_origin",
                EvidencePolarity::Limiting,
                -4,
                8,
                1,
                "all source functions containing this reference were discovered by prologue heuristics",
            );
        } else if source_is_call_derived_only {
            score.add(
                "source_function_is_call_derived_only",
                "source_origin",
                EvidencePolarity::Limiting,
                -3,
                8,
                1,
                "source functions were themselves discovered through call targets, so they do not independently anchor this reference",
            );
        } else if source_origin_is_unclassified {
            score.add(
                "source_function_origin_unclassified",
                "source_origin",
                EvidencePolarity::Limiting,
                -3,
                8,
                1,
                "the source function discovery provenance is not calibrated as an independent anchor",
            );
        }
        if source_entrypoint_mismatch {
            score.add(
                "source_entrypoint_origin_mismatch",
                "source_origin",
                EvidencePolarity::Limiting,
                -5,
                8,
                1,
                "a source function claims entry-point provenance but its address does not match the executable's declared entry point",
            );
        }
    }

    if let Some(instruction) = instruction {
        let instruction_is_structurally_valid = instruction.size > 0
            && instruction.bytes.len() == usize::from(instruction.size)
            && instruction.flow != FlowKind::Invalid;
        let flow_matches = instruction_is_structurally_valid && match edge.kind {
            XrefKind::Call | XrefKind::Import => instruction.flow == FlowKind::Call,
            XrefKind::TailCall | XrefKind::Branch => {
                matches!(instruction.flow, FlowKind::Jump | FlowKind::ConditionalJump)
            }
            // A memory reference may be an operand of an indirect call/jump;
            // it is still a valid data-reference source when the instruction decoded.
            XrefKind::Data => true,
        };
        if flow_matches {
            score.add(
                "instruction_flow_matches_reference_kind",
                "instruction_consistency",
                EvidencePolarity::Supporting,
                5,
                8,
                1,
                format!("decoded instruction flow '{}' is consistent with the {} reference", instruction.flow.label(), edge.kind.label()),
            );
        } else {
            score.add(
                "instruction_flow_conflicts_with_reference_kind",
                "instruction_consistency",
                EvidencePolarity::Contradicting,
                -10,
                12,
                1,
                format!("decoded instruction flow '{}' conflicts with the {} reference classification", instruction.flow.label(), edge.kind.label()),
            );
        }
        if instruction_is_structurally_valid
            && edge.evidence == "decoded_control_flow"
            && matches!(edge.kind, XrefKind::Call | XrefKind::TailCall | XrefKind::Branch)
        {
            if instruction.target == Some(edge.to) {
                score.add(
                    "decoded_instruction_target_matches_xref",
                    "instruction_target_agreement",
                    EvidencePolarity::Supporting,
                    8,
                    10,
                    1,
                    "the decoded control-flow target exactly matches the cross-reference destination",
                );
            } else {
                score.add(
                    "decoded_instruction_target_conflicts_with_xref",
                    "instruction_target_agreement",
                    EvidencePolarity::Contradicting,
                    -12,
                    14,
                    1,
                    format!(
                        "decoded instruction target {:?} does not match cross-reference destination 0x{:X}",
                        instruction.target, edge.to
                    ),
                );
            }
        }
    } else {
        score.add(
            "reference_instruction_not_in_decoded_functions",
            "instruction_consistency",
            EvidencePolarity::Limiting,
            -5,
            8,
            1,
            "source instruction is absent from the recovered function instruction map",
        );
    }

    if target_name_present {
        score.add(
            "target_name_available",
            "target_metadata",
            EvidencePolarity::Supporting,
            5,
            6,
            1,
            "target has a concrete import, symbol, or recovered string name",
        );
    }

    if let Some(target_function) = edge.target_function.and_then(|address| function_map.get(&address)) {
        match target_function.source.as_str() {
            "entry-point" if entrypoint == Some(target_function.address) => score.add(
                "target_function_has_authoritative_entry_origin",
                "target_function_origin",
                EvidencePolarity::Supporting,
                10,
                12,
                1,
                "target function address exactly matches the executable's declared entry point",
            ),
            "entry-point" => score.add(
                "target_function_entry_origin_mismatch",
                "target_function_origin",
                EvidencePolarity::Limiting,
                -6,
                12,
                1,
                "target function claims entry-point provenance but does not match the executable's declared entry point",
            ),
            "symbol" => score.add(
                "target_function_has_authoritative_symbol_origin",
                "target_function_origin",
                EvidencePolarity::Supporting,
                10,
                12,
                1,
                "target function entry is backed by a parsed function symbol",
            ),
            "symbol-call" | "symbol-indirect-call" => score.add(
                "target_function_has_symbol_origin",
                "target_function_origin",
                EvidencePolarity::Supporting,
                8,
                12,
                1,
                "target function entry is backed by parsed symbol metadata",
            ),
            "user-entry" => score.add(
                "target_function_has_user_origin",
                "target_function_origin",
                EvidencePolarity::Supporting,
                4,
                12,
                1,
                "target function entry was explicitly supplied by the user",
            ),
            "direct-call" | "indirect-register-call" | "cfg-constant-indirect-call"
            | "mips-r6-conditional-compact-call" => score.add(
                "target_function_has_call_derived_origin",
                "target_function_origin",
                EvidencePolarity::Limiting,
                -3,
                12,
                1,
                "target function itself was discovered from a call rather than independent symbol/entry-point provenance",
            ),
            "prologue-heuristic" => score.add(
                "target_function_is_heuristic_only",
                "target_function_origin",
                EvidencePolarity::Limiting,
                -6,
                12,
                1,
                "target function identity relies on prologue heuristics without symbol/entry-point provenance",
            ),
            other => score.add(
                "target_function_origin_unclassified",
                "target_function_origin",
                EvidencePolarity::Limiting,
                -3,
                12,
                1,
                format!("target function discovery source '{other}' is not calibrated as an independent identity anchor"),
            ),
        }
    }

    if edge.kind == XrefKind::Data {
        let matching_memory_facts = memory_fact_counts
            .get(&(edge.from, edge.to))
            .copied()
            .unwrap_or(0);
        if matching_memory_facts > 0 {
            score.add(
                "dataflow_reconfirms_memory_target",
                "dataflow_corroboration",
                EvidencePolarity::Supporting,
                7,
                9,
                matching_memory_facts,
                format!("{matching_memory_facts} data-flow memory fact(s) independently report the same instruction/address pair"),
            );
        }
    }

    if data_flow_truncated {
        score.add(
            "dataflow_coverage_partial",
            "coverage_limit",
            EvidencePolarity::Limiting,
            -2,
            4,
            1,
            "data-flow analysis reached a resource/iteration limit; reference corroboration may be incomplete",
        );
    }

    let (score_value, evidence) = score.finish();
    ReferenceConfidence {
        from: edge.from,
        to: Some(edge.to),
        kind: Some(edge.kind),
        source_functions,
        target_kind: Some(edge.target_kind),
        score: Some(score_value),
        level: ConfidenceLevel::from_score(score_value, !evidence.is_empty()),
        resolved: true,
        evidence,
    }
}

#[derive(Default)]
struct ScoreAccumulator {
    total: i16,
    positive_by_group: BTreeMap<String, i16>,
    negative_by_group: BTreeMap<String, i16>,
    evidence: Vec<ConfidenceEvidence>,
}

impl ScoreAccumulator {
    fn add(
        &mut self,
        code: &str,
        group: &str,
        polarity: EvidencePolarity,
        requested_points: i16,
        group_cap: i16,
        observations: usize,
        detail: impl Into<String>,
    ) {
        let applied = match polarity {
            EvidencePolarity::Supporting => {
                let current = self.positive_by_group.entry(group.to_string()).or_default();
                let remaining = group_cap.saturating_sub(*current).max(0);
                let applied = requested_points.max(0).min(remaining);
                *current += applied;
                applied
            }
            EvidencePolarity::Contradicting | EvidencePolarity::Limiting => {
                let current = self.negative_by_group.entry(group.to_string()).or_default();
                let cap = group_cap.abs();
                let remaining = cap.saturating_sub(*current).max(0);
                let applied = requested_points.min(0).abs().min(remaining);
                *current += applied;
                -applied
            }
        };
        if applied != 0 {
            self.total = self.total.saturating_add(applied);
        }
        self.evidence.push(ConfidenceEvidence {
            code: code.to_string(),
            polarity,
            requested_points,
            points: applied,
            cap_limited: applied != requested_points,
            observations,
            detail: detail.into(),
        });
    }

    fn finish(self) -> (u8, Vec<ConfidenceEvidence>) {
        (self.total.clamp(0, 100) as u8, self.evidence)
    }
}

fn append_evidence_text(output: &mut String, evidence: &ConfidenceEvidence) {
    output.push_str(&format!(
        "    - {} {} {:+}/{:+} | observations: {}{} | {}\n",
        evidence.polarity.label(),
        evidence.code,
        evidence.points,
        evidence.requested_points,
        evidence.observations,
        if evidence.cap_limited { " | cap-limited" } else { "" },
        evidence.detail
    ));
}

fn function_confidence_json(finding: &FunctionConfidence) -> JsonValue {
    JsonValue::object([
        ("address", JsonValue::U64(finding.address)),
        ("name", JsonValue::string(finding.name.clone())),
        ("discovery_source", JsonValue::string(finding.discovery_source.clone())),
        ("score", JsonValue::U64(u64::from(finding.score))),
        ("level", JsonValue::string(finding.level.label())),
        ("observed_instruction_count", JsonValue::U64(finding.observed_instruction_count as u64)),
        ("invalid_instruction_count", JsonValue::U64(finding.invalid_instruction_count as u64)),
        ("incoming_call_site_count", JsonValue::U64(finding.incoming_call_site_count as u64)),
        ("corroborating_call_site_count", JsonValue::U64(finding.corroborating_call_site_count as u64)),
        ("observed_caller_count", JsonValue::U64(finding.observed_caller_count as u64)),
        ("independent_caller_count", JsonValue::U64(finding.independent_caller_count as u64)),
        (
            "declared_extent_consistent",
            finding.declared_extent_consistent.map(JsonValue::Bool).unwrap_or(JsonValue::Null),
        ),
        ("evidence", JsonValue::array(finding.evidence.iter().map(evidence_json))),
    ])
}

fn reference_confidence_json(finding: &ReferenceConfidence) -> JsonValue {
    JsonValue::object([
        ("from", JsonValue::U64(finding.from)),
        ("to", finding.to.map(JsonValue::U64).unwrap_or(JsonValue::Null)),
        (
            "kind",
            finding.kind.map(|kind| JsonValue::string(kind.label())).unwrap_or(JsonValue::Null),
        ),
        (
            "source_functions",
            JsonValue::array(finding.source_functions.iter().copied().map(JsonValue::U64)),
        ),
        (
            "target_kind",
            finding.target_kind.map(|kind| JsonValue::string(kind.label())).unwrap_or(JsonValue::Null),
        ),
        ("score", finding.score.map(|score| JsonValue::U64(u64::from(score))).unwrap_or(JsonValue::Null)),
        ("level", JsonValue::string(finding.level.label())),
        ("resolved", JsonValue::Bool(finding.resolved)),
        ("evidence", JsonValue::array(finding.evidence.iter().map(evidence_json))),
    ])
}

fn evidence_json(evidence: &ConfidenceEvidence) -> JsonValue {
    JsonValue::object([
        ("code", JsonValue::string(evidence.code.clone())),
        ("polarity", JsonValue::string(evidence.polarity.label())),
        ("requested_points", JsonValue::string(format!("{:+}", evidence.requested_points))),
        ("points", JsonValue::string(format!("{:+}", evidence.points))),
        ("cap_limited", JsonValue::Bool(evidence.cap_limited)),
        ("observations", JsonValue::U64(evidence.observations as u64)),
        ("detail", JsonValue::string(evidence.detail.clone())),
    ])
}

fn summary_json(summary: &ConfidenceSummary) -> JsonValue {
    JsonValue::object([
        ("function_count", JsonValue::U64(summary.function_count as u64)),
        ("function_high", JsonValue::U64(summary.function_high as u64)),
        ("function_medium", JsonValue::U64(summary.function_medium as u64)),
        ("function_low", JsonValue::U64(summary.function_low as u64)),
        ("function_unknown", JsonValue::U64(summary.function_unknown as u64)),
        ("reference_count", JsonValue::U64(summary.reference_count as u64)),
        ("resolved_reference_count", JsonValue::U64(summary.resolved_reference_count as u64)),
        ("reference_high", JsonValue::U64(summary.reference_high as u64)),
        ("reference_medium", JsonValue::U64(summary.reference_medium as u64)),
        ("reference_low", JsonValue::U64(summary.reference_low as u64)),
        ("reference_unknown", JsonValue::U64(summary.reference_unknown as u64)),
        ("unresolved_control_flow_count", JsonValue::U64(summary.unresolved_control_flow_count as u64)),
        ("unresolved_memory_reference_count", JsonValue::U64(summary.unresolved_memory_reference_count as u64)),
        (
            "mean_function_score",
            summary.mean_function_score.map(|score| JsonValue::U64(u64::from(score))).unwrap_or(JsonValue::Null),
        ),
        (
            "mean_reference_score",
            summary.mean_reference_score.map(|score| JsonValue::U64(u64::from(score))).unwrap_or(JsonValue::Null),
        ),
        ("observed_instruction_count", JsonValue::U64(summary.observed_instruction_count as u64)),
        ("invalid_instruction_count", JsonValue::U64(summary.invalid_instruction_count as u64)),
        ("truncated", JsonValue::Bool(summary.truncated)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::model::{
        AnalysisReport, BasicBlock, DisasmArchitecture, Function, Instruction,
    };
    use crate::formats::model::Endianness;

    fn instruction(address: u64, flow: FlowKind, target: Option<u64>) -> Instruction {
        Instruction {
            file_offset: address - 0x1000,
            address,
            size: 1,
            instruction_id: 0,
            bytes: vec![0x90],
            mnemonic: match flow {
                FlowKind::Call => "call",
                FlowKind::Jump => "jmp",
                FlowKind::Return => "ret",
                FlowKind::Invalid => "invalid",
                _ => "nop",
            }
            .to_string(),
            operands: target.map(|value| format!("0x{value:X}")).unwrap_or_default(),
            operand_details: Vec::new(),
            registers_read: Vec::new(),
            registers_written: Vec::new(),
            groups: Vec::new(),
            annotations: Vec::new(),
            flow,
            target,
        }
    }

    fn function(address: u64, source: &str, instructions: Vec<Instruction>) -> Function {
        let end = instructions.last().and_then(Instruction::next_address).unwrap_or(address);
        Function {
            address,
            name: format!("fn_{address:X}"),
            source: source.to_string(),
            architecture: DisasmArchitecture::X86_64,
            declared_size: None,
            blocks: vec![BasicBlock {
                start: address,
                end,
                instructions,
                successors: Vec::new(),
            }],
        }
    }

    fn report(functions: Vec<Function>, cross_references: Vec<super::super::model::CrossReference>) -> AnalysisReport {
        AnalysisReport {
            path: "confidence-fixture".to_string(),
            format: "raw".to_string(),
            architecture: DisasmArchitecture::X86_64,
            endianness: Endianness::Little,
            entrypoint: Some(0x1000),
            functions,
            cross_references,
            diagnostics: Vec::new(),
            limits_reached: false,
        }
    }

    fn confidence(report: &AnalysisReport) -> AnalysisConfidenceReport {
        let data_flow = report.data_flow();
        let xrefs = super::super::xref::analyze(report, &data_flow);
        analyze(report, &data_flow, &xrefs)
    }

    #[test]
    fn function_score_uses_observed_decode_cfg_and_call_corroboration() {
        let caller = function(
            0x1000,
            "entry-point",
            vec![
                instruction(0x1000, FlowKind::Call, Some(0x2000)),
                instruction(0x1001, FlowKind::Normal, None),
                instruction(0x1002, FlowKind::Return, None),
            ],
        );
        let callee = function(
            0x2000,
            "symbol",
            vec![
                instruction(0x2000, FlowKind::Normal, None),
                instruction(0x2001, FlowKind::Normal, None),
                instruction(0x2002, FlowKind::Return, None),
            ],
        );
        let input = report(
            vec![caller, callee],
            vec![super::super::model::CrossReference {
                from: 0x1000,
                to: 0x2000,
                kind: XrefKind::Call,
                target_name: Some("fn_2000".to_string()),
            }],
        );
        let output = confidence(&input);
        let callee_score = output.function(0x2000).unwrap();
        assert!(callee_score.score >= 55);
        assert!(callee_score.incoming_call_site_count > 0);
        assert!(callee_score.evidence.iter().any(|evidence| evidence.code == "validated_instruction_bytes"));
        assert!(callee_score.evidence.iter().any(|evidence| evidence.code == "incoming_call_site_corroboration"));
    }

    #[test]
    fn heuristic_only_function_scores_below_symbol_and_entrypoint_backed_functions() {
        let heuristic = function(
            0x3000,
            "prologue-heuristic",
            vec![instruction(0x3000, FlowKind::Normal, None)],
        );
        let symbol = function(
            0x2000,
            "symbol",
            vec![instruction(0x2000, FlowKind::Normal, None)],
        );
        let entry = function(
            0x1000,
            "entry-point",
            vec![instruction(0x1000, FlowKind::Return, None)],
        );
        let input = report(vec![heuristic, symbol, entry], Vec::new());
        let output = confidence(&input);
        assert_eq!(output.function(0x1000).unwrap().score, 57);
        assert_eq!(output.function(0x2000).unwrap().score, 51);
        assert_eq!(output.function(0x3000).unwrap().score, 15);
        assert!(output.function(0x1000).unwrap().score > output.function(0x2000).unwrap().score);
        assert!(output.function(0x2000).unwrap().score > output.function(0x3000).unwrap().score);
        assert_eq!(output.function(0x1000).unwrap().level, ConfidenceLevel::Medium);
        assert_eq!(output.function(0x2000).unwrap().level, ConfidenceLevel::Low);
        assert_eq!(output.function(0x3000).unwrap().level, ConfidenceLevel::Low);
    }

    #[test]
    fn function_entry_requires_a_decoded_basic_block_at_the_reported_address() {
        let valid = function(
            0x5000,
            "symbol",
            vec![instruction(0x5000, FlowKind::Return, None)],
        );
        let mut misplaced = function(
            0x6000,
            "symbol",
            vec![instruction(0x6000, FlowKind::Return, None)],
        );
        misplaced.blocks[0].start = 0x6001;

        let output = confidence(&report(vec![valid, misplaced], Vec::new()));
        let valid_finding = output.function(0x5000).unwrap();
        let misplaced_finding = output.function(0x6000).unwrap();

        assert!(valid_finding.score > misplaced_finding.score);
        assert!(valid_finding.evidence.iter().any(|evidence| {
            evidence.code == "function_entry_has_decoded_block"
        }));
        assert!(misplaced_finding.evidence.iter().any(|evidence| {
            evidence.code == "function_entry_has_no_decoded_block"
                && evidence.polarity == EvidencePolarity::Contradicting
        }));
    }

    #[test]
    fn noncontiguous_instruction_sequences_reduce_cfg_integrity_confidence() {
        let contiguous = function(
            0x2000,
            "symbol",
            vec![
                instruction(0x2000, FlowKind::Normal, None),
                instruction(0x2001, FlowKind::Return, None),
            ],
        );
        let mut gapped = function(
            0x3000,
            "symbol",
            vec![
                instruction(0x3000, FlowKind::Normal, None),
                instruction(0x3002, FlowKind::Return, None),
            ],
        );
        // Preserve the deliberately gapped sequence in a block extent whose
        // endpoints are otherwise plausible.
        gapped.blocks[0].end = 0x3003;

        let output = confidence(&report(vec![contiguous, gapped], Vec::new()));
        let contiguous_score = output.function(0x2000).unwrap();
        let gapped_score = output.function(0x3000).unwrap();
        assert!(contiguous_score.score > gapped_score.score);
        assert!(gapped_score.evidence.iter().any(|evidence| {
            evidence.code == "inconsistent_basic_block_extents"
                && evidence.polarity == EvidencePolarity::Contradicting
        }));
    }

    #[test]
    fn invalid_decode_and_declared_extent_conflicts_reduce_confidence() {
        let mut valid = function(
            0x2000,
            "symbol",
            vec![
                instruction(0x2000, FlowKind::Normal, None),
                instruction(0x2001, FlowKind::Return, None),
            ],
        );
        valid.declared_size = Some(2);
        let mut invalid = function(
            0x3000,
            "symbol",
            vec![
                instruction(0x3000, FlowKind::Invalid, None),
                instruction(0x3001, FlowKind::Return, None),
            ],
        );
        invalid.declared_size = Some(1);

        let input = report(vec![valid, invalid], Vec::new());
        let output = confidence(&input);
        let valid_score = output.function(0x2000).unwrap();
        let invalid_score = output.function(0x3000).unwrap();
        assert!(valid_score.score > invalid_score.score);
        assert_eq!(invalid_score.declared_extent_consistent, Some(false));
        assert!(invalid_score.evidence.iter().any(|evidence| {
            evidence.code == "invalid_or_inconsistent_instructions"
                || evidence.code == "declared_size_conflicts_with_decoded_extent"
        }));
    }

    #[test]
    fn missing_decoded_extent_does_not_contradict_declared_function_size() {
        let mut candidate = function(0x4000, "symbol", Vec::new());
        candidate.declared_size = Some(0x40);
        let output = confidence(&report(vec![candidate], Vec::new()));
        let finding = output.function(0x4000).unwrap();

        assert_eq!(finding.declared_extent_consistent, None);
        assert!(!finding.evidence.iter().any(|evidence| {
            evidence.code == "declared_size_conflicts_with_decoded_extent"
        }));
    }

    #[test]
    fn correlated_call_evidence_is_capped_and_distinct_callers_are_counted() {
        let caller_a = function(
            0x1000,
            "entry-point",
            (0..8)
                .map(|index| instruction(0x1000 + index, FlowKind::Call, Some(0x3000)))
                .collect(),
        );
        let caller_b = function(
            0x2000,
            "symbol",
            vec![instruction(0x2000, FlowKind::Call, Some(0x3000))],
        );
        let callee = function(
            0x3000,
            "symbol-call",
            vec![instruction(0x3000, FlowKind::Return, None)],
        );
        let mut refs = (0..8)
            .map(|index| super::super::model::CrossReference {
                from: 0x1000 + index,
                to: 0x3000,
                kind: XrefKind::Call,
                target_name: Some("fn_3000".to_string()),
            })
            .collect::<Vec<_>>();
        refs.push(super::super::model::CrossReference {
            from: 0x2000,
            to: 0x3000,
            kind: XrefKind::Call,
            target_name: Some("fn_3000".to_string()),
        });

        let output = confidence(&report(vec![caller_a, caller_b, callee], refs));
        let finding = output.function(0x3000).unwrap();
        assert_eq!(finding.incoming_call_site_count, 9);
        assert_eq!(finding.corroborating_call_site_count, 9);
        assert_eq!(finding.observed_caller_count, 2);
        assert_eq!(finding.independent_caller_count, 2);
        let call_site_points = finding
            .evidence
            .iter()
            .filter(|evidence| evidence.code == "incoming_call_site_corroboration")
            .map(|evidence| evidence.points)
            .sum::<i16>();
        let seed_points = finding
            .evidence
            .iter()
            .filter(|evidence| evidence.code == "call_derived_symbol_seed")
            .map(|evidence| evidence.points)
            .sum::<i16>();
        assert_eq!(call_site_points, 14);
        assert_eq!(seed_points, 4);
        assert_eq!(call_site_points + seed_points, 18);
    }

    #[test]
    fn call_derived_function_without_independent_call_site_is_limited() {
        let caller = function(
            0x1000,
            "prologue-heuristic",
            vec![instruction(0x1000, FlowKind::Call, Some(0x2000))],
        );
        let callee = function(
            0x2000,
            "direct-call",
            vec![instruction(0x2000, FlowKind::Return, None)],
        );
        let references = vec![super::super::model::CrossReference {
            from: 0x1000,
            to: 0x2000,
            kind: XrefKind::Call,
            target_name: None,
        }];
        let output = confidence(&report(vec![caller, callee], references));
        let finding = output.function(0x2000).unwrap();

        assert_eq!(finding.incoming_call_site_count, 1);
        assert_eq!(finding.corroborating_call_site_count, 0);
        assert!(finding.evidence.iter().any(|evidence| {
            evidence.code == "call_seed_without_independent_site"
                && evidence.polarity == EvidencePolarity::Limiting
        }));
    }

    #[test]
    fn prologue_only_callers_are_observed_but_do_not_corroborate_a_target() {
        let caller_a = function(
            0x1000,
            "prologue-heuristic",
            vec![instruction(0x1000, FlowKind::Call, Some(0x3000))],
        );
        let caller_b = function(
            0x2000,
            "prologue-heuristic",
            vec![instruction(0x2000, FlowKind::Call, Some(0x3000))],
        );
        let caller_c = function(
            0x2800,
            "direct-call",
            vec![instruction(0x2800, FlowKind::Call, Some(0x3000))],
        );
        let callee = function(
            0x3000,
            "symbol",
            vec![instruction(0x3000, FlowKind::Return, None)],
        );
        let references = vec![
            super::super::model::CrossReference {
                from: 0x2800,
                to: 0x3000,
                kind: XrefKind::Call,
                target_name: Some("fn_3000".to_string()),
            },
            super::super::model::CrossReference {
                from: 0x1000,
                to: 0x3000,
                kind: XrefKind::Call,
                target_name: Some("fn_3000".to_string()),
            },
            super::super::model::CrossReference {
                from: 0x2000,
                to: 0x3000,
                kind: XrefKind::Call,
                target_name: Some("fn_3000".to_string()),
            },
        ];

        let output = confidence(&report(vec![caller_a, caller_b, caller_c, callee], references));
        let finding = output.function(0x3000).unwrap();
        assert_eq!(finding.incoming_call_site_count, 3);
        assert_eq!(finding.corroborating_call_site_count, 0);
        assert_eq!(finding.observed_caller_count, 3);
        assert_eq!(finding.independent_caller_count, 0);
        assert!(finding.evidence.iter().any(|evidence| {
            evidence.code == "unanchored_incoming_callers"
                && evidence.polarity == EvidencePolarity::Limiting
        }));
        assert!(!finding.evidence.iter().any(|evidence| {
            evidence.code == "incoming_call_site_corroboration"
                || evidence.code == "independent_callers"
        }));
    }

    #[test]
    fn partial_analysis_reduces_function_confidence_and_marks_report_truncated() {
        let function = function(
            0x1000,
            "entry-point",
            vec![
                instruction(0x1000, FlowKind::Normal, None),
                instruction(0x1001, FlowKind::Return, None),
            ],
        );
        let complete = report(vec![function.clone()], Vec::new());
        let complete_score = confidence(&complete).function(0x1000).unwrap().score;

        let mut partial = report(vec![function], Vec::new());
        partial.limits_reached = true;
        let partial_result = confidence(&partial);
        let partial_score = partial_result.function(0x1000).unwrap().score;

        assert!(partial_score < complete_score);
        assert!(partial_result.summary.truncated);
        assert!(partial_result.function(0x1000).unwrap().evidence.iter().any(|evidence| {
            evidence.code == "function_discovery_limits_reached"
        }));
    }

    #[test]
    fn direct_decoded_reference_scores_above_constant_propagated_reference() {
        let mut direct_instruction = instruction(0x1000, FlowKind::Call, Some(0x2000));
        let mut constant_instruction = instruction(0x1001, FlowKind::Call, Some(0x2000));
        constant_instruction.annotations.push("resolved by constant propagation".to_string());
        let caller = function(
            0x1000,
            "entry-point",
            vec![direct_instruction.clone(), constant_instruction.clone()],
        );
        let callee = function(
            0x2000,
            "symbol",
            vec![instruction(0x2000, FlowKind::Return, None)],
        );
        let input = report(
            vec![caller, callee],
            vec![
                super::super::model::CrossReference {
                    from: direct_instruction.address,
                    to: 0x2000,
                    kind: XrefKind::Call,
                    target_name: None,
                },
                super::super::model::CrossReference {
                    from: constant_instruction.address,
                    to: 0x2000,
                    kind: XrefKind::Call,
                    target_name: None,
                },
            ],
        );
        let output = confidence(&input);
        let direct = output.reference(0x1000, 0x2000, XrefKind::Call).unwrap();
        let propagated = output.reference(0x1001, 0x2000, XrefKind::Call).unwrap();
        assert!(direct.score.unwrap() > propagated.score.unwrap());
    }

    #[test]
    fn invalid_or_malformed_source_instruction_cannot_support_a_reference() {
        let mut malformed = instruction(0x1000, FlowKind::Call, Some(0x2000));
        malformed.size = 0;
        let caller = function(0x1000, "entry-point", vec![malformed]);
        let input = report(
            vec![caller],
            vec![super::super::model::CrossReference {
                from: 0x1000,
                to: 0x2000,
                kind: XrefKind::Call,
                target_name: None,
            }],
        );
        let output = confidence(&input);
        let reference = output.reference(0x1000, 0x2000, XrefKind::Call).unwrap();

        assert_eq!(output.summary.invalid_instruction_count, 1);
        assert!(reference.evidence.iter().any(|evidence| {
            evidence.code == "instruction_flow_conflicts_with_reference_kind"
                && evidence.polarity == EvidencePolarity::Contradicting
        }));
        assert!(!reference.evidence.iter().any(|evidence| {
            evidence.code == "decoded_instruction_target_matches_xref"
        }));
    }

    #[test]
    fn decoded_control_flow_reference_requires_exact_instruction_target_agreement() {
        let caller = function(
            0x1000,
            "entry-point",
            vec![
                instruction(0x1000, FlowKind::Call, Some(0x2000)),
                instruction(0x1001, FlowKind::Return, None),
            ],
        );
        let input = report(
            vec![caller],
            vec![super::super::model::CrossReference {
                from: 0x1000,
                to: 0x3000,
                kind: XrefKind::Call,
                target_name: None,
            }],
        );
        let output = confidence(&input);
        let reference = output.reference(0x1000, 0x3000, XrefKind::Call).unwrap();

        assert!(reference.evidence.iter().any(|evidence| {
            evidence.code == "decoded_instruction_target_conflicts_with_xref"
                && evidence.polarity == EvidencePolarity::Contradicting
        }));
        assert!(!reference.evidence.iter().any(|evidence| {
            evidence.code == "decoded_instruction_target_matches_xref"
        }));
    }

    #[test]
    fn overlapping_source_function_ownership_limits_reference_confidence() {
        let first = function(
            0x1000,
            "symbol",
            vec![instruction(0x1000, FlowKind::Call, Some(0x3000))],
        );
        let second = function(
            0x2000,
            "symbol",
            vec![instruction(0x1000, FlowKind::Call, Some(0x3000))],
        );
        let input = report(
            vec![first, second],
            vec![super::super::model::CrossReference {
                from: 0x1000,
                to: 0x3000,
                kind: XrefKind::Call,
                target_name: None,
            }],
        );
        let output = confidence(&input);
        let reference = output.reference(0x1000, 0x3000, XrefKind::Call).unwrap();

        assert!(reference.evidence.iter().any(|evidence| {
            evidence.code == "source_instruction_has_overlapping_function_owners"
                && evidence.polarity == EvidencePolarity::Limiting
        }));
        assert!(!reference.evidence.iter().any(|evidence| {
            evidence.code == "source_function_has_independent_origin"
        }));
    }

    #[test]
    fn data_reference_from_an_indirect_call_is_not_marked_as_flow_conflict() {
        let caller = function(
            0x1000,
            "entry-point",
            vec![
                instruction(0x1000, FlowKind::Call, Some(0x6000)),
                instruction(0x1001, FlowKind::Return, None),
            ],
        );
        let input = report(
            vec![caller],
            vec![super::super::model::CrossReference {
                from: 0x1000,
                to: 0x6000,
                kind: XrefKind::Data,
                target_name: None,
            }],
        );
        let output = confidence(&input);
        let reference = output.reference(0x1000, 0x6000, XrefKind::Data).unwrap();
        assert!(!reference.evidence.iter().any(|evidence| {
            evidence.code == "instruction_flow_conflicts_with_reference_kind"
        }));
    }

    #[test]
    fn mismatched_entrypoint_sources_do_not_boost_reference_confidence() {
        let caller = function(
            0x1000,
            "entry-point",
            vec![instruction(0x1000, FlowKind::Call, Some(0x2000))],
        );
        let callee = function(
            0x2000,
            "entry-point",
            vec![instruction(0x2000, FlowKind::Return, None)],
        );
        let mut input = report(
            vec![caller, callee],
            vec![super::super::model::CrossReference {
                from: 0x1000,
                to: 0x2000,
                kind: XrefKind::Call,
                target_name: None,
            }],
        );
        input.entrypoint = Some(0x9000);
        let output = confidence(&input);
        let reference = output.reference(0x1000, 0x2000, XrefKind::Call).unwrap();

        assert!(reference.evidence.iter().any(|evidence| {
            evidence.code == "source_entrypoint_origin_mismatch"
                && evidence.polarity == EvidencePolarity::Limiting
        }));
        assert!(reference.evidence.iter().any(|evidence| {
            evidence.code == "target_function_entry_origin_mismatch"
                && evidence.polarity == EvidencePolarity::Limiting
        }));
        assert!(!reference.evidence.iter().any(|evidence| {
            evidence.code == "source_function_has_independent_origin"
                || evidence.code == "target_function_has_authoritative_entry_origin"
        }));
    }

    #[test]
    fn unresolved_indirect_call_has_unknown_without_a_fabricated_numeric_score() {
        let caller = function(
            0x1000,
            "entry-point",
            vec![
                instruction(0x1000, FlowKind::Call, None),
                instruction(0x1001, FlowKind::Return, None),
            ],
        );
        let output = confidence(&report(vec![caller], Vec::new()));
        let unresolved = output
            .reference_findings
            .iter()
            .find(|finding| finding.from == 0x1000 && !finding.resolved)
            .unwrap();
        assert_eq!(unresolved.to, None);
        assert_eq!(unresolved.score, None);
        assert_eq!(unresolved.level, ConfidenceLevel::Unknown);
        assert_eq!(output.summary.reference_count, 1);
        assert_eq!(output.summary.resolved_reference_count, 0);
        assert_eq!(output.summary.reference_unknown, 1);
    }

    #[test]
    fn correlation_caps_retain_suppressed_evidence_and_applied_point_details() {
        let mut score = ScoreAccumulator::default();
        score.add(
            "first_signal",
            "same_group",
            EvidencePolarity::Supporting,
            10,
            10,
            1,
            "first observed signal",
        );
        score.add(
            "correlated_signal",
            "same_group",
            EvidencePolarity::Supporting,
            8,
            10,
            1,
            "correlated signal is observed but its contribution is capped",
        );
        let (value, evidence) = score.finish();

        assert_eq!(value, 10);
        assert_eq!(evidence.len(), 2);
        assert_eq!(evidence[0].requested_points, 10);
        assert_eq!(evidence[0].points, 10);
        assert!(!evidence[0].cap_limited);
        assert_eq!(evidence[1].requested_points, 8);
        assert_eq!(evidence[1].points, 0);
        assert!(evidence[1].cap_limited);
    }

    #[test]
    fn serializes_evidence_polarity_methodology_and_coverage_without_probability_claims() {
        let input = report(
            vec![function(
                0x1000,
                "entry-point",
                vec![instruction(0x1000, FlowKind::Return, None)],
            )],
            Vec::new(),
        );
        let output = confidence(&input);
        let json = output.json().to_json();
        assert!(json.contains("d6-evidence-v1"));
        assert!(json.contains("not a probability"));
        assert!(json.contains("supporting"));
        assert!(json.contains("truncated"));
        assert!(output.text_summary().contains("Evidence confidence:"));
        assert!(output.text_details(1).contains("supporting"));
        assert!(output.text_details(0).contains("Detailed text truncated"));

        let report_json = input.json().to_json();
        assert!(report_json.contains("\\"analysis_confidence\\""));
        assert!(input.text().contains("Evidence confidence:"));
    }
}
