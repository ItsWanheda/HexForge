pub use crate::formats::model::Endianness;
use crate::output::JsonValue;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DisasmArchitecture {
    X86_16,
    X86_32,
    X86_64,
    Arm,
    Thumb,
    Aarch64,
    Mips32,
    Mips64,
    Mips32R6,
    Mips64R6,
    PowerPc32,
    PowerPc64,
    RiscV32,
    RiscV64,
}

impl DisasmArchitecture {
    pub const fn is_mips(self) -> bool {
        matches!(
            self,
            Self::Mips32 | Self::Mips64 | Self::Mips32R6 | Self::Mips64R6
        )
    }

    pub const fn is_mips_r6(self) -> bool {
        matches!(self, Self::Mips32R6 | Self::Mips64R6)
    }

    pub const fn is_mips_64(self) -> bool {
        matches!(self, Self::Mips64 | Self::Mips64R6)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::X86_16 => "x86-16",
            Self::X86_32 => "x86-32",
            Self::X86_64 => "x86-64",
            Self::Arm => "ARM",
            Self::Thumb => "Thumb",
            Self::Aarch64 => "AArch64",
            Self::Mips32 => "MIPS32",
            Self::Mips64 => "MIPS64",
            Self::Mips32R6 => "MIPS32 Release 6",
            Self::Mips64R6 => "MIPS64 Release 6",
            Self::PowerPc32 => "PowerPC32",
            Self::PowerPc64 => "PowerPC64",
            Self::RiscV32 => "RISC-V32",
            Self::RiscV64 => "RISC-V64",
        }
    }

    pub fn pointer_width(self) -> u8 {
        match self {
            Self::X86_16 => 16,
            Self::X86_32
            | Self::Arm
            | Self::Thumb
            | Self::Mips32
            | Self::Mips32R6
            | Self::PowerPc32
            | Self::RiscV32 => 32,
            Self::X86_64
            | Self::Aarch64
            | Self::Mips64
            | Self::Mips64R6
            | Self::PowerPc64
            | Self::RiscV64 => 64,
        }
    }
}

fn is_mips_branch_likely_mnemonic(mnemonic: &str) -> bool {
    matches!(
        mnemonic.to_ascii_lowercase().as_str(),
        "beql"
            | "bnel"
            | "blezl"
            | "bgtzl"
            | "bltzl"
            | "bgezl"
            | "bltzall"
            | "bgezall"
            | "bc0fl"
            | "bc0tl"
            | "bc1fl"
            | "bc1tl"
            | "bc2fl"
            | "bc2tl"
            | "bc3fl"
            | "bc3tl"
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlowKind {
    Normal,
    Call,
    Jump,
    ConditionalJump,
    Return,
    Trap,
    Invalid,
}

impl FlowKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Call => "call",
            Self::Jump => "jump",
            Self::ConditionalJump => "conditional_jump",
            Self::Return => "return",
            Self::Trap => "trap",
            Self::Invalid => "invalid",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum XrefKind {
    Call,
    TailCall,
    Import,
    Branch,
    Data,
}

impl XrefKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::TailCall => "tail_call",
            Self::Import => "import",
            Self::Branch => "branch",
            Self::Data => "data",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Instruction {
    pub file_offset: u64,
    pub address: u64,
    pub size: u8,
    pub instruction_id: u32,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub operand_details: Vec<String>,
    pub registers_read: Vec<String>,
    pub registers_written: Vec<String>,
    pub groups: Vec<String>,
    pub annotations: Vec<String>,
    pub flow: FlowKind,
    pub target: Option<u64>,
}

impl Instruction {
    pub fn next_address(&self) -> Option<u64> {
        self.address.checked_add(u64::from(self.size))
    }

    pub fn formatted(&self) -> String {
        let bytes = self
            .bytes
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        if self.operands.is_empty() {
            format!("{:016X}  {:<23} {}", self.address, bytes, self.mnemonic)
        } else {
            format!(
                "{:016X}  {:<23} {} {}",
                self.address, bytes, self.mnemonic, self.operands
            )
        }
    }

    pub fn json(&self) -> JsonValue {
        JsonValue::object([
            ("file_offset", JsonValue::U64(self.file_offset)),
            ("address", JsonValue::U64(self.address)),
            ("size", JsonValue::U64(u64::from(self.size))),
            (
                "instruction_id",
                JsonValue::U64(u64::from(self.instruction_id)),
            ),
            (
                "bytes",
                JsonValue::string(
                    self.bytes
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>(),
                ),
            ),
            ("mnemonic", JsonValue::string(self.mnemonic.clone())),
            ("operands", JsonValue::string(self.operands.clone())),
            (
                "operand_details",
                JsonValue::array(self.operand_details.iter().cloned().map(JsonValue::string)),
            ),
            (
                "registers_read",
                JsonValue::array(self.registers_read.iter().cloned().map(JsonValue::string)),
            ),
            (
                "registers_written",
                JsonValue::array(
                    self.registers_written
                        .iter()
                        .cloned()
                        .map(JsonValue::string),
                ),
            ),
            (
                "groups",
                JsonValue::array(self.groups.iter().cloned().map(JsonValue::string)),
            ),
            (
                "annotations",
                JsonValue::array(self.annotations.iter().cloned().map(JsonValue::string)),
            ),
            ("flow", JsonValue::string(self.flow.label())),
            (
                "target",
                self.target.map(JsonValue::U64).unwrap_or(JsonValue::Null),
            ),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct BasicBlock {
    pub start: u64,
    pub end: u64,
    pub instructions: Vec<Instruction>,
    pub successors: Vec<u64>,
}

impl BasicBlock {
    pub fn edge_kind(&self, successor: u64) -> &'static str {
        let last = self.instructions.last();

        if let Some(branch) = last.filter(|instruction| {
            is_mips_branch_likely_mnemonic(&instruction.mnemonic)
                && instruction.flow == FlowKind::ConditionalJump
        }) {
            if branch.next_address() == Some(successor) {
                return "conditional_taken_delay_slot";
            }
            if branch.next_address().and_then(|slot| slot.checked_add(4)) == Some(successor) {
                return "conditional_fallthrough_annulled";
            }
        }

        if last.is_some_and(|instruction| {
            instruction.flow == FlowKind::Normal
                && instruction
                    .annotations
                    .iter()
                    .any(|annotation| annotation == "MIPS branch-likely taken-only delay slot")
        }) {
            if last.is_some_and(|instruction| {
                instruction.annotations.iter().any(|annotation| {
                    annotation == "MIPS branch-likely delay slot also has independent entry"
                })
            }) && last.and_then(Instruction::next_address) == Some(successor)
            {
                return "fallthrough";
            }
            return "branch_likely_taken";
        }

        if last.is_some_and(|instruction| {
            instruction.flow == FlowKind::ConditionalJump
                && matches!(
                    instruction.mnemonic.to_ascii_lowercase().as_str(),
                    "beqzalc" | "bnezalc" | "bgezalc" | "bltzalc" | "bgtzalc" | "blezalc"
                )
        }) && last.and_then(Instruction::next_address) == Some(successor)
        {
            return "conditional_call_continuation";
        }

        if last.is_some_and(|instruction| {
            instruction.annotations.iter().any(|annotation| {
                annotation == "MIPS Release 6 compact-branch forbidden-slot unresolved"
            })
        }) && last.and_then(Instruction::next_address) == Some(successor)
        {
            return "conditional_forbidden_slot_unresolved";
        }
        if last.is_some_and(|instruction| {
            instruction.annotations.iter().any(|annotation| {
                annotation == "MIPS Release 6 compact-branch forbidden-slot fallthrough"
            })
        }) && last.and_then(Instruction::next_address) == Some(successor)
        {
            return "conditional_forbidden_slot";
        }
        let delayed_terminator = if self.instructions.len() >= 2 {
            let slot = last.expect("non-empty basic block");
            self.instructions.iter().rev().nth(1).filter(|branch| {
                matches!(
                    branch.flow,
                    FlowKind::ConditionalJump | FlowKind::Jump | FlowKind::Return
                ) && branch.next_address() == Some(slot.address)
                    && slot.flow == FlowKind::Normal
            })
        } else {
            None
        };
        let terminator = delayed_terminator.or(last);

        match terminator.map(|instruction| instruction.flow) {
            Some(FlowKind::ConditionalJump)
                if terminator.is_some_and(|instruction| {
                    matches!(
                        instruction.mnemonic.to_ascii_lowercase().as_str(),
                        "beqzalc" | "bnezalc" | "bgezalc" | "bltzalc" | "bgtzalc" | "blezalc"
                    )
                }) =>
            {
                "conditional_call_continuation"
            }
            Some(FlowKind::ConditionalJump) => {
                if terminator.and_then(|instruction| instruction.target) == Some(successor) {
                    "conditional_taken"
                } else {
                    "conditional_fallthrough"
                }
            }
            Some(FlowKind::Jump) => "branch",
            Some(FlowKind::Normal | FlowKind::Call) => {
                if last.and_then(Instruction::next_address) == Some(successor) {
                    "fallthrough"
                } else {
                    "branch"
                }
            }
            Some(FlowKind::Return | FlowKind::Trap | FlowKind::Invalid) | None => "unknown",
        }
    }

    pub fn json(&self) -> JsonValue {
        JsonValue::object([
            ("start", JsonValue::U64(self.start)),
            ("end", JsonValue::U64(self.end)),
            (
                "instruction_count",
                JsonValue::U64(self.instructions.len() as u64),
            ),
            (
                "instructions",
                JsonValue::array(self.instructions.iter().map(Instruction::json)),
            ),
            (
                "successors",
                JsonValue::array(self.successors.iter().copied().map(JsonValue::U64)),
            ),
            (
                "edges",
                JsonValue::array(self.successors.iter().copied().map(|target| {
                    JsonValue::object([
                        ("to", JsonValue::U64(target)),
                        ("kind", JsonValue::string(self.edge_kind(target))),
                    ])
                })),
            ),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct Function {
    pub address: u64,
    pub name: String,
    pub source: String,
    pub architecture: DisasmArchitecture,
    pub declared_size: Option<u64>,
    pub blocks: Vec<BasicBlock>,
}

impl Function {
    /// A source-origin prior retained for compatibility; it is not the D6
    /// evidence-based confidence score. Use AnalysisReport::confidence_analysis().
    pub fn discovery_confidence_score(&self) -> u8 {
        match self.source.as_str() {
            "entry-point" => 100,
            "symbol" | "symbol-call" | "symbol-indirect-call" => 96,
            "user-entry" => 92,
            "cfg-constant-indirect-call" => 88,
            "direct-call" | "indirect-register-call" | "mips-r6-conditional-compact-call" => 82,
            "prologue-heuristic" => 42,
            _ => 0,
        }
    }

    pub fn discovery_confidence(&self) -> &'static str {
        match self.discovery_confidence_score() {
            80..=100 => "high",
            60..=79 => "medium",
            1..=59 => "low",
            _ => "unknown",
        }
    }

    pub fn discovery_evidence(&self) -> Vec<&'static str> {
        match self.source.as_str() {
            "entry-point" => vec!["format-declared executable entry point"],
            "symbol" => vec!["function symbol table entry"],
            "symbol-call" | "symbol-indirect-call" => {
                vec!["symbol-backed function target", "decoded call reference"]
            }
            "user-entry" => vec!["explicit user-supplied entry address"],
            "direct-call" | "mips-r6-conditional-compact-call" => {
                vec!["decoded direct/conditional compact-call target"]
            }
            "indirect-register-call" => {
                vec!["indirect call target resolved from tracked register constants"]
            }
            "cfg-constant-indirect-call" => vec![
                "indirect call target resolved by CFG register-constant propagation",
                "all incoming paths agreed on the target register value",
            ],
            "prologue-heuristic" => vec![
                "architecture-specific function-entry signature matched",
                "bounded sequential decoding validated the entry sequence",
                "candidate is outside already decoded function instruction ranges",
                "no symbol, call-site, or declared-size evidence corroborates this boundary",
                "heuristic evidence is not proof; embedded code-like data can still match",
            ],
            _ => vec!["discovery source is not classified"],
        }
    }

    /// End of the decoded instruction extent. This is an observed extent, not a
    /// claim that every byte in the interval belongs to the function.
    pub fn decoded_end_address(&self) -> Option<u64> {
        self.blocks
            .iter()
            .flat_map(|block| block.instructions.iter())
            .filter_map(|instruction| instruction.next_address())
            .max()
    }

    pub fn recovered_size(&self) -> Option<u64> {
        self.decoded_end_address()
            .and_then(|end| end.checked_sub(self.address))
    }

    pub fn instruction_count(&self) -> usize {
        self.blocks
            .iter()
            .map(|block| block.instructions.len())
            .sum()
    }

    pub fn json(&self) -> JsonValue {
        JsonValue::object([
            ("address", JsonValue::U64(self.address)),
            ("name", JsonValue::string(self.name.clone())),
            ("discovery", JsonValue::string(self.source.clone())),
            // Deprecated D3 JSON aliases retained for output compatibility.
            // These are source-origin priors, not the D6 evidence confidence.
            ("confidence", JsonValue::string(self.discovery_confidence())),
            (
                "confidence_score",
                JsonValue::U64(u64::from(self.discovery_confidence_score())),
            ),
            (
                "discovery_origin_prior",
                JsonValue::string(self.discovery_confidence()),
            ),
            (
                "discovery_origin_prior_score",
                JsonValue::U64(u64::from(self.discovery_confidence_score())),
            ),
            (
                "boundary_end",
                self.decoded_end_address()
                    .map(JsonValue::U64)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "recovered_size",
                self.recovered_size()
                    .map(JsonValue::U64)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "boundary_evidence",
                JsonValue::array(self.discovery_evidence().into_iter().map(JsonValue::string)),
            ),
            ("architecture", JsonValue::string(self.architecture.label())),
            (
                "declared_size",
                self.declared_size
                    .map(JsonValue::U64)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "instruction_count",
                JsonValue::U64(self.instruction_count() as u64),
            ),
            ("block_count", JsonValue::U64(self.blocks.len() as u64)),
            (
                "blocks",
                JsonValue::array(self.blocks.iter().map(BasicBlock::json)),
            ),
        ])
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CrossReference {
    pub from: u64,
    pub to: u64,
    pub kind: XrefKind,
    pub target_name: Option<String>,
}

impl CrossReference {
    pub fn json(&self) -> JsonValue {
        JsonValue::object([
            ("from", JsonValue::U64(self.from)),
            ("to", JsonValue::U64(self.to)),
            ("kind", JsonValue::string(self.kind.label())),
            (
                "target_name",
                self.target_name
                    .as_ref()
                    .map(|name| JsonValue::string(name.clone()))
                    .unwrap_or(JsonValue::Null),
            ),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct DataSymbol {
    pub address: u64,
    pub name: String,
    /// Byte length for bounded data objects such as recovered strings.
    /// Import addresses and symbols without a known extent use None.
    pub size: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct CodeRegion {
    pub name: String,
    pub file_offset: u64,
    pub virtual_address: u64,
    pub bytes: Vec<u8>,
}

impl CodeRegion {
    pub fn end_address(&self) -> Option<u64> {
        self.virtual_address.checked_add(self.bytes.len() as u64)
    }

    pub fn contains(&self, address: u64) -> bool {
        self.end_address()
            .is_some_and(|end| address >= self.virtual_address && address < end)
    }
}

#[derive(Clone, Debug)]
pub struct FunctionSymbol {
    pub address: u64,
    pub name: String,
    pub size: Option<u64>,
    pub architecture: Option<DisasmArchitecture>,
}

#[derive(Clone, Debug)]
pub struct ExecutableImage {
    pub path: String,
    pub format: String,
    pub architecture: DisasmArchitecture,
    pub endianness: Endianness,
    pub entrypoint: Option<u64>,
    pub entrypoint_architecture: Option<DisasmArchitecture>,
    pub regions: Vec<CodeRegion>,
    pub symbols: Vec<FunctionSymbol>,
    pub data_symbols: Vec<DataSymbol>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, Debug)]
pub struct AnalysisLimits {
    pub max_functions: usize,
    pub max_blocks: usize,
    pub max_instructions: usize,
}

impl Default for AnalysisLimits {
    fn default() -> Self {
        Self {
            max_functions: 512,
            max_blocks: 8192,
            max_instructions: 250_000,
        }
    }
}

#[derive(Clone, Debug)]
pub struct AnalysisReport {
    pub path: String,
    pub format: String,
    pub architecture: DisasmArchitecture,
    pub endianness: Endianness,
    pub entrypoint: Option<u64>,
    pub functions: Vec<Function>,
    pub cross_references: Vec<CrossReference>,
    pub diagnostics: Vec<String>,
    pub limits_reached: bool,
}

impl AnalysisReport {
    pub fn instruction_count(&self) -> usize {
        self.functions.iter().map(Function::instruction_count).sum()
    }

    pub fn block_count(&self) -> usize {
        self.functions
            .iter()
            .map(|function| function.blocks.len())
            .sum()
    }

    pub fn data_flow(&self) -> super::dataflow::DataFlowReport {
        super::dataflow::analyze(self)
    }

    /// Build bidirectional address and function-level cross-reference indexes.
    pub fn cross_reference_analysis(&self) -> super::xref::CrossReferenceReport {
        let data_flow = self.data_flow();
        super::xref::analyze(self, &data_flow)
    }

    /// Build a transparent D6 evidence-based confidence report.
    pub fn confidence_analysis(&self) -> super::confidence::AnalysisConfidenceReport {
        let data_flow = self.data_flow();
        let cross_references = super::xref::analyze(self, &data_flow);
        super::confidence::analyze(self, &data_flow, &cross_references)
    }

    /// Validate consistency between decoded instructions, data flow, xrefs and D6 confidence.
    pub fn validation_report(&self) -> super::validation::AnalysisValidationReport {
        let data_flow = self.data_flow();
        let cross_references = super::xref::analyze(self, &data_flow);
        let confidence = super::confidence::analyze(self, &data_flow, &cross_references);
        super::validation::validate(self, &data_flow, &cross_references, &confidence)
    }

    /// Build an interprocedural call graph with D6 function-boundary confidence.
    pub fn call_graph(&self) -> super::callgraph::CallGraphReport {
        let data_flow = self.data_flow();
        let cross_references = super::xref::analyze(self, &data_flow);
        let confidence = super::confidence::analyze(self, &data_flow, &cross_references);
        super::callgraph::analyze_with_confidence(self, &cross_references, &confidence)
    }

    pub fn json(&self) -> JsonValue {
        let data_flow = self.data_flow();
        let cross_reference_analysis = super::xref::analyze(self, &data_flow);
        let analysis_confidence =
            super::confidence::analyze(self, &data_flow, &cross_reference_analysis);
        let call_graph = super::callgraph::analyze_with_confidence(
            self,
            &cross_reference_analysis,
            &analysis_confidence,
        );
        JsonValue::object([
            ("schema_version", JsonValue::string("1")),
            ("command", JsonValue::string("disasm")),
            ("file", JsonValue::string(self.path.clone())),
            ("format", JsonValue::string(self.format.clone())),
            ("architecture", JsonValue::string(self.architecture.label())),
            (
                "endianness",
                JsonValue::string(match self.endianness {
                    Endianness::Little => "little",
                    Endianness::Big => "big",
                }),
            ),
            (
                "entrypoint",
                self.entrypoint
                    .map(JsonValue::U64)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "function_count",
                JsonValue::U64(self.functions.len() as u64),
            ),
            ("block_count", JsonValue::U64(self.block_count() as u64)),
            (
                "instruction_count",
                JsonValue::U64(self.instruction_count() as u64),
            ),
            (
                "functions",
                JsonValue::array(self.functions.iter().map(Function::json)),
            ),
            (
                "cross_references",
                JsonValue::array(self.cross_references.iter().map(CrossReference::json)),
            ),
            ("cross_reference_analysis", cross_reference_analysis.json()),
            ("analysis_confidence", analysis_confidence.json()),
            ("analysis_validation", super::validation::validate(
                self,
                &data_flow,
                &cross_reference_analysis,
                &analysis_confidence,
            ).json()),
            ("call_graph", call_graph.json()),
            ("data_flow", data_flow.json()),
            (
                "diagnostics",
                JsonValue::array(self.diagnostics.iter().cloned().map(JsonValue::string)),
            ),
            ("limits_reached", JsonValue::Bool(self.limits_reached)),
            ("complete", JsonValue::Bool(false)),
        ])
    }

    pub fn text(&self) -> String {
        let mut output = String::new();
        output.push_str("HexForge - Static Disassembly and CFG Analysis\n");
        output.push_str(&format!("File: {}\n", self.path));
        output.push_str(&format!(
            "Format: {} | Architecture: {} | Endian: {:?}\n",
            self.format,
            self.architecture.label(),
            self.endianness
        ));
        if let Some(entrypoint) = self.entrypoint {
            output.push_str(&format!("Entry point: 0x{entrypoint:X}\n"));
        }
        output.push_str(&format!(
            "Functions: {} | Basic blocks: {} | Instructions: {} | Cross-references: {}\n",
            self.functions.len(),
            self.block_count(),
            self.instruction_count(),
            self.cross_references.len()
        ));
        let data_flow = self.data_flow();
        let cross_reference_analysis = super::xref::analyze(self, &data_flow);
        let analysis_confidence =
            super::confidence::analyze(self, &data_flow, &cross_reference_analysis);
        let call_graph = super::callgraph::analyze_with_confidence(
            self,
            &cross_reference_analysis,
            &analysis_confidence,
        );
        output.push_str("\nData-flow intelligence\n");
        output.push_str(&data_flow.text_summary());
        output.push_str("\nCross-reference intelligence\n");
        output.push_str(&cross_reference_analysis.text_summary());
        output.push_str("\nEvidence-based confidence\n");
        output.push_str(&analysis_confidence.text_summary());
        output.push_str(&analysis_confidence.text_details(200));
        output.push_str("\nCall-graph intelligence\n");
        output.push_str(&call_graph.text_summary());
        for function in &self.functions {
            if let Some(confidence) = analysis_confidence.function(function.address) {
                output.push_str(&format!(
                    "\nFunction {} (0x{:X}) [{} | D6 confidence: {} {}/100 | discovery-origin prior: {} {}/100]\n",
                    function.name,
                    function.address,
                    function.source,
                    confidence.level.label(),
                    confidence.score,
                    function.discovery_confidence(),
                    function.discovery_confidence_score()
                ));
            } else {
                output.push_str(&format!(
                    "\nFunction {} (0x{:X}) [{} | D6 confidence: unknown | discovery-origin prior: {} {}/100]\n",
                    function.name,
                    function.address,
                    function.source,
                    function.discovery_confidence(),
                    function.discovery_confidence_score()
                ));
            }
            if let Some(end) = function.decoded_end_address() {
                output.push_str(&format!(
                    "  Observed decoded extent: 0x{:X} ({} bytes from entry; not a declared function size)\n",
                    end,
                    function.recovered_size().unwrap_or_default()
                ));
            }
            for evidence in function.discovery_evidence() {
                output.push_str(&format!("  Boundary evidence: {}\n", evidence));
            }
            for block in &function.blocks {
                output.push_str(&format!(
                    "  Block 0x{:X} -> [{}]\n",
                    block.start,
                    block
                        .successors
                        .iter()
                        .map(|value| format!("0x{value:X}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                for instruction in &block.instructions {
                    output.push_str("    ");
                    output.push_str(&instruction.formatted());
                    output.push('\n');
                }
            }
        }
        if !self.cross_references.is_empty() {
            output.push_str("\nCross-references\n");
            for xref in &self.cross_references {
                output.push_str(&format!(
                    "  0x{:X} -> 0x{:X} ({})\n",
                    xref.from,
                    xref.to,
                    xref.kind.label()
                ));
            }
        }
        if !self.diagnostics.is_empty() {
            output.push_str("\nDiagnostics\n");
            for diagnostic in &self.diagnostics {
                output.push_str(&format!("  - {diagnostic}\n"));
            }
        }
        output.push_str("\nStatic disassembly is evidence-based. Indirect control-flow targets and stripped/undiscovered functions may remain unresolved.\n");
        output
    }

    pub fn assembly(&self) -> String {
        let mut output = String::new();
        output.push_str("# HexForge static disassembly listing\n");
        output.push_str(&format!("# File: {}\n", self.path));
        output.push_str(&format!(
            "# Architecture: {} | Endianness: {:?}\n\n",
            self.architecture.label(),
            self.endianness
        ));
        if matches!(
            self.architecture,
            DisasmArchitecture::X86_16 | DisasmArchitecture::X86_32 | DisasmArchitecture::X86_64
        ) {
            output.push_str(".intel_syntax noprefix\n");
        } else if matches!(
            self.architecture,
            DisasmArchitecture::Arm | DisasmArchitecture::Thumb
        ) {
            output.push_str(".syntax unified\n");
        }
        output.push_str(".section .text\n\n");

        for function in &self.functions {
            let function_label = assembly_label(&function.name, function.address);
            output.push_str(&format!(".globl {function_label}\n{function_label}:\n"));
            let block_labels = function
                .blocks
                .iter()
                .map(|block| (block.start, format!(".Lhexforge_{:X}", block.start)))
                .collect::<BTreeMap<_, _>>();
            for block in &function.blocks {
                let label = block_labels
                    .get(&block.start)
                    .cloned()
                    .unwrap_or_else(|| format!(".Lhexforge_{:X}", block.start));
                output.push_str(&format!("{label}:\n"));
                for instruction in &block.instructions {
                    let mut operands = instruction.operands.clone();
                    if let Some(target) = instruction.target {
                        if let Some(label) = block_labels.get(&target) {
                            operands = operands.replace(&format!("0x{target:x}"), label);
                            operands = operands.replace(&format!("0x{target:X}"), label);
                        }
                    }
                    if operands.is_empty() {
                        output.push_str(&format!("    {}\n", instruction.mnemonic));
                    } else {
                        output.push_str(&format!("    {} {}\n", instruction.mnemonic, operands));
                    }
                }
            }
            output.push('\n');
        }
        output
    }

    pub fn call_graph_dot(&self) -> String {
        let graph = self.call_graph();
        let mut output = String::from(
            "digraph HexForgeCallGraph {\n  graph [rankdir=LR];\n  node [fontname=\"monospace\"];\n",
        );

        for node in &graph.nodes {
            let node_id = match node.kind {
                super::callgraph::CallGraphNodeKind::Function => format!("f{:X}", node.address),
                super::callgraph::CallGraphNodeKind::Import => format!("imp{:X}", node.address),
                super::callgraph::CallGraphNodeKind::UnresolvedTarget => {
                    format!("unresolved{:X}", node.address)
                }
            };
            let name = node.name.as_deref().unwrap_or(match node.kind {
                super::callgraph::CallGraphNodeKind::Function => "function",
                super::callgraph::CallGraphNodeKind::Import => "import",
                super::callgraph::CallGraphNodeKind::UnresolvedTarget => "unresolved target",
            });
            let shape = match node.kind {
                super::callgraph::CallGraphNodeKind::Function => "box",
                super::callgraph::CallGraphNodeKind::Import => "diamond",
                super::callgraph::CallGraphNodeKind::UnresolvedTarget => "octagon",
            };
            let confidence = node
                .confidence_score
                .map(|score| {
                    let level = node.confidence_level.as_deref().unwrap_or("unknown");
                    format!("\\nconfidence {score}/100 ({level})")
                })
                .unwrap_or_default();
            let recursive = if node.recursive { ",peripheries=2" } else { "" };
            output.push_str(&format!(
                "  {node_id} [shape={shape},label=\"{}\\n0x{:X}{confidence}\"{recursive}];\n",
                escape_dot(name),
                node.address
            ));
        }

        for edge in &graph.edges {
            let source = format!("f{:X}", edge.from);
            let target = match edge.target_kind {
                super::callgraph::CallGraphNodeKind::Function => format!("f{:X}", edge.to),
                super::callgraph::CallGraphNodeKind::Import => format!("imp{:X}", edge.to),
                super::callgraph::CallGraphNodeKind::UnresolvedTarget => {
                    format!("unresolved{:X}", edge.to)
                }
            };
            let style = match edge.kind {
                XrefKind::Import => "dotted",
                XrefKind::TailCall => "dashed",
                _ if edge.target_kind
                    == super::callgraph::CallGraphNodeKind::UnresolvedTarget =>
                {
                    "dashed"
                }
                _ => "solid",
            };
            let confidence_label = edge
                .confidence_score
                .map(|score| {
                    let level = edge.confidence_level.as_deref().unwrap_or("unknown");
                    format!(" | D6 confidence {score}/100 ({level})")
                })
                .unwrap_or_default();
            output.push_str(&format!(
                "  {source} -> {target} [label=\"{} ({} sites){confidence_label}\",style={style}];\n",
                edge.kind.label(),
                edge.reference_count
            ));
        }
        output.push_str("}\n");
        output
    }

    pub fn dot(&self) -> String {
        let mut output = String::from("digraph HexForgeCFG {\n  graph [rankdir=TB];\n  node [shape=box,fontname=\"monospace\"];\n");
        for function in &self.functions {
            output.push_str(&format!(
                "  subgraph cluster_{:X} {{ label=\"{} (0x{:X})\";\n",
                function.address,
                escape_dot(&function.name),
                function.address
            ));
            for block in &function.blocks {
                let label = block
                    .instructions
                    .iter()
                    .map(|instruction| {
                        let text = if instruction.operands.is_empty() {
                            instruction.mnemonic.clone()
                        } else {
                            format!("{} {}", instruction.mnemonic, instruction.operands)
                        };
                        escape_dot(&format!("{:X}: {text}", instruction.address))
                    })
                    .collect::<Vec<_>>()
                    .join("\\l");
                output.push_str(&format!(
                    "    n{:X} [label=\"{}\\l\"];\n",
                    block.start, label
                ));
            }
            output.push_str("  }\n");
        }
        for function in &self.functions {
            for block in &function.blocks {
                for successor in &block.successors {
                    output.push_str(&format!(
                        "  n{:X} -> n{:X} [label=\"{}\"];\n",
                        block.start,
                        successor,
                        block.edge_kind(*successor)
                    ));
                }
            }
        }
        output.push_str("}\n");
        output
    }
}

fn assembly_label(name: &str, address: u64) -> String {
    let mut label = name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '_' | '.' | '$') {
                character
            } else {
                '_'
            }
        })
        .collect::<String>();
    if label.is_empty() || label.as_bytes()[0].is_ascii_digit() {
        label.insert(0, '_');
    }
    if label == "_" {
        format!("sub_{address:X}")
    } else {
        label
    }
}

fn escape_dot(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::{DisasmArchitecture, Function};

    fn function(source: &str) -> Function {
        Function {
            address: 0x1000,
            name: "test_function".to_string(),
            source: source.to_string(),
            architecture: DisasmArchitecture::X86_64,
            declared_size: None,
            blocks: Vec::new(),
        }
    }

    #[test]
    fn classifies_cfg_successors_as_taken_fallthrough_and_branch_edges() {
        use super::{BasicBlock, FlowKind, Instruction};

        let branch = Instruction {
            file_offset: 0,
            address: 0x1000,
            size: 4,
            instruction_id: 0,
            bytes: vec![0; 4],
            mnemonic: "b.eq".to_string(),
            operands: "0x2000".to_string(),
            operand_details: Vec::new(),
            registers_read: Vec::new(),
            registers_written: Vec::new(),
            groups: Vec::new(),
            annotations: Vec::new(),
            flow: FlowKind::ConditionalJump,
            target: Some(0x2000),
        };
        let block = BasicBlock {
            start: 0x1000,
            end: 0x1004,
            instructions: vec![branch],
            successors: vec![0x1004, 0x2000],
        };
        assert_eq!(block.edge_kind(0x2000), "conditional_taken");
        assert_eq!(block.edge_kind(0x1004), "conditional_fallthrough");
        let json = block.json().to_json();
        assert!(json.contains("conditional_taken"));
        assert!(json.contains("conditional_fallthrough"));
    }

    #[test]
    fn labels_function_discovery_confidence_by_evidence_source() {
        for source in [
            "entry-point",
            "symbol",
            "symbol-call",
            "symbol-indirect-call",
            "user-entry",
        ] {
            assert_eq!(function(source).discovery_confidence(), "high");
        }
        for source in [
            "direct-call",
            "indirect-register-call",
        ] {
            assert_eq!(function(source).discovery_confidence(), "high");
        }
        assert_eq!(
            function("cfg-constant-indirect-call").discovery_confidence(),
            "high"
        );
        assert_eq!(function("prologue-heuristic").discovery_confidence(), "low");
        assert_eq!(function("unclassified").discovery_confidence(), "unknown");
    }

    #[test]
    fn json_report_exposes_heuristic_boundary_evidence_and_low_confidence() {
        let json = function("prologue-heuristic").json().to_json();
        assert!(json.contains("\"confidence\":\"low\""));
        assert!(json.contains("\"discovery\":\"prologue-heuristic\""));
        assert!(json.contains("architecture-specific function-entry signature matched"));
        assert!(json.contains("no symbol, call-site, or declared-size evidence corroborates this boundary"));
    }

    #[test]
    fn cfg_resolved_indirect_calls_are_not_mislabeled_unknown() {
        let function = function("cfg-constant-indirect-call");
        assert_eq!(function.discovery_confidence_score(), 88);
        assert_eq!(function.discovery_confidence(), "high");
        let json = function.json().to_json();
        assert!(json.contains("\"confidence\":\"high\""));
        assert!(json.contains("\"confidence_score\":100"));
        assert!(json.contains("\"discovery_origin_prior\":\"high\""));
        assert!(json.contains("all incoming paths agreed on the target register value"));
    }

    #[test]
    fn exposes_numeric_discovery_confidence_and_observed_boundary_extent() {
        use super::{BasicBlock, DisasmArchitecture, FlowKind, Function, Instruction};
        let instruction = Instruction {
            file_offset: 0,
            address: 0x1000,
            size: 3,
            instruction_id: 0,
            bytes: vec![0x55, 0x48, 0x89],
            mnemonic: "push".to_string(),
            operands: "rbp".to_string(),
            operand_details: Vec::new(),
            registers_read: Vec::new(),
            registers_written: Vec::new(),
            groups: Vec::new(),
            annotations: Vec::new(),
            flow: FlowKind::Normal,
            target: None,
        };
        let function = Function {
            address: 0x1000,
            name: "sub_1000".to_string(),
            source: "prologue-heuristic".to_string(),
            architecture: DisasmArchitecture::X86_64,
            declared_size: None,
            blocks: vec![BasicBlock {
                start: 0x1000,
                end: 0x1003,
                instructions: vec![instruction],
                successors: Vec::new(),
            }],
        };
        assert_eq!(function.discovery_confidence_score(), 42);
        assert_eq!(function.discovery_confidence(), "low");
        assert_eq!(function.decoded_end_address(), Some(0x1003));
        assert_eq!(function.recovered_size(), Some(3));
        let json = function.json().to_json();
        assert!(json.contains("\"discovery_origin_prior_score\":42"));
        assert!(json.contains("\"boundary_end\":4099"));
        assert!(json.contains("\"recovered_size\":3"));
    }

}
