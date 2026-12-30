//! Interprocedural-facing data-flow summaries built from decoded CFGs.
//!
//! The analysis is deliberately conservative: reaching definitions are unioned at
//! CFG joins, calls invalidate tracked register definitions, and unresolved memory
//! expressions are reported as indirect rather than being assigned guessed addresses.

use super::cfg::propagate_register_constants;
use super::model::{
    AnalysisReport, BasicBlock, CrossReference, DisasmArchitecture, FlowKind, Function,
    Instruction, XrefKind,
};
use crate::output::JsonValue;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

const MAX_DEFINITIONS_PER_REGISTER: usize = 32;
const MAX_REGISTER_DEPENDENCIES: usize = 100_000;
const MAX_CONSTANT_FACTS: usize = 100_000;
const MAX_MEMORY_ACCESS_FACTS: usize = 100_000;

type DefinitionState = BTreeMap<String, BTreeSet<u64>>;

#[derive(Clone, Debug)]
pub struct RegisterDependency {
    pub function_address: u64,
    pub definition: u64,
    pub use_site: u64,
    pub register: String,
}

#[derive(Clone, Debug)]
pub struct ConstantValueFact {
    pub function_address: u64,
    pub instruction_address: u64,
    pub register: String,
    pub value: u64,
}

#[derive(Clone, Debug)]
pub struct MemoryAccess {
    pub function_address: u64,
    pub instruction_address: u64,
    pub operation: String,
    pub region: String,
    pub base_register: Option<String>,
    pub index_register: Option<String>,
    /// Displacement relative to the decoded base register, not necessarily
    /// normalized to the function-entry stack pointer.
    pub relative_offset: Option<i64>,
    pub target: Option<u64>,
    pub symbol: Option<String>,
    pub evidence: String,
}

#[derive(Clone, Debug)]
pub struct StackVariable {
    pub function_address: u64,
    pub base_register: String,
    pub relative_offset: i64,
    pub read_count: usize,
    pub write_count: usize,
    pub access_sites: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct ReturnValueDefinition {
    pub function_address: u64,
    pub return_site: u64,
    pub register: String,
    pub definitions: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct CallArgumentFlow {
    pub caller_function: u64,
    pub callee_function: u64,
    pub call_site: u64,
    pub argument_index: usize,
    pub argument_register: String,
    pub definition_sites: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct FunctionDataFlow {
    pub function_address: u64,
    pub entry_register_inputs: Vec<String>,
    pub abi_argument_register_inputs: Vec<String>,
    pub register_dependencies: Vec<RegisterDependency>,
    pub constant_values: Vec<ConstantValueFact>,
    pub memory_accesses: Vec<MemoryAccess>,
    pub stack_variables: Vec<StackVariable>,
    pub return_value_definitions: Vec<ReturnValueDefinition>,
    pub call_argument_flows: Vec<CallArgumentFlow>,
}

#[derive(Clone, Debug)]
pub struct SharedMemoryRelationship {
    pub address: u64,
    pub symbol: Option<String>,
    pub functions: Vec<u64>,
    pub reference_count: usize,
}

#[derive(Clone, Debug)]
pub struct DataFlowReport {
    pub functions: Vec<FunctionDataFlow>,
    pub shared_memory: Vec<SharedMemoryRelationship>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
}

impl DataFlowReport {
    pub fn register_dependency_count(&self) -> usize {
        self.functions
            .iter()
            .map(|function| function.register_dependencies.len())
            .sum()
    }

    pub fn constant_fact_count(&self) -> usize {
        self.functions
            .iter()
            .map(|function| function.constant_values.len())
            .sum()
    }

    pub fn memory_access_count(&self) -> usize {
        self.functions
            .iter()
            .map(|function| function.memory_accesses.len())
            .sum()
    }

    pub fn stack_variable_count(&self) -> usize {
        self.functions
            .iter()
            .map(|function| function.stack_variables.len())
            .sum()
    }

    pub fn json(&self) -> JsonValue {
        JsonValue::object([
            ("schema_version", JsonValue::U64(1)),
            (
                "method",
                JsonValue::string("cfg_reaching_definitions_and_constant_propagation"),
            ),
            (
                "function_count",
                JsonValue::U64(self.functions.len() as u64),
            ),
            (
                "register_dependency_count",
                JsonValue::U64(self.register_dependency_count() as u64),
            ),
            (
                "constant_fact_count",
                JsonValue::U64(self.constant_fact_count() as u64),
            ),
            (
                "memory_access_count",
                JsonValue::U64(self.memory_access_count() as u64),
            ),
            (
                "stack_variable_count",
                JsonValue::U64(self.stack_variable_count() as u64),
            ),
            (
                "functions",
                JsonValue::array(self.functions.iter().map(function_json)),
            ),
            (
                "shared_memory_relationships",
                JsonValue::array(self.shared_memory.iter().map(shared_memory_json)),
            ),
            ("truncated", JsonValue::Bool(self.truncated)),
            (
                "diagnostics",
                JsonValue::array(self.diagnostics.iter().cloned().map(JsonValue::string)),
            ),
        ])
    }

    pub fn text_summary(&self) -> String {
        format!(
            "Data-flow intelligence: {} register dependencies | {} known constants | {} memory accesses | {} stack slots | {} cross-function shared-memory relationships{}\n",
            self.register_dependency_count(),
            self.constant_fact_count(),
            self.memory_access_count(),
            self.stack_variable_count(),
            self.shared_memory.len(),
            if self.truncated { " | partial" } else { "" }
        )
    }
}

pub fn analyze(report: &AnalysisReport) -> DataFlowReport {
    let mut diagnostics = Vec::new();
    let mut truncated = report.limits_reached;
    if report.limits_reached {
        diagnostics.push(
            "CFG analysis reached one or more resource limits; data-flow results may be incomplete"
                .to_string(),
        );
    }

    let mut functions = Vec::with_capacity(report.functions.len());
    let mut dependency_budget = MAX_REGISTER_DEPENDENCIES;
    let mut constant_budget = MAX_CONSTANT_FACTS;
    let mut memory_budget = MAX_MEMORY_ACCESS_FACTS;

    for function in &report.functions {
        functions.push(analyze_function(
            function,
            &report.format,
            &report.cross_references,
            &mut dependency_budget,
            &mut constant_budget,
            &mut memory_budget,
            &mut truncated,
            &mut diagnostics,
        ));
    }

    let shared_memory = shared_memory_relationships(&functions);
    DataFlowReport {
        functions,
        shared_memory,
        truncated,
        diagnostics,
    }
}

fn analyze_function(
    function: &Function,
    binary_format: &str,
    cross_references: &[CrossReference],
    dependency_budget: &mut usize,
    constant_budget: &mut usize,
    memory_budget: &mut usize,
    truncated: &mut bool,
    diagnostics: &mut Vec<String>,
) -> FunctionDataFlow {
    let blocks = function
        .blocks
        .iter()
        .map(|block| (block.start, block))
        .collect::<BTreeMap<_, _>>();
    let entry = if blocks.contains_key(&function.address) {
        function.address
    } else {
        blocks.keys().next().copied().unwrap_or(function.address)
    };

    let mut predecessors = BTreeMap::<u64, BTreeSet<u64>>::new();
    for block in &function.blocks {
        predecessors.entry(block.start).or_default();
        for successor in &block.successors {
            if blocks.contains_key(successor) {
                predecessors.entry(*successor).or_default().insert(block.start);
            }
        }
    }

    let mut incoming = BTreeMap::<u64, DefinitionState>::new();
    let mut outgoing = BTreeMap::<u64, DefinitionState>::new();
    let mut worklist = VecDeque::new();
    let mut queued = HashSet::new();
    for block in &function.blocks {
        incoming.insert(block.start, DefinitionState::new());
        outgoing.insert(block.start, DefinitionState::new());
        worklist.push_back(block.start);
        queued.insert(block.start);
    }

    let step_limit = function.blocks.len().saturating_mul(64).max(128);
    let mut steps = 0_usize;
    while let Some(block_address) = worklist.pop_front() {
        queued.remove(&block_address);
        steps = steps.saturating_add(1);
        if steps > step_limit {
            *truncated = true;
            diagnostics.push(format!(
                "reaching-definition iteration budget exhausted for function 0x{:X}",
                function.address
            ));
            break;
        }
        let Some(block) = blocks.get(&block_address) else {
            continue;
        };
        let mut new_incoming = DefinitionState::new();
        if block_address == entry {
            // Preserve the external function-entry path even when a loop has a
            // back-edge to the entry block.
        }
        if let Some(preds) = predecessors.get(&block_address) {
            for predecessor in preds {
                if let Some(state) = outgoing.get(predecessor) {
                    merge_definition_states(&mut new_incoming, state, truncated);
                }
            }
        }
        let new_outgoing = transfer_block(block, new_incoming.clone(), function.architecture);

        let input_changed = incoming.get(&block_address) != Some(&new_incoming);
        let output_changed = outgoing.get(&block_address) != Some(&new_outgoing);
        if input_changed {
            incoming.insert(block_address, new_incoming);
        }
        if output_changed {
            outgoing.insert(block_address, new_outgoing);
            for successor in &block.successors {
                if blocks.contains_key(successor) && queued.insert(*successor) {
                    worklist.push_back(*successor);
                }
            }
        }
    }

    let mut dependencies = BTreeSet::<(u64, u64, String)>::new();
    let mut entry_inputs = BTreeSet::new();
    let mut before_instruction = HashMap::<u64, DefinitionState>::new();
    for block in &function.blocks {
        let mut state = incoming.get(&block.start).cloned().unwrap_or_default();
        for instruction in &block.instructions {
            if matches!(instruction.flow, FlowKind::Call | FlowKind::Return) {
                before_instruction.insert(instruction.address, state.clone());
            }
            for raw_register in &instruction.registers_read {
                let Some(register) = normalize_register(raw_register) else {
                    continue;
                };
                let family = register_family(&register, function.architecture);
                match state.get(&family) {
                    Some(definitions) if !definitions.is_empty() => {
                        for definition in definitions {
                            if *dependency_budget == 0 {
                                *truncated = true;
                                break;
                            }
                            dependencies.insert((
                                *definition,
                                instruction.address,
                                register.clone(),
                            ));
                            *dependency_budget = dependency_budget.saturating_sub(1);
                        }
                    }
                    _ if block.start == entry => {
                        entry_inputs.insert(register);
                    }
                    _ => {}
                }
            }
            apply_instruction_definitions(&mut state, instruction, function.architecture);
        }
    }

    let register_dependencies = dependencies
        .into_iter()
        .map(|(definition, use_site, register)| RegisterDependency {
            function_address: function.address,
            definition,
            use_site,
            register,
        })
        .collect::<Vec<_>>();
    let abi_arguments = abi_argument_registers(function.architecture, binary_format);
    let abi_argument_register_inputs = entry_inputs
        .iter()
        .filter(|register| {
            let family = register_family(register, function.architecture);
            abi_arguments
                .iter()
                .any(|argument| register_family(argument, function.architecture) == family)
        })
        .cloned()
        .collect::<Vec<_>>();

    let instructions = function
        .blocks
        .iter()
        .flat_map(|block| block.instructions.iter())
        .map(|instruction| (instruction.address, instruction.clone()))
        .collect::<BTreeMap<_, _>>();
    let mut call_argument_flows = Vec::new();
    if !abi_arguments.is_empty() {
        for instruction in instructions
            .values()
            .filter(|instruction| instruction.flow == FlowKind::Call)
        {
            let Some(state) = before_instruction.get(&instruction.address) else {
                continue;
            };
            for reference in cross_references.iter().filter(|reference| {
                reference.from == instruction.address && reference.kind == XrefKind::Call
            }) {
                for (argument_index, argument_register) in abi_arguments.iter().enumerate() {
                    let family = register_family(argument_register, function.architecture);
                    let Some(definitions) = state.get(&family).filter(|sites| !sites.is_empty()) else {
                        continue;
                    };
                    call_argument_flows.push(CallArgumentFlow {
                        caller_function: function.address,
                        callee_function: reference.to,
                        call_site: instruction.address,
                        argument_index,
                        argument_register: argument_register.clone(),
                        definition_sites: definitions.iter().copied().collect(),
                    });
                }
            }
        }
    }

    let (constant_states, constants_limited) =
        propagate_register_constants(&instructions, entry, function.architecture);
    if constants_limited {
        *truncated = true;
        diagnostics.push(format!(
            "constant-propagation budget exhausted for function 0x{:X}",
            function.address
        ));
    }
    let mut constant_values = Vec::new();
    let mut ordered_constant_states = constant_states.into_iter().collect::<Vec<_>>();
    ordered_constant_states.sort_by_key(|(address, _)| *address);
    for (instruction_address, state) in ordered_constant_states {
        let mut registers = state.into_iter().collect::<Vec<_>>();
        registers.sort_by(|left, right| left.0.cmp(&right.0));
        for (register, value) in registers {
            if *constant_budget == 0 {
                *truncated = true;
                break;
            }
            constant_values.push(ConstantValueFact {
                function_address: function.address,
                instruction_address,
                register,
                value,
            });
            *constant_budget = constant_budget.saturating_sub(1);
        }
    }

    let resolved_data_sources = cross_references
        .iter()
        .filter(|reference| {
            reference.kind == XrefKind::Data && instructions.contains_key(&reference.from)
        })
        .map(|reference| reference.from)
        .collect::<HashSet<_>>();
    let mut memory_accesses = Vec::new();
    let mut stack_variables = BTreeMap::<(String, i64), StackVariableAccumulator>::new();
    for block in &function.blocks {
        for instruction in &block.instructions {
            if let Some(parsed) = parse_memory_operand(&instruction.operands) {
                let operation = memory_operation(instruction, parsed.operand_index);
                if parsed.index_register.is_none()
                    && is_stack_register(
                        parsed.base_register.as_deref().unwrap_or_default(),
                        function.architecture,
                    )
                {
                    if *memory_budget == 0 {
                        *truncated = true;
                        break;
                    }
                    let base = parsed.base_register.clone().unwrap_or_default();
                    memory_accesses.push(MemoryAccess {
                        function_address: function.address,
                        instruction_address: instruction.address,
                        operation: operation.to_string(),
                        region: if operation == "address-only" {
                            "address-computation".to_string()
                        } else {
                            "stack-relative".to_string()
                        },
                        base_register: Some(base.clone()),
                        index_register: None,
                        relative_offset: parsed.displacement,
                        target: None,
                        symbol: None,
                        evidence: "decoded stack-relative memory operand".to_string(),
                    });
                    if operation != "address-only" {
                        if let Some(offset) = parsed.displacement {
                            let accumulator = stack_variables
                                .entry((base, offset))
                                .or_default();
                            match operation {
                                "read" => accumulator.read_count += 1,
                                "write" => accumulator.write_count += 1,
                                "read_write" => {
                                    accumulator.read_count += 1;
                                    accumulator.write_count += 1;
                                }
                                _ => {}
                            }
                            accumulator.access_sites.insert(instruction.address);
                        }
                    }
                    *memory_budget = memory_budget.saturating_sub(1);
                } else {
                    let has_resolved_xref = resolved_data_sources.contains(&instruction.address);
                    if !has_resolved_xref {
                        if *memory_budget == 0 {
                            *truncated = true;
                            break;
                        }
                        memory_accesses.push(MemoryAccess {
                            function_address: function.address,
                            instruction_address: instruction.address,
                            operation: operation.to_string(),
                            region: "indirect".to_string(),
                            base_register: parsed.base_register,
                            index_register: parsed.index_register,
                            relative_offset: parsed.displacement,
                            target: None,
                            symbol: None,
                            evidence: "memory operand decoded but effective address is unresolved"
                                .to_string(),
                        });
                        *memory_budget = memory_budget.saturating_sub(1);
                    }
                }
            }
            if let Some(operation) = implicit_stack_operation(instruction, function.architecture) {
                if *memory_budget == 0 {
                    *truncated = true;
                    break;
                }
                memory_accesses.push(MemoryAccess {
                    function_address: function.address,
                    instruction_address: instruction.address,
                    operation: operation.to_string(),
                    region: "implicit-stack".to_string(),
                    base_register: Some(stack_pointer_register(function.architecture).to_string()),
                    index_register: None,
                    relative_offset: None,
                    target: None,
                    symbol: None,
                    evidence: "implicit stack effect inferred from instruction semantics".to_string(),
                });
                *memory_budget = memory_budget.saturating_sub(1);
            }
        }
    }

    for reference in cross_references.iter().filter(|reference| {
        reference.kind == XrefKind::Data
            && instructions.contains_key(&reference.from)
    }) {
        if *memory_budget == 0 {
            *truncated = true;
            break;
        }
        let instruction = &instructions[&reference.from];
        let operation = parse_memory_operand(&instruction.operands)
            .map(|parsed| memory_operation(instruction, parsed.operand_index))
            .unwrap_or_else(|| operation_from_mnemonic(instruction).to_string());
        let evidence = if instruction
            .annotations
            .iter()
            .any(|annotation| annotation.contains("inferred across CFG"))
        {
            "CFG register-constant propagation".to_string()
        } else if instruction
            .annotations
            .iter()
            .any(|annotation| annotation.contains("inferred"))
        {
            "straight-line register-constant propagation".to_string()
        } else {
            "decoder-resolved data reference".to_string()
        };
        memory_accesses.push(MemoryAccess {
            function_address: function.address,
            instruction_address: reference.from,
            operation,
            region: "resolved-data".to_string(),
            base_register: parsed_memory
                .as_ref()
                .and_then(|parsed| parsed.base_register.clone()),
            index_register: parsed_memory
                .as_ref()
                .and_then(|parsed| parsed.index_register.clone()),
            relative_offset: parsed_memory
                .as_ref()
                .and_then(|parsed| parsed.displacement),
            target: Some(reference.to),
            symbol: reference.target_name.clone(),
            evidence,
        });
        *memory_budget = memory_budget.saturating_sub(1);
    }

    let stack_variables = stack_variables
        .into_iter()
        .map(|((base_register, relative_offset), accumulator)| StackVariable {
            function_address: function.address,
            base_register,
            relative_offset,
            read_count: accumulator.read_count,
            write_count: accumulator.write_count,
            access_sites: accumulator.access_sites.into_iter().collect(),
        })
        .collect::<Vec<_>>();

    let return_register = return_value_register(function.architecture);
    let return_family = register_family(return_register, function.architecture);
    let mut return_value_definitions = Vec::new();
    for block in &function.blocks {
        for instruction in &block.instructions {
            if instruction.flow != FlowKind::Return {
                continue;
            }
            let definitions = before_instruction
                .get(&instruction.address)
                .and_then(|state| state.get(&return_family))
                .map(|definitions| definitions.iter().copied().collect())
                .unwrap_or_default();
            return_value_definitions.push(ReturnValueDefinition {
                function_address: function.address,
                return_site: instruction.address,
                register: return_register.to_string(),
                definitions,
            });
        }
    }

    let mut memory_accesses = memory_accesses;
    memory_accesses.sort_by_key(|access| (access.instruction_address, access.target));
    FunctionDataFlow {
        function_address: function.address,
        entry_register_inputs: entry_inputs.into_iter().collect(),
        abi_argument_register_inputs,
        register_dependencies,
        constant_values,
        memory_accesses,
        stack_variables,
        return_value_definitions,
        call_argument_flows,
    }
}

#[derive(Default)]
struct StackVariableAccumulator {
    read_count: usize,
    write_count: usize,
    access_sites: BTreeSet<u64>,
}

#[derive(Clone, Debug)]
struct ParsedMemoryOperand {
    base_register: Option<String>,
    index_register: Option<String>,
    displacement: Option<i64>,
    operand_index: usize,
}

fn merge_definition_states(
    destination: &mut DefinitionState,
    source: &DefinitionState,
    truncated: &mut bool,
) {
    for (register, definitions) in source {
        let current = destination.entry(register.clone()).or_default();
        current.extend(definitions.iter().copied());
        if current.len() > MAX_DEFINITIONS_PER_REGISTER {
            *truncated = true;
            let retained = current
                .iter()
                .rev()
                .take(MAX_DEFINITIONS_PER_REGISTER)
                .copied()
                .collect::<BTreeSet<_>>();
            *current = retained;
        }
    }
}

fn transfer_block(
    block: &BasicBlock,
    mut state: DefinitionState,
    architecture: DisasmArchitecture,
) -> DefinitionState {
    for instruction in &block.instructions {
        apply_instruction_definitions(&mut state, instruction, architecture);
    }
    state
}

fn apply_instruction_definitions(
    state: &mut DefinitionState,
    instruction: &Instruction,
    architecture: DisasmArchitecture,
) {
    if instruction.flow == FlowKind::Call {
        // Until an ABI-specific clobber model is available, a call invalidates all
        // tracked register definitions. This sacrifices precision, not soundness.
        state.clear();
        return;
    }
    for raw_register in &instruction.registers_written {
        if let Some(register) = normalize_register(raw_register) {
            state.remove(&register_family(&register, architecture));
            state.insert(
                register_family(&register, architecture),
                BTreeSet::from([instruction.address]),
            );
        }
    }
}

fn normalize_register(value: &str) -> Option<String> {
    let value = value
        .trim()
        .trim_start_matches('*')
        .trim_start_matches('%')
        .trim_start_matches('$')
        .trim_matches(|character: char| {
            matches!(character, '[' | ']' | '(' | ')' | '{' | '}' | '!')
        })
        .to_ascii_lowercase();
    if value.is_empty()
        || value.chars().any(char::is_whitespace)
        || value
            .chars()
            .any(|character| !(character.is_ascii_alphanumeric() || character == '_'))
    {
        return None;
    }
    Some(value)
}

fn register_family(register: &str, architecture: DisasmArchitecture) -> String {
    let register = register.trim_start_matches('$');
    if matches!(
        architecture,
        DisasmArchitecture::X86_16 | DisasmArchitecture::X86_32 | DisasmArchitecture::X86_64
    ) {
        for (aliases, family) in [
            (&["rax", "eax", "ax", "al", "ah"][..], "rax"),
            (&["rbx", "ebx", "bx", "bl", "bh"][..], "rbx"),
            (&["rcx", "ecx", "cx", "cl", "ch"][..], "rcx"),
            (&["rdx", "edx", "dx", "dl", "dh"][..], "rdx"),
            (&["rsi", "esi", "si", "sil"][..], "rsi"),
            (&["rdi", "edi", "di", "dil"][..], "rdi"),
            (&["rbp", "ebp", "bp", "bpl"][..], "rbp"),
            (&["rsp", "esp", "sp", "spl"][..], "rsp"),
            (&["rip", "eip", "ip"][..], "rip"),
        ] {
            if aliases.contains(&register) {
                return family.to_string();
            }
        }
        if let Some(number) = register
            .strip_prefix('r')
            .and_then(|suffix| suffix.trim_end_matches(|character| matches!(character, 'd' | 'w' | 'b')).parse::<u8>().ok())
            .filter(|number| (8..=15).contains(number))
        {
            return format!("r{number}");
        }
    }
    if architecture == DisasmArchitecture::Aarch64 {
        if let Some(number) = register
            .strip_prefix('w')
            .and_then(|suffix| suffix.parse::<u8>().ok())
        {
            return format!("x{number}");
        }
    }
    if matches!(architecture, DisasmArchitecture::Arm | DisasmArchitecture::Thumb) {
        return match register {
            "r13" => "sp".to_string(),
            "r14" => "lr".to_string(),
            "r15" => "pc".to_string(),
            _ => register.to_string(),
        };
    }
    if architecture.is_mips() {
        return match register {
            "r0" | "0" => "zero".to_string(),
            "r29" => "sp".to_string(),
            "r30" => "fp".to_string(),
            "r31" => "ra".to_string(),
            _ => register.to_string(),
        };
    }
    if matches!(architecture, DisasmArchitecture::RiscV32 | DisasmArchitecture::RiscV64) {
        return match register {
            "x0" => "zero".to_string(),
            "x1" => "ra".to_string(),
            "x2" => "sp".to_string(),
            "x3" => "gp".to_string(),
            "x4" => "tp".to_string(),
            "x8" => "s0".to_string(),
            "x10" => "a0".to_string(),
            "x11" => "a1".to_string(),
            "x12" => "a2".to_string(),
            "x13" => "a3".to_string(),
            "x14" => "a4".to_string(),
            "x15" => "a5".to_string(),
            "x16" => "a6".to_string(),
            "x17" => "a7".to_string(),
            _ => register.to_string(),
        };
    }
    register.to_string()
}

fn abi_argument_registers(architecture: DisasmArchitecture, binary_format: &str) -> Vec<String> {
    match architecture {
        DisasmArchitecture::X86_64 => {
            let format = binary_format.to_ascii_lowercase();
            if format.contains("pe") {
                ["rcx", "rdx", "r8", "r9"].map(str::to_string).to_vec()
            } else if format.contains("elf") || format.contains("mach-o") {
                ["rdi", "rsi", "rdx", "rcx", "r8", "r9"].map(str::to_string).to_vec()
            } else {
                // Raw images do not identify a platform ABI reliably.
                Vec::new()
            }
        }
        DisasmArchitecture::Arm | DisasmArchitecture::Thumb => {
            ["r0", "r1", "r2", "r3"].map(str::to_string).to_vec()
        }
        DisasmArchitecture::Aarch64 => (0..8).map(|index| format!("x{index}")).collect(),
        DisasmArchitecture::Mips32
        | DisasmArchitecture::Mips64
        | DisasmArchitecture::Mips32R6
        | DisasmArchitecture::Mips64R6 => {
            ["a0", "a1", "a2", "a3"].map(str::to_string).to_vec()
        }
        DisasmArchitecture::PowerPc32 | DisasmArchitecture::PowerPc64 => {
            (3..=10).map(|index| format!("r{index}")).collect()
        }
        DisasmArchitecture::RiscV32 | DisasmArchitecture::RiscV64 => {
            (0..8).map(|index| format!("a{index}")).collect()
        }
        DisasmArchitecture::X86_16
        | DisasmArchitecture::X86_32
        | DisasmArchitecture::X86_64 => Vec::new(),
    }
}

fn return_value_register(architecture: DisasmArchitecture) -> &'static str {
    match architecture {
        DisasmArchitecture::X86_16 => "ax",
        DisasmArchitecture::X86_32 => "eax",
        DisasmArchitecture::X86_64 => "rax",
        DisasmArchitecture::Arm | DisasmArchitecture::Thumb => "r0",
        DisasmArchitecture::Aarch64 => "x0",
        DisasmArchitecture::Mips32
        | DisasmArchitecture::Mips64
        | DisasmArchitecture::Mips32R6
        | DisasmArchitecture::Mips64R6 => "v0",
        DisasmArchitecture::PowerPc32 | DisasmArchitecture::PowerPc64 => "r3",
        DisasmArchitecture::RiscV32 | DisasmArchitecture::RiscV64 => "a0",
    }
}

fn is_stack_register(register: &str, architecture: DisasmArchitecture) -> bool {
    let register = register.trim_start_matches('$');
    match architecture {
        DisasmArchitecture::X86_16 => matches!(register, "sp" | "bp"),
        DisasmArchitecture::X86_32 => matches!(register, "esp" | "ebp"),
        DisasmArchitecture::X86_64 => matches!(register, "rsp" | "rbp"),
        DisasmArchitecture::Arm | DisasmArchitecture::Thumb => {
            matches!(register, "sp" | "r13" | "r11" | "fp")
        }
        DisasmArchitecture::Aarch64 => matches!(register, "sp" | "wsp" | "x29" | "fp"),
        DisasmArchitecture::Mips32
        | DisasmArchitecture::Mips64
        | DisasmArchitecture::Mips32R6
        | DisasmArchitecture::Mips64R6 => matches!(register, "sp" | "r29" | "fp" | "s8" | "r30"),
        DisasmArchitecture::PowerPc32 | DisasmArchitecture::PowerPc64 => {
            matches!(register, "r1" | "sp" | "fp")
        }
        DisasmArchitecture::RiscV32 | DisasmArchitecture::RiscV64 => {
            matches!(register, "sp" | "x2" | "s0" | "fp")
        }
    }
}

fn parse_memory_operand(operands: &str) -> Option<ParsedMemoryOperand> {
    if let Some(open) = operands.find('[') {
        let close = operands[open + 1..].find(']')? + open + 1;
        let expression = &operands[open + 1..close];
        let operand_index = operands[..open].matches(',').count();
        let tokens = expression
            .split(|character: char| {
                !(character.is_ascii_alphanumeric()
                    || matches!(character, '_' | '

fn parse_displacement_expression(expression: &str, base_register: Option<&str>) -> Option<i64> {
    let mut total = 0_i64;
    let mut found = false;
    let mut sign = 1_i64;
    for token in expression.split(|character: char| {
        character.is_whitespace() || character == ','
    }) {
        match token {
            "+" => sign = 1,
            "-" => sign = -1,
            _ => {
                if base_register.is_some_and(|base| {
                    normalize_register(token).as_deref() == Some(base)
                }) {
                    continue;
                }
                if let Some(value) = parse_signed_integer(token) {
                    let signed = value.checked_mul(sign)?;
                    total = total.checked_add(signed)?;
                    found = true;
                    sign = 1;
                }
            }
        }
    }
    found.then_some(total).or(Some(0))
}

fn parse_signed_integer(value: &str) -> Option<i64> {
    let token = value.trim().trim_start_matches('#').trim_start_matches('$');
    let (negative, digits) = if let Some(digits) = token.strip_prefix('-') {
        (true, digits)
    } else {
        (false, token.strip_prefix('+').unwrap_or(token))
    };
    let parsed = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        i64::from_str_radix(hex, 16).ok()?
    } else {
        digits.parse::<i64>().ok()?
    };
    Some(if negative { -parsed } else { parsed })
}

fn implicit_stack_operation(
    instruction: &Instruction,
    architecture: DisasmArchitecture,
) -> Option<&'static str> {
    if !matches!(
        architecture,
        DisasmArchitecture::X86_16 | DisasmArchitecture::X86_32 | DisasmArchitecture::X86_64
    ) {
        return None;
    }
    let mnemonic = instruction.mnemonic.to_ascii_lowercase();
    match mnemonic.as_str() {
        "push" | "pushf" | "pushfd" | "pushfq" | "pushad" | "pusha" | "call" | "lcall" => {
            Some("write")
        }
        "pop" | "popf" | "popfd" | "popfq" | "popad" | "popa" | "ret" | "retf" | "lret" => {
            Some("read")
        }
        _ => None,
    }
}

fn stack_pointer_register(architecture: DisasmArchitecture) -> &'static str {
    match architecture {
        DisasmArchitecture::X86_16 => "sp",
        DisasmArchitecture::X86_32 => "esp",
        DisasmArchitecture::X86_64 => "rsp",
        _ => "sp",
    }
}

fn memory_operation(instruction: &Instruction, operand_index: usize) -> &'static str {
    let mnemonic = instruction.mnemonic.to_ascii_lowercase();
    if matches!(
        mnemonic.as_str(),
        "cmp" | "test" | "bt" | "btc" | "btr" | "bts" | "prefetch" | "prefetchnta"
    ) {
        return "read";
    }
    if matches!(mnemonic.as_str(), "lea" | "adr" | "adrp") {
        return "address-only";
    }
    if matches!(mnemonic.as_str(), "xchg" | "cmpxchg" | "xadd") {
        return "read_write";
    }
    if matches!(mnemonic.as_str(), "push" | "call") {
        return "read";
    }
    if mnemonic == "pop" || mnemonic.starts_with("str") || mnemonic.starts_with("stm") {
        return "write";
    }
    if mnemonic.starts_with("ldr")
        || mnemonic.starts_with("ldp")
        || mnemonic.starts_with("ldm")
        || matches!(
            mnemonic.as_str(),
            "lw" | "lh" | "lb" | "lbu" | "lhu" | "lwu" | "ld" | "lq"
        )
        || mnemonic.starts_with("fl")
    {
        return "read";
    }
    if matches!(
        mnemonic.as_str(),
        "sw" | "sh" | "sb" | "sd" | "sq" | "fsw" | "fsd"
    ) || mnemonic.starts_with("st")
    {
        return "write";
    }
    if mnemonic.starts_with("mov") || mnemonic.starts_with("cmov") {
        return if operand_index == 0 { "write" } else { "read" };
    }
    if matches!(
        mnemonic.as_str(),
        "add" | "sub" | "and" | "or" | "xor" | "inc" | "dec" | "neg" | "not"
    ) && operand_index == 0
    {
        return "read_write";
    }
    if operand_index == 0 {
        "write"
    } else {
        "read"
    }
}

fn operation_from_mnemonic(instruction: &Instruction) -> &'static str {
    let mnemonic = instruction.mnemonic.to_ascii_lowercase();
    if mnemonic.starts_with("str")
        || mnemonic.starts_with("stm")
        || mnemonic.starts_with("st")
        || matches!(mnemonic.as_str(), "sw" | "sh" | "sb" | "sd" | "push" | "pop")
    {
        "write"
    } else if mnemonic.starts_with("ldr")
        || mnemonic.starts_with("ld")
        || mnemonic.starts_with("lw")
        || mnemonic.starts_with("lh")
        || mnemonic.starts_with("lb")
        || mnemonic.starts_with("fl")
    {
        "read"
    } else {
        "unknown"
    }
}

fn shared_memory_relationships(
    functions: &[FunctionDataFlow],
) -> Vec<SharedMemoryRelationship> {
    let mut references = BTreeMap::<u64, (BTreeMap<u64, usize>, Option<String>)>::new();
    for function in functions {
        for access in &function.memory_accesses {
            let Some(address) = access.target else {
                continue;
            };
            let entry = references.entry(address).or_default();
            *entry.0.entry(function.function_address).or_default() += 1;
            if entry.1.is_none() {
                entry.1 = access.symbol.clone();
            }
        }
    }
    references
        .into_iter()
        .filter_map(|(address, (functions, symbol))| {
            (functions.len() > 1).then(|| SharedMemoryRelationship {
                address,
                symbol,
                reference_count: functions.values().sum(),
                functions: functions.keys().copied().collect(),
            })
        })
        .collect()
}

fn function_json(function: &FunctionDataFlow) -> JsonValue {
    JsonValue::object([
        (
            "function",
            JsonValue::U64(function.function_address),
        ),
        (
            "entry_register_inputs",
            JsonValue::array(
                function
                    .entry_register_inputs
                    .iter()
                    .cloned()
                    .map(JsonValue::string),
            ),
        ),
        (
            "abi_argument_register_inputs",
            JsonValue::array(
                function
                    .abi_argument_register_inputs
                    .iter()
                    .cloned()
                    .map(JsonValue::string),
            ),
        ),
        (
            "register_dependencies",
            JsonValue::array(function.register_dependencies.iter().map(|dependency| {
                JsonValue::object([
                    ("definition", JsonValue::U64(dependency.definition)),
                    ("use", JsonValue::U64(dependency.use_site)),
                    ("register", JsonValue::string(dependency.register.clone())),
                    (
                        "relation",
                        JsonValue::string("reaching_definition"),
                    ),
                ])
            })),
        ),
        (
            "constant_values",
            JsonValue::array(function.constant_values.iter().map(|fact| {
                JsonValue::object([
                    (
                        "instruction",
                        JsonValue::U64(fact.instruction_address),
                    ),
                    ("register", JsonValue::string(fact.register.clone())),
                    ("value", JsonValue::U64(fact.value)),
                    (
                        "state",
                        JsonValue::string("known_constant_before_instruction"),
                    ),
                ])
            })),
        ),
        (
            "memory_accesses",
            JsonValue::array(function.memory_accesses.iter().map(|access| {
                JsonValue::object([
                    (
                        "instruction",
                        JsonValue::U64(access.instruction_address),
                    ),
                    (
                        "operation",
                        JsonValue::string(access.operation.clone()),
                    ),
                    ("region", JsonValue::string(access.region.clone())),
                    (
                        "base_register",
                        access
                            .base_register
                            .as_ref()
                            .map(|register| JsonValue::string(register.clone()))
                            .unwrap_or(JsonValue::Null),
                    ),
                    (
                        "index_register",
                        access
                            .index_register
                            .as_ref()
                            .map(|register| JsonValue::string(register.clone()))
                            .unwrap_or(JsonValue::Null),
                    ),
                    (
                        "relative_offset",
                        access
                            .relative_offset
                            .map(JsonValue::I64)
                            .unwrap_or(JsonValue::Null),
                    ),
                    (
                        "target",
                        access.target.map(JsonValue::U64).unwrap_or(JsonValue::Null),
                    ),
                    (
                        "symbol",
                        access
                            .symbol
                            .as_ref()
                            .map(|symbol| JsonValue::string(symbol.clone()))
                            .unwrap_or(JsonValue::Null),
                    ),
                    ("evidence", JsonValue::string(access.evidence.clone())),
                ])
            })),
        ),
        (
            "stack_variables",
            JsonValue::array(function.stack_variables.iter().map(|variable| {
                JsonValue::object([
                    (
                        "base_register",
                        JsonValue::string(variable.base_register.clone()),
                    ),
                    (
                        "relative_offset",
                        JsonValue::I64(variable.relative_offset),
                    ),
                    ("reads", JsonValue::U64(variable.read_count as u64)),
                    ("writes", JsonValue::U64(variable.write_count as u64)),
                    (
                        "access_sites",
                        JsonValue::array(
                            variable.access_sites.iter().copied().map(JsonValue::U64),
                        ),
                    ),
                ])
            })),
        ),
        (
            "return_value_definitions",
            JsonValue::array(function.return_value_definitions.iter().map(|value| {
                JsonValue::object([
                    ("return_site", JsonValue::U64(value.return_site)),
                    ("register", JsonValue::string(value.register.clone())),
                    (
                        "definitions",
                        JsonValue::array(
                            value.definitions.iter().copied().map(JsonValue::U64),
                        ),
                    ),
                ])
            })),
        ),
        (
            "call_argument_flows",
            JsonValue::array(function.call_argument_flows.iter().map(|flow| {
                JsonValue::object([
                    ("call_site", JsonValue::U64(flow.call_site)),
                    ("callee_function", JsonValue::U64(flow.callee_function)),
                    (
                        "argument_index",
                        JsonValue::U64(flow.argument_index as u64),
                    ),
                    (
                        "argument_register",
                        JsonValue::string(flow.argument_register.clone()),
                    ),
                    (
                        "definition_sites",
                        JsonValue::array(
                            flow.definition_sites.iter().copied().map(JsonValue::U64),
                        ),
                    ),
                ])
            })),
        ),
    ])
}

fn shared_memory_json(relationship: &SharedMemoryRelationship) -> JsonValue {
    JsonValue::object([
        ("address", JsonValue::U64(relationship.address)),
        (
            "symbol",
            relationship
                .symbol
                .as_ref()
                .map(|symbol| JsonValue::string(symbol.clone()))
                .unwrap_or(JsonValue::Null),
        ),
        (
            "functions",
            JsonValue::array(
                relationship
                    .functions
                    .iter()
                    .copied()
                    .map(JsonValue::U64),
            ),
        ),
        (
            "reference_count",
            JsonValue::U64(relationship.reference_count as u64),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::{analyze, DataFlowReport};
    use crate::disasm::model::{
        AnalysisReport, BasicBlock, CrossReference, DisasmArchitecture, Endianness, FlowKind,
        Function, Instruction, XrefKind,
    };

    fn instruction(
        address: u64,
        mnemonic: &str,
        operands: &str,
        reads: &[&str],
        writes: &[&str],
        flow: FlowKind,
    ) -> Instruction {
        Instruction {
            file_offset: address,
            address,
            size: 1,
            instruction_id: 0,
            bytes: vec![0x90],
            mnemonic: mnemonic.to_string(),
            operands: operands.to_string(),
            operand_details: Vec::new(),
            registers_read: reads.iter().map(|value| value.to_string()).collect(),
            registers_written: writes.iter().map(|value| value.to_string()).collect(),
            groups: Vec::new(),
            annotations: Vec::new(),
            flow,
            target: None,
        }
    }

    fn function(
        address: u64,
        architecture: DisasmArchitecture,
        blocks: Vec<BasicBlock>,
    ) -> Function {
        Function {
            address,
            name: format!("sub_{address:X}"),
            source: "test".to_string(),
            architecture,
            declared_size: None,
            blocks,
        }
    }

    fn report(functions: Vec<Function>, cross_references: Vec<CrossReference>) -> AnalysisReport {
        AnalysisReport {
            path: "dataflow-test.bin".to_string(),
            format: "raw".to_string(),
            architecture: DisasmArchitecture::X86_64,
            endianness: Endianness::Little,
            entrypoint: functions.first().map(|function| function.address),
            functions,
            cross_references,
            diagnostics: Vec::new(),
            limits_reached: false,
        }
    }

    #[test]
    fn reaching_definitions_keep_both_sides_of_a_cfg_join() {
        let entry = instruction(0x1000, "jne", "0x1020", &[], &[], FlowKind::ConditionalJump);
        let left_def = instruction(0x1010, "mov", "rax, 1", &[], &["rax"], FlowKind::Normal);
        let right_def = instruction(0x1020, "mov", "rax, 2", &[], &["rax"], FlowKind::Normal);
        let join_use = instruction(
            0x1030,
            "mov",
            "rcx, rax",
            &["rax"],
            &["rcx"],
            FlowKind::Normal,
        );
        let ret = instruction(0x1031, "ret", "", &["rax"], &[], FlowKind::Return);
        let function = function(
            0x1000,
            DisasmArchitecture::X86_64,
            vec![
                BasicBlock {
                    start: 0x1000,
                    end: 0x1001,
                    instructions: vec![entry],
                    successors: vec![0x1010, 0x1020],
                },
                BasicBlock {
                    start: 0x1010,
                    end: 0x1011,
                    instructions: vec![left_def],
                    successors: vec![0x1030],
                },
                BasicBlock {
                    start: 0x1020,
                    end: 0x1021,
                    instructions: vec![right_def],
                    successors: vec![0x1030],
                },
                BasicBlock {
                    start: 0x1030,
                    end: 0x1032,
                    instructions: vec![join_use, ret],
                    successors: Vec::new(),
                },
            ],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        let dependencies = &flow.functions[0].register_dependencies;
        assert!(dependencies.iter().any(|edge| {
            edge.definition == 0x1010 && edge.use_site == 0x1030 && edge.register == "rax"
        }));
        assert!(dependencies.iter().any(|edge| {
            edge.definition == 0x1020 && edge.use_site == 0x1030 && edge.register == "rax"
        }));
    }

    #[test]
    fn stack_memory_operands_become_stack_variable_facts() {
        let store = instruction(
            0x2000,
            "mov",
            "qword ptr [rbp - 0x8], rax",
            &["rax"],
            &[],
            FlowKind::Normal,
        );
        let load = instruction(
            0x2001,
            "mov",
            "rax, qword ptr [rbp - 0x8]",
            &[],
            &["rax"],
            FlowKind::Normal,
        );
        let function = function(
            0x2000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0x2000,
                end: 0x2002,
                instructions: vec![store, load],
                successors: Vec::new(),
            }],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        assert_eq!(flow.functions[0].stack_variables.len(), 1);
        let slot = &flow.functions[0].stack_variables[0];
        assert_eq!(slot.relative_offset, -8);
        assert_eq!(slot.write_count, 1);
        assert_eq!(slot.read_count, 1);
    }

    #[test]
    fn constant_facts_are_reported_before_the_instruction_that_uses_them() {
        let load = instruction(
            0x3000,
            "mov",
            "rax, 0x1234",
            &[],
            &["rax"],
            FlowKind::Normal,
        );
        let use_value = instruction(
            0x3001,
            "mov",
            "rcx, rax",
            &["rax"],
            &["rcx"],
            FlowKind::Normal,
        );
        let function = function(
            0x3000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0x3000,
                end: 0x3002,
                instructions: vec![load, use_value],
                successors: Vec::new(),
            }],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        assert!(flow.functions[0].constant_values.iter().any(|fact| {
            fact.instruction_address == 0x3001
                && fact.register == "rax"
                && fact.value == 0x1234
        }));
    }

    #[test]
    fn shared_global_data_references_are_linked_across_functions() {
        let first = function(
            0x4000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0x4000,
                end: 0x4001,
                instructions: vec![instruction(
                    0x4000,
                    "mov",
                    "rax, qword ptr [0x6000]",
                    &[],
                    &["rax"],
                    FlowKind::Normal,
                )],
                successors: Vec::new(),
            }],
        );
        let second = function(
            0x5000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0x5000,
                end: 0x5001,
                instructions: vec![instruction(
                    0x5000,
                    "mov",
                    "rax, qword ptr [0x6000]",
                    &[],
                    &["rax"],
                    FlowKind::Normal,
                )],
                successors: Vec::new(),
            }],
        );
        let xrefs = vec![
            CrossReference {
                from: 0x4000,
                to: 0x6000,
                kind: XrefKind::Data,
                target_name: Some("shared_state".to_string()),
            },
            CrossReference {
                from: 0x5000,
                to: 0x6000,
                kind: XrefKind::Data,
                target_name: Some("shared_state".to_string()),
            },
        ];
        let flow = analyze(&report(vec![first, second], xrefs));
        assert_eq!(flow.shared_memory.len(), 1);
        assert_eq!(flow.shared_memory[0].address, 0x6000);
        assert_eq!(flow.shared_memory[0].functions, vec![0x4000, 0x5000]);
    }

    #[test]
    fn call_instructions_invalidate_unmodeled_register_definitions() {
        let set = instruction(
            0x7000,
            "mov",
            "rax, 0x99",
            &[],
            &["rax"],
            FlowKind::Normal,
        );
        let call = instruction(0x7001, "call", "0x8000", &[], &[], FlowKind::Call);
        let use_after = instruction(
            0x7002,
            "mov",
            "rcx, rax",
            &["rax"],
            &["rcx"],
            FlowKind::Normal,
        );
        let function = function(
            0x7000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0x7000,
                end: 0x7003,
                instructions: vec![set, call, use_after],
                successors: Vec::new(),
            }],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        assert!(!flow.functions[0].register_dependencies.iter().any(|edge| {
            edge.definition == 0x7000 && edge.use_site == 0x7002 && edge.register == "rax"
        }));
    }


    #[test]
    fn caller_register_definitions_are_linked_to_known_callee_arguments() {
        let argument_value = instruction(
            0xA000,
            "mov",
            "rdi, 0x55",
            &[],
            &["rdi"],
            FlowKind::Normal,
        );
        let call = instruction(0xA001, "call", "0xB000", &["rdi"], &[], FlowKind::Call);
        let function = function(
            0xA000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0xA000,
                end: 0xA002,
                instructions: vec![argument_value, call],
                successors: Vec::new(),
            }],
        );
        let xref = CrossReference {
            from: 0xA001,
            to: 0xB000,
            kind: XrefKind::Call,
            target_name: Some("callee".to_string()),
        };
        let mut input = report(vec![function], vec![xref]);
        input.format = "ELF".to_string();

        let flow = analyze(&input);
        let arguments = &flow.functions[0].call_argument_flows;
        assert!(arguments.iter().any(|argument| {
            argument.call_site == 0xA001
                && argument.callee_function == 0xB000
                && argument.argument_register == "rdi"
                && argument.definition_sites == vec![0xA000]
        }));
    }


    #[test]
    fn x86_64_file_formats_select_their_known_register_calling_conventions() {
        assert_eq!(
            super::abi_argument_registers(DisasmArchitecture::X86_64, "PE"),
            ["rcx", "rdx", "r8", "r9"]
                .map(str::to_string)
                .to_vec()
        );
        assert_eq!(
            super::abi_argument_registers(DisasmArchitecture::X86_64, "Mach-O"),
            ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
                .map(str::to_string)
                .to_vec()
        );
    }

    #[test]
    fn raw_x86_64_does_not_assume_a_platform_calling_convention() {
        assert!(super::abi_argument_registers(DisasmArchitecture::X86_64, "raw").is_empty());
    }


    #[test]
    fn register_alias_writes_reach_reads_through_the_canonical_register_family() {
        let write = instruction(
            0xB000,
            "mov",
            "eax, 1",
            &[],
            &["eax"],
            FlowKind::Normal,
        );
        let read = instruction(
            0xB001,
            "mov",
            "rcx, rax",
            &["rax"],
            &["rcx"],
            FlowKind::Normal,
        );
        let function = function(
            0xB000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0xB000,
                end: 0xB002,
                instructions: vec![write, read],
                successors: Vec::new(),
            }],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        assert!(flow.functions[0].register_dependencies.iter().any(|edge| {
            edge.definition == 0xB000 && edge.use_site == 0xB001 && edge.register == "rax"
        }));
    }

    #[test]
    fn return_value_provenance_points_to_the_reaching_return_register_definition() {
        let set_return = instruction(
            0xC000,
            "mov",
            "rax, 7",
            &[],
            &["rax"],
            FlowKind::Normal,
        );
        let ret = instruction(0xC001, "ret", "", &[], &[], FlowKind::Return);
        let function = function(
            0xC000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0xC000,
                end: 0xC002,
                instructions: vec![set_return, ret],
                successors: Vec::new(),
            }],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        assert_eq!(
            flow.functions[0].return_value_definitions[0].definitions,
            vec![0xC000]
        );
    }

    #[test]
    fn address_only_stack_expressions_do_not_create_stack_variables() {
        let address = instruction(
            0xD000,
            "lea",
            "rax, [rbp - 0x8]",
            &["rbp"],
            &["rax"],
            FlowKind::Normal,
        );
        let function = function(
            0xD000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0xD000,
                end: 0xD001,
                instructions: vec![address],
                successors: Vec::new(),
            }],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        assert!(flow.functions[0].stack_variables.is_empty());
        assert_eq!(
            flow.functions[0].memory_accesses[0].region,
            "address-computation"
        );
        assert_eq!(
            flow.functions[0].memory_accesses[0].operation,
            "address-only"
        );
    }


    #[test]
    fn x86_implicit_stack_effects_are_reported_for_push_call_and_return() {
        let push = instruction(0xE000, "push", "rax", &["rax"], &[], FlowKind::Normal);
        let call = instruction(0xE001, "call", "rax", &["rax"], &[], FlowKind::Call);
        let ret = instruction(0xE002, "ret", "", &[], &[], FlowKind::Return);
        let function = function(
            0xE000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0xE000,
                end: 0xE003,
                instructions: vec![push, call, ret],
                successors: Vec::new(),
            }],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        let accesses = &flow.functions[0].memory_accesses;
        assert!(accesses.iter().any(|access| {
            access.instruction_address == 0xE000
                && access.region == "implicit-stack"
                && access.operation == "write"
                && access.base_register.as_deref() == Some("rsp")
        }));
        assert!(accesses.iter().any(|access| {
            access.instruction_address == 0xE001
                && access.region == "implicit-stack"
                && access.operation == "write"
        }));
        assert!(accesses.iter().any(|access| {
            access.instruction_address == 0xE002
                && access.region == "implicit-stack"
                && access.operation == "read"
        }));
    }

    #[test]
    fn compare_memory_operands_are_reads_not_writes() {
        let compare = instruction(
            0xE100,
            "cmp",
            "qword ptr [rbp - 8], rax",
            &["rbp", "rax"],
            &[],
            FlowKind::Normal,
        );
        let function = function(
            0xE100,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0xE100,
                end: 0xE101,
                instructions: vec![compare],
                successors: Vec::new(),
            }],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        let slot = &flow.functions[0].stack_variables[0];
        assert_eq!(slot.read_count, 1);
        assert_eq!(slot.write_count, 0);
    }

    #[test]
    fn report_json_exposes_a_versioned_data_flow_section() {
        let function = function(
            0x9000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0x9000,
                end: 0x9001,
                instructions: vec![instruction(
                    0x9000,
                    "ret",
                    "",
                    &[],
                    &[],
                    FlowKind::Return,
                )],
                successors: Vec::new(),
            }],
        );
        let report = report(vec![function], Vec::new());
        assert!(report.json().to_json().contains("\"data_flow\":{\"schema_version\":1"));
    }

    #[allow(dead_code)]
    fn assert_report_type(_: &DataFlowReport) {}
}
 | '%'))
            })
            .filter(|token| !token.is_empty())
            .collect::<Vec<_>>();
        let base_register = tokens
            .first()
            .filter(|token| parse_signed_integer(token).is_none())
            .and_then(|token| normalize_register(token));
        let index_register = tokens.iter().skip(1).find_map(|token| {
            if parse_signed_integer(token).is_some() {
                return None;
            }
            let register = normalize_register(token)?;
            (!matches!(register.as_str(), "lsl" | "lsr" | "asr" | "ror" | "rrx"))
                .then_some(register)
        });
        let displacement = if index_register.is_some() {
            None
        } else {
            parse_displacement_expression(expression, base_register.as_deref())
        };
        return Some(ParsedMemoryOperand {
            base_register,
            index_register,
            displacement,
            operand_index,
        });
    }

    let open = operands.find('(')?;
    let close = operands[open + 1..].find(')')? + open + 1;
    let base_expression = &operands[open + 1..close];
    let base_tokens = base_expression
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .filter(|token| !token.is_empty())
        .collect::<Vec<_>>();
    let base_register = base_tokens.first().and_then(|token| normalize_register(token));
    let index_register = base_tokens
        .iter()
        .skip(1)
        .find_map(|token| normalize_register(token));
    let displacement = if index_register.is_some() {
        None
    } else {
        parse_displacement_expression(&operands[..open], None)
    };
    Some(ParsedMemoryOperand {
        base_register,
        index_register,
        displacement,
        operand_index: operands[..open].matches(',').count(),
    })
}

fn parse_displacement_expression(expression: &str, base_register: Option<&str>) -> Option<i64> {
    let mut total = 0_i64;
    let mut found = false;
    let mut sign = 1_i64;
    for token in expression.split(|character: char| {
        character.is_whitespace() || character == ','
    }) {
        match token {
            "+" => sign = 1,
            "-" => sign = -1,
            _ => {
                if base_register.is_some_and(|base| {
                    normalize_register(token).as_deref() == Some(base)
                }) {
                    continue;
                }
                if let Some(value) = parse_signed_integer(token) {
                    let signed = value.checked_mul(sign)?;
                    total = total.checked_add(signed)?;
                    found = true;
                    sign = 1;
                }
            }
        }
    }
    found.then_some(total).or(Some(0))
}

fn parse_signed_integer(value: &str) -> Option<i64> {
    let token = value.trim().trim_start_matches('#').trim_start_matches('$');
    let (negative, digits) = if let Some(digits) = token.strip_prefix('-') {
        (true, digits)
    } else {
        (false, token.strip_prefix('+').unwrap_or(token))
    };
    let parsed = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        i64::from_str_radix(hex, 16).ok()?
    } else {
        digits.parse::<i64>().ok()?
    };
    Some(if negative { -parsed } else { parsed })
}

fn implicit_stack_operation(
    instruction: &Instruction,
    architecture: DisasmArchitecture,
) -> Option<&'static str> {
    if !matches!(
        architecture,
        DisasmArchitecture::X86_16 | DisasmArchitecture::X86_32 | DisasmArchitecture::X86_64
    ) {
        return None;
    }
    let mnemonic = instruction.mnemonic.to_ascii_lowercase();
    match mnemonic.as_str() {
        "push" | "pushf" | "pushfd" | "pushfq" | "pushad" | "pusha" | "call" | "lcall" => {
            Some("write")
        }
        "pop" | "popf" | "popfd" | "popfq" | "popad" | "popa" | "ret" | "retf" | "lret" => {
            Some("read")
        }
        _ => None,
    }
}

fn stack_pointer_register(architecture: DisasmArchitecture) -> &'static str {
    match architecture {
        DisasmArchitecture::X86_16 => "sp",
        DisasmArchitecture::X86_32 => "esp",
        DisasmArchitecture::X86_64 => "rsp",
        _ => "sp",
    }
}

fn memory_operation(instruction: &Instruction, operand_index: usize) -> &'static str {
    let mnemonic = instruction.mnemonic.to_ascii_lowercase();
    if matches!(
        mnemonic.as_str(),
        "cmp" | "test" | "bt" | "btc" | "btr" | "bts" | "prefetch" | "prefetchnta"
    ) {
        return "read";
    }
    if matches!(mnemonic.as_str(), "lea" | "adr" | "adrp") {
        return "address-only";
    }
    if matches!(mnemonic.as_str(), "xchg" | "cmpxchg" | "xadd") {
        return "read_write";
    }
    if matches!(mnemonic.as_str(), "push" | "call") {
        return "read";
    }
    if mnemonic == "pop" || mnemonic.starts_with("str") || mnemonic.starts_with("stm") {
        return "write";
    }
    if mnemonic.starts_with("ldr")
        || mnemonic.starts_with("ldp")
        || mnemonic.starts_with("ldm")
        || matches!(
            mnemonic.as_str(),
            "lw" | "lh" | "lb" | "lbu" | "lhu" | "lwu" | "ld" | "lq"
        )
        || mnemonic.starts_with("fl")
    {
        return "read";
    }
    if matches!(
        mnemonic.as_str(),
        "sw" | "sh" | "sb" | "sd" | "sq" | "fsw" | "fsd"
    ) || mnemonic.starts_with("st")
    {
        return "write";
    }
    if mnemonic.starts_with("mov") || mnemonic.starts_with("cmov") {
        return if operand_index == 0 { "write" } else { "read" };
    }
    if matches!(
        mnemonic.as_str(),
        "add" | "sub" | "and" | "or" | "xor" | "inc" | "dec" | "neg" | "not"
    ) && operand_index == 0
    {
        return "read_write";
    }
    if operand_index == 0 {
        "write"
    } else {
        "read"
    }
}

fn operation_from_mnemonic(instruction: &Instruction) -> &'static str {
    let mnemonic = instruction.mnemonic.to_ascii_lowercase();
    if mnemonic.starts_with("str")
        || mnemonic.starts_with("stm")
        || mnemonic.starts_with("st")
        || matches!(mnemonic.as_str(), "sw" | "sh" | "sb" | "sd" | "push" | "pop")
    {
        "write"
    } else if mnemonic.starts_with("ldr")
        || mnemonic.starts_with("ld")
        || mnemonic.starts_with("lw")
        || mnemonic.starts_with("lh")
        || mnemonic.starts_with("lb")
        || mnemonic.starts_with("fl")
    {
        "read"
    } else {
        "unknown"
    }
}

fn shared_memory_relationships(
    functions: &[FunctionDataFlow],
) -> Vec<SharedMemoryRelationship> {
    let mut references = BTreeMap::<u64, (BTreeMap<u64, usize>, Option<String>)>::new();
    for function in functions {
        for access in &function.memory_accesses {
            let Some(address) = access.target else {
                continue;
            };
            let entry = references.entry(address).or_default();
            *entry.0.entry(function.function_address).or_default() += 1;
            if entry.1.is_none() {
                entry.1 = access.symbol.clone();
            }
        }
    }
    references
        .into_iter()
        .filter_map(|(address, (functions, symbol))| {
            (functions.len() > 1).then(|| SharedMemoryRelationship {
                address,
                symbol,
                reference_count: functions.values().sum(),
                functions: functions.keys().copied().collect(),
            })
        })
        .collect()
}

fn function_json(function: &FunctionDataFlow) -> JsonValue {
    JsonValue::object([
        (
            "function",
            JsonValue::U64(function.function_address),
        ),
        (
            "entry_register_inputs",
            JsonValue::array(
                function
                    .entry_register_inputs
                    .iter()
                    .cloned()
                    .map(JsonValue::string),
            ),
        ),
        (
            "abi_argument_register_inputs",
            JsonValue::array(
                function
                    .abi_argument_register_inputs
                    .iter()
                    .cloned()
                    .map(JsonValue::string),
            ),
        ),
        (
            "register_dependencies",
            JsonValue::array(function.register_dependencies.iter().map(|dependency| {
                JsonValue::object([
                    ("definition", JsonValue::U64(dependency.definition)),
                    ("use", JsonValue::U64(dependency.use_site)),
                    ("register", JsonValue::string(dependency.register.clone())),
                    (
                        "relation",
                        JsonValue::string("reaching_definition"),
                    ),
                ])
            })),
        ),
        (
            "constant_values",
            JsonValue::array(function.constant_values.iter().map(|fact| {
                JsonValue::object([
                    (
                        "instruction",
                        JsonValue::U64(fact.instruction_address),
                    ),
                    ("register", JsonValue::string(fact.register.clone())),
                    ("value", JsonValue::U64(fact.value)),
                    (
                        "state",
                        JsonValue::string("known_constant_before_instruction"),
                    ),
                ])
            })),
        ),
        (
            "memory_accesses",
            JsonValue::array(function.memory_accesses.iter().map(|access| {
                JsonValue::object([
                    (
                        "instruction",
                        JsonValue::U64(access.instruction_address),
                    ),
                    (
                        "operation",
                        JsonValue::string(access.operation.clone()),
                    ),
                    ("region", JsonValue::string(access.region.clone())),
                    (
                        "base_register",
                        access
                            .base_register
                            .as_ref()
                            .map(|register| JsonValue::string(register.clone()))
                            .unwrap_or(JsonValue::Null),
                    ),
                    (
                        "index_register",
                        access
                            .index_register
                            .as_ref()
                            .map(|register| JsonValue::string(register.clone()))
                            .unwrap_or(JsonValue::Null),
                    ),
                    (
                        "relative_offset",
                        access
                            .relative_offset
                            .map(JsonValue::I64)
                            .unwrap_or(JsonValue::Null),
                    ),
                    (
                        "target",
                        access.target.map(JsonValue::U64).unwrap_or(JsonValue::Null),
                    ),
                    (
                        "symbol",
                        access
                            .symbol
                            .as_ref()
                            .map(|symbol| JsonValue::string(symbol.clone()))
                            .unwrap_or(JsonValue::Null),
                    ),
                    ("evidence", JsonValue::string(access.evidence.clone())),
                ])
            })),
        ),
        (
            "stack_variables",
            JsonValue::array(function.stack_variables.iter().map(|variable| {
                JsonValue::object([
                    (
                        "base_register",
                        JsonValue::string(variable.base_register.clone()),
                    ),
                    (
                        "relative_offset",
                        JsonValue::I64(variable.relative_offset),
                    ),
                    ("reads", JsonValue::U64(variable.read_count as u64)),
                    ("writes", JsonValue::U64(variable.write_count as u64)),
                    (
                        "access_sites",
                        JsonValue::array(
                            variable.access_sites.iter().copied().map(JsonValue::U64),
                        ),
                    ),
                ])
            })),
        ),
        (
            "return_value_definitions",
            JsonValue::array(function.return_value_definitions.iter().map(|value| {
                JsonValue::object([
                    ("return_site", JsonValue::U64(value.return_site)),
                    ("register", JsonValue::string(value.register.clone())),
                    (
                        "definitions",
                        JsonValue::array(
                            value.definitions.iter().copied().map(JsonValue::U64),
                        ),
                    ),
                ])
            })),
        ),
        (
            "call_argument_flows",
            JsonValue::array(function.call_argument_flows.iter().map(|flow| {
                JsonValue::object([
                    ("call_site", JsonValue::U64(flow.call_site)),
                    ("callee_function", JsonValue::U64(flow.callee_function)),
                    (
                        "argument_index",
                        JsonValue::U64(flow.argument_index as u64),
                    ),
                    (
                        "argument_register",
                        JsonValue::string(flow.argument_register.clone()),
                    ),
                    (
                        "definition_sites",
                        JsonValue::array(
                            flow.definition_sites.iter().copied().map(JsonValue::U64),
                        ),
                    ),
                ])
            })),
        ),
    ])
}

fn shared_memory_json(relationship: &SharedMemoryRelationship) -> JsonValue {
    JsonValue::object([
        ("address", JsonValue::U64(relationship.address)),
        (
            "symbol",
            relationship
                .symbol
                .as_ref()
                .map(|symbol| JsonValue::string(symbol.clone()))
                .unwrap_or(JsonValue::Null),
        ),
        (
            "functions",
            JsonValue::array(
                relationship
                    .functions
                    .iter()
                    .copied()
                    .map(JsonValue::U64),
            ),
        ),
        (
            "reference_count",
            JsonValue::U64(relationship.reference_count as u64),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::{analyze, DataFlowReport};
    use crate::disasm::model::{
        AnalysisReport, BasicBlock, CrossReference, DisasmArchitecture, Endianness, FlowKind,
        Function, Instruction, XrefKind,
    };

    fn instruction(
        address: u64,
        mnemonic: &str,
        operands: &str,
        reads: &[&str],
        writes: &[&str],
        flow: FlowKind,
    ) -> Instruction {
        Instruction {
            file_offset: address,
            address,
            size: 1,
            instruction_id: 0,
            bytes: vec![0x90],
            mnemonic: mnemonic.to_string(),
            operands: operands.to_string(),
            operand_details: Vec::new(),
            registers_read: reads.iter().map(|value| value.to_string()).collect(),
            registers_written: writes.iter().map(|value| value.to_string()).collect(),
            groups: Vec::new(),
            annotations: Vec::new(),
            flow,
            target: None,
        }
    }

    fn function(
        address: u64,
        architecture: DisasmArchitecture,
        blocks: Vec<BasicBlock>,
    ) -> Function {
        Function {
            address,
            name: format!("sub_{address:X}"),
            source: "test".to_string(),
            architecture,
            declared_size: None,
            blocks,
        }
    }

    fn report(functions: Vec<Function>, cross_references: Vec<CrossReference>) -> AnalysisReport {
        AnalysisReport {
            path: "dataflow-test.bin".to_string(),
            format: "raw".to_string(),
            architecture: DisasmArchitecture::X86_64,
            endianness: Endianness::Little,
            entrypoint: functions.first().map(|function| function.address),
            functions,
            cross_references,
            diagnostics: Vec::new(),
            limits_reached: false,
        }
    }

    #[test]
    fn reaching_definitions_keep_both_sides_of_a_cfg_join() {
        let entry = instruction(0x1000, "jne", "0x1020", &[], &[], FlowKind::ConditionalJump);
        let left_def = instruction(0x1010, "mov", "rax, 1", &[], &["rax"], FlowKind::Normal);
        let right_def = instruction(0x1020, "mov", "rax, 2", &[], &["rax"], FlowKind::Normal);
        let join_use = instruction(
            0x1030,
            "mov",
            "rcx, rax",
            &["rax"],
            &["rcx"],
            FlowKind::Normal,
        );
        let ret = instruction(0x1031, "ret", "", &["rax"], &[], FlowKind::Return);
        let function = function(
            0x1000,
            DisasmArchitecture::X86_64,
            vec![
                BasicBlock {
                    start: 0x1000,
                    end: 0x1001,
                    instructions: vec![entry],
                    successors: vec![0x1010, 0x1020],
                },
                BasicBlock {
                    start: 0x1010,
                    end: 0x1011,
                    instructions: vec![left_def],
                    successors: vec![0x1030],
                },
                BasicBlock {
                    start: 0x1020,
                    end: 0x1021,
                    instructions: vec![right_def],
                    successors: vec![0x1030],
                },
                BasicBlock {
                    start: 0x1030,
                    end: 0x1032,
                    instructions: vec![join_use, ret],
                    successors: Vec::new(),
                },
            ],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        let dependencies = &flow.functions[0].register_dependencies;
        assert!(dependencies.iter().any(|edge| {
            edge.definition == 0x1010 && edge.use_site == 0x1030 && edge.register == "rax"
        }));
        assert!(dependencies.iter().any(|edge| {
            edge.definition == 0x1020 && edge.use_site == 0x1030 && edge.register == "rax"
        }));
    }

    #[test]
    fn stack_memory_operands_become_stack_variable_facts() {
        let store = instruction(
            0x2000,
            "mov",
            "qword ptr [rbp - 0x8], rax",
            &["rax"],
            &[],
            FlowKind::Normal,
        );
        let load = instruction(
            0x2001,
            "mov",
            "rax, qword ptr [rbp - 0x8]",
            &[],
            &["rax"],
            FlowKind::Normal,
        );
        let function = function(
            0x2000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0x2000,
                end: 0x2002,
                instructions: vec![store, load],
                successors: Vec::new(),
            }],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        assert_eq!(flow.functions[0].stack_variables.len(), 1);
        let slot = &flow.functions[0].stack_variables[0];
        assert_eq!(slot.relative_offset, -8);
        assert_eq!(slot.write_count, 1);
        assert_eq!(slot.read_count, 1);
    }

    #[test]
    fn constant_facts_are_reported_before_the_instruction_that_uses_them() {
        let load = instruction(
            0x3000,
            "mov",
            "rax, 0x1234",
            &[],
            &["rax"],
            FlowKind::Normal,
        );
        let use_value = instruction(
            0x3001,
            "mov",
            "rcx, rax",
            &["rax"],
            &["rcx"],
            FlowKind::Normal,
        );
        let function = function(
            0x3000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0x3000,
                end: 0x3002,
                instructions: vec![load, use_value],
                successors: Vec::new(),
            }],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        assert!(flow.functions[0].constant_values.iter().any(|fact| {
            fact.instruction_address == 0x3001
                && fact.register == "rax"
                && fact.value == 0x1234
        }));
    }

    #[test]
    fn shared_global_data_references_are_linked_across_functions() {
        let first = function(
            0x4000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0x4000,
                end: 0x4001,
                instructions: vec![instruction(
                    0x4000,
                    "mov",
                    "rax, qword ptr [0x6000]",
                    &[],
                    &["rax"],
                    FlowKind::Normal,
                )],
                successors: Vec::new(),
            }],
        );
        let second = function(
            0x5000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0x5000,
                end: 0x5001,
                instructions: vec![instruction(
                    0x5000,
                    "mov",
                    "rax, qword ptr [0x6000]",
                    &[],
                    &["rax"],
                    FlowKind::Normal,
                )],
                successors: Vec::new(),
            }],
        );
        let xrefs = vec![
            CrossReference {
                from: 0x4000,
                to: 0x6000,
                kind: XrefKind::Data,
                target_name: Some("shared_state".to_string()),
            },
            CrossReference {
                from: 0x5000,
                to: 0x6000,
                kind: XrefKind::Data,
                target_name: Some("shared_state".to_string()),
            },
        ];
        let flow = analyze(&report(vec![first, second], xrefs));
        assert_eq!(flow.shared_memory.len(), 1);
        assert_eq!(flow.shared_memory[0].address, 0x6000);
        assert_eq!(flow.shared_memory[0].functions, vec![0x4000, 0x5000]);
    }

    #[test]
    fn call_instructions_invalidate_unmodeled_register_definitions() {
        let set = instruction(
            0x7000,
            "mov",
            "rax, 0x99",
            &[],
            &["rax"],
            FlowKind::Normal,
        );
        let call = instruction(0x7001, "call", "0x8000", &[], &[], FlowKind::Call);
        let use_after = instruction(
            0x7002,
            "mov",
            "rcx, rax",
            &["rax"],
            &["rcx"],
            FlowKind::Normal,
        );
        let function = function(
            0x7000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0x7000,
                end: 0x7003,
                instructions: vec![set, call, use_after],
                successors: Vec::new(),
            }],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        assert!(!flow.functions[0].register_dependencies.iter().any(|edge| {
            edge.definition == 0x7000 && edge.use_site == 0x7002 && edge.register == "rax"
        }));
    }


    #[test]
    fn caller_register_definitions_are_linked_to_known_callee_arguments() {
        let argument_value = instruction(
            0xA000,
            "mov",
            "rdi, 0x55",
            &[],
            &["rdi"],
            FlowKind::Normal,
        );
        let call = instruction(0xA001, "call", "0xB000", &["rdi"], &[], FlowKind::Call);
        let function = function(
            0xA000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0xA000,
                end: 0xA002,
                instructions: vec![argument_value, call],
                successors: Vec::new(),
            }],
        );
        let xref = CrossReference {
            from: 0xA001,
            to: 0xB000,
            kind: XrefKind::Call,
            target_name: Some("callee".to_string()),
        };
        let mut input = report(vec![function], vec![xref]);
        input.format = "ELF".to_string();

        let flow = analyze(&input);
        let arguments = &flow.functions[0].call_argument_flows;
        assert!(arguments.iter().any(|argument| {
            argument.call_site == 0xA001
                && argument.callee_function == 0xB000
                && argument.argument_register == "rdi"
                && argument.definition_sites == vec![0xA000]
        }));
    }


    #[test]
    fn x86_64_file_formats_select_their_known_register_calling_conventions() {
        assert_eq!(
            super::abi_argument_registers(DisasmArchitecture::X86_64, "PE"),
            ["rcx", "rdx", "r8", "r9"]
                .map(str::to_string)
                .to_vec()
        );
        assert_eq!(
            super::abi_argument_registers(DisasmArchitecture::X86_64, "Mach-O"),
            ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
                .map(str::to_string)
                .to_vec()
        );
    }

    #[test]
    fn raw_x86_64_does_not_assume_a_platform_calling_convention() {
        assert!(super::abi_argument_registers(DisasmArchitecture::X86_64, "raw").is_empty());
    }


    #[test]
    fn register_alias_writes_reach_reads_through_the_canonical_register_family() {
        let write = instruction(
            0xB000,
            "mov",
            "eax, 1",
            &[],
            &["eax"],
            FlowKind::Normal,
        );
        let read = instruction(
            0xB001,
            "mov",
            "rcx, rax",
            &["rax"],
            &["rcx"],
            FlowKind::Normal,
        );
        let function = function(
            0xB000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0xB000,
                end: 0xB002,
                instructions: vec![write, read],
                successors: Vec::new(),
            }],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        assert!(flow.functions[0].register_dependencies.iter().any(|edge| {
            edge.definition == 0xB000 && edge.use_site == 0xB001 && edge.register == "rax"
        }));
    }

    #[test]
    fn return_value_provenance_points_to_the_reaching_return_register_definition() {
        let set_return = instruction(
            0xC000,
            "mov",
            "rax, 7",
            &[],
            &["rax"],
            FlowKind::Normal,
        );
        let ret = instruction(0xC001, "ret", "", &[], &[], FlowKind::Return);
        let function = function(
            0xC000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0xC000,
                end: 0xC002,
                instructions: vec![set_return, ret],
                successors: Vec::new(),
            }],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        assert_eq!(
            flow.functions[0].return_value_definitions[0].definitions,
            vec![0xC000]
        );
    }

    #[test]
    fn address_only_stack_expressions_do_not_create_stack_variables() {
        let address = instruction(
            0xD000,
            "lea",
            "rax, [rbp - 0x8]",
            &["rbp"],
            &["rax"],
            FlowKind::Normal,
        );
        let function = function(
            0xD000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0xD000,
                end: 0xD001,
                instructions: vec![address],
                successors: Vec::new(),
            }],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        assert!(flow.functions[0].stack_variables.is_empty());
        assert_eq!(
            flow.functions[0].memory_accesses[0].region,
            "address-computation"
        );
        assert_eq!(
            flow.functions[0].memory_accesses[0].operation,
            "address-only"
        );
    }


    #[test]
    fn x86_implicit_stack_effects_are_reported_for_push_call_and_return() {
        let push = instruction(0xE000, "push", "rax", &["rax"], &[], FlowKind::Normal);
        let call = instruction(0xE001, "call", "rax", &["rax"], &[], FlowKind::Call);
        let ret = instruction(0xE002, "ret", "", &[], &[], FlowKind::Return);
        let function = function(
            0xE000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0xE000,
                end: 0xE003,
                instructions: vec![push, call, ret],
                successors: Vec::new(),
            }],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        let accesses = &flow.functions[0].memory_accesses;
        assert!(accesses.iter().any(|access| {
            access.instruction_address == 0xE000
                && access.region == "implicit-stack"
                && access.operation == "write"
                && access.base_register.as_deref() == Some("rsp")
        }));
        assert!(accesses.iter().any(|access| {
            access.instruction_address == 0xE001
                && access.region == "implicit-stack"
                && access.operation == "write"
        }));
        assert!(accesses.iter().any(|access| {
            access.instruction_address == 0xE002
                && access.region == "implicit-stack"
                && access.operation == "read"
        }));
    }

    #[test]
    fn compare_memory_operands_are_reads_not_writes() {
        let compare = instruction(
            0xE100,
            "cmp",
            "qword ptr [rbp - 8], rax",
            &["rbp", "rax"],
            &[],
            FlowKind::Normal,
        );
        let function = function(
            0xE100,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0xE100,
                end: 0xE101,
                instructions: vec![compare],
                successors: Vec::new(),
            }],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        let slot = &flow.functions[0].stack_variables[0];
        assert_eq!(slot.read_count, 1);
        assert_eq!(slot.write_count, 0);
    }

    #[test]
    fn report_json_exposes_a_versioned_data_flow_section() {
        let function = function(
            0x9000,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0x9000,
                end: 0x9001,
                instructions: vec![instruction(
                    0x9000,
                    "ret",
                    "",
                    &[],
                    &[],
                    FlowKind::Return,
                )],
                successors: Vec::new(),
            }],
        );
        let report = report(vec![function], Vec::new());
        assert!(report.json().to_json().contains("\"data_flow\":{\"schema_version\":1"));
    }

    #[allow(dead_code)]
    fn assert_report_type(_: &DataFlowReport) {}

    #[test]
    fn indexed_memory_operands_are_not_misclassified_as_single_stack_slots() {
        let indexed = instruction(
            0xE200,
            "mov",
            "rax, qword ptr [rbp + rcx*4]",
            &["rbp", "rcx"],
            &["rax"],
            FlowKind::Normal,
        );
        let function = function(
            0xE200,
            DisasmArchitecture::X86_64,
            vec![BasicBlock {
                start: 0xE200,
                end: 0xE201,
                instructions: vec![indexed],
                successors: Vec::new(),
            }],
        );
        let flow = analyze(&report(vec![function], Vec::new()));
        assert!(flow.functions[0].stack_variables.is_empty());
        assert_eq!(flow.functions[0].memory_accesses[0].region, "indirect");
        assert_eq!(
            flow.functions[0].memory_accesses[0].index_register.as_deref(),
            Some("rcx")
        );
        assert_eq!(flow.functions[0].memory_accesses[0].relative_offset, None);
    }

}
