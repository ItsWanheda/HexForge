//! Bidirectional cross-reference analysis derived from decoded instructions and data flow.
//!
//! The base disassembler records instruction-to-address edges. This module adds
//! address and function indexes, classifies known targets, correlates data-flow
//! memory facts, and makes unresolved references explicit without inventing targets.

use super::dataflow::DataFlowReport;
use super::model::{
    AnalysisReport, FlowKind, Instruction, XrefKind,
};
use crate::output::JsonValue;
use std::collections::{BTreeMap, BTreeSet};

const MAX_XREF_EDGES: usize = 500_000;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ReferenceNodeKind {
    Function,
    Instruction,
    Import,
    String,
    Symbol,
    CodeAddress,
    DataAddress,
    Unknown,
}

impl ReferenceNodeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Function => "function",
            Self::Instruction => "instruction",
            Self::Import => "import",
            Self::String => "string",
            Self::Symbol => "symbol",
            Self::CodeAddress => "code_address",
            Self::DataAddress => "data_address",
            Self::Unknown => "unknown",
        }
    }

    fn priority(self) -> u8 {
        match self {
            Self::Function => 8,
            Self::Import => 7,
            Self::String => 6,
            Self::Symbol => 5,
            Self::Instruction => 4,
            Self::CodeAddress => 3,
            Self::DataAddress => 2,
            Self::Unknown => 1,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ReferenceNode {
    pub address: u64,
    pub kind: ReferenceNodeKind,
    pub name: Option<String>,
    /// All decoded functions that contain this address. An address can belong
    /// to more than one recovered function when the input contains overlap.
    pub containing_functions: Vec<u64>,
    pub incoming_count: usize,
    pub outgoing_count: usize,
}

#[derive(Clone, Debug)]
pub struct ReferenceEdge {
    pub from: u64,
    pub to: u64,
    pub kind: XrefKind,
    pub source_functions: Vec<u64>,
    pub target_function: Option<u64>,
    pub target_kind: ReferenceNodeKind,
    /// Describes where the relationship came from; it is not a probability.
    pub evidence: String,
}

#[derive(Clone, Debug)]
pub struct FunctionReference {
    pub from_function: u64,
    pub to_function: u64,
    pub kind: XrefKind,
    pub reference_count: usize,
    pub sites: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct UnresolvedControlFlow {
    pub function_addresses: Vec<u64>,
    pub instruction_address: u64,
    pub mnemonic: String,
    pub operands: String,
    pub flow: FlowKind,
}

#[derive(Clone, Debug)]
pub struct UnresolvedMemoryReference {
    pub function_address: u64,
    pub instruction_address: u64,
    pub operation: String,
    pub region: String,
    pub base_register: Option<String>,
    pub index_register: Option<String>,
    pub relative_offset: Option<i64>,
    pub evidence: String,
}

#[derive(Clone, Debug)]
pub struct ConstantUse {
    pub function_address: u64,
    pub definition_site: u64,
    pub use_site: u64,
    pub register: String,
    pub value: u64,
}

#[derive(Clone, Debug)]
pub struct SharedDataReference {
    pub address: u64,
    pub symbol: Option<String>,
    pub functions: Vec<u64>,
    pub reference_count: usize,
}

#[derive(Clone, Debug)]
pub struct CrossReferenceReport {
    pub nodes: Vec<ReferenceNode>,
    pub edges: Vec<ReferenceEdge>,
    pub function_references: Vec<FunctionReference>,
    pub constant_uses: Vec<ConstantUse>,
    pub shared_data_references: Vec<SharedDataReference>,
    pub unresolved_control_flow: Vec<UnresolvedControlFlow>,
    pub unresolved_memory_references: Vec<UnresolvedMemoryReference>,
    pub truncated: bool,
    incoming_index: BTreeMap<u64, Vec<usize>>,
    outgoing_index: BTreeMap<u64, Vec<usize>>,
}

impl CrossReferenceReport {
    /// All references whose destination is this address, in stable address order.
    pub fn incoming(&self, address: u64) -> Vec<&ReferenceEdge> {
        self.edges_for(&self.incoming_index, address)
    }

    /// All references originating at this address, in stable address order.
    pub fn outgoing(&self, address: u64) -> Vec<&ReferenceEdge> {
        self.edges_for(&self.outgoing_index, address)
    }

    /// References emitted by instructions belonging to the requested function.
    pub fn references_from_function(&self, function_address: u64) -> Vec<&ReferenceEdge> {
        self.edges
            .iter()
            .filter(|edge| edge.source_functions.contains(&function_address))
            .collect()
    }

    /// References whose resolved destination is the requested function entry.
    pub fn references_to_function(&self, function_address: u64) -> Vec<&ReferenceEdge> {
        self.edges
            .iter()
            .filter(|edge| edge.target_function == Some(function_address))
            .collect()
    }

    pub fn function_relationship_count(&self) -> usize {
        self.function_references.len()
    }

    pub fn json(&self) -> JsonValue {
        JsonValue::object([
            ("schema_version", JsonValue::U64(1)),
            (
                "node_count",
                JsonValue::U64(self.nodes.len() as u64),
            ),
            (
                "edge_count",
                JsonValue::U64(self.edges.len() as u64),
            ),
            (
                "function_relationship_count",
                JsonValue::U64(self.function_references.len() as u64),
            ),
            (
                "constant_use_count",
                JsonValue::U64(self.constant_uses.len() as u64),
            ),
            (
                "shared_data_reference_count",
                JsonValue::U64(self.shared_data_references.len() as u64),
            ),
            (
                "unresolved_control_flow_count",
                JsonValue::U64(self.unresolved_control_flow.len() as u64),
            ),
            (
                "unresolved_memory_reference_count",
                JsonValue::U64(self.unresolved_memory_references.len() as u64),
            ),
            (
                "nodes",
                JsonValue::array(self.nodes.iter().map(node_json)),
            ),
            (
                "edges",
                JsonValue::array(self.edges.iter().map(edge_json)),
            ),
            (
                "function_relationships",
                JsonValue::array(
                    self.function_references
                        .iter()
                        .map(function_reference_json),
                ),
            ),
            (
                "constant_uses",
                JsonValue::array(self.constant_uses.iter().map(constant_use_json)),
            ),
            (
                "shared_data_references",
                JsonValue::array(
                    self.shared_data_references
                        .iter()
                        .map(shared_data_reference_json),
                ),
            ),
            (
                "unresolved_control_flow",
                JsonValue::array(
                    self.unresolved_control_flow
                        .iter()
                        .map(unresolved_control_flow_json),
                ),
            ),
            (
                "unresolved_memory_references",
                JsonValue::array(
                    self.unresolved_memory_references
                        .iter()
                        .map(unresolved_memory_json),
                ),
            ),
            ("truncated", JsonValue::Bool(self.truncated)),
        ])
    }

    pub fn text_summary(&self) -> String {
        let imports = self
            .edges
            .iter()
            .filter(|edge| edge.target_kind == ReferenceNodeKind::Import)
            .count();
        let data = self
            .edges
            .iter()
            .filter(|edge| edge.kind == XrefKind::Data)
            .count();
        format!(
            "Cross-reference intelligence: {} nodes | {} edges | {} function relationships | {} constant uses | {} shared-data relationships | {} import references | {} data references | {} unresolved control-flow targets | {} unresolved memory references{}.\n",
            self.nodes.len(),
            self.edges.len(),
            self.function_references.len(),
            self.constant_uses.len(),
            self.shared_data_references.len(),
            imports,
            data,
            self.unresolved_control_flow.len(),
            self.unresolved_memory_references.len(),
            if self.truncated { " | partial" } else { "" }
        )
    }

    fn edges_for<'a>(
        &'a self,
        index: &BTreeMap<u64, Vec<usize>>,
        address: u64,
    ) -> Vec<&'a ReferenceEdge> {
        index
            .get(&address)
            .map(|indices| indices.iter().filter_map(|index| self.edges.get(*index)).collect())
            .unwrap_or_default()
    }
}

pub fn analyze(report: &AnalysisReport, data_flow: &DataFlowReport) -> CrossReferenceReport {
    let mut function_names = BTreeMap::new();
    let mut instruction_functions: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    let mut instruction_map: BTreeMap<u64, &Instruction> = BTreeMap::new();
    let mut function_starts = BTreeSet::new();

    for function in &report.functions {
        function_starts.insert(function.address);
        function_names.insert(function.address, function.name.clone());
        for block in &function.blocks {
            for instruction in &block.instructions {
                instruction_functions
                    .entry(instruction.address)
                    .or_default()
                    .insert(function.address);
                instruction_map.entry(instruction.address).or_insert(instruction);
            }
        }
    }

    let mut edge_map: BTreeMap<(u64, u64, XrefKind), (Option<String>, String)> =
        BTreeMap::new();
    for reference in &report.cross_references {
        let target_name = reference.target_name.clone();
        let evidence = evidence_for_reference(
            reference.kind,
            instruction_map.get(&reference.from).copied(),
        );
        edge_map
            .entry((reference.from, reference.to, reference.kind))
            .and_modify(|(name, current_evidence)| {
                if name.is_none() {
                    *name = target_name.clone();
                }
                if evidence == "constant_propagation" {
                    *current_evidence = evidence.clone();
                }
            })
            .or_insert((target_name, evidence));
    }

    // Data-flow can resolve memory addresses after CFG joins. Include those
    // relationships even when the decoder could not emit a direct xref.
    for function in &data_flow.functions {
        for access in &function.memory_accesses {
            let Some(target) = access.target else {
                continue;
            };
            let key = (access.instruction_address, target, XrefKind::Data);
            edge_map
                .entry(key)
                .and_modify(|(name, _evidence)| {
                    if name.is_none() {
                        *name = access.symbol.clone();
                    }
                })
                .or_insert_with(|| {
                    (
                        access.symbol.clone(),
                        if access.symbol.is_some() {
                            "dataflow_symbol_resolution".to_string()
                        } else {
                            "dataflow_address_resolution".to_string()
                        },
                    )
                });
            instruction_functions
                .entry(access.instruction_address)
                .or_default()
                .insert(function.function_address);
        }
    }

    let mut truncated = report.limits_reached || data_flow.truncated;
    if edge_map.len() > MAX_XREF_EDGES {
        edge_map = edge_map
            .into_iter()
            .take(MAX_XREF_EDGES)
            .collect();
        truncated = true;
    }

    let mut nodes: BTreeMap<u64, ReferenceNode> = BTreeMap::new();
    for (address, owners) in &instruction_functions {
        upsert_node(
            &mut nodes,
            *address,
            if function_starts.contains(address) {
                ReferenceNodeKind::Function
            } else {
                ReferenceNodeKind::Instruction
            },
            function_names.get(address).cloned(),
            owners.iter().copied().collect(),
        );
    }

    let mut edges = Vec::with_capacity(edge_map.len());
    let mut function_sites: BTreeMap<(u64, u64, XrefKind), BTreeSet<u64>> = BTreeMap::new();

    for ((from, to, kind), (target_name, evidence)) in edge_map {
        let source_functions = instruction_functions
            .get(&from)
            .map(|owners| owners.iter().copied().collect::<Vec<_>>())
            .unwrap_or_default();
        let target_function = function_starts.contains(&to).then_some(to);
        let target_kind = classify_target(
            to,
            kind,
            target_name.as_deref(),
            target_function.is_some(),
            instruction_map.contains_key(&to),
        );

        upsert_node(
            &mut nodes,
            from,
            if function_starts.contains(&from) {
                ReferenceNodeKind::Function
            } else {
                ReferenceNodeKind::Instruction
            },
            function_names.get(&from).cloned(),
            source_functions.clone(),
        );
        let target_name = target_name.or_else(|| {
            target_function.and_then(|address| function_names.get(&address).cloned())
        });
        upsert_node(
            &mut nodes,
            to,
            target_kind,
            target_name,
            target_function.into_iter().collect(),
        );

        if let Some(target_function) = target_function {
            for source_function in &source_functions {
                function_sites
                    .entry((*source_function, target_function, kind))
                    .or_default()
                    .insert(from);
            }
        }

        edges.push(ReferenceEdge {
            from,
            to,
            kind,
            source_functions,
            target_function,
            target_kind,
            evidence,
        });
    }

    edges.sort_by_key(|edge| (edge.to, edge.from, edge.kind));
    let mut incoming_index: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    let mut outgoing_index: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (index, edge) in edges.iter().enumerate() {
        *nodes
            .get_mut(&edge.from)
            .expect("source node inserted for every edge")
            .outgoing_count += 1;
        *nodes
            .get_mut(&edge.to)
            .expect("target node inserted for every edge")
            .incoming_count += 1;
        outgoing_index.entry(edge.from).or_default().push(index);
        incoming_index.entry(edge.to).or_default().push(index);
    }

    let function_references = function_sites
        .into_iter()
        .map(|((from_function, to_function, kind), sites)| FunctionReference {
            from_function,
            to_function,
            kind,
            reference_count: sites.len(),
            sites: sites.into_iter().collect(),
        })
        .collect();

    let mut constant_uses = Vec::new();
    for function in &data_flow.functions {
        let constants = function
            .constant_values
            .iter()
            .map(|fact| ((fact.register.clone(), fact.instruction_address), fact.value))
            .collect::<BTreeMap<_, _>>();
        let mut seen_uses = BTreeSet::new();
        for dependency in &function.register_dependencies {
            let Some(value) = constants.get(&(dependency.register.clone(), dependency.definition))
            else {
                continue;
            };
            let key = (
                dependency.definition,
                dependency.use_site,
                dependency.register.clone(),
                *value,
            );
            if seen_uses.insert(key.clone()) {
                constant_uses.push(ConstantUse {
                    function_address: function.function_address,
                    definition_site: key.0,
                    use_site: key.1,
                    register: key.2,
                    value: key.3,
                });
            }
        }
    }
    constant_uses.sort_by_key(|item| {
        (
            item.function_address,
            item.definition_site,
            item.use_site,
            item.register.clone(),
            item.value,
        )
    });

    let shared_data_references = data_flow
        .shared_memory
        .iter()
        .map(|relationship| SharedDataReference {
            address: relationship.address,
            symbol: relationship.symbol.clone(),
            functions: relationship.functions.clone(),
            reference_count: relationship.reference_count,
        })
        .collect();

    let mut unresolved_control_flow = Vec::new();
    for (address, instruction) in &instruction_map {
        if !matches!(
            instruction.flow,
            FlowKind::Call | FlowKind::Jump | FlowKind::ConditionalJump
        ) || instruction.target.is_some()
            || edge_map_has_control_flow_source(report, *address)
        {
            continue;
        }
        unresolved_control_flow.push(UnresolvedControlFlow {
            function_addresses: instruction_functions
                .get(address)
                .map(|owners| owners.iter().copied().collect())
                .unwrap_or_default(),
            instruction_address: *address,
            mnemonic: instruction.mnemonic.clone(),
            operands: instruction.operands.clone(),
            flow: instruction.flow,
        });
    }

    let unresolved_memory_references = data_flow
        .functions
        .iter()
        .flat_map(|function| {
            function
                .memory_accesses
                .iter()
                .filter(|access| access.target.is_none())
                .map(move |access| UnresolvedMemoryReference {
                    function_address: function.function_address,
                    instruction_address: access.instruction_address,
                    operation: access.operation.clone(),
                    region: access.region.clone(),
                    base_register: access.base_register.clone(),
                    index_register: access.index_register.clone(),
                    relative_offset: access.relative_offset,
                    evidence: access.evidence.clone(),
                })
        })
        .collect();

    let mut node_values = nodes.into_values().collect::<Vec<_>>();
    node_values.sort_by_key(|node| node.address);
    edges.sort_by_key(|edge| (edge.to, edge.from, edge.kind));
    unresolved_control_flow.sort_by_key(|item| item.instruction_address);

    CrossReferenceReport {
        nodes: node_values,
        edges,
        function_references,
        constant_uses,
        shared_data_references,
        unresolved_control_flow,
        unresolved_memory_references,
        truncated,
        incoming_index,
        outgoing_index,
    }
}

fn edge_map_has_control_flow_source(report: &AnalysisReport, address: u64) -> bool {
    report.cross_references.iter().any(|reference| {
        reference.from == address
            && matches!(
                reference.kind,
                XrefKind::Call | XrefKind::TailCall | XrefKind::Import | XrefKind::Branch
            )
    })
}

fn evidence_for_reference(kind: XrefKind, instruction: Option<&Instruction>) -> String {
    if kind == XrefKind::Import {
        return "import_thunk_reference".to_string();
    }
    if kind == XrefKind::Data {
        return "decoded_memory_reference".to_string();
    }
    if instruction.is_some_and(|instruction| {
        instruction.annotations.iter().any(|annotation| {
            annotation.to_ascii_lowercase().contains("inferred")
                || annotation
                    .to_ascii_lowercase()
                    .contains("constant propagation")
        })
    }) {
        return "constant_propagation".to_string();
    }
    "decoded_control_flow".to_string()
}

fn classify_target(
    _address: u64,
    kind: XrefKind,
    target_name: Option<&str>,
    is_function: bool,
    is_instruction: bool,
) -> ReferenceNodeKind {
    if is_function {
        ReferenceNodeKind::Function
    } else if kind == XrefKind::Import
        || target_name.is_some_and(|name| name.contains('!'))
    {
        ReferenceNodeKind::Import
    } else if target_name.is_some_and(|name| {
        name.starts_with("string:") || (name.starts_with('"') && name.ends_with('"'))
    }) {
        ReferenceNodeKind::String
    } else if target_name.is_some() {
        ReferenceNodeKind::Symbol
    } else if is_instruction || matches!(kind, XrefKind::Call | XrefKind::TailCall | XrefKind::Branch)
    {
        ReferenceNodeKind::CodeAddress
    } else if kind == XrefKind::Data {
        ReferenceNodeKind::DataAddress
    } else {
        ReferenceNodeKind::Unknown
    }
}

fn upsert_node(
    nodes: &mut BTreeMap<u64, ReferenceNode>,
    address: u64,
    kind: ReferenceNodeKind,
    name: Option<String>,
    containing_functions: Vec<u64>,
) {
    match nodes.get_mut(&address) {
        Some(existing) => {
            if kind.priority() > existing.kind.priority() {
                existing.kind = kind;
            }
            if existing.name.is_none() {
                existing.name = name;
            }
            let mut owners = existing
                .containing_functions
                .iter()
                .copied()
                .chain(containing_functions)
                .collect::<BTreeSet<_>>();
            existing.containing_functions = std::mem::take(&mut owners).into_iter().collect();
        }
        None => {
            nodes.insert(
                address,
                ReferenceNode {
                    address,
                    kind,
                    name,
                    containing_functions,
                    incoming_count: 0,
                    outgoing_count: 0,
                },
            );
        }
    }
}

fn node_json(node: &ReferenceNode) -> JsonValue {
    JsonValue::object([
        ("address", JsonValue::U64(node.address)),
        ("kind", JsonValue::string(node.kind.label())),
        (
            "name",
            node.name
                .as_ref()
                .map(|name| JsonValue::string(name.clone()))
                .unwrap_or(JsonValue::Null),
        ),
        (
            "containing_functions",
            JsonValue::array(
                node.containing_functions
                    .iter()
                    .copied()
                    .map(JsonValue::U64),
            ),
        ),
        ("incoming_count", JsonValue::U64(node.incoming_count as u64)),
        ("outgoing_count", JsonValue::U64(node.outgoing_count as u64)),
    ])
}

fn edge_json(edge: &ReferenceEdge) -> JsonValue {
    JsonValue::object([
        ("from", JsonValue::U64(edge.from)),
        ("to", JsonValue::U64(edge.to)),
        ("kind", JsonValue::string(edge.kind.label())),
        (
            "source_functions",
            JsonValue::array(
                edge.source_functions
                    .iter()
                    .copied()
                    .map(JsonValue::U64),
            ),
        ),
        (
            "target_function",
            edge.target_function
                .map(JsonValue::U64)
                .unwrap_or(JsonValue::Null),
        ),
        ("target_kind", JsonValue::string(edge.target_kind.label())),
        ("evidence", JsonValue::string(edge.evidence.clone())),
    ])
}

fn function_reference_json(reference: &FunctionReference) -> JsonValue {
    JsonValue::object([
        ("from_function", JsonValue::U64(reference.from_function)),
        ("to_function", JsonValue::U64(reference.to_function)),
        ("kind", JsonValue::string(reference.kind.label())),
        (
            "reference_count",
            JsonValue::U64(reference.reference_count as u64),
        ),
        (
            "sites",
            JsonValue::array(reference.sites.iter().copied().map(JsonValue::U64)),
        ),
    ])
}

fn constant_use_json(reference: &ConstantUse) -> JsonValue {
    JsonValue::object([
        ("function_address", JsonValue::U64(reference.function_address)),
        ("definition_site", JsonValue::U64(reference.definition_site)),
        ("use_site", JsonValue::U64(reference.use_site)),
        ("register", JsonValue::string(reference.register.clone())),
        ("value", JsonValue::U64(reference.value)),
    ])
}

fn shared_data_reference_json(reference: &SharedDataReference) -> JsonValue {
    JsonValue::object([
        ("address", JsonValue::U64(reference.address)),
        (
            "symbol",
            reference
                .symbol
                .as_ref()
                .map(|name| JsonValue::string(name.clone()))
                .unwrap_or(JsonValue::Null),
        ),
        (
            "functions",
            JsonValue::array(reference.functions.iter().copied().map(JsonValue::U64)),
        ),
        (
            "reference_count",
            JsonValue::U64(reference.reference_count as u64),
        ),
    ])
}

fn unresolved_control_flow_json(reference: &UnresolvedControlFlow) -> JsonValue {
    JsonValue::object([
        (
            "function_addresses",
            JsonValue::array(
                reference
                    .function_addresses
                    .iter()
                    .copied()
                    .map(JsonValue::U64),
            ),
        ),
        (
            "instruction_address",
            JsonValue::U64(reference.instruction_address),
        ),
        ("mnemonic", JsonValue::string(reference.mnemonic.clone())),
        ("operands", JsonValue::string(reference.operands.clone())),
        ("flow", JsonValue::string(reference.flow.label())),
    ])
}

fn unresolved_memory_json(reference: &UnresolvedMemoryReference) -> JsonValue {
    JsonValue::object([
        ("function_address", JsonValue::U64(reference.function_address)),
        (
            "instruction_address",
            JsonValue::U64(reference.instruction_address),
        ),
        ("operation", JsonValue::string(reference.operation.clone())),
        ("region", JsonValue::string(reference.region.clone())),
        (
            "base_register",
            reference
                .base_register
                .as_ref()
                .map(|value| JsonValue::string(value.clone()))
                .unwrap_or(JsonValue::Null),
        ),
        (
            "index_register",
            reference
                .index_register
                .as_ref()
                .map(|value| JsonValue::string(value.clone()))
                .unwrap_or(JsonValue::Null),
        ),
        (
            "relative_offset",
            reference
                .relative_offset
                .map(|value| JsonValue::string(value.to_string()))
                .unwrap_or(JsonValue::Null),
        ),
        ("evidence", JsonValue::string(reference.evidence.clone())),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::model::{
        AnalysisReport, BasicBlock, DisasmArchitecture, Function, Instruction,
    };
    use crate::formats::model::Endianness;

    fn instruction(
        address: u64,
        flow: FlowKind,
        target: Option<u64>,
        mnemonic: &str,
    ) -> Instruction {
        Instruction {
            file_offset: address - 0x1000,
            address,
            size: 1,
            instruction_id: 0,
            bytes: vec![0x90],
            mnemonic: mnemonic.to_string(),
            operands: String::new(),
            operand_details: Vec::new(),
            registers_read: Vec::new(),
            registers_written: Vec::new(),
            groups: Vec::new(),
            annotations: Vec::new(),
            flow,
            target,
        }
    }

    fn fixture() -> AnalysisReport {
        let caller = Function {
            address: 0x1000,
            name: "caller".to_string(),
            source: "symbol".to_string(),
            architecture: DisasmArchitecture::X86_64,
            declared_size: None,
            blocks: vec![BasicBlock {
                start: 0x1000,
                end: 0x1011,
                instructions: vec![
                    instruction(0x1000, FlowKind::Call, Some(0x2000), "call"),
                    instruction(0x1005, FlowKind::Call, None, "call"),
                    instruction(0x100A, FlowKind::Normal, None, "mov"),
                    instruction(0x1010, FlowKind::Call, None, "call"),
                ],
                successors: Vec::new(),
            }],
        };
        let callee = Function {
            address: 0x2000,
            name: "callee".to_string(),
            source: "symbol".to_string(),
            architecture: DisasmArchitecture::X86_64,
            declared_size: None,
            blocks: vec![BasicBlock {
                start: 0x2000,
                end: 0x2001,
                instructions: vec![instruction(0x2000, FlowKind::Return, None, "ret")],
                successors: Vec::new(),
            }],
        };
        AnalysisReport {
            path: "xref-fixture".to_string(),
            format: "raw".to_string(),
            architecture: DisasmArchitecture::X86_64,
            endianness: Endianness::Little,
            entrypoint: Some(0x1000),
            functions: vec![caller, callee],
            cross_references: vec![
                super::super::model::CrossReference {
                    from: 0x1000,
                    to: 0x2000,
                    kind: XrefKind::Call,
                    target_name: Some("callee".to_string()),
                },
                super::super::model::CrossReference {
                    from: 0x1005,
                    to: 0x4000,
                    kind: XrefKind::Import,
                    target_name: Some("KERNEL32.dll!CreateFileW".to_string()),
                },
                super::super::model::CrossReference {
                    from: 0x100A,
                    to: 0x3000,
                    kind: XrefKind::Data,
                    target_name: Some("global_config".to_string()),
                },
            ],
            diagnostics: Vec::new(),
            limits_reached: false,
        }
    }

    #[test]
    fn builds_bidirectional_address_and_function_relationship_indexes() {
        let report = fixture();
        let data_flow = report.data_flow();
        let xrefs = analyze(&report, &data_flow);

        assert_eq!(xrefs.incoming(0x2000).len(), 1);
        assert_eq!(xrefs.outgoing(0x1000).len(), 1);
        assert_eq!(xrefs.references_from_function(0x1000).len(), 3);
        assert_eq!(xrefs.references_to_function(0x2000).len(), 1);
        assert_eq!(xrefs.function_relationship_count(), 1);
        assert_eq!(xrefs.function_references[0].from_function, 0x1000);
        assert_eq!(xrefs.function_references[0].to_function, 0x2000);
        assert_eq!(xrefs.function_references[0].sites, vec![0x1000]);
    }

    #[test]
    fn classifies_imports_symbols_and_data_targets() {
        let report = fixture();
        let data_flow = report.data_flow();
        let xrefs = analyze(&report, &data_flow);

        let import = xrefs.nodes.iter().find(|node| node.address == 0x4000).unwrap();
        assert_eq!(import.kind, ReferenceNodeKind::Import);
        assert_eq!(import.name.as_deref(), Some("KERNEL32.dll!CreateFileW"));

        let data = xrefs.nodes.iter().find(|node| node.address == 0x3000).unwrap();
        assert_eq!(data.kind, ReferenceNodeKind::Symbol);
        assert_eq!(data.name.as_deref(), Some("global_config"));
    }

    #[test]
    fn classifies_explicitly_labelled_string_references() {
        let mut report = fixture();
        report.cross_references.push(super::super::model::CrossReference {
            from: 0x100A,
            to: 0x5000,
            kind: XrefKind::Data,
            target_name: Some("string:configuration loaded".to_string()),
        });
        let data_flow = report.data_flow();
        let xrefs = analyze(&report, &data_flow);

        let string = xrefs.nodes.iter().find(|node| node.address == 0x5000).unwrap();
        assert_eq!(string.kind, ReferenceNodeKind::String);
        assert_eq!(string.name.as_deref(), Some("string:configuration loaded"));
    }

    #[test]
    fn correlates_constant_definitions_with_register_use_sites_and_shared_data() {
        use crate::disasm::dataflow::{
            ConstantValueFact, DataFlowReport, FunctionDataFlow, RegisterDependency,
            SharedMemoryRelationship,
        };

        let report = fixture();
        let data_flow = DataFlowReport {
            functions: vec![FunctionDataFlow {
                function_address: 0x1000,
                entry_register_inputs: Vec::new(),
                abi_argument_register_inputs: Vec::new(),
                register_dependencies: vec![RegisterDependency {
                    function_address: 0x1000,
                    definition: 0x100A,
                    use_site: 0x1010,
                    register: "rax".to_string(),
                }],
                constant_values: vec![ConstantValueFact {
                    function_address: 0x1000,
                    instruction_address: 0x100A,
                    register: "rax".to_string(),
                    value: 0x3000,
                }],
                memory_accesses: Vec::new(),
                stack_variables: Vec::new(),
                return_value_definitions: Vec::new(),
                call_argument_flows: Vec::new(),
            }],
            shared_memory: vec![SharedMemoryRelationship {
                address: 0x3000,
                symbol: Some("global_config".to_string()),
                functions: vec![0x1000, 0x2000],
                reference_count: 3,
            }],
            truncated: false,
            diagnostics: Vec::new(),
        };

        let xrefs = analyze(&report, &data_flow);
        assert_eq!(xrefs.constant_uses.len(), 1);
        assert_eq!(xrefs.constant_uses[0].definition_site, 0x100A);
        assert_eq!(xrefs.constant_uses[0].use_site, 0x1010);
        assert_eq!(xrefs.constant_uses[0].value, 0x3000);
        assert_eq!(xrefs.shared_data_references.len(), 1);
        assert_eq!(xrefs.shared_data_references[0].functions, vec![0x1000, 0x2000]);
    }

    #[test]
    fn does_not_treat_a_data_operand_reference_as_a_resolved_call_target() {
        let mut report = fixture();
        report.cross_references.push(super::super::model::CrossReference {
            from: 0x1010,
            to: 0x6000,
            kind: XrefKind::Data,
            target_name: None,
        });
        let data_flow = report.data_flow();
        let xrefs = analyze(&report, &data_flow);

        assert!(xrefs
            .unresolved_control_flow
            .iter()
            .any(|item| item.instruction_address == 0x1010));
    }

    #[test]
    fn reports_unresolved_control_flow_without_fabricating_an_address() {
        let report = fixture();
        let data_flow = report.data_flow();
        let xrefs = analyze(&report, &data_flow);

        assert_eq!(xrefs.unresolved_control_flow.len(), 1);
        let unresolved = &xrefs.unresolved_control_flow[0];
        assert_eq!(unresolved.instruction_address, 0x1010);
        assert_eq!(unresolved.flow, FlowKind::Call);
    }

    #[test]
    fn serializes_relationships_and_reverse_edge_counts() {
        let report = fixture();
        let data_flow = report.data_flow();
        let xrefs = analyze(&report, &data_flow);
        let json = xrefs.json().to_json();

        assert!(json.contains("\"function_relationships\""));
        assert!(json.contains("\"incoming_count\""));
        assert!(json.contains("\"unresolved_control_flow\""));
        assert!(json.contains("\"target_kind\":\"import\""));

        let report_json = report.json().to_json();
        assert!(report_json.contains("\"cross_reference_analysis\""));
        assert!(report.text().contains("Cross-reference intelligence:"));
    }
}
