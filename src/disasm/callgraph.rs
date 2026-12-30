//! Interprocedural call-graph construction and graph queries.
//!
//! The graph is derived from recovered function relationships and typed
//! cross-reference edges. It never turns an unresolved indirect branch into a
//! guessed function edge.

use super::model::{AnalysisReport, XrefKind};
use super::xref::{CrossReferenceReport, ReferenceNodeKind};
use super::confidence::AnalysisConfidenceReport;
use crate::output::JsonValue;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_CALL_GRAPH_EDGES: usize = 250_000;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CallGraphNodeKind {
    Function,
    Import,
    UnresolvedTarget,
}

impl CallGraphNodeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Function => "function",
            Self::Import => "import",
            Self::UnresolvedTarget => "unresolved_target",
        }
    }
}

#[derive(Clone, Debug)]
pub struct CallGraphNode {
    pub address: u64,
    pub kind: CallGraphNodeKind,
    pub name: Option<String>,
    pub confidence_score: Option<u8>,
    pub confidence_level: Option<String>,
    pub fan_in: usize,
    pub fan_out: usize,
    pub component_id: Option<u64>,
    pub recursive: bool,
    /// None means no entry point was available to compute reachability.
    pub reachable_from_entry: Option<bool>,
}

#[derive(Clone, Debug)]
pub struct CallGraphEdge {
    pub from: u64,
    pub to: u64,
    pub kind: XrefKind,
    pub call_sites: Vec<u64>,
    pub reference_count: usize,
    pub target_kind: CallGraphNodeKind,
    /// Conservative minimum D6 confidence across this edge's resolved call sites.
    pub confidence_score: Option<u8>,
    pub confidence_level: Option<String>,
}

#[derive(Clone, Debug)]
pub struct CallGraphComponent {
    /// The minimum function address in the component; stable across runs.
    pub id: u64,
    pub functions: Vec<u64>,
    pub recursive: bool,
}

#[derive(Clone, Debug)]
pub struct UnresolvedCallSite {
    pub function_addresses: Vec<u64>,
    pub instruction_address: u64,
    pub mnemonic: String,
    pub operands: String,
}

#[derive(Clone, Debug)]
pub struct CallGraphReport {
    pub nodes: Vec<CallGraphNode>,
    pub edges: Vec<CallGraphEdge>,
    pub components: Vec<CallGraphComponent>,
    pub root_functions: Vec<u64>,
    pub leaf_functions: Vec<u64>,
    pub unreachable_functions: Vec<u64>,
    pub unresolved_call_sites: Vec<UnresolvedCallSite>,
    pub entrypoint: Option<u64>,
    pub function_count: usize,
    pub function_edge_count: usize,
    pub import_edge_count: usize,
    pub recursive_function_count: usize,
    pub reachable_function_count: usize,
    pub truncated: bool,
    function_adjacency: BTreeMap<u64, BTreeSet<u64>>,
    reverse_function_adjacency: BTreeMap<u64, BTreeSet<u64>>,
    graph_adjacency: BTreeMap<u64, BTreeSet<u64>>,
}

impl CallGraphReport {
    /// Direct callers which resolve to known function entries.
    pub fn callers_of(&self, function_address: u64) -> Vec<u64> {
        self.reverse_function_adjacency
            .get(&function_address)
            .map(|addresses| addresses.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Direct callees which resolve to known function entries.
    pub fn callees_of(&self, function_address: u64) -> Vec<u64> {
        self.function_adjacency
            .get(&function_address)
            .map(|addresses| addresses.iter().copied().collect())
            .unwrap_or_default()
    }

    /// All graph nodes reachable from an address, excluding the starting node.
    pub fn reachable_from(&self, start: u64) -> Vec<u64> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(start);
        visited.insert(start);

        while let Some(current) = queue.pop_front() {
            if let Some(neighbors) = self.graph_adjacency.get(&current) {
                for neighbor in neighbors {
                    if visited.insert(*neighbor) {
                        queue.push_back(*neighbor);
                    }
                }
            }
        }
        visited.remove(&start);
        visited.into_iter().collect()
    }

    /// Shortest known function-to-function call path, including both endpoints.
    pub fn shortest_path(&self, from: u64, to: u64) -> Option<Vec<u64>> {
        if from == to {
            return self
                .function_adjacency
                .contains_key(&from)
                .then_some(vec![from]);
        }
        if !self.function_adjacency.contains_key(&from)
            || !self.function_adjacency.contains_key(&to)
        {
            return None;
        }

        let mut previous = BTreeMap::<u64, u64>::new();
        let mut visited = BTreeSet::from([from]);
        let mut queue = VecDeque::from([from]);
        while let Some(current) = queue.pop_front() {
            if let Some(neighbors) = self.function_adjacency.get(&current) {
                for neighbor in neighbors {
                    if visited.insert(*neighbor) {
                        previous.insert(*neighbor, current);
                        if *neighbor == to {
                            let mut path = vec![to];
                            let mut cursor = to;
                            while let Some(parent) = previous.get(&cursor).copied() {
                                path.push(parent);
                                cursor = parent;
                            }
                            path.reverse();
                            return Some(path);
                        }
                        queue.push_back(*neighbor);
                    }
                }
            }
        }
        None
    }

    pub fn json(&self) -> JsonValue {
        JsonValue::object([
            ("schema_version", JsonValue::U64(1)),
            ("entrypoint", self.entrypoint.map(JsonValue::U64).unwrap_or(JsonValue::Null)),
            ("function_count", JsonValue::U64(self.function_count as u64)),
            ("node_count", JsonValue::U64(self.nodes.len() as u64)),
            ("edge_count", JsonValue::U64(self.edges.len() as u64)),
            ("function_edge_count", JsonValue::U64(self.function_edge_count as u64)),
            ("import_edge_count", JsonValue::U64(self.import_edge_count as u64)),
            ("component_count", JsonValue::U64(self.components.len() as u64)),
            ("recursive_function_count", JsonValue::U64(self.recursive_function_count as u64)),
            ("reachable_function_count", JsonValue::U64(self.reachable_function_count as u64)),
            ("root_functions", JsonValue::array(self.root_functions.iter().copied().map(JsonValue::U64))),
            ("leaf_functions", JsonValue::array(self.leaf_functions.iter().copied().map(JsonValue::U64))),
            ("unreachable_functions", JsonValue::array(self.unreachable_functions.iter().copied().map(JsonValue::U64))),
            ("nodes", JsonValue::array(self.nodes.iter().map(node_json))),
            ("edges", JsonValue::array(self.edges.iter().map(edge_json))),
            ("components", JsonValue::array(self.components.iter().map(component_json))),
            ("unresolved_call_sites", JsonValue::array(self.unresolved_call_sites.iter().map(unresolved_call_json))),
            ("truncated", JsonValue::Bool(self.truncated)),
        ])
    }

    pub fn text_summary(&self) -> String {
        format!(
            "Call-graph intelligence: {} functions | {} function-call edges | {} import edges | {} SCCs | {} recursive functions | {} reachable functions | {} roots | {} leaves | {} unresolved calls{}.\n",
            self.function_count,
            self.function_edge_count,
            self.import_edge_count,
            self.components.len(),
            self.recursive_function_count,
            self.reachable_function_count,
            self.root_functions.len(),
            self.leaf_functions.len(),
            self.unresolved_call_sites.len(),
            if self.truncated { " | partial" } else { "" }
        )
    }

    fn from_parts(
        report: &AnalysisReport,
        xrefs: &CrossReferenceReport,
    ) -> Self {
        let function_by_address = report
            .functions
            .iter()
            .map(|function| (function.address, function))
            .collect::<BTreeMap<_, _>>();
        let mut edge_sites = BTreeMap::<(u64, u64, XrefKind), BTreeSet<u64>>::new();
        let mut external_targets = BTreeMap::<(u64, CallGraphNodeKind), Option<String>>::new();

        for reference in &xrefs.edges {
            if !matches!(
                reference.kind,
                XrefKind::Call | XrefKind::TailCall | XrefKind::Import
            ) {
                continue;
            }
            let target_kind = if reference.target_function.is_some() {
                CallGraphNodeKind::Function
            } else if reference.kind == XrefKind::Import
                || reference.target_kind == ReferenceNodeKind::Import
            {
                CallGraphNodeKind::Import
            } else {
                CallGraphNodeKind::UnresolvedTarget
            };

            if target_kind != CallGraphNodeKind::Function {
                let name = xrefs
                    .nodes
                    .iter()
                    .find(|node| node.address == reference.to)
                    .and_then(|node| node.name.clone());
                external_targets
                    .entry((reference.to, target_kind))
                    .and_modify(|existing| {
                        if existing.is_none() {
                            *existing = name.clone();
                        }
                    })
                    .or_insert(name);
            }

            for source_function in &reference.source_functions {
                if !function_by_address.contains_key(source_function) {
                    continue;
                }
                edge_sites
                    .entry((*source_function, reference.to, reference.kind))
                    .or_default()
                    .insert(reference.from);
            }
        }

        // The D4 function roll-up is a second, normalized source for resolved
        // function relationships. Merge sites so duplicate instruction-level
        // evidence cannot inflate edge counts.
        for relationship in &xrefs.function_references {
            if !matches!(relationship.kind, XrefKind::Call | XrefKind::TailCall)
                || !function_by_address.contains_key(&relationship.from_function)
                || !function_by_address.contains_key(&relationship.to_function)
            {
                continue;
            }
            edge_sites
                .entry((
                    relationship.from_function,
                    relationship.to_function,
                    relationship.kind,
                ))
                .or_default()
                .extend(relationship.sites.iter().copied());
        }

        let mut truncated = xrefs.truncated;
        if edge_sites.len() > MAX_CALL_GRAPH_EDGES {
            edge_sites = edge_sites
                .into_iter()
                .take(MAX_CALL_GRAPH_EDGES)
                .collect();
            truncated = true;
        }

        let mut edges = Vec::with_capacity(edge_sites.len());
        let mut nodes = BTreeMap::<u64, CallGraphNode>::new();
        for function in &report.functions {
            nodes.insert(
                function.address,
                CallGraphNode {
                    address: function.address,
                    kind: CallGraphNodeKind::Function,
                    name: Some(function.name.clone()),
                    confidence_score: None,
                    confidence_level: None,
                    fan_in: 0,
                    fan_out: 0,
                    component_id: None,
                    recursive: false,
                    reachable_from_entry: None,
                },
            );
        }

        for ((from, to, kind), sites) in edge_sites {
            let target_kind = if function_by_address.contains_key(&to) {
                CallGraphNodeKind::Function
            } else if kind == XrefKind::Import
                || external_targets.contains_key(&(to, CallGraphNodeKind::Import))
            {
                CallGraphNodeKind::Import
            } else {
                CallGraphNodeKind::UnresolvedTarget
            };
            if target_kind != CallGraphNodeKind::Function {
                let name = external_targets
                    .get(&(to, target_kind))
                    .cloned()
                    .flatten();
                nodes.entry(to).or_insert(CallGraphNode {
                    address: to,
                    kind: target_kind,
                    name,
                    confidence_score: None,
                    confidence_level: None,
                    fan_in: 0,
                    fan_out: 0,
                    component_id: None,
                    recursive: false,
                    reachable_from_entry: None,
                });
            }
            edges.push(CallGraphEdge {
                from,
                to,
                kind,
                reference_count: sites.len(),
                call_sites: sites.into_iter().collect(),
                target_kind,
                confidence_score: None,
                confidence_level: None,
            });
        }
        edges.sort_by_key(|edge| (edge.from, edge.to, edge.kind));

        let mut function_adjacency = BTreeMap::<u64, BTreeSet<u64>>::new();
        let mut reverse_function_adjacency = BTreeMap::<u64, BTreeSet<u64>>::new();
        let mut graph_adjacency = BTreeMap::<u64, BTreeSet<u64>>::new();
        let mut incoming_functions = BTreeMap::<u64, BTreeSet<u64>>::new();
        let mut outgoing_functions = BTreeMap::<u64, BTreeSet<u64>>::new();

        for function in &report.functions {
            function_adjacency.entry(function.address).or_default();
            reverse_function_adjacency.entry(function.address).or_default();
            graph_adjacency.entry(function.address).or_default();
        }

        for edge in &edges {
            graph_adjacency.entry(edge.from).or_default().insert(edge.to);
            if edge.target_kind == CallGraphNodeKind::Function {
                function_adjacency.entry(edge.from).or_default().insert(edge.to);
                reverse_function_adjacency.entry(edge.to).or_default().insert(edge.from);
                outgoing_functions.entry(edge.from).or_default().insert(edge.to);
                incoming_functions.entry(edge.to).or_default().insert(edge.from);
            }
            if let Some(node) = nodes.get_mut(&edge.from) {
                node.fan_out += 1;
            }
            if let Some(node) = nodes.get_mut(&edge.to) {
                node.fan_in += 1;
            }
        }

        let function_addresses = function_by_address.keys().copied().collect::<BTreeSet<_>>();
        let components = strongly_connected_components(&function_addresses, &function_adjacency);
        let mut recursive_functions = 0_usize;
        for component in &components {
            for address in &component.functions {
                if let Some(node) = nodes.get_mut(address) {
                    node.component_id = Some(component.id);
                    node.recursive = component.recursive;
                    if component.recursive {
                        recursive_functions += 1;
                    }
                }
            }
        }

        let reachable = report
            .entrypoint
            .filter(|entry| function_addresses.contains(entry))
            .map(|entry| {
                let mut visited = BTreeSet::from([entry]);
                let mut queue = VecDeque::from([entry]);
                while let Some(current) = queue.pop_front() {
                    if let Some(neighbors) = graph_adjacency.get(&current) {
                        for neighbor in neighbors {
                            if visited.insert(*neighbor) {
                                queue.push_back(*neighbor);
                            }
                        }
                    }
                }
                visited
            });
        for node in nodes.values_mut() {
            node.reachable_from_entry = reachable
                .as_ref()
                .map(|addresses| addresses.contains(&node.address));
        }

        let root_functions = function_addresses
            .iter()
            .filter(|address| incoming_functions.get(address).is_none_or(BTreeSet::is_empty))
            .copied()
            .collect::<Vec<_>>();
        let leaf_functions = function_addresses
            .iter()
            .filter(|address| outgoing_functions.get(address).is_none_or(BTreeSet::is_empty))
            .copied()
            .collect::<Vec<_>>();
        let unreachable_functions = reachable
            .as_ref()
            .map(|addresses| {
                function_addresses
                    .iter()
                    .filter(|address| !addresses.contains(address))
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        let reachable_function_count = reachable
            .as_ref()
            .map(|addresses| addresses.intersection(&function_addresses).count())
            .unwrap_or(0);

        let mut unresolved_call_sites = xrefs
            .unresolved_control_flow
            .iter()
            .filter(|reference| reference.flow == super::model::FlowKind::Call)
            .map(|reference| UnresolvedCallSite {
                function_addresses: reference.function_addresses.clone(),
                instruction_address: reference.instruction_address,
                mnemonic: reference.mnemonic.clone(),
                operands: reference.operands.clone(),
            })
            .collect::<Vec<_>>();
        unresolved_call_sites.sort_by_key(|reference| reference.instruction_address);

        let nodes = nodes.into_values().collect::<Vec<_>>();
        let function_edge_count = edges
            .iter()
            .filter(|edge| edge.target_kind == CallGraphNodeKind::Function)
            .count();
        let import_edge_count = edges
            .iter()
            .filter(|edge| edge.target_kind == CallGraphNodeKind::Import)
            .count();

        Self {
            nodes,
            edges,
            components,
            root_functions,
            leaf_functions,
            unreachable_functions,
            unresolved_call_sites,
            entrypoint: report.entrypoint,
            function_count: function_addresses.len(),
            function_edge_count,
            import_edge_count,
            recursive_function_count: recursive_functions,
            reachable_function_count,
            truncated,
            function_adjacency,
            reverse_function_adjacency,
            graph_adjacency,
        }
    }
}

pub fn analyze(report: &AnalysisReport, xrefs: &CrossReferenceReport) -> CallGraphReport {
    let data_flow = report.data_flow();
    let confidence = super::confidence::analyze(report, &data_flow, xrefs);
    analyze_with_confidence(report, xrefs, &confidence)
}

pub fn analyze_with_confidence(
    report: &AnalysisReport,
    xrefs: &CrossReferenceReport,
    confidence: &AnalysisConfidenceReport,
) -> CallGraphReport {
    let mut graph = CallGraphReport::from_parts(report, xrefs);
    for edge in &mut graph.edges {
        let minimum_site_score = edge
            .call_sites
            .iter()
            .filter_map(|site| confidence.reference(*site, edge.to, edge.kind))
            .filter_map(|finding| finding.score)
            .min();
        if let Some(score) = minimum_site_score {
            edge.confidence_score = Some(score);
            edge.confidence_level = Some(
                super::confidence::ConfidenceLevel::from_score(score, true)
                    .label()
                    .to_string(),
            );
        }
    }
    for node in &mut graph.nodes {
        if node.kind != CallGraphNodeKind::Function {
            continue;
        }
        if let Some(finding) = confidence.function(node.address) {
            node.confidence_score = Some(finding.score);
            node.confidence_level = Some(finding.level.label().to_string());
        }
    }
    graph
}

fn strongly_connected_components(
    functions: &BTreeSet<u64>,
    adjacency: &BTreeMap<u64, BTreeSet<u64>>,
) -> Vec<CallGraphComponent> {
    let mut reverse = functions
        .iter()
        .map(|address| (*address, BTreeSet::new()))
        .collect::<BTreeMap<_, _>>();
    for (from, destinations) in adjacency {
        for to in destinations {
            if let Some(callers) = reverse.get_mut(to) {
                callers.insert(*from);
            }
        }
    }

    // Iterative Kosaraju passes avoid recursion depth depending on file contents.
    let mut visited = BTreeSet::new();
    let mut finish_order = Vec::with_capacity(functions.len());
    for root in functions {
        if visited.contains(root) {
            continue;
        }
        let mut stack = vec![(*root, false)];
        while let Some((current, expanded)) = stack.pop() {
            if expanded {
                finish_order.push(current);
                continue;
            }
            if !visited.insert(current) {
                continue;
            }
            stack.push((current, true));
            if let Some(neighbors) = adjacency.get(&current) {
                for neighbor in neighbors.iter().rev() {
                    if !visited.contains(neighbor) {
                        stack.push((*neighbor, false));
                    }
                }
            }
        }
    }

    visited.clear();
    let mut components = Vec::new();
    for root in finish_order.into_iter().rev() {
        if !visited.insert(root) {
            continue;
        }
        let mut component = Vec::new();
        let mut stack = vec![root];
        while let Some(current) = stack.pop() {
            component.push(current);
            if let Some(neighbors) = reverse.get(&current) {
                for neighbor in neighbors.iter().rev() {
                    if visited.insert(*neighbor) {
                        stack.push(*neighbor);
                    }
                }
            }
        }
        component.sort_unstable();
        let recursive = component.len() > 1
            || adjacency
                .get(&component[0])
                .is_some_and(|neighbors| neighbors.contains(&component[0]));
        components.push(CallGraphComponent {
            id: component[0],
            functions: component,
            recursive,
        });
    }
    components.sort_by_key(|component| component.id);
    components
}

fn node_json(node: &CallGraphNode) -> JsonValue {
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
            "confidence_score",
            node.confidence_score
                .map(|score| JsonValue::U64(u64::from(score)))
                .unwrap_or(JsonValue::Null),
        ),
        (
            "confidence_level",
            node.confidence_level
                .as_ref()
                .map(|level| JsonValue::string(level.clone()))
                .unwrap_or(JsonValue::Null),
        ),
        ("fan_in", JsonValue::U64(node.fan_in as u64)),
        ("fan_out", JsonValue::U64(node.fan_out as u64)),
        (
            "component_id",
            node.component_id.map(JsonValue::U64).unwrap_or(JsonValue::Null),
        ),
        ("recursive", JsonValue::Bool(node.recursive)),
        (
            "reachable_from_entry",
            node.reachable_from_entry
                .map(JsonValue::Bool)
                .unwrap_or(JsonValue::Null),
        ),
    ])
}

fn edge_json(edge: &CallGraphEdge) -> JsonValue {
    JsonValue::object([
        ("from", JsonValue::U64(edge.from)),
        ("to", JsonValue::U64(edge.to)),
        ("kind", JsonValue::string(edge.kind.label())),
        ("target_kind", JsonValue::string(edge.target_kind.label())),
        (
            "call_sites",
            JsonValue::array(edge.call_sites.iter().copied().map(JsonValue::U64)),
        ),
        ("reference_count", JsonValue::U64(edge.reference_count as u64)),
        (
            "confidence_score",
            edge.confidence_score
                .map(|score| JsonValue::U64(u64::from(score)))
                .unwrap_or(JsonValue::Null),
        ),
        (
            "confidence_level",
            edge.confidence_level
                .as_ref()
                .map(|level| JsonValue::string(level.clone()))
                .unwrap_or(JsonValue::Null),
        ),
    ])
}

fn component_json(component: &CallGraphComponent) -> JsonValue {
    JsonValue::object([
        ("id", JsonValue::U64(component.id)),
        (
            "functions",
            JsonValue::array(component.functions.iter().copied().map(JsonValue::U64)),
        ),
        ("recursive", JsonValue::Bool(component.recursive)),
    ])
}

fn unresolved_call_json(reference: &UnresolvedCallSite) -> JsonValue {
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
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::model::{
        AnalysisReport, BasicBlock, DisasmArchitecture, FlowKind, Function, Instruction,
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

    fn function(address: u64, instructions: Vec<Instruction>) -> Function {
        let end = instructions
            .last()
            .and_then(Instruction::next_address)
            .unwrap_or(address);
        Function {
            address,
            name: format!("fn_{address:X}"),
            source: "symbol".to_string(),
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

    fn fixture() -> AnalysisReport {
        let mut constant_resolved_call =
            instruction(0x1004, FlowKind::Call, Some(0x2000));
        constant_resolved_call
            .annotations
            .push("resolved by constant propagation".to_string());
        let functions = vec![
            function(
                0x1000,
                vec![
                    instruction(0x1000, FlowKind::Normal, None),
                    instruction(0x1001, FlowKind::Call, Some(0x2000)),
                    instruction(0x1002, FlowKind::Call, None),
                    instruction(0x1003, FlowKind::Call, Some(0x9000)),
                    constant_resolved_call,
                ],
            ),
            function(
                0x2000,
                vec![
                    instruction(0x2000, FlowKind::Normal, None),
                    instruction(0x2001, FlowKind::Call, Some(0x3000)),
                ],
            ),
            function(0x3000, vec![instruction(0x3000, FlowKind::Call, Some(0x2000))]),
            function(
                0x4000,
                vec![
                    instruction(0x4000, FlowKind::Call, None),
                    instruction(0x4001, FlowKind::Return, None),
                ],
            ),
        ];
        AnalysisReport {
            path: "callgraph-fixture".to_string(),
            format: "raw".to_string(),
            architecture: DisasmArchitecture::X86_64,
            endianness: Endianness::Little,
            entrypoint: Some(0x1000),
            functions,
            cross_references: vec![
                super::super::model::CrossReference {
                    from: 0x1001,
                    to: 0x2000,
                    kind: XrefKind::Call,
                    target_name: Some("fn_2000".to_string()),
                },
                super::super::model::CrossReference {
                    from: 0x2001,
                    to: 0x3000,
                    kind: XrefKind::Call,
                    target_name: Some("fn_3000".to_string()),
                },
                super::super::model::CrossReference {
                    from: 0x3000,
                    to: 0x2000,
                    kind: XrefKind::Call,
                    target_name: Some("fn_2000".to_string()),
                },
                super::super::model::CrossReference {
                    from: 0x1002,
                    to: 0x5000,
                    kind: XrefKind::Import,
                    target_name: Some("KERNEL32.dll!CreateFileW".to_string()),
                },
                super::super::model::CrossReference {
                    from: 0x1003,
                    to: 0x9000,
                    kind: XrefKind::Call,
                    target_name: None,
                },
                super::super::model::CrossReference {
                    from: 0x1004,
                    to: 0x2000,
                    kind: XrefKind::Call,
                    target_name: Some("fn_2000".to_string()),
                },
            ],
            diagnostics: Vec::new(),
            limits_reached: false,
        }
    }

    #[test]
    fn builds_function_call_graph_and_import_nodes() {
        let report = fixture();
        let data_flow = report.data_flow();
        let xrefs = super::super::xref::analyze(&report, &data_flow);
        let graph = analyze(&report, &xrefs);

        assert_eq!(graph.function_count, 4);
        assert_eq!(graph.function_edge_count, 3);
        assert_eq!(graph.import_edge_count, 1);
        assert_eq!(graph.callees_of(0x1000), vec![0x2000]);
        assert_eq!(graph.callers_of(0x2000), vec![0x1000, 0x3000]);
        let caller_node = graph.nodes.iter().find(|node| node.address == 0x1000).unwrap();
        let d6 = report.confidence_analysis();
        assert_eq!(caller_node.confidence_score, d6.function(0x1000).map(|finding| finding.score));
        assert_eq!(
            caller_node.confidence_level.as_deref(),
            d6.function(0x1000).map(|finding| finding.level.label())
        );
        let graph_edge = graph
            .edges
            .iter()
            .find(|edge| edge.from == 0x1000 && edge.to == 0x2000)
            .unwrap();
        let direct_site_score = d6
            .reference(0x1001, 0x2000, XrefKind::Call)
            .and_then(|finding| finding.score)
            .unwrap();
        let propagated_site_score = d6
            .reference(0x1004, 0x2000, XrefKind::Call)
            .and_then(|finding| finding.score)
            .unwrap();
        assert!(propagated_site_score < direct_site_score);
        assert_eq!(graph_edge.reference_count, 2);
        assert_eq!(graph_edge.confidence_score, Some(propagated_site_score));
        assert_eq!(graph_edge.confidence_level.as_deref(), Some("medium"));
        assert!(graph.nodes.iter().any(|node| {
            node.address == 0x5000
                && node.kind == CallGraphNodeKind::Import
                && node.name.as_deref() == Some("KERNEL32.dll!CreateFileW")
        }));
        assert!(graph.nodes.iter().any(|node| {
            node.address == 0x9000 && node.kind == CallGraphNodeKind::UnresolvedTarget
        }));
    }

    #[test]
    fn detects_recursive_components_and_shortest_call_paths() {
        let report = fixture();
        let data_flow = report.data_flow();
        let xrefs = super::super::xref::analyze(&report, &data_flow);
        let graph = analyze(&report, &xrefs);

        let recursive = graph
            .components
            .iter()
            .find(|component| component.recursive)
            .unwrap();
        assert_eq!(recursive.functions, vec![0x2000, 0x3000]);
        assert_eq!(graph.recursive_function_count, 2);
        assert_eq!(graph.shortest_path(0x1000, 0x3000), Some(vec![0x1000, 0x2000, 0x3000]));
        assert_eq!(graph.shortest_path(0x4000, 0x3000), None);
    }

    #[test]
    fn computes_entrypoint_reachability_roots_and_leaves() {
        let report = fixture();
        let data_flow = report.data_flow();
        let xrefs = super::super::xref::analyze(&report, &data_flow);
        let graph = analyze(&report, &xrefs);

        assert_eq!(graph.reachable_function_count, 3);
        assert_eq!(graph.unreachable_functions, vec![0x4000]);
        assert_eq!(graph.root_functions, vec![0x1000, 0x4000]);
        assert_eq!(graph.leaf_functions, vec![0x4000]);
        assert!(graph.reachable_from(0x1000).contains(&0x5000));
    }

    #[test]
    fn keeps_unresolved_calls_separate_from_resolved_graph_edges() {
        let report = fixture();
        let data_flow = report.data_flow();
        let xrefs = super::super::xref::analyze(&report, &data_flow);
        let graph = analyze(&report, &xrefs);

        assert_eq!(graph.unresolved_call_sites.len(), 1);
        assert!(graph.unresolved_call_sites.iter().any(|call| call.instruction_address == 0x4000));
        assert!(!graph.edges.iter().any(|edge| edge.from == 0x4000));
    }

    #[test]
    fn detects_self_recursive_functions_as_recursive_components() {
        let functions = BTreeSet::from([0xA000, 0xB000]);
        let adjacency = BTreeMap::from([
            (0xA000, BTreeSet::from([0xA000])),
            (0xB000, BTreeSet::new()),
        ]);
        let components = strongly_connected_components(&functions, &adjacency);

        let self_recursive = components
            .iter()
            .find(|component| component.id == 0xA000)
            .unwrap();
        let ordinary = components
            .iter()
            .find(|component| component.id == 0xB000)
            .unwrap();
        assert_eq!(self_recursive.functions, vec![0xA000]);
        assert!(self_recursive.recursive);
        assert!(!ordinary.recursive);
    }

    #[test]
    fn leaves_entrypoint_reachability_unknown_when_no_entrypoint_is_available() {
        let mut report = fixture();
        report.entrypoint = None;
        let data_flow = report.data_flow();
        let xrefs = super::super::xref::analyze(&report, &data_flow);
        let graph = analyze(&report, &xrefs);

        assert_eq!(graph.reachable_function_count, 0);
        assert!(graph.unreachable_functions.is_empty());
        assert!(graph.nodes.iter().all(|node| node.reachable_from_entry.is_none()));
    }

    #[test]
    fn serializes_call_graph_metrics_and_relationship_details() {
        let report = fixture();
        let data_flow = report.data_flow();
        let xrefs = super::super::xref::analyze(&report, &data_flow);
        let graph = analyze(&report, &xrefs);
        let json = graph.json().to_json();

        assert!(json.contains("\\"components\\""));
        assert!(json.contains("\\"recursive\\":true"));
        assert!(json.contains("\\"unreachable_functions\\""));
        assert!(json.contains("\\"call_sites\\""));
        let dot = report.call_graph_dot();
        assert!(dot.contains("imp5000"));
        assert!(dot.contains("unresolved9000"));
        assert!(dot.contains("peripheries=2"));
        assert!(dot.contains("D6 confidence "));

        let report_json = report.json().to_json();
        assert!(report_json.contains("\\"call_graph\\""));
        assert!(report.text().contains("Call-graph intelligence:"));
    }
}
