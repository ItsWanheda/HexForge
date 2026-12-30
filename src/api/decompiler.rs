//! Multi-stage decompilation interfaces and the built-in conservative native IL lifter.
//!
//! The native engine preserves control flow and lifts common x86 instructions into
//! typed IL. It deliberately reports unsupported instructions instead of guessing.
//! For production-grade source-like recovery across architectures, the optional
//! Ghidra adapter is provided by the command layer.

use crate::api::project::StructureDefinition;
use crate::disasm::model::{
    AnalysisReport, BasicBlock, DisasmArchitecture, FlowKind, Function, Instruction,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const DECOMPILER_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, Default)]
pub struct DecompileHints {
    pub labels: BTreeMap<u64, String>,
    pub prototypes: BTreeMap<u64, PrototypeHint>,
    pub user_structures: Vec<StructureDefinition>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrototypeHint {
    pub calling_convention: String,
    pub return_type: String,
    pub parameters: Vec<(String, String)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IlStage {
    Llil,
    Mlil,
    Hlil,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IlOperand {
    Register {
        name: String,
        width_bits: u16,
    },
    Immediate {
        value: i128,
    },
    StackSlot {
        base: String,
        offset: i64,
        width_bits: u16,
    },
    Memory {
        expression: String,
        width_bits: u16,
    },
    Symbol {
        name: String,
    },
    Unknown {
        text: String,
    },
}

impl IlOperand {
    fn expression(
        &self,
        variables: &BTreeMap<String, IlVariable>,
        architecture: DisasmArchitecture,
    ) -> String {
        match self {
            Self::Register { name, .. } => {
                let key = register_variable(name, architecture);
                variables
                    .get(&key)
                    .map(|value| value.name.clone())
                    .unwrap_or(key)
            }
            Self::Immediate { value } => format_immediate(*value),
            Self::StackSlot { base, offset, .. } => {
                let name = stack_variable(base, *offset);
                variables
                    .get(&name)
                    .map(|value| value.name.clone())
                    .unwrap_or(name)
            }
            Self::Memory { expression, .. } => format!("*({expression})"),
            Self::Symbol { name } => name.clone(),
            Self::Unknown { text } => format!("/* {text} */"),
        }
    }

    fn variable_key(&self, architecture: DisasmArchitecture) -> Option<String> {
        match self {
            Self::Register { name, .. } => Some(register_variable(name, architecture)),
            Self::StackSlot { base, offset, .. } => Some(stack_variable(base, *offset)),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum LlilOperation {
    Assign {
        destination: IlOperand,
        source: IlOperand,
    },
    Binary {
        destination: IlOperand,
        operator: String,
        left: IlOperand,
        right: IlOperand,
    },
    Unary {
        destination: IlOperand,
        operator: String,
        value: IlOperand,
    },
    Compare {
        left: IlOperand,
        right: IlOperand,
        test: bool,
    },
    Call {
        target: IlOperand,
    },
    Branch {
        target: Option<u64>,
    },
    ConditionalBranch {
        condition: String,
        target: Option<u64>,
    },
    Return,
    Push {
        value: IlOperand,
    },
    Pop {
        destination: IlOperand,
    },
    StackAdjust {
        delta: i64,
    },
    Opaque {
        mnemonic: String,
        operands: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LlilInstruction {
    pub address: u64,
    pub operation: LlilOperation,
    pub original: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IlBlock {
    pub start: u64,
    pub successors: Vec<u64>,
    pub successor_kinds: Vec<String>,
    pub instructions: Vec<LlilInstruction>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LowLevelFunction {
    pub address: u64,
    pub architecture: String,
    pub blocks: Vec<IlBlock>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum MlilOperation {
    Assign {
        variable: String,
        expression: String,
    },
    Store {
        address: String,
        value: String,
    },
    Compare {
        expression: String,
    },
    Call {
        target: String,
    },
    Branch {
        target: Option<u64>,
    },
    ConditionalBranch {
        condition: String,
        target: Option<u64>,
    },
    Return {
        expression: Option<String>,
    },
    Expression {
        expression: String,
    },
    Opaque {
        instruction: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MlilInstruction {
    pub address: u64,
    pub operation: MlilOperation,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MediumLevelFunction {
    pub address: u64,
    pub variables: Vec<IlVariable>,
    pub blocks: Vec<MlilBlock>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MlilBlock {
    pub start: u64,
    pub successors: Vec<u64>,
    pub successor_kinds: Vec<String>,
    pub instructions: Vec<MlilInstruction>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IlVariable {
    pub name: String,
    pub storage: String,
    pub type_name: String,
    pub is_parameter: bool,
    pub confidence: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HighLevelFunction {
    pub address: u64,
    pub signature: String,
    pub variables: Vec<IlVariable>,
    pub blocks: Vec<HlilBlock>,
    pub control_flow: Vec<StructuredControlRegion>,
}

/// A conservative source-level region recovered from a simple CFG diamond.
///
/// The addresses remain present in the underlying blocks; this is a rendering hint,
/// not a claim that arbitrary irreducible control flow has been fully structured.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StructuredControlRegion {
    pub kind: String,
    pub header: u64,
    pub condition: String,
    pub taken_blocks: Vec<u64>,
    pub fallthrough_blocks: Vec<u64>,
    pub join: u64,
    pub confidence: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HlilBlock {
    pub start: u64,
    pub successors: Vec<u64>,
    pub successor_kinds: Vec<String>,
    pub statements: Vec<HlilStatement>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HlilStatement {
    pub address: u64,
    pub kind: String,
    pub text: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecompiledFunction {
    pub address: u64,
    pub name: String,
    pub signature: String,
    pub calling_convention: Option<String>,
    pub boundary_confidence: String,
    pub pseudocode: String,
    pub llil: Option<LowLevelFunction>,
    pub mlil: Option<MediumLevelFunction>,
    pub hlil: Option<HighLevelFunction>,
    pub diagnostics: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecompilationReport {
    pub schema_version: u32,
    pub command: String,
    pub source: String,
    pub format: String,
    pub architecture: String,
    pub engine: String,
    pub functions: Vec<DecompiledFunction>,
    pub user_structures: Vec<StructureDefinition>,
    pub diagnostics: Vec<String>,
    /// False by design: decompilation is an approximation, not source recovery.
    pub complete: bool,
}

impl DecompilationReport {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn to_text(&self) -> String {
        let mut output = format!(
            "HexForge decompilation | {} | {} | engine: {}\nFunctions: {}\n",
            self.source,
            self.architecture,
            self.engine,
            self.functions.len()
        );
        for function in &self.functions {
            output.push('\n');
            output.push_str(&function.pseudocode);
            if !function.diagnostics.is_empty() {
                output.push_str("\n/* Function diagnostics:\n");
                for diagnostic in &function.diagnostics {
                    output.push_str(&format!(" * {diagnostic}\n"));
                }
                output.push_str(" */\n");
            }
        }
        if !self.diagnostics.is_empty() {
            output.push_str("\nAnalysis diagnostics:\n");
            for diagnostic in &self.diagnostics {
                output.push_str(&format!(" - {diagnostic}\n"));
            }
        }
        output
    }

    pub fn render_stage(&self, stage: IlStage) -> String {
        let value = match stage {
            IlStage::Llil => self.functions.iter().map(|function| {
                serde_json::json!({"address": function.address, "name": function.name, "il": &function.llil})
            }).collect::<Vec<_>>(),
            IlStage::Mlil => self.functions.iter().map(|function| {
                serde_json::json!({"address": function.address, "name": function.name, "il": &function.mlil})
            }).collect::<Vec<_>>(),
            IlStage::Hlil => self.functions.iter().map(|function| {
                serde_json::json!({"address": function.address, "name": function.name, "il": &function.hlil})
            }).collect::<Vec<_>>(),
        };
        serde_json::to_string_pretty(&value).unwrap_or_else(|_| "[]".to_string())
    }

    pub fn render_pseudocode(&self) -> String {
        self.functions
            .iter()
            .map(|function| function.pseudocode.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Conservative, in-process decompiler for x86-16/32/64 instruction subsets.
///
/// The lifting is architecture-aware, preserves CFG edges, and exposes unsupported
/// instructions as opaque IL. It does not claim to reconstruct original source code.
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeDecompiler;

impl NativeDecompiler {
    pub fn decompile(
        &self,
        analysis: &AnalysisReport,
        hints: &DecompileHints,
    ) -> DecompilationReport {
        let functions = analysis
            .functions
            .iter()
            .map(|function| decompile_function(function, hints, analysis.format.as_str()))
            .collect();
        DecompilationReport {
            schema_version: DECOMPILER_SCHEMA_VERSION,
            command: "decompile".to_string(),
            source: analysis.path.clone(),
            format: analysis.format.clone(),
            architecture: analysis.architecture.label().to_string(),
            engine: "native".to_string(),
            functions,
            user_structures: hints.user_structures.clone(),
            diagnostics: analysis.diagnostics.clone(),
            complete: false,
        }
    }
}

fn decompile_function(
    function: &Function,
    hints: &DecompileHints,
    format: &str,
) -> DecompiledFunction {
    let architecture = function.architecture;
    let name = hints
        .labels
        .get(&function.address)
        .cloned()
        .unwrap_or_else(|| function.name.clone());
    let safe_name = identifier(&name, function.address);
    let mut diagnostics = Vec::new();
    if !matches!(
        architecture,
        DisasmArchitecture::X86_16
            | DisasmArchitecture::X86_32
            | DisasmArchitecture::X86_64
            | DisasmArchitecture::Aarch64
    ) {
        diagnostics.push(format!(
            "native semantic lifting is currently implemented for x86 and an AArch64 subset; non-control-flow {} instructions are retained as opaque IL. Use --engine ghidra for broader architecture coverage.",
            architecture.label()
        ));
    }
    let llil = lift_function(function);
    let mut variables = collect_variables(&llil, architecture, format);
    let (argument_registers, return_value) =
        infer_abi_values(&function.blocks, architecture, format);
    let stack_arguments = infer_stack_arguments(&llil, architecture, format);
    let mut parameter_keys = Vec::new();
    for (index, register) in argument_registers.iter().enumerate() {
        let key = register_variable(register, architecture);
        let variable_name = format!("arg{index}");
        let ty = register_width(register).map_or_else(|| "uintptr_t".to_string(), integer_type);
        variables.insert(
            key.clone(),
            IlVariable {
                name: variable_name,
                storage: format!("register:{key}"),
                type_name: ty,
                is_parameter: true,
                confidence: "medium".to_string(),
            },
        );
        parameter_keys.push(key);
    }
    let register_parameter_count = parameter_keys.len();
    for (index, (key, width_bits)) in stack_arguments.iter().enumerate() {
        let variable_name = format!("arg{}", register_parameter_count + index);
        variables.insert(
            key.clone(),
            IlVariable {
                name: variable_name,
                storage: format!("stack:{key}"),
                type_name: integer_type(*width_bits),
                is_parameter: true,
                confidence: "low".to_string(),
            },
        );
        parameter_keys.push(key.clone());
    }
    if let Some(prototype) = hints.prototypes.get(&function.address) {
        for (key, (name, type_name)) in parameter_keys.iter().zip(&prototype.parameters) {
            if let Some(variable) = variables.get_mut(key) {
                variable.name = name.clone();
                variable.type_name = type_name.clone();
                variable.confidence = "user-defined".to_string();
            }
        }
    }
    let mut signature = if let Some(prototype) = hints.prototypes.get(&function.address) {
        let params = prototype
            .parameters
            .iter()
            .map(|(name, ty)| format!("{ty} {name}"))
            .collect::<Vec<_>>()
            .join(", ");
        let parameters = if params.is_empty() {
            "void".to_string()
        } else {
            params
        };
        format!("{} {}({})", prototype.return_type, safe_name, parameters)
    } else {
        let return_type = if return_value { "uintptr_t" } else { "void" };
        let params = parameter_keys
            .iter()
            .filter_map(|key| variables.get(key))
            .map(|variable| format!("{} {}", variable.type_name, variable.name))
            .collect::<Vec<_>>()
            .join(", ");
        let parameters = if params.is_empty() {
            "void".to_string()
        } else {
            params
        };
        format!("{return_type} {safe_name}({parameters})")
    };
    signature = signature.replace("  ", " ");
    let mlil = lower_to_mlil(&llil, &variables, architecture);
    let hlil = lower_to_hlil(&mlil, &signature, return_value, architecture);
    let pseudocode = render_high_level(&hlil);
    if function.blocks.is_empty() {
        diagnostics
            .push("function has no decoded basic blocks; no body could be lifted".to_string());
    }
    if function.discovery_confidence() == "low" {
        diagnostics.push(
            "function boundary was discovered heuristically and remains low confidence".to_string(),
        );
    }
    DecompiledFunction {
        address: function.address,
        name,
        signature,
        calling_convention: hints
            .prototypes
            .get(&function.address)
            .map(|prototype| prototype.calling_convention.clone()),
        boundary_confidence: function.discovery_confidence().to_string(),
        pseudocode,
        llil: Some(llil),
        mlil: Some(mlil),
        hlil: Some(hlil),
        diagnostics,
    }
}

fn lift_function(function: &Function) -> LowLevelFunction {
    let blocks = function
        .blocks
        .iter()
        .map(|block| IlBlock {
            start: block.start,
            successors: block.successors.clone(),
            successor_kinds: block
                .successors
                .iter()
                .map(|successor| block.edge_kind(*successor).to_string())
                .collect(),
            instructions: block
                .instructions
                .iter()
                .map(|instruction| lift_instruction(instruction, function.architecture))
                .collect(),
        })
        .collect();
    LowLevelFunction {
        address: function.address,
        architecture: function.architecture.label().to_string(),
        blocks,
    }
}

fn lift_instruction(
    instruction: &Instruction,
    architecture: DisasmArchitecture,
) -> LlilInstruction {
    let mnemonic = instruction.mnemonic.to_ascii_lowercase();
    let raw = instruction.operands.clone();
    let parts = split_operands(&raw);
    let width = operand_width(&raw);
    let operand = |index: usize| {
        parts
            .get(index)
            .map(|part| parse_operand(part, width))
            .unwrap_or_else(|| IlOperand::Unknown {
                text: String::new(),
            })
    };
    let destination = operand(0);
    let source = operand(1);
    let is_x86 = matches!(
        architecture,
        DisasmArchitecture::X86_16 | DisasmArchitecture::X86_32 | DisasmArchitecture::X86_64
    );
    let is_aarch64 = architecture == DisasmArchitecture::Aarch64;
    let operation = match instruction.flow {
        FlowKind::Return => LlilOperation::Return,
        FlowKind::ConditionalJump => LlilOperation::ConditionalBranch {
            condition: mnemonic.clone(),
            target: instruction.target,
        },
        FlowKind::Jump => LlilOperation::Branch {
            target: instruction.target,
        },
        FlowKind::Call => LlilOperation::Call {
            target: instruction
                .target
                .map(|value| IlOperand::Immediate {
                    value: value as i128,
                })
                .unwrap_or_else(|| operand(0)),
        },
        _ if !is_x86 && !is_aarch64 => LlilOperation::Opaque {
            mnemonic,
            operands: raw,
        },
        _ => match mnemonic.as_str() {
            _ if is_aarch64 && mnemonic.starts_with("ldr") => LlilOperation::Assign {
                destination: operand(0),
                source: operand(1),
            },
            _ if is_aarch64 && mnemonic.starts_with("str") => LlilOperation::Assign {
                destination: operand(1),
                source: operand(0),
            },
            "mov" | "movabs" | "movzx" | "movsx" | "movsxd" | "lea" | "adr" | "adrp" => {
                let source = if mnemonic == "lea" {
                    IlOperand::Symbol {
                        name: format!(
                            "address_of({})",
                            source.expression(&BTreeMap::new(), DisasmArchitecture::X86_64)
                        ),
                    }
                } else if mnemonic == "movzx" {
                    IlOperand::Symbol {
                        name: format!(
                            "zero_extend({})",
                            source.expression(&BTreeMap::new(), DisasmArchitecture::X86_64)
                        ),
                    }
                } else if mnemonic == "movsx" || mnemonic == "movsxd" {
                    IlOperand::Symbol {
                        name: format!(
                            "sign_extend({})",
                            source.expression(&BTreeMap::new(), DisasmArchitecture::X86_64)
                        ),
                    }
                } else {
                    source
                };
                LlilOperation::Assign {
                    destination,
                    source,
                }
            }
            "sub" if raw.starts_with("rsp,") || raw.starts_with("esp,") => {
                LlilOperation::StackAdjust {
                    delta: -parse_immediate(parts.get(1).map(String::as_str).unwrap_or("0"))
                        .unwrap_or(0) as i64,
                }
            }
            "add" if raw.starts_with("rsp,") || raw.starts_with("esp,") => {
                LlilOperation::StackAdjust {
                    delta: parse_immediate(parts.get(1).map(String::as_str).unwrap_or("0"))
                        .unwrap_or(0) as i64,
                }
            }
            "sub" if is_aarch64 && raw.starts_with("sp,") => LlilOperation::StackAdjust {
                delta: -parse_immediate(parts.get(2).map(String::as_str).unwrap_or("0"))
                    .unwrap_or(0) as i64,
            },
            "add" if is_aarch64 && raw.starts_with("sp,") => LlilOperation::StackAdjust {
                delta: parse_immediate(parts.get(2).map(String::as_str).unwrap_or("0")).unwrap_or(0)
                    as i64,
            },
            "add" | "sub" | "imul" | "mul" | "and" | "or" | "orr" | "xor" | "eor" | "shl"
            | "sal" | "lsl" | "shr" | "lsr" | "sar" | "asr" | "rol" | "ror" => {
                let (left, right) = if is_aarch64 {
                    (operand(1), operand(2))
                } else {
                    (destination.clone(), source)
                };
                LlilOperation::Binary {
                    destination: destination.clone(),
                    operator: match mnemonic.as_str() {
                        "add" => "+",
                        "sub" => "-",
                        "imul" | "mul" => "*",
                        "and" => "&",
                        "or" | "orr" => "|",
                        "xor" | "eor" => "^",
                        "shl" | "sal" | "lsl" => "<<",
                        "shr" | "lsr" => ">>u",
                        "sar" | "asr" => ">>",
                        "rol" => "rotate_left",
                        _ => "rotate_right",
                    }
                    .to_string(),
                    left,
                    right,
                }
            }
            "inc" | "dec" => LlilOperation::Binary {
                destination: destination.clone(),
                operator: if mnemonic == "inc" {
                    "+".to_string()
                } else {
                    "-".to_string()
                },
                left: destination,
                right: IlOperand::Immediate { value: 1 },
            },
            "neg" | "not" | "mvn" => LlilOperation::Unary {
                destination: destination.clone(),
                operator: if mnemonic == "neg" {
                    "-".to_string()
                } else {
                    "!".to_string()
                },
                value: destination,
            },
            "cmp" | "test" | "tst" => LlilOperation::Compare {
                left: destination,
                right: source,
                test: mnemonic == "test" || mnemonic == "tst",
            },
            "push" => LlilOperation::Push { value: destination },
            "pop" => LlilOperation::Pop { destination },
            "nop" | "endbr64" | "endbr32" => LlilOperation::Opaque {
                mnemonic,
                operands: raw,
            },
            "leave" => LlilOperation::StackAdjust { delta: 0 },
            _ => LlilOperation::Opaque {
                mnemonic,
                operands: raw,
            },
        },
    };
    LlilInstruction {
        address: instruction.address,
        operation,
        original: instruction.formatted(),
    }
}

fn lower_to_mlil(
    low: &LowLevelFunction,
    variables: &BTreeMap<String, IlVariable>,
    architecture: DisasmArchitecture,
) -> MediumLevelFunction {
    let blocks = low
        .blocks
        .iter()
        .map(|block| {
            let mut compare: Option<(String, String, bool)> = None;
            let mut constants = BTreeMap::<String, i128>::new();
            let instructions = block
                .instructions
                .iter()
                .map(|instruction| {
                    let expression = |operand: &IlOperand| {
                        operand
                            .variable_key(architecture)
                            .and_then(|key| constants.get(&key).copied())
                            .map(format_immediate)
                            .unwrap_or_else(|| operand.expression(variables, architecture))
                    };
                    let operation = match &instruction.operation {
                        LlilOperation::Assign {
                            destination,
                            source,
                        } => {
                            let source_expression = expression(source);
                            if let Some(key) = destination.variable_key(architecture) {
                                let name = variables
                                    .get(&key)
                                    .map(|value| value.name.clone())
                                    .unwrap_or(key);
                                MlilOperation::Assign {
                                    variable: name,
                                    expression: source_expression,
                                }
                            } else {
                                MlilOperation::Expression {
                                    expression: format!(
                                        "{} = {}",
                                        expression(destination),
                                        source_expression
                                    ),
                                }
                            }
                        }
                        LlilOperation::Binary {
                            destination,
                            operator,
                            left,
                            right,
                        } => {
                            let value = match (
                                operand_constant(left, &constants, architecture),
                                operand_constant(right, &constants, architecture),
                            ) {
                                (Some(left_value), Some(right_value)) => {
                                    fold_binary(operator, left_value, right_value)
                                        .map(format_immediate)
                                        .unwrap_or_else(|| {
                                            format!(
                                                "{} {} {}",
                                                expression(left),
                                                operator,
                                                expression(right)
                                            )
                                        })
                                }
                                _ => format!(
                                    "{} {} {}",
                                    expression(left),
                                    operator,
                                    expression(right)
                                ),
                            };
                            if let Some(key) = destination.variable_key(architecture) {
                                let name = variables
                                    .get(&key)
                                    .map(|item| item.name.clone())
                                    .unwrap_or(key);
                                MlilOperation::Assign {
                                    variable: name,
                                    expression: value,
                                }
                            } else {
                                MlilOperation::Store {
                                    address: expression(destination),
                                    value,
                                }
                            }
                        }
                        LlilOperation::Unary {
                            destination,
                            operator,
                            value,
                        } => {
                            let value = format!("{operator}{}", expression(value));
                            let name = destination
                                .variable_key(architecture)
                                .and_then(|key| variables.get(&key).map(|item| item.name.clone()))
                                .unwrap_or_else(|| expression(destination));
                            MlilOperation::Assign {
                                variable: name,
                                expression: value,
                            }
                        }
                        LlilOperation::Compare { left, right, test } => {
                            let left = expression(left);
                            let right = expression(right);
                            compare = Some((left.clone(), right.clone(), *test));
                            MlilOperation::Compare {
                                expression: if *test {
                                    format!("({left} & {right})")
                                } else {
                                    format!("{left} ? {right}")
                                },
                            }
                        }
                        LlilOperation::Call { target } => MlilOperation::Call {
                            target: expression(target),
                        },
                        LlilOperation::Branch { target } => {
                            MlilOperation::Branch { target: *target }
                        }
                        LlilOperation::ConditionalBranch { condition, target } => {
                            MlilOperation::ConditionalBranch {
                                condition: branch_condition(condition, compare.as_ref()),
                                target: *target,
                            }
                        }
                        LlilOperation::Return => MlilOperation::Return { expression: None },
                        LlilOperation::Push { value } => MlilOperation::Expression {
                            expression: format!("push({})", expression(value)),
                        },
                        LlilOperation::Pop { destination } => MlilOperation::Expression {
                            expression: format!("pop_into({})", expression(destination)),
                        },
                        LlilOperation::StackAdjust { delta } => MlilOperation::Expression {
                            expression: format!("stack_adjust({delta})"),
                        },
                        LlilOperation::Opaque { mnemonic, operands } => MlilOperation::Opaque {
                            instruction: if operands.is_empty() {
                                mnemonic.clone()
                            } else {
                                format!("{mnemonic} {operands}")
                            },
                        },
                    };
                    update_constant_environment(
                        &mut constants,
                        &instruction.operation,
                        architecture,
                    );
                    MlilInstruction {
                        address: instruction.address,
                        operation,
                    }
                })
                .collect();
            MlilBlock {
                start: block.start,
                successors: block.successors.clone(),
                successor_kinds: block.successor_kinds.clone(),
                instructions,
            }
        })
        .collect();
    MediumLevelFunction {
        address: low.address,
        variables: variables.values().cloned().collect(),
        blocks,
    }
}

fn operand_constant(
    operand: &IlOperand,
    constants: &BTreeMap<String, i128>,
    architecture: DisasmArchitecture,
) -> Option<i128> {
    match operand {
        IlOperand::Immediate { value } => Some(*value),
        _ => operand
            .variable_key(architecture)
            .and_then(|key| constants.get(&key).copied()),
    }
}

fn fold_binary(operator: &str, left: i128, right: i128) -> Option<i128> {
    match operator {
        "+" => left.checked_add(right),
        "-" => left.checked_sub(right),
        "*" => left.checked_mul(right),
        "&" => Some(left & right),
        "|" => Some(left | right),
        "^" => Some(left ^ right),
        "<<" => u32::try_from(right)
            .ok()
            .and_then(|shift| left.checked_shl(shift)),
        ">>" => u32::try_from(right)
            .ok()
            .and_then(|shift| left.checked_shr(shift)),
        ">>u" if left >= 0 => u32::try_from(right)
            .ok()
            .and_then(|shift| left.checked_shr(shift)),
        ">>u" => None,
        _ => None,
    }
}

fn update_constant_environment(
    constants: &mut BTreeMap<String, i128>,
    operation: &LlilOperation,
    architecture: DisasmArchitecture,
) {
    match operation {
        LlilOperation::Assign {
            destination,
            source,
        } => {
            if let Some(key) = destination.variable_key(architecture) {
                if let Some(value) = operand_constant(source, constants, architecture) {
                    constants.insert(key, value);
                } else {
                    constants.remove(&key);
                }
            } else {
                // Memory writes may alias stack slots, so discard all local facts.
                constants.clear();
            }
        }
        LlilOperation::Binary {
            destination,
            operator,
            left,
            right,
        } => {
            if let Some(key) = destination.variable_key(architecture) {
                let value = operand_constant(left, constants, architecture)
                    .zip(operand_constant(right, constants, architecture))
                    .and_then(|(left, right)| fold_binary(operator, left, right));
                if let Some(value) = value {
                    constants.insert(key, value);
                } else {
                    constants.remove(&key);
                }
            } else {
                constants.clear();
            }
        }
        LlilOperation::Unary {
            destination,
            operator,
            value,
        } => {
            if let Some(key) = destination.variable_key(architecture) {
                let result =
                    operand_constant(value, constants, architecture).and_then(
                        |value| match operator.as_str() {
                            "-" => value.checked_neg(),
                            "!" => Some(!value),
                            _ => None,
                        },
                    );
                if let Some(result) = result {
                    constants.insert(key, result);
                } else {
                    constants.remove(&key);
                }
            } else {
                constants.clear();
            }
        }
        LlilOperation::Call { .. }
        | LlilOperation::Push { .. }
        | LlilOperation::Pop { .. }
        | LlilOperation::Opaque { .. } => {
            // Unknown instructions and calls can change registers or memory.
            constants.clear();
        }
        LlilOperation::Compare { .. }
        | LlilOperation::Branch { .. }
        | LlilOperation::ConditionalBranch { .. }
        | LlilOperation::Return
        | LlilOperation::StackAdjust { .. } => {}
    }
}

fn return_register(architecture: DisasmArchitecture) -> &'static str {
    match architecture {
        DisasmArchitecture::X86_16 | DisasmArchitecture::X86_32 => "eax",
        DisasmArchitecture::X86_64 => "rax",
        DisasmArchitecture::Aarch64 => "x0",
        DisasmArchitecture::Arm | DisasmArchitecture::Thumb => "r0",
        _ => "rax",
    }
}

fn lower_to_hlil(
    middle: &MediumLevelFunction,
    signature: &str,
    has_return_value: bool,
    architecture: DisasmArchitecture,
) -> HighLevelFunction {
    let blocks: Vec<HlilBlock> = middle
        .blocks
        .iter()
        .map(|block| {
            let statements = block
                .instructions
                .iter()
                .filter_map(|instruction| {
                    let (kind, text) = match &instruction.operation {
                        MlilOperation::Assign {
                            variable,
                            expression,
                        } => {
                            if matches!(
                                variable.as_str(),
                                "rbp"
                                    | "rsp"
                                    | "ebp"
                                    | "esp"
                                    | "frame_pointer"
                                    | "stack_pointer"
                                    | "instruction_pointer"
                            ) {
                                return None;
                            }
                            ("assign", format!("{variable} = {expression};"))
                        }
                        MlilOperation::Store { address, value } => {
                            ("store", format!("{address} = {value};"))
                        }
                        MlilOperation::Compare { .. } => return None,
                        MlilOperation::Call { target } => ("call", format!("{target}();")),
                        MlilOperation::Branch {
                            target: Some(target),
                        } => ("branch", format!("goto loc_{target:X};")),
                        MlilOperation::Branch { target: None } => {
                            ("branch", "goto unresolved_target;".to_string())
                        }
                        MlilOperation::ConditionalBranch {
                            condition,
                            target: Some(target),
                        } => (
                            "conditional_branch",
                            format!("if ({condition}) goto loc_{target:X};"),
                        ),
                        MlilOperation::ConditionalBranch {
                            condition,
                            target: None,
                        } => (
                            "conditional_branch",
                            format!("if ({condition}) goto unresolved_target;"),
                        ),
                        MlilOperation::Return { expression } => {
                            let return_expression = expression.clone().or_else(|| {
                                if has_return_value {
                                    Some(register_variable(
                                        return_register(architecture),
                                        architecture,
                                    ))
                                } else {
                                    None
                                }
                            });
                            let value = return_expression
                                .as_deref()
                                .map(|value| format!(" {value}"))
                                .unwrap_or_default();
                            ("return", format!("return{value};"))
                        }
                        MlilOperation::Expression { expression }
                            if expression.starts_with("stack_adjust") =>
                        {
                            return None
                        }
                        MlilOperation::Expression { expression }
                            if expression.starts_with("push(")
                                || expression.starts_with("pop_into(") =>
                        {
                            return None
                        }
                        MlilOperation::Expression { expression } => {
                            ("expression", format!("{expression};"))
                        }
                        MlilOperation::Opaque { instruction } => {
                            ("opaque", format!("/* {instruction} */"))
                        }
                    };
                    Some(HlilStatement {
                        address: instruction.address,
                        kind: kind.to_string(),
                        text,
                    })
                })
                .collect();
            HlilBlock {
                start: block.start,
                successors: block.successors.clone(),
                successor_kinds: block.successor_kinds.clone(),
                statements,
            }
        })
        .collect();
    let control_flow = recover_structured_regions(&blocks);
    HighLevelFunction {
        address: middle.address,
        signature: signature.to_string(),
        variables: middle.variables.clone(),
        blocks,
        control_flow,
    }
}

fn recover_structured_regions(blocks: &[HlilBlock]) -> Vec<StructuredControlRegion> {
    let block_by_address: BTreeMap<u64, &HlilBlock> =
        blocks.iter().map(|block| (block.start, block)).collect();
    let mut candidates = Vec::new();

    for header in blocks {
        if header.successors.len() != 2 || header.successor_kinds.len() != 2 {
            continue;
        }
        let taken = header
            .successor_kinds
            .iter()
            .position(|kind| kind == "conditional_taken");
        let fallthrough = header
            .successor_kinds
            .iter()
            .position(|kind| kind == "conditional_fallthrough");
        let (Some(taken_index), Some(fallthrough_index)) = (taken, fallthrough) else {
            continue;
        };
        let Some(condition_statement) = header
            .statements
            .iter()
            .rev()
            .find(|statement| statement.kind == "conditional_branch")
        else {
            continue;
        };
        let Some(condition) = parse_rendered_condition(&condition_statement.text) else {
            continue;
        };
        let taken_start = header.successors[taken_index];
        let fallthrough_start = header.successors[fallthrough_index];
        let taken_path = linear_path(taken_start, &block_by_address);
        let fallthrough_path = linear_path(fallthrough_start, &block_by_address);

        // A pre-tested loop has one linear successor path that returns to the
        // condition header; the other path exits the loop. Never infer a loop
        // from an arbitrary cycle or a path with internal branching.
        if let Some(back_edge) = taken_path
            .iter()
            .position(|address| *address == header.start)
        {
            let body = &taken_path[..back_edge];
            if !body.is_empty() && region_is_linear(body, header.start, &block_by_address) {
                candidates.push(StructuredControlRegion {
                    kind: "while".to_string(),
                    header: header.start,
                    condition: condition.clone(),
                    taken_blocks: body.to_vec(),
                    fallthrough_blocks: Vec::new(),
                    join: fallthrough_start,
                    confidence: "medium".to_string(),
                });
                continue;
            }
        }
        if let Some(back_edge) = fallthrough_path
            .iter()
            .position(|address| *address == header.start)
        {
            let body = &fallthrough_path[..back_edge];
            if !body.is_empty() && region_is_linear(body, header.start, &block_by_address) {
                candidates.push(StructuredControlRegion {
                    kind: "while".to_string(),
                    header: header.start,
                    condition: format!("!({condition})"),
                    taken_blocks: body.to_vec(),
                    fallthrough_blocks: Vec::new(),
                    join: taken_start,
                    confidence: "medium".to_string(),
                });
                continue;
            }
        }

        let mut common = None;
        for (taken_position, taken_address) in taken_path.iter().enumerate() {
            if let Some(fallthrough_position) = fallthrough_path
                .iter()
                .position(|address| address == taken_address)
            {
                let score = taken_position + fallthrough_position;
                if common.is_none_or(|(best_score, _, _, _)| score < best_score) {
                    common = Some((score, *taken_address, taken_position, fallthrough_position));
                }
            }
        }
        let Some((_, join, taken_join_index, fallthrough_join_index)) = common else {
            continue;
        };
        if join == header.start {
            continue;
        }
        let taken_blocks = taken_path[..taken_join_index].to_vec();
        let fallthrough_blocks = fallthrough_path[..fallthrough_join_index].to_vec();
        if taken_blocks.is_empty() && fallthrough_blocks.is_empty() {
            continue;
        }
        if !region_is_linear(&taken_blocks, join, &block_by_address)
            || !region_is_linear(&fallthrough_blocks, join, &block_by_address)
        {
            continue;
        }
        candidates.push(StructuredControlRegion {
            kind: "if_else".to_string(),
            header: header.start,
            condition,
            taken_blocks,
            fallthrough_blocks,
            join,
            confidence: "medium".to_string(),
        });
    }

    // Avoid overlapping regions. The first structurally valid header owns its arm blocks.
    candidates.sort_by_key(|region| region.header);
    let mut occupied = BTreeSet::new();
    candidates
        .into_iter()
        .filter(|region| {
            if occupied.contains(&region.header)
                || region
                    .taken_blocks
                    .iter()
                    .chain(&region.fallthrough_blocks)
                    .any(|address| occupied.contains(address) || *address == region.header)
            {
                return false;
            }
            occupied.insert(region.header);
            occupied.extend(region.taken_blocks.iter().copied());
            occupied.extend(region.fallthrough_blocks.iter().copied());
            true
        })
        .collect()
}

fn linear_path(start: u64, blocks: &BTreeMap<u64, &HlilBlock>) -> Vec<u64> {
    const MAX_LINEAR_REGION_BLOCKS: usize = 256;
    let mut path = Vec::new();
    let mut visited = BTreeSet::new();
    let mut current = start;
    while path.len() < MAX_LINEAR_REGION_BLOCKS && visited.insert(current) {
        let Some(block) = blocks.get(&current) else {
            break;
        };
        path.push(current);
        if block.successors.len() != 1 {
            break;
        }
        current = block.successors[0];
    }
    path
}

fn region_is_linear(addresses: &[u64], join: u64, blocks: &BTreeMap<u64, &HlilBlock>) -> bool {
    addresses.iter().enumerate().all(|(index, address)| {
        let Some(block) = blocks.get(address) else {
            return false;
        };
        if block.successors.len() != 1 {
            return false;
        }
        let expected = addresses.get(index + 1).copied().unwrap_or(join);
        if block.successors[0] != expected {
            return false;
        }
        block
            .statements
            .iter()
            .filter(|statement| statement.kind == "branch")
            .all(|statement| statement.text == format!("goto loc_{expected:X};"))
    })
}

fn parse_rendered_condition(text: &str) -> Option<String> {
    let remainder = text.strip_prefix("if (")?;
    let end = remainder.rfind(") goto")?;
    let condition = remainder[..end].trim();
    (!condition.is_empty()).then(|| condition.to_string())
}

fn render_region_body(
    output: &mut String,
    addresses: &[u64],
    join: u64,
    function: &HighLevelFunction,
) {
    for address in addresses {
        if let Some(block) = function.blocks.iter().find(|block| block.start == *address) {
            render_statements(output, block, Some(join), false, "        ");
        }
    }
}

fn render_statements(
    output: &mut String,
    block: &HlilBlock,
    omit_branch_target: Option<u64>,
    omit_conditional_branch: bool,
    indentation: &str,
) {
    for statement in &block.statements {
        if omit_conditional_branch && statement.kind == "conditional_branch" {
            continue;
        }
        if statement.kind == "branch" {
            if let Some(target) = omit_branch_target {
                if statement.text == format!("goto loc_{target:X};") {
                    continue;
                }
            }
            // An unconditional branch inside a recognized linear arm only implements
            // the next CFG edge; source-like output uses normal fallthrough instead.
            if let Some(next) = block.successors.first() {
                if statement.text == format!("goto loc_{next:X};") {
                    continue;
                }
            }
        }
        output.push_str(indentation);
        output.push_str(&statement.text);
        output.push('\n');
    }
}

fn render_high_level(function: &HighLevelFunction) -> String {
    let mut output = format!("#include <stdint.h>\n\n{} {{\n", function.signature);
    for variable in function.variables.iter().filter(|item| {
        !item.is_parameter
            && !matches!(
                item.name.as_str(),
                "frame_pointer" | "stack_pointer" | "instruction_pointer"
            )
    }) {
        output.push_str(&format!("    {} {};\n", variable.type_name, variable.name));
    }
    if !function.variables.iter().all(|item| item.is_parameter) {
        output.push('\n');
    }
    let region_by_header: BTreeMap<u64, &StructuredControlRegion> = function
        .control_flow
        .iter()
        .map(|region| (region.header, region))
        .collect();
    let structured_arms: BTreeSet<u64> = function
        .control_flow
        .iter()
        .flat_map(|region| {
            region
                .taken_blocks
                .iter()
                .chain(&region.fallthrough_blocks)
                .copied()
        })
        .collect();

    for block in &function.blocks {
        if structured_arms.contains(&block.start) {
            continue;
        }
        output.push_str(&format!("loc_{:X}:\n", block.start));
        if let Some(region) = region_by_header.get(&block.start) {
            render_statements(&mut output, block, None, true, "    ");
            if region.kind == "while" {
                output.push_str(&format!("    while ({}) {{\n", region.condition));
                render_region_body(&mut output, &region.taken_blocks, region.join, function);
                output.push_str("    }\n");
            } else {
                output.push_str(&format!("    if ({}) {{\n", region.condition));
                render_region_body(&mut output, &region.taken_blocks, region.join, function);
                output.push_str("    } else {\n");
                render_region_body(
                    &mut output,
                    &region.fallthrough_blocks,
                    region.join,
                    function,
                );
                output.push_str("    }\n");
            }
            continue;
        }
        render_statements(&mut output, block, None, false, "    ");
        if block.statements.is_empty() && block.successors.is_empty() {
            output.push_str("    /* no decoded successor */\n");
        }
    }
    output.push_str("}\n");
    output
}

fn collect_variables(
    low: &LowLevelFunction,
    architecture: DisasmArchitecture,
    _format: &str,
) -> BTreeMap<String, IlVariable> {
    let mut variables = BTreeMap::new();
    for block in &low.blocks {
        for instruction in &block.instructions {
            let mut add_operand = |operand: &IlOperand| {
                if let Some(key) = operand.variable_key(architecture) {
                    let (storage, bits) = match operand {
                        IlOperand::Register { name, width_bits } => {
                            (format!("register:{name}"), *width_bits)
                        }
                        IlOperand::StackSlot {
                            base,
                            offset,
                            width_bits,
                        } => (format!("stack:{base}{offset:+}"), *width_bits),
                        _ => (String::new(), 0),
                    };
                    let name = key.clone();
                    variables.entry(key).or_insert_with(|| IlVariable {
                        name,
                        storage,
                        type_name: integer_type(if bits == 0 {
                            architecture.pointer_width().into()
                        } else {
                            bits
                        }),
                        is_parameter: false,
                        confidence: if bits == 0 {
                            "low".to_string()
                        } else {
                            "medium".to_string()
                        },
                    });
                }
            };
            match &instruction.operation {
                LlilOperation::Assign {
                    destination,
                    source,
                } => {
                    add_operand(destination);
                    add_operand(source);
                }
                LlilOperation::Binary {
                    destination,
                    left,
                    right,
                    ..
                } => {
                    add_operand(destination);
                    add_operand(left);
                    add_operand(right);
                }
                LlilOperation::Unary {
                    destination, value, ..
                } => {
                    add_operand(destination);
                    add_operand(value);
                }
                LlilOperation::Compare { left, right, .. } => {
                    add_operand(left);
                    add_operand(right);
                }
                LlilOperation::Call { target } | LlilOperation::Push { value: target } => {
                    add_operand(target)
                }
                LlilOperation::Pop { destination } => add_operand(destination),
                _ => {}
            }
        }
    }
    variables
}

fn infer_stack_arguments(
    low: &LowLevelFunction,
    architecture: DisasmArchitecture,
    format: &str,
) -> Vec<(String, u16)> {
    let minimum_offset = match architecture {
        DisasmArchitecture::X86_32 => 8,
        DisasmArchitecture::Aarch64 => 0x10,
        DisasmArchitecture::X86_64 if format.to_ascii_lowercase().contains("pe") => 0x30,
        DisasmArchitecture::X86_64 => 0x10,
        _ => return Vec::new(),
    };
    let mut slots = BTreeMap::<i64, u16>::new();
    for block in &low.blocks {
        for instruction in &block.instructions {
            let mut visit = |operand: &IlOperand| {
                if let IlOperand::StackSlot {
                    base,
                    offset,
                    width_bits,
                } = operand
                {
                    if matches!(base.as_str(), "rbp" | "ebp" | "x29")
                        && *offset >= minimum_offset
                        && *offset <= 0x200
                    {
                        let width = if *width_bits == 0 {
                            architecture.pointer_width().into()
                        } else {
                            *width_bits
                        };
                        slots
                            .entry(*offset)
                            .and_modify(|current| *current = (*current).max(width))
                            .or_insert(width);
                    }
                }
            };
            match &instruction.operation {
                LlilOperation::Assign {
                    destination,
                    source,
                } => {
                    visit(destination);
                    visit(source);
                }
                LlilOperation::Binary {
                    destination,
                    left,
                    right,
                    ..
                } => {
                    visit(destination);
                    visit(left);
                    visit(right);
                }
                LlilOperation::Unary {
                    destination, value, ..
                } => {
                    visit(destination);
                    visit(value);
                }
                LlilOperation::Compare { left, right, .. } => {
                    visit(left);
                    visit(right);
                }
                LlilOperation::Call { target } | LlilOperation::Push { value: target } => {
                    visit(target)
                }
                LlilOperation::Pop { destination } => visit(destination),
                _ => {}
            }
        }
    }
    slots
        .into_iter()
        .map(|(offset, width)| (stack_variable("rbp", offset), width))
        .collect()
}

fn infer_abi_values(
    blocks: &[BasicBlock],
    architecture: DisasmArchitecture,
    format: &str,
) -> (Vec<String>, bool) {
    let candidates: Vec<&str> = match architecture {
        DisasmArchitecture::X86_64 if format.to_ascii_lowercase().contains("pe") => {
            vec!["rcx", "rdx", "r8", "r9"]
        }
        DisasmArchitecture::X86_64 => vec!["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        DisasmArchitecture::X86_32 => vec![],
        DisasmArchitecture::Aarch64 => vec!["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        DisasmArchitecture::Arm | DisasmArchitecture::Thumb => vec!["r0", "r1", "r2", "r3"],
        _ => vec![],
    };
    let mut written = BTreeSet::new();
    let mut read_before_write = BTreeSet::new();
    let mut return_value = false;
    for block in blocks {
        for instruction in &block.instructions {
            for register in &instruction.registers_read {
                let canonical = canonical_register(register, architecture);
                if !written.contains(&canonical) {
                    read_before_write.insert(canonical);
                }
            }
            for register in &instruction.registers_written {
                let canonical = canonical_register(register, architecture);
                written.insert(canonical.clone());
                if matches!(canonical.as_str(), "rax" | "eax" | "r0" | "x0") {
                    return_value = true;
                }
            }
        }
    }
    let args = candidates
        .into_iter()
        .filter(|register| read_before_write.contains(&canonical_register(register, architecture)))
        .map(str::to_string)
        .collect();
    (args, return_value)
}

fn branch_condition(condition: &str, compare: Option<&(String, String, bool)>) -> String {
    let mnemonic = condition.to_ascii_lowercase();
    let operator = match mnemonic.as_str() {
        "je" | "jz" | "b.eq" => "==",
        "jne" | "jnz" | "b.ne" => "!=",
        "jg" | "jnle" | "b.gt" => ">",
        "jge" | "jnl" | "b.ge" => ">=",
        "jl" | "jnge" | "b.lt" => "<",
        "jle" | "jng" | "b.le" => "<=",
        "ja" | "jnbe" | "b.hi" => "> (unsigned)",
        "jae" | "jnb" | "jnc" | "b.hs" | "b.cs" => ">= (unsigned)",
        "jb" | "jnae" | "jc" | "b.lo" | "b.cc" => "< (unsigned)",
        "jbe" | "jna" | "b.ls" => "<= (unsigned)",
        "b.mi" => "negative",
        "b.pl" => "nonnegative",
        "b.vs" => "overflow",
        "b.vc" => "no_overflow",
        "jo" => "overflow",
        "jno" => "no_overflow",
        "js" => "negative",
        "jns" => "nonnegative",
        "jp" | "jpe" => "parity",
        "jnp" | "jpo" => "no_parity",
        _ => "condition",
    };
    if let Some((left, right, test)) = compare {
        if *test {
            let op = if matches!(mnemonic.as_str(), "je" | "jz" | "b.eq") {
                "=="
            } else {
                "!="
            };
            format!("(({left} & {right}) {op} 0)")
        } else {
            format!("({left} {operator} {right})")
        }
    } else {
        format!("flags_{mnemonic}")
    }
}

fn split_operands(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0_u32;
    let mut start = 0;
    for (index, character) in text.char_indices() {
        match character {
            '[' | '(' => depth = depth.saturating_add(1),
            ']' | ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(text[start..index].trim().to_string());
                start = index + character.len_utf8();
            }
            _ => {}
        }
    }
    if start < text.len() {
        parts.push(text[start..].trim().to_string());
    }
    parts.into_iter().filter(|part| !part.is_empty()).collect()
}

fn parse_operand(text: &str, fallback_width: u16) -> IlOperand {
    let lower = text.trim().to_ascii_lowercase();
    let width = operand_width(&lower).max(fallback_width);
    let cleaned = lower
        .replace("zmmword ptr", "")
        .replace("ymmword ptr", "")
        .replace("xmmword ptr", "")
        .replace("qword ptr", "")
        .replace("dword ptr", "")
        .replace("word ptr", "")
        .replace("byte ptr", "")
        .trim()
        .to_string();
    if let Some(register) = cleaned.strip_prefix('%') {
        return register_operand(register, width);
    }
    if is_register(&cleaned) {
        return register_operand(&cleaned, width);
    }
    if let Some(value) = parse_immediate(&cleaned) {
        return IlOperand::Immediate { value };
    }
    if let (Some(open), Some(close)) = (cleaned.find('['), cleaned.rfind(']')) {
        if close > open {
            let expression = cleaned[open + 1..close].trim().to_string();
            if let Some((base, offset)) = parse_stack_expression(&expression) {
                return IlOperand::StackSlot {
                    base,
                    offset,
                    width_bits: width,
                };
            }
            return IlOperand::Memory {
                expression,
                width_bits: width,
            };
        }
    }
    if cleaned.is_empty() {
        IlOperand::Unknown {
            text: text.to_string(),
        }
    } else {
        IlOperand::Symbol { name: cleaned }
    }
}

fn parse_stack_expression(expression: &str) -> Option<(String, i64)> {
    let compact = expression
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect::<String>();
    for base in ["rbp", "ebp", "bp", "rsp", "esp", "x29", "sp"] {
        if let Some(rest) = compact.strip_prefix(base) {
            if rest.is_empty() {
                return Some((base.to_string(), 0));
            }
            let rest = rest.strip_prefix(',').unwrap_or(rest);
            let rest = rest.strip_prefix('#').unwrap_or(rest);
            let (sign, number) = if let Some(value) = rest.strip_prefix('+') {
                (1_i64, value)
            } else if let Some(value) = rest.strip_prefix('-') {
                (-1_i64, value)
            } else {
                (1_i64, rest)
            };
            let value = if number.is_empty() {
                0
            } else {
                parse_immediate(number)?
            };
            let value = i64::try_from(value).ok()?.checked_mul(sign)?;
            return Some((base.to_string(), value));
        }
    }
    None
}

fn parse_immediate(text: &str) -> Option<i128> {
    let text = text.trim().trim_end_matches(',').trim_start_matches('#');
    if let Some(value) = text
        .strip_prefix("-0x")
        .or_else(|| text.strip_prefix("-0X"))
    {
        return i128::from_str_radix(value, 16).ok()?.checked_neg();
    }
    if let Some(value) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return i128::from_str_radix(value, 16).ok();
    }
    text.parse::<i128>().ok()
}

fn operand_width(text: &str) -> u16 {
    let lower = text.to_ascii_lowercase();
    if lower.contains("zmmword ptr") {
        512
    } else if lower.contains("ymmword ptr") {
        256
    } else if lower.contains("xmmword ptr") {
        128
    } else if lower.contains("qword ptr") {
        64
    } else if lower.contains("dword ptr") {
        32
    } else if lower.contains("word ptr") {
        16
    } else if lower.contains("byte ptr") {
        8
    } else {
        0
    }
}

fn register_operand(register: &str, fallback_width: u16) -> IlOperand {
    IlOperand::Register {
        name: register.to_string(),
        width_bits: register_width(register).unwrap_or(fallback_width),
    }
}

fn is_register(register: &str) -> bool {
    let register = register.trim();
    if let Some(number) = register
        .strip_prefix('x')
        .or_else(|| register.strip_prefix('w'))
    {
        if number.parse::<u8>().is_ok_and(|value| value <= 30) {
            return true;
        }
    }
    let fixed = [
        "rax", "eax", "ax", "al", "ah", "rbx", "ebx", "bx", "bl", "bh", "rcx", "ecx", "cx", "cl",
        "ch", "rdx", "edx", "dx", "dl", "dh", "rsi", "esi", "si", "sil", "rdi", "edi", "di", "dil",
        "rbp", "ebp", "bp", "rsp", "esp", "sp", "spl", "rip", "eip", "ip", "eflags", "rflags",
        "cs", "ss", "ds", "es", "fs", "gs", "xmm0", "xmm1", "xmm2", "xmm3", "sp", "wsp", "xzr",
        "wzr", "fp", "lr", "nzcv",
    ];
    fixed.contains(&register)
        || (register.len() >= 2
            && register.starts_with('r')
            && register[1..]
                .trim_end_matches(['d', 'w', 'b'])
                .parse::<u8>()
                .is_ok_and(|value| (8..=15).contains(&value)))
}

fn register_width(register: &str) -> Option<u16> {
    let register = register.trim();
    if register.starts_with('w') && register[1..].parse::<u8>().is_ok_and(|value| value <= 30)
        || matches!(register, "wsp" | "wzr")
    {
        Some(32)
    } else if register.starts_with('x')
        && register[1..].parse::<u8>().is_ok_and(|value| value <= 30)
        || matches!(register, "sp" | "xzr" | "fp" | "lr")
    {
        Some(64)
    } else if register.ends_with('b')
        || matches!(
            register,
            "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" | "sil" | "dil" | "spl"
        )
    {
        Some(8)
    } else if register.ends_with('w')
        || matches!(
            register,
            "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" | "ip"
        )
    {
        Some(16)
    } else if register.ends_with('d')
        || matches!(
            register,
            "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" | "eip" | "eflags"
        )
    {
        Some(32)
    } else if register.starts_with("xmm") {
        Some(128)
    } else {
        Some(64)
    }
}

fn canonical_register(register: &str, architecture: DisasmArchitecture) -> String {
    let register = register.trim().to_ascii_lowercase();
    if architecture == DisasmArchitecture::Aarch64 {
        if register == "wsp" {
            return "sp".to_string();
        }
        if register == "wzr" {
            return "xzr".to_string();
        }
        if register == "fp" {
            return "x29".to_string();
        }
        if register == "lr" {
            return "x30".to_string();
        }
        if let Some(number) = register.strip_prefix('w') {
            if number.parse::<u8>().is_ok_and(|value| value <= 30) {
                return format!("x{number}");
            }
        }
        return register;
    }
    let is_64 = architecture == DisasmArchitecture::X86_64;
    let base = match register.as_str() {
        "rax" | "eax" | "ax" | "al" | "ah" => "a",
        "rbx" | "ebx" | "bx" | "bl" | "bh" => "b",
        "rcx" | "ecx" | "cx" | "cl" | "ch" => "c",
        "rdx" | "edx" | "dx" | "dl" | "dh" => "d",
        "rsi" | "esi" | "si" | "sil" => "si",
        "rdi" | "edi" | "di" | "dil" => "di",
        "rbp" | "ebp" | "bp" => "bp",
        "rsp" | "esp" | "sp" | "spl" => "sp",
        "rip" | "eip" | "ip" => "ip",
        _ => "",
    };
    if !base.is_empty() {
        let prefix = if is_64 { "r" } else { "e" };
        match base {
            "a" => format!("{prefix}ax"),
            "b" => format!("{prefix}bx"),
            "c" => format!("{prefix}cx"),
            "d" => format!("{prefix}dx"),
            "si" => if is_64 { "rsi" } else { "esi" }.to_string(),
            "di" => if is_64 { "rdi" } else { "edi" }.to_string(),
            "bp" => if is_64 { "rbp" } else { "ebp" }.to_string(),
            "sp" => if is_64 { "rsp" } else { "esp" }.to_string(),
            _ => if is_64 { "rip" } else { "eip" }.to_string(),
        }
    } else if register.starts_with('r') && register.len() >= 2 {
        let digits = register[1..].trim_end_matches(['d', 'w', 'b']);
        if digits.parse::<u8>().is_ok() {
            format!("r{digits}")
        } else {
            register
        }
    } else {
        register
    }
}

fn register_variable(register: &str, architecture: DisasmArchitecture) -> String {
    let canonical = canonical_register(register, architecture);
    match canonical.as_str() {
        "rax" | "eax" => "reg_rax".to_string(),
        "rbx" | "ebx" => "reg_rbx".to_string(),
        "rcx" | "ecx" => "reg_rcx".to_string(),
        "rdx" | "edx" => "reg_rdx".to_string(),
        "rsi" | "esi" => "reg_rsi".to_string(),
        "rdi" | "edi" => "reg_rdi".to_string(),
        "rbp" | "ebp" | "x29" => "frame_pointer".to_string(),
        "rsp" | "esp" | "sp" => "stack_pointer".to_string(),
        "x30" => "link_register".to_string(),
        "rip" | "eip" => "instruction_pointer".to_string(),
        other => format!("reg_{other}"),
    }
}

fn stack_variable(base: &str, offset: i64) -> String {
    if matches!(base, "rsp" | "esp" | "sp") {
        format!("stack_{:X}", offset.unsigned_abs())
    } else if offset >= 0 {
        format!("arg_{:X}", offset as u64)
    } else {
        format!("local_{:X}", offset.unsigned_abs())
    }
}

fn integer_type(width: u16) -> String {
    match width {
        0..=8 => "uint8_t",
        9..=16 => "uint16_t",
        17..=32 => "uint32_t",
        _ => "uint64_t",
    }
    .to_string()
}

fn format_immediate(value: i128) -> String {
    if (-9..=9).contains(&value) {
        value.to_string()
    } else if value < 0 {
        format!("-0x{:X}", value.unsigned_abs())
    } else {
        format!("0x{value:X}")
    }
}

fn identifier(value: &str, address: u64) -> String {
    let mut output = String::new();
    for (index, character) in value.chars().enumerate() {
        if character.is_ascii_alphanumeric() || character == '_' {
            if index == 0 && character.is_ascii_digit() {
                output.push('_');
            }
            output.push(character);
        } else {
            output.push('_');
        }
    }
    if output.is_empty() {
        format!("sub_{address:X}")
    } else {
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::model::{
        AnalysisReport, BasicBlock, CrossReference, Endianness, FlowKind, Function, Instruction,
    };

    fn instruction(
        address: u64,
        mnemonic: &str,
        operands: &str,
        flow: FlowKind,
        target: Option<u64>,
        reads: &[&str],
        writes: &[&str],
    ) -> Instruction {
        Instruction {
            file_offset: address - 0x1000,
            address,
            size: 1,
            instruction_id: 0,
            bytes: vec![0x90],
            mnemonic: mnemonic.to_string(),
            operands: operands.to_string(),
            operand_details: Vec::new(),
            registers_read: reads.iter().map(|value| (*value).to_string()).collect(),
            registers_written: writes.iter().map(|value| (*value).to_string()).collect(),
            groups: Vec::new(),
            annotations: Vec::new(),
            flow,
            target,
        }
    }

    fn report() -> AnalysisReport {
        let block = BasicBlock {
            start: 0x1000,
            end: 0x1005,
            instructions: vec![
                instruction(
                    0x1000,
                    "mov",
                    "rbp, rsp",
                    FlowKind::Normal,
                    None,
                    &["rsp"],
                    &["rbp"],
                ),
                instruction(
                    0x1001,
                    "mov",
                    "dword ptr [rbp - 0x4], edi",
                    FlowKind::Normal,
                    None,
                    &["rbp", "edi"],
                    &[],
                ),
                instruction(
                    0x1002,
                    "cmp",
                    "dword ptr [rbp - 0x4], 0",
                    FlowKind::Normal,
                    None,
                    &["rbp"],
                    &[],
                ),
                instruction(
                    0x1003,
                    "jne",
                    "0x1010",
                    FlowKind::ConditionalJump,
                    Some(0x1010),
                    &[],
                    &[],
                ),
                instruction(0x1004, "ret", "", FlowKind::Return, None, &["rax"], &[]),
            ],
            successors: vec![0x1010, 0x1005],
        };
        AnalysisReport {
            path: "fixture".to_string(),
            format: "ELF".to_string(),
            architecture: DisasmArchitecture::X86_64,
            endianness: Endianness::Little,
            entrypoint: Some(0x1000),
            functions: vec![Function {
                address: 0x1000,
                name: "sub_1000".to_string(),
                source: "entry-point".to_string(),
                architecture: DisasmArchitecture::X86_64,
                declared_size: None,
                blocks: vec![block],
            }],
            cross_references: Vec::<CrossReference>::new(),
            diagnostics: Vec::new(),
            limits_reached: false,
        }
    }

    #[test]
    fn native_decompiler_emits_three_il_stages_and_cfg_preserving_pseudocode() {
        let report = NativeDecompiler.decompile(&report(), &DecompileHints::default());
        let function = &report.functions[0];
        assert_eq!(report.engine, "native");
        assert!(function.llil.is_some());
        assert!(function.mlil.is_some());
        assert!(function.hlil.is_some());
        assert!(function.pseudocode.contains("local_4"));
        assert!(function.pseudocode.contains("if ("));
        assert!(function.pseudocode.contains("goto loc_1010"));
        assert!(!report.complete);
    }

    #[test]
    fn block_local_constants_are_folded_into_mlil_and_branch_conditions() {
        let mut input = report();
        input.functions[0].blocks[0].instructions = vec![
            instruction(
                0x1000,
                "mov",
                "eax, 2",
                FlowKind::Normal,
                None,
                &[],
                &["eax"],
            ),
            instruction(
                0x1001,
                "add",
                "eax, 3",
                FlowKind::Normal,
                None,
                &["eax"],
                &["eax"],
            ),
            instruction(
                0x1002,
                "cmp",
                "eax, 5",
                FlowKind::Normal,
                None,
                &["eax"],
                &[],
            ),
            instruction(
                0x1003,
                "jne",
                "0x1010",
                FlowKind::ConditionalJump,
                Some(0x1010),
                &[],
                &[],
            ),
            instruction(0x1004, "ret", "", FlowKind::Return, None, &["eax"], &[]),
        ];
        let result = NativeDecompiler.decompile(&input, &DecompileHints::default());
        let function = &result.functions[0];
        let block = &function.mlil.as_ref().unwrap().blocks[0];
        assert!(matches!(
            &block.instructions[1].operation,
            MlilOperation::Assign { expression, .. } if expression == "5"
        ));
        assert!(matches!(
            &block.instructions[2].operation,
            MlilOperation::Compare { expression } if expression == "5 ? 5"
        ));
        assert!(function.pseudocode.contains("reg_rax = 5;"));
        assert!(function.pseudocode.contains("if ((5 != 5))"));
    }

    #[test]
    fn opaque_instructions_invalidate_block_local_constant_facts() {
        let mut input = report();
        input.functions[0].blocks[0].instructions = vec![
            instruction(
                0x1000,
                "mov",
                "eax, 2",
                FlowKind::Normal,
                None,
                &[],
                &["eax"],
            ),
            instruction(0x1001, "cpuid", "", FlowKind::Normal, None, &[], &[]),
            instruction(
                0x1002,
                "add",
                "eax, 1",
                FlowKind::Normal,
                None,
                &["eax"],
                &["eax"],
            ),
            instruction(0x1003, "ret", "", FlowKind::Return, None, &["eax"], &[]),
        ];
        let result = NativeDecompiler.decompile(&input, &DecompileHints::default());
        let block = &result.functions[0].mlil.as_ref().unwrap().blocks[0];
        assert!(matches!(
            &block.instructions[2].operation,
            MlilOperation::Assign { expression, .. } if expression == "reg_rax + 1"
        ));
    }

    #[test]
    fn simple_cfg_diamond_is_recovered_as_an_if_else_region() {
        let mut input = report();
        let header = BasicBlock {
            start: 0x1000,
            end: 0x1002,
            instructions: vec![
                instruction(
                    0x1000,
                    "cmp",
                    "eax, 0",
                    FlowKind::Normal,
                    None,
                    &["eax"],
                    &[],
                ),
                instruction(
                    0x1001,
                    "jne",
                    "0x1010",
                    FlowKind::ConditionalJump,
                    Some(0x1010),
                    &[],
                    &[],
                ),
            ],
            successors: vec![0x1010, 0x1005],
        };
        let taken = BasicBlock {
            start: 0x1010,
            end: 0x1012,
            instructions: vec![
                instruction(
                    0x1010,
                    "mov",
                    "eax, 1",
                    FlowKind::Normal,
                    None,
                    &[],
                    &["eax"],
                ),
                instruction(
                    0x1011,
                    "jmp",
                    "0x1020",
                    FlowKind::Jump,
                    Some(0x1020),
                    &[],
                    &[],
                ),
            ],
            successors: vec![0x1020],
        };
        let fallthrough = BasicBlock {
            start: 0x1005,
            end: 0x1007,
            instructions: vec![
                instruction(
                    0x1005,
                    "mov",
                    "eax, 0",
                    FlowKind::Normal,
                    None,
                    &[],
                    &["eax"],
                ),
                instruction(
                    0x1006,
                    "jmp",
                    "0x1020",
                    FlowKind::Jump,
                    Some(0x1020),
                    &[],
                    &[],
                ),
            ],
            successors: vec![0x1020],
        };
        let join = BasicBlock {
            start: 0x1020,
            end: 0x1021,
            instructions: vec![instruction(
                0x1020,
                "ret",
                "",
                FlowKind::Return,
                None,
                &["eax"],
                &[],
            )],
            successors: Vec::new(),
        };
        input.functions[0].blocks = vec![header, taken, fallthrough, join];

        let result = NativeDecompiler.decompile(&input, &DecompileHints::default());
        let function = &result.functions[0];
        let hlil = function.hlil.as_ref().unwrap();
        assert_eq!(hlil.control_flow.len(), 1);
        assert_eq!(hlil.control_flow[0].kind, "if_else");
        assert_eq!(hlil.control_flow[0].header, 0x1000);
        assert_eq!(hlil.control_flow[0].join, 0x1020);
        assert!(function.pseudocode.contains("if ("));
        assert!(function.pseudocode.contains("} else {"));
        assert!(function.pseudocode.contains("reg_rax = 1;"));
        assert!(function.pseudocode.contains("reg_rax = 0;"));
        assert!(!function.pseudocode.contains("goto loc_1020"));
        assert!(!function.pseudocode.contains("loc_1010:"));
        assert!(!function.pseudocode.contains("loc_1005:"));
    }

    #[test]
    fn simple_pretested_loop_is_recovered_as_a_while_region() {
        let mut input = report();
        let header = BasicBlock {
            start: 0x2000,
            end: 0x2002,
            instructions: vec![
                instruction(
                    0x2000,
                    "cmp",
                    "eax, 10",
                    FlowKind::Normal,
                    None,
                    &["eax"],
                    &[],
                ),
                instruction(
                    0x2001,
                    "jl",
                    "0x2010",
                    FlowKind::ConditionalJump,
                    Some(0x2010),
                    &[],
                    &[],
                ),
            ],
            successors: vec![0x2010, 0x2020],
        };
        let body = BasicBlock {
            start: 0x2010,
            end: 0x2012,
            instructions: vec![
                instruction(
                    0x2010,
                    "add",
                    "eax, 1",
                    FlowKind::Normal,
                    None,
                    &["eax"],
                    &["eax"],
                ),
                instruction(
                    0x2011,
                    "jmp",
                    "0x2000",
                    FlowKind::Jump,
                    Some(0x2000),
                    &[],
                    &[],
                ),
            ],
            successors: vec![0x2000],
        };
        let exit = BasicBlock {
            start: 0x2020,
            end: 0x2021,
            instructions: vec![instruction(
                0x2020,
                "ret",
                "",
                FlowKind::Return,
                None,
                &["eax"],
                &[],
            )],
            successors: Vec::new(),
        };
        input.functions[0].blocks = vec![header, body, exit];

        let result = NativeDecompiler.decompile(&input, &DecompileHints::default());
        let function = &result.functions[0];
        let hlil = function.hlil.as_ref().unwrap();
        assert_eq!(hlil.control_flow.len(), 1);
        assert_eq!(hlil.control_flow[0].kind, "while");
        assert_eq!(hlil.control_flow[0].header, 0x2000);
        assert_eq!(hlil.control_flow[0].join, 0x2020);
        assert!(function.pseudocode.contains("while ("));
        assert!(function.pseudocode.contains("reg_rax = reg_rax + 1;"));
        assert!(!function.pseudocode.contains("goto loc_2000"));
        assert!(!function.pseudocode.contains("loc_2010:"));
    }

    #[test]
    fn aarch64_native_lifter_recovers_register_arithmetic_conditions_and_return() {
        let mut input = report();
        input.architecture = DisasmArchitecture::Aarch64;
        input.functions[0].architecture = DisasmArchitecture::Aarch64;
        input.functions[0].blocks[0].instructions = vec![
            instruction(
                0x1000,
                "mov",
                "x0, x1",
                FlowKind::Normal,
                None,
                &["x1"],
                &["x0"],
            ),
            instruction(
                0x1001,
                "add",
                "x0, x0, #1",
                FlowKind::Normal,
                None,
                &["x0"],
                &["x0"],
            ),
            instruction(
                0x1002,
                "cmp",
                "x0, #10",
                FlowKind::Normal,
                None,
                &["x0"],
                &[],
            ),
            instruction(
                0x1003,
                "b.lt",
                "0x1010",
                FlowKind::ConditionalJump,
                Some(0x1010),
                &[],
                &[],
            ),
            instruction(0x1004, "ret", "", FlowKind::Return, None, &["x0"], &[]),
        ];
        let result = NativeDecompiler.decompile(&input, &DecompileHints::default());
        let function = &result.functions[0];
        assert!(function.diagnostics.is_empty());
        assert!(function.signature.contains("uint64_t arg0"));
        assert!(function.pseudocode.contains("reg_x0 = arg0;"));
        assert!(function.pseudocode.contains("reg_x0 = reg_x0 + 1;"));
        assert!(function.pseudocode.contains("if ((reg_x0 < 0xA))"));
        assert!(function.pseudocode.contains("return reg_x0;"));
        assert_eq!(
            function
                .llil
                .as_ref()
                .unwrap()
                .architecture
                .to_ascii_lowercase(),
            "aarch64"
        );
    }

    #[test]
    fn project_prototype_and_label_override_heuristic_signature() {
        let mut hints = DecompileHints::default();
        hints.labels.insert(0x1000, "validated_entry".to_string());
        hints.prototypes.insert(
            0x1000,
            PrototypeHint {
                calling_convention: "sysv64".to_string(),
                return_type: "int".to_string(),
                parameters: vec![("count".to_string(), "u32".to_string())],
            },
        );
        let result = NativeDecompiler.decompile(&report(), &hints);
        assert!(result.functions[0]
            .signature
            .contains("int validated_entry(u32 count)"));
    }

    #[test]
    fn x86_32_stack_arguments_are_recovered_as_parameters() {
        let mut input = report();
        input.architecture = DisasmArchitecture::X86_32;
        input.functions[0].architecture = DisasmArchitecture::X86_32;
        input.functions[0].blocks[0].instructions = vec![
            instruction(
                0x1000,
                "mov",
                "ebp, esp",
                FlowKind::Normal,
                None,
                &["esp"],
                &["ebp"],
            ),
            instruction(
                0x1001,
                "mov",
                "eax, dword ptr [ebp + 0x8]",
                FlowKind::Normal,
                None,
                &["ebp"],
                &["eax"],
            ),
            instruction(0x1002, "ret", "", FlowKind::Return, None, &["eax"], &[]),
        ];
        let result = NativeDecompiler.decompile(&input, &DecompileHints::default());
        let function = &result.functions[0];
        assert!(function.signature.contains("arg0"));
        assert!(function
            .hlil
            .as_ref()
            .unwrap()
            .variables
            .iter()
            .any(|variable| variable.name == "arg0" && variable.is_parameter));
    }

    #[test]
    fn operand_parser_handles_memory_widths_and_malformed_text_without_panicking() {
        assert!(matches!(
            parse_operand("qword ptr [rbp - 0x20]", 0),
            IlOperand::StackSlot {
                offset: -32,
                width_bits: 64,
                ..
            }
        ));
        assert!(matches!(
            parse_operand("dword ptr [rbp - 0x20]", 0),
            IlOperand::StackSlot {
                offset: -32,
                width_bits: 32,
                ..
            }
        ));
        assert!(matches!(
            parse_operand("word ptr [rbp + 0x8]", 0),
            IlOperand::StackSlot {
                offset: 8,
                width_bits: 16,
                ..
            }
        ));
        assert!(matches!(
            parse_operand("byte ptr [rbp - 0x1]", 0),
            IlOperand::StackSlot {
                offset: -1,
                width_bits: 8,
                ..
            }
        ));
        assert!(matches!(
            parse_operand("dword ptr [rax + rcx*4]", 0),
            IlOperand::Memory { width_bits: 32, .. }
        ));
        assert!(matches!(
            parse_operand("[not-a-register + ???]", 0),
            IlOperand::Memory { .. }
        ));
        assert_eq!(split_operands("rax, qword ptr [rbp + 0x8], 4").len(), 3);
        assert!(matches!(
            parse_operand("qword ptr [x29, #-0x10]", 0),
            IlOperand::StackSlot { base, offset: -16, width_bits: 64 }
                if base == "x29"
        ));
        assert!(matches!(
            parse_operand("#0x10", 0),
            IlOperand::Immediate { value: 16 }
        ));
    }

    #[test]
    fn unimplemented_architectures_remain_explicitly_opaque() {
        let mut input = report();
        input.architecture = DisasmArchitecture::Mips32;
        input.functions[0].architecture = DisasmArchitecture::Mips32;
        let result = NativeDecompiler.decompile(&input, &DecompileHints::default());
        assert!(result.functions[0]
            .diagnostics
            .iter()
            .any(|message| message.contains("x86 and an AArch64 subset")));
        assert!(matches!(
            result.functions[0].llil.as_ref().unwrap().blocks[0].instructions[0].operation,
            LlilOperation::Opaque { .. }
        ));
    }
}
