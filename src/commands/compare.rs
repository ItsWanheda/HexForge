use crate::disasm::image::ImageOptions;
use crate::disasm::model::{AnalysisLimits, AnalysisReport, FlowKind, Function};
use crate::io_utils::{open_read, read_up_to};
use crate::output::JsonValue;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::error::Error;
use std::io;
use std::path::Path;

const MAX_RETAINED_DIFFERENCES: usize = 1_000_000;

#[derive(Debug)]
struct Difference {
    offset: u64,
    original: Option<u8>,
    modified: Option<u8>,
}

pub fn run(
    original_path: &Path,
    modified_path: &Path,
    max_diffs: usize,
    json: bool,
    fail_on_diff: bool,
    disassembly: bool,
) -> Result<(), Box<dyn Error>> {
    if max_diffs > MAX_RETAINED_DIFFERENCES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("--max-diffs cannot exceed {MAX_RETAINED_DIFFERENCES}"),
        )
        .into());
    }
    if disassembly {
        return run_disassembly_comparison(
            original_path,
            modified_path,
            max_diffs,
            json,
            fail_on_diff,
        );
    }

    let mut original = open_read(original_path)?;
    let mut modified = open_read(modified_path)?;
    let original_size = original.metadata()?.len();
    let modified_size = modified.metadata()?.len();

    let mut original_buffer = vec![0_u8; CHUNK_SIZE];
    let mut modified_buffer = vec![0_u8; CHUNK_SIZE];
    let mut offset = 0_u64;
    let mut total_differences = 0_u64;
    let mut displayed = Vec::new();

    loop {
        let original_count = read_up_to(&mut original, &mut original_buffer)?;
        let modified_count = read_up_to(&mut modified, &mut modified_buffer)?;

        if original_count == 0 && modified_count == 0 {
            break;
        }

        let count = original_count.max(modified_count);
        for index in 0..count {
            let left = if index < original_count {
                Some(original_buffer[index])
            } else {
                None
            };
            let right = if index < modified_count {
                Some(modified_buffer[index])
            } else {
                None
            };

            if left != right {
                total_differences = total_differences.saturating_add(1);
                if displayed.len() < max_diffs {
                    displayed.push(Difference {
                        offset: offset.saturating_add(index as u64),
                        original: left,
                        modified: right,
                    });
                }
            }
        }

        offset = offset.saturating_add(count as u64);
    }

    if json {
        let differences = displayed.iter().map(|difference| {
            JsonValue::object([
                ("offset", JsonValue::U64(difference.offset)),
                (
                    "original",
                    difference
                        .original
                        .map_or(JsonValue::Null, |value| JsonValue::U64(u64::from(value))),
                ),
                (
                    "modified",
                    difference
                        .modified
                        .map_or(JsonValue::Null, |value| JsonValue::U64(u64::from(value))),
                ),
            ])
        });
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("compare")),
                (
                    "original_file",
                    JsonValue::string(original_path.display().to_string()),
                ),
                (
                    "modified_file",
                    JsonValue::string(modified_path.display().to_string()),
                ),
                ("original_size_bytes", JsonValue::U64(original_size)),
                ("modified_size_bytes", JsonValue::U64(modified_size)),
                ("different_positions", JsonValue::U64(total_differences)),
                ("displayed_differences", JsonValue::array(differences)),
                (
                    "truncated",
                    JsonValue::Bool(total_differences > displayed.len() as u64),
                ),
            ])
            .to_json()
        );
        if fail_on_diff && total_differences > 0 {
            return Err(Box::new(super::CommandExitError::new(
                format!("{total_differences} differing byte positions found"),
                3,
            )));
        }
        return Ok(());
    }

    println!("HexForge - File Comparison");
    println!("Original: {}", original_path.display());
    println!("Modified: {}", modified_path.display());
    println!("Original size: {original_size} bytes");
    println!("Modified size: {modified_size} bytes");
    println!("Different byte positions: {total_differences}");
    println!();

    if total_differences == 0 {
        println!("Files are identical.");
        return Ok(());
    }

    println!("OFFSET       ORIGINAL    MODIFIED");
    println!("----------------------------------");
    for difference in &displayed {
        println!(
            "0x{:08X}   {:>8}    {:>8}",
            difference.offset,
            format_byte(difference.original),
            format_byte(difference.modified)
        );
    }

    if total_differences > displayed.len() as u64 {
        println!(
            "Displayed {} of {} differences (use --max-diffs to show more).",
            displayed.len(),
            total_differences
        );
    }

    if fail_on_diff && total_differences > 0 {
        return Err(Box::new(super::CommandExitError::new(
            format!("{total_differences} differing byte positions found"),
            3,
        )));
    }

    Ok(())
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FunctionChangeStatus {
    Added,
    Removed,
    Modified,
}

impl FunctionChangeStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }
}

#[derive(Debug)]
struct DisassemblyFunctionChange {
    name: String,
    status: FunctionChangeStatus,
    original_address: Option<u64>,
    modified_address: Option<u64>,
    original_instruction_count: usize,
    modified_instruction_count: usize,
    changed_instruction_count: usize,
    changed_instruction_offsets: Vec<u64>,
    instruction_offsets_truncated: bool,
    cfg_changed: bool,
    architecture_changed: bool,
}

#[derive(Debug, Default)]
struct DisassemblyComparison {
    added_functions: usize,
    removed_functions: usize,
    changed_functions: usize,
    unchanged_functions: usize,
    changed_instruction_sites: usize,
    cfg_changes: usize,
    changes: Vec<DisassemblyFunctionChange>,
    analysis_incomplete: bool,
}

#[derive(Clone, Copy)]
struct FunctionPair<'a> {
    original: Option<&'a Function>,
    modified: Option<&'a Function>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum TargetFingerprint {
    Internal(u64),
    External(u64),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct InstructionFingerprint {
    size: u8,
    bytes: Vec<u8>,
    mnemonic: String,
    operands: String,
    flow: FlowKind,
    target: Option<TargetFingerprint>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct BlockFingerprint {
    start: u64,
    end: u64,
    successors: Vec<TargetFingerprint>,
}

const MAX_INSTRUCTION_OFFSETS_PER_FUNCTION: usize = 16;

fn run_disassembly_comparison(
    original_path: &Path,
    modified_path: &Path,
    max_diffs: usize,
    json: bool,
    fail_on_diff: bool,
) -> Result<(), Box<dyn Error>> {
    let image_options = ImageOptions::default();
    let limits = AnalysisLimits::default();
    let original = crate::disasm::analyze(original_path, &image_options, &[], limits).map_err(
        |error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "cannot disassemble original '{}': {error}",
                    original_path.display()
                ),
            )
        },
    )?;
    let modified = crate::disasm::analyze(modified_path, &image_options, &[], limits).map_err(
        |error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "cannot disassemble modified '{}': {error}",
                    modified_path.display()
                ),
            )
        },
    )?;

    let comparison = compare_disassembly_reports(&original, &modified);
    let total_changes = comparison.added_functions
        + comparison.removed_functions
        + comparison.changed_functions;
    let displayed_changes = comparison.changes.iter().take(max_diffs).collect::<Vec<_>>();
    let truncated = total_changes > displayed_changes.len();

    if json {
        let changes = displayed_changes.iter().map(|change| {
            JsonValue::object([
                ("name", JsonValue::string(change.name.clone())),
                (
                    "status",
                    JsonValue::string(change.status.label()),
                ),
                (
                    "original_address",
                    change
                        .original_address
                        .map(JsonValue::U64)
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "modified_address",
                    change
                        .modified_address
                        .map(JsonValue::U64)
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "original_instruction_count",
                    JsonValue::U64(change.original_instruction_count as u64),
                ),
                (
                    "modified_instruction_count",
                    JsonValue::U64(change.modified_instruction_count as u64),
                ),
                (
                    "changed_instruction_count",
                    JsonValue::U64(change.changed_instruction_count as u64),
                ),
                (
                    "changed_instruction_offsets",
                    JsonValue::array(
                        change
                            .changed_instruction_offsets
                            .iter()
                            .copied()
                            .map(JsonValue::U64),
                    ),
                ),
                (
                    "instruction_offsets_truncated",
                    JsonValue::Bool(change.instruction_offsets_truncated),
                ),
                ("cfg_changed", JsonValue::Bool(change.cfg_changed)),
                (
                    "architecture_changed",
                    JsonValue::Bool(change.architecture_changed),
                ),
            ])
        });
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("compare")),
                ("mode", JsonValue::string("disassembly")),
                (
                    "original_file",
                    JsonValue::string(original_path.display().to_string()),
                ),
                (
                    "modified_file",
                    JsonValue::string(modified_path.display().to_string()),
                ),
                (
                    "original_format",
                    JsonValue::string(original.format.clone()),
                ),
                (
                    "modified_format",
                    JsonValue::string(modified.format.clone()),
                ),
                (
                    "original_architecture",
                    JsonValue::string(original.architecture.label()),
                ),
                (
                    "modified_architecture",
                    JsonValue::string(modified.architecture.label()),
                ),
                (
                    "original_function_count",
                    JsonValue::U64(original.functions.len() as u64),
                ),
                (
                    "modified_function_count",
                    JsonValue::U64(modified.functions.len() as u64),
                ),
                (
                    "added_functions",
                    JsonValue::U64(comparison.added_functions as u64),
                ),
                (
                    "removed_functions",
                    JsonValue::U64(comparison.removed_functions as u64),
                ),
                (
                    "changed_functions",
                    JsonValue::U64(comparison.changed_functions as u64),
                ),
                (
                    "unchanged_functions",
                    JsonValue::U64(comparison.unchanged_functions as u64),
                ),
                (
                    "changed_instruction_sites",
                    JsonValue::U64(comparison.changed_instruction_sites as u64),
                ),
                (
                    "cfg_changes",
                    JsonValue::U64(comparison.cfg_changes as u64),
                ),
                (
                    "analysis_incomplete",
                    JsonValue::Bool(comparison.analysis_incomplete),
                ),
                ("function_changes", JsonValue::array(changes)),
                ("truncated", JsonValue::Bool(truncated)),
                (
                    "original_diagnostics",
                    JsonValue::array(original.diagnostics.iter().cloned().map(JsonValue::string)),
                ),
                (
                    "modified_diagnostics",
                    JsonValue::array(modified.diagnostics.iter().cloned().map(JsonValue::string)),
                ),
            ])
            .to_json()
        );
    } else {
        println!("HexForge - Disassembly Comparison");
        println!("Original: {}", original_path.display());
        println!(
            "  {} | {} | {} functions",
            original.format,
            original.architecture.label(),
            original.functions.len()
        );
        println!("Modified: {}", modified_path.display());
        println!(
            "  {} | {} | {} functions",
            modified.format,
            modified.architecture.label(),
            modified.functions.len()
        );
        println!();
        println!(
            "Functions: {} added | {} removed | {} changed | {} unchanged",
            comparison.added_functions,
            comparison.removed_functions,
            comparison.changed_functions,
            comparison.unchanged_functions
        );
        println!(
            "Changed instruction sites: {} | CFG changes: {}",
            comparison.changed_instruction_sites, comparison.cfg_changes
        );
        if comparison.analysis_incomplete {
            println!("Warning: at least one analysis reached a configured resource limit.");
        }
        for change in displayed_changes {
            println!(
                "\n{}: {} ({} -> {})",
                change.status.label(),
                change.name,
                format_optional_address(change.original_address),
                format_optional_address(change.modified_address)
            );
            if change.status == FunctionChangeStatus::Modified {
                println!(
                    "  instruction changes: {} | CFG changed: {} | architecture changed: {}",
                    change.changed_instruction_count,
                    change.cfg_changed,
                    change.architecture_changed
                );
                if !change.changed_instruction_offsets.is_empty() {
                    let offsets = change
                        .changed_instruction_offsets
                        .iter()
                        .map(|offset| format!("+0x{offset:X}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    println!("  changed instruction offsets: {offsets}");
                }
                if change.instruction_offsets_truncated {
                    println!(
                        "  instruction offset sample limited to {} entries",
                        MAX_INSTRUCTION_OFFSETS_PER_FUNCTION
                    );
                }
            }
        }
        if truncated {
            println!(
                "\nDisplayed {} of {} changed functions (use --max-diffs to show more).",
                displayed_changes.len(),
                total_changes
            );
        }
        if total_changes == 0 {
            println!("\nNo function-level disassembly differences found.");
        }
    }

    if fail_on_diff && total_changes > 0 {
        return Err(Box::new(super::CommandExitError::new(
            format!("{total_changes} function-level disassembly changes found"),
            3,
        )));
    }
    if fail_on_diff && comparison.analysis_incomplete {
        return Err(Box::new(super::CommandExitError::new(
            "disassembly comparison is incomplete because at least one analysis reached a resource limit",
            4,
        )));
    }
    Ok(())
}

fn format_optional_address(address: Option<u64>) -> String {
    address.map_or_else(|| "—".to_string(), |value| format!("0x{value:X}"))
}

fn compare_disassembly_reports(
    original: &AnalysisReport,
    modified: &AnalysisReport,
) -> DisassemblyComparison {
    let pairs = pair_functions(&original.functions, &modified.functions);
    let mut comparison = DisassemblyComparison {
        analysis_incomplete: original.limits_reached || modified.limits_reached,
        ..DisassemblyComparison::default()
    };

    for pair in pairs {
        match (pair.original, pair.modified) {
            (Some(left), Some(right)) => {
                let (changed_offsets, changed_count) = changed_instruction_offsets(left, right);
                let cfg_changed = block_fingerprints(left) != block_fingerprints(right);
                let architecture_changed = left.architecture != right.architecture;
                if changed_count == 0 && !cfg_changed && !architecture_changed {
                    comparison.unchanged_functions += 1;
                    continue;
                }

                comparison.changed_functions += 1;
                comparison.changed_instruction_sites = comparison
                    .changed_instruction_sites
                    .saturating_add(changed_count);
                if cfg_changed {
                    comparison.cfg_changes += 1;
                }
                comparison.changes.push(DisassemblyFunctionChange {
                    name: if right.name.is_empty() {
                        left.name.clone()
                    } else {
                        right.name.clone()
                    },
                    status: FunctionChangeStatus::Modified,
                    original_address: Some(left.address),
                    modified_address: Some(right.address),
                    original_instruction_count: left.instruction_count(),
                    modified_instruction_count: right.instruction_count(),
                    changed_instruction_count: changed_count,
                    instruction_offsets_truncated: changed_offsets.len()
                        > MAX_INSTRUCTION_OFFSETS_PER_FUNCTION,
                    changed_instruction_offsets: changed_offsets
                        .into_iter()
                        .take(MAX_INSTRUCTION_OFFSETS_PER_FUNCTION)
                        .collect(),
                    cfg_changed,
                    architecture_changed,
                });
            }
            (Some(function), None) => {
                comparison.removed_functions += 1;
                comparison.changed_instruction_sites = comparison
                    .changed_instruction_sites
                    .saturating_add(function.instruction_count());
                comparison.changes.push(DisassemblyFunctionChange {
                    name: function.name.clone(),
                    status: FunctionChangeStatus::Removed,
                    original_address: Some(function.address),
                    modified_address: None,
                    original_instruction_count: function.instruction_count(),
                    modified_instruction_count: 0,
                    changed_instruction_count: function.instruction_count(),
                    changed_instruction_offsets: Vec::new(),
                    instruction_offsets_truncated: false,
                    cfg_changed: false,
                    architecture_changed: false,
                });
            }
            (None, Some(function)) => {
                comparison.added_functions += 1;
                comparison.changed_instruction_sites = comparison
                    .changed_instruction_sites
                    .saturating_add(function.instruction_count());
                comparison.changes.push(DisassemblyFunctionChange {
                    name: function.name.clone(),
                    status: FunctionChangeStatus::Added,
                    original_address: None,
                    modified_address: Some(function.address),
                    original_instruction_count: 0,
                    modified_instruction_count: function.instruction_count(),
                    changed_instruction_count: function.instruction_count(),
                    changed_instruction_offsets: Vec::new(),
                    instruction_offsets_truncated: false,
                    cfg_changed: false,
                    architecture_changed: false,
                });
            }
            (None, None) => {}
        }
    }

    comparison.changes.sort_by(|left, right| {
        left.original_address
            .or(left.modified_address)
            .cmp(&right.original_address.or(right.modified_address))
            .then_with(|| left.name.cmp(&right.name))
    });
    comparison
}

fn pair_functions<'a>(
    original: &'a [Function],
    modified: &'a [Function],
) -> Vec<FunctionPair<'a>> {
    let mut matched_modified = vec![false; modified.len()];
    let mut pairs = Vec::new();

    for function in original {
        let address_match = modified.iter().enumerate().find(|(index, candidate)| {
            !matched_modified[*index] && candidate.address == function.address
        });
        let name_match = if address_match.is_none() {
            stable_function_name(function).and_then(|name| {
                let original_count = original
                    .iter()
                    .filter(|candidate| stable_function_name(candidate) == Some(name))
                    .count();
                let candidates = modified
                    .iter()
                    .enumerate()
                    .filter(|(index, candidate)| {
                        !matched_modified[*index] && stable_function_name(candidate) == Some(name)
                    })
                    .collect::<Vec<_>>();
                (original_count == 1 && candidates.len() == 1).then(|| candidates[0])
            })
        } else {
            None
        };
        let matched = address_match.or(name_match);
        if let Some((index, candidate)) = matched {
            matched_modified[index] = true;
            pairs.push(FunctionPair {
                original: Some(function),
                modified: Some(candidate),
            });
        } else {
            pairs.push(FunctionPair {
                original: Some(function),
                modified: None,
            });
        }
    }

    for (index, function) in modified.iter().enumerate() {
        if !matched_modified[index] {
            pairs.push(FunctionPair {
                original: None,
                modified: Some(function),
            });
        }
    }
    pairs
}

fn stable_function_name(function: &Function) -> Option<&str> {
    let name = function.name.as_str();
    if name.is_empty()
        || name == "entry"
        || name.starts_with("entry_")
        || name.starts_with("sub_")
    {
        None
    } else {
        Some(name)
    }
}

fn instruction_fingerprints(function: &Function) -> BTreeMap<u64, InstructionFingerprint> {
    let addresses = function
        .blocks
        .iter()
        .flat_map(|block| block.instructions.iter().map(|instruction| instruction.address))
        .collect::<HashSet<_>>();
    let mut instructions = BTreeMap::new();
    for instruction in function
        .blocks
        .iter()
        .flat_map(|block| block.instructions.iter())
    {
        let Some(offset) = instruction.address.checked_sub(function.address) else {
            continue;
        };
        let target = instruction.target.map(|target| {
            if let Some(offset) = addresses
                .contains(&target)
                .then(|| target.checked_sub(function.address))
                .flatten()
            {
                TargetFingerprint::Internal(offset)
            } else {
                TargetFingerprint::External(target)
            }
        });
        instructions.insert(
            offset,
            InstructionFingerprint {
                size: instruction.size,
                bytes: instruction.bytes.clone(),
                mnemonic: instruction.mnemonic.clone(),
                operands: instruction.operands.clone(),
                flow: instruction.flow,
                target,
            },
        );
    }
    instructions
}

fn changed_instruction_offsets(
    original: &Function,
    modified: &Function,
) -> (Vec<u64>, usize) {
    let left = instruction_fingerprints(original);
    let right = instruction_fingerprints(modified);
    let offsets = left
        .keys()
        .chain(right.keys())
        .copied()
        .collect::<BTreeSet<_>>();
    let mut changed = Vec::new();
    for offset in offsets {
        if left.get(&offset) != right.get(&offset) {
            changed.push(offset);
        }
    }
    let count = changed.len();
    (changed, count)
}

fn block_fingerprints(function: &Function) -> Vec<BlockFingerprint> {
    let mut blocks = function
        .blocks
        .iter()
        .filter_map(|block| {
            let start = block.start.checked_sub(function.address)?;
            let end = block.end.checked_sub(function.address)?;
            let successors = block
                .successors
                .iter()
                .map(|successor| {
                    successor
                        .checked_sub(function.address)
                        .map(TargetFingerprint::Internal)
                        .unwrap_or(TargetFingerprint::External(*successor))
                })
                .collect::<Vec<_>>();
            Some(BlockFingerprint {
                start,
                end,
                successors,
            })
        })
        .collect::<Vec<_>>();
    blocks.sort_by_key(|block| block.start);
    blocks
}

const CHUNK_SIZE: usize = 64 * 1024;

fn format_byte(value: Option<u8>) -> String {
    value.map_or_else(|| "null/EOF".to_string(), |byte| format!("0x{byte:02X}"))
}


#[cfg(test)]
mod tests {
    use super::compare_disassembly_reports;
    use crate::disasm::model::{
        AnalysisReport, BasicBlock, DisasmArchitecture, Endianness, FlowKind, Function,
        Instruction,
    };

    fn function(address: u64, name: &str, immediate: u8) -> Function {
        let instructions = vec![
            Instruction {
                file_offset: 0,
                address,
                size: 5,
                instruction_id: 1,
                bytes: vec![0xB8, immediate, 0, 0, 0],
                mnemonic: "mov".to_string(),
                operands: format!("eax, 0x{immediate:X}"),
                operand_details: Vec::new(),
                registers_read: Vec::new(),
                registers_written: vec!["eax".to_string()],
                groups: Vec::new(),
                annotations: Vec::new(),
                flow: FlowKind::Normal,
                target: None,
            },
            Instruction {
                file_offset: 5,
                address: address + 5,
                size: 1,
                instruction_id: 2,
                bytes: vec![0xC3],
                mnemonic: "ret".to_string(),
                operands: String::new(),
                operand_details: Vec::new(),
                registers_read: Vec::new(),
                registers_written: Vec::new(),
                groups: vec!["ret".to_string()],
                annotations: Vec::new(),
                flow: FlowKind::Return,
                target: None,
            },
        ];
        Function {
            address,
            name: name.to_string(),
            source: "symbol".to_string(),
            architecture: DisasmArchitecture::X86_64,
            declared_size: Some(6),
            blocks: vec![BasicBlock {
                start: address,
                end: address + 6,
                instructions,
                successors: Vec::new(),
            }],
        }
    }

    fn report(functions: Vec<Function>) -> AnalysisReport {
        AnalysisReport {
            path: "fixture".to_string(),
            format: "ELF".to_string(),
            architecture: DisasmArchitecture::X86_64,
            endianness: Endianness::Little,
            entrypoint: None,
            functions,
            cross_references: Vec::new(),
            diagnostics: Vec::new(),
            limits_reached: false,
        }
    }

    #[test]
    fn compares_functions_by_unique_symbol_name_and_reports_added_removed_and_changed() {
        let original = report(vec![
            function(0x1000, "process", 1),
            function(0x2000, "removed", 7),
        ]);
        let modified = report(vec![
            function(0x3000, "process", 2),
            function(0x4000, "added", 9),
        ]);

        let comparison = compare_disassembly_reports(&original, &modified);
        assert_eq!(comparison.added_functions, 1);
        assert_eq!(comparison.removed_functions, 1);
        assert_eq!(comparison.changed_functions, 1);
        assert_eq!(comparison.unchanged_functions, 0);
        assert_eq!(comparison.changed_instruction_sites, 3);

        let process = comparison
            .changes
            .iter()
            .find(|change| change.name == "process")
            .unwrap();
        assert_eq!(process.original_address, Some(0x1000));
        assert_eq!(process.modified_address, Some(0x3000));
        assert_eq!(process.changed_instruction_offsets, vec![0]);
        assert!(!process.cfg_changed);
        assert!(!process.architecture_changed);
    }

    #[test]
    fn marks_limited_reports_as_incomplete() {
        let mut original = report(vec![function(0x1000, "process", 1)]);
        let modified = report(vec![function(0x1000, "process", 1)]);
        original.limits_reached = true;

        let comparison = compare_disassembly_reports(&original, &modified);
        assert!(comparison.analysis_incomplete);
        assert_eq!(comparison.unchanged_functions, 1);
    }

    #[test]
    fn reports_unchanged_function_when_only_its_image_address_changes() {
        let original = report(vec![function(0x1000, "process", 1)]);
        let modified = report(vec![function(0x9000, "process", 1)]);

        let comparison = compare_disassembly_reports(&original, &modified);
        assert_eq!(comparison.changed_functions, 0);
        assert_eq!(comparison.unchanged_functions, 1);
        assert!(comparison.changes.is_empty());
    }
}

