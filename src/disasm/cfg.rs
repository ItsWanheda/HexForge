use super::engine::{DecodedInstruction, Decoder, DisassemblyBackend};
use super::model::{
    AnalysisLimits, AnalysisReport, BasicBlock, CodeRegion, CrossReference, DataSymbol,
    DisasmArchitecture, ExecutableImage, FlowKind, Function, FunctionSymbol, XrefKind,
};
use crate::formats::model::Endianness;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

#[derive(Clone, Debug)]
struct FunctionSeed {
    address: u64,
    name: String,
    source: String,
    declared_size: Option<u64>,
    architecture: Option<super::model::DisasmArchitecture>,
}

#[derive(Default)]
struct FunctionBuild {
    instructions: BTreeMap<u64, super::model::Instruction>,
    cross_references: Vec<CrossReference>,
    call_seeds: Vec<FunctionSeed>,
    diagnostics: Vec<String>,
    invalid_decode: bool,
    limits_reached: bool,
}

fn find_data_symbol_at<'a>(
    data_symbols: &'a [DataSymbol],
    target: u64,
) -> Option<&'a DataSymbol> {
    data_symbols.iter().find(|symbol| {
        if symbol.address == target {
            return true;
        }
        symbol.name.starts_with("string:")
            && symbol.size.is_some_and(|size| {
                symbol
                    .address
                    .checked_add(size)
                    .is_some_and(|end| target >= symbol.address && target < end)
            })
    })
}

fn find_import_symbol_at<'a>(
    data_symbols: &'a [DataSymbol],
    target: u64,
) -> Option<&'a DataSymbol> {
    data_symbols.iter().find(|symbol| {
        symbol.address == target
            && !symbol.name.starts_with("string:")
            && symbol.name.contains('!')
    })
}

pub fn analyze_image(
    image: ExecutableImage,
    user_entries: &[u64],
    limits: AnalysisLimits,
) -> Result<AnalysisReport, String> {
    analyze_image_ref(&image, user_entries, limits)
}

/// Borrowed-image variant used by library clients to avoid cloning executable regions.
pub fn analyze_image_ref(
    image: &ExecutableImage,
    user_entries: &[u64],
    limits: AnalysisLimits,
) -> Result<AnalysisReport, String> {
    let mut seeds = VecDeque::new();
    if let Some(entrypoint) = image.entrypoint {
        seeds.push_back(FunctionSeed {
            address: entrypoint,
            name: "entry".to_string(),
            source: "entry-point".to_string(),
            declared_size: None,
            architecture: image.entrypoint_architecture.or(Some(image.architecture)),
        });
    }
    for symbol in &image.symbols {
        seeds.push_back(seed_from_symbol(symbol, "symbol", image.architecture));
    }
    for address in user_entries {
        seeds.push_back(FunctionSeed {
            address: *address,
            name: format!("entry_{address:X}"),
            source: "user-entry".to_string(),
            declared_size: None,
            architecture: Some(image.architecture),
        });
    }

    let mut known_function_starts = seeds
        .iter()
        .map(|seed| seed.address)
        .collect::<HashSet<_>>();
    let mut seen_seeds = HashSet::new();
    let mut functions = Vec::new();
    let mut cross_references = BTreeSet::new();
    let mut diagnostics = image.warnings.clone();
    let mut instruction_total = 0_usize;
    let mut block_total = 0_usize;
    let mut limits_reached = false;
    let mut heuristics_added = false;

    loop {
        let seed = match seeds.pop_front() {
            Some(seed) => seed,
            None if !heuristics_added => {
                heuristics_added = true;
                let covered = functions
                    .iter()
                    .flat_map(|function: &Function| {
                        function.blocks.iter().flat_map(|block| {
                            block.instructions.iter().map(|instruction| {
                                (
                                    instruction.address,
                                    instruction.next_address().unwrap_or(instruction.address),
                                )
                            })
                        })
                    })
                    .collect::<Vec<_>>();
                let candidates = discover_prologue_seeds(
                    image,
                    &known_function_starts,
                    &covered,
                    limits
                        .max_functions
                        .saturating_sub(functions.len())
                        .min(128),
                );
                if !candidates.is_empty() {
                    diagnostics.push(format!(
                        "{} additional function candidates passed architecture-specific entry-pattern and bounded instruction-sequence validation; each remains heuristic and carries low confidence",
                        candidates.len()
                    ));
                }
                for candidate in candidates {
                    known_function_starts.insert(candidate.address);
                    seeds.push_back(candidate);
                }
                if seeds.is_empty() {
                    break;
                }
                continue;
            }
            None => break,
        };
        if functions.len() >= limits.max_functions {
            diagnostics.push(format!("function limit reached: {}", limits.max_functions));
            limits_reached = true;
            break;
        }
        if !seen_seeds.insert(seed.address) {
            continue;
        }
        if find_region(&image.regions, seed.address).is_none() {
            diagnostics.push(format!(
                "function seed '{}' at 0x{:X} is outside selected executable regions",
                seed.name, seed.address
            ));
            continue;
        }
        if instruction_total >= limits.max_instructions {
            diagnostics.push(format!(
                "instruction limit reached: {}",
                limits.max_instructions
            ));
            limits_reached = true;
            break;
        }

        let remaining_instructions = limits.max_instructions - instruction_total;
        let function_architecture = seed.architecture.unwrap_or(image.architecture);
        let decoder = Decoder::new(function_architecture, image.endianness)
            .map_err(|error| error.to_string())?;
        let alternate_architecture = match function_architecture {
            DisasmArchitecture::Arm => Some(DisasmArchitecture::Thumb),
            DisasmArchitecture::Thumb => Some(DisasmArchitecture::Arm),
            _ => None,
        };
        let alternate_decoder = alternate_architecture
            .map(|architecture| Decoder::new(architecture, image.endianness))
            .transpose()
            .map_err(|error| error.to_string())?;
        let context = FunctionBuildContext {
            decoder: &decoder,
            alternate_decoder: alternate_decoder
                .as_ref()
                .map(|decoder| decoder as &dyn DisassemblyBackend),
            alternate_architecture,
            regions: &image.regions,
            symbols: &image.symbols,
            data_symbols: &image.data_symbols,
            known_function_starts: &known_function_starts,
            image_architecture: image.architecture,
            endianness: image.endianness,
        };
        let build = build_function(&context, &seed, remaining_instructions);
        instruction_total = instruction_total.saturating_add(build.instructions.len());
        diagnostics.extend(build.diagnostics);
        limits_reached |= build.limits_reached;

        for xref in build.cross_references {
            cross_references.insert(xref);
        }
        for call_seed in build.call_seeds {
            known_function_starts.insert(call_seed.address);
            if !seen_seeds.contains(&call_seed.address) {
                seeds.push_back(call_seed);
            }
        }

        let mut blocks = form_basic_blocks(&build.instructions, function_architecture);
        if block_total.saturating_add(blocks.len()) > limits.max_blocks {
            let remaining = limits.max_blocks.saturating_sub(block_total);
            blocks.truncate(remaining);
            diagnostics.push(format!("basic-block limit reached: {}", limits.max_blocks));
            limits_reached = true;
        }
        block_total = block_total.saturating_add(blocks.len());

        if blocks.is_empty() {
            if build.invalid_decode {
                diagnostics.push(format!(
                    "function '{}' at 0x{:X} contains no decodable instructions",
                    seed.name, seed.address
                ));
            }
        } else {
            functions.push(Function {
                address: seed.address,
                name: seed.name,
                source: seed.source,
                architecture: function_architecture,
                declared_size: seed.declared_size,
                blocks,
            });
        }
        if limits_reached {
            break;
        }
    }

    if functions.is_empty() {
        diagnostics.push(
            "no reachable instructions were decoded from available function seeds".to_string(),
        );
    }
    let mut xrefs = cross_references.into_iter().collect::<Vec<_>>();
    xrefs.sort_by_key(|xref| (xref.to, xref.from, xref.kind));
    functions.sort_by_key(|function| function.address);

    Ok(AnalysisReport {
        path: image.path.clone(),
        format: image.format.clone(),
        architecture: image.architecture,
        endianness: image.endianness,
        entrypoint: image.entrypoint,
        functions,
        cross_references: xrefs,
        diagnostics,
        limits_reached,
    })
}

fn seed_from_symbol(
    symbol: &FunctionSymbol,
    source: &str,
    image_architecture: DisasmArchitecture,
) -> FunctionSeed {
    FunctionSeed {
        address: symbol.address,
        name: symbol.name.clone(),
        source: source.to_string(),
        declared_size: symbol.size,
        architecture: symbol.architecture.or(Some(image_architecture)),
    }
}

const MAX_PROLOGUE_SCAN_BYTES: usize = 64 * 1024 * 1024;

fn discover_prologue_seeds(
    image: &ExecutableImage,
    known_function_starts: &HashSet<u64>,
    covered_ranges: &[(u64, u64)],
    max_seeds: usize,
) -> Vec<FunctionSeed> {
    if max_seeds == 0 {
        return Vec::new();
    }
    let architectures: Vec<DisasmArchitecture> = if image.architecture == DisasmArchitecture::Arm {
        vec![DisasmArchitecture::Arm, DisasmArchitecture::Thumb]
    } else {
        vec![image.entrypoint_architecture.unwrap_or(image.architecture)]
    };
    let mut seeds = Vec::new();
    let mut candidates = BTreeMap::new();
    let mut remaining_scan_bytes = MAX_PROLOGUE_SCAN_BYTES;

    'regions: for region in &image.regions {
        let scan_length = region.bytes.len().min(remaining_scan_bytes);
        if scan_length == 0 {
            break;
        }
        remaining_scan_bytes = remaining_scan_bytes.saturating_sub(scan_length);
        let bytes = &region.bytes[..scan_length];

        for architecture in &architectures {
            let alignment = match architecture {
                DisasmArchitecture::X86_16
                | DisasmArchitecture::X86_32
                | DisasmArchitecture::X86_64 => 1,
                DisasmArchitecture::Thumb => 2,
                _ => 4,
            };
            let Ok(decoder) = Decoder::new(*architecture, image.endianness) else {
                continue;
            };
            let mut offset = 0_usize;
            while offset < bytes.len() {
                if candidates.len() >= max_seeds.saturating_mul(8).max(64) {
                    break 'regions;
                }
                let candidate_bytes = &bytes[offset..];
                if !looks_like_prologue(*architecture, candidate_bytes, image.endianness) {
                    offset = offset.saturating_add(alignment);
                    continue;
                }
                let Some(address) = region.virtual_address.checked_add(offset as u64) else {
                    offset = offset.saturating_add(alignment);
                    continue;
                };
                if known_function_starts.contains(&address)
                    || covered_ranges
                        .iter()
                        .any(|(start, end)| address >= *start && address < *end)
                {
                    offset = offset.saturating_add(alignment);
                    continue;
                }

                let mut valid_sequence = true;
                let mut normal_instructions = 0_usize;
                let mut scan_address = address;
                let mut scan_offset = offset;
                let mut terminated_by_return = false;
                for _ in 0..3 {
                    let Some(scan_bytes) = bytes.get(scan_offset..) else {
                        valid_sequence = false;
                        break;
                    };
                    let decoded = decoder.decode_one(
                        scan_bytes,
                        region.file_offset.saturating_add(scan_offset as u64),
                        scan_address,
                    );
                    let Some(decoded) = decoded.ok().flatten() else {
                        valid_sequence = false;
                        break;
                    };
                    if scan_address != address
                        && (known_function_starts.contains(&scan_address)
                            || covered_ranges
                                .iter()
                                .any(|(start, end)| scan_address >= *start && scan_address < *end))
                    {
                        valid_sequence = false;
                        break;
                    }
                    if decoded.instruction.flow != FlowKind::Normal {
                        terminated_by_return = decoded.instruction.flow == FlowKind::Return;
                        valid_sequence = terminated_by_return && normal_instructions >= 2;
                        break;
                    }
                    normal_instructions += 1;
                    let Some(next_address) = decoded.instruction.next_address() else {
                        valid_sequence = false;
                        break;
                    };
                    let Ok(next_offset) =
                        usize::try_from(next_address.saturating_sub(region.virtual_address))
                    else {
                        valid_sequence = false;
                        break;
                    };
                    if next_offset <= scan_offset || next_address <= scan_address {
                        valid_sequence = false;
                        break;
                    }
                    if known_function_starts.contains(&next_address)
                        || covered_ranges
                            .iter()
                            .any(|(start, end)| next_address >= *start && next_address < *end)
                    {
                        valid_sequence = false;
                        break;
                    }
                    scan_address = next_address;
                    scan_offset = next_offset;
                }
                if valid_sequence
                    && (normal_instructions >= 3
                        || terminated_by_return && normal_instructions >= 2)
                {
                    candidates.entry(address).or_insert(*architecture);
                }
                offset = offset.saturating_add(alignment);
            }
        }
        if remaining_scan_bytes == 0 {
            break;
        }
    }

    for (address, architecture) in candidates.into_iter().take(max_seeds) {
        seeds.push(FunctionSeed {
            address,
            name: format!("sub_{address:X}"),
            source: "prologue-heuristic".to_string(),
            declared_size: None,
            architecture: Some(architecture),
        });
    }
    seeds
}

fn looks_like_prologue(
    architecture: DisasmArchitecture,
    bytes: &[u8],
    endianness: Endianness,
) -> bool {
    match architecture {
        DisasmArchitecture::X86_16 | DisasmArchitecture::X86_32 => {
            bytes.starts_with(&[0x55, 0x89, 0xE5])
                || bytes.starts_with(&[0x55, 0x8B, 0xEC])
                || bytes.starts_with(&[0xF3, 0x0F, 0x1E, 0xFB, 0x55])
        }
        DisasmArchitecture::X86_64 => {
            bytes.starts_with(&[0x55, 0x48, 0x89, 0xE5])
                || bytes.starts_with(&[0x55, 0x48, 0x8B, 0xEC])
                || bytes.starts_with(&[0xF3, 0x0F, 0x1E, 0xFA, 0x55])
        }
        DisasmArchitecture::Arm => {
            read_word(bytes, endianness).is_some_and(|word| word & 0xFFFF_0000 == 0xE92D_0000)
        }
        DisasmArchitecture::Thumb => {
            read_halfword(bytes, endianness).is_some_and(|halfword| halfword & 0xFE00 == 0xB400)
        }
        DisasmArchitecture::Aarch64 => {
            read_word(bytes, endianness).is_some_and(|word| word & 0xFFC0_7FFF == 0xA980_7BFD)
        }
        DisasmArchitecture::Mips32
        | DisasmArchitecture::Mips64
        | DisasmArchitecture::Mips32R6
        | DisasmArchitecture::Mips64R6 => {
            read_word(bytes, endianness).is_some_and(|word| word & 0xFFFF_0000 == 0x27BD_0000)
        }
        DisasmArchitecture::PowerPc32 | DisasmArchitecture::PowerPc64 => {
            read_word(bytes, endianness).is_some_and(|word| word & 0xFFFF_0000 == 0x9421_0000)
        }
        DisasmArchitecture::RiscV32 | DisasmArchitecture::RiscV64 => read_word(bytes, endianness)
            .is_some_and(|word| word & 0x000F_FFFF == 0x0001_0113 && word & 0x8000_0000 != 0),
    }
}

fn read_word(bytes: &[u8], endianness: Endianness) -> Option<u32> {
    let value: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    Some(match endianness {
        Endianness::Little => u32::from_le_bytes(value),
        Endianness::Big => u32::from_be_bytes(value),
    })
}

fn read_halfword(bytes: &[u8], endianness: Endianness) -> Option<u16> {
    let value: [u8; 2] = bytes.get(..2)?.try_into().ok()?;
    Some(match endianness {
        Endianness::Little => u16::from_le_bytes(value),
        Endianness::Big => u16::from_be_bytes(value),
    })
}

fn has_mips_independent_entry_to_slot(
    instructions: &BTreeMap<u64, super::model::Instruction>,
    slot_address: u64,
    architecture: DisasmArchitecture,
) -> bool {
    instructions.values().any(|predecessor| {
        if predecessor.address == slot_address {
            return false;
        }

        let next = predecessor.next_address();
        let has_sequential_entry = next == Some(slot_address)
            && !has_mips_delay_slot(architecture, predecessor)
            && matches!(
                predecessor.flow,
                FlowKind::Normal | FlowKind::Call | FlowKind::ConditionalJump
            );
        if has_sequential_entry {
            return true;
        }

        if !matches!(
            predecessor.flow,
            FlowKind::Call | FlowKind::Jump | FlowKind::ConditionalJump
        ) || predecessor.target != Some(slot_address)
        {
            return false;
        }

        // A transfer can independently reach the shared slot only after its
        // own delay slot has completed normally. A CTI/trap in that slot makes
        // the predecessor path invalid or architecturally unpredictable.
        !has_mips_delay_slot(architecture, predecessor)
            || next
                .and_then(|address| instructions.get(&address))
                .is_some_and(|delay_slot| delay_slot.flow == FlowKind::Normal)
    })
}

fn mips_delay_slot_successors(
    instructions: &BTreeMap<u64, super::model::Instruction>,
    architecture: DisasmArchitecture,
) -> HashMap<u64, Vec<u64>> {
    let mut successors_by_slot = HashMap::<u64, Vec<u64>>::new();
    if !architecture.is_mips() {
        return successors_by_slot;
    }

    for instruction in instructions.values() {
        if !has_mips_delayed_branch(architecture, instruction) {
            continue;
        }
        let Some(slot_address) = instruction.next_address() else {
            continue;
        };
        let Some(slot) = instructions.get(&slot_address) else {
            continue;
        };
        if slot.flow != FlowKind::Normal {
            continue;
        }

        let mut successors = Vec::with_capacity(2);
        match instruction.flow {
            FlowKind::ConditionalJump => {
                successors.extend(instruction.target);
                if !is_mips_branch_likely(instruction) {
                    successors.extend(slot.next_address());
                }
            }
            FlowKind::Jump => successors.extend(instruction.target),
            FlowKind::Return => {}
            _ => continue,
        }
        successors.sort_unstable();
        successors.dedup();
        let existing = successors_by_slot.entry(slot_address).or_default();
        existing.extend(successors);
        existing.sort_unstable();
        existing.dedup();
    }

    let shared_slots = successors_by_slot.keys().copied().collect::<Vec<_>>();
    for slot_address in shared_slots {
        let has_independent_predecessor =
            has_mips_independent_entry_to_slot(instructions, slot_address, architecture);
        if has_independent_predecessor {
            if let Some(fallthrough) = instructions
                .get(&slot_address)
                .and_then(super::model::Instruction::next_address)
            {
                let successors = successors_by_slot.entry(slot_address).or_default();
                successors.push(fallthrough);
                successors.sort_unstable();
                successors.dedup();
            }
        }
    }

    successors_by_slot
}

pub(super) fn propagate_register_constants(
    instructions: &BTreeMap<u64, super::model::Instruction>,
    entry: u64,
    architecture: DisasmArchitecture,
) -> (HashMap<u64, HashMap<String, u64>>, bool) {
    let mut incoming = HashMap::<u64, HashMap<String, u64>>::new();
    if !instructions.contains_key(&entry) {
        return (incoming, false);
    }

    let delay_slot_successors = mips_delay_slot_successors(instructions, architecture);
    let mut worklist = VecDeque::from([entry]);
    let mut queued = HashSet::from([entry]);
    incoming.insert(entry, HashMap::new());
    let step_limit = instructions.len().saturating_mul(16).max(64);
    let mut steps = 0_usize;

    while let Some(address) = worklist.pop_front() {
        queued.remove(&address);
        steps = steps.saturating_add(1);
        if steps > step_limit {
            return (incoming, true);
        }
        let Some(instruction) = instructions.get(&address) else {
            continue;
        };
        let Some(input_state) = incoming.get(&address) else {
            continue;
        };
        let mut output_state = input_state.clone();
        update_register_constants(instruction, architecture, &mut output_state);
        if instruction.flow == FlowKind::Call {
            // The current analysis does not model every ABI's caller-saved set.
            // Drop all constants rather than preserve a possibly clobbered value.
            output_state.clear();
        }

        let next = instruction.next_address();
        let mut successors = Vec::with_capacity(2);
        if has_mips_delayed_branch(architecture, instruction) {
            successors.extend(next);
            if is_mips_branch_likely(instruction) {
                if let Some(after_slot) = next
                    .and_then(|slot_address| instructions.get(&slot_address))
                    .and_then(super::model::Instruction::next_address)
                {
                    successors.push(after_slot);
                }
            }
        } else if instruction.flow == FlowKind::Normal {
            if let Some(delayed) = delay_slot_successors.get(&address) {
                successors.extend(delayed.iter().copied());
            } else {
                successors.extend(next);
            }
        } else {
            match instruction.flow {
                FlowKind::Call => successors.extend(next),
                FlowKind::ConditionalJump if is_mips_r6_conditional_link(instruction) => {
                    successors.extend(next);
                }
                FlowKind::ConditionalJump => {
                    successors.extend(instruction.target);
                    successors.extend(next);
                }
                FlowKind::Jump => successors.extend(instruction.target),
                FlowKind::Return | FlowKind::Trap | FlowKind::Invalid => {}
                FlowKind::Normal => unreachable!("normal instructions handled above"),
            }
        }

        for successor in successors {
            if !instructions.contains_key(&successor) || successor < entry {
                continue;
            }
            let changed = match incoming.get_mut(&successor) {
                Some(existing) => {
                    let before = existing.len();
                    existing.retain(|register, value| {
                        output_state
                            .get(register)
                            .is_some_and(|other| other == value)
                    });
                    existing.len() != before
                }
                None => {
                    incoming.insert(successor, output_state.clone());
                    true
                }
            };
            if changed && queued.insert(successor) {
                worklist.push_back(successor);
            }
        }
    }

    (incoming, false)
}

fn resolve_indirect_register_target_from_constants(
    instruction: &super::model::Instruction,
    constants: &HashMap<String, u64>,
    architecture: DisasmArchitecture,
) -> Option<u64> {
    let mnemonic = instruction.mnemonic.to_ascii_lowercase();
    if matches!(
        architecture,
        DisasmArchitecture::Arm | DisasmArchitecture::Thumb
    ) {
        let operands = instruction
            .operands
            .split(',')
            .map(str::trim)
            .collect::<Vec<_>>();
        let destination = operands
            .first()
            .and_then(|value| normalize_register_operand(value));
        if destination
            .as_deref()
            .is_some_and(|register| matches!(register, "pc" | "r15"))
        {
            let source = operands
                .get(1)
                .and_then(|value| normalize_register_operand(value));
            if matches!(mnemonic.as_str(), "mov" | "movs") {
                return source.and_then(|register| constants.get(&register).copied());
            }
            if matches!(mnemonic.as_str(), "add" | "adds" | "sub" | "subs") {
                let base = source
                    .as_ref()
                    .and_then(|register| constants.get(register))?;
                let immediate = operands
                    .last()
                    .and_then(|value| parse_signed_immediate_cfg(value))?;
                return if matches!(mnemonic.as_str(), "sub" | "subs") {
                    immediate
                        .checked_neg()
                        .and_then(|delta| add_signed_cfg(*base, delta))
                } else {
                    add_signed_cfg(*base, immediate)
                };
            }
            // A PC load or unsupported write is not resolved merely because
            // an earlier instruction happened to leave a PC constant behind.
            return None;
        }
    }

    if architecture.is_mips_r6() && matches!(mnemonic.as_str(), "jic" | "jialc") {
        let operands = instruction
            .operands
            .split(',')
            .map(str::trim)
            .collect::<Vec<_>>();
        let register = normalize_register_operand(operands.first()?)?;
        let base = *constants.get(&register)?;
        let displacement = parse_signed_immediate_cfg(operands.get(1)?)?;
        return add_signed_cfg(base, displacement)
            .map(|target| normalize_pointer_value(target, architecture));
    }

    let target_register = if matches!(
        architecture,
        DisasmArchitecture::PowerPc32 | DisasmArchitecture::PowerPc64
    ) && matches!(mnemonic.as_str(), "bctr" | "bctrl" | "bct" | "bctar")
    {
        "ctr".to_string()
    } else if matches!(
        architecture,
        DisasmArchitecture::RiscV32 | DisasmArchitecture::RiscV64
    ) && mnemonic == "jalr"
    {
        let operands = instruction
            .operands
            .split(',')
            .map(str::trim)
            .collect::<Vec<_>>();
        let base_operand = operands.get(1).or_else(|| operands.first()).copied()?;
        let base_register = base_operand
            .rsplit_once('(')
            .map(|(_, register)| register.trim_end_matches(')'))
            .unwrap_or(base_operand);
        normalize_register_operand(base_register)?
    } else {
        normalize_register_operand(instruction.operands.split(',').next_back()?)?
    };
    constants
        .get(&target_register)
        .copied()
        .map(|target| normalize_pointer_value(target, architecture))
}

fn resolve_indirect_memory_data_reference_from_constants(
    instruction: &super::model::Instruction,
    constants: &HashMap<String, u64>,
    architecture: DisasmArchitecture,
) -> Option<u64> {
    if !matches!(
        architecture,
        DisasmArchitecture::Mips32
            | DisasmArchitecture::Mips64
            | DisasmArchitecture::Mips32R6
            | DisasmArchitecture::Mips64R6
            | DisasmArchitecture::PowerPc32
            | DisasmArchitecture::PowerPc64
    ) {
        return None;
    }

    let mnemonic = instruction.mnemonic.to_ascii_lowercase();
    let operands = instruction
        .operands
        .split(',')
        .map(str::trim)
        .collect::<Vec<_>>();
    let memory_operand = operands.last().copied()?;

    if let Some(memory) = memory_operand.strip_suffix(')') {
        let (displacement, base) = memory.rsplit_once('(')?;
        let displacement = parse_signed_immediate_cfg(displacement.trim())?;
        let base = normalize_register_operand(base)?;
        let base_value = if is_zero_base_register(&base, architecture) {
            0
        } else {
            *constants.get(&base)?
        };
        return add_signed_cfg(base_value, displacement)
            .map(|target| normalize_pointer_value(target, architecture));
    }

    if matches!(
        architecture,
        DisasmArchitecture::PowerPc32 | DisasmArchitecture::PowerPc64
    ) && mnemonic.ends_with('x')
        && operands.len() >= 3
    {
        let base = normalize_register_operand(operands[1])?;
        let index = normalize_register_operand(operands[2])?;
        let base_value = if is_zero_base_register(&base, architecture) {
            0
        } else {
            *constants.get(&base)?
        };
        let index_value = if is_zero_base_register(&index, architecture) {
            0
        } else {
            *constants.get(&index)?
        };
        return base_value
            .checked_add(index_value)
            .map(|target| normalize_pointer_value(target, architecture));
    }

    None
}

fn straight_line_register_constants_before(
    instruction: &super::model::Instruction,
    previous: &BTreeMap<u64, super::model::Instruction>,
    architecture: DisasmArchitecture,
) -> HashMap<String, u64> {
    let mut contiguous = Vec::new();
    let mut expected_address = instruction.address;
    for (_, prior) in previous.range(..instruction.address).rev().take(32) {
        if prior.next_address() != Some(expected_address) || prior.flow != FlowKind::Normal {
            break;
        }
        contiguous.push(prior);
        expected_address = prior.address;
    }
    contiguous.reverse();

    let mut constants = HashMap::new();
    for prior in contiguous {
        update_register_constants(prior, architecture, &mut constants);
    }
    constants
}

fn resolve_indirect_register_target(
    instruction: &super::model::Instruction,
    previous: &BTreeMap<u64, super::model::Instruction>,
    architecture: DisasmArchitecture,
) -> Option<u64> {
    let constants = straight_line_register_constants_before(instruction, previous, architecture);
    resolve_indirect_register_target_from_constants(instruction, &constants, architecture)
}

fn resolve_indirect_memory_data_reference(
    instruction: &super::model::Instruction,
    previous: &BTreeMap<u64, super::model::Instruction>,
    architecture: DisasmArchitecture,
) -> Option<u64> {
    let constants = straight_line_register_constants_before(instruction, previous, architecture);
    resolve_indirect_memory_data_reference_from_constants(instruction, &constants, architecture)
}

fn is_zero_base_register(register: &str, architecture: DisasmArchitecture) -> bool {
    if architecture.is_mips() {
        matches!(register, "zero" | "0" | "r0")
    } else if matches!(
        architecture,
        DisasmArchitecture::PowerPc32 | DisasmArchitecture::PowerPc64
    ) {
        matches!(register, "0" | "r0")
    } else {
        false
    }
}

fn is_numeric_operand_token(value: &str) -> bool {
    let value = value
        .strip_prefix('-')
        .or_else(|| value.strip_prefix('+'))
        .unwrap_or(value);
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        !hex.is_empty() && hex.chars().all(|character| character.is_ascii_hexdigit())
    } else {
        !value.is_empty() && value.chars().all(|character| character.is_ascii_digit())
    }
}

fn normalize_register_operand(value: &str) -> Option<String> {
    let token = value.trim().trim_start_matches('*').trim_start_matches('%');
    let token = token.strip_prefix(char::from(36)).unwrap_or(token);
    let token = token
        .trim_matches(|character: char| matches!(character, '[' | ']' | '(' | ')' | '{' | '}'));
    if token.is_empty()
        || token.chars().any(char::is_whitespace)
        || is_numeric_operand_token(token)
        || !token
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
    {
        return None;
    }
    Some(token.to_ascii_lowercase())
}

fn update_register_constants(
    instruction: &super::model::Instruction,
    architecture: DisasmArchitecture,
    constants: &mut HashMap<String, u64>,
) {
    let previous_constants = constants.clone();
    for register in &instruction.registers_written {
        if let Some(register) = normalize_register_operand(register) {
            constants.remove(&register);
        }
    }
    if architecture.is_mips_r6() && is_mips_r6_conditional_link_mnemonic(&instruction.mnemonic) {
        if let Some(return_address) = instruction.next_address() {
            constants.insert("ra".to_string(), return_address);
        }
        return;
    }
    let operands = instruction
        .operands
        .split(',')
        .map(str::trim)
        .collect::<Vec<_>>();
    let Some(destination) = operands
        .first()
        .and_then(|value| normalize_register_operand(value))
    else {
        return;
    };
    let mnemonic = instruction.mnemonic.to_ascii_lowercase();
    let source_register = operands
        .get(1)
        .and_then(|value| normalize_register_operand(value));
    let source_constant = source_register
        .as_ref()
        .and_then(|source| previous_constants.get(source).copied());
    let immediate = operands
        .last()
        .and_then(|value| parse_signed_immediate_cfg(value));

    let value = match architecture {
        DisasmArchitecture::X86_16 | DisasmArchitecture::X86_32 | DisasmArchitecture::X86_64 => {
            match mnemonic.as_str() {
                "mov" | "movabs" => immediate
                    .and_then(|number| u64::try_from(number).ok())
                    .or(source_constant),
                _ => None,
            }
        }
        DisasmArchitecture::Mips32
        | DisasmArchitecture::Mips64
        | DisasmArchitecture::Mips32R6
        | DisasmArchitecture::Mips64R6 => match mnemonic.as_str() {
            "lui" => immediate.map(|number| {
                let value = ((number as u16 as u32) << 16) as u64;
                if architecture.is_mips_64() {
                    (value as u32 as i32 as i64) as u64
                } else {
                    value
                }
            }),
            "ori" => source_constant
                .zip(immediate)
                .and_then(|(base, number)| u64::try_from(number).ok().map(|number| base | number)),
            "addiu" | "addi" | "daddiu" => source_constant
                .zip(immediate)
                .and_then(|(base, number)| add_signed_cfg(base, number)),
            "dsll" | "dsll32" | "sll" => {
                source_constant.zip(immediate).and_then(|(base, shift)| {
                    let shift = u32::try_from(shift).ok()?;
                    let shift = if mnemonic == "dsll32" {
                        shift.checked_add(32)?
                    } else {
                        shift
                    };
                    base.checked_shl(shift)
                })
            }
            "move" | "addu" | "daddu" => source_constant,
            _ => None,
        },
        DisasmArchitecture::PowerPc32 | DisasmArchitecture::PowerPc64 => match mnemonic.as_str() {
            "lis" => immediate.map(|number| {
                let value = ((number as u16 as u32) << 16) as u64;
                if architecture == DisasmArchitecture::PowerPc64 {
                    (value as u32 as i32 as i64) as u64
                } else {
                    value
                }
            }),
            "addis" => {
                let base = source_constant.or_else(|| {
                    source_register
                        .as_deref()
                        .filter(|source| matches!(*source, "r0" | "0"))
                        .map(|_| 0)
                });
                base.zip(immediate)
                    .and_then(|(base, number)| add_signed_cfg(base, number.saturating_mul(1 << 16)))
            }
            "addi" => {
                let base = source_constant.or_else(|| {
                    source_register
                        .as_deref()
                        .filter(|source| matches!(*source, "r0" | "0"))
                        .map(|_| 0)
                });
                base.zip(immediate)
                    .and_then(|(base, number)| add_signed_cfg(base, number))
            }
            "ori" => source_constant
                .zip(immediate)
                .and_then(|(base, number)| u64::try_from(number).ok().map(|number| base | number)),
            "sldi" | "slwi" => source_constant.zip(immediate).and_then(|(base, shift)| {
                let shift = u32::try_from(shift).ok()?;
                base.checked_shl(shift)
            }),
            "mr" | "or" => source_constant,
            "mtctr" => {
                let source = normalize_register_operand(instruction.operands.trim());
                let value = source.and_then(|source| previous_constants.get(&source).copied());
                if let Some(value) = value {
                    constants.insert(
                        "ctr".to_string(),
                        normalize_pointer_value(value, architecture),
                    );
                }
                None
            }
            _ => None,
        },
        DisasmArchitecture::RiscV32 | DisasmArchitecture::RiscV64 => match mnemonic.as_str() {
            "lui" => immediate.map(|number| ((number as u64) & 0xFFFFF) << 12),
            "auipc" => immediate.and_then(|number| {
                add_signed_cfg(instruction.address, number.saturating_mul(1 << 12))
            }),
            "addi" => source_constant
                .zip(immediate)
                .and_then(|(base, number)| add_signed_cfg(base, number)),
            "mv" => source_constant,
            _ => None,
        },
        DisasmArchitecture::Arm | DisasmArchitecture::Thumb => match mnemonic.as_str() {
            "mov" | "movw" => immediate
                .and_then(|number| u64::try_from(number).ok())
                .or(source_constant),
            "movt" => previous_constants
                .get(&destination)
                .copied()
                .zip(immediate)
                .map(|(base, number)| (base & !0xFFFF_0000) | (((number as u64) & 0xFFFF) << 16)),
            "add" | "adds" => source_constant
                .zip(immediate)
                .and_then(|(base, number)| add_signed_cfg(base, number)),
            "adr" => immediate.and_then(|number| u64::try_from(number).ok()),
            _ => None,
        },
        DisasmArchitecture::Aarch64 => {
            let immediate_index =
                if matches!(mnemonic.as_str(), "add" | "adds" | "sub" | "subs" | "orr")
                    && operands.len() >= 3
                {
                    2
                } else {
                    1
                };
            let second_immediate = operands
                .get(immediate_index)
                .and_then(|value| parse_signed_immediate_cfg(value));
            let shift = operands
                .get(immediate_index + 1)
                .and_then(|value| {
                    value
                        .to_ascii_lowercase()
                        .strip_prefix("lsl")
                        .map(str::trim)
                        .map(str::to_string)
                })
                .and_then(|value| parse_signed_immediate_cfg(&value))
                .and_then(|value| u32::try_from(value).ok())
                .unwrap_or(0);
            let shifted_immediate = second_immediate.and_then(|number| {
                u64::try_from(number)
                    .ok()
                    .and_then(|value| value.checked_shl(shift))
            });
            match mnemonic.as_str() {
                "mov" => shifted_immediate.or(source_constant),
                "movz" => shifted_immediate,
                "movn" => shifted_immediate.map(|value| !value),
                "movk" => previous_constants
                    .get(&destination)
                    .copied()
                    .zip(shifted_immediate)
                    .map(|(base, value)| {
                        let shift = shift.min(48);
                        let mask = 0xFFFF_u64 << shift;
                        (base & !mask) | (value & mask)
                    }),
                "add" | "adds" => source_constant
                    .zip(shifted_immediate)
                    .and_then(|(base, value)| base.checked_add(value)),
                "sub" | "subs" => source_constant
                    .zip(shifted_immediate)
                    .and_then(|(base, value)| base.checked_sub(value)),
                "orr" => source_constant
                    .zip(shifted_immediate)
                    .map(|(base, value)| base | value),
                "adr" | "adrp" => second_immediate.and_then(|number| u64::try_from(number).ok()),
                _ => None,
            }
        }
    };
    if let Some(value) = value {
        constants.insert(destination, normalize_pointer_value(value, architecture));
    }
}

fn parse_signed_immediate_cfg(value: &str) -> Option<i64> {
    let token = value.trim().trim_start_matches('#');
    let token = token.strip_prefix(char::from(36)).unwrap_or(token);
    let (negative, digits) = if let Some(value) = token.strip_prefix('-') {
        (true, value)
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

fn add_signed_cfg(base: u64, displacement: i64) -> Option<u64> {
    if displacement >= 0 {
        base.checked_add(displacement as u64)
    } else {
        base.checked_sub(displacement.unsigned_abs())
    }
}

fn normalize_pointer_value(value: u64, architecture: DisasmArchitecture) -> u64 {
    if architecture.pointer_width() == 32 {
        value & u64::from(u32::MAX)
    } else {
        value
    }
}

fn is_arm_condition_base(base: &str) -> bool {
    let without_flag_update = base.strip_suffix('s').unwrap_or(base);
    matches!(
        base,
        "b" | "bl"
            | "bal"
            | "bx"
            | "blx"
            | "bxj"
            | "bxns"
            | "blxns"
            | "cbz"
            | "cbnz"
            | "tbb"
            | "tbh"
            | "eret"
    ) || base.starts_with("rfe")
        || base.starts_with("ldr")
        || base.starts_with("ldm")
        || base.starts_with("pop")
        || matches!(
            without_flag_update,
            "adc"
                | "add"
                | "adr"
                | "and"
                | "asr"
                | "bic"
                | "eor"
                | "lsl"
                | "lsr"
                | "mov"
                | "mvn"
                | "orr"
                | "ror"
                | "rrx"
                | "rsb"
                | "rsc"
                | "sbc"
                | "sub"
        )
}

fn strip_arm_condition_suffix(mnemonic: &str) -> &str {
    const CONDITIONS: [&str; 16] = [
        "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt",
        "le",
    ];
    CONDITIONS
        .iter()
        .find_map(|condition| {
            mnemonic
                .strip_suffix(*condition)
                .filter(|base| is_arm_condition_base(base))
        })
        .unwrap_or(mnemonic)
}

fn is_arm_security_state_branch(mnemonic: &str) -> bool {
    matches!(mnemonic, "bxns" | "blxns")
}

fn is_arm_direct_noninterworking_branch(mnemonic: &str) -> bool {
    matches!(
        strip_arm_condition_suffix(&mnemonic.to_ascii_lowercase()),
        "b" | "bl"
            | "bal"
            | "beq"
            | "bne"
            | "bcs"
            | "bhs"
            | "bcc"
            | "blo"
            | "bmi"
            | "bpl"
            | "bvs"
            | "bvc"
            | "bhi"
            | "bls"
            | "bge"
            | "blt"
            | "bgt"
            | "ble"
            | "cbz"
            | "cbnz"
            | "tbb"
            | "tbh"
    )
}

fn is_arm_alu_pc_write(instruction: &super::model::Instruction) -> bool {
    let lowercase_mnemonic = instruction.mnemonic.to_ascii_lowercase();
    let mnemonic = strip_arm_condition_suffix(&lowercase_mnemonic);
    let destination_is_pc = instruction
        .operands
        .split(',')
        .next()
        .and_then(normalize_register_operand)
        .is_some_and(|register| matches!(register.as_str(), "pc" | "r15"));
    destination_is_pc
        && matches!(
            mnemonic,
            "adc"
                | "add"
                | "adr"
                | "and"
                | "asr"
                | "bic"
                | "eor"
                | "lsl"
                | "lsr"
                | "mov"
                | "mvn"
                | "orr"
                | "ror"
                | "rrx"
                | "rsb"
                | "rsc"
                | "sbc"
                | "sub"
        )
}

fn resolve_target_architecture(
    instruction: &super::model::Instruction,
    raw_target: u64,
    current_architecture: DisasmArchitecture,
    symbol_architecture: Option<DisasmArchitecture>,
) -> DisasmArchitecture {
    if !matches!(
        current_architecture,
        DisasmArchitecture::Arm | DisasmArchitecture::Thumb
    ) {
        return symbol_architecture.unwrap_or(current_architecture);
    }

    let lowercase_mnemonic = instruction.mnemonic.to_ascii_lowercase();
    let mnemonic = strip_arm_condition_suffix(&lowercase_mnemonic);
    let operands = instruction
        .operands
        .split(',')
        .map(str::trim)
        .collect::<Vec<_>>();
    let last = operands.last().copied().unwrap_or_default();
    let is_register_target = normalize_register_operand(last).is_some();

    // Jazelle is a distinct execution state and is deliberately not treated as
    // either ARM or Thumb. The CFG builder reports it as unsupported.
    if mnemonic == "bxj" || is_arm_security_state_branch(mnemonic) {
        return current_architecture;
    }

    // BLX immediate always switches state; BLX register and BX select state
    // using bit 0 of the target address.
    if mnemonic == "blx" && !is_register_target {
        return match current_architecture {
            DisasmArchitecture::Arm => DisasmArchitecture::Thumb,
            DisasmArchitecture::Thumb => DisasmArchitecture::Arm,
            _ => current_architecture,
        };
    }
    if matches!(mnemonic, "bx" | "blx") && is_register_target {
        return if raw_target & 1 != 0 {
            DisasmArchitecture::Thumb
        } else {
            DisasmArchitecture::Arm
        };
    }

    // LoadWritePC interworks on ARMv5T and later: LDR/LDM/POP into PC use
    // bit 0 of the loaded address to select ARM or Thumb state.
    let pc_in_operand_list = operands.iter().any(|operand| {
        normalize_register_operand(operand)
            .is_some_and(|register| matches!(register.as_str(), "pc" | "r15"))
    });
    let load_pc =
        mnemonic.starts_with("ldr") || mnemonic.starts_with("ldm") || mnemonic.starts_with("pop");
    if load_pc && pc_in_operand_list {
        return if raw_target & 1 != 0 {
            DisasmArchitecture::Thumb
        } else {
            DisasmArchitecture::Arm
        };
    }

    // ARMv7 ALUWritePC uses BX-style state selection for A32 PC writes.
    // Thumb-state PC writes stay in Thumb state.
    if current_architecture == DisasmArchitecture::Arm && is_arm_alu_pc_write(instruction) {
        return if raw_target & 1 != 0 {
            DisasmArchitecture::Thumb
        } else {
            DisasmArchitecture::Arm
        };
    }

    // Ordinary B/BL and Thumb CBZ/CBNZ/TBB/TBH never exchange instruction set.
    if is_arm_direct_noninterworking_branch(mnemonic) {
        return current_architecture;
    }

    // Symbol metadata is useful only when the instruction itself does not
    // specify a transfer-state rule. It must not override B/BL, BX/BLX or PC-load
    // semantics.
    symbol_architecture.unwrap_or(current_architecture)
}

fn normalize_code_target(address: u64, architecture: DisasmArchitecture) -> u64 {
    let address = normalize_pointer_value(address, architecture);
    match architecture {
        DisasmArchitecture::Arm => address & !3,
        DisasmArchitecture::Thumb | DisasmArchitecture::RiscV32 | DisasmArchitecture::RiscV64 => {
            address & !1
        }
        _ => address,
    }
}

fn find_region(regions: &[CodeRegion], address: u64) -> Option<&CodeRegion> {
    regions.iter().find(|region| region.contains(address))
}

const MAX_INDIRECT_RECOVERY_ROUNDS: usize = 64;

fn is_mips_branch_likely(instruction: &super::model::Instruction) -> bool {
    matches!(
        instruction.mnemonic.to_ascii_lowercase().as_str(),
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

fn is_mips_r6_conditional_link_mnemonic(mnemonic: &str) -> bool {
    matches!(
        mnemonic.to_ascii_lowercase().as_str(),
        "beqzalc" | "bnezalc" | "bgezalc" | "bltzalc" | "bgtzalc" | "blezalc"
    )
}

fn is_mips_r6_conditional_link(instruction: &super::model::Instruction) -> bool {
    is_mips_r6_conditional_link_mnemonic(&instruction.mnemonic)
}

fn is_mips_compact_control_transfer(instruction: &super::model::Instruction) -> bool {
    matches!(
        instruction.mnemonic.to_ascii_lowercase().as_str(),
        "bc" | "balc"
            | "beqc"
            | "bnec"
            | "bgec"
            | "bltc"
            | "bgeuc"
            | "bltuc"
            | "bovc"
            | "bnvc"
            | "beqzc"
            | "bnezc"
            | "bgezc"
            | "bltzc"
            | "bgtzc"
            | "blezc"
            | "beqzalc"
            | "bnezalc"
            | "bgezalc"
            | "bltzalc"
            | "bgtzalc"
            | "blezalc"
            | "bc1eqz"
            | "bc1nez"
            | "bc2eqz"
            | "bc2nez"
            | "jic"
            | "jialc"
            | "jrc"
            | "jalrc"
    )
}

fn is_mips_compact_conditional_branch(instruction: &super::model::Instruction) -> bool {
    matches!(
        instruction.mnemonic.to_ascii_lowercase().as_str(),
        "beqc"
            | "bnec"
            | "bgec"
            | "bltc"
            | "bgeuc"
            | "bltuc"
            | "bovc"
            | "bnvc"
            | "beqzc"
            | "bnezc"
            | "bgezc"
            | "bltzc"
            | "bgtzc"
            | "blezc"
            | "beqzalc"
            | "bnezalc"
            | "bgezalc"
            | "bltzalc"
            | "bgtzalc"
            | "blezalc"
            | "bc1eqz"
            | "bc1nez"
            | "bc2eqz"
            | "bc2nez"
    )
}

fn has_mips_delay_slot(
    architecture: DisasmArchitecture,
    instruction: &super::model::Instruction,
) -> bool {
    architecture.is_mips()
        && !is_mips_compact_control_transfer(instruction)
        && matches!(
            instruction.flow,
            FlowKind::Call | FlowKind::Jump | FlowKind::ConditionalJump | FlowKind::Return
        )
}

fn has_mips_delayed_branch(
    architecture: DisasmArchitecture,
    instruction: &super::model::Instruction,
) -> bool {
    has_mips_delay_slot(architecture, instruction)
        && matches!(
            instruction.flow,
            FlowKind::Jump | FlowKind::ConditionalJump | FlowKind::Return
        )
}

struct DelaySlotSchedule<'a> {
    architecture: DisasmArchitecture,
    regions: &'a [CodeRegion],
    declared_end: Option<u64>,
    known_function_starts: &'a HashSet<u64>,
    current_function: u64,
    worklist: &'a mut VecDeque<u64>,
    scheduled: &'a mut HashSet<u64>,
    fallthrough_by_slot: &'a mut HashMap<u64, bool>,
}

fn schedule_mips_delay_slot(
    instruction: &super::model::Instruction,
    state: &mut DelaySlotSchedule<'_>,
) -> bool {
    if !has_mips_delay_slot(state.architecture, instruction) {
        return false;
    }
    let Some(slot) = instruction.next_address() else {
        return true;
    };
    let already_allows_fallthrough = state
        .fallthrough_by_slot
        .get(&slot)
        .copied()
        .unwrap_or(false);
    let allows_fallthrough = already_allows_fallthrough
        || instruction.flow == FlowKind::Call
        || (instruction.flow == FlowKind::ConditionalJump && !is_mips_branch_likely(instruction));
    state.fallthrough_by_slot.insert(slot, allows_fallthrough);
    schedule(
        Some(slot),
        state.regions,
        state.declared_end,
        state.known_function_starts,
        state.current_function,
        state.worklist,
        state.scheduled,
    );
    true
}

struct FunctionBuildContext<'a> {
    decoder: &'a dyn DisassemblyBackend,
    alternate_decoder: Option<&'a dyn DisassemblyBackend>,
    alternate_architecture: Option<DisasmArchitecture>,
    regions: &'a [CodeRegion],
    symbols: &'a [FunctionSymbol],
    data_symbols: &'a [DataSymbol],
    known_function_starts: &'a HashSet<u64>,
    image_architecture: DisasmArchitecture,
    endianness: Endianness,
}

fn is_mips_r6_forbidden_slot_cti(instruction: &super::model::Instruction) -> Option<bool> {
    let mnemonic = instruction.mnemonic.to_ascii_lowercase();
    if matches!(
        instruction.flow,
        FlowKind::Call | FlowKind::Jump | FlowKind::ConditionalJump | FlowKind::Return
    ) || matches!(
        mnemonic.as_str(),
        "nal" | "eret" | "eretnc" | "deret" | "wait" | "pause"
    ) {
        Some(true)
    } else {
        match instruction.flow {
            FlowKind::Call | FlowKind::Jump | FlowKind::ConditionalJump | FlowKind::Return => {
                Some(true)
            }
            FlowKind::Normal | FlowKind::Trap => Some(false),
            FlowKind::Invalid => None,
        }
    }
}

fn mips_r6_compact_forbidden_slot_is_cti(
    decoder: &dyn DisassemblyBackend,
    region: &CodeRegion,
    branch: &super::model::Instruction,
) -> Option<bool> {
    let next_address = branch.next_address()?;
    let next_offset = usize::try_from(next_address.checked_sub(region.virtual_address)?).ok()?;
    let next_file_offset = region.file_offset.checked_add(next_offset as u64)?;
    let next_bytes = region.bytes.get(next_offset..)?;
    let decoded = decoder
        .decode_one(next_bytes, next_file_offset, next_address)
        .ok()??;
    is_mips_r6_forbidden_slot_cti(&decoded.instruction)
}

struct ArchitectureSchedule<'a> {
    regions: &'a [CodeRegion],
    declared_end: Option<u64>,
    known_function_starts: &'a HashSet<u64>,
    current_function: u64,
    worklist: &'a mut VecDeque<u64>,
    scheduled: &'a mut HashSet<u64>,
    architecture_by_address: &'a mut HashMap<u64, DisasmArchitecture>,
    diagnostics: &'a mut Vec<String>,
}

impl ArchitectureSchedule<'_> {
    fn schedule(&mut self, address: Option<u64>, architecture: DisasmArchitecture) {
        let Some(address) = address else {
            return;
        };
        if let Some(existing) = self.architecture_by_address.get(&address) {
            if *existing != architecture {
                self.diagnostics.push(format!(
                    "control-flow target 0x{address:X} is reached in both {} and {} state; ambiguous mixed-state decoding was refused",
                    existing.label(),
                    architecture.label()
                ));
                return;
            }
        } else {
            self.architecture_by_address.insert(address, architecture);
        }
        schedule(
            Some(address),
            self.regions,
            self.declared_end,
            self.known_function_starts,
            self.current_function,
            self.worklist,
            self.scheduled,
        );
    }
}

fn build_function(
    context: &FunctionBuildContext<'_>,
    seed: &FunctionSeed,
    instruction_budget: usize,
) -> FunctionBuild {
    let FunctionBuildContext {
        decoder,
        alternate_decoder,
        alternate_architecture,
        regions,
        symbols,
        data_symbols,
        known_function_starts,
        image_architecture,
        endianness,
    } = context;
    let current_architecture = seed.architecture.unwrap_or(*image_architecture);
    let mut result = FunctionBuild::default();
    let declared_end = seed
        .declared_size
        .and_then(|size| seed.address.checked_add(size));
    let mut worklist = VecDeque::from([seed.address]);
    let mut scheduled = HashSet::from([seed.address]);
    let mut architecture_by_address = HashMap::from([(seed.address, current_architecture)]);
    let mut decoded_count = 0_usize;
    let mut call_targets = HashSet::new();
    let mut mips_delay_slot_fallthrough = HashMap::<u64, bool>::new();
    let mut recovery_rounds = 0_usize;
    let recovery_round_limit = instruction_budget.min(MAX_INDIRECT_RECOVERY_ROUNDS);

    loop {
        while let Some(address) = worklist.pop_front() {
            if decoded_count >= instruction_budget {
                result.diagnostics.push(format!(
                    "instruction budget exhausted while analyzing '{}'",
                    seed.name
                ));
                result.limits_reached = true;
                break;
            }
            if result.instructions.contains_key(&address) {
                continue;
            }
            if declared_end.is_some_and(|end| address >= end) {
                continue;
            }
            let Some(region) = find_region(regions, address) else {
                continue;
            };
            let Some(offset) = usize::try_from(address - region.virtual_address).ok() else {
                result.diagnostics.push(format!(
                    "virtual offset for 0x{address:X} does not fit this platform"
                ));
                continue;
            };
            let Some(file_offset) = region.file_offset.checked_add(offset as u64) else {
                result
                    .diagnostics
                    .push(format!("file offset for 0x{address:X} overflows"));
                continue;
            };
            let Some(bytes) = region.bytes.get(offset..) else {
                result.diagnostics.push(format!(
                    "code bytes for 0x{address:X} are outside region '{}'",
                    region.name
                ));
                continue;
            };
            let instruction_architecture = architecture_by_address
                .get(&address)
                .copied()
                .unwrap_or(current_architecture);
            let instruction_decoder = if instruction_architecture == current_architecture {
                *decoder
            } else if Some(instruction_architecture) == *alternate_architecture {
                (*alternate_decoder).unwrap_or(*decoder)
            } else {
                result.diagnostics.push(format!(
                    "no decoder is available for {} state at 0x{address:X}; path recovery stopped",
                    instruction_architecture.label()
                ));
                continue;
            };
            let decoded: Option<DecodedInstruction> =
                match instruction_decoder.decode_one(bytes, file_offset, address) {
                    Ok(value) => value,
                    Err(error) => {
                        result
                            .diagnostics
                            .push(format!("{} at 0x{address:X}", error));
                        result.invalid_decode = true;
                        continue;
                    }
                };
            let Some(decoded) = decoded else {
                result.diagnostics.push(format!(
                    "invalid or unsupported instruction bytes at 0x{address:X}; decoding stopped on this path"
                ));
                result.invalid_decode = true;
                continue;
            };
            let mut instruction = decoded.instruction;
            if instruction_architecture.is_mips_r6()
                && is_mips_r6_conditional_link(&instruction)
                && instruction
                    .operands
                    .split(',')
                    .next()
                    .and_then(normalize_register_operand)
                    .is_some_and(|register| matches!(register.as_str(), "ra" | "r31"))
            {
                result.diagnostics.push(format!(
                    "MIPS Release 6 conditional branch-and-link at 0x{address:X} uses GPR[31] as its source; the instruction result is architecturally UNPREDICTABLE"
                ));
                instruction.annotations.push(
                    "MIPS Release 6 conditional branch-and-link source GPR[31] is UNPREDICTABLE"
                        .to_string(),
                );
                instruction.flow = FlowKind::Invalid;
                instruction.target = None;
            }
            if instruction_architecture != current_architecture {
                instruction.annotations.push(format!(
                    "decoded in {} state after an interworking control transfer",
                    instruction_architecture.label()
                ));
            }
            if matches!(
                instruction_architecture,
                DisasmArchitecture::Arm | DisasmArchitecture::Thumb
            ) {
                let lowercase_mnemonic = instruction.mnemonic.to_ascii_lowercase();
                let mnemonic = strip_arm_condition_suffix(&lowercase_mnemonic);
                if mnemonic == "bxj" {
                    result.diagnostics.push(format!(
                        "BXJ at 0x{address:X} transfers to Jazelle state, which HexForge does not decode"
                    ));
                    instruction.flow = FlowKind::Invalid;
                    instruction.target = None;
                } else if is_arm_security_state_branch(mnemonic) {
                    result.diagnostics.push(format!(
                        "ARM/Thumb security-state transfer '{}' at 0x{address:X} is not modeled; target and security state remain unresolved",
                        instruction.mnemonic
                    ));
                    instruction.annotations.push(
                        "TrustZone security-state transition is unsupported; target was not guessed"
                            .to_string(),
                    );
                    instruction.flow = FlowKind::Invalid;
                    instruction.target = None;
                } else if mnemonic.starts_with("rfe")
                    || mnemonic == "eret"
                    || (instruction.flow == FlowKind::Invalid
                        && mnemonic.ends_with('s')
                        && instruction.operands.to_ascii_lowercase().contains("pc"))
                {
                    result.diagnostics.push(format!(
                        "ARM/Thumb exception return at 0x{address:X} restores execution state from SPSR; target state is not statically available"
                    ));
                    instruction.annotations.push(
                        "exception-return state comes from SPSR and remains unresolved".to_string(),
                    );
                    instruction.flow = FlowKind::Invalid;
                    instruction.target = None;
                } else if matches!(mnemonic, "tbb" | "tbh") {
                    result.diagnostics.push(format!(
                        "Thumb table branch at 0x{address:X} has no resolved table entry; target remains unresolved"
                    ));
                    instruction.annotations.push(
                        "Thumb table-branch target unresolved; table contents were not proven"
                            .to_string(),
                    );
                } else if instruction.flow == FlowKind::Return
                    && (mnemonic == "bx"
                        || mnemonic == "mov"
                        || mnemonic.starts_with("pop")
                        || mnemonic.starts_with("ldm"))
                {
                    instruction.annotations.push(
                        "ARM/Thumb return target and resumed instruction state are runtime-derived; target was not guessed"
                            .to_string(),
                    );
                }
            }
            let delay_slot_fallthrough = mips_delay_slot_fallthrough.remove(&address);
            if delay_slot_fallthrough == Some(false) {
                instruction
                    .annotations
                    .push("MIPS branch-likely taken-only delay slot".to_string());
            }
            if delay_slot_fallthrough.is_some() && instruction.flow != FlowKind::Normal {
                if current_architecture.is_mips_r6() {
                    result.diagnostics.push(format!(
                        "MIPS Release 6 control-transfer or trapping instruction '{}' at 0x{address:X} occupies a delay slot and raises Reserved Instruction",
                        instruction.mnemonic
                    ));
                    instruction.annotations.push(
                        "MIPS Release 6 reserved-instruction exception in a delay slot".to_string(),
                    );
                } else {
                    result.diagnostics.push(format!(
                        "control-transfer or trapping instruction '{}' at 0x{address:X} occupies a MIPS delay slot; successor recovery stopped for this path",
                        instruction.mnemonic
                    ));
                    instruction.annotations.push(
                        "instruction appears in a MIPS delay slot; control-transfer semantics are unpredictable"
                            .to_string(),
                    );
                }
                instruction.flow = FlowKind::Invalid;
                instruction.target = None;
            }
            let mut data_references = decoded.data_references.clone();
            if let Some(target) = resolve_indirect_memory_data_reference(
                &instruction,
                &result.instructions,
                instruction_architecture,
            ) {
                data_references.push(target);
                data_references.sort_unstable();
                data_references.dedup();
            }
            let mut inferred_indirect_target = false;
            let mut inferred_target_architecture = None;
            if instruction.target.is_none()
                && matches!(
                    instruction.flow,
                    FlowKind::Call | FlowKind::Jump | FlowKind::ConditionalJump
                )
            {
                if let Some(raw_target) = resolve_indirect_register_target(
                    &instruction,
                    &result.instructions,
                    instruction_architecture,
                ) {
                    let target_architecture = resolve_target_architecture(
                        &instruction,
                        raw_target,
                        instruction_architecture,
                        None,
                    );
                    let target = normalize_code_target(raw_target, target_architecture);
                    let target_is_current_function = is_recoverable_internal_target(
                        target,
                        address,
                        target_architecture,
                        result.instructions.contains_key(&target),
                        &InternalTargetPolicy {
                            function_start: seed.address,
                            declared_end,
                            known_function_starts,
                            regions,
                            endianness: *endianness,
                        },
                    );
                    let admissible = match instruction.flow {
                        FlowKind::Call => is_confident_indirect_call_target(
                            target,
                            target_architecture,
                            symbols,
                            known_function_starts,
                            regions,
                            *endianness,
                        ),
                        FlowKind::ConditionalJump if is_mips_r6_conditional_link(&instruction) => {
                            is_confident_indirect_call_target(
                                target,
                                target_architecture,
                                symbols,
                                known_function_starts,
                                regions,
                                *endianness,
                            )
                        }
                        FlowKind::ConditionalJump => target_is_current_function,
                        FlowKind::Jump => {
                            known_function_starts.contains(&target) || target_is_current_function
                        }
                        _ => false,
                    };
                    if admissible {
                        instruction.target = Some(target);
                        inferred_indirect_target = true;
                        inferred_target_architecture = Some(target_architecture);
                    } else {
                        instruction.annotations.push(
                            "indirect target unresolved: target lacks sufficient function-boundary or executable-region evidence"
                                .to_string(),
                        );
                    }
                }
            }
            let next = instruction.next_address();
            decoded_count = decoded_count.saturating_add(1);

            for target in &data_references {
                let symbol = find_data_symbol_at(data_symbols, *target);
                result.cross_references.push(CrossReference {
                    from: address,
                    to: *target,
                    kind: XrefKind::Data,
                    target_name: symbol.map(|symbol| symbol.name.clone()),
                });
                if let Some(symbol) = symbol {
                    instruction
                        .annotations
                        .push(format!("memory reference -> {}", symbol.name));
                } else {
                    instruction
                        .annotations
                        .push(format!("memory reference -> 0x{target:X}"));
                }
            }

            match instruction.flow {
                FlowKind::Call => {
                    if let Some(raw_target) = instruction.target {
                        let possible_symbol = symbols.iter().find(|symbol| {
                            symbol.address == raw_target
                                || symbol.address
                                    == normalize_code_target(raw_target, instruction_architecture)
                                || (matches!(
                                    instruction_architecture,
                                    DisasmArchitecture::Arm | DisasmArchitecture::Thumb
                                ) && symbol.address
                                    == normalize_code_target(
                                        raw_target,
                                        match instruction_architecture {
                                            DisasmArchitecture::Arm => DisasmArchitecture::Thumb,
                                            DisasmArchitecture::Thumb => DisasmArchitecture::Arm,
                                            _ => instruction_architecture,
                                        },
                                    ))
                        });
                        let target_architecture =
                            inferred_target_architecture.unwrap_or_else(|| {
                                resolve_target_architecture(
                                    &instruction,
                                    raw_target,
                                    instruction_architecture,
                                    possible_symbol.and_then(|symbol| symbol.architecture),
                                )
                            });
                        let symbol = possible_symbol;
                        let target = symbol.map(|symbol| symbol.address).unwrap_or_else(|| {
                            normalize_code_target(raw_target, target_architecture)
                        });
                        instruction.target = Some(target);
                        result.cross_references.push(CrossReference {
                            from: address,
                            to: target,
                            kind: XrefKind::Call,
                            target_name: symbols
                                .iter()
                                .find(|symbol| symbol.address == target)
                                .map(|symbol| symbol.name.clone()),
                        });
                        if inferred_indirect_target {
                            instruction.annotations.push(format!(
                                "indirect call target inferred from straight-line register constants -> 0x{target:X}"
                            ));
                        } else if let Some(symbol) = symbol {
                            instruction
                                .annotations
                                .push(format!("calls {}", symbol.name));
                        } else {
                            instruction
                                .annotations
                                .push(format!("call target -> 0x{target:X}"));
                        }
                        if find_region(regions, target).is_some() && call_targets.insert(target) {
                            result.call_seeds.push(FunctionSeed {
                                address: target,
                                name: symbol
                                    .map(|symbol| symbol.name.clone())
                                    .unwrap_or_else(|| format!("sub_{target:X}")),
                                source: if symbol.is_some() {
                                    "symbol-call".to_string()
                                } else if inferred_indirect_target {
                                    "indirect-register-call".to_string()
                                } else {
                                    "direct-call".to_string()
                                },
                                declared_size: symbol.and_then(|symbol| symbol.size),
                                architecture: Some(target_architecture),
                            });
                        }
                    } else if let Some(import) = data_references.iter().find_map(|target| {
                        find_import_symbol_at(data_symbols, *target)
                    }) {
                        result.cross_references.push(CrossReference {
                            from: address,
                            to: import.address,
                            kind: XrefKind::Import,
                            target_name: Some(import.name.clone()),
                        });
                        instruction
                            .annotations
                            .push(format!("calls imported {}", import.name));
                    } else {
                        instruction.annotations.push(
                            "indirect call target pending CFG constant propagation".to_string(),
                        );
                    }
                    if !schedule_mips_delay_slot(
                        &instruction,
                        &mut DelaySlotSchedule {
                            architecture: instruction_architecture,
                            regions,
                            declared_end,
                            known_function_starts,
                            current_function: seed.address,
                            worklist: &mut worklist,
                            scheduled: &mut scheduled,
                            fallthrough_by_slot: &mut mips_delay_slot_fallthrough,
                        },
                    ) {
                        ArchitectureSchedule {
                            regions,
                            declared_end,
                            known_function_starts,
                            current_function: seed.address,
                            worklist: &mut worklist,
                            scheduled: &mut scheduled,
                            architecture_by_address: &mut architecture_by_address,
                            diagnostics: &mut result.diagnostics,
                        }
                        .schedule(next, instruction_architecture);
                    }
                }
                FlowKind::ConditionalJump => {
                    if let Some(raw_target) = instruction.target {
                        let target_architecture =
                            inferred_target_architecture.unwrap_or_else(|| {
                                resolve_target_architecture(
                                    &instruction,
                                    raw_target,
                                    instruction_architecture,
                                    None,
                                )
                            });
                        let target = normalize_code_target(raw_target, target_architecture);
                        instruction.target = Some(target);
                        if is_mips_r6_conditional_link(&instruction) {
                            let symbol = symbols.iter().find(|symbol| symbol.address == target);
                            result.cross_references.push(CrossReference {
                                from: address,
                                to: target,
                                kind: XrefKind::Call,
                                target_name: symbol.map(|symbol| symbol.name.clone()),
                            });
                            instruction.annotations.push(if inferred_indirect_target {
                                format!("MIPS Release 6 conditional indirect call target inferred -> 0x{target:X}")
                            } else {
                                format!("MIPS Release 6 conditional call target -> 0x{target:X}")
                            });
                            if find_region(regions, target).is_some() && call_targets.insert(target)
                            {
                                result.call_seeds.push(FunctionSeed {
                                    address: target,
                                    name: symbol
                                        .map(|symbol| symbol.name.clone())
                                        .unwrap_or_else(|| format!("sub_{target:X}")),
                                    source: "mips-r6-conditional-compact-call".to_string(),
                                    declared_size: symbol.and_then(|symbol| symbol.size),
                                    architecture: Some(target_architecture),
                                });
                            }
                        } else {
                            result.cross_references.push(CrossReference {
                                from: address,
                                to: target,
                                kind: XrefKind::Branch,
                                target_name: None,
                            });
                            instruction.annotations.push(if inferred_indirect_target {
                                format!(
                                    "indirect conditional branch target inferred -> 0x{target:X}"
                                )
                            } else {
                                format!("branch target -> 0x{target:X}")
                            });
                            ArchitectureSchedule {
                                regions,
                                declared_end,
                                known_function_starts,
                                current_function: seed.address,
                                worklist: &mut worklist,
                                scheduled: &mut scheduled,
                                architecture_by_address: &mut architecture_by_address,
                                diagnostics: &mut result.diagnostics,
                            }
                            .schedule(Some(target), target_architecture);
                        }
                    } else {
                        instruction.annotations.push(if is_mips_r6_conditional_link(&instruction) {
                            "MIPS Release 6 conditional call target pending CFG constant propagation".to_string()
                        } else {
                            "conditional branch target pending CFG constant propagation".to_string()
                        });
                    }
                    let forbidden_slot_status = if current_architecture.is_mips_r6()
                        && is_mips_compact_conditional_branch(&instruction)
                    {
                        next.and_then(|_| {
                            mips_r6_compact_forbidden_slot_is_cti(
                                instruction_decoder,
                                region,
                                &instruction,
                            )
                        })
                    } else {
                        Some(false)
                    };
                    if forbidden_slot_status == Some(true) {
                        instruction.annotations.push(
                            "MIPS Release 6 compact-branch forbidden-slot fallthrough".to_string(),
                        );
                        result.diagnostics.push(format!(
                            "MIPS Release 6 compact conditional branch at 0x{address:X} has a control-transfer instruction at 0x{:X} in its forbidden slot; the not-taken path raises Reserved Instruction",
                            next.unwrap_or_default()
                        ));
                        if is_mips_r6_conditional_link(&instruction) && instruction.target.is_some()
                        {
                            ArchitectureSchedule {
                                regions,
                                declared_end,
                                known_function_starts,
                                current_function: seed.address,
                                worklist: &mut worklist,
                                scheduled: &mut scheduled,
                                architecture_by_address: &mut architecture_by_address,
                                diagnostics: &mut result.diagnostics,
                            }
                            .schedule(next, instruction_architecture);
                        }
                    } else if forbidden_slot_status.is_none() {
                        instruction.annotations.push(
                            "MIPS Release 6 compact-branch forbidden-slot unresolved".to_string(),
                        );
                        result.diagnostics.push(format!(
                            "MIPS Release 6 compact conditional branch at 0x{address:X} has an undecodable forbidden slot; the not-taken path remains unresolved"
                        ));
                        if is_mips_r6_conditional_link(&instruction) && instruction.target.is_some()
                        {
                            ArchitectureSchedule {
                                regions,
                                declared_end,
                                known_function_starts,
                                current_function: seed.address,
                                worklist: &mut worklist,
                                scheduled: &mut scheduled,
                                architecture_by_address: &mut architecture_by_address,
                                diagnostics: &mut result.diagnostics,
                            }
                            .schedule(next, instruction_architecture);
                        }
                    } else if !schedule_mips_delay_slot(
                        &instruction,
                        &mut DelaySlotSchedule {
                            architecture: instruction_architecture,
                            regions,
                            declared_end,
                            known_function_starts,
                            current_function: seed.address,
                            worklist: &mut worklist,
                            scheduled: &mut scheduled,
                            fallthrough_by_slot: &mut mips_delay_slot_fallthrough,
                        },
                    ) {
                        ArchitectureSchedule {
                            regions,
                            declared_end,
                            known_function_starts,
                            current_function: seed.address,
                            worklist: &mut worklist,
                            scheduled: &mut scheduled,
                            architecture_by_address: &mut architecture_by_address,
                            diagnostics: &mut result.diagnostics,
                        }
                        .schedule(next, instruction_architecture);
                    }
                    if is_mips_branch_likely(&instruction) {
                        // Classic MIPS32/64 instructions are 4 bytes wide. The
                        // not-taken branch-likely path annuls the slot entirely.
                        let annulled_fallthrough = next.and_then(|slot| slot.checked_add(4));
                        ArchitectureSchedule {
                            regions,
                            declared_end,
                            known_function_starts,
                            current_function: seed.address,
                            worklist: &mut worklist,
                            scheduled: &mut scheduled,
                            architecture_by_address: &mut architecture_by_address,
                            diagnostics: &mut result.diagnostics,
                        }
                        .schedule(annulled_fallthrough, instruction_architecture);
                    }
                }
                FlowKind::Jump => {
                    if let Some(raw_target) = instruction.target {
                        let target_architecture =
                            inferred_target_architecture.unwrap_or_else(|| {
                                resolve_target_architecture(
                                    &instruction,
                                    raw_target,
                                    instruction_architecture,
                                    None,
                                )
                            });
                        let target = normalize_code_target(raw_target, target_architecture);
                        instruction.target = Some(target);
                        let is_tail_call =
                            target != seed.address && known_function_starts.contains(&target);
                        result.cross_references.push(CrossReference {
                            from: address,
                            to: target,
                            kind: if is_tail_call {
                                XrefKind::TailCall
                            } else {
                                XrefKind::Branch
                            },
                            target_name: symbols
                                .iter()
                                .find(|symbol| symbol.address == target)
                                .map(|symbol| symbol.name.clone()),
                        });
                        if is_tail_call {
                            instruction
                                .annotations
                                .push(format!("tail call -> 0x{target:X}"));
                            if inferred_indirect_target {
                                instruction.annotations.push(
                                    "indirect tail-call target inferred from straight-line register constants"
                                        .to_string(),
                                );
                            }
                        } else {
                            instruction.annotations.push(if inferred_indirect_target {
                                format!("indirect branch target inferred -> 0x{target:X}")
                            } else {
                                format!("jump target -> 0x{target:X}")
                            });
                            ArchitectureSchedule {
                                regions,
                                declared_end,
                                known_function_starts,
                                current_function: seed.address,
                                worklist: &mut worklist,
                                scheduled: &mut scheduled,
                                architecture_by_address: &mut architecture_by_address,
                                diagnostics: &mut result.diagnostics,
                            }
                            .schedule(Some(target), target_architecture);
                        }
                    } else if let Some(import) = data_references.iter().find_map(|target| {
                        find_import_symbol_at(data_symbols, *target)
                    }) {
                        result.cross_references.push(CrossReference {
                            from: address,
                            to: import.address,
                            kind: XrefKind::TailCall,
                            target_name: Some(import.name.clone()),
                        });
                        instruction.annotations.push(format!(
                            "indirect tail call through imported {}",
                            import.name
                        ));
                    } else {
                        instruction.annotations.push(
                            "indirect jump target pending CFG constant propagation".to_string(),
                        );
                    }
                    schedule_mips_delay_slot(
                        &instruction,
                        &mut DelaySlotSchedule {
                            architecture: instruction_architecture,
                            regions,
                            declared_end,
                            known_function_starts,
                            current_function: seed.address,
                            worklist: &mut worklist,
                            scheduled: &mut scheduled,
                            fallthrough_by_slot: &mut mips_delay_slot_fallthrough,
                        },
                    );
                }
                FlowKind::Normal => {
                    if delay_slot_fallthrough != Some(false) {
                        ArchitectureSchedule {
                            regions,
                            declared_end,
                            known_function_starts,
                            current_function: seed.address,
                            worklist: &mut worklist,
                            scheduled: &mut scheduled,
                            architecture_by_address: &mut architecture_by_address,
                            diagnostics: &mut result.diagnostics,
                        }
                        .schedule(next, instruction_architecture);
                    }
                }
                FlowKind::Return => {
                    schedule_mips_delay_slot(
                        &instruction,
                        &mut DelaySlotSchedule {
                            architecture: instruction_architecture,
                            regions,
                            declared_end,
                            known_function_starts,
                            current_function: seed.address,
                            worklist: &mut worklist,
                            scheduled: &mut scheduled,
                            fallthrough_by_slot: &mut mips_delay_slot_fallthrough,
                        },
                    );
                }
                FlowKind::Trap | FlowKind::Invalid => {}
            }
            result.instructions.insert(address, instruction);
            if scheduled.len() > instruction_budget.saturating_mul(2).max(64) {
                result.diagnostics.push(format!(
                    "control-flow worklist safety cap reached while analyzing '{}'",
                    seed.name
                ));
                result.limits_reached = true;
                break;
            }
        }

        let (incoming_constants, dataflow_limited) =
            propagate_register_constants(&result.instructions, seed.address, current_architecture);
        if dataflow_limited {
            result.diagnostics.push(format!(
                "register-constant dataflow budget exhausted while analyzing '{}'; unresolved indirect targets remain low-confidence",
                seed.name
            ));
            result.limits_reached = true;
        }

        let instruction_addresses = result.instructions.keys().copied().collect::<Vec<_>>();
        for address in instruction_addresses {
            let Some(mut instruction) = result.instructions.remove(&address) else {
                continue;
            };
            let constants = incoming_constants
                .get(&address)
                .cloned()
                .unwrap_or_default();
            let instruction_architecture = architecture_by_address
                .get(&address)
                .copied()
                .unwrap_or(current_architecture);

            if let Some(target) = resolve_indirect_memory_data_reference_from_constants(
                &instruction,
                &constants,
                instruction_architecture,
            ) {
                if !result.cross_references.iter().any(|reference| {
                    reference.from == address
                        && reference.to == target
                        && reference.kind == XrefKind::Data
                }) {
                    let symbol = find_data_symbol_at(data_symbols, target);
                    result.cross_references.push(CrossReference {
                        from: address,
                        to: target,
                        kind: XrefKind::Data,
                        target_name: symbol.map(|symbol| symbol.name.clone()),
                    });
                    instruction.annotations.push(match symbol {
                        Some(symbol) => {
                            format!("memory reference inferred across CFG -> {}", symbol.name)
                        }
                        None => format!("memory reference inferred across CFG -> 0x{target:X}"),
                    });
                }
            }

            if instruction.target.is_none()
                && matches!(
                    instruction.flow,
                    FlowKind::Call | FlowKind::Jump | FlowKind::ConditionalJump
                )
            {
                if let Some(raw_target) = resolve_indirect_register_target_from_constants(
                    &instruction,
                    &constants,
                    instruction_architecture,
                ) {
                    let target_architecture = resolve_target_architecture(
                        &instruction,
                        raw_target,
                        instruction_architecture,
                        None,
                    );
                    let target = normalize_code_target(raw_target, target_architecture);
                    let current_function_target = is_recoverable_internal_target(
                        target,
                        address,
                        target_architecture,
                        result.instructions.contains_key(&target),
                        &InternalTargetPolicy {
                            function_start: seed.address,
                            declared_end,
                            known_function_starts,
                            regions,
                            endianness: *endianness,
                        },
                    );
                    let admissible = match instruction.flow {
                        FlowKind::Call => is_confident_indirect_call_target(
                            target,
                            target_architecture,
                            symbols,
                            known_function_starts,
                            regions,
                            *endianness,
                        ),
                        FlowKind::ConditionalJump if is_mips_r6_conditional_link(&instruction) => {
                            is_confident_indirect_call_target(
                                target,
                                target_architecture,
                                symbols,
                                known_function_starts,
                                regions,
                                *endianness,
                            )
                        }
                        FlowKind::ConditionalJump => current_function_target,
                        FlowKind::Jump => {
                            known_function_starts.contains(&target) || current_function_target
                        }
                        _ => false,
                    };

                    if admissible {
                        instruction.target = Some(target);
                        let unresolved_suffix = format!(
                            "at 0x{address:X}; target unresolved after CFG constant propagation"
                        );
                        result
                            .diagnostics
                            .retain(|diagnostic| !diagnostic.contains(&unresolved_suffix));
                        let flow = instruction.flow;
                        instruction.annotations.retain(|annotation| {
                            !annotation.contains("pending CFG constant propagation")
                                && !annotation.starts_with("indirect target unresolved:")
                                && match flow {
                                    FlowKind::Call => {
                                        annotation != "indirect call target unresolved"
                                    }
                                    FlowKind::ConditionalJump => {
                                        annotation != "conditional branch target unresolved"
                                    }
                                    FlowKind::Jump => {
                                        annotation != "indirect jump target unresolved"
                                    }
                                    _ => true,
                                }
                        });
                        match instruction.flow {
                            FlowKind::Call => {
                                let symbol = symbols.iter().find(|symbol| symbol.address == target);
                                result.cross_references.push(CrossReference {
                                    from: address,
                                    to: target,
                                    kind: XrefKind::Call,
                                    target_name: symbol.map(|symbol| symbol.name.clone()),
                                });
                                instruction.annotations.push(format!(
                                    "indirect call target inferred by CFG constant propagation -> 0x{target:X}"
                                ));
                                if call_targets.insert(target) {
                                    result.call_seeds.push(FunctionSeed {
                                        address: target,
                                        name: symbol
                                            .map(|symbol| symbol.name.clone())
                                            .unwrap_or_else(|| format!("sub_{target:X}")),
                                        source: if symbol.is_some() {
                                            "symbol-indirect-call".to_string()
                                        } else {
                                            "cfg-constant-indirect-call".to_string()
                                        },
                                        declared_size: symbol.and_then(|symbol| symbol.size),
                                        architecture: Some(resolve_target_architecture(
                                            &instruction,
                                            raw_target,
                                            instruction_architecture,
                                            symbol.and_then(|symbol| symbol.architecture),
                                        )),
                                    });
                                }
                            }
                            FlowKind::ConditionalJump
                                if is_mips_r6_conditional_link(&instruction) =>
                            {
                                let symbol = symbols.iter().find(|symbol| symbol.address == target);
                                result.cross_references.push(CrossReference {
                                    from: address,
                                    to: target,
                                    kind: XrefKind::Call,
                                    target_name: symbol.map(|symbol| symbol.name.clone()),
                                });
                                instruction.annotations.push(format!(
                                    "MIPS Release 6 conditional call target inferred by CFG constant propagation -> 0x{target:X}"
                                ));
                                if find_region(regions, target).is_some()
                                    && call_targets.insert(target)
                                {
                                    result.call_seeds.push(FunctionSeed {
                                        address: target,
                                        name: symbol
                                            .map(|symbol| symbol.name.clone())
                                            .unwrap_or_else(|| format!("sub_{target:X}")),
                                        source: "mips-r6-conditional-compact-call".to_string(),
                                        declared_size: symbol.and_then(|symbol| symbol.size),
                                        architecture: Some(target_architecture),
                                    });
                                }
                            }
                            FlowKind::ConditionalJump => {
                                result.cross_references.push(CrossReference {
                                    from: address,
                                    to: target,
                                    kind: XrefKind::Branch,
                                    target_name: None,
                                });
                                instruction.annotations.push(format!(
                                    "indirect conditional branch target inferred by CFG constant propagation -> 0x{target:X}"
                                ));
                            }
                            FlowKind::Jump => {
                                let is_tail_call = target != seed.address
                                    && known_function_starts.contains(&target);
                                result.cross_references.push(CrossReference {
                                    from: address,
                                    to: target,
                                    kind: if is_tail_call {
                                        XrefKind::TailCall
                                    } else {
                                        XrefKind::Branch
                                    },
                                    target_name: symbols
                                        .iter()
                                        .find(|symbol| symbol.address == target)
                                        .map(|symbol| symbol.name.clone()),
                                });
                                instruction.annotations.push(if is_tail_call {
                                    format!("indirect tail-call target inferred by CFG constant propagation -> 0x{target:X}")
                                } else {
                                    format!("indirect branch target inferred by CFG constant propagation -> 0x{target:X}")
                                });
                            }
                            _ => {}
                        }
                        if current_function_target
                            && matches!(
                                instruction.flow,
                                FlowKind::Jump | FlowKind::ConditionalJump
                            )
                            && !is_mips_r6_conditional_link(&instruction)
                        {
                            ArchitectureSchedule {
                                regions,
                                declared_end,
                                known_function_starts,
                                current_function: seed.address,
                                worklist: &mut worklist,
                                scheduled: &mut scheduled,
                                architecture_by_address: &mut architecture_by_address,
                                diagnostics: &mut result.diagnostics,
                            }
                            .schedule(Some(target), target_architecture);
                        }
                    }
                }
            }

            if instruction.target.is_none() {
                let import_reference = result.cross_references.iter().any(|reference| {
                    reference.from == address
                        && matches!(reference.kind, XrefKind::Import | XrefKind::TailCall)
                });
                if !import_reference {
                    match instruction.flow {
                        FlowKind::Call => {
                            result.diagnostics.push(format!(
                                "indirect call at 0x{address:X}; target unresolved after CFG constant propagation"
                            ));
                            instruction.annotations.retain(|annotation| {
                                !annotation.contains("pending CFG constant propagation")
                            });
                            instruction
                                .annotations
                                .push("indirect call target unresolved".to_string());
                        }
                        FlowKind::ConditionalJump if is_mips_r6_conditional_link(&instruction) => {
                            result.diagnostics.push(format!(
                                "MIPS Release 6 conditional indirect call at 0x{address:X}; target unresolved after CFG constant propagation"
                            ));
                            instruction.annotations.retain(|annotation| {
                                !annotation.contains("pending CFG constant propagation")
                            });
                            instruction
                                .annotations
                                .push("conditional indirect call target unresolved".to_string());
                        }
                        FlowKind::ConditionalJump => {
                            result.diagnostics.push(format!(
                                "indirect conditional branch at 0x{address:X}; target unresolved after CFG constant propagation"
                            ));
                            instruction.annotations.retain(|annotation| {
                                !annotation.contains("pending CFG constant propagation")
                            });
                            instruction
                                .annotations
                                .push("conditional branch target unresolved".to_string());
                        }
                        FlowKind::Jump => {
                            result.diagnostics.push(format!(
                                "indirect jump at 0x{address:X}; target unresolved after CFG constant propagation"
                            ));
                            instruction.annotations.retain(|annotation| {
                                !annotation.contains("pending CFG constant propagation")
                            });
                            instruction
                                .annotations
                                .push("indirect jump target unresolved".to_string());
                        }
                        _ => {}
                    }
                }
            }
            result.instructions.insert(address, instruction);
        }

        if worklist.is_empty() || result.limits_reached {
            break;
        }
        if recovery_rounds >= recovery_round_limit {
            result.diagnostics.push(format!(
                "indirect control-flow recovery budget exhausted after {recovery_rounds} rounds while analyzing '{}'",
                seed.name
            ));
            result.limits_reached = true;
            break;
        }
        recovery_rounds = recovery_rounds.saturating_add(1);
    }
    result
}

fn is_aligned_code_target(address: u64, architecture: DisasmArchitecture) -> bool {
    match architecture {
        DisasmArchitecture::X86_16 | DisasmArchitecture::X86_32 | DisasmArchitecture::X86_64 => {
            true
        }
        DisasmArchitecture::Thumb | DisasmArchitecture::RiscV32 | DisasmArchitecture::RiscV64 => {
            address & 1 == 0
        }
        DisasmArchitecture::Arm
        | DisasmArchitecture::Aarch64
        | DisasmArchitecture::Mips32
        | DisasmArchitecture::Mips64
        | DisasmArchitecture::Mips32R6
        | DisasmArchitecture::Mips64R6
        | DisasmArchitecture::PowerPc32
        | DisasmArchitecture::PowerPc64 => address & 3 == 0,
    }
}

fn has_prologue_evidence(
    target: u64,
    architecture: DisasmArchitecture,
    regions: &[CodeRegion],
    endianness: Endianness,
) -> bool {
    let Some(region) = find_region(regions, target) else {
        return false;
    };
    let Some(offset) = usize::try_from(target.saturating_sub(region.virtual_address)).ok() else {
        return false;
    };
    region
        .bytes
        .get(offset..)
        .is_some_and(|bytes| looks_like_prologue(architecture, bytes, endianness))
}

struct InternalTargetPolicy<'a> {
    function_start: u64,
    declared_end: Option<u64>,
    known_function_starts: &'a HashSet<u64>,
    regions: &'a [CodeRegion],
    endianness: Endianness,
}

fn is_recoverable_internal_target(
    target: u64,
    source: u64,
    architecture: DisasmArchitecture,
    already_decoded: bool,
    policy: &InternalTargetPolicy<'_>,
) -> bool {
    if target < policy.function_start
        || policy.declared_end.is_some_and(|end| target >= end)
        || (target != policy.function_start && policy.known_function_starts.contains(&target))
        || !is_aligned_code_target(target, architecture)
    {
        return false;
    }

    if !matches!(
        (
            find_region(policy.regions, source),
            find_region(policy.regions, target)
        ),
        (Some(source_region), Some(target_region)) if std::ptr::eq(source_region, target_region)
    ) {
        return false;
    }

    target == policy.function_start
        || already_decoded
        || has_prologue_evidence(target, architecture, policy.regions, policy.endianness)
}

fn is_confident_indirect_call_target(
    target: u64,
    architecture: DisasmArchitecture,
    symbols: &[FunctionSymbol],
    known_function_starts: &HashSet<u64>,
    regions: &[CodeRegion],
    endianness: Endianness,
) -> bool {
    is_aligned_code_target(target, architecture)
        && find_region(regions, target).is_some()
        && (symbols.iter().any(|symbol| symbol.address == target)
            || known_function_starts.contains(&target)
            || has_prologue_evidence(target, architecture, regions, endianness))
}

fn schedule(
    address: Option<u64>,
    regions: &[CodeRegion],
    declared_end: Option<u64>,
    known_function_starts: &HashSet<u64>,
    current_function: u64,
    worklist: &mut VecDeque<u64>,
    scheduled: &mut HashSet<u64>,
) {
    let Some(address) = address else {
        return;
    };
    if address < current_function
        || declared_end.is_some_and(|end| address >= end)
        || (address != current_function && known_function_starts.contains(&address))
        || find_region(regions, address).is_none()
    {
        return;
    }
    if scheduled.insert(address) {
        worklist.push_back(address);
    }
}

fn form_basic_blocks(
    instructions: &BTreeMap<u64, super::model::Instruction>,
    architecture: DisasmArchitecture,
) -> Vec<BasicBlock> {
    if instructions.is_empty() {
        return Vec::new();
    }

    // A branch-likely instruction has two different continuations:
    // taken -> execute the delay slot -> branch target;
    // not taken -> annul the slot -> instruction after the slot.
    let mut branch_likely_targets = HashMap::<u64, Vec<u64>>::new();
    for instruction in instructions.values() {
        if !is_mips_branch_likely(instruction) {
            continue;
        }
        let Some(slot) = instruction.next_address() else {
            continue;
        };
        let Some(target) = instruction
            .target
            .filter(|target| instructions.contains_key(target))
        else {
            continue;
        };
        let targets = branch_likely_targets.entry(slot).or_default();
        targets.push(target);
        targets.sort_unstable();
        targets.dedup();
    }

    let mut leaders = BTreeSet::new();
    if let Some(first) = instructions.keys().next() {
        leaders.insert(*first);
    }
    for instruction in instructions.values() {
        match instruction.flow {
            FlowKind::ConditionalJump | FlowKind::Jump => {
                if !is_mips_r6_conditional_link(instruction) {
                    if let Some(target) = instruction
                        .target
                        .filter(|target| instructions.contains_key(target))
                    {
                        leaders.insert(target);
                    }
                }
                if let Some(next) = instruction.next_address() {
                    if has_mips_delayed_branch(architecture, instruction) {
                        if is_mips_branch_likely(instruction) && instructions.contains_key(&next) {
                            leaders.insert(next);
                        }
                        if let Some(after_slot) = instructions
                            .get(&next)
                            .and_then(super::model::Instruction::next_address)
                        {
                            if instructions.contains_key(&after_slot) {
                                leaders.insert(after_slot);
                            }
                        }
                    } else if instructions.contains_key(&next) {
                        leaders.insert(next);
                    }
                }
            }
            FlowKind::Return => {
                if has_mips_delayed_branch(architecture, instruction) {
                    if let Some(after_slot) = instruction
                        .next_address()
                        .and_then(|slot| instructions.get(&slot))
                        .and_then(super::model::Instruction::next_address)
                    {
                        if instructions.contains_key(&after_slot) {
                            leaders.insert(after_slot);
                        }
                    }
                } else if let Some(next) = instruction.next_address() {
                    if instructions.contains_key(&next) {
                        leaders.insert(next);
                    }
                }
            }
            FlowKind::Trap | FlowKind::Invalid => {
                if let Some(next) = instruction.next_address() {
                    if instructions.contains_key(&next) {
                        leaders.insert(next);
                    }
                }
            }
            FlowKind::Normal | FlowKind::Call => {}
        }
    }

    let mut blocks = Vec::new();
    let leader_set = leaders.clone();
    let mut assigned = HashSet::new();
    for leader in leaders {
        if assigned.contains(&leader) {
            continue;
        }
        let mut block_instructions = Vec::new();
        let mut current = leader;
        while let Some(instruction) = instructions.get(&current) {
            if assigned.contains(&current) {
                break;
            }
            assigned.insert(current);
            block_instructions.push(instruction.clone());

            let terminal = matches!(
                instruction.flow,
                FlowKind::ConditionalJump
                    | FlowKind::Jump
                    | FlowKind::Return
                    | FlowKind::Trap
                    | FlowKind::Invalid
            );
            if terminal {
                if has_mips_delayed_branch(architecture, instruction)
                    && !is_mips_branch_likely(instruction)
                {
                    if let Some(slot_address) = instruction.next_address() {
                        if let Some(slot) = instructions.get(&slot_address) {
                            if !assigned.contains(&slot_address) {
                                assigned.insert(slot_address);
                                block_instructions.push(slot.clone());
                            }
                        }
                    }
                }
                break;
            }

            let Some(next) = instruction.next_address() else {
                break;
            };
            if leader_set.contains(&next) {
                break;
            }
            current = next;
        }
        if block_instructions.is_empty() {
            continue;
        }

        if branch_likely_targets.contains_key(&leader) {
            if let Some(slot) = block_instructions.last_mut() {
                slot.annotations
                    .push("MIPS branch-likely taken-only delay slot".to_string());
            }
        }

        let shared_branch_likely_slot = branch_likely_targets.contains_key(&leader);
        let has_independent_predecessor = shared_branch_likely_slot
            && has_mips_independent_entry_to_slot(instructions, leader, architecture);
        if has_independent_predecessor {
            if let Some(slot) = block_instructions.last_mut() {
                slot.annotations
                    .push("MIPS branch-likely delay slot also has independent entry".to_string());
            }
        }

        let last = block_instructions.last().expect("non-empty basic block");
        let delayed_terminator = block_instructions.iter().rev().nth(1).filter(|branch| {
            has_mips_delayed_branch(architecture, branch)
                && !is_mips_branch_likely(branch)
                && branch.next_address() == Some(last.address)
        });
        let mut successors = Vec::new();

        if is_mips_branch_likely(last) && last.flow == FlowKind::ConditionalJump {
            if let Some(slot) = last
                .next_address()
                .filter(|slot| instructions.contains_key(slot))
            {
                successors.push(slot);
            }
            if let Some(after_slot) = last
                .next_address()
                .and_then(|slot| instructions.get(&slot))
                .and_then(super::model::Instruction::next_address)
                .filter(|address| instructions.contains_key(address))
            {
                successors.push(after_slot);
            }
        } else if let Some(targets) = branch_likely_targets.get(&leader) {
            // This block is a branch-likely delay slot. It is executed only on
            // the taken path, so it transfers to the branch target, not to the
            // instruction immediately after the slot.
            successors.extend(targets.iter().copied());

            if has_independent_predecessor {
                if let Some(next) = last.next_address() {
                    if instructions.contains_key(&next) {
                        successors.push(next);
                    }
                }
            }
        } else if let Some(terminator) = delayed_terminator {
            if last.flow == FlowKind::Normal {
                match terminator.flow {
                    FlowKind::ConditionalJump => {
                        if let Some(target) = terminator.target {
                            if instructions.contains_key(&target) {
                                successors.push(target);
                            }
                        }
                        if let Some(fallthrough) = last.next_address() {
                            if instructions.contains_key(&fallthrough) {
                                successors.push(fallthrough);
                            }
                        }
                    }
                    FlowKind::Jump => {
                        if let Some(target) = terminator.target {
                            if instructions.contains_key(&target) {
                                successors.push(target);
                            }
                        }
                    }
                    FlowKind::Return | FlowKind::Trap | FlowKind::Invalid => {}
                    FlowKind::Normal | FlowKind::Call => {}
                }
            }
        } else if has_mips_delayed_branch(architecture, last) {
            // Without a decoded delay slot, the post-transfer edge is unknown.
        } else {
            match last.flow {
                FlowKind::ConditionalJump if is_mips_r6_conditional_link(last) => {
                    let forbidden_slot = architecture.is_mips_r6()
                        && last.annotations.iter().any(|annotation| {
                            annotation == "MIPS Release 6 compact-branch forbidden-slot fallthrough"
                                || annotation
                                    == "MIPS Release 6 compact-branch forbidden-slot unresolved"
                        });
                    if !forbidden_slot || last.target.is_some() {
                        if let Some(next) = last.next_address() {
                            if instructions.contains_key(&next) {
                                successors.push(next);
                            }
                        }
                    }
                }
                FlowKind::ConditionalJump => {
                    if let Some(target) = last.target {
                        if instructions.contains_key(&target) {
                            successors.push(target);
                        }
                    }
                    let forbidden_slot = architecture.is_mips_r6()
                        && is_mips_compact_conditional_branch(last)
                        && last.annotations.iter().any(|annotation| {
                            annotation == "MIPS Release 6 compact-branch forbidden-slot fallthrough"
                                || annotation
                                    == "MIPS Release 6 compact-branch forbidden-slot unresolved"
                        });
                    if !forbidden_slot {
                        if let Some(next) = last.next_address() {
                            if instructions.contains_key(&next) {
                                successors.push(next);
                            }
                        }
                    }
                }
                FlowKind::Jump => {
                    if let Some(target) = last.target {
                        if instructions.contains_key(&target) {
                            successors.push(target);
                        }
                    }
                }
                FlowKind::Normal | FlowKind::Call => {
                    if let Some(next) = last.next_address() {
                        if instructions.contains_key(&next) {
                            successors.push(next);
                        }
                    }
                }
                FlowKind::Return | FlowKind::Trap | FlowKind::Invalid => {}
            }
        }

        successors.sort_unstable();
        successors.dedup();
        let end = last.next_address().unwrap_or(last.address);
        blocks.push(BasicBlock {
            start: leader,
            end,
            instructions: block_instructions,
            successors,
        });
    }

    for (address, instruction) in instructions {
        if assigned.contains(address) {
            continue;
        }
        blocks.push(BasicBlock {
            start: *address,
            end: instruction.next_address().unwrap_or(*address),
            instructions: vec![instruction.clone()],
            successors: Vec::new(),
        });
    }
    blocks.sort_by_key(|block| block.start);
    blocks
}

#[cfg(test)]
mod tests {
    #[test]
    fn data_reference_into_string_extent_resolves_and_is_not_an_import() {
        let symbols = vec![DataSymbol {
            address: 0x5000,
            name: "string:application configuration".to_string(),
            size: Some(31),
        }];
        let reference = find_data_symbol_at(&symbols, 0x5008).unwrap();
        assert_eq!(reference.address, 0x5000);
        assert!(reference.name.starts_with("string:"));
        assert!(find_import_symbol_at(&symbols, 0x5008).is_none());
    }

    #[test]
    fn import_lookup_requires_exact_iat_address() {
        let symbols = vec![DataSymbol {
            address: 0x6000,
            name: "KERNEL32.dll!CreateFileW".to_string(),
            size: None,
        }];
        assert!(find_import_symbol_at(&symbols, 0x6000).is_some());
        assert!(find_import_symbol_at(&symbols, 0x6001).is_none());
    }


    use super::{
        analyze_image, build_function, form_basic_blocks, FunctionBuildContext, FunctionSeed,
    };
    use crate::disasm::engine::{DecodedInstruction, DisassemblyBackend, DisassemblyError};
    use crate::disasm::model::ExecutableImage;
    use crate::disasm::model::{
        AnalysisLimits, CodeRegion, DisasmArchitecture, Endianness, FlowKind, FunctionSymbol,
        Instruction, XrefKind,
    };
    use std::collections::{BTreeMap, HashMap, HashSet};

    struct FixtureDecoder {
        instructions: BTreeMap<u64, Instruction>,
    }

    impl DisassemblyBackend for FixtureDecoder {
        fn decode_one(
            &self,
            _bytes: &[u8],
            file_offset: u64,
            address: u64,
        ) -> Result<Option<DecodedInstruction>, DisassemblyError> {
            Ok(self
                .instructions
                .get(&address)
                .cloned()
                .map(|mut instruction| {
                    instruction.file_offset = file_offset;
                    DecodedInstruction {
                        instruction,
                        data_references: Vec::new(),
                    }
                }))
        }
    }

    fn instruction(address: u64, flow: FlowKind, target: Option<u64>) -> Instruction {
        Instruction {
            file_offset: address - 0x1000,
            address,
            size: 1,
            instruction_id: 0,
            bytes: vec![0x90],
            mnemonic: "test".to_string(),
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

    fn mips_diamond_instructions(right_high: u64) -> BTreeMap<u64, Instruction> {
        let mut branch = instruction(0x1000, FlowKind::ConditionalJump, Some(0x1018));
        branch.size = 4;
        let mut branch_slot = instruction(0x1004, FlowKind::Normal, None);
        branch_slot.size = 4;
        branch_slot.mnemonic = "nop".to_string();
        let mut left_lui = instruction(0x1008, FlowKind::Normal, None);
        left_lui.size = 4;
        left_lui.mnemonic = "lui".to_string();
        left_lui.operands = "$t9, 0x40".to_string();
        left_lui.registers_written = vec!["t9".to_string()];
        let mut left_ori = instruction(0x100C, FlowKind::Normal, None);
        left_ori.size = 4;
        left_ori.mnemonic = "ori".to_string();
        left_ori.operands = "$t9, $t9, 0x1234".to_string();
        left_ori.registers_written = vec!["t9".to_string()];
        let mut left_jump = instruction(0x1010, FlowKind::Jump, Some(0x1028));
        left_jump.size = 4;
        let mut left_jump_slot = instruction(0x1014, FlowKind::Normal, None);
        left_jump_slot.size = 4;
        left_jump_slot.mnemonic = "nop".to_string();
        let mut right_lui = instruction(0x1018, FlowKind::Normal, None);
        right_lui.size = 4;
        right_lui.mnemonic = "lui".to_string();
        right_lui.operands = format!("$t9, 0x{right_high:X}");
        right_lui.registers_written = vec!["t9".to_string()];
        let mut right_ori = instruction(0x101C, FlowKind::Normal, None);
        right_ori.size = 4;
        right_ori.mnemonic = "ori".to_string();
        right_ori.operands = "$t9, $t9, 0x1234".to_string();
        right_ori.registers_written = vec!["t9".to_string()];
        let mut right_jump = instruction(0x1020, FlowKind::Jump, Some(0x1028));
        right_jump.size = 4;
        let mut right_jump_slot = instruction(0x1024, FlowKind::Normal, None);
        right_jump_slot.size = 4;
        right_jump_slot.mnemonic = "nop".to_string();
        let mut indirect = instruction(0x1028, FlowKind::Jump, None);
        indirect.size = 4;
        indirect.mnemonic = "jr".to_string();
        indirect.operands = "$t9".to_string();

        BTreeMap::from([
            (0x1000, branch),
            (0x1004, branch_slot),
            (0x1008, left_lui),
            (0x100C, left_ori),
            (0x1010, left_jump),
            (0x1014, left_jump_slot),
            (0x1018, right_lui),
            (0x101C, right_ori),
            (0x1020, right_jump),
            (0x1024, right_jump_slot),
            (0x1028, indirect),
        ])
    }

    fn powerpc_diamond_data_reference_instructions(right_high: u64) -> BTreeMap<u64, Instruction> {
        let mut branch = instruction(0x2000, FlowKind::ConditionalJump, Some(0x2014));
        branch.size = 4;

        let mut left_lis = instruction(0x2004, FlowKind::Normal, None);
        left_lis.size = 4;
        left_lis.mnemonic = "lis".to_string();
        left_lis.operands = "r3, 0x1234".to_string();
        left_lis.registers_written = vec!["r3".to_string()];
        let mut left_ori = instruction(0x2008, FlowKind::Normal, None);
        left_ori.size = 4;
        left_ori.mnemonic = "ori".to_string();
        left_ori.operands = "r3, r3, 0x5678".to_string();
        left_ori.registers_written = vec!["r3".to_string()];
        let mut left_shift = instruction(0x200C, FlowKind::Normal, None);
        left_shift.size = 4;
        left_shift.mnemonic = "sldi".to_string();
        left_shift.operands = "r3, r3, 16".to_string();
        left_shift.registers_written = vec!["r3".to_string()];
        let mut left_jump = instruction(0x2010, FlowKind::Jump, Some(0x2020));
        left_jump.size = 4;

        let mut right_lis = instruction(0x2014, FlowKind::Normal, None);
        right_lis.size = 4;
        right_lis.mnemonic = "lis".to_string();
        right_lis.operands = format!("r3, 0x{right_high:X}");
        right_lis.registers_written = vec!["r3".to_string()];
        let mut right_ori = instruction(0x2018, FlowKind::Normal, None);
        right_ori.size = 4;
        right_ori.mnemonic = "ori".to_string();
        right_ori.operands = "r3, r3, 0x5678".to_string();
        right_ori.registers_written = vec!["r3".to_string()];
        let mut right_shift = instruction(0x201C, FlowKind::Normal, None);
        right_shift.size = 4;
        right_shift.mnemonic = "sldi".to_string();
        right_shift.operands = "r3, r3, 16".to_string();
        right_shift.registers_written = vec!["r3".to_string()];

        let mut load = instruction(0x2020, FlowKind::Normal, None);
        load.size = 4;
        load.mnemonic = "ld".to_string();
        load.operands = "r4, 0x20(r3)".to_string();

        BTreeMap::from([
            (0x2000, branch),
            (0x2004, left_lis),
            (0x2008, left_ori),
            (0x200C, left_shift),
            (0x2010, left_jump),
            (0x2014, right_lis),
            (0x2018, right_ori),
            (0x201C, right_shift),
            (0x2020, load),
        ])
    }

    #[test]
    fn propagates_powerpc64_data_reference_across_agreeing_cfg_paths() {
        use super::{
            propagate_register_constants, resolve_indirect_memory_data_reference_from_constants,
        };

        let instructions = powerpc_diamond_data_reference_instructions(0x1234);
        let (incoming, limited) =
            propagate_register_constants(&instructions, 0x2000, DisasmArchitecture::PowerPc64);
        assert!(!limited);
        let constants = incoming.get(&0x2020).unwrap();
        assert_eq!(constants.get("r3"), Some(&0x1234_5678_0000));
        assert_eq!(
            resolve_indirect_memory_data_reference_from_constants(
                instructions.get(&0x2020).unwrap(),
                constants,
                DisasmArchitecture::PowerPc64,
            ),
            Some(0x1234_5678_0020)
        );
    }

    #[test]
    fn leaves_powerpc64_data_reference_unresolved_when_cfg_paths_disagree() {
        use super::{
            propagate_register_constants, resolve_indirect_memory_data_reference_from_constants,
        };

        let instructions = powerpc_diamond_data_reference_instructions(0x2234);
        let (incoming, limited) =
            propagate_register_constants(&instructions, 0x2000, DisasmArchitecture::PowerPc64);
        assert!(!limited);
        let constants = incoming.get(&0x2020).unwrap();
        assert!(!constants.contains_key("r3"));
        assert_eq!(
            resolve_indirect_memory_data_reference_from_constants(
                instructions.get(&0x2020).unwrap(),
                constants,
                DisasmArchitecture::PowerPc64,
            ),
            None
        );
    }

    fn powerpc_diamond_indirect_branch_instructions(right_high: u64) -> BTreeMap<u64, Instruction> {
        let mut branch = instruction(0x3000, FlowKind::ConditionalJump, Some(0x3010));
        branch.size = 4;

        let mut left_lis = instruction(0x3004, FlowKind::Normal, None);
        left_lis.size = 4;
        left_lis.mnemonic = "lis".to_string();
        left_lis.operands = "r12, 0x40".to_string();
        left_lis.registers_written = vec!["r12".to_string()];
        let mut left_ori = instruction(0x3008, FlowKind::Normal, None);
        left_ori.size = 4;
        left_ori.mnemonic = "ori".to_string();
        left_ori.operands = "r12, r12, 0x1234".to_string();
        left_ori.registers_written = vec!["r12".to_string()];
        let mut left_jump = instruction(0x300C, FlowKind::Jump, Some(0x3020));
        left_jump.size = 4;

        let mut right_lis = instruction(0x3010, FlowKind::Normal, None);
        right_lis.size = 4;
        right_lis.mnemonic = "lis".to_string();
        right_lis.operands = format!("r12, 0x{right_high:X}");
        right_lis.registers_written = vec!["r12".to_string()];
        let mut right_ori = instruction(0x3014, FlowKind::Normal, None);
        right_ori.size = 4;
        right_ori.mnemonic = "ori".to_string();
        right_ori.operands = "r12, r12, 0x1234".to_string();
        right_ori.registers_written = vec!["r12".to_string()];
        let mut right_jump = instruction(0x3018, FlowKind::Jump, Some(0x3020));
        right_jump.size = 4;

        let mut move_to_ctr = instruction(0x3020, FlowKind::Normal, None);
        move_to_ctr.size = 4;
        move_to_ctr.mnemonic = "mtctr".to_string();
        move_to_ctr.operands = "r12".to_string();
        move_to_ctr.registers_written = vec!["ctr".to_string()];
        let mut indirect_branch = instruction(0x3024, FlowKind::Jump, None);
        indirect_branch.size = 4;
        indirect_branch.mnemonic = "bctr".to_string();

        BTreeMap::from([
            (0x3000, branch),
            (0x3004, left_lis),
            (0x3008, left_ori),
            (0x300C, left_jump),
            (0x3010, right_lis),
            (0x3014, right_ori),
            (0x3018, right_jump),
            (0x3020, move_to_ctr),
            (0x3024, indirect_branch),
        ])
    }

    #[test]
    fn resolves_powerpc64_ctr_branch_when_cfg_paths_agree() {
        use super::{
            propagate_register_constants, resolve_indirect_register_target_from_constants,
        };

        let instructions = powerpc_diamond_indirect_branch_instructions(0x40);
        let (incoming, limited) =
            propagate_register_constants(&instructions, 0x3000, DisasmArchitecture::PowerPc64);
        assert!(!limited);
        let constants = incoming.get(&0x3024).unwrap();
        assert_eq!(constants.get("ctr"), Some(&0x0040_1234));
        assert_eq!(
            resolve_indirect_register_target_from_constants(
                instructions.get(&0x3024).unwrap(),
                constants,
                DisasmArchitecture::PowerPc64,
            ),
            Some(0x0040_1234)
        );
    }

    #[test]
    fn keeps_powerpc64_ctr_branch_unresolved_when_cfg_paths_disagree() {
        use super::{
            propagate_register_constants, resolve_indirect_register_target_from_constants,
        };

        let instructions = powerpc_diamond_indirect_branch_instructions(0x50);
        let (incoming, limited) =
            propagate_register_constants(&instructions, 0x3000, DisasmArchitecture::PowerPc64);
        assert!(!limited);
        let constants = incoming.get(&0x3024).unwrap();
        assert!(!constants.contains_key("ctr"));
        assert_eq!(
            resolve_indirect_register_target_from_constants(
                instructions.get(&0x3024).unwrap(),
                constants,
                DisasmArchitecture::PowerPc64,
            ),
            None
        );
    }

    #[test]
    fn propagates_register_constants_across_diamond_when_all_paths_agree() {
        use super::{
            propagate_register_constants, resolve_indirect_register_target_from_constants,
        };

        let instructions = mips_diamond_instructions(0x40);
        let (incoming, limited) =
            propagate_register_constants(&instructions, 0x1000, DisasmArchitecture::Mips32);
        assert!(!limited);
        let join_constants = incoming.get(&0x1028).unwrap();
        assert_eq!(join_constants.get("t9"), Some(&0x0040_1234));
        assert_eq!(
            resolve_indirect_register_target_from_constants(
                instructions.get(&0x1028).unwrap(),
                join_constants,
                DisasmArchitecture::Mips32,
            ),
            Some(0x0040_1234)
        );
    }

    #[test]
    fn drops_register_constants_at_diamond_when_predecessors_disagree() {
        use super::{
            propagate_register_constants, resolve_indirect_register_target_from_constants,
        };

        let instructions = mips_diamond_instructions(0x50);
        let (incoming, limited) =
            propagate_register_constants(&instructions, 0x1000, DisasmArchitecture::Mips32);
        assert!(!limited);
        let join_constants = incoming.get(&0x1028).unwrap();
        assert!(!join_constants.contains_key("t9"));
        assert_eq!(
            resolve_indirect_register_target_from_constants(
                instructions.get(&0x1028).unwrap(),
                join_constants,
                DisasmArchitecture::Mips32,
            ),
            None
        );
    }

    #[test]
    fn drops_register_constants_across_calls_without_abi_clobber_model() {
        use super::{
            propagate_register_constants, resolve_indirect_register_target_from_constants,
        };

        let mut load = instruction(0x1800, FlowKind::Normal, None);
        load.size = 4;
        load.mnemonic = "lui".to_string();
        load.operands = "$t9, 0x40".to_string();
        load.registers_written = vec!["t9".to_string()];
        let mut call = instruction(0x1804, FlowKind::Call, Some(0x3000));
        call.size = 4;
        let mut delay_slot = instruction(0x1808, FlowKind::Normal, None);
        delay_slot.size = 4;
        delay_slot.mnemonic = "nop".to_string();
        let mut branch = instruction(0x180C, FlowKind::Jump, None);
        branch.size = 4;
        branch.mnemonic = "jr".to_string();
        branch.operands = "$t9".to_string();
        let instructions = BTreeMap::from([
            (0x1800, load),
            (0x1804, call),
            (0x1808, delay_slot),
            (0x180C, branch),
        ]);
        let (incoming, limited) =
            propagate_register_constants(&instructions, 0x1800, DisasmArchitecture::Mips32);
        assert!(!limited);
        let constants = incoming.get(&0x180C).unwrap();
        assert!(!constants.contains_key("t9"));
        assert_eq!(
            resolve_indirect_register_target_from_constants(
                instructions.get(&0x180C).unwrap(),
                constants,
                DisasmArchitecture::Mips32
            ),
            None
        );
    }

    #[test]
    fn resolves_arm_pc_register_arithmetic_only_from_known_register_constants() {
        use super::{resolve_indirect_register_target_from_constants, update_register_constants};

        let mut base = instruction(0x9000, FlowKind::Normal, None);
        base.size = 4;
        base.mnemonic = "movw".to_string();
        base.operands = "r3, #0x7000".to_string();
        base.registers_written = vec!["r3".to_string()];
        let mut constants = HashMap::new();
        update_register_constants(&base, DisasmArchitecture::Arm, &mut constants);

        let mut add_pc = instruction(0x9004, FlowKind::Jump, None);
        add_pc.size = 4;
        add_pc.mnemonic = "add".to_string();
        add_pc.operands = "pc, r3, #0x21".to_string();
        add_pc.registers_written = vec!["pc".to_string()];
        update_register_constants(&add_pc, DisasmArchitecture::Arm, &mut constants);
        assert_eq!(
            resolve_indirect_register_target_from_constants(
                &add_pc,
                &constants,
                DisasmArchitecture::Arm
            ),
            Some(0x7021)
        );

        let mut load_pc = instruction(0x9008, FlowKind::Jump, None);
        load_pc.size = 4;
        load_pc.mnemonic = "ldr".to_string();
        load_pc.operands = "pc, [r3]".to_string();
        assert_eq!(
            resolve_indirect_register_target_from_constants(
                &load_pc,
                &constants,
                DisasmArchitecture::Arm
            ),
            None,
            "a register base does not prove the pointer stored in memory"
        );
    }

    #[test]
    fn refuses_indirect_call_targets_without_symbol_or_prologue_evidence() {
        use super::is_confident_indirect_call_target;

        let regions = [CodeRegion {
            name: "untrusted-code".to_string(),
            file_offset: 0,
            virtual_address: 0xA000,
            bytes: vec![0; 0x200],
        }];
        let symbols = Vec::new();
        let known = HashSet::from([0xA000]);
        assert!(!is_confident_indirect_call_target(
            0xA100,
            DisasmArchitecture::X86_64,
            &symbols,
            &known,
            &regions,
            Endianness::Little
        ));
        assert!(is_confident_indirect_call_target(
            0xA000,
            DisasmArchitecture::X86_64,
            &symbols,
            &known,
            &regions,
            Endianness::Little
        ));
    }

    #[test]
    fn resolves_conditional_arm_transfer_suffixes_without_losing_interworking_rules() {
        use super::resolve_target_architecture;

        let mut bx = instruction(0x7200, FlowKind::Jump, None);
        bx.mnemonic = "bxeq".to_string();
        bx.operands = "r3".to_string();
        assert_eq!(
            resolve_target_architecture(
                &bx,
                0x7201,
                DisasmArchitecture::Arm,
                Some(DisasmArchitecture::Arm)
            ),
            DisasmArchitecture::Thumb
        );
        let mut blx = bx.clone();
        blx.mnemonic = "blxne".to_string();
        blx.operands = "0x7200".to_string();
        assert_eq!(
            resolve_target_architecture(
                &blx,
                0x7200,
                DisasmArchitecture::Arm,
                Some(DisasmArchitecture::Arm)
            ),
            DisasmArchitecture::Thumb
        );
        let mut ldr = bx.clone();
        ldr.mnemonic = "ldrne".to_string();
        ldr.operands = "pc, [r0]".to_string();
        assert_eq!(
            resolve_target_architecture(&ldr, 0x7201, DisasmArchitecture::Arm, None),
            DisasmArchitecture::Thumb
        );
        let mut branch = bx;
        branch.mnemonic = "blne".to_string();
        branch.operands = "0x7200".to_string();
        assert_eq!(
            resolve_target_architecture(
                &branch,
                0x7200,
                DisasmArchitecture::Thumb,
                Some(DisasmArchitecture::Arm)
            ),
            DisasmArchitecture::Thumb
        );
    }

    #[test]
    fn applies_arm_thumb_interworking_rules_before_symbol_hints() {
        use super::{normalize_code_target, resolve_target_architecture};

        let mut bx = instruction(0x7000, FlowKind::Jump, None);
        bx.mnemonic = "bx".to_string();
        bx.operands = "r3".to_string();
        assert_eq!(
            resolve_target_architecture(
                &bx,
                0x7001,
                DisasmArchitecture::Arm,
                Some(DisasmArchitecture::Arm)
            ),
            DisasmArchitecture::Thumb
        );
        assert_eq!(
            resolve_target_architecture(&bx, 0x7000, DisasmArchitecture::Thumb, None),
            DisasmArchitecture::Arm
        );

        let mut blx_imm = bx.clone();
        blx_imm.mnemonic = "blx".to_string();
        blx_imm.operands = "0x7000".to_string();
        assert_eq!(
            resolve_target_architecture(
                &blx_imm,
                0x7000,
                DisasmArchitecture::Arm,
                Some(DisasmArchitecture::Arm)
            ),
            DisasmArchitecture::Thumb
        );
        assert_eq!(
            resolve_target_architecture(&blx_imm, 0x7000, DisasmArchitecture::Thumb, None),
            DisasmArchitecture::Arm
        );

        let mut blx_reg = bx.clone();
        blx_reg.mnemonic = "blx".to_string();
        blx_reg.operands = "r3".to_string();
        assert_eq!(
            resolve_target_architecture(&blx_reg, 0x7001, DisasmArchitecture::Arm, None),
            DisasmArchitecture::Thumb
        );

        let mut load_pc = bx.clone();
        load_pc.mnemonic = "ldr".to_string();
        load_pc.operands = "pc, [r0]".to_string();
        assert_eq!(
            resolve_target_architecture(&load_pc, 0x7001, DisasmArchitecture::Arm, None),
            DisasmArchitecture::Thumb
        );
        let mut pop_pc = bx.clone();
        pop_pc.mnemonic = "pop".to_string();
        pop_pc.operands = "{r4, pc}".to_string();
        assert_eq!(
            resolve_target_architecture(&pop_pc, 0x7000, DisasmArchitecture::Thumb, None),
            DisasmArchitecture::Arm
        );

        let mut b = bx.clone();
        b.mnemonic = "b".to_string();
        b.operands = "0x7000".to_string();
        assert_eq!(
            resolve_target_architecture(
                &b,
                0x7000,
                DisasmArchitecture::Thumb,
                Some(DisasmArchitecture::Arm)
            ),
            DisasmArchitecture::Thumb
        );
        let mut bl = b.clone();
        bl.mnemonic = "bl".to_string();
        assert_eq!(
            resolve_target_architecture(
                &bl,
                0x7000,
                DisasmArchitecture::Arm,
                Some(DisasmArchitecture::Thumb)
            ),
            DisasmArchitecture::Arm
        );

        let mut mov_pc = bx.clone();
        mov_pc.mnemonic = "mov".to_string();
        mov_pc.operands = "pc, r3".to_string();
        assert_eq!(
            resolve_target_architecture(&mov_pc, 0x7001, DisasmArchitecture::Arm, None),
            DisasmArchitecture::Thumb
        );
        assert_eq!(
            normalize_code_target(0x7001, DisasmArchitecture::Thumb),
            0x7000
        );
    }

    #[test]
    fn normalizes_indirect_targets_for_riscv_and_arm_interworking() {
        use super::{normalize_code_target, resolve_target_architecture};

        assert_eq!(
            normalize_code_target(0x1235, DisasmArchitecture::RiscV64),
            0x1234
        );
        assert_eq!(
            normalize_code_target(0x1_0001, DisasmArchitecture::RiscV32),
            0x1_0000
        );
        assert_eq!(
            normalize_code_target(0x1235, DisasmArchitecture::Aarch64),
            0x1235
        );
        let mut bx = instruction(0x7000, FlowKind::Jump, None);
        bx.mnemonic = "bx".to_string();
        bx.operands = "r3".to_string();
        assert_eq!(
            resolve_target_architecture(&bx, 0x7001, DisasmArchitecture::Arm, None),
            DisasmArchitecture::Thumb
        );
        assert_eq!(
            resolve_target_architecture(
                &bx,
                0x7001,
                DisasmArchitecture::Arm,
                Some(DisasmArchitecture::Arm)
            ),
            DisasmArchitecture::Thumb
        );
        assert_eq!(
            resolve_target_architecture(&bx, 0x7000, DisasmArchitecture::Thumb, None),
            DisasmArchitecture::Arm
        );
        let mut blx = bx.clone();
        blx.mnemonic = "blx".to_string();
        blx.operands = "0x7000".to_string();
        assert_eq!(
            resolve_target_architecture(&blx, 0x7000, DisasmArchitecture::Arm, None),
            DisasmArchitecture::Thumb
        );
        let mut branch = bx.clone();
        branch.mnemonic = "b".to_string();
        branch.operands = "0x7000".to_string();
        assert_eq!(
            resolve_target_architecture(&branch, 0x7000, DisasmArchitecture::Thumb, None),
            DisasmArchitecture::Thumb
        );
    }

    #[test]
    fn resolves_architecture_specific_indirect_call_and_branch_registers() {
        use super::resolve_indirect_register_target;

        let mut mips_lui = instruction(0x1000, FlowKind::Normal, None);
        mips_lui.size = 4;
        mips_lui.mnemonic = "lui".to_string();
        mips_lui.operands = "$t9, 0x40".to_string();
        mips_lui.registers_written = vec!["t9".to_string()];
        let mut mips_ori = instruction(0x1004, FlowKind::Normal, None);
        mips_ori.size = 4;
        mips_ori.mnemonic = "ori".to_string();
        mips_ori.operands = "$t9, $t9, 0x1234".to_string();
        mips_ori.registers_written = vec!["t9".to_string()];
        let mips_previous = BTreeMap::from([(0x1000, mips_lui), (0x1004, mips_ori)]);
        let mut mips_branch = instruction(0x1008, FlowKind::Jump, None);
        mips_branch.size = 4;
        mips_branch.mnemonic = "jr".to_string();
        mips_branch.operands = "$t9".to_string();
        assert_eq!(
            resolve_indirect_register_target(
                &mips_branch,
                &mips_previous,
                DisasmArchitecture::Mips32
            ),
            Some(0x0040_1234)
        );

        let mut ppc_lis = instruction(0x2000, FlowKind::Normal, None);
        ppc_lis.size = 4;
        ppc_lis.mnemonic = "lis".to_string();
        ppc_lis.operands = "r12, 0x40".to_string();
        ppc_lis.registers_written = vec!["r12".to_string()];
        let mut ppc_ori = instruction(0x2004, FlowKind::Normal, None);
        ppc_ori.size = 4;
        ppc_ori.mnemonic = "ori".to_string();
        ppc_ori.operands = "r12, r12, 0x1234".to_string();
        ppc_ori.registers_written = vec!["r12".to_string()];
        let mut ppc_mtctr = instruction(0x2008, FlowKind::Normal, None);
        ppc_mtctr.size = 4;
        ppc_mtctr.mnemonic = "mtctr".to_string();
        ppc_mtctr.operands = "r12".to_string();
        ppc_mtctr.registers_written = vec!["ctr".to_string()];
        let ppc_previous =
            BTreeMap::from([(0x2000, ppc_lis), (0x2004, ppc_ori), (0x2008, ppc_mtctr)]);
        let mut ppc_branch = instruction(0x200C, FlowKind::Jump, None);
        ppc_branch.size = 4;
        ppc_branch.mnemonic = "bctr".to_string();
        assert_eq!(
            resolve_indirect_register_target(
                &ppc_branch,
                &ppc_previous,
                DisasmArchitecture::PowerPc32
            ),
            Some(0x0040_1234)
        );

        let mut arm_movw = instruction(0x3000, FlowKind::Normal, None);
        arm_movw.size = 4;
        arm_movw.mnemonic = "movw".to_string();
        arm_movw.operands = "r3, #0x1234".to_string();
        arm_movw.registers_written = vec!["r3".to_string()];
        let mut arm_movt = instruction(0x3004, FlowKind::Normal, None);
        arm_movt.size = 4;
        arm_movt.mnemonic = "movt".to_string();
        arm_movt.operands = "r3, #0x40".to_string();
        arm_movt.registers_written = vec!["r3".to_string()];
        let arm_previous = BTreeMap::from([(0x3000, arm_movw), (0x3004, arm_movt)]);
        let mut arm_branch = instruction(0x3008, FlowKind::Call, None);
        arm_branch.size = 4;
        arm_branch.mnemonic = "blx".to_string();
        arm_branch.operands = "r3".to_string();
        assert_eq!(
            resolve_indirect_register_target(&arm_branch, &arm_previous, DisasmArchitecture::Arm),
            Some(0x0040_1234)
        );

        let mut a64_movz = instruction(0x4000, FlowKind::Normal, None);
        a64_movz.size = 4;
        a64_movz.mnemonic = "movz".to_string();
        a64_movz.operands = "x16, #0x1234".to_string();
        a64_movz.registers_written = vec!["x16".to_string()];
        let mut a64_movk = instruction(0x4004, FlowKind::Normal, None);
        a64_movk.size = 4;
        a64_movk.mnemonic = "movk".to_string();
        a64_movk.operands = "x16, #0x40, lsl #16".to_string();
        a64_movk.registers_written = vec!["x16".to_string()];
        let a64_previous = BTreeMap::from([(0x4000, a64_movz), (0x4004, a64_movk)]);
        let mut a64_branch = instruction(0x4008, FlowKind::Call, None);
        a64_branch.size = 4;
        a64_branch.mnemonic = "blr".to_string();
        a64_branch.operands = "x16".to_string();
        assert_eq!(
            resolve_indirect_register_target(
                &a64_branch,
                &a64_previous,
                DisasmArchitecture::Aarch64
            ),
            Some(0x0040_1234)
        );

        let mut riscv_lui = instruction(0x5000, FlowKind::Normal, None);
        riscv_lui.size = 4;
        riscv_lui.mnemonic = "lui".to_string();
        riscv_lui.operands = "t0, 0x400".to_string();
        riscv_lui.registers_written = vec!["t0".to_string()];
        let mut riscv_addi = instruction(0x5004, FlowKind::Normal, None);
        riscv_addi.size = 4;
        riscv_addi.mnemonic = "addi".to_string();
        riscv_addi.operands = "t0, t0, 0x1234".to_string();
        riscv_addi.registers_written = vec!["t0".to_string()];
        let riscv_previous = BTreeMap::from([(0x5000, riscv_lui), (0x5004, riscv_addi)]);
        let mut riscv_jalr = instruction(0x5008, FlowKind::Jump, None);
        riscv_jalr.size = 4;
        riscv_jalr.mnemonic = "jalr".to_string();
        riscv_jalr.operands = "zero, t0, 0".to_string();
        assert_eq!(
            resolve_indirect_register_target(
                &riscv_jalr,
                &riscv_previous,
                DisasmArchitecture::RiscV32
            ),
            Some(0x0040_1234)
        );

        let broken_chain = BTreeMap::from([
            (0x1000, instruction(0x1000, FlowKind::Normal, None)),
            (0x1004, instruction(0x1004, FlowKind::Jump, Some(0x1008))),
        ]);
        assert_eq!(
            resolve_indirect_register_target(
                &mips_branch,
                &broken_chain,
                DisasmArchitecture::Mips32
            ),
            None
        );
    }

    #[test]
    fn resolves_mips_and_powerpc_register_based_data_references() {
        use super::resolve_indirect_memory_data_reference;

        let mut mips_lui = instruction(0x1000, FlowKind::Normal, None);
        mips_lui.size = 4;
        mips_lui.mnemonic = "lui".to_string();
        mips_lui.operands = "$t0, 0x40".to_string();
        mips_lui.registers_written = vec!["t0".to_string()];
        let mut mips_addiu = instruction(0x1004, FlowKind::Normal, None);
        mips_addiu.size = 4;
        mips_addiu.mnemonic = "addiu".to_string();
        mips_addiu.operands = "$t0, $t0, 0x1234".to_string();
        mips_addiu.registers_written = vec!["t0".to_string()];
        let mips_previous = BTreeMap::from([(0x1000, mips_lui), (0x1004, mips_addiu)]);
        let mut mips_load = instruction(0x1008, FlowKind::Normal, None);
        mips_load.mnemonic = "lw".to_string();
        mips_load.operands = "$v0, 0x20($t0)".to_string();
        assert_eq!(
            resolve_indirect_memory_data_reference(
                &mips_load,
                &mips_previous,
                DisasmArchitecture::Mips32
            ),
            Some(0x0040_1254)
        );

        let mut ppc_lis = instruction(0x2000, FlowKind::Normal, None);
        ppc_lis.size = 4;
        ppc_lis.mnemonic = "lis".to_string();
        ppc_lis.operands = "r3, 0x40".to_string();
        ppc_lis.registers_written = vec!["r3".to_string()];
        let mut ppc_addi = instruction(0x2004, FlowKind::Normal, None);
        ppc_addi.size = 4;
        ppc_addi.mnemonic = "addi".to_string();
        ppc_addi.operands = "r3, r3, 0x1234".to_string();
        ppc_addi.registers_written = vec!["r3".to_string()];
        let ppc_previous = BTreeMap::from([(0x2000, ppc_lis), (0x2004, ppc_addi)]);
        let mut ppc_load = instruction(0x2008, FlowKind::Normal, None);
        ppc_load.mnemonic = "lwz".to_string();
        ppc_load.operands = "r4, 0x20(r3)".to_string();
        assert_eq!(
            resolve_indirect_memory_data_reference(
                &ppc_load,
                &ppc_previous,
                DisasmArchitecture::PowerPc32
            ),
            Some(0x0040_1254)
        );
    }

    #[test]
    fn resolves_64_bit_mips_and_powerpc_register_based_data_references() {
        use super::resolve_indirect_memory_data_reference;

        let mut mips_lui = instruction(0x6000, FlowKind::Normal, None);
        mips_lui.size = 4;
        mips_lui.mnemonic = "lui".to_string();
        mips_lui.operands = "$t0, 0x1234".to_string();
        mips_lui.registers_written = vec!["t0".to_string()];
        let mut mips_ori = instruction(0x6004, FlowKind::Normal, None);
        mips_ori.size = 4;
        mips_ori.mnemonic = "ori".to_string();
        mips_ori.operands = "$t0, $t0, 0x5678".to_string();
        mips_ori.registers_written = vec!["t0".to_string()];
        let mut mips_shift = instruction(0x6008, FlowKind::Normal, None);
        mips_shift.size = 4;
        mips_shift.mnemonic = "dsll".to_string();
        mips_shift.operands = "$t0, $t0, 16".to_string();
        mips_shift.registers_written = vec!["t0".to_string()];
        let mut mips_add = instruction(0x600C, FlowKind::Normal, None);
        mips_add.size = 4;
        mips_add.mnemonic = "daddiu".to_string();
        mips_add.operands = "$t0, $t0, 0x1234".to_string();
        mips_add.registers_written = vec!["t0".to_string()];
        let mips_previous = BTreeMap::from([
            (0x6000, mips_lui),
            (0x6004, mips_ori),
            (0x6008, mips_shift),
            (0x600C, mips_add),
        ]);
        let mut mips_load = instruction(0x6010, FlowKind::Normal, None);
        mips_load.mnemonic = "ld".to_string();
        mips_load.operands = "$v0, 0x20($t0)".to_string();
        assert_eq!(
            resolve_indirect_memory_data_reference(
                &mips_load,
                &mips_previous,
                DisasmArchitecture::Mips64
            ),
            Some(0x1234_5678_1254)
        );

        let mut ppc_lis = instruction(0x7000, FlowKind::Normal, None);
        ppc_lis.size = 4;
        ppc_lis.mnemonic = "lis".to_string();
        ppc_lis.operands = "r3, 0x1234".to_string();
        ppc_lis.registers_written = vec!["r3".to_string()];
        let mut ppc_ori = instruction(0x7004, FlowKind::Normal, None);
        ppc_ori.size = 4;
        ppc_ori.mnemonic = "ori".to_string();
        ppc_ori.operands = "r3, r3, 0x5678".to_string();
        ppc_ori.registers_written = vec!["r3".to_string()];
        let mut ppc_shift = instruction(0x7008, FlowKind::Normal, None);
        ppc_shift.size = 4;
        ppc_shift.mnemonic = "sldi".to_string();
        ppc_shift.operands = "r3, r3, 16".to_string();
        ppc_shift.registers_written = vec!["r3".to_string()];
        let ppc_previous =
            BTreeMap::from([(0x7000, ppc_lis), (0x7004, ppc_ori), (0x7008, ppc_shift)]);
        let mut ppc_load = instruction(0x700C, FlowKind::Normal, None);
        ppc_load.mnemonic = "ld".to_string();
        ppc_load.operands = "r4, 0x20(r3)".to_string();
        assert_eq!(
            resolve_indirect_memory_data_reference(
                &ppc_load,
                &ppc_previous,
                DisasmArchitecture::PowerPc64
            ),
            Some(0x1234_5678_0020)
        );
    }

    #[test]
    fn sign_extends_64_bit_mips_and_powerpc_high_immediates() {
        use super::resolve_indirect_memory_data_reference;

        let mut mips_lui = instruction(0x8000, FlowKind::Normal, None);
        mips_lui.size = 4;
        mips_lui.mnemonic = "lui".to_string();
        mips_lui.operands = "$t0, 0xFFFF".to_string();
        mips_lui.registers_written = vec!["t0".to_string()];
        let mips_previous = BTreeMap::from([(0x8000, mips_lui)]);
        let mut mips_load = instruction(0x8004, FlowKind::Normal, None);
        mips_load.mnemonic = "ld".to_string();
        mips_load.operands = "$v0, 0($t0)".to_string();
        assert_eq!(
            resolve_indirect_memory_data_reference(
                &mips_load,
                &mips_previous,
                DisasmArchitecture::Mips64
            ),
            Some(0xFFFF_FFFF_FFFF_0000)
        );

        let mut ppc_lis = instruction(0x9000, FlowKind::Normal, None);
        ppc_lis.size = 4;
        ppc_lis.mnemonic = "lis".to_string();
        ppc_lis.operands = "r3, -1".to_string();
        ppc_lis.registers_written = vec!["r3".to_string()];
        let ppc_previous = BTreeMap::from([(0x9000, ppc_lis)]);
        let mut ppc_load = instruction(0x9004, FlowKind::Normal, None);
        ppc_load.mnemonic = "ld".to_string();
        ppc_load.operands = "r4, 0(r3)".to_string();
        assert_eq!(
            resolve_indirect_memory_data_reference(
                &ppc_load,
                &ppc_previous,
                DisasmArchitecture::PowerPc64
            ),
            Some(0xFFFF_FFFF_FFFF_0000)
        );
    }

    #[test]
    fn resolves_aarch64_adrp_page_base_before_add() {
        use super::straight_line_register_constants_before;

        let mut adrp = instruction(0xA000, FlowKind::Normal, None);
        adrp.size = 4;
        adrp.mnemonic = "adrp".to_string();
        adrp.operands = "x0, #0x12345000".to_string();
        adrp.registers_written = vec!["x0".to_string()];
        let mut add = instruction(0xA004, FlowKind::Normal, None);
        add.size = 4;
        add.mnemonic = "add".to_string();
        add.operands = "x0, x0, #0x678".to_string();
        add.registers_written = vec!["x0".to_string()];
        let previous = BTreeMap::from([(0xA000, adrp), (0xA004, add)]);
        let load = instruction(0xA008, FlowKind::Normal, None);
        assert_eq!(
            straight_line_register_constants_before(&load, &previous, DisasmArchitecture::Aarch64)
                .get("x0"),
            Some(&0x1234_5678)
        );
    }

    #[test]
    fn splits_conditional_control_flow_into_blocks_with_two_successors() {
        let instructions = BTreeMap::from([
            (
                0x1000,
                instruction(0x1000, FlowKind::ConditionalJump, Some(0x1003)),
            ),
            (0x1001, instruction(0x1001, FlowKind::Return, None)),
            (0x1003, instruction(0x1003, FlowKind::Return, None)),
        ]);
        let blocks = form_basic_blocks(&instructions, DisasmArchitecture::X86_64);
        let entry = blocks.iter().find(|block| block.start == 0x1000).unwrap();
        assert_eq!(entry.successors, vec![0x1001, 0x1003]);
        assert_eq!(blocks.len(), 3);
    }

    #[test]
    fn recovers_and_decodes_indirect_branch_target_after_cfg_constant_merge() {
        let mut branch = instruction(0x5000, FlowKind::ConditionalJump, Some(0x5018));
        branch.size = 4;
        branch.mnemonic = "beq".to_string();
        let mut branch_slot = instruction(0x5004, FlowKind::Normal, None);
        branch_slot.size = 4;
        branch_slot.mnemonic = "nop".to_string();

        let mut left_lui = instruction(0x5008, FlowKind::Normal, None);
        left_lui.size = 4;
        left_lui.mnemonic = "lui".to_string();
        left_lui.operands = "$t9, 0".to_string();
        left_lui.registers_written = vec!["t9".to_string()];
        let mut left_ori = instruction(0x500C, FlowKind::Normal, None);
        left_ori.size = 4;
        left_ori.mnemonic = "ori".to_string();
        left_ori.operands = "$t9, $t9, 0x5038".to_string();
        left_ori.registers_written = vec!["t9".to_string()];
        let mut left_jump = instruction(0x5010, FlowKind::Jump, Some(0x5028));
        left_jump.size = 4;
        left_jump.mnemonic = "j".to_string();
        let mut left_jump_slot = instruction(0x5014, FlowKind::Normal, None);
        left_jump_slot.size = 4;
        left_jump_slot.mnemonic = "nop".to_string();

        let mut right_lui = instruction(0x5018, FlowKind::Normal, None);
        right_lui.size = 4;
        right_lui.mnemonic = "lui".to_string();
        right_lui.operands = "$t9, 0".to_string();
        right_lui.registers_written = vec!["t9".to_string()];
        let mut right_ori = instruction(0x501C, FlowKind::Normal, None);
        right_ori.size = 4;
        right_ori.mnemonic = "ori".to_string();
        right_ori.operands = "$t9, $t9, 0x5038".to_string();
        right_ori.registers_written = vec!["t9".to_string()];
        let mut right_jump = instruction(0x5020, FlowKind::Jump, Some(0x5028));
        right_jump.size = 4;
        right_jump.mnemonic = "j".to_string();
        let mut right_jump_slot = instruction(0x5024, FlowKind::Normal, None);
        right_jump_slot.size = 4;
        right_jump_slot.mnemonic = "nop".to_string();

        let mut indirect_jump = instruction(0x5028, FlowKind::Jump, None);
        indirect_jump.size = 4;
        indirect_jump.mnemonic = "jr".to_string();
        indirect_jump.operands = "$t9".to_string();
        let mut indirect_slot = instruction(0x502C, FlowKind::Normal, None);
        indirect_slot.size = 4;
        indirect_slot.mnemonic = "nop".to_string();

        let mut recovered_entry = instruction(0x5038, FlowKind::Normal, None);
        recovered_entry.size = 4;
        recovered_entry.mnemonic = "addiu".to_string();
        let mut recovered_return = instruction(0x503C, FlowKind::Return, None);
        recovered_return.size = 4;
        recovered_return.mnemonic = "jr".to_string();
        recovered_return.operands = "$ra".to_string();
        let mut recovered_return_slot = instruction(0x5040, FlowKind::Normal, None);
        recovered_return_slot.size = 4;
        recovered_return_slot.mnemonic = "nop".to_string();

        let decoder = FixtureDecoder {
            instructions: BTreeMap::from([
                (0x5000, branch),
                (0x5004, branch_slot),
                (0x5008, left_lui),
                (0x500C, left_ori),
                (0x5010, left_jump),
                (0x5014, left_jump_slot),
                (0x5018, right_lui),
                (0x501C, right_ori),
                (0x5020, right_jump),
                (0x5024, right_jump_slot),
                (0x5028, indirect_jump),
                (0x502C, indirect_slot),
                (0x5038, recovered_entry),
                (0x503C, recovered_return),
                (0x5040, recovered_return_slot),
            ]),
        };
        let mut code_bytes = vec![0; 0x44];
        code_bytes[0x38..0x3C].copy_from_slice(&0x27BD_FFE0_u32.to_le_bytes());
        let regions = [CodeRegion {
            name: "synthetic-mips-code".to_string(),
            file_offset: 0,
            virtual_address: 0x5000,
            bytes: code_bytes,
        }];
        let symbols = Vec::new();
        let data_symbols = Vec::new();
        let known_function_starts = HashSet::from([0x5000]);
        let context = FunctionBuildContext {
            decoder: &decoder,
            alternate_decoder: None,
            alternate_architecture: None,
            regions: &regions,
            symbols: &symbols,
            data_symbols: &data_symbols,
            known_function_starts: &known_function_starts,
            image_architecture: DisasmArchitecture::Mips32,
            endianness: Endianness::Little,
        };
        let seed = FunctionSeed {
            address: 0x5000,
            name: "indirect_recovery_fixture".to_string(),
            source: "test".to_string(),
            declared_size: Some(0x44),
            architecture: Some(DisasmArchitecture::Mips32),
        };

        let build = build_function(&context, &seed, 64);
        assert!(
            build.instructions.contains_key(&0x5038),
            "the CFG-resolved target block must be decoded"
        );
        assert_eq!(
            build.instructions.get(&0x5028).and_then(|item| item.target),
            Some(0x5038)
        );
        assert!(build.cross_references.iter().any(|reference| {
            reference.from == 0x5028 && reference.to == 0x5038 && reference.kind == XrefKind::Branch
        }));
        assert!(
            !build.diagnostics.iter().any(|diagnostic| diagnostic
                .contains("at 0x5028; target unresolved after CFG constant propagation")),
            "resolved indirect branches must not retain stale unresolved diagnostics"
        );
        assert!(!build.instructions[&0x5028]
            .annotations
            .iter()
            .any(|annotation| annotation == "indirect jump target unresolved"));

        let blocks = form_basic_blocks(&build.instructions, DisasmArchitecture::Mips32);
        let indirect_block = blocks.iter().find(|block| block.start == 0x5028).unwrap();
        assert_eq!(indirect_block.successors, vec![0x5038]);
    }

    #[test]
    fn follows_arm_bx_into_thumb_state_with_an_alternate_decoder() {
        let mut bx = instruction(0x8000, FlowKind::Jump, Some(0x8005));
        bx.size = 4;
        bx.mnemonic = "bx".to_string();
        bx.operands = "r3".to_string();
        let mut thumb_return = instruction(0x8004, FlowKind::Return, None);
        thumb_return.size = 2;
        thumb_return.mnemonic = "bx".to_string();
        thumb_return.operands = "lr".to_string();

        let decoder = FixtureDecoder {
            instructions: BTreeMap::from([(0x8000, bx), (0x8004, thumb_return)]),
        };
        let regions = [CodeRegion {
            name: "mixed-arm-thumb".to_string(),
            file_offset: 0,
            virtual_address: 0x8000,
            bytes: vec![0; 0x10],
        }];
        let symbols = Vec::new();
        let data_symbols = Vec::new();
        let known_function_starts = HashSet::from([0x8000]);
        let context = FunctionBuildContext {
            decoder: &decoder,
            alternate_decoder: Some(&decoder),
            alternate_architecture: Some(DisasmArchitecture::Thumb),
            regions: &regions,
            symbols: &symbols,
            data_symbols: &data_symbols,
            known_function_starts: &known_function_starts,
            image_architecture: DisasmArchitecture::Arm,
            endianness: Endianness::Little,
        };
        let seed = FunctionSeed {
            address: 0x8000,
            name: "arm_thumb_interworking".to_string(),
            source: "test".to_string(),
            declared_size: Some(0x10),
            architecture: Some(DisasmArchitecture::Arm),
        };
        let build = build_function(&context, &seed, 8);
        let target = build.instructions.get(&0x8004).unwrap();
        assert!(target.annotations.iter().any(|annotation| {
            annotation == "decoded in Thumb state after an interworking control transfer"
        }));
    }

    #[test]
    fn refuses_to_decode_one_address_in_two_arm_thumb_states() {
        let mut branch = instruction(0x8100, FlowKind::ConditionalJump, Some(0x8110));
        branch.size = 4;
        branch.mnemonic = "bne".to_string();
        let mut thumb_bx = instruction(0x8104, FlowKind::Jump, Some(0x8121));
        thumb_bx.size = 4;
        thumb_bx.mnemonic = "bx".to_string();
        thumb_bx.operands = "r3".to_string();
        let mut arm_bx = instruction(0x8110, FlowKind::Jump, Some(0x8120));
        arm_bx.size = 4;
        arm_bx.mnemonic = "bx".to_string();
        arm_bx.operands = "r3".to_string();
        let thumb_target = instruction(0x8120, FlowKind::Return, None);
        let decoder = FixtureDecoder {
            instructions: BTreeMap::from([
                (0x8100, branch),
                (0x8104, thumb_bx),
                (0x8110, arm_bx),
                (0x8120, thumb_target),
            ]),
        };
        let regions = [CodeRegion {
            name: "state-conflict".to_string(),
            file_offset: 0,
            virtual_address: 0x8100,
            bytes: vec![0; 0x40],
        }];
        let symbols = Vec::new();
        let data_symbols = Vec::new();
        let known_function_starts = HashSet::from([0x8100]);
        let context = FunctionBuildContext {
            decoder: &decoder,
            alternate_decoder: Some(&decoder),
            alternate_architecture: Some(DisasmArchitecture::Thumb),
            regions: &regions,
            symbols: &symbols,
            data_symbols: &data_symbols,
            known_function_starts: &known_function_starts,
            image_architecture: DisasmArchitecture::Arm,
            endianness: Endianness::Little,
        };
        let seed = FunctionSeed {
            address: 0x8100,
            name: "arm_thumb_state_conflict".to_string(),
            source: "test".to_string(),
            declared_size: Some(0x40),
            architecture: Some(DisasmArchitecture::Arm),
        };
        let build = build_function(&context, &seed, 16);
        assert!(build.diagnostics.iter().any(|diagnostic| {
            diagnostic.contains("reached in both") && diagnostic.contains("ambiguous mixed-state")
        }));
    }

    #[test]
    fn branch_likely_shared_slot_preserves_taken_and_independent_fallthrough_edges() {
        let mut independent_branch = instruction(0x5FF0, FlowKind::ConditionalJump, Some(0x6004));
        independent_branch.size = 4;
        independent_branch.mnemonic = "beq".to_string();
        let mut independent_delay = instruction(0x5FF4, FlowKind::Normal, None);
        independent_delay.size = 4;
        let mut branch_likely = instruction(0x6000, FlowKind::ConditionalJump, Some(0x6020));
        branch_likely.size = 4;
        branch_likely.mnemonic = "beql".to_string();
        let mut shared_slot = instruction(0x6004, FlowKind::Normal, None);
        shared_slot.size = 4;
        let mut independent_fallthrough = instruction(0x6008, FlowKind::Return, None);
        independent_fallthrough.size = 4;
        let mut taken_target = instruction(0x6020, FlowKind::Return, None);
        taken_target.size = 4;
        let instructions = BTreeMap::from([
            (0x5FF0, independent_branch),
            (0x5FF4, independent_delay),
            (0x6000, branch_likely),
            (0x6004, shared_slot),
            (0x6008, independent_fallthrough),
            (0x6020, taken_target),
        ]);

        let blocks = form_basic_blocks(&instructions, DisasmArchitecture::Mips32);
        let shared = blocks.iter().find(|block| block.start == 0x6004).unwrap();
        assert_eq!(shared.successors, vec![0x6008, 0x6020]);
        assert_eq!(shared.edge_kind(0x6020), "branch_likely_taken");
        assert_eq!(shared.edge_kind(0x6008), "fallthrough");
    }

    #[test]
    fn branch_likely_shared_slot_ignores_invalid_independent_delay_slot_entries() {
        let mut invalid_predecessor = instruction(0x5FE8, FlowKind::ConditionalJump, Some(0x6004));
        invalid_predecessor.size = 4;
        invalid_predecessor.mnemonic = "beq".to_string();
        let mut invalid_delay_slot = instruction(0x5FEC, FlowKind::Return, None);
        invalid_delay_slot.size = 4;
        let mut branch_likely = instruction(0x6000, FlowKind::ConditionalJump, Some(0x6020));
        branch_likely.size = 4;
        branch_likely.mnemonic = "beql".to_string();
        let mut shared_slot = instruction(0x6004, FlowKind::Normal, None);
        shared_slot.size = 4;
        let mut independent_fallthrough = instruction(0x6008, FlowKind::Return, None);
        independent_fallthrough.size = 4;
        let mut taken_target = instruction(0x6020, FlowKind::Return, None);
        taken_target.size = 4;
        let instructions = BTreeMap::from([
            (0x5FE8, invalid_predecessor),
            (0x5FEC, invalid_delay_slot),
            (0x6000, branch_likely),
            (0x6004, shared_slot),
            (0x6008, independent_fallthrough),
            (0x6020, taken_target),
        ]);

        let blocks = form_basic_blocks(&instructions, DisasmArchitecture::Mips32);
        let shared = blocks.iter().find(|block| block.start == 0x6004).unwrap();
        assert_eq!(shared.successors, vec![0x6020]);
        assert!(!blocks
            .iter()
            .find(|block| block.start == 0x6008)
            .unwrap()
            .instructions
            .is_empty());
    }

    #[test]
    fn branch_likely_delay_slot_keeps_fallthrough_for_independent_entries() {
        use super::mips_delay_slot_successors;

        let mut independent_branch = instruction(0x5FF0, FlowKind::ConditionalJump, Some(0x6004));
        independent_branch.size = 4;
        independent_branch.mnemonic = "beq".to_string();
        let mut independent_delay = instruction(0x5FF4, FlowKind::Normal, None);
        independent_delay.size = 4;
        let mut branch_likely = instruction(0x6000, FlowKind::ConditionalJump, Some(0x6020));
        branch_likely.size = 4;
        branch_likely.mnemonic = "beql".to_string();
        let mut shared_slot = instruction(0x6004, FlowKind::Normal, None);
        shared_slot.size = 4;
        let instructions = BTreeMap::from([
            (0x5FF0, independent_branch),
            (0x5FF4, independent_delay),
            (0x6000, branch_likely),
            (0x6004, shared_slot),
        ]);

        let successors = mips_delay_slot_successors(&instructions, DisasmArchitecture::Mips32);
        assert_eq!(successors.get(&0x6004), Some(&vec![0x6008, 0x6020]));
    }

    #[test]
    fn mips_branch_likely_annuls_the_slot_on_the_not_taken_path() {
        use super::propagate_register_constants;

        let mut branch = instruction(0x6000, FlowKind::ConditionalJump, Some(0x6020));
        branch.size = 4;
        branch.mnemonic = "beql".to_string();
        let mut delay_slot = instruction(0x6004, FlowKind::Normal, None);
        delay_slot.size = 4;
        delay_slot.mnemonic = "lui".to_string();
        delay_slot.operands = "$t0, 0x12".to_string();
        delay_slot.registers_written = vec!["t0".to_string()];
        let mut annulled_fallthrough = instruction(0x6008, FlowKind::Return, None);
        annulled_fallthrough.size = 4;
        let mut taken_target = instruction(0x6020, FlowKind::Return, None);
        taken_target.size = 4;
        let instructions = BTreeMap::from([
            (0x6000, branch),
            (0x6004, delay_slot),
            (0x6008, annulled_fallthrough),
            (0x6020, taken_target),
        ]);

        let blocks = form_basic_blocks(&instructions, DisasmArchitecture::Mips32);
        let branch_block = blocks.iter().find(|block| block.start == 0x6000).unwrap();
        assert_eq!(branch_block.instructions.len(), 1);
        assert_eq!(branch_block.successors, vec![0x6004, 0x6008]);
        assert_eq!(
            branch_block.edge_kind(0x6004),
            "conditional_taken_delay_slot"
        );
        assert_eq!(
            branch_block.edge_kind(0x6008),
            "conditional_fallthrough_annulled"
        );
        let slot_block = blocks.iter().find(|block| block.start == 0x6004).unwrap();
        assert_eq!(slot_block.instructions.len(), 1);
        assert_eq!(slot_block.successors, vec![0x6020]);
        assert_eq!(slot_block.edge_kind(0x6020), "branch_likely_taken");

        let (incoming, limited) =
            propagate_register_constants(&instructions, 0x6000, DisasmArchitecture::Mips32);
        assert!(!limited);
        assert!(
            !incoming[&0x6008].contains_key("t0"),
            "the annulled path must not execute the delay-slot write"
        );
        assert_eq!(incoming[&0x6020].get("t0"), Some(&0x0012_0000));
    }

    #[test]
    fn mips_conditional_branch_executes_delay_slot_before_taken_and_fallthrough_edges() {
        use super::propagate_register_constants;
        let mut branch = instruction(0x2000, FlowKind::ConditionalJump, Some(0x2010));
        branch.size = 4;
        branch.mnemonic = "beq".to_string();
        let mut delay_slot = instruction(0x2004, FlowKind::Normal, None);
        delay_slot.size = 4;
        delay_slot.mnemonic = "lui".to_string();
        delay_slot.operands = "$t0, 0x12".to_string();
        delay_slot.registers_written = vec!["t0".to_string()];
        let mut fallthrough = instruction(0x2008, FlowKind::Return, None);
        fallthrough.size = 4;
        let mut target = instruction(0x2010, FlowKind::Return, None);
        target.size = 4;
        let instructions = BTreeMap::from([
            (0x2000, branch),
            (0x2004, delay_slot),
            (0x2008, fallthrough),
            (0x2010, target),
        ]);

        let blocks = form_basic_blocks(&instructions, DisasmArchitecture::Mips32);
        let entry = blocks.iter().find(|block| block.start == 0x2000).unwrap();
        assert_eq!(
            entry
                .instructions
                .iter()
                .map(|item| item.address)
                .collect::<Vec<_>>(),
            vec![0x2000, 0x2004]
        );
        assert_eq!(entry.end, 0x2008);
        assert_eq!(entry.successors, vec![0x2008, 0x2010]);
        assert_eq!(entry.edge_kind(0x2010), "conditional_taken");
        assert_eq!(entry.edge_kind(0x2008), "conditional_fallthrough");

        let (incoming, limited) =
            propagate_register_constants(&instructions, 0x2000, DisasmArchitecture::Mips32);
        assert!(!limited);
        assert_eq!(incoming[&0x2008].get("t0"), Some(&0x0012_0000));
        assert_eq!(incoming[&0x2010].get("t0"), Some(&0x0012_0000));
    }

    #[test]
    fn mips_r6_conditional_branch_link_creates_call_seed_and_continuation() {
        use super::update_register_constants;

        let mut branch = instruction(0x8200, FlowKind::ConditionalJump, Some(0x8210));
        branch.size = 4;
        branch.mnemonic = "beqzalc".to_string();
        branch.operands = "$t0, 0x8210".to_string();
        let mut continuation = instruction(0x8204, FlowKind::Return, None);
        continuation.size = 4;
        let target = instruction(0x8210, FlowKind::Return, None);
        let decoder = FixtureDecoder {
            instructions: BTreeMap::from([
                (0x8200, branch.clone()),
                (0x8204, continuation),
                (0x8210, target),
            ]),
        };
        let regions = [CodeRegion {
            name: "r6-conditional-call".to_string(),
            file_offset: 0,
            virtual_address: 0x8200,
            bytes: vec![0; 0x20],
        }];
        let symbols = Vec::new();
        let data_symbols = Vec::new();
        let known_function_starts = HashSet::from([0x8200]);
        let context = FunctionBuildContext {
            decoder: &decoder,
            alternate_decoder: None,
            alternate_architecture: None,
            regions: &regions,
            symbols: &symbols,
            data_symbols: &data_symbols,
            known_function_starts: &known_function_starts,
            image_architecture: DisasmArchitecture::Mips32R6,
            endianness: Endianness::Little,
        };
        let seed = FunctionSeed {
            address: 0x8200,
            name: "r6_conditional_call".to_string(),
            source: "test".to_string(),
            declared_size: Some(0x20),
            architecture: Some(DisasmArchitecture::Mips32R6),
        };

        let build = build_function(&context, &seed, 16);
        assert!(build.instructions.contains_key(&0x8200));
        assert!(build.instructions.contains_key(&0x8204));
        assert!(!build.instructions.contains_key(&0x8210));
        assert!(build.cross_references.iter().any(|reference| {
            reference.from == 0x8200 && reference.to == 0x8210 && reference.kind == XrefKind::Call
        }));
        assert!(build.call_seeds.iter().any(|call| call.address == 0x8210));
        let blocks = form_basic_blocks(&build.instructions, DisasmArchitecture::Mips32R6);
        let entry = blocks.iter().find(|block| block.start == 0x8200).unwrap();
        assert_eq!(entry.successors, vec![0x8204]);
        assert_eq!(entry.edge_kind(0x8204), "conditional_call_continuation");

        let mut constants = HashMap::new();
        update_register_constants(&branch, DisasmArchitecture::Mips32R6, &mut constants);
        assert_eq!(constants.get("ra"), Some(&0x8204));
    }

    #[test]
    fn classifies_mips_r6_forbidden_slot_ctis_and_unknowns_conservatively() {
        use super::is_mips_r6_forbidden_slot_cti;

        let normal = instruction(0x7500, FlowKind::Normal, None);
        assert_eq!(is_mips_r6_forbidden_slot_cti(&normal), Some(false));

        let trap = instruction(0x7504, FlowKind::Trap, None);
        assert_eq!(is_mips_r6_forbidden_slot_cti(&trap), Some(false));

        let jump = instruction(0x7508, FlowKind::Jump, Some(0x7520));
        assert_eq!(is_mips_r6_forbidden_slot_cti(&jump), Some(true));

        let mut nal = instruction(0x750C, FlowKind::Invalid, None);
        nal.mnemonic = "nal".to_string();
        assert_eq!(is_mips_r6_forbidden_slot_cti(&nal), Some(true));

        let invalid = instruction(0x7510, FlowKind::Invalid, None);
        assert_eq!(is_mips_r6_forbidden_slot_cti(&invalid), None);
    }

    #[test]
    fn mips_r6_trap_in_forbidden_slot_is_not_treated_as_a_cti() {
        let mut branch = instruction(0x7300, FlowKind::ConditionalJump, Some(0x7320));
        branch.size = 4;
        branch.mnemonic = "beqc".to_string();
        let mut trap = instruction(0x7304, FlowKind::Trap, None);
        trap.size = 4;
        trap.mnemonic = "teq".to_string();
        let mut target = instruction(0x7320, FlowKind::Return, None);
        target.size = 4;
        let decoder = FixtureDecoder {
            instructions: BTreeMap::from([(0x7300, branch), (0x7304, trap), (0x7320, target)]),
        };
        let regions = [CodeRegion {
            name: "r6-trap-slot".to_string(),
            file_offset: 0,
            virtual_address: 0x7300,
            bytes: vec![0; 0x30],
        }];
        let symbols = Vec::new();
        let data_symbols = Vec::new();
        let known_function_starts = HashSet::from([0x7300]);
        let context = FunctionBuildContext {
            decoder: &decoder,
            alternate_decoder: None,
            alternate_architecture: None,
            regions: &regions,
            symbols: &symbols,
            data_symbols: &data_symbols,
            known_function_starts: &known_function_starts,
            image_architecture: DisasmArchitecture::Mips32R6,
            endianness: Endianness::Little,
        };
        let seed = FunctionSeed {
            address: 0x7300,
            name: "r6_trap_slot".to_string(),
            source: "test".to_string(),
            declared_size: Some(0x30),
            architecture: Some(DisasmArchitecture::Mips32R6),
        };

        let build = build_function(&context, &seed, 16);
        assert!(build.instructions.contains_key(&0x7304));
        assert!(build.instructions[&0x7300]
            .annotations
            .iter()
            .all(|annotation| { !annotation.contains("forbidden-slot") }));
        assert!(!build.diagnostics.iter().any(|diagnostic| {
            diagnostic.contains("forbidden slot") && diagnostic.contains("Reserved Instruction")
        }));
        let blocks = form_basic_blocks(&build.instructions, DisasmArchitecture::Mips32R6);
        let entry = blocks.iter().find(|block| block.start == 0x7300).unwrap();
        assert_eq!(entry.successors, vec![0x7304, 0x7320]);
    }

    #[test]
    fn mips_r6_undecodable_forbidden_slot_remains_unresolved() {
        let mut branch = instruction(0x7400, FlowKind::ConditionalJump, Some(0x7420));
        branch.size = 4;
        branch.mnemonic = "beqc".to_string();
        let mut target = instruction(0x7420, FlowKind::Return, None);
        target.size = 4;
        // The instruction at PC+4 is deliberately absent from the decoder.
        let decoder = FixtureDecoder {
            instructions: BTreeMap::from([(0x7400, branch), (0x7420, target)]),
        };
        let regions = [CodeRegion {
            name: "r6-unknown-slot".to_string(),
            file_offset: 0,
            virtual_address: 0x7400,
            bytes: vec![0; 0x30],
        }];
        let symbols = Vec::new();
        let data_symbols = Vec::new();
        let known_function_starts = HashSet::from([0x7400]);
        let context = FunctionBuildContext {
            decoder: &decoder,
            alternate_decoder: None,
            alternate_architecture: None,
            regions: &regions,
            symbols: &symbols,
            data_symbols: &data_symbols,
            known_function_starts: &known_function_starts,
            image_architecture: DisasmArchitecture::Mips32R6,
            endianness: Endianness::Little,
        };
        let seed = FunctionSeed {
            address: 0x7400,
            name: "r6_unknown_slot".to_string(),
            source: "test".to_string(),
            declared_size: Some(0x30),
            architecture: Some(DisasmArchitecture::Mips32R6),
        };

        let build = build_function(&context, &seed, 16);
        assert!(build.instructions.contains_key(&0x7400));
        assert!(!build.instructions.contains_key(&0x7404));
        assert!(build.instructions[&0x7400]
            .annotations
            .iter()
            .any(|annotation| {
                annotation == "MIPS Release 6 compact-branch forbidden-slot unresolved"
            }));
        assert!(build.diagnostics.iter().any(|diagnostic| {
            diagnostic.contains("undecodable forbidden slot")
                && diagnostic.contains("remains unresolved")
        }));
        let blocks = form_basic_blocks(&build.instructions, DisasmArchitecture::Mips32R6);
        let entry = blocks.iter().find(|block| block.start == 0x7400).unwrap();
        assert_eq!(entry.successors, vec![0x7420]);
        assert_eq!(entry.edge_kind(0x7420), "conditional_taken");
    }

    #[test]
    fn mips_r6_compact_conditional_branch_has_no_delay_slot() {
        let mut branch = instruction(0x7000, FlowKind::ConditionalJump, Some(0x7010));
        branch.size = 4;
        branch.mnemonic = "beqc".to_string();
        let mut fallthrough = instruction(0x7004, FlowKind::Return, None);
        fallthrough.size = 4;
        let mut target = instruction(0x7010, FlowKind::Return, None);
        target.size = 4;
        let instructions =
            BTreeMap::from([(0x7000, branch), (0x7004, fallthrough), (0x7010, target)]);
        let blocks = form_basic_blocks(&instructions, DisasmArchitecture::Mips32R6);
        let entry = blocks.iter().find(|block| block.start == 0x7000).unwrap();
        assert_eq!(entry.instructions.len(), 1);
        assert_eq!(entry.successors, vec![0x7004, 0x7010]);
        assert_eq!(entry.edge_kind(0x7010), "conditional_taken");
        assert_eq!(entry.edge_kind(0x7004), "conditional_fallthrough");
    }

    #[test]
    fn mips_r6_forbidden_slot_cti_does_not_become_a_normal_fallthrough_edge() {
        let mut branch = instruction(0x7100, FlowKind::ConditionalJump, Some(0x7110));
        branch.size = 4;
        branch.mnemonic = "beqc".to_string();
        let mut forbidden_cti = instruction(0x7104, FlowKind::Jump, Some(0x7120));
        forbidden_cti.size = 4;
        forbidden_cti.mnemonic = "jic".to_string();
        let mut target = instruction(0x7110, FlowKind::Normal, None);
        target.size = 4;
        target.mnemonic = "nop".to_string();
        let decoder = FixtureDecoder {
            instructions: BTreeMap::from([
                (0x7100, branch),
                (0x7104, forbidden_cti),
                (0x7110, target),
            ]),
        };
        let regions = [CodeRegion {
            name: "r6-code".to_string(),
            file_offset: 0,
            virtual_address: 0x7100,
            bytes: vec![0; 0x20],
        }];
        let symbols = Vec::new();
        let data_symbols = Vec::new();
        let known_function_starts = HashSet::from([0x7100]);
        let context = FunctionBuildContext {
            decoder: &decoder,
            alternate_decoder: None,
            alternate_architecture: None,
            regions: &regions,
            symbols: &symbols,
            data_symbols: &data_symbols,
            known_function_starts: &known_function_starts,
            image_architecture: DisasmArchitecture::Mips32R6,
            endianness: Endianness::Little,
        };
        let seed = FunctionSeed {
            address: 0x7100,
            name: "r6_forbidden_slot".to_string(),
            source: "test".to_string(),
            declared_size: Some(0x20),
            architecture: Some(DisasmArchitecture::Mips32R6),
        };
        let build = build_function(&context, &seed, 16);
        assert!(build.instructions.contains_key(&0x7100));
        assert!(build.instructions.contains_key(&0x7110));
        assert!(
            !build.instructions.contains_key(&0x7104),
            "a CTI in the not-taken forbidden slot must not be followed from this branch"
        );
        assert!(build.diagnostics.iter().any(|diagnostic| {
            diagnostic.contains("forbidden slot")
                && diagnostic.contains("raises Reserved Instruction")
        }));
        let blocks = form_basic_blocks(&build.instructions, DisasmArchitecture::Mips32R6);
        let entry = blocks.iter().find(|block| block.start == 0x7100).unwrap();
        assert_eq!(entry.successors, vec![0x7110]);
        assert!(entry.instructions[0]
            .annotations
            .iter()
            .any(|annotation| annotation.contains("forbidden-slot")));
    }

    #[test]
    fn mips_unconditional_jump_executes_slot_without_creating_fallthrough_edge() {
        let mut branch = instruction(0x3000, FlowKind::Jump, Some(0x3010));
        branch.size = 4;
        branch.mnemonic = "j".to_string();
        let mut delay_slot = instruction(0x3004, FlowKind::Normal, None);
        delay_slot.size = 4;
        delay_slot.mnemonic = "nop".to_string();
        let mut skipped = instruction(0x3008, FlowKind::Return, None);
        skipped.size = 4;
        let mut target = instruction(0x3010, FlowKind::Return, None);
        target.size = 4;
        let instructions = BTreeMap::from([
            (0x3000, branch),
            (0x3004, delay_slot),
            (0x3008, skipped),
            (0x3010, target),
        ]);

        let blocks = form_basic_blocks(&instructions, DisasmArchitecture::Mips64);
        let entry = blocks.iter().find(|block| block.start == 0x3000).unwrap();
        assert_eq!(entry.instructions.len(), 2);
        assert_eq!(entry.successors, vec![0x3010]);
        assert_eq!(entry.edge_kind(0x3010), "branch");
        assert!(!entry.successors.contains(&0x3008));
    }

    #[test]
    fn mips_return_executes_its_delay_slot_and_stops_control_flow() {
        let mut ret = instruction(0x4000, FlowKind::Return, None);
        ret.size = 4;
        ret.mnemonic = "jr".to_string();
        ret.operands = "$ra".to_string();
        let mut delay_slot = instruction(0x4004, FlowKind::Normal, None);
        delay_slot.size = 4;
        delay_slot.mnemonic = "addiu".to_string();
        let mut after_return = instruction(0x4008, FlowKind::Return, None);
        after_return.size = 4;
        let instructions =
            BTreeMap::from([(0x4000, ret), (0x4004, delay_slot), (0x4008, after_return)]);

        let blocks = form_basic_blocks(&instructions, DisasmArchitecture::Mips32);
        let block = blocks.iter().find(|block| block.start == 0x4000).unwrap();
        assert_eq!(block.instructions.len(), 2);
        assert!(block.successors.is_empty());
    }

    #[test]
    fn creates_one_block_for_linear_instructions() {
        let instructions = BTreeMap::from([
            (0x1000, instruction(0x1000, FlowKind::Normal, None)),
            (0x1001, instruction(0x1001, FlowKind::Normal, None)),
            (0x1002, instruction(0x1002, FlowKind::Return, None)),
        ]);
        let blocks = form_basic_blocks(&instructions, DisasmArchitecture::X86_64);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].instructions.len(), 3);
        assert!(blocks[0].successors.is_empty());
    }

    #[test]
    fn analyzes_entrypoint_and_discovers_direct_call_targets() {
        let bytes = vec![
            0xE8, 0x03, 0x00, 0x00, 0x00, // call 0x1008
            0xC3, // ret
            0x90, 0x90, 0x55, 0x48, 0x89, 0xE5, 0xC3,
        ];
        let image = ExecutableImage {
            path: "synthetic.raw".to_string(),
            format: "raw".to_string(),
            architecture: DisasmArchitecture::X86_64,
            endianness: Endianness::Little,
            entrypoint: Some(0x1000),
            entrypoint_architecture: None,
            regions: vec![CodeRegion {
                name: "raw".to_string(),
                file_offset: 0,
                virtual_address: 0x1000,
                bytes,
            }],
            symbols: Vec::new(),
            data_symbols: Vec::new(),
            warnings: Vec::new(),
        };
        let report = analyze_image(image, &[], AnalysisLimits::default()).unwrap();
        assert_eq!(report.functions.len(), 2);
        assert!(report
            .cross_references
            .iter()
            .any(|xref| xref.kind.label() == "call"));
        assert_eq!(report.instruction_count(), 5);
        let assembly = report.assembly();
        assert!(assembly.contains(".globl entry"));
        assert!(assembly.contains("call"));
        let call_graph = report.call_graph_dot();
        assert!(call_graph.contains("digraph HexForgeCallGraph"));
        assert!(call_graph.contains("f1000 -> f1008"));
    }

    #[test]
    fn enforces_instruction_and_function_limits() {
        let image = ExecutableImage {
            path: "limits.raw".to_string(),
            format: "raw".to_string(),
            architecture: DisasmArchitecture::X86_64,
            endianness: Endianness::Little,
            entrypoint: Some(0x1000),
            entrypoint_architecture: None,
            regions: vec![CodeRegion {
                name: "raw".to_string(),
                file_offset: 0,
                virtual_address: 0x1000,
                bytes: vec![0x90; 32],
            }],
            symbols: Vec::new(),
            data_symbols: Vec::new(),
            warnings: Vec::new(),
        };
        let limits = AnalysisLimits {
            max_functions: 1,
            max_blocks: 1,
            max_instructions: 4,
        };
        let report = analyze_image(image, &[], limits).unwrap();
        assert!(report.limits_reached);
        assert!(report.instruction_count() <= 4);
        assert!(report.block_count() <= 1);
    }

    #[test]
    fn keeps_symbol_function_boundaries_separate_during_fallthrough() {
        let image = ExecutableImage {
            path: "symbol-boundaries.raw".to_string(),
            format: "raw".to_string(),
            architecture: DisasmArchitecture::X86_64,
            endianness: Endianness::Little,
            entrypoint: Some(0x1000),
            entrypoint_architecture: None,
            regions: vec![CodeRegion {
                name: "text".to_string(),
                file_offset: 0,
                virtual_address: 0x1000,
                bytes: vec![0x90, 0x55, 0xC3],
            }],
            symbols: vec![FunctionSymbol {
                address: 0x1001,
                name: "worker".to_string(),
                size: Some(2),
                architecture: None,
            }],
            data_symbols: Vec::new(),
            warnings: Vec::new(),
        };

        let report = analyze_image(image, &[], AnalysisLimits::default()).unwrap();
        assert_eq!(report.functions.len(), 2);
        let entry = report
            .functions
            .iter()
            .find(|f| f.address == 0x1000)
            .unwrap();
        let worker = report
            .functions
            .iter()
            .find(|f| f.address == 0x1001)
            .unwrap();
        assert_eq!(entry.instruction_count(), 1);
        assert_eq!(worker.instruction_count(), 2);
    }

    #[test]
    fn does_not_traverse_backward_outside_the_seeded_function_start() {
        let image = ExecutableImage {
            path: "backward-function-boundary.raw".to_string(),
            format: "raw".to_string(),
            architecture: DisasmArchitecture::X86_64,
            endianness: Endianness::Little,
            entrypoint: None,
            entrypoint_architecture: None,
            regions: vec![CodeRegion {
                name: "text".to_string(),
                file_offset: 0,
                virtual_address: 0x1000,
                bytes: vec![
                    0x55, 0x48, 0x89, 0xE5, 0xC3, // preceding function
                    0xE9, 0xF6, 0xFF, 0xFF, 0xFF, // jmp back to 0x1000
                ],
            }],
            symbols: Vec::new(),
            data_symbols: Vec::new(),
            warnings: Vec::new(),
        };

        let report = analyze_image(image, &[0x1005], AnalysisLimits::default()).unwrap();
        let seeded = report
            .functions
            .iter()
            .find(|function| function.address == 0x1005)
            .unwrap();
        assert_eq!(seeded.instruction_count(), 1);
        assert!(seeded
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .all(|instruction| instruction.address >= 0x1005));
    }

    #[test]
    fn recognizes_direct_jumps_to_known_functions_as_tail_calls() {
        let image = ExecutableImage {
            path: "tail-call.raw".to_string(),
            format: "raw".to_string(),
            architecture: DisasmArchitecture::X86_64,
            endianness: Endianness::Little,
            entrypoint: Some(0x1000),
            entrypoint_architecture: None,
            regions: vec![CodeRegion {
                name: "text".to_string(),
                file_offset: 0,
                virtual_address: 0x1000,
                bytes: vec![
                    0xE9, 0x03, 0x00, 0x00, 0x00, // jmp 0x1008
                    0xC3, 0x90, 0x90, 0x55, 0x48, 0x89, 0xE5, 0xC3,
                ],
            }],
            symbols: vec![FunctionSymbol {
                address: 0x1008,
                name: "worker".to_string(),
                size: Some(5),
                architecture: None,
            }],
            data_symbols: Vec::new(),
            warnings: Vec::new(),
        };

        let report = analyze_image(image, &[], AnalysisLimits::default()).unwrap();
        assert!(report.cross_references.iter().any(|xref| {
            xref.kind == XrefKind::TailCall && xref.from == 0x1000 && xref.to == 0x1008
        }));
        assert!(report.call_graph_dot().contains("f1000 -> f1008"));
        let entry = report
            .functions
            .iter()
            .find(|f| f.address == 0x1000)
            .unwrap();
        assert_eq!(entry.instruction_count(), 1);
    }

    #[test]
    fn decodes_thumb_symbol_with_a_per_function_instruction_set() {
        let image = ExecutableImage {
            path: "mixed-arm-thumb.raw".to_string(),
            format: "ELF".to_string(),
            architecture: DisasmArchitecture::Arm,
            endianness: Endianness::Little,
            entrypoint: None,
            entrypoint_architecture: None,
            regions: vec![CodeRegion {
                name: "text".to_string(),
                file_offset: 0,
                virtual_address: 0x2000,
                bytes: vec![0x70, 0x47],
            }],
            symbols: vec![FunctionSymbol {
                address: 0x2000,
                name: "thumb_worker".to_string(),
                size: Some(2),
                architecture: Some(DisasmArchitecture::Thumb),
            }],
            data_symbols: Vec::new(),
            warnings: Vec::new(),
        };

        let report = analyze_image(image, &[], AnalysisLimits::default()).unwrap();
        assert_eq!(report.functions.len(), 1);
        assert_eq!(report.functions[0].architecture, DisasmArchitecture::Thumb);
        assert_eq!(
            report.functions[0].blocks[0].instructions[0].flow,
            FlowKind::Return
        );
    }

    #[test]
    fn rejects_heuristic_candidates_that_end_in_an_unconditional_jump() {
        let image = ExecutableImage {
            path: "stripped-jump.raw".to_string(),
            format: "raw".to_string(),
            architecture: DisasmArchitecture::X86_64,
            endianness: Endianness::Little,
            entrypoint: None,
            entrypoint_architecture: None,
            regions: vec![CodeRegion {
                name: "text".to_string(),
                file_offset: 0,
                virtual_address: 0x4000,
                bytes: vec![0x90, 0x90, 0x55, 0x48, 0x89, 0xE5, 0xEB, 0xFE],
            }],
            symbols: Vec::new(),
            data_symbols: Vec::new(),
            warnings: Vec::new(),
        };

        let report = analyze_image(image, &[], AnalysisLimits::default()).unwrap();
        assert!(!report
            .functions
            .iter()
            .any(|function| function.address == 0x4002));
    }

    #[test]
    fn discovers_stripped_x86_functions_from_bounded_prologue_scan() {
        let image = ExecutableImage {
            path: "stripped.raw".to_string(),
            format: "raw".to_string(),
            architecture: DisasmArchitecture::X86_64,
            endianness: Endianness::Little,
            entrypoint: None,
            entrypoint_architecture: None,
            regions: vec![CodeRegion {
                name: "text".to_string(),
                file_offset: 0,
                virtual_address: 0x3000,
                bytes: vec![0x90, 0x90, 0x55, 0x48, 0x89, 0xE5, 0xC3],
            }],
            symbols: Vec::new(),
            data_symbols: Vec::new(),
            warnings: Vec::new(),
        };

        let report = analyze_image(image, &[], AnalysisLimits::default()).unwrap();
        let heuristic = report
            .functions
            .iter()
            .find(|function| function.address == 0x3002 && function.source == "prologue-heuristic")
            .expect("stripped prologue candidate should be discovered");
        assert_eq!(heuristic.discovery_confidence(), "low");
        assert!(report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.contains("low confidence")));
    }
 
    #[test]
    fn rejects_prologue_candidate_whose_validation_crosses_a_known_function_boundary() {
        let image = ExecutableImage {
            path: "overlapping-prologue.raw".to_string(),
            format: "raw".to_string(),
            architecture: DisasmArchitecture::X86_64,
            endianness: Endianness::Little,
            entrypoint: None,
            entrypoint_architecture: None,
            regions: vec![CodeRegion {
                name: "text".to_string(),
                file_offset: 0,
                virtual_address: 0x6000,
                bytes: vec![
                    0x55, 0x48, 0x89, 0xE5, // candidate prologue
                    0x90,                   // one normal instruction
                    0x55, 0x48, 0x89, 0xE5, // independently known function begins here
                    0xC3,
                ],
            }],
            symbols: Vec::new(),
            data_symbols: Vec::new(),
            warnings: Vec::new(),
        };
        let known = HashSet::from([0x6005]);
        let candidates = discover_prologue_seeds(
            &image,
            &known,
            &[],
            8,
        );
        assert!(
            !candidates.iter().any(|candidate| candidate.address == 0x6000),
            "candidate validation must not consume instructions from a known function"
        );
    }


}
