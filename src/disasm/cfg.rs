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

pub fn analyze_image(
    image: ExecutableImage,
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
                    &image,
                    &known_function_starts,
                    &covered,
                    limits
                        .max_functions
                        .saturating_sub(functions.len())
                        .min(128),
                );
                if !candidates.is_empty() {
                    diagnostics.push(format!(
                        "{} additional function candidates came from architecture-specific prologue heuristics; validate these lower-confidence boundaries",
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
        let context = FunctionBuildContext {
            decoder: &decoder,
            regions: &image.regions,
            symbols: &image.symbols,
            data_symbols: &image.data_symbols,
            known_function_starts: &known_function_starts,
            image_architecture: image.architecture,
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

        let mut blocks = form_basic_blocks(&build.instructions);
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
        path: image.path,
        format: image.format,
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
                let mut scan_address = address;
                let mut scan_offset = offset;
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
                    scan_address = next_address;
                    scan_offset = next_offset;
                }
                if valid_sequence {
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
        DisasmArchitecture::Mips32 | DisasmArchitecture::Mips64 => {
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

fn resolve_indirect_register_target(
    instruction: &super::model::Instruction,
    previous: &BTreeMap<u64, super::model::Instruction>,
    architecture: DisasmArchitecture,
) -> Option<u64> {
    let mnemonic = instruction.mnemonic.to_ascii_lowercase();
    let target_register = if matches!(
        architecture,
        DisasmArchitecture::PowerPc32 | DisasmArchitecture::PowerPc64
    ) && matches!(mnemonic.as_str(), "bctr" | "bctrl" | "bct" | "bctar")
    {
        "ctr".to_string()
    } else {
        normalize_register_operand(instruction.operands.split(',').last()?)?
    };

    let mut contiguous = Vec::new();
    let mut expected_address = instruction.address;
    for (_, prior) in previous.range(..instruction.address).rev().take(16) {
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
    constants.get(&target_register).copied()
}

fn normalize_register_operand(value: &str) -> Option<String> {
    let token = value
        .trim()
        .trim_start_matches('*')
        .trim_start_matches('
    if matches!(
        architecture,
        DisasmArchitecture::Arm | DisasmArchitecture::Thumb
    ) {
        address & !1
    } else {
        address
    }
}

fn find_region(regions: &[CodeRegion], address: u64) -> Option<&CodeRegion> {
    regions.iter().find(|region| region.contains(address))
}

struct FunctionBuildContext<'a> {
    decoder: &'a dyn DisassemblyBackend,
    regions: &'a [CodeRegion],
    symbols: &'a [FunctionSymbol],
    data_symbols: &'a [DataSymbol],
    known_function_starts: &'a HashSet<u64>,
    image_architecture: DisasmArchitecture,
}

fn build_function(
    context: &FunctionBuildContext<'_>,
    seed: &FunctionSeed,
    instruction_budget: usize,
) -> FunctionBuild {
    let FunctionBuildContext {
        decoder,
        regions,
        symbols,
        data_symbols,
        known_function_starts,
        image_architecture,
    } = context;
    let current_architecture = seed.architecture.unwrap_or(*image_architecture);
    let mut result = FunctionBuild::default();
    let declared_end = seed
        .declared_size
        .and_then(|size| seed.address.checked_add(size));
    let mut worklist = VecDeque::from([seed.address]);
    let mut scheduled = HashSet::from([seed.address]);
    let mut decoded_count = 0_usize;
    let mut call_targets = HashSet::new();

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
        let decoded: Option<DecodedInstruction> =
            match decoder.decode_one(bytes, file_offset, address) {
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
        let mut inferred_indirect_target = false;
        if instruction.target.is_none()
            && matches!(instruction.flow, FlowKind::Call | FlowKind::Jump)
        {
            if let Some(raw_target) =
                resolve_indirect_register_target(&instruction, &result.instructions, current_architecture)
            {
                let target = normalize_code_target(raw_target, current_architecture);
                let admissible = find_region(regions, target).is_some()
                    && (instruction.flow == FlowKind::Call
                        || known_function_starts.contains(&target));
                if admissible {
                    instruction.target = Some(target);
                    inferred_indirect_target = true;
                }
            }
        }
        let next = instruction.next_address();
        decoded_count = decoded_count.saturating_add(1);

        for target in &decoded.data_references {
            let symbol = data_symbols.iter().find(|symbol| symbol.address == *target);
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
                    let symbol = symbols.iter().find(|symbol| {
                        symbol.address == raw_target
                            || symbol.address
                                == normalize_code_target(raw_target, current_architecture)
                    });
                    let target = symbol
                        .map(|symbol| symbol.address)
                        .unwrap_or_else(|| normalize_code_target(raw_target, current_architecture));
                    let target_architecture = symbol
                        .and_then(|symbol| symbol.architecture)
                        .or_else(|| {
                            (matches!(
                                current_architecture,
                                DisasmArchitecture::Arm | DisasmArchitecture::Thumb
                            ) && raw_target & 1 != 0)
                                .then_some(DisasmArchitecture::Thumb)
                        })
                        .unwrap_or(current_architecture);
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
                } else if let Some(import) = decoded
                    .data_references
                    .iter()
                    .find_map(|target| data_symbols.iter().find(|symbol| symbol.address == *target))
                {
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
                    result.diagnostics.push(format!(
                        "indirect call at 0x{address:X}; target is unresolved by static analysis"
                    ));
                    instruction
                        .annotations
                        .push("indirect call target unresolved".to_string());
                }
                schedule(
                    next,
                    regions,
                    declared_end,
                    known_function_starts,
                    seed.address,
                    &mut worklist,
                    &mut scheduled,
                );
            }
            FlowKind::ConditionalJump => {
                if let Some(raw_target) = instruction.target {
                    let target = normalize_code_target(raw_target, current_architecture);
                    instruction.target = Some(target);
                    result.cross_references.push(CrossReference {
                        from: address,
                        to: target,
                        kind: XrefKind::Branch,
                        target_name: None,
                    });
                    instruction
                        .annotations
                        .push(format!("branch target -> 0x{target:X}"));
                    schedule(
                        Some(target),
                        regions,
                        declared_end,
                        known_function_starts,
                        seed.address,
                        &mut worklist,
                        &mut scheduled,
                    );
                } else {
                    result.diagnostics.push(format!(
                        "indirect conditional branch at 0x{address:X}; target is unresolved"
                    ));
                    instruction
                        .annotations
                        .push("conditional branch target unresolved".to_string());
                }
                schedule(
                    next,
                    regions,
                    declared_end,
                    known_function_starts,
                    seed.address,
                    &mut worklist,
                    &mut scheduled,
                );
            }
            FlowKind::Jump => {
                if let Some(raw_target) = instruction.target {
                    let target = normalize_code_target(raw_target, current_architecture);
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
                        instruction
                            .annotations
                            .push(format!("jump target -> 0x{target:X}"));
                        schedule(
                            Some(target),
                            regions,
                            declared_end,
                            known_function_starts,
                            seed.address,
                            &mut worklist,
                            &mut scheduled,
                        );
                    }
                } else {
                    result.diagnostics.push(format!(
                        "indirect jump at 0x{address:X}; target is unresolved by static analysis"
                    ));
                    instruction
                        .annotations
                        .push("indirect jump target unresolved".to_string());
                }
            }
            FlowKind::Normal => {
                schedule(
                    next,
                    regions,
                    declared_end,
                    known_function_starts,
                    seed.address,
                    &mut worklist,
                    &mut scheduled,
                );
            }
            FlowKind::Return | FlowKind::Trap | FlowKind::Invalid => {}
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
    result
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

fn form_basic_blocks(instructions: &BTreeMap<u64, super::model::Instruction>) -> Vec<BasicBlock> {
    if instructions.is_empty() {
        return Vec::new();
    }
    let mut leaders = BTreeSet::new();
    if let Some(first) = instructions.keys().next() {
        leaders.insert(*first);
    }
    for instruction in instructions.values() {
        match instruction.flow {
            FlowKind::ConditionalJump | FlowKind::Jump => {
                if instruction
                    .target
                    .is_some_and(|target| instructions.contains_key(&target))
                {
                    leaders.insert(instruction.target.unwrap_or_default());
                }
                if let Some(next) = instruction.next_address() {
                    if instructions.contains_key(&next) {
                        leaders.insert(next);
                    }
                }
            }
            FlowKind::Return | FlowKind::Trap | FlowKind::Invalid => {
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
        let last = block_instructions.last().expect("non-empty basic block");
        let mut successors = Vec::new();
        match last.flow {
            FlowKind::ConditionalJump => {
                if let Some(target) = last.target {
                    if instructions.contains_key(&target) {
                        successors.push(target);
                    }
                }
                if let Some(next) = last.next_address() {
                    if instructions.contains_key(&next) {
                        successors.push(next);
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
    use super::{analyze_image, form_basic_blocks};
    use crate::disasm::model::ExecutableImage;
    use crate::disasm::model::{
        AnalysisLimits, CodeRegion, DisasmArchitecture, Endianness, FlowKind, FunctionSymbol,
        Instruction, XrefKind,
    };
    use std::collections::BTreeMap;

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
        let blocks = form_basic_blocks(&instructions);
        let entry = blocks.iter().find(|block| block.start == 0x1000).unwrap();
        assert_eq!(entry.successors, vec![0x1001, 0x1003]);
        assert_eq!(blocks.len(), 3);
    }

    #[test]
    fn creates_one_block_for_linear_instructions() {
        let instructions = BTreeMap::from([
            (0x1000, instruction(0x1000, FlowKind::Normal, None)),
            (0x1001, instruction(0x1001, FlowKind::Normal, None)),
            (0x1002, instruction(0x1002, FlowKind::Return, None)),
        ]);
        let blocks = form_basic_blocks(&instructions);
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
    fn resolves_register_indirect_calls_from_contiguous_constants() {
        let image = ExecutableImage {
            path: "indirect-register-call.raw".to_string(),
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
                    0x48, 0xB8, 0x0D, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0xFF, 0xD0, 0xC3, 0xC3,
                ],
            }],
            symbols: Vec::new(),
            data_symbols: Vec::new(),
            warnings: Vec::new(),
        };
        let report = analyze_image(image, &[], AnalysisLimits::default()).unwrap();
        assert!(report.cross_references.iter().any(|xref| {
            xref.kind == XrefKind::Call && xref.from == 0x100A && xref.to == 0x100D
        }));
        let call = report
            .functions
            .iter()
            .find(|function| function.address == 0x1000)
            .unwrap()
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| instruction.address == 0x100A)
            .unwrap();
        assert_eq!(call.target, Some(0x100D));
        assert!(call
            .annotations
            .iter()
            .any(|annotation| annotation.contains("straight-line register constants")));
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
        assert!(report.functions.iter().any(|function| {
            function.address == 0x3002 && function.source == "prologue-heuristic"
        }));
        assert!(report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.contains("lower-confidence")));
    }
}
)
        .trim_start_matches('%')
        .trim_matches(|character: char| matches!(character, '[' | ']' | '(' | ')' | '{' | '}'));
    if token.is_empty()
        || token.chars().any(char::is_whitespace)
        || parse_direct_target(token).is_some()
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
    for register in &instruction.registers_written {
        if let Some(register) = normalize_register_operand(register) {
            constants.remove(&register);
        }
    }

    let operands = instruction.operands.split(',').map(str::trim).collect::<Vec<_>>();
    let Some(destination) = operands.first().and_then(|value| normalize_register_operand(value))
    else {
        return;
    };
    let mnemonic = instruction.mnemonic.to_ascii_lowercase();
    let source_register = operands
        .get(1)
        .and_then(|value| normalize_register_operand(value));
    let immediate = operands.last().and_then(|value| parse_signed_immediate_cfg(value));

    let value = match architecture {
        DisasmArchitecture::X86_16
        | DisasmArchitecture::X86_32
        | DisasmArchitecture::X86_64 => match mnemonic.as_str() {
            "mov" | "movabs" => {
                immediate.and_then(|number| u64::try_from(number).ok()).or_else(|| {
                    source_register.and_then(|source| constants.get(&source).copied())
                })
            }
            _ => None,
        },
        DisasmArchitecture::Mips32 | DisasmArchitecture::Mips64 => match mnemonic.as_str() {
            "lui" => immediate.map(|number| ((number as u64) & 0xFFFF) << 16),
            "ori" => source_register
                .and_then(|source| constants.get(&source).copied())
                .zip(immediate)
                .and_then(|(base, number)| u64::try_from(number).ok().map(|number| base | number)),
            "addiu" | "addi" => source_register
                .and_then(|source| constants.get(&source).copied())
                .zip(immediate)
                .and_then(|(base, number)| add_signed_cfg(base, number)),
            "move" | "addu" => source_register.and_then(|source| constants.get(&source).copied()),
            _ => None,
        },
        DisasmArchitecture::PowerPc32 | DisasmArchitecture::PowerPc64 => match mnemonic.as_str() {
            "lis" => immediate.map(|number| ((number as u64) & 0xFFFF) << 16),
            "addis" => {
                let base = source_register
                    .as_ref()
                    .and_then(|source| constants.get(source).copied())
                    .or_else(|| source_register.as_deref().filter(|source| matches!(*source, "r0" | "0")).map(|_| 0));
                base.zip(immediate).and_then(|(base, number)| add_signed_cfg(base, number.saturating_mul(1 << 16)))
            }
            "addi" => {
                let base = source_register
                    .as_ref()
                    .and_then(|source| constants.get(source).copied())
                    .or_else(|| source_register.as_deref().filter(|source| matches!(*source, "r0" | "0")).map(|_| 0));
                base.zip(immediate).and_then(|(base, number)| add_signed_cfg(base, number))
            }
            "ori" => source_register
                .and_then(|source| constants.get(&source).copied())
                .zip(immediate)
                .and_then(|(base, number)| u64::try_from(number).ok().map(|number| base | number)),
            "mr" | "or" => source_register.and_then(|source| constants.get(&source).copied()),
            "mtctr" => {
                let source = normalize_register_operand(instruction.operands.trim());
                let value = source.and_then(|source| constants.get(&source).copied());
                if let Some(value) = value {
                    constants.insert("ctr".to_string(), value);
                }
                None
            }
            _ => None,
        },
        DisasmArchitecture::RiscV32 | DisasmArchitecture::RiscV64 => match mnemonic.as_str() {
            "lui" => immediate.map(|number| ((number as u64) & 0xFFFFF) << 12),
            "auipc" => {
                let Some(immediate) = immediate else {
                    return;
                };
                add_signed_cfg(instruction.address, immediate.saturating_mul(1 << 12))
            }
            "addi" => source_register
                .and_then(|source| constants.get(&source).copied())
                .zip(immediate)
                .and_then(|(base, number)| add_signed_cfg(base, number)),
            "mv" => source_register.and_then(|source| constants.get(&source).copied()),
            _ => None,
        },
        _ => None,
    };
    if let Some(value) = value {
        constants.insert(destination, value);
    }
}

fn parse_signed_immediate_cfg(value: &str) -> Option<i64> {
    let token = value.trim().trim_start_matches('#').trim_start_matches('
    if matches!(
        architecture,
        DisasmArchitecture::Arm | DisasmArchitecture::Thumb
    ) {
        address & !1
    } else {
        address
    }
}

fn find_region(regions: &[CodeRegion], address: u64) -> Option<&CodeRegion> {
    regions.iter().find(|region| region.contains(address))
}

struct FunctionBuildContext<'a> {
    decoder: &'a dyn DisassemblyBackend,
    regions: &'a [CodeRegion],
    symbols: &'a [FunctionSymbol],
    data_symbols: &'a [DataSymbol],
    known_function_starts: &'a HashSet<u64>,
    image_architecture: DisasmArchitecture,
}

fn build_function(
    context: &FunctionBuildContext<'_>,
    seed: &FunctionSeed,
    instruction_budget: usize,
) -> FunctionBuild {
    let FunctionBuildContext {
        decoder,
        regions,
        symbols,
        data_symbols,
        known_function_starts,
        image_architecture,
    } = context;
    let current_architecture = seed.architecture.unwrap_or(*image_architecture);
    let mut result = FunctionBuild::default();
    let declared_end = seed
        .declared_size
        .and_then(|size| seed.address.checked_add(size));
    let mut worklist = VecDeque::from([seed.address]);
    let mut scheduled = HashSet::from([seed.address]);
    let mut decoded_count = 0_usize;
    let mut call_targets = HashSet::new();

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
        let decoded: Option<DecodedInstruction> =
            match decoder.decode_one(bytes, file_offset, address) {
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
        let mut inferred_indirect_target = false;
        if instruction.target.is_none()
            && matches!(instruction.flow, FlowKind::Call | FlowKind::Jump)
        {
            if let Some(raw_target) =
                resolve_indirect_register_target(&instruction, &result.instructions, current_architecture)
            {
                let target = normalize_code_target(raw_target, current_architecture);
                let admissible = find_region(regions, target).is_some()
                    && (instruction.flow == FlowKind::Call
                        || known_function_starts.contains(&target));
                if admissible {
                    instruction.target = Some(target);
                    inferred_indirect_target = true;
                }
            }
        }
        let next = instruction.next_address();
        decoded_count = decoded_count.saturating_add(1);

        for target in &decoded.data_references {
            let symbol = data_symbols.iter().find(|symbol| symbol.address == *target);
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
                    let symbol = symbols.iter().find(|symbol| {
                        symbol.address == raw_target
                            || symbol.address
                                == normalize_code_target(raw_target, current_architecture)
                    });
                    let target = symbol
                        .map(|symbol| symbol.address)
                        .unwrap_or_else(|| normalize_code_target(raw_target, current_architecture));
                    let target_architecture = symbol
                        .and_then(|symbol| symbol.architecture)
                        .or_else(|| {
                            (matches!(
                                current_architecture,
                                DisasmArchitecture::Arm | DisasmArchitecture::Thumb
                            ) && raw_target & 1 != 0)
                                .then_some(DisasmArchitecture::Thumb)
                        })
                        .unwrap_or(current_architecture);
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
                } else if let Some(import) = decoded
                    .data_references
                    .iter()
                    .find_map(|target| data_symbols.iter().find(|symbol| symbol.address == *target))
                {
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
                    result.diagnostics.push(format!(
                        "indirect call at 0x{address:X}; target is unresolved by static analysis"
                    ));
                    instruction
                        .annotations
                        .push("indirect call target unresolved".to_string());
                }
                schedule(
                    next,
                    regions,
                    declared_end,
                    known_function_starts,
                    seed.address,
                    &mut worklist,
                    &mut scheduled,
                );
            }
            FlowKind::ConditionalJump => {
                if let Some(raw_target) = instruction.target {
                    let target = normalize_code_target(raw_target, current_architecture);
                    instruction.target = Some(target);
                    result.cross_references.push(CrossReference {
                        from: address,
                        to: target,
                        kind: XrefKind::Branch,
                        target_name: None,
                    });
                    instruction
                        .annotations
                        .push(format!("branch target -> 0x{target:X}"));
                    schedule(
                        Some(target),
                        regions,
                        declared_end,
                        known_function_starts,
                        seed.address,
                        &mut worklist,
                        &mut scheduled,
                    );
                } else {
                    result.diagnostics.push(format!(
                        "indirect conditional branch at 0x{address:X}; target is unresolved"
                    ));
                    instruction
                        .annotations
                        .push("conditional branch target unresolved".to_string());
                }
                schedule(
                    next,
                    regions,
                    declared_end,
                    known_function_starts,
                    seed.address,
                    &mut worklist,
                    &mut scheduled,
                );
            }
            FlowKind::Jump => {
                if let Some(raw_target) = instruction.target {
                    let target = normalize_code_target(raw_target, current_architecture);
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
                        instruction
                            .annotations
                            .push(format!("jump target -> 0x{target:X}"));
                        schedule(
                            Some(target),
                            regions,
                            declared_end,
                            known_function_starts,
                            seed.address,
                            &mut worklist,
                            &mut scheduled,
                        );
                    }
                } else {
                    result.diagnostics.push(format!(
                        "indirect jump at 0x{address:X}; target is unresolved by static analysis"
                    ));
                    instruction
                        .annotations
                        .push("indirect jump target unresolved".to_string());
                }
            }
            FlowKind::Normal => {
                schedule(
                    next,
                    regions,
                    declared_end,
                    known_function_starts,
                    seed.address,
                    &mut worklist,
                    &mut scheduled,
                );
            }
            FlowKind::Return | FlowKind::Trap | FlowKind::Invalid => {}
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
    result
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

fn form_basic_blocks(instructions: &BTreeMap<u64, super::model::Instruction>) -> Vec<BasicBlock> {
    if instructions.is_empty() {
        return Vec::new();
    }
    let mut leaders = BTreeSet::new();
    if let Some(first) = instructions.keys().next() {
        leaders.insert(*first);
    }
    for instruction in instructions.values() {
        match instruction.flow {
            FlowKind::ConditionalJump | FlowKind::Jump => {
                if instruction
                    .target
                    .is_some_and(|target| instructions.contains_key(&target))
                {
                    leaders.insert(instruction.target.unwrap_or_default());
                }
                if let Some(next) = instruction.next_address() {
                    if instructions.contains_key(&next) {
                        leaders.insert(next);
                    }
                }
            }
            FlowKind::Return | FlowKind::Trap | FlowKind::Invalid => {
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
        let last = block_instructions.last().expect("non-empty basic block");
        let mut successors = Vec::new();
        match last.flow {
            FlowKind::ConditionalJump => {
                if let Some(target) = last.target {
                    if instructions.contains_key(&target) {
                        successors.push(target);
                    }
                }
                if let Some(next) = last.next_address() {
                    if instructions.contains_key(&next) {
                        successors.push(next);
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
    use super::{analyze_image, form_basic_blocks};
    use crate::disasm::model::ExecutableImage;
    use crate::disasm::model::{
        AnalysisLimits, CodeRegion, DisasmArchitecture, Endianness, FlowKind, FunctionSymbol,
        Instruction, XrefKind,
    };
    use std::collections::BTreeMap;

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
        let blocks = form_basic_blocks(&instructions);
        let entry = blocks.iter().find(|block| block.start == 0x1000).unwrap();
        assert_eq!(entry.successors, vec![0x1001, 0x1003]);
        assert_eq!(blocks.len(), 3);
    }

    #[test]
    fn creates_one_block_for_linear_instructions() {
        let instructions = BTreeMap::from([
            (0x1000, instruction(0x1000, FlowKind::Normal, None)),
            (0x1001, instruction(0x1001, FlowKind::Normal, None)),
            (0x1002, instruction(0x1002, FlowKind::Return, None)),
        ]);
        let blocks = form_basic_blocks(&instructions);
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
        assert!(report.functions.iter().any(|function| {
            function.address == 0x3002 && function.source == "prologue-heuristic"
        }));
        assert!(report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.contains("lower-confidence")));
    }
}
);
    let (negative, digits) = if let Some(value) = token.strip_prefix('-') {
        (true, value)
    } else {
        (false, token.strip_prefix('+').unwrap_or(token))
    };
    let parsed = if let Some(hex) = digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X"))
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

fn normalize_code_target(address: u64, architecture: DisasmArchitecture) -> u64 {
    if matches!(
        architecture,
        DisasmArchitecture::Arm | DisasmArchitecture::Thumb
    ) {
        address & !1
    } else {
        address
    }
}

fn find_region(regions: &[CodeRegion], address: u64) -> Option<&CodeRegion> {
    regions.iter().find(|region| region.contains(address))
}

struct FunctionBuildContext<'a> {
    decoder: &'a dyn DisassemblyBackend,
    regions: &'a [CodeRegion],
    symbols: &'a [FunctionSymbol],
    data_symbols: &'a [DataSymbol],
    known_function_starts: &'a HashSet<u64>,
    image_architecture: DisasmArchitecture,
}

fn build_function(
    context: &FunctionBuildContext<'_>,
    seed: &FunctionSeed,
    instruction_budget: usize,
) -> FunctionBuild {
    let FunctionBuildContext {
        decoder,
        regions,
        symbols,
        data_symbols,
        known_function_starts,
        image_architecture,
    } = context;
    let current_architecture = seed.architecture.unwrap_or(*image_architecture);
    let mut result = FunctionBuild::default();
    let declared_end = seed
        .declared_size
        .and_then(|size| seed.address.checked_add(size));
    let mut worklist = VecDeque::from([seed.address]);
    let mut scheduled = HashSet::from([seed.address]);
    let mut decoded_count = 0_usize;
    let mut call_targets = HashSet::new();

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
        let decoded: Option<DecodedInstruction> =
            match decoder.decode_one(bytes, file_offset, address) {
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
        let mut inferred_indirect_target = false;
        if instruction.target.is_none()
            && matches!(instruction.flow, FlowKind::Call | FlowKind::Jump)
        {
            if let Some(raw_target) =
                resolve_indirect_register_target(&instruction, &result.instructions, current_architecture)
            {
                let target = normalize_code_target(raw_target, current_architecture);
                let admissible = find_region(regions, target).is_some()
                    && (instruction.flow == FlowKind::Call
                        || known_function_starts.contains(&target));
                if admissible {
                    instruction.target = Some(target);
                    inferred_indirect_target = true;
                }
            }
        }
        let next = instruction.next_address();
        decoded_count = decoded_count.saturating_add(1);

        for target in &decoded.data_references {
            let symbol = data_symbols.iter().find(|symbol| symbol.address == *target);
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
                    let symbol = symbols.iter().find(|symbol| {
                        symbol.address == raw_target
                            || symbol.address
                                == normalize_code_target(raw_target, current_architecture)
                    });
                    let target = symbol
                        .map(|symbol| symbol.address)
                        .unwrap_or_else(|| normalize_code_target(raw_target, current_architecture));
                    let target_architecture = symbol
                        .and_then(|symbol| symbol.architecture)
                        .or_else(|| {
                            (matches!(
                                current_architecture,
                                DisasmArchitecture::Arm | DisasmArchitecture::Thumb
                            ) && raw_target & 1 != 0)
                                .then_some(DisasmArchitecture::Thumb)
                        })
                        .unwrap_or(current_architecture);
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
                } else if let Some(import) = decoded
                    .data_references
                    .iter()
                    .find_map(|target| data_symbols.iter().find(|symbol| symbol.address == *target))
                {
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
                    result.diagnostics.push(format!(
                        "indirect call at 0x{address:X}; target is unresolved by static analysis"
                    ));
                    instruction
                        .annotations
                        .push("indirect call target unresolved".to_string());
                }
                schedule(
                    next,
                    regions,
                    declared_end,
                    known_function_starts,
                    seed.address,
                    &mut worklist,
                    &mut scheduled,
                );
            }
            FlowKind::ConditionalJump => {
                if let Some(raw_target) = instruction.target {
                    let target = normalize_code_target(raw_target, current_architecture);
                    instruction.target = Some(target);
                    result.cross_references.push(CrossReference {
                        from: address,
                        to: target,
                        kind: XrefKind::Branch,
                        target_name: None,
                    });
                    instruction
                        .annotations
                        .push(format!("branch target -> 0x{target:X}"));
                    schedule(
                        Some(target),
                        regions,
                        declared_end,
                        known_function_starts,
                        seed.address,
                        &mut worklist,
                        &mut scheduled,
                    );
                } else {
                    result.diagnostics.push(format!(
                        "indirect conditional branch at 0x{address:X}; target is unresolved"
                    ));
                    instruction
                        .annotations
                        .push("conditional branch target unresolved".to_string());
                }
                schedule(
                    next,
                    regions,
                    declared_end,
                    known_function_starts,
                    seed.address,
                    &mut worklist,
                    &mut scheduled,
                );
            }
            FlowKind::Jump => {
                if let Some(raw_target) = instruction.target {
                    let target = normalize_code_target(raw_target, current_architecture);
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
                        instruction
                            .annotations
                            .push(format!("jump target -> 0x{target:X}"));
                        schedule(
                            Some(target),
                            regions,
                            declared_end,
                            known_function_starts,
                            seed.address,
                            &mut worklist,
                            &mut scheduled,
                        );
                    }
                } else {
                    result.diagnostics.push(format!(
                        "indirect jump at 0x{address:X}; target is unresolved by static analysis"
                    ));
                    instruction
                        .annotations
                        .push("indirect jump target unresolved".to_string());
                }
            }
            FlowKind::Normal => {
                schedule(
                    next,
                    regions,
                    declared_end,
                    known_function_starts,
                    seed.address,
                    &mut worklist,
                    &mut scheduled,
                );
            }
            FlowKind::Return | FlowKind::Trap | FlowKind::Invalid => {}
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
    result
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

fn form_basic_blocks(instructions: &BTreeMap<u64, super::model::Instruction>) -> Vec<BasicBlock> {
    if instructions.is_empty() {
        return Vec::new();
    }
    let mut leaders = BTreeSet::new();
    if let Some(first) = instructions.keys().next() {
        leaders.insert(*first);
    }
    for instruction in instructions.values() {
        match instruction.flow {
            FlowKind::ConditionalJump | FlowKind::Jump => {
                if instruction
                    .target
                    .is_some_and(|target| instructions.contains_key(&target))
                {
                    leaders.insert(instruction.target.unwrap_or_default());
                }
                if let Some(next) = instruction.next_address() {
                    if instructions.contains_key(&next) {
                        leaders.insert(next);
                    }
                }
            }
            FlowKind::Return | FlowKind::Trap | FlowKind::Invalid => {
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
        let last = block_instructions.last().expect("non-empty basic block");
        let mut successors = Vec::new();
        match last.flow {
            FlowKind::ConditionalJump => {
                if let Some(target) = last.target {
                    if instructions.contains_key(&target) {
                        successors.push(target);
                    }
                }
                if let Some(next) = last.next_address() {
                    if instructions.contains_key(&next) {
                        successors.push(next);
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
    use super::{analyze_image, form_basic_blocks};
    use crate::disasm::model::ExecutableImage;
    use crate::disasm::model::{
        AnalysisLimits, CodeRegion, DisasmArchitecture, Endianness, FlowKind, FunctionSymbol,
        Instruction, XrefKind,
    };
    use std::collections::BTreeMap;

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
        let blocks = form_basic_blocks(&instructions);
        let entry = blocks.iter().find(|block| block.start == 0x1000).unwrap();
        assert_eq!(entry.successors, vec![0x1001, 0x1003]);
        assert_eq!(blocks.len(), 3);
    }

    #[test]
    fn creates_one_block_for_linear_instructions() {
        let instructions = BTreeMap::from([
            (0x1000, instruction(0x1000, FlowKind::Normal, None)),
            (0x1001, instruction(0x1001, FlowKind::Normal, None)),
            (0x1002, instruction(0x1002, FlowKind::Return, None)),
        ]);
        let blocks = form_basic_blocks(&instructions);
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
        assert!(report.functions.iter().any(|function| {
            function.address == 0x3002 && function.source == "prologue-heuristic"
        }));
        assert!(report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.contains("lower-confidence")));
    }
}
