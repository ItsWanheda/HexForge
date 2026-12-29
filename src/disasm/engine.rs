use super::model::{DisasmArchitecture, Endianness, FlowKind, Instruction};
use capstone::arch::mips::MipsOperand;
use capstone::arch::ppc::PpcOperand;
use capstone::arch::x86::X86OperandType;
use capstone::arch::DetailsArchInsn;
use capstone::{Arch, Capstone, Endian as CapstoneEndian, ExtraMode, Mode, Syntax, NO_EXTRA_MODE};
use std::fmt;

#[derive(Debug)]
pub struct DisassemblyError(pub String);

impl fmt::Display for DisassemblyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for DisassemblyError {}

pub trait DisassemblyBackend {
    fn decode_one(
        &self,
        bytes: &[u8],
        file_offset: u64,
        address: u64,
    ) -> Result<Option<DecodedInstruction>, DisassemblyError>;
}

pub struct Decoder {
    capstone: Capstone,
    architecture: DisasmArchitecture,
}

impl Decoder {
    pub fn new(
        architecture: DisasmArchitecture,
        endianness: Endianness,
    ) -> Result<Self, DisassemblyError> {
        let endian = match endianness {
            Endianness::Little => CapstoneEndian::Little,
            Endianness::Big => CapstoneEndian::Big,
        };
        let mut capstone = match architecture {
            DisasmArchitecture::X86_16 => {
                Capstone::new_raw(Arch::X86, Mode::Mode16, NO_EXTRA_MODE, None)
            }
            DisasmArchitecture::X86_32 => {
                Capstone::new_raw(Arch::X86, Mode::Mode32, NO_EXTRA_MODE, None)
            }
            DisasmArchitecture::X86_64 => {
                Capstone::new_raw(Arch::X86, Mode::Mode64, NO_EXTRA_MODE, None)
            }
            DisasmArchitecture::Arm => {
                Capstone::new_raw(Arch::ARM, Mode::Arm, NO_EXTRA_MODE, Some(endian))
            }
            DisasmArchitecture::Thumb => {
                Capstone::new_raw(Arch::ARM, Mode::Thumb, NO_EXTRA_MODE, Some(endian))
            }
            DisasmArchitecture::Aarch64 => {
                Capstone::new_raw(Arch::ARM64, Mode::Arm, NO_EXTRA_MODE, Some(endian))
            }
            DisasmArchitecture::Mips32 => {
                Capstone::new_raw(Arch::MIPS, Mode::Mips32, NO_EXTRA_MODE, Some(endian))
            }
            DisasmArchitecture::Mips64 => {
                Capstone::new_raw(Arch::MIPS, Mode::Mips64, NO_EXTRA_MODE, Some(endian))
            }
            DisasmArchitecture::PowerPc32 => {
                Capstone::new_raw(Arch::PPC, Mode::Mode32, NO_EXTRA_MODE, Some(endian))
            }
            DisasmArchitecture::PowerPc64 => {
                Capstone::new_raw(Arch::PPC, Mode::Mode64, NO_EXTRA_MODE, Some(endian))
            }
            DisasmArchitecture::RiscV32 => Capstone::new_raw(
                Arch::RISCV,
                Mode::RiscV32,
                [ExtraMode::RiscVC].into_iter(),
                Some(endian),
            ),
            DisasmArchitecture::RiscV64 => Capstone::new_raw(
                Arch::RISCV,
                Mode::RiscV64,
                [ExtraMode::RiscVC].into_iter(),
                Some(endian),
            ),
        }
        .map_err(|error| {
            DisassemblyError(format!(
                "cannot initialize {} disassembler: {error}",
                architecture.label()
            ))
        })?;

        capstone.set_detail(true).map_err(|error| {
            DisassemblyError(format!("cannot enable instruction details: {error}"))
        })?;
        if matches!(
            architecture,
            DisasmArchitecture::X86_16 | DisasmArchitecture::X86_32 | DisasmArchitecture::X86_64
        ) {
            capstone
                .set_syntax(Syntax::Intel)
                .map_err(|error| DisassemblyError(format!("cannot set Intel syntax: {error}")))?;
        }

        Ok(Self {
            capstone,
            architecture,
        })
    }

    pub fn decode_one(
        &self,
        bytes: &[u8],
        file_offset: u64,
        address: u64,
    ) -> Result<Option<DecodedInstruction>, DisassemblyError> {
        if bytes.is_empty() {
            return Ok(None);
        }
        let decoded = self
            .capstone
            .disasm_count(bytes, address, 1)
            .map_err(|error| {
                DisassemblyError(format!("disassembly failed at 0x{address:X}: {error}"))
            })?;
        let Some(instruction) = decoded.iter().next() else {
            return Ok(None);
        };
        let size = instruction.bytes().len();
        if size == 0 || size > u8::MAX as usize || size > bytes.len() {
            return Err(DisassemblyError(format!(
                "decoder returned invalid instruction length {size} at 0x{address:X}"
            )));
        }

        let mnemonic = instruction.mnemonic().unwrap_or_default().to_string();
        let operands = instruction.op_str().unwrap_or_default().to_string();
        let detail = self.capstone.insn_detail(instruction).map_err(|error| {
            DisassemblyError(format!(
                "instruction detail unavailable at 0x{address:X}: {error}"
            ))
        })?;
        let mut groups = Vec::new();
        for group in detail.groups() {
            if let Some(name) = self.capstone.group_name(*group) {
                groups.push(name.to_ascii_lowercase());
            }
        }
        let flow = classify_flow(self.architecture, &mnemonic, &operands, &groups);
        let operand_details = if matches!(
            self.architecture,
            DisasmArchitecture::X86_16 | DisasmArchitecture::X86_32 | DisasmArchitecture::X86_64
        ) {
            detail
                .arch_detail()
                .operands()
                .iter()
                .map(|operand| format!("{operand:?}"))
                .collect::<Vec<_>>()
        } else if operands.is_empty() {
            Vec::new()
        } else {
            // Capstone 0.14's ARM64 operand wrapper can panic when decoding an
            // unknown operand enum from malformed bytes. Retain the textual
            // operands for non-x86 architectures until a fallible decoder API
            // is available instead of calling that infallible wrapper.
            vec![operands.clone()]
        };
        let registers_read = detail
            .regs_read()
            .iter()
            .filter_map(|register| self.capstone.reg_name(*register))
            .collect::<Vec<_>>();
        let registers_written = detail
            .regs_write()
            .iter()
            .filter_map(|register| self.capstone.reg_name(*register))
            .collect::<Vec<_>>();
        let target = if matches!(
            flow,
            FlowKind::Call | FlowKind::Jump | FlowKind::ConditionalJump
        ) {
            parse_direct_target(&operands)
        } else {
            None
        };
        let data_references =
            self.data_references(&detail, &mnemonic, &operands, address, size as u64);

        Ok(Some(DecodedInstruction {
            instruction: Instruction {
                file_offset,
                address,
                size: size as u8,
                instruction_id: instruction.id().0,
                bytes: instruction.bytes().to_vec(),
                mnemonic,
                operands,
                operand_details,
                registers_read,
                registers_written,
                groups: groups.clone(),
                annotations: Vec::new(),
                flow,
                target,
            },
            data_references,
        }))
    }

    fn data_references(
        &self,
        detail: &capstone::InsnDetail<'_>,
        mnemonic: &str,
        operands: &str,
        instruction_address: u64,
        instruction_size: u64,
    ) -> Vec<u64> {
        match self.architecture {
            DisasmArchitecture::X86_16
            | DisasmArchitecture::X86_32
            | DisasmArchitecture::X86_64 => {
                self.x86_data_references(detail, instruction_address, instruction_size)
            }
            DisasmArchitecture::Arm | DisasmArchitecture::Thumb => {
                arm_literal_reference(self.architecture, mnemonic, operands, instruction_address)
                    .into_iter()
                    .collect()
            }
            DisasmArchitecture::Aarch64 => aarch64_data_reference(mnemonic, operands)
                .into_iter()
                .collect(),
            DisasmArchitecture::RiscV32 | DisasmArchitecture::RiscV64 => {
                riscv_pc_relative_reference(mnemonic, operands, instruction_address)
                    .into_iter()
                    .collect()
            }
            DisasmArchitecture::Mips32 | DisasmArchitecture::Mips64 => {
                self.mips_data_references(detail)
            }
            DisasmArchitecture::PowerPc32 | DisasmArchitecture::PowerPc64 => {
                self.powerpc_data_references(detail)
            }
        }
    }

    fn mips_data_references(&self, detail: &capstone::InsnDetail<'_>) -> Vec<u64> {
        let arch_detail = detail.arch_detail();
        let Some(mips_detail) = arch_detail.mips() else {
            return Vec::new();
        };
        let mut references = Vec::new();
        for operand in mips_detail.operands() {
            if let MipsOperand::Mem(memory) = operand {
                let base_name = self
                    .capstone
                    .reg_name(memory.base())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if is_absolute_mips_base(&base_name) {
                    if let Ok(target) = u64::try_from(memory.disp()) {
                        references.push(target);
                    }
                }
            }
        }
        references.sort_unstable();
        references.dedup();
        references
    }

    fn powerpc_data_references(&self, detail: &capstone::InsnDetail<'_>) -> Vec<u64> {
        let arch_detail = detail.arch_detail();
        let Some(powerpc_detail) = arch_detail.ppc() else {
            return Vec::new();
        };
        let mut references = Vec::new();
        for operand in powerpc_detail.operands() {
            if let PpcOperand::Mem(memory) = operand {
                let base_name = self
                    .capstone
                    .reg_name(memory.base())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if is_absolute_powerpc_base(&base_name) {
                    if let Ok(target) = u64::try_from(memory.disp()) {
                        references.push(target);
                    }
                }
            }
        }
        references.sort_unstable();
        references.dedup();
        references
    }

    fn x86_data_references(
        &self,
        detail: &capstone::InsnDetail<'_>,
        instruction_address: u64,
        instruction_size: u64,
    ) -> Vec<u64> {
        let arch_detail = detail.arch_detail();
        let Some(x86_detail) = arch_detail.x86() else {
            return Vec::new();
        };
        let mut references = Vec::new();
        for operand in x86_detail.operands() {
            if let X86OperandType::Mem(memory) = operand.op_type {
                let base_name = self
                    .capstone
                    .reg_name(memory.base())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let index_name = self
                    .capstone
                    .reg_name(memory.index())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let target = if base_name == "rip" || base_name == "eip" {
                    instruction_address
                        .checked_add(instruction_size)
                        .and_then(|next| add_signed(next, memory.disp()))
                } else if register_is_invalid(&base_name) && register_is_invalid(&index_name) {
                    u64::try_from(memory.disp()).ok()
                } else {
                    None
                };
                if let Some(target) = target {
                    references.push(target);
                }
            }
        }
        references.sort_unstable();
        references.dedup();
        references
    }
}

impl DisassemblyBackend for Decoder {
    fn decode_one(
        &self,
        bytes: &[u8],
        file_offset: u64,
        address: u64,
    ) -> Result<Option<DecodedInstruction>, DisassemblyError> {
        Decoder::decode_one(self, bytes, file_offset, address)
    }
}

fn parse_signed_immediate(value: &str) -> Option<i64> {
    let token = value
        .split(|character: char| character.is_whitespace() || character == ',')
        .rfind(|part| !part.is_empty())?;
    let token = token.trim_matches(|character: char| {
        matches!(character, '#' | '[' | ']' | '(' | ')' | '{' | '}' | ',')
    });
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

fn arm_literal_reference(
    architecture: DisasmArchitecture,
    mnemonic: &str,
    operands: &str,
    instruction_address: u64,
) -> Option<u64> {
    let name = mnemonic.to_ascii_lowercase();
    let text = operands.to_ascii_lowercase();
    if !(name.starts_with("ldr") || name == "vldr") || !text.contains("pc") {
        return None;
    }
    let displacement = parse_signed_immediate(operands).unwrap_or(0);
    let pc = match architecture {
        DisasmArchitecture::Arm => instruction_address.checked_add(8)?,
        DisasmArchitecture::Thumb => instruction_address.checked_add(4)? & !3,
        _ => return None,
    };
    add_signed(pc, displacement)
}

fn aarch64_data_reference(mnemonic: &str, operands: &str) -> Option<u64> {
    let name = mnemonic.to_ascii_lowercase();
    if !matches!(
        name.as_str(),
        "adr" | "adrp" | "ldr" | "ldrsw" | "prfm" | "ldur"
    ) {
        return None;
    }
    if operands.contains('[') || operands.contains('(') {
        return None;
    }
    parse_direct_target(operands)
}

fn riscv_pc_relative_reference(
    mnemonic: &str,
    operands: &str,
    instruction_address: u64,
) -> Option<u64> {
    if !mnemonic.eq_ignore_ascii_case("auipc") {
        return None;
    }
    let immediate = parse_signed_immediate(operands)?;
    let value = i32::try_from(immediate).ok()?;
    let sign_extended = if (-0x80000..=0x7FFFF).contains(&value) {
        i64::from(value) << 12
    } else {
        i64::from(value)
    };
    add_signed(instruction_address, sign_extended)
}

pub struct DecodedInstruction {
    pub instruction: Instruction,
    pub data_references: Vec<u64>,
}

fn register_is_invalid(name: &str) -> bool {
    name.is_empty() || name == "invalid" || name == "invalid_reg"
}

fn is_absolute_mips_base(name: &str) -> bool {
    let normalized = name.trim_start_matches(char::from(36));
    register_is_invalid(name) || matches!(normalized, "zero" | "r0")
}

fn is_absolute_powerpc_base(name: &str) -> bool {
    let normalized = name.trim_start_matches(char::from(36));
    register_is_invalid(name) || matches!(normalized, "0" | "r0")
}

fn add_signed(base: u64, displacement: i64) -> Option<u64> {
    if displacement >= 0 {
        base.checked_add(displacement as u64)
    } else {
        base.checked_sub(displacement.unsigned_abs())
    }
}

fn classify_flow(
    architecture: DisasmArchitecture,
    mnemonic: &str,
    operands: &str,
    groups: &[String],
) -> FlowKind {
    let name = mnemonic.to_ascii_lowercase();
    let operand_text = operands.to_ascii_lowercase().replace('$', "");
    let has_group = |expected: &str| groups.iter().any(|group| group == expected);

    if matches!(
        architecture,
        DisasmArchitecture::PowerPc32 | DisasmArchitecture::PowerPc64
    ) && matches!(name.as_str(), "blr" | "bclr" | "bclrl")
    {
        return FlowKind::Return;
    }
    if matches!(
        architecture,
        DisasmArchitecture::Arm | DisasmArchitecture::Thumb
    ) && name == "bx"
        && (operand_text.contains("lr") || operand_text.contains("r14"))
    {
        return FlowKind::Return;
    }
    if matches!(
        architecture,
        DisasmArchitecture::Mips32 | DisasmArchitecture::Mips64
    ) && name == "jr"
        && (operand_text.contains("ra") || operand_text.contains("r31"))
    {
        return FlowKind::Return;
    }
    if matches!(
        architecture,
        DisasmArchitecture::RiscV32 | DisasmArchitecture::RiscV64
    ) {
        let destination = operand_text.split(',').next().unwrap_or_default().trim();
        if name == "jal" {
            return if matches!(destination, "ra" | "x1") {
                FlowKind::Call
            } else {
                FlowKind::Jump
            };
        }
        if name == "jalr" {
            if matches!(destination, "zero" | "x0")
                && (operand_text.contains("ra") || operand_text.contains("x1"))
            {
                return FlowKind::Return;
            }
            return if matches!(destination, "ra" | "x1") {
                FlowKind::Call
            } else {
                FlowKind::Jump
            };
        }
    }
    if name == "pop" && operand_text.contains("pc")
        || name == "mov" && operand_text.contains("pc") && operand_text.contains("lr")
    {
        return FlowKind::Return;
    }

    if has_group("call")
        || matches!(
            name.as_str(),
            "call" | "callq" | "bl" | "blx" | "blr" | "jal" | "jalr" | "bctrl" | "bcl"
        )
    {
        return FlowKind::Call;
    }
    if has_group("ret")
        || has_group("iret")
        || name.starts_with("ret")
        || matches!(name.as_str(), "eret" | "rfe" | "rfi")
    {
        return FlowKind::Return;
    }
    if has_group("int")
        || has_group("privilege")
        || matches!(
            name.as_str(),
            "hlt"
                | "ud2"
                | "brk"
                | "bkpt"
                | "ebreak"
                | "ecall"
                | "svc"
                | "syscall"
                | "sysenter"
                | "sc"
        )
    {
        return FlowKind::Trap;
    }
    if has_group("jump")
        || matches!(
            name.as_str(),
            "jmp" | "jmpq" | "ljmp" | "b" | "br" | "bx" | "j" | "jr" | "bctr" | "bclr"
        )
    {
        let unconditional = matches!(
            name.as_str(),
            "jmp" | "jmpq" | "ljmp" | "b" | "br" | "bx" | "j" | "jr" | "bctr" | "bclr"
        );
        return if unconditional {
            FlowKind::Jump
        } else {
            FlowKind::ConditionalJump
        };
    }
    FlowKind::Normal
}

fn parse_direct_target(operands: &str) -> Option<u64> {
    // Memory-indirect operands must never be mistaken for their displacement.
    if operands
        .chars()
        .any(|character| matches!(character, '[' | ']' | '(' | ')' | '*'))
        || operands.to_ascii_lowercase().contains("ptr")
    {
        return None;
    }
    for token in operands
        .split(|character: char| character.is_whitespace() || character == ',')
        .rev()
    {
        let cleaned = token
            .trim()
            .trim_start_matches('#')
            .trim_start_matches('$')
            .trim_matches(|character: char| {
                matches!(character, '[' | ']' | '(' | ')' | '{' | '}' | ',')
            });
        if cleaned.is_empty() {
            continue;
        }
        if let Some(hex_value) = cleaned
            .strip_prefix("0x")
            .or_else(|| cleaned.strip_prefix("0X"))
        {
            if let Ok(value) = u64::from_str_radix(hex_value, 16) {
                return Some(value);
            }
        } else if cleaned.chars().all(|character| character.is_ascii_digit()) {
            if let Ok(value) = cleaned.parse::<u64>() {
                return Some(value);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{classify_flow, parse_direct_target, Decoder};
    use crate::disasm::model::{DisasmArchitecture, Endianness, FlowKind};

    #[test]
    fn classifies_control_flow_groups_and_architecture_specific_returns() {
        let x86 = DisasmArchitecture::X86_64;
        assert_eq!(
            classify_flow(x86, "call", "0x1000", &["call".to_string()]),
            FlowKind::Call
        );
        assert_eq!(
            classify_flow(x86, "jne", "0x1000", &["jump".to_string()]),
            FlowKind::ConditionalJump
        );
        assert_eq!(
            classify_flow(x86, "jmp", "0x1000", &["jump".to_string()]),
            FlowKind::Jump
        );
        assert_eq!(
            classify_flow(x86, "ret", "", &["ret".to_string()]),
            FlowKind::Return
        );
        assert_eq!(
            classify_flow(
                DisasmArchitecture::PowerPc64,
                "blr",
                "",
                &["jump".to_string()]
            ),
            FlowKind::Return
        );
        assert_eq!(
            classify_flow(DisasmArchitecture::Arm, "bx", "lr", &["jump".to_string()]),
            FlowKind::Return
        );
        assert_eq!(
            classify_flow(
                DisasmArchitecture::Mips32,
                "jr",
                "$ra",
                &["jump".to_string()]
            ),
            FlowKind::Return
        );
    }

    #[test]
    fn parses_direct_branch_targets_from_common_syntaxes() {
        assert_eq!(parse_direct_target("0x401020"), Some(0x401020));
        assert_eq!(parse_direct_target("#0x800010"), Some(0x800010));
        assert_eq!(parse_direct_target("r0, 0x1000"), Some(0x1000));
        assert_eq!(parse_direct_target("rax"), None);
    }

    #[test]
    fn decodes_x86_64_instructions_and_direct_branches() {
        let decoder = Decoder::new(DisasmArchitecture::X86_64, Endianness::Little).unwrap();
        let bytes = [0x55, 0x48, 0x89, 0xE5, 0xE8, 0xF7, 0x0F, 0x00, 0x00, 0xC3];
        let first = decoder
            .decode_one(&bytes, 0x100, 0x401000)
            .unwrap()
            .unwrap();
        assert_eq!(first.instruction.mnemonic, "push");
        let call = decoder
            .decode_one(&bytes[4..], 0x104, 0x401004)
            .unwrap()
            .unwrap();
        assert_eq!(call.instruction.flow, FlowKind::Call);
        assert_eq!(call.instruction.target, Some(0x402000));
    }

    #[test]
    fn malformed_aarch64_operand_metadata_does_not_panic() {
        let decoder = Decoder::new(DisasmArchitecture::Aarch64, Endianness::Little).unwrap();
        let malformed = [0xF5, 0x01, 0x01, 0xD5, 0x3D];
        let result = decoder.decode_one(&malformed, 0, 0x1000);
        assert!(result.is_ok());
    }

    #[test]
    fn decodes_arm_thumb_aarch64_mips_powerpc_and_riscv_modes() {
        let samples = [
            (
                DisasmArchitecture::Arm,
                Endianness::Little,
                vec![0x1E, 0xFF, 0x2F, 0xE1],
            ),
            (
                DisasmArchitecture::Thumb,
                Endianness::Little,
                vec![0x70, 0x47],
            ),
            (
                DisasmArchitecture::Aarch64,
                Endianness::Little,
                vec![0xC0, 0x03, 0x5F, 0xD6],
            ),
            (
                DisasmArchitecture::Mips32,
                Endianness::Big,
                vec![0x03, 0xE0, 0x00, 0x08],
            ),
            (
                DisasmArchitecture::PowerPc32,
                Endianness::Big,
                vec![0x4E, 0x80, 0x00, 0x20],
            ),
            (
                DisasmArchitecture::RiscV32,
                Endianness::Little,
                vec![0x67, 0x80, 0x00, 0x00],
            ),
        ];
        for (architecture, endian, bytes) in samples {
            let decoder = Decoder::new(architecture, endian).unwrap();
            let instruction = decoder.decode_one(&bytes, 0, 0x1000).unwrap().unwrap();
            assert!(
                !instruction.instruction.mnemonic.is_empty(),
                "{}",
                architecture.label()
            );
        }
    }

    #[test]
    fn resolves_absolute_mips_memory_references_and_ignores_register_relative_loads() {
        let decoder = Decoder::new(DisasmArchitecture::Mips32, Endianness::Little).unwrap();
        let absolute_lw = [0x00, 0x01, 0x02, 0x8C]; // lw v0, 0x100(zero)
        let decoded = decoder.decode_one(&absolute_lw, 0, 0x1000).unwrap().unwrap();
        assert_eq!(decoded.data_references, vec![0x100]);

        let based_lw = [0x00, 0x01, 0x02, 0x8D]; // lw v0, 0x100(t0)
        let decoded = decoder.decode_one(&based_lw, 0, 0x1000).unwrap().unwrap();
        assert!(decoded.data_references.is_empty());
    }

    #[test]
    fn resolves_absolute_powerpc_memory_references_and_ignores_register_relative_loads() {
        let decoder = Decoder::new(DisasmArchitecture::PowerPc32, Endianness::Big).unwrap();
        let absolute_lwz = [0x80, 0x60, 0x01, 0x00]; // lwz r3, 0x100(0)
        let decoded = decoder.decode_one(&absolute_lwz, 0, 0x1000).unwrap().unwrap();
        assert_eq!(decoded.data_references, vec![0x100]);

        let based_lwz = [0x80, 0x64, 0x01, 0x00]; // lwz r3, 0x100(r4)
        let decoded = decoder.decode_one(&based_lwz, 0, 0x1000).unwrap().unwrap();
        assert!(decoded.data_references.is_empty());
    }

    #[test]
    fn resolves_pc_relative_data_references_for_arm_thumb_aarch64_and_riscv() {
        let thumb = Decoder::new(DisasmArchitecture::Thumb, Endianness::Little).unwrap();
        let ldr_literal = [0x02, 0x48]; // ldr r0, [pc, #8]
        let thumb_instruction = thumb.decode_one(&ldr_literal, 0, 0x1000).unwrap().unwrap();
        assert!(thumb_instruction.data_references.contains(&0x100C));

        let aarch64 = Decoder::new(DisasmArchitecture::Aarch64, Endianness::Little).unwrap();
        let adr_x0 = [0x00, 0x08, 0x00, 0x10]; // adr x0, #0x100
        let arm64_instruction = aarch64.decode_one(&adr_x0, 0, 0x1000).unwrap().unwrap();
        assert!(arm64_instruction.data_references.contains(&0x1100));

        let riscv = Decoder::new(DisasmArchitecture::RiscV32, Endianness::Little).unwrap();
        let auipc_t0 = [0x97, 0x12, 0x00, 0x00]; // auipc t0, 1
        let riscv_instruction = riscv.decode_one(&auipc_t0, 0, 0x1000).unwrap().unwrap();
        assert!(riscv_instruction.data_references.contains(&0x2000));
    }
}
), "zero" | "r0")
}

fn is_absolute_powerpc_base(name: &str) -> bool {
    register_is_invalid(name) || matches!(name.trim_start_matches('

fn add_signed(base: u64, displacement: i64) -> Option<u64> {
    if displacement >= 0 {
        base.checked_add(displacement as u64)
    } else {
        base.checked_sub(displacement.unsigned_abs())
    }
}

fn classify_flow(
    architecture: DisasmArchitecture,
    mnemonic: &str,
    operands: &str,
    groups: &[String],
) -> FlowKind {
    let name = mnemonic.to_ascii_lowercase();
    let operand_text = operands.to_ascii_lowercase().replace('$', "");
    let has_group = |expected: &str| groups.iter().any(|group| group == expected);

    if matches!(
        architecture,
        DisasmArchitecture::PowerPc32 | DisasmArchitecture::PowerPc64
    ) && matches!(name.as_str(), "blr" | "bclr" | "bclrl")
    {
        return FlowKind::Return;
    }
    if matches!(
        architecture,
        DisasmArchitecture::Arm | DisasmArchitecture::Thumb
    ) && name == "bx"
        && (operand_text.contains("lr") || operand_text.contains("r14"))
    {
        return FlowKind::Return;
    }
    if matches!(
        architecture,
        DisasmArchitecture::Mips32 | DisasmArchitecture::Mips64
    ) && name == "jr"
        && (operand_text.contains("ra") || operand_text.contains("r31"))
    {
        return FlowKind::Return;
    }
    if matches!(
        architecture,
        DisasmArchitecture::RiscV32 | DisasmArchitecture::RiscV64
    ) {
        let destination = operand_text.split(',').next().unwrap_or_default().trim();
        if name == "jal" {
            return if matches!(destination, "ra" | "x1") {
                FlowKind::Call
            } else {
                FlowKind::Jump
            };
        }
        if name == "jalr" {
            if matches!(destination, "zero" | "x0")
                && (operand_text.contains("ra") || operand_text.contains("x1"))
            {
                return FlowKind::Return;
            }
            return if matches!(destination, "ra" | "x1") {
                FlowKind::Call
            } else {
                FlowKind::Jump
            };
        }
    }
    if name == "pop" && operand_text.contains("pc")
        || name == "mov" && operand_text.contains("pc") && operand_text.contains("lr")
    {
        return FlowKind::Return;
    }

    if has_group("call")
        || matches!(
            name.as_str(),
            "call" | "callq" | "bl" | "blx" | "blr" | "jal" | "jalr" | "bctrl" | "bcl"
        )
    {
        return FlowKind::Call;
    }
    if has_group("ret")
        || has_group("iret")
        || name.starts_with("ret")
        || matches!(name.as_str(), "eret" | "rfe" | "rfi")
    {
        return FlowKind::Return;
    }
    if has_group("int")
        || has_group("privilege")
        || matches!(
            name.as_str(),
            "hlt"
                | "ud2"
                | "brk"
                | "bkpt"
                | "ebreak"
                | "ecall"
                | "svc"
                | "syscall"
                | "sysenter"
                | "sc"
        )
    {
        return FlowKind::Trap;
    }
    if has_group("jump")
        || matches!(
            name.as_str(),
            "jmp" | "jmpq" | "ljmp" | "b" | "br" | "bx" | "j" | "jr" | "bctr" | "bclr"
        )
    {
        let unconditional = matches!(
            name.as_str(),
            "jmp" | "jmpq" | "ljmp" | "b" | "br" | "bx" | "j" | "jr" | "bctr" | "bclr"
        );
        return if unconditional {
            FlowKind::Jump
        } else {
            FlowKind::ConditionalJump
        };
    }
    FlowKind::Normal
}

fn parse_direct_target(operands: &str) -> Option<u64> {
    // Memory-indirect operands must never be mistaken for their displacement.
    if operands
        .chars()
        .any(|character| matches!(character, '[' | ']' | '(' | ')' | '*'))
        || operands.to_ascii_lowercase().contains("ptr")
    {
        return None;
    }
    for token in operands
        .split(|character: char| character.is_whitespace() || character == ',')
        .rev()
    {
        let cleaned = token
            .trim()
            .trim_start_matches('#')
            .trim_start_matches('$')
            .trim_matches(|character: char| {
                matches!(character, '[' | ']' | '(' | ')' | '{' | '}' | ',')
            });
        if cleaned.is_empty() {
            continue;
        }
        if let Some(hex_value) = cleaned
            .strip_prefix("0x")
            .or_else(|| cleaned.strip_prefix("0X"))
        {
            if let Ok(value) = u64::from_str_radix(hex_value, 16) {
                return Some(value);
            }
        } else if cleaned.chars().all(|character| character.is_ascii_digit()) {
            if let Ok(value) = cleaned.parse::<u64>() {
                return Some(value);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{classify_flow, parse_direct_target, Decoder};
    use crate::disasm::model::{DisasmArchitecture, Endianness, FlowKind};

    #[test]
    fn classifies_control_flow_groups_and_architecture_specific_returns() {
        let x86 = DisasmArchitecture::X86_64;
        assert_eq!(
            classify_flow(x86, "call", "0x1000", &["call".to_string()]),
            FlowKind::Call
        );
        assert_eq!(
            classify_flow(x86, "jne", "0x1000", &["jump".to_string()]),
            FlowKind::ConditionalJump
        );
        assert_eq!(
            classify_flow(x86, "jmp", "0x1000", &["jump".to_string()]),
            FlowKind::Jump
        );
        assert_eq!(
            classify_flow(x86, "ret", "", &["ret".to_string()]),
            FlowKind::Return
        );
        assert_eq!(
            classify_flow(
                DisasmArchitecture::PowerPc64,
                "blr",
                "",
                &["jump".to_string()]
            ),
            FlowKind::Return
        );
        assert_eq!(
            classify_flow(DisasmArchitecture::Arm, "bx", "lr", &["jump".to_string()]),
            FlowKind::Return
        );
        assert_eq!(
            classify_flow(
                DisasmArchitecture::Mips32,
                "jr",
                "$ra",
                &["jump".to_string()]
            ),
            FlowKind::Return
        );
    }

    #[test]
    fn parses_direct_branch_targets_from_common_syntaxes() {
        assert_eq!(parse_direct_target("0x401020"), Some(0x401020));
        assert_eq!(parse_direct_target("#0x800010"), Some(0x800010));
        assert_eq!(parse_direct_target("r0, 0x1000"), Some(0x1000));
        assert_eq!(parse_direct_target("rax"), None);
    }

    #[test]
    fn decodes_x86_64_instructions_and_direct_branches() {
        let decoder = Decoder::new(DisasmArchitecture::X86_64, Endianness::Little).unwrap();
        let bytes = [0x55, 0x48, 0x89, 0xE5, 0xE8, 0xF7, 0x0F, 0x00, 0x00, 0xC3];
        let first = decoder
            .decode_one(&bytes, 0x100, 0x401000)
            .unwrap()
            .unwrap();
        assert_eq!(first.instruction.mnemonic, "push");
        let call = decoder
            .decode_one(&bytes[4..], 0x104, 0x401004)
            .unwrap()
            .unwrap();
        assert_eq!(call.instruction.flow, FlowKind::Call);
        assert_eq!(call.instruction.target, Some(0x402000));
    }

    #[test]
    fn malformed_aarch64_operand_metadata_does_not_panic() {
        let decoder = Decoder::new(DisasmArchitecture::Aarch64, Endianness::Little).unwrap();
        let malformed = [0xF5, 0x01, 0x01, 0xD5, 0x3D];
        let result = decoder.decode_one(&malformed, 0, 0x1000);
        assert!(result.is_ok());
    }

    #[test]
    fn decodes_arm_thumb_aarch64_mips_powerpc_and_riscv_modes() {
        let samples = [
            (
                DisasmArchitecture::Arm,
                Endianness::Little,
                vec![0x1E, 0xFF, 0x2F, 0xE1],
            ),
            (
                DisasmArchitecture::Thumb,
                Endianness::Little,
                vec![0x70, 0x47],
            ),
            (
                DisasmArchitecture::Aarch64,
                Endianness::Little,
                vec![0xC0, 0x03, 0x5F, 0xD6],
            ),
            (
                DisasmArchitecture::Mips32,
                Endianness::Big,
                vec![0x03, 0xE0, 0x00, 0x08],
            ),
            (
                DisasmArchitecture::PowerPc32,
                Endianness::Big,
                vec![0x4E, 0x80, 0x00, 0x20],
            ),
            (
                DisasmArchitecture::RiscV32,
                Endianness::Little,
                vec![0x67, 0x80, 0x00, 0x00],
            ),
        ];
        for (architecture, endian, bytes) in samples {
            let decoder = Decoder::new(architecture, endian).unwrap();
            let instruction = decoder.decode_one(&bytes, 0, 0x1000).unwrap().unwrap();
            assert!(
                !instruction.instruction.mnemonic.is_empty(),
                "{}",
                architecture.label()
            );
        }
    }

    #[test]
    fn resolves_pc_relative_data_references_for_arm_thumb_aarch64_and_riscv() {
        let thumb = Decoder::new(DisasmArchitecture::Thumb, Endianness::Little).unwrap();
        let ldr_literal = [0x02, 0x48]; // ldr r0, [pc, #8]
        let thumb_instruction = thumb.decode_one(&ldr_literal, 0, 0x1000).unwrap().unwrap();
        assert!(thumb_instruction.data_references.contains(&0x100C));

        let aarch64 = Decoder::new(DisasmArchitecture::Aarch64, Endianness::Little).unwrap();
        let adr_x0 = [0x00, 0x08, 0x00, 0x10]; // adr x0, #0x100
        let arm64_instruction = aarch64.decode_one(&adr_x0, 0, 0x1000).unwrap().unwrap();
        assert!(arm64_instruction.data_references.contains(&0x1100));

        let riscv = Decoder::new(DisasmArchitecture::RiscV32, Endianness::Little).unwrap();
        let auipc_t0 = [0x97, 0x12, 0x00, 0x00]; // auipc t0, 1
        let riscv_instruction = riscv.decode_one(&auipc_t0, 0, 0x1000).unwrap().unwrap();
        assert!(riscv_instruction.data_references.contains(&0x2000));
    }
}
), "0" | "r0")
}

fn add_signed(base: u64, displacement: i64) -> Option<u64> {
    if displacement >= 0 {
        base.checked_add(displacement as u64)
    } else {
        base.checked_sub(displacement.unsigned_abs())
    }
}

fn classify_flow(
    architecture: DisasmArchitecture,
    mnemonic: &str,
    operands: &str,
    groups: &[String],
) -> FlowKind {
    let name = mnemonic.to_ascii_lowercase();
    let operand_text = operands.to_ascii_lowercase().replace('$', "");
    let has_group = |expected: &str| groups.iter().any(|group| group == expected);

    if matches!(
        architecture,
        DisasmArchitecture::PowerPc32 | DisasmArchitecture::PowerPc64
    ) && matches!(name.as_str(), "blr" | "bclr" | "bclrl")
    {
        return FlowKind::Return;
    }
    if matches!(
        architecture,
        DisasmArchitecture::Arm | DisasmArchitecture::Thumb
    ) && name == "bx"
        && (operand_text.contains("lr") || operand_text.contains("r14"))
    {
        return FlowKind::Return;
    }
    if matches!(
        architecture,
        DisasmArchitecture::Mips32 | DisasmArchitecture::Mips64
    ) && name == "jr"
        && (operand_text.contains("ra") || operand_text.contains("r31"))
    {
        return FlowKind::Return;
    }
    if matches!(
        architecture,
        DisasmArchitecture::RiscV32 | DisasmArchitecture::RiscV64
    ) {
        let destination = operand_text.split(',').next().unwrap_or_default().trim();
        if name == "jal" {
            return if matches!(destination, "ra" | "x1") {
                FlowKind::Call
            } else {
                FlowKind::Jump
            };
        }
        if name == "jalr" {
            if matches!(destination, "zero" | "x0")
                && (operand_text.contains("ra") || operand_text.contains("x1"))
            {
                return FlowKind::Return;
            }
            return if matches!(destination, "ra" | "x1") {
                FlowKind::Call
            } else {
                FlowKind::Jump
            };
        }
    }
    if name == "pop" && operand_text.contains("pc")
        || name == "mov" && operand_text.contains("pc") && operand_text.contains("lr")
    {
        return FlowKind::Return;
    }

    if has_group("call")
        || matches!(
            name.as_str(),
            "call" | "callq" | "bl" | "blx" | "blr" | "jal" | "jalr" | "bctrl" | "bcl"
        )
    {
        return FlowKind::Call;
    }
    if has_group("ret")
        || has_group("iret")
        || name.starts_with("ret")
        || matches!(name.as_str(), "eret" | "rfe" | "rfi")
    {
        return FlowKind::Return;
    }
    if has_group("int")
        || has_group("privilege")
        || matches!(
            name.as_str(),
            "hlt"
                | "ud2"
                | "brk"
                | "bkpt"
                | "ebreak"
                | "ecall"
                | "svc"
                | "syscall"
                | "sysenter"
                | "sc"
        )
    {
        return FlowKind::Trap;
    }
    if has_group("jump")
        || matches!(
            name.as_str(),
            "jmp" | "jmpq" | "ljmp" | "b" | "br" | "bx" | "j" | "jr" | "bctr" | "bclr"
        )
    {
        let unconditional = matches!(
            name.as_str(),
            "jmp" | "jmpq" | "ljmp" | "b" | "br" | "bx" | "j" | "jr" | "bctr" | "bclr"
        );
        return if unconditional {
            FlowKind::Jump
        } else {
            FlowKind::ConditionalJump
        };
    }
    FlowKind::Normal
}

fn parse_direct_target(operands: &str) -> Option<u64> {
    // Memory-indirect operands must never be mistaken for their displacement.
    if operands
        .chars()
        .any(|character| matches!(character, '[' | ']' | '(' | ')' | '*'))
        || operands.to_ascii_lowercase().contains("ptr")
    {
        return None;
    }
    for token in operands
        .split(|character: char| character.is_whitespace() || character == ',')
        .rev()
    {
        let cleaned = token
            .trim()
            .trim_start_matches('#')
            .trim_start_matches('$')
            .trim_matches(|character: char| {
                matches!(character, '[' | ']' | '(' | ')' | '{' | '}' | ',')
            });
        if cleaned.is_empty() {
            continue;
        }
        if let Some(hex_value) = cleaned
            .strip_prefix("0x")
            .or_else(|| cleaned.strip_prefix("0X"))
        {
            if let Ok(value) = u64::from_str_radix(hex_value, 16) {
                return Some(value);
            }
        } else if cleaned.chars().all(|character| character.is_ascii_digit()) {
            if let Ok(value) = cleaned.parse::<u64>() {
                return Some(value);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{classify_flow, parse_direct_target, Decoder};
    use crate::disasm::model::{DisasmArchitecture, Endianness, FlowKind};

    #[test]
    fn classifies_control_flow_groups_and_architecture_specific_returns() {
        let x86 = DisasmArchitecture::X86_64;
        assert_eq!(
            classify_flow(x86, "call", "0x1000", &["call".to_string()]),
            FlowKind::Call
        );
        assert_eq!(
            classify_flow(x86, "jne", "0x1000", &["jump".to_string()]),
            FlowKind::ConditionalJump
        );
        assert_eq!(
            classify_flow(x86, "jmp", "0x1000", &["jump".to_string()]),
            FlowKind::Jump
        );
        assert_eq!(
            classify_flow(x86, "ret", "", &["ret".to_string()]),
            FlowKind::Return
        );
        assert_eq!(
            classify_flow(
                DisasmArchitecture::PowerPc64,
                "blr",
                "",
                &["jump".to_string()]
            ),
            FlowKind::Return
        );
        assert_eq!(
            classify_flow(DisasmArchitecture::Arm, "bx", "lr", &["jump".to_string()]),
            FlowKind::Return
        );
        assert_eq!(
            classify_flow(
                DisasmArchitecture::Mips32,
                "jr",
                "$ra",
                &["jump".to_string()]
            ),
            FlowKind::Return
        );
    }

    #[test]
    fn parses_direct_branch_targets_from_common_syntaxes() {
        assert_eq!(parse_direct_target("0x401020"), Some(0x401020));
        assert_eq!(parse_direct_target("#0x800010"), Some(0x800010));
        assert_eq!(parse_direct_target("r0, 0x1000"), Some(0x1000));
        assert_eq!(parse_direct_target("rax"), None);
    }

    #[test]
    fn decodes_x86_64_instructions_and_direct_branches() {
        let decoder = Decoder::new(DisasmArchitecture::X86_64, Endianness::Little).unwrap();
        let bytes = [0x55, 0x48, 0x89, 0xE5, 0xE8, 0xF7, 0x0F, 0x00, 0x00, 0xC3];
        let first = decoder
            .decode_one(&bytes, 0x100, 0x401000)
            .unwrap()
            .unwrap();
        assert_eq!(first.instruction.mnemonic, "push");
        let call = decoder
            .decode_one(&bytes[4..], 0x104, 0x401004)
            .unwrap()
            .unwrap();
        assert_eq!(call.instruction.flow, FlowKind::Call);
        assert_eq!(call.instruction.target, Some(0x402000));
    }

    #[test]
    fn malformed_aarch64_operand_metadata_does_not_panic() {
        let decoder = Decoder::new(DisasmArchitecture::Aarch64, Endianness::Little).unwrap();
        let malformed = [0xF5, 0x01, 0x01, 0xD5, 0x3D];
        let result = decoder.decode_one(&malformed, 0, 0x1000);
        assert!(result.is_ok());
    }

    #[test]
    fn decodes_arm_thumb_aarch64_mips_powerpc_and_riscv_modes() {
        let samples = [
            (
                DisasmArchitecture::Arm,
                Endianness::Little,
                vec![0x1E, 0xFF, 0x2F, 0xE1],
            ),
            (
                DisasmArchitecture::Thumb,
                Endianness::Little,
                vec![0x70, 0x47],
            ),
            (
                DisasmArchitecture::Aarch64,
                Endianness::Little,
                vec![0xC0, 0x03, 0x5F, 0xD6],
            ),
            (
                DisasmArchitecture::Mips32,
                Endianness::Big,
                vec![0x03, 0xE0, 0x00, 0x08],
            ),
            (
                DisasmArchitecture::PowerPc32,
                Endianness::Big,
                vec![0x4E, 0x80, 0x00, 0x20],
            ),
            (
                DisasmArchitecture::RiscV32,
                Endianness::Little,
                vec![0x67, 0x80, 0x00, 0x00],
            ),
        ];
        for (architecture, endian, bytes) in samples {
            let decoder = Decoder::new(architecture, endian).unwrap();
            let instruction = decoder.decode_one(&bytes, 0, 0x1000).unwrap().unwrap();
            assert!(
                !instruction.instruction.mnemonic.is_empty(),
                "{}",
                architecture.label()
            );
        }
    }

    #[test]
    fn resolves_pc_relative_data_references_for_arm_thumb_aarch64_and_riscv() {
        let thumb = Decoder::new(DisasmArchitecture::Thumb, Endianness::Little).unwrap();
        let ldr_literal = [0x02, 0x48]; // ldr r0, [pc, #8]
        let thumb_instruction = thumb.decode_one(&ldr_literal, 0, 0x1000).unwrap().unwrap();
        assert!(thumb_instruction.data_references.contains(&0x100C));

        let aarch64 = Decoder::new(DisasmArchitecture::Aarch64, Endianness::Little).unwrap();
        let adr_x0 = [0x00, 0x08, 0x00, 0x10]; // adr x0, #0x100
        let arm64_instruction = aarch64.decode_one(&adr_x0, 0, 0x1000).unwrap().unwrap();
        assert!(arm64_instruction.data_references.contains(&0x1100));

        let riscv = Decoder::new(DisasmArchitecture::RiscV32, Endianness::Little).unwrap();
        let auipc_t0 = [0x97, 0x12, 0x00, 0x00]; // auipc t0, 1
        let riscv_instruction = riscv.decode_one(&auipc_t0, 0, 0x1000).unwrap().unwrap();
        assert!(riscv_instruction.data_references.contains(&0x2000));
    }
}
