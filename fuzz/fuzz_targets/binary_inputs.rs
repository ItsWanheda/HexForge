#![no_main]

use hexforge::binary::{parse_binary_pattern, parse_hex_pattern, search_bytes};
use hexforge::formats::{elf, executable, macho, png, zip};
use std::io::Cursor;
use hexforge::disasm::engine::Decoder;
use hexforge::disasm::model::{DisasmArchitecture, Endianness};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let candidate = String::from_utf8_lossy(data);
    let _ = parse_hex_pattern(&candidate);
    let _ = parse_binary_pattern(&candidate);

    if let Ok(pattern) = parse_hex_pattern(&candidate) {
        let _ = search_bytes(data, &pattern, 32);
    }

    if let Some((&seed, haystack)) = data.split_first() {
        let pattern_length = (usize::from(seed) % 16) + 1;
        if haystack.len() >= pattern_length {
            let _ = search_bytes(haystack, &haystack[..pattern_length], 32);
        }
    }

    let _ = elf::inspect(data);
    let _ = macho::inspect(data);
    let _ = png::inspect(data);
    let _ = zip::inspect(data);

    let mut reader = Cursor::new(data);
    let prefix = &data[..data.len().min(64)];
    let _ = executable::inspect(&mut reader, prefix, data.len() as u64);

    let architectures = [
        DisasmArchitecture::X86_16,
        DisasmArchitecture::X86_32,
        DisasmArchitecture::X86_64,
        DisasmArchitecture::Arm,
        DisasmArchitecture::Thumb,
        DisasmArchitecture::Aarch64,
        DisasmArchitecture::Mips32,
        DisasmArchitecture::Mips64,
        DisasmArchitecture::PowerPc32,
        DisasmArchitecture::PowerPc64,
        DisasmArchitecture::RiscV32,
        DisasmArchitecture::RiscV64,
    ];
    let architecture = architectures
        .get(data.first().copied().unwrap_or(0) as usize % architectures.len())
        .copied()
        .unwrap_or(DisasmArchitecture::X86_64);
    let endian = if architecture == DisasmArchitecture::Mips32
        || architecture == DisasmArchitecture::Mips64
        || architecture == DisasmArchitecture::PowerPc32
        || architecture == DisasmArchitecture::PowerPc64
    {
        Endianness::Big
    } else {
        Endianness::Little
    };
    if let Ok(decoder) = Decoder::new(architecture, endian) {
        let mut offset = 0_usize;
        for _ in 0..64 {
            if offset >= data.len() {
                break;
            }
            match decoder.decode_one(
                &data[offset..],
                offset as u64,
                offset as u64,
            ) {
                Ok(Some(decoded)) if decoded.instruction.size > 0 => {
                    offset = offset.saturating_add(usize::from(decoded.instruction.size));
                }
                _ => break,
            }
        }
    }
});
