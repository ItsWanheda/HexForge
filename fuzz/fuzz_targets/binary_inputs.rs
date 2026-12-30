#![no_main]

use hexforge::binary::{parse_binary_pattern, parse_hex_pattern, search_bytes};
use hexforge::formats::{elf, executable, macho, png, zip};
use std::io::Cursor;
use std::path::Path;
use hexforge::disasm::cfg::analyze_image;
use hexforge::disasm::engine::Decoder;
use hexforge::disasm::image::{load_image_from_bytes, ImageOptions};
use hexforge::disasm::model::{AnalysisLimits, DisasmArchitecture, Endianness};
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

    // Exercise the same PE/ELF/Mach-O image loader and CFG builder used by
    // the CLI. The input is parsed from memory and is never executed or written.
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
    let is_executable = data.starts_with(b"MZ")
        || data.starts_with(b"\x7FELF")
        || matches!(
            data.get(..4),
            Some([0xCE, 0xFA, 0xED, 0xFE])
                | Some([0xFE, 0xED, 0xFA, 0xCE])
                | Some([0xCF, 0xFA, 0xED, 0xFE])
                | Some([0xFE, 0xED, 0xFA, 0xCF])
                | Some([0xCA, 0xFE, 0xBA, 0xBE])
                | Some([0xBE, 0xBA, 0xFE, 0xCA])
                | Some([0xCA, 0xFE, 0xBA, 0xBF])
                | Some([0xBF, 0xBA, 0xFE, 0xCA])
        );
    let mut image_options = ImageOptions::default();
    if !is_executable {
        image_options.architecture = Some(architecture);
        image_options.endianness = Some(endian);
        image_options.length = Some(data.len().min(64 * 1024) as u64);
    }
    if let Ok(image) = load_image_from_bytes(Path::new("<fuzz-input>"), data, &image_options) {
        let _ = analyze_image(
            image,
            &[],
            AnalysisLimits {
                max_functions: 16,
                max_blocks: 128,
                max_instructions: 512,
            },
        );
    }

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
