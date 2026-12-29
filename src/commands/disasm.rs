use crate::cli::{DisasmArch, Endian};
use crate::disasm::image::ImageOptions;
use crate::disasm::model::AnalysisLimits;
use crate::disasm::analyze;
use crate::formats::model::Endianness;
use std::error::Error;
use std::path::Path;

#[allow(clippy::too_many_arguments)]
pub fn run(
    path: &Path,
    architecture: Option<DisasmArch>,
    endian: Option<Endian>,
    base_address: Option<u64>,
    entries: &[u64],
    offset: Option<u64>,
    length: Option<u64>,
    slice_index: usize,
    max_functions: usize,
    max_blocks: usize,
    max_instructions: usize,
    json: bool,
    dot: bool,
) -> Result<(), Box<dyn Error>> {
    if max_functions == 0 || max_blocks == 0 || max_instructions == 0 {
        return Err("disassembly limits must all be greater than zero".into());
    }
    if dot && json {
        return Err("--dot and --json cannot be used together".into());
    }
    let architecture = architecture.map(Into::into);
    let endianness = endian.map(|value| match value {
        Endian::Little => Endianness::Little,
        Endian::Big => Endianness::Big,
    });
    let image_options = ImageOptions {
        architecture,
        endianness,
        base_address,
        file_offset: offset,
        length,
        slice_index,
    };
    let report = analyze(
        path,
        &image_options,
        entries,
        AnalysisLimits {
            max_functions,
            max_blocks,
            max_instructions,
        },
    )
    .map_err(|error| format!("cannot analyze '{}': {error}", path.display()))?;

    if dot {
        print!("{}", report.dot());
    } else if json {
        println!("{}", report.json().to_json());
    } else {
        print!("{}", report.text());
    }
    Ok(())
}
