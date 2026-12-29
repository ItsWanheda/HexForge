use crate::cli::{DisasmArch, Endian};
use crate::disasm::analyze;
use crate::disasm::image::ImageOptions;
use crate::disasm::model::AnalysisLimits;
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
    asm: bool,
    call_graph_dot: bool,
) -> Result<(), Box<dyn Error>> {
    if max_functions == 0 || max_blocks == 0 || max_instructions == 0 {
        return Err("disassembly limits must all be greater than zero".into());
    }
    let output_modes = [json, dot, asm, call_graph_dot]
        .into_iter()
        .filter(|enabled| *enabled)
        .count();
    if output_modes > 1 {
        return Err("select only one disassembly output mode".into());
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
    } else if call_graph_dot {
        print!("{}", report.call_graph_dot());
    } else if asm {
        print!("{}", report.assembly());
    } else if json {
        println!("{}", report.json().to_json());
    } else {
        print!("{}", report.text());
    }
    Ok(())
}
