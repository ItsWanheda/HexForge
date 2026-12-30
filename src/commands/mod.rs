pub(crate) mod analysis;
mod archive;
mod batch;
mod checksum;
mod compare;
mod debug;
mod decompile;
mod disasm;
mod dump;
mod edit;
mod emulate;
mod endian;
mod export;
mod histogram;
mod inspect;
mod nulls;
mod offset_map;
mod patterns;
mod project;
mod search;
mod similarity;
mod strings;
mod structure;
mod surface;
mod trace;
mod workbench;
mod yara;

use crate::cli::{Commands, ExportFormat};
use std::error::Error;
use std::fmt;

#[derive(Debug)]
pub struct CommandExitError {
    message: String,
    code: u8,
}

impl CommandExitError {
    pub fn new(message: impl Into<String>, code: u8) -> Self {
        Self {
            message: message.into(),
            code,
        }
    }

    pub fn code(&self) -> u8 {
        self.code
    }
}

impl fmt::Display for CommandExitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl Error for CommandExitError {}

pub fn run(command: Commands, json: bool) -> Result<(), Box<dyn Error>> {
    match command {
        Commands::Inspect {
            file,
            offset,
            length,
            width,
            format,
        } => inspect::run(&file, offset, length, width, format, json),
        Commands::Project { action } => project::run(action, json),
        Commands::Workbench { project: path } => workbench::run(&path, json),
        Commands::Batch {
            manifest,
            workers,
            output,
            ndjson,
            fail_fast,
            checkpoint,
        } => batch::run(
            &manifest,
            workers,
            output.as_deref(),
            ndjson,
            fail_fast,
            checkpoint.as_deref(),
            json,
        ),
        Commands::Decompile {
            file,
            project,
            arch,
            endian,
            base_address,
            address,
            offset,
            length,
            slice_index,
            max_functions,
            max_blocks,
            max_instructions,
            engine,
            ghidra_headless,
            timeout_seconds,
            output,
        } => decompile::run(
            decompile::DecompileOptions {
                file,
                project,
                architecture: arch,
                endian,
                base_address,
                function_address: address,
                offset,
                length,
                slice_index,
                max_functions,
                max_blocks,
                max_instructions,
                engine,
                ghidra_headless,
                timeout_seconds,
                output,
            },
            json,
        ),
        Commands::Search(args) => search::run(args, json),
        Commands::Edit {
            file,
            offset,
            bytes,
            bits,
            integer,
            integer_type,
            endian,
            text,
            text_encoding,
            fill_byte,
            fill_count,
            field,
            value,
            bit_offset,
            expect,
            output,
            dry_run,
        } => edit::run(
            &file,
            edit::EditOptions {
                offset,
                bytes: bytes.as_deref(),
                bits: bits.as_deref(),
                integer: integer.as_deref(),
                integer_type,
                endian,
                text: text.as_deref(),
                text_encoding,
                fill_byte,
                fill_count,
                field,
                field_value: value.as_deref(),
                bit_offset,
                expected: expect.as_deref(),
                output_path: output.as_deref(),
                dry_run,
                json,
            },
        ),
        Commands::Compare {
            original,
            modified,
            max_diffs,
            disasm,
            fail_on_diff,
        } => compare::run(&original, &modified, max_diffs, json, fail_on_diff, disasm),
        Commands::Signatures { file } => analysis::run_signatures(&file, json),
        Commands::Entropy { file } => analysis::run_entropy(&file, json),
        Commands::Stats { file } => analysis::run_stats(&file, json),
        Commands::Endian {
            file,
            offset,
            integer_type,
            endian,
        } => endian::run(&file, offset, integer_type, endian, json),
        Commands::Export {
            file,
            analysis,
            format,
            output,
        } => {
            let selected_format = if json { ExportFormat::Json } else { format };
            export::run(&file, analysis, selected_format, &output, json)
        }
        Commands::Strings {
            file,
            encoding,
            min_length,
            max_strings,
            max_string_bytes,
        } => strings::run(
            &file,
            encoding,
            min_length,
            max_strings,
            max_string_bytes,
            json,
        ),
        Commands::Nulls {
            file,
            min_run,
            max_regions,
        } => nulls::run(&file, min_run, max_regions, json),
        Commands::Patterns {
            file,
            pattern_length,
            min_occurrences,
            max_patterns,
        } => patterns::run(&file, pattern_length, min_occurrences, max_patterns, json),
        Commands::Histogram {
            file,
            width,
            all_values,
        } => histogram::run(&file, width, all_values, json),
        Commands::OffsetMap {
            file,
            segment_size,
            max_segments,
        } => offset_map::run(&file, segment_size, max_segments, json),
        Commands::Checksum { file } => checksum::run(&file, json),
        Commands::Structure { file } => structure::run(&file, json),
        Commands::Surface { file } => surface::run(&file, json),
        Commands::Similarity { original, modified } => similarity::run(&original, &modified, json),
        Commands::Archive { file } => archive::run(&file, json),
        Commands::Trace { file } => trace::run(&file, json),
        Commands::Dump { file } => dump::run(&file, json),
        Commands::Yara {
            file,
            rules,
            engine,
        } => yara::run(&file, &rules, &engine, json),
        Commands::Debug {
            executable,
            core,
            engine,
            engine_path,
            timeout_seconds,
        } => debug::run(
            &executable,
            &core,
            engine,
            engine_path.as_deref(),
            timeout_seconds,
            json,
        ),
        Commands::Emulate {
            file,
            sysroot,
            execute,
            timeout_seconds,
        } => emulate::run(&file, sysroot.as_deref(), execute, timeout_seconds, json),
        Commands::Disasm {
            file,
            arch,
            endian,
            base_address,
            entries,
            offset,
            length,
            slice_index,
            max_functions,
            max_blocks,
            max_instructions,
            dot,
            asm,
            call_graph_dot,
        } => disasm::run(
            &file,
            arch,
            endian,
            base_address,
            &entries,
            offset,
            length,
            slice_index,
            max_functions,
            max_blocks,
            max_instructions,
            json,
            dot,
            asm,
            call_graph_dot,
        ),
    }
}
