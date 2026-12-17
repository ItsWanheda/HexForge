pub(crate) mod analysis;
mod checksum;
mod compare;
mod endian;
mod export;
mod histogram;
mod inspect;
mod nulls;
mod offset_map;
mod patterns;
mod search;
mod strings;
mod structure;

use crate::cli::Commands;
use std::error::Error;

pub fn run(command: Commands) -> Result<(), Box<dyn Error>> {
    match command {
        Commands::Inspect {
            file,
            offset,
            length,
            width,
            format,
        } => inspect::run(&file, offset, length, width, format),
        Commands::Search(args) => search::run(args),
        Commands::Compare {
            original,
            modified,
            max_diffs,
        } => compare::run(&original, &modified, max_diffs),
        Commands::Signatures { file } => analysis::run_signatures(&file),
        Commands::Entropy { file } => analysis::run_entropy(&file),
        Commands::Stats { file } => analysis::run_stats(&file),
        Commands::Endian {
            file,
            offset,
            integer_type,
            endian,
        } => endian::run(&file, offset, integer_type, endian),
        Commands::Export {
            file,
            analysis,
            format,
            output,
        } => export::run(&file, analysis, format, &output),
        Commands::Strings {
            file,
            encoding,
            min_length,
            max_strings,
            max_string_bytes,
        } => strings::run(&file, encoding, min_length, max_strings, max_string_bytes),
        Commands::Nulls {
            file,
            min_run,
            max_regions,
        } => nulls::run(&file, min_run, max_regions),
        Commands::Patterns {
            file,
            pattern_length,
            min_occurrences,
            max_patterns,
        } => patterns::run(&file, pattern_length, min_occurrences, max_patterns),
        Commands::Histogram {
            file,
            width,
            all_values,
        } => histogram::run(&file, width, all_values),
        Commands::OffsetMap {
            file,
            segment_size,
            max_segments,
        } => offset_map::run(&file, segment_size, max_segments),
        Commands::Checksum { file } => checksum::run(&file),
        Commands::Structure { file } => structure::run(&file),
    }
}
