pub(crate) mod analysis;
mod compare;
mod endian;
mod export;
mod inspect;
mod search;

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
    }
}
