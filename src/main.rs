mod binary;
mod cli;
mod commands;
mod formats;
mod output;

use clap::Parser;
use cli::Cli;

fn main() {
    let cli = Cli::parse();
    let command = match cli.into_command() {
        Ok(command) => command,
        Err(error) => {
            eprintln!("hexforge: {error}");
            std::process::exit(2);
        }
    };

    if let Err(error) = commands::run(command) {
        eprintln!("hexforge: {error}");
        std::process::exit(1);
    }
}
