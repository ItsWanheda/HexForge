use clap::Parser;
use hexforge::cli::Cli;
use hexforge::commands;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let (command, json) = match cli.into_command() {
        Ok(command) => command,
        Err(error) => {
            eprintln!("hexforge: {error}");
            return ExitCode::from(2);
        }
    };

    match commands::run(command, json) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("hexforge: {error}");
            let code = error
                .downcast_ref::<commands::CommandExitError>()
                .map_or(1, commands::CommandExitError::code);
            ExitCode::from(code)
        }
    }
}
