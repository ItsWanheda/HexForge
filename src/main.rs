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
            let code =
                if let Some(command_error) = error.downcast_ref::<commands::CommandExitError>() {
                    command_error.code()
                } else if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io_error| io_error.kind() == std::io::ErrorKind::InvalidInput)
                {
                    2
                } else {
                    1
                };
            ExitCode::from(code)
        }
    }
}
