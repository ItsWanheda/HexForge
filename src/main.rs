use clap::Parser;
use hexforge::cli::Cli;
use hexforge::commands;
use std::process::ExitCode;
use std::thread;

const CLI_STACK_SIZE: usize = 8 * 1024 * 1024;

fn main() -> ExitCode {
    // Clap derives a command tree for the full workbench. Give parsing and
    // command dispatch a predictable stack reserve on Windows as well as Unix.
    let worker = thread::Builder::new()
        .name("hexforge-cli".to_string())
        .stack_size(CLI_STACK_SIZE)
        .spawn(run_cli);

    match worker {
        Ok(worker) => worker.join().unwrap_or(ExitCode::FAILURE),
        Err(error) => {
            eprintln!("hexforge: could not start CLI worker thread: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli() -> ExitCode {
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
