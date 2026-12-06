//! Thin static-musl-friendly binary entrypoint for `/opt/micro-agents/bin/ma-consult`.

use std::io;
use std::process::ExitCode;

use clap::Parser as _;
use ma_consult_bin::cli::{Cli, run_cli};
use ma_consult_bin::transport::default_stream_factory;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let factory = match default_stream_factory() {
        Ok(f) => f,
        Err(err) => {
            eprintln!("ma-consult: {err}");
            return ExitCode::from(2);
        }
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    match run_cli(&cli, factory.as_ref(), stdin.lock(), stdout.lock()) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(err) => {
            eprintln!("ma-consult: {err}");
            ExitCode::from(2)
        }
    }
}
