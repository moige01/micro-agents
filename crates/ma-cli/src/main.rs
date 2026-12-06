//! Binary entrypoint for `micro-agents`.

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let is_dev_subcommand = std::env::args().skip(1).any(|arg| arg == "dev");
    if !is_dev_subcommand {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
            )
            .compact()
            .with_writer(std::io::stderr)
            .try_init();
    }

    match ma_cli::cli::run_cli_with_exit(std::env::args_os()).await {
        Ok(output) => {
            if !output.is_empty() {
                println!("{output}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            if let Some(stdout) = err.stdout() {
                println!("{stdout}");
            } else {
                eprintln!("error: {err}");
            }
            ExitCode::from(err.exit_code().as_u8())
        }
    }
}
