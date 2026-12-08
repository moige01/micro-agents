//! Binary entrypoint for `micro-agents`.

use std::io::Write;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    if !ma_cli::cli::is_dev_command(args.iter().cloned()) {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
            )
            .compact()
            .with_writer(std::io::stderr)
            .try_init();
    }

    match ma_cli::cli::run_cli_with_output(args, &mut std::io::stdout()).await {
        Ok(output) => {
            if !output.is_empty() {
                print_line(&mut std::io::stdout(), &output);
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            if let Some(stdout) = err.stdout() {
                print_line(&mut std::io::stdout(), stdout);
            } else {
                print_line(&mut std::io::stderr(), &format!("error: {err}"));
            }
            ExitCode::from(err.exit_code().as_u8())
        }
    }
}

/// Writes `text` and a newline, ignoring a reader that has gone away (`micro-agents ... | head`).
fn print_line(out: &mut impl Write, text: &str) {
    let _ = writeln!(out, "{text}").and_then(|()| out.flush());
}
