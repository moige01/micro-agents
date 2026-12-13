//! Binary entrypoint for `micro-agents`.

use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    let broker_session = match ma_cli::cli::prepare_daemon_privileges_before_tokio(&args) {
        Ok(session) => session,
        Err(err) => {
            if let Some(stdout) = err.stdout() {
                print_line(&mut std::io::stdout(), stdout);
            } else {
                print_line(&mut std::io::stderr(), &format!("error: {err}"));
            }
            return ExitCode::from(err.exit_code().as_u8());
        }
    };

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

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            print_line(
                &mut std::io::stderr(),
                &format!("error: failed initializing Tokio runtime: {err}"),
            );
            return ExitCode::FAILURE;
        }
    };

    runtime.block_on(async move {
        match ma_cli::cli::run_cli_with_output_and_broker(
            args,
            &mut std::io::stdout(),
            broker_session,
        )
        .await
        {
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
    })
}

/// Writes `text` and a newline, ignoring a reader that has gone away (`micro-agents ... | head`).
fn print_line(out: &mut impl Write, text: &str) {
    let _ = writeln!(out, "{text}").and_then(|()| out.flush());
}
