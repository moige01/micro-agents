//! Thin CLI binary entrypoint for `micro-agents-vz-helper`.

use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use ma_vz_helper::entitlements::{generate_entitlements_plist, verify_codesign_entitlements};
use ma_vz_helper::parent_watch::{ParentWatchHandle, watch_parent_eof_sync};
use ma_vz_helper::{VzHelperError, VzHelperSpec};

/// macOS `Virtualization.framework` child helper process for a single Micro Agents Sandbox.
#[derive(Debug, Parser)]
#[command(name = "micro-agents-vz-helper", version, about)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "clap CLI flag options represent independent helper invocation modes"
)]
struct Cli {
    /// Print the Apple `com.apple.security.virtualization` entitlements XML plist to stdout and exit.
    #[arg(long)]
    print_entitlements: bool,

    /// Verify that the current binary carries the `com.apple.security.virtualization` entitlement.
    #[arg(long)]
    check_entitlements: bool,

    /// Watch stdin for parent-death pipe EOF and exit immediately when closed (diagnostics/tests).
    #[arg(long)]
    watch_parent_stdin: bool,

    /// Path to JSON [`VzHelperSpec`] file describing the `MicroVM` to boot.
    #[arg(long)]
    spec: Option<PathBuf>,

    /// Treat `stdin` as the parent-death pipe monitored via `kqueue` / EOF.
    #[arg(long)]
    parent_death_stdin: bool,

    /// Optional inherited file descriptor number for the parent-death pipe.
    #[arg(long)]
    parent_death_fd: Option<i32>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    if cli.print_entitlements {
        print!("{}", generate_entitlements_plist());
        return ExitCode::SUCCESS;
    }

    if cli.check_entitlements {
        let exe = match std::env::current_exe() {
            Ok(path) => path,
            Err(err) => {
                eprintln!("failed locating micro-agents-vz-helper executable: {err}");
                return ExitCode::FAILURE;
            }
        };
        return match verify_codesign_entitlements(&exe) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("{err}");
                ExitCode::FAILURE
            }
        };
    }

    if cli.watch_parent_stdin {
        let reason = watch_parent_eof_sync(io::stdin());
        tracing::info!(%reason, "parent-death watch exited");
        return ExitCode::SUCCESS;
    }

    let Some(spec_path) = cli.spec else {
        eprintln!(
            "missing required --spec <PATH> (or use --print-entitlements / --check-entitlements)"
        );
        return ExitCode::FAILURE;
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("failed building tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(run_helper(
        spec_path,
        cli.parent_death_stdin,
        cli.parent_death_fd,
    )) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("micro-agents-vz-helper error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_helper(
    spec_path: PathBuf,
    parent_death_stdin: bool,
    parent_death_fd: Option<i32>,
) -> Result<(), VzHelperError> {
    let file = File::open(&spec_path)?;
    let mut spec = VzHelperSpec::from_reader(file)?;
    if let Some(fd) = parent_death_fd {
        spec.parent_death_fd = Some(fd);
    }

    let parent_watch = (parent_death_stdin || spec.parent_death_fd.is_some())
        .then(|| ParentWatchHandle::watch_stdin_or_fd(spec.parent_death_fd));

    ma_vz_helper::vz_vm::run_vm(spec, parent_watch).await
}
