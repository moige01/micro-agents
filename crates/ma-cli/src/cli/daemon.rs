//! `micro-agents daemon` subcommand implementation.

use std::sync::Arc;

use anyhow::{Result, bail};
use clap::Args;
use ma_core::config::RuntimeConfig;
use ma_vmm::FakeSandboxBackend;

use crate::server::start_daemon;

/// Arguments for `micro-agents daemon`.
#[derive(Debug, Args)]
pub struct DaemonArgs {
    /// Override VMM backend (`fake` in V1 walking skeleton).
    #[arg(long)]
    pub backend: Option<String>,
}

/// Starts the local Operator daemon and blocks until Ctrl-C / termination signal.
///
/// # Errors
///
/// Fails fast on unsupported backends, WSL 2 `DrvFs` `<runtime_dir>` paths, or IPC bind failures.
pub async fn execute(args: &DaemonArgs, mut config: RuntimeConfig) -> Result<String> {
    if let Some(backend) = &args.backend {
        config.vmm.backend.clone_from(backend);
    }

    let backend: Arc<dyn ma_core::traits::SandboxBackend> = match config.vmm.backend.as_str() {
        "fake" => Arc::new(FakeSandboxBackend::echo_default()),
        other => bail!(
            "VMM backend '{other}' is not enabled in this build; pass `--backend fake` for the walking skeleton"
        ),
    };

    let handle = start_daemon(config, backend).await?;
    tracing::info!(socket = %handle.sock_path().display(), "micro-agents daemon listening");

    tokio::signal::ctrl_c().await?;
    handle.shutdown().await?;
    Ok("Daemon stopped cleanly.".to_owned())
}
