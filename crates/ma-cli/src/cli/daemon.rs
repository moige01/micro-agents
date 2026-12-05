//! `micro-agents daemon` subcommand implementation with `SIGTERM` shutdown and `SIGHUP` live reload.

use std::sync::Arc;

use anyhow::{Result, bail};
use clap::Args;
use ma_core::config::RuntimeConfig;
use ma_vmm::FakeSandboxBackend;
use ma_vmm::firecracker::FirecrackerBackend;
use ma_vmm::vz::VzBackend;

use crate::server::start_daemon;

/// Arguments for `micro-agents daemon`.
#[derive(Debug, Args)]
pub struct DaemonArgs {
    /// Override VMM backend (`firecracker` on Linux/WSL 2, `vz` on macOS, or `fake`).
    #[arg(long)]
    pub backend: Option<String>,
}

/// Starts the Micro Agents daemon and blocks until termination signal, handling `SIGHUP`
/// live reloads of TLS certificates and `secrets.enc` on Unix.
///
/// # Errors
///
/// Fails fast on unsupported backends, WSL 2 `DrvFs` `<runtime_dir>` paths, insecure non-loopback
/// Operator HTTP binds, or IPC/TCP bind failures.
pub async fn execute(args: &DaemonArgs, mut config: RuntimeConfig) -> Result<String> {
    if let Some(backend) = &args.backend {
        config.vmm.backend.clone_from(backend);
    }

    let backend: Arc<dyn ma_core::traits::SandboxBackend> = match config.vmm.backend.as_str() {
        "fake" => Arc::new(FakeSandboxBackend::echo_default()),
        "firecracker" => {
            let fc = FirecrackerBackend::from_runtime_config(&config);
            ma_vmm::firecracker::isolation::check_kvm_device(&fc.config().kvm_device_path)?;
            Arc::new(fc)
        }
        "vz" => {
            let vz = VzBackend::from_runtime_config(&config);
            vz.preflight_check()?;
            Arc::new(vz)
        }
        other => bail!(
            "VMM backend '{other}' is not enabled in this build; use `firecracker` (Linux/WSL 2), `vz` (macOS), or `--backend fake`"
        ),
    };

    let handle = start_daemon(config, backend).await?;
    tracing::info!(
        socket = %handle.sock_path().display(),
        operator_http = ?handle.operator_http_addr(),
        webhooks_http = ?handle.webhook_http_addr(),
        observability_http = ?handle.observability_http_addr(),
        "micro-agents daemon listening"
    );

    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sighup = signal(SignalKind::hangup())?;
        let mut sigterm = signal(SignalKind::terminate())?;
        let reload = handle.reload_handle();

        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                _ = sigterm.recv() => break,
                _ = sighup.recv() => {
                    match reload.reload().await {
                        Ok(report) => tracing::info!(?report, "SIGHUP live reload succeeded"),
                        Err(err) => tracing::error!(%err, "SIGHUP live reload failed; retaining previous state"),
                    }
                }
            }
        }
    }

    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;

    handle.shutdown().await?;
    Ok("Daemon stopped cleanly.".to_owned())
}
