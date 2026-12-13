//! `micro-agents daemon` subcommand implementation with `SIGTERM` shutdown and `SIGHUP` live reload.

use std::sync::Arc;

use anyhow::{Result, anyhow};
use clap::{Args, ValueEnum};
use ma_core::config::RuntimeConfig;
use ma_core::traits::SandboxBackend;
use ma_vmm::FakeSandboxBackend;
use ma_vmm::firecracker::FirecrackerBackend;
use ma_vmm::vz::VzBackend;

use crate::server::start_daemon;

/// VMM backend selectable with `--backend` on `micro-agents daemon` and `micro-agents dev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum)]
pub enum BackendKind {
    /// In-process echo backend for local development and tests; boots no VM.
    Fake,
    /// Firecracker microVMs on Linux or WSL 2 (needs `/dev/kvm`).
    Firecracker,
    /// Apple Virtualization.framework on macOS.
    Vz,
}

impl BackendKind {
    /// Returns the `runtime.toml` `[vmm].backend` spelling of this backend.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fake => "fake",
            Self::Firecracker => "firecracker",
            Self::Vz => "vz",
        }
    }

    /// Parses a `runtime.toml` `[vmm].backend` value.
    ///
    /// # Errors
    ///
    /// Returns an error naming the accepted values when `name` is not a known backend.
    pub fn from_config_name(name: &str) -> Result<Self> {
        <Self as ValueEnum>::from_str(name, false).map_err(|_unknown| {
            anyhow!(
                "VMM backend '{name}' is not enabled in this build; use `firecracker` (Linux/WSL 2), `vz` (macOS), or `fake`"
            )
        })
    }

    /// Builds the backend after its host pre-flight check (`/dev/kvm` or Virtualization.framework).
    ///
    /// # Errors
    ///
    /// Returns an error when the host cannot run this backend.
    pub fn build(self, config: &RuntimeConfig) -> Result<Arc<dyn SandboxBackend>> {
        self.build_with_session(config, &crate::cli::privilege::BrokerSession::default())
    }

    /// Builds the backend using an optional early-forked [`BrokerSession`] for `jailer` mode.
    ///
    /// # Errors
    ///
    /// Returns an error when `jailer` mode lacks a broker or the host cannot run this backend.
    pub fn build_with_session(
        self,
        config: &RuntimeConfig,
        session: &crate::cli::privilege::BrokerSession,
    ) -> Result<Arc<dyn SandboxBackend>> {
        Ok(match self {
            Self::Fake => Arc::new(FakeSandboxBackend::echo_default()),
            Self::Firecracker => {
                let is_jailer = config.vmm.isolation_mode.eq_ignore_ascii_case("jailer");
                #[cfg(target_os = "linux")]
                let fc = if is_jailer {
                    let Some(broker) = session.jail_broker() else {
                        anyhow::bail!(
                            "`vmm.isolation_mode = \"jailer\"` requires the early-fork Jail Broker \
                             (start `micro-agents daemon` as root so it forks the broker and drops to `daemon_user`)"
                        );
                    };
                    FirecrackerBackend::with_jail_broker_from_runtime_config(config, broker)
                } else {
                    FirecrackerBackend::from_runtime_config(config)
                };
                #[cfg(not(target_os = "linux"))]
                let fc = {
                    let _ = session;
                    if is_jailer {
                        anyhow::bail!(
                            "`vmm.isolation_mode = \"jailer\"` requires Linux and the early-fork Jail Broker"
                        );
                    }
                    FirecrackerBackend::from_runtime_config(config)
                };
                ma_vmm::firecracker::isolation::check_kvm_device(&fc.config().kvm_device_path)?;
                Arc::new(fc)
            }
            Self::Vz => {
                let vz = VzBackend::from_runtime_config(config);
                vz.preflight_check()?;
                Arc::new(vz)
            }
        })
    }
}

/// Arguments for `micro-agents daemon`.
#[derive(Debug, Args)]
pub struct DaemonArgs {
    /// Override VMM backend (`firecracker` on Linux/WSL 2, `vz` on macOS, or `fake`).
    #[arg(long, value_enum)]
    pub backend: Option<BackendKind>,
}

/// Starts the Micro Agents daemon and blocks until termination signal, handling `SIGHUP`
/// live reloads of TLS certificates and `secrets.enc` on Unix.
///
/// # Errors
///
/// Fails fast on unsupported backends, WSL 2 `DrvFs` `<runtime_dir>` paths, insecure non-loopback
/// Operator HTTP binds, or IPC/TCP bind failures.
pub async fn execute(args: &DaemonArgs, config: RuntimeConfig) -> Result<String> {
    execute_with_session(
        args,
        config,
        crate::cli::privilege::BrokerSession::default(),
    )
    .await
}

/// Variant of [`execute`] receiving an early-forked [`BrokerSession`].
///
/// # Errors
///
/// Same failure conditions as [`execute`], plus missing Jail Broker in `jailer` mode.
pub async fn execute_with_session(
    args: &DaemonArgs,
    mut config: RuntimeConfig,
    session: crate::cli::privilege::BrokerSession,
) -> Result<String> {
    let kind = match args.backend {
        Some(kind) => kind,
        None => BackendKind::from_config_name(&config.vmm.backend)?,
    };
    kind.as_str().clone_into(&mut config.vmm.backend);
    let backend = kind.build_with_session(&config, &session)?;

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

#[cfg(test)]
mod tests {
    use clap::ValueEnum;

    use super::BackendKind;

    #[test]
    fn backend_names_round_trip_through_config_spelling() {
        for kind in BackendKind::value_variants() {
            assert_eq!(BackendKind::from_config_name(kind.as_str()).unwrap(), *kind);
        }
    }

    #[test]
    fn unknown_config_backend_names_the_accepted_values() {
        let err = BackendKind::from_config_name("qemu")
            .unwrap_err()
            .to_string();
        assert!(err.contains("'qemu'") && err.contains("`fake`"), "{err}");
    }

    #[test]
    fn firecracker_jailer_mode_without_broker_fails_fast() {
        let mut cfg = ma_core::config::RuntimeConfig::default();
        cfg.vmm.backend = "firecracker".to_owned();
        cfg.vmm.isolation_mode = "jailer".to_owned();
        let Err(err) = BackendKind::Firecracker.build(&cfg) else {
            panic!("firecracker jailer mode without broker must fail fast");
        };
        let msg = err.to_string();
        assert!(
            msg.contains("Jail Broker") || msg.contains("jailer"),
            "{msg}"
        );
    }
}
