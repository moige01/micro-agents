//! Daemon startup shared by the `ma-cli` E2E tests, isolated from the host's resource pressure.
//!
//! The production daemon samples the host (`/proc/pressure/*`, cgroup memory) to gate `/readyz`
//! and scheduler admission. On a loaded CI runner that probe reports pressure and turns E2E tests
//! flaky, so every test daemon gets a [`FakeResourceProbe`] describing a healthy host unless the
//! caller supplies its own probe.

use std::collections::BTreeMap;
use std::sync::Arc;

use ma_cli::server::{DaemonHandle, DaemonOptions, start_daemon_with_options};
use ma_core::config::RuntimeConfig;
use ma_core::traits::SandboxBackend;
use ma_vmm::FakeResourceProbe;

/// Host memory reported by the default test probe, in MiB (ample for any E2E admission).
pub const HEALTHY_MEMORY_MIB: u64 = 16_384;
/// Host CPU cores reported by the default test probe.
pub const HEALTHY_CPU_CORES: u32 = 8;
/// Host disk space reported by the default test probe, in MiB.
pub const HEALTHY_DISK_MIB: u64 = 100_000;

/// Starts a non-WSL daemon with `env_vars` and a healthy fake resource probe.
///
/// # Errors
///
/// Returns the daemon's startup error unchanged (startup guards, secrets, TLS, binds).
pub async fn start_test_daemon(
    config: RuntimeConfig,
    backend: Arc<dyn SandboxBackend>,
    env_vars: &BTreeMap<String, String>,
) -> anyhow::Result<DaemonHandle> {
    start_test_daemon_with(config, backend, env_vars, DaemonOptions::default()).await
}

/// Starts a non-WSL daemon with `options`, filling a healthy fake probe when none is set.
///
/// # Errors
///
/// Returns the daemon's startup error unchanged (startup guards, secrets, TLS, binds).
pub async fn start_test_daemon_with(
    config: RuntimeConfig,
    backend: Arc<dyn SandboxBackend>,
    env_vars: &BTreeMap<String, String>,
    mut options: DaemonOptions,
) -> anyhow::Result<DaemonHandle> {
    options.resource_probe.get_or_insert_with(|| {
        Arc::new(FakeResourceProbe::with_capacity(
            HEALTHY_MEMORY_MIB,
            HEALTHY_CPU_CORES,
            HEALTHY_DISK_MIB,
        ))
    });
    start_daemon_with_options(config, backend, false, env_vars, options).await
}
