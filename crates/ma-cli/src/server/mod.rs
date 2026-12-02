//! Local Operator API daemon router assembly and lifecycle management.

pub mod bundles;
pub mod catalog;
pub mod runs;
pub mod status;

use std::fmt::{self, Debug, Formatter};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::Router;
use axum::http::Uri;
use chrono::{DateTime, Utc};
use ma_core::config::{RuntimeConfig, detect_wsl, validate_runtime_dir_not_drvfs};
use ma_core::traits::{ObjectStore, SandboxBackend, StateStore};
use ma_flow::FlowRunner;
use ma_store::{BundleStore, LocalFsObjectStore, SqliteStateStore};
use tokio_util::sync::CancellationToken;

use crate::ipc::bind_local_ipc;
use crate::problem::ProblemDetails;

/// Shared application state injected into every Operator API route handler.
#[derive(Clone)]
pub struct AppState {
    /// Loaded host operational configuration.
    pub config: Arc<RuntimeConfig>,
    /// Authoritative SQLite WAL state repository.
    pub state: Arc<dyn StateStore>,
    /// Local filesystem Object Store.
    pub objects: Arc<LocalFsObjectStore>,
    /// Immutable content-addressed manifest bundle store.
    pub bundles: BundleStore<LocalFsObjectStore>,
    /// Active Sandbox VMM backend.
    pub backend: Arc<dyn SandboxBackend>,
    /// Single-step Flow execution runner.
    pub flow_runner: FlowRunner,
    /// UTC timestamp when the daemon initialized.
    pub started_at: DateTime<Utc>,
}

impl Debug for AppState {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("runtime_dir", &self.config.runtime_dir)
            .field("backend", &self.backend.name())
            .field("started_at", &self.started_at)
            .finish_non_exhaustive()
    }
}

/// Handle to a running local Operator daemon instance.
#[derive(Debug)]
pub struct DaemonHandle {
    sock_path: PathBuf,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<Result<()>>,
}

impl DaemonHandle {
    /// Returns the local IPC socket path (`runtime.sock`) bound by this daemon.
    #[must_use]
    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    /// Returns a clone of the cooperative shutdown token.
    #[must_use]
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// Triggers graceful shutdown and awaits the server task completion.
    ///
    /// # Errors
    ///
    /// Returns an error if the server task panicked or exited with an error.
    pub async fn shutdown(self) -> Result<()> {
        self.shutdown.cancel();
        self.task.await??;
        Ok(())
    }
}

/// Builds the Operator API [`Router`] by merging all domain sub-routers.
pub fn build_operator_router(state: AppState) -> Router {
    Router::new()
        .merge(status::router(state.clone()))
        .merge(bundles::router(state.clone()))
        .merge(catalog::router(state.clone()))
        .merge(runs::router(state))
        .fallback(not_found_fallback)
}

async fn not_found_fallback(uri: Uri) -> ProblemDetails {
    ProblemDetails::not_found(format!("route '{}' does not exist", uri.path()))
        .with_instance(uri.path())
}

/// Initializes `<runtime_dir>`, runs startup guards, opens SQLite WAL & Object Store,
/// and starts the local Operator IPC daemon.
///
/// # Errors
///
/// Fails fast on WSL 2 `DrvFs` `<runtime_dir>` paths, filesystem errors, SQLite errors, or IPC bind failures.
pub async fn start_daemon(
    config: RuntimeConfig,
    backend: Arc<dyn SandboxBackend>,
) -> Result<DaemonHandle> {
    start_daemon_with_wsl(config, backend, detect_wsl()).await
}

/// Variant of [`start_daemon`] accepting an explicit `is_wsl` flag for deterministic testing.
///
/// # Errors
///
/// Fails fast when `is_wsl` is `true` and `<runtime_dir>` is on a Windows `DrvFs` path.
pub async fn start_daemon_with_wsl(
    config: RuntimeConfig,
    backend: Arc<dyn SandboxBackend>,
    is_wsl: bool,
) -> Result<DaemonHandle> {
    validate_runtime_dir_not_drvfs(&config.runtime_dir, is_wsl)?;
    ensure_runtime_dir_layout(&config.runtime_dir)?;

    let state_store = Arc::new(
        SqliteStateStore::open(config.state_db_path())
            .context("failed opening SQLite WAL state store")?,
    );
    let obj_store = Arc::new(
        LocalFsObjectStore::new(config.object_store_local_root())
            .context("failed opening local Object Store")?,
    );
    let bundles = BundleStore::new((*obj_store).clone());
    let flow_runner = FlowRunner::new(
        Arc::clone(&state_store) as Arc<dyn StateStore>,
        Arc::clone(&obj_store) as Arc<dyn ObjectStore>,
        Arc::clone(&backend),
        config.runtime_dir.join("sandboxes"),
    );

    let sock_path = config.operator_uds_path();
    let app_state = AppState {
        config: Arc::new(config),
        state: state_store,
        objects: obj_store,
        bundles,
        backend,
        flow_runner,
        started_at: Utc::now(),
    };

    let router = build_operator_router(app_state);
    let shutdown = CancellationToken::new();
    let task = bind_local_ipc(sock_path.clone(), router, shutdown.clone()).await?;

    Ok(DaemonHandle {
        sock_path,
        shutdown,
        task,
    })
}

fn ensure_runtime_dir_layout(root: &Path) -> Result<()> {
    for sub in [
        "state",
        "telemetry",
        "objects",
        "images",
        "workspaces/mirrors",
        "workspaces/snapshots",
        "sandboxes",
        "assets",
        "run",
    ] {
        let dir = root.join(sub);
        fs::create_dir_all(&dir)
            .with_context(|| format!("failed creating runtime directory '{}'", dir.display()))?;
    }
    Ok(())
}
