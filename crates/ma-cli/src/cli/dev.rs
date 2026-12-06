//! Local development Runtime (`micro-agents dev`) with manifest hot-reload and Dashboard auth.
//!
//! Relaxes `@sha256` OCI digest pinning in dev mode only, stages ephemeral `local_path` Workspaces
//! cleaned up on Flow Run completion, streams human-formatted logs, and serves an auto-authenticated
//! loopback Operator HTTP and embedded Web Dashboard listener.

use std::fmt::{self, Debug, Display, Formatter};
use std::fs::{self, File, OpenOptions};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{ArgAction, Args};
use ma_core::config::{OperatorRole, OperatorTokenConfig, RuntimeConfig};
use ma_core::ids::{BundleDigest, FlowRunId};
use ma_core::manifest::{FlowManifest, WorkspaceSource, load_bundle_from_dir};
use ma_core::validate::ValidationMode;
use ma_proto::WorkspaceMode;
use ma_store::{BundleStore, LocalFsObjectStore};
use ma_vmm::FakeSandboxBackend;
use ma_vmm::firecracker::FirecrackerBackend;
use ma_vmm::vz::VzBackend;
use ma_workspace::workspace::{
    LocalWorkspaceRequest, WorkspaceCache, WorkspaceLease, WorkspacePrepRequest,
};
use notify::event::{AccessKind, AccessMode, CreateKind, ModifyKind, RemoveKind};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use parking_lot::RwLock;
use rand::RngCore;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::server::auth::hash_bearer_token;
use crate::server::start_daemon;

/// Default Operator HTTP & embedded Dashboard bind address in `micro-agents dev`.
pub const DEFAULT_DEV_HTTP_BIND: &str = "127.0.0.1:8080";

/// Default debounce window for manifest directory file-watcher events.
pub const DEFAULT_WATCH_DEBOUNCE_MS: u64 = 150;

/// Default plain-text log filename written inside `<runtime_dir>` by `micro-agents dev`.
pub const DEFAULT_DEV_LOG_FILE_NAME: &str = "dev.log";

/// Arguments for `micro-agents dev`.
#[derive(Debug, Clone, Args)]
pub struct DevArgs {
    /// Local directory containing `triggers/`, `agents/`, and `flows/` YAML manifests to watch.
    #[arg(long, default_value = ".")]
    pub manifests: PathBuf,
    /// Loopback bind address for the auto-authenticated Operator HTTP & Web Dashboard server.
    #[arg(long, default_value = DEFAULT_DEV_HTTP_BIND)]
    pub http_bind: String,
    /// VMM backend to run locally (`fake`, `firecracker`, or `vz`).
    #[arg(long, default_value = "fake")]
    pub backend: String,
    /// File-watcher debounce interval in milliseconds.
    #[arg(long, default_value_t = DEFAULT_WATCH_DEBOUNCE_MS)]
    pub debounce_ms: u64,
    /// Increase log verbosity (`-v` = info, `-vv` = debug, `-vvv` = trace on `ma_*`, `-vvvv` = full trace; default: warn).
    #[arg(short = 'v', long = "verbose", action = ArgAction::Count)]
    pub verbose: u8,
    /// File path to tee plain-text logs alongside stderr (defaults to `<runtime_dir>/dev.log`).
    #[arg(long)]
    pub log_file: Option<PathBuf>,
}

/// Error returned when a `micro-agents dev` manifests directory lacks the minimum usable layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestDirError {
    path: PathBuf,
    kind: ManifestDirErrorKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ManifestDirErrorKind {
    NotADirectory,
    MissingRequiredManifests {
        missing_agents: bool,
        missing_flows: bool,
    },
}

impl ManifestDirError {
    /// Returns `true` when the target path does not exist or is not a directory.
    #[must_use]
    pub const fn is_not_found(&self) -> bool {
        matches!(self.kind, ManifestDirErrorKind::NotADirectory)
    }

    /// Returns `true` when `agents/` is missing or contains no `.yaml`/`.yml` files.
    #[must_use]
    pub const fn is_missing_agents(&self) -> bool {
        matches!(
            self.kind,
            ManifestDirErrorKind::MissingRequiredManifests {
                missing_agents: true,
                ..
            }
        )
    }

    /// Returns `true` when `flows/` is missing or contains no `.yaml`/`.yml` files.
    #[must_use]
    pub const fn is_missing_flows(&self) -> bool {
        matches!(
            self.kind,
            ManifestDirErrorKind::MissingRequiredManifests {
                missing_flows: true,
                ..
            }
        )
    }
}

impl Display for ManifestDirError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self.kind {
            ManifestDirErrorKind::NotADirectory => write!(
                f,
                "manifests directory '{}' does not exist or is not a directory",
                self.path.display()
            ),
            ManifestDirErrorKind::MissingRequiredManifests {
                missing_agents,
                missing_flows,
            } => {
                let detail = match (missing_agents, missing_flows) {
                    (true, true) => {
                        "missing agents/ and flows/ directories with at least one .yaml/.yml file each"
                    }
                    (true, false) => "missing agents/ with at least one .yaml/.yml file",
                    (false, true) => "missing flows/ with at least one .yaml/.yml file",
                    (false, false) => "missing required manifests",
                };
                write!(
                    f,
                    "manifests directory '{}' is not a usable micro-agents bundle: {detail} \
                     (pass --manifests <bundle_dir> containing agents/ and flows/)",
                    self.path.display()
                )
            }
        }
    }
}

impl std::error::Error for ManifestDirError {}

/// Verifies that `manifests_dir` contains the minimum usable manifest layout for `micro-agents dev`.
///
/// Requires an existing directory with both `agents/` and `flows/` subdirectories containing at
/// least one `.yaml` or `.yml` file each (`triggers/` is optional for manually started Flow Runs).
///
/// # Errors
///
/// Returns [`ManifestDirError`] if `manifests_dir` does not exist, is not a directory, or lacks
/// YAML manifests under `agents/` or `flows/`.
pub fn validate_dev_manifests_dir(
    manifests_dir: impl AsRef<Path>,
) -> std::result::Result<(), ManifestDirError> {
    let dir = manifests_dir.as_ref();
    if !dir.is_dir() {
        return Err(ManifestDirError {
            path: dir.to_path_buf(),
            kind: ManifestDirErrorKind::NotADirectory,
        });
    }

    let missing_agents = !dir_has_yaml_files(&dir.join("agents"));
    let missing_flows = !dir_has_yaml_files(&dir.join("flows"));
    if missing_agents || missing_flows {
        return Err(ManifestDirError {
            path: dir.to_path_buf(),
            kind: ManifestDirErrorKind::MissingRequiredManifests {
                missing_agents,
                missing_flows,
            },
        });
    }

    Ok(())
}

fn dir_has_yaml_files(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        path.is_file()
            && path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml")
                })
    })
}

/// Outcome of a single [`DevManifestReloader::reload_once`] cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReloadOutcome {
    /// A new valid manifest bundle was atomically published and activated.
    Published {
        /// Newly activated bundle digest.
        digest: BundleDigest,
    },
    /// Manifests validated cleanly and matched the already-active digest.
    Unchanged {
        /// Active bundle digest.
        digest: BundleDigest,
    },
}

/// Error returned when a manifest reload fails while preserving the previous last-known-good bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevReloadError {
    /// Human-readable reason describing the YAML or static validation failure.
    pub reason: String,
    /// Previously active last-known-good bundle digest retained intact, if any.
    pub retained_digest: Option<BundleDigest>,
}

impl Display for DevReloadError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.retained_digest {
            Some(digest) => write!(
                f,
                "manifest reload failed ({}); retaining active bundle {digest}",
                self.reason
            ),
            None => write!(f, "manifest reload failed ({})", self.reason),
        }
    }
}

impl std::error::Error for DevReloadError {}

/// Testable atomic manifest loader & publisher for `micro-agents dev`.
///
/// Validates YAML manifests using `ValidationMode::Dev` (relaxing `@sha256` pinning to allow
/// mutable OCI image tags in dev mode only) and preserves the last-known-good active bundle
/// whenever a YAML edit is invalid.
#[derive(Clone)]
pub struct DevManifestReloader {
    manifests_dir: PathBuf,
    bundles: BundleStore<LocalFsObjectStore>,
    runtime_config: Option<RuntimeConfig>,
    last_good: Arc<RwLock<Option<BundleDigest>>>,
    reload_count: Arc<AtomicU64>,
}

impl Debug for DevManifestReloader {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevManifestReloader")
            .field("manifests_dir", &self.manifests_dir)
            .field("last_good", &*self.last_good.read())
            .field("reload_count", &self.reload_count())
            .finish_non_exhaustive()
    }
}

impl DevManifestReloader {
    /// Creates a new [`DevManifestReloader`] targeting `manifests_dir` and `bundles`.
    #[must_use]
    pub fn new(
        manifests_dir: impl Into<PathBuf>,
        bundles: BundleStore<LocalFsObjectStore>,
        runtime_config: Option<RuntimeConfig>,
    ) -> Self {
        Self {
            manifests_dir: manifests_dir.into(),
            bundles,
            runtime_config,
            last_good: Arc::new(RwLock::new(None)),
            reload_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Returns the watched manifests directory path.
    #[must_use]
    pub fn manifests_dir(&self) -> &Path {
        &self.manifests_dir
    }

    /// Returns the currently retained last-known-good bundle digest, if any.
    #[must_use]
    pub fn last_good_digest(&self) -> Option<BundleDigest> {
        self.last_good.read().clone()
    }

    /// Returns the total number of reload attempts executed by this reloader.
    #[must_use]
    pub fn reload_count(&self) -> u64 {
        self.reload_count.load(Ordering::Relaxed)
    }

    /// Loads, validates (in `ValidationMode::Dev`), and atomically publishes `manifests_dir`.
    ///
    /// On any YAML parse or static validation failure, logs an actionable error and preserves
    /// the previously active bundle untouched.
    ///
    /// # Errors
    ///
    /// Returns [`DevReloadError`] carrying the failure details and any retained bundle digest.
    pub async fn reload_once(&self) -> std::result::Result<ReloadOutcome, DevReloadError> {
        self.reload_count.fetch_add(1, Ordering::Relaxed);
        if let Err(err) = validate_dev_manifests_dir(&self.manifests_dir) {
            let retained = self.retained_digest().await;
            let reason = err.to_string();
            tracing::error!(
                manifests_dir = %self.manifests_dir.display(),
                %reason,
                retained_digest = ?retained,
                "dev manifest reload failed; preserving last-known-good bundle"
            );
            return Err(DevReloadError {
                reason,
                retained_digest: retained,
            });
        }

        let bundle = match load_bundle_from_dir(&self.manifests_dir) {
            Ok(loaded) => loaded,
            Err(err) => {
                let retained = self.retained_digest().await;
                let reason = err.to_string();
                tracing::error!(
                    manifests_dir = %self.manifests_dir.display(),
                    %reason,
                    retained_digest = ?retained,
                    "dev manifest reload failed; preserving last-known-good bundle"
                );
                return Err(DevReloadError {
                    reason,
                    retained_digest: retained,
                });
            }
        };

        let digest = match self
            .bundles
            .publish(&bundle, ValidationMode::Dev, self.runtime_config.as_ref())
            .await
        {
            Ok(digest) => digest,
            Err(err) => {
                let retained = self.retained_digest().await;
                let reason = err.to_string();
                tracing::error!(
                    manifests_dir = %self.manifests_dir.display(),
                    %reason,
                    retained_digest = ?retained,
                    "dev manifest validation/publish failed; preserving last-known-good bundle"
                );
                return Err(DevReloadError {
                    reason,
                    retained_digest: retained,
                });
            }
        };

        let mut guard = self.last_good.write();
        if guard.as_ref() == Some(&digest) {
            return Ok(ReloadOutcome::Unchanged { digest });
        }
        *guard = Some(digest.clone());
        drop(guard);

        tracing::info!(
            manifests_dir = %self.manifests_dir.display(),
            %digest,
            triggers = bundle.triggers.len(),
            agents = bundle.agents.len(),
            flows = bundle.flows.len(),
            "atomically published dev manifest bundle"
        );
        Ok(ReloadOutcome::Published { digest })
    }

    async fn retained_digest(&self) -> Option<BundleDigest> {
        if let Some(existing) = self.last_good.read().clone() {
            return Some(existing);
        }
        self.bundles.active_digest().await.ok().flatten()
    }
}

/// Ephemeral bearer token generated once per `micro-agents dev` startup (never persisted to disk).
///
/// Implements a redacted [`Debug`] representation so secrets are never leaked in debug logs.
#[derive(Clone)]
pub struct EphemeralDevToken {
    value: Zeroizing<String>,
}

impl Debug for EphemeralDevToken {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("EphemeralDevToken([REDACTED])")
    }
}

impl EphemeralDevToken {
    /// Generates a fresh cryptographically random ephemeral dev token (`ma_dev_<48 hex>`).
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0_u8; 24];
        rand::rng().fill_bytes(&mut bytes);
        Self {
            value: Zeroizing::new(format!("ma_dev_{}", hex::encode(bytes))),
        }
    }

    /// Exposes the raw bearer token string for startup display or in-memory HTTP auth setup.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.value.as_str()
    }
}

const WORKSPACE_LOG_CRATES: [&str; 13] = [
    "ma_cli",
    "ma_core",
    "ma_vmm",
    "ma_flow",
    "ma_scheduler",
    "ma_workspace",
    "ma_proxy",
    "ma_store",
    "ma_connectors",
    "ma_consult",
    "ma_obs",
    "ma_secrets",
    "ma_proto",
];

/// Builds the `tracing_subscriber` filter directive string for `micro-agents dev` verbosity.
///
/// Maps `-v` count to progressively noisier levels:
/// - `0`: `warn` (defers to `RUST_LOG` when `env_rust_log` is non-empty)
/// - `1` (`-v`): `info`
/// - `2` (`-vv`): `ma_*` workspace crates at `debug`, external dependencies at `warn`
/// - `3` (`-vvv`): `ma_*` workspace crates at `trace`, external dependencies at `info`
/// - `4+` (`-vvvv`): global `trace` across all crates
#[must_use]
pub fn dev_log_filter_directive(verbose: u8, env_rust_log: Option<&str>) -> String {
    match verbose {
        0 => env_rust_log
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .unwrap_or("warn")
            .to_owned(),
        1 => "info".to_owned(),
        2 => {
            let mut directive = String::from("warn");
            for krate in WORKSPACE_LOG_CRATES {
                directive.push(',');
                directive.push_str(krate);
                directive.push_str("=debug");
            }
            directive
        }
        3 => {
            let mut directive = String::from("info");
            for krate in WORKSPACE_LOG_CRATES {
                directive.push(',');
                directive.push_str(krate);
                directive.push_str("=trace");
            }
            directive
        }
        _ => "trace".to_owned(),
    }
}

/// Resolves the `micro-agents dev` log file path, defaulting to `<runtime_dir>/dev.log`.
#[must_use]
pub fn resolve_dev_log_path(explicit: Option<&Path>, runtime_dir: &Path) -> PathBuf {
    explicit.map_or_else(
        || runtime_dir.join(DEFAULT_DEV_LOG_FILE_NAME),
        Path::to_path_buf,
    )
}

/// Creates missing parent directories and opens `path` in append mode for dev runtime logs.
///
/// # Errors
///
/// Returns an error if creating parent directories or opening the log file fails.
pub fn open_dev_log_file(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed creating parent directory for dev log file '{}'",
                path.display()
            )
        })?;
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed opening dev log file '{}'", path.display()))
}

/// Builds a `tracing` subscriber that writes compact logs to `terminal_writer` and optionally
/// tees plain-text (non-ANSI) logs to `file_writer`.
#[must_use]
pub fn build_dev_log_subscriber<W1, W2>(
    directive: &str,
    terminal_writer: W1,
    file_writer: Option<W2>,
) -> impl tracing::Subscriber + Send + Sync
where
    W1: for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Send + Sync + 'static,
    W2: for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Send + Sync + 'static,
{
    use tracing_subscriber::layer::SubscriberExt as _;

    let filter = tracing_subscriber::EnvFilter::try_new(directive)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    let terminal_layer = tracing_subscriber::fmt::layer()
        .compact()
        .with_target(true)
        .with_writer(terminal_writer);
    let file_layer = file_writer.map(|writer| {
        tracing_subscriber::fmt::layer()
            .compact()
            .with_target(true)
            .with_ansi(false)
            .with_writer(writer)
    });
    tracing_subscriber::registry()
        .with(filter)
        .with(terminal_layer)
        .with(file_layer)
}

/// Configures human-formatted structured logging to stderr and an optional plain-text log file.
///
/// Returns the active log file path when file teeing succeeded, or `None` when logging to stderr
/// only.
pub fn init_dev_logging_with_file(verbose: u8, log_file: Option<&Path>) -> Option<PathBuf> {
    use tracing_subscriber::util::SubscriberInitExt as _;

    let env_rust_log = std::env::var("RUST_LOG").ok();
    let directive = dev_log_filter_directive(verbose, env_rust_log.as_deref());
    let (file_writer, active_path) = match log_file {
        Some(path) => match open_dev_log_file(path) {
            Ok(file) => (Some(Mutex::new(file)), Some(path.to_path_buf())),
            Err(err) => {
                eprintln!(
                    "warning: could not open dev log file '{}': {err}; logging to stderr only",
                    path.display()
                );
                (None, None)
            }
        },
        None => (None, None),
    };
    let _ = build_dev_log_subscriber(&directive, std::io::stderr, file_writer).try_init();
    active_path
}

/// Configures human-formatted structured logging via `tracing-subscriber` for local dev mode.
pub fn init_dev_logging(verbose: u8) {
    let _ = init_dev_logging_with_file(verbose, None);
}

/// Stages all ephemeral `source: local_path` Workspaces declared in `flow` for `flow_run_id`.
///
/// # Errors
///
/// Returns an error if a `local_path` workspace omits `path`, specifies an invalid mode, or
/// block image staging fails.
pub async fn stage_local_workspaces_for_flow(
    cache: &WorkspaceCache,
    flow: &FlowManifest,
    flow_run_id: &FlowRunId,
) -> Result<Vec<WorkspaceLease>> {
    let mut leases = Vec::new();
    for step in &flow.steps {
        let Some(ws) = &step.workspace else {
            continue;
        };
        if ws.source != WorkspaceSource::LocalPath {
            continue;
        }
        let Some(raw_path) = &ws.path else {
            bail!(
                "flow '{}' step '{}' declares local_path workspace without `path`",
                flow.name,
                step.id
            );
        };
        let mode = parse_workspace_mode(&ws.mode)?;
        let req = WorkspacePrepRequest::LocalPath(LocalWorkspaceRequest {
            path: PathBuf::from(raw_path),
            mode,
            flow_run_id: flow_run_id.clone(),
        });
        let lease = cache.prepare(&req).await.with_context(|| {
            format!(
                "failed staging ephemeral local_path workspace '{}' for step '{}'",
                raw_path, step.id
            )
        })?;
        leases.push(lease);
    }
    Ok(leases)
}

fn parse_workspace_mode(raw: &str) -> Result<WorkspaceMode> {
    match raw.trim() {
        "read_only" => Ok(WorkspaceMode::ReadOnly),
        "read_write" => Ok(WorkspaceMode::ReadWrite),
        other => {
            bail!("unsupported workspace mode '{other}' (expected 'read_only' or 'read_write')")
        }
    }
}

/// Cleans up all ephemeral `local_path` Workspace snapshot images created for `flow_run_id`.
///
/// # Errors
///
/// Returns an error if unlinking an ephemeral snapshot image fails.
pub fn cleanup_local_workspaces(cache: &WorkspaceCache, flow_run_id: &FlowRunId) -> Result<usize> {
    cache
        .cleanup_flow_run(flow_run_id)
        .with_context(|| format!("failed cleaning up ephemeral workspaces for run '{flow_run_id}'"))
}

/// Running handle returned by [`start_dev_runtime`] for programmatic control and tests.
pub struct DevRuntimeHandle {
    http_addr: SocketAddr,
    sock_path: PathBuf,
    token: EphemeralDevToken,
    reloader: DevManifestReloader,
    workspaces: WorkspaceCache,
    banner: String,
    daemon: crate::server::DaemonHandle,
    watcher_task: tokio::task::JoinHandle<()>,
}

impl Debug for DevRuntimeHandle {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevRuntimeHandle")
            .field("http_addr", &self.http_addr)
            .field("sock_path", &self.sock_path)
            .field("token", &self.token)
            .field("reloader", &self.reloader)
            .finish_non_exhaustive()
    }
}

impl DevRuntimeHandle {
    /// Returns the bound Operator HTTP & embedded Web Dashboard address.
    #[must_use]
    pub const fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    /// Returns the bound local IPC socket path (`runtime.sock`).
    #[must_use]
    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    /// Returns the ephemeral bearer token minted once at startup (never persisted to disk).
    #[must_use]
    pub fn dev_token(&self) -> &str {
        self.token.expose()
    }

    /// Returns the active [`DevManifestReloader`].
    #[must_use]
    pub const fn reloader(&self) -> &DevManifestReloader {
        &self.reloader
    }

    /// Returns the attached [`WorkspaceCache`] used for ephemeral `local_path` snapshots.
    #[must_use]
    pub const fn workspace_cache(&self) -> &WorkspaceCache {
        &self.workspaces
    }

    /// Returns the one-time startup banner containing the Dashboard URL and ephemeral token.
    #[must_use]
    pub fn startup_banner(&self) -> &str {
        &self.banner
    }

    /// Gracefully stops the manifest watcher and underlying daemon listeners.
    ///
    /// # Errors
    ///
    /// Returns an error if daemon shutdown fails.
    pub async fn shutdown(self) -> Result<()> {
        self.daemon.shutdown_token().cancel();
        let _ = self.watcher_task.await;
        self.daemon.shutdown().await
    }
}

/// Starts a full local development Runtime watching `args.manifests` with live hot-reload and
/// an auto-authenticated Operator HTTP + embedded Dashboard listener.
///
/// # Errors
///
/// Fails fast on unsupported backend, invalid non-loopback HTTP bind, or listener bind failure.
pub async fn start_dev_runtime(
    args: &DevArgs,
    mut config: RuntimeConfig,
    debounce: Duration,
) -> Result<DevRuntimeHandle> {
    validate_dev_manifests_dir(&args.manifests)?;

    config.vmm.backend.clone_from(&args.backend);
    let backend: Arc<dyn ma_core::traits::SandboxBackend> = match args.backend.as_str() {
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
        other => {
            bail!("unsupported dev VMM backend '{other}'; expected 'fake', 'firecracker', or 'vz'")
        }
    };

    // Mint an ephemeral bearer token in memory (never written to disk) and attach it to the
    // Operator HTTP listener so the Dashboard and local API are immediately authenticated.
    let token = EphemeralDevToken::generate();
    let token_hash = hash_bearer_token(token.expose());
    config.listeners.operator.http_bind = Some(args.http_bind.clone());
    config.listeners.operator.tokens.push(OperatorTokenConfig {
        name: "dev-ephemeral".to_owned(),
        role: OperatorRole::Admin,
        token_sha256: Some(token_hash),
        secret: None,
    });

    let objects_root = config.object_store_local_root();
    let log_file_path = resolve_dev_log_path(args.log_file.as_deref(), &config.runtime_dir);
    let config_for_validation = config.clone();
    let daemon = start_daemon(config, backend).await?;
    let http_addr = daemon
        .operator_http_addr()
        .context("dev runtime expected Operator HTTP listener to bind")?;
    let sock_path = daemon.sock_path().to_path_buf();
    let workspaces = daemon.workspaces().clone();

    let obj_store = LocalFsObjectStore::new(objects_root)
        .context("failed opening local Object Store for dev manifest reloader")?;
    let bundles = BundleStore::new(obj_store);
    let reloader =
        DevManifestReloader::new(args.manifests.clone(), bundles, Some(config_for_validation));

    let initial_digest = match reloader.reload_once().await {
        Ok(ReloadOutcome::Published { digest } | ReloadOutcome::Unchanged { digest }) => {
            Some(digest)
        }
        Err(err) => {
            tracing::warn!(%err, "initial dev manifest load failed; waiting for valid YAML edit");
            None
        }
    };

    let watcher_task = spawn_manifest_watcher(reloader.clone(), debounce, daemon.shutdown_token())?;

    let banner = format_dev_startup_banner(
        http_addr,
        &sock_path,
        &args.manifests,
        &args.backend,
        &log_file_path,
        initial_digest.as_ref(),
        token.expose(),
    );

    Ok(DevRuntimeHandle {
        http_addr,
        sock_path,
        token,
        reloader,
        workspaces,
        banner,
        daemon,
        watcher_task,
    })
}

/// Returns `true` when `event` represents a filesystem mutation that can affect manifest YAML
/// files under the watched directory.
///
/// Ignores read-only access notifications (such as Linux `inotify` `OPEN` / `CLOSE_NOWRITE`) and
/// metadata-only updates so that reading manifests during a reload cannot re-trigger the watcher
/// in an infinite loop.
fn is_manifest_change_event(event: &Event) -> bool {
    let is_mutation = matches!(
        event.kind,
        EventKind::Create(_)
            | EventKind::Remove(_)
            | EventKind::Modify(
                ModifyKind::Data(_) | ModifyKind::Name(_) | ModifyKind::Any | ModifyKind::Other
            )
            | EventKind::Access(AccessKind::Close(AccessMode::Write))
            | EventKind::Any
    ) || event.need_rescan();

    if !is_mutation {
        return false;
    }

    if event.need_rescan()
        || event.paths.is_empty()
        || matches!(
            event.kind,
            EventKind::Create(CreateKind::Folder) | EventKind::Remove(RemoveKind::Folder)
        )
    {
        return true;
    }

    event.paths.iter().any(|p| {
        p.is_dir()
            || p.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
                ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml")
            })
    })
}

fn spawn_manifest_watcher(
    reloader: DevManifestReloader,
    debounce: Duration,
    shutdown: CancellationToken,
) -> Result<tokio::task::JoinHandle<()>> {
    let (tx, mut rx) = mpsc::channel::<()>(16);
    let watch_root = reloader.manifests_dir().to_path_buf();

    let mut watcher: RecommendedWatcher =
        notify::recommended_watcher(move |res: notify::Result<Event>| {
            if let Ok(event) = res
                && is_manifest_change_event(&event)
            {
                let _ = tx.try_send(());
            }
        })
        .context("failed initializing filesystem manifest watcher")?;

    watcher
        .watch(&watch_root, RecursiveMode::Recursive)
        .with_context(|| {
            format!(
                "failed watching manifest directory '{}'",
                watch_root.display()
            )
        })?;

    let task = tokio::spawn(async move {
        // Keep `_watcher` alive until the shutdown token cancels.
        let _watcher = watcher;
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                maybe_event = rx.recv() => {
                    if maybe_event.is_none() {
                        break;
                    }
                    // Debounce bursty editor write/rename sequences before reloading once.
                    tokio::time::sleep(debounce).await;
                    while rx.try_recv().is_ok() {}
                    tracing::debug!(
                        manifests_dir = %reloader.manifests_dir().display(),
                        "manifest change detected; reloading dev bundle"
                    );
                    match reloader.reload_once().await {
                        Ok(ReloadOutcome::Published { digest }) => {
                            tracing::info!(%digest, "hot-reloaded manifest bundle");
                        }
                        Ok(ReloadOutcome::Unchanged { digest }) => {
                            tracing::debug!(%digest, "manifest reload produced unchanged bundle digest");
                        }
                        Err(err) => {
                            tracing::error!(%err, "manifest hot-reload rejected; previous bundle stays active");
                        }
                    }
                }
            }
        }
    });

    Ok(task)
}

fn format_dev_startup_banner(
    http_addr: SocketAddr,
    sock_path: &Path,
    manifests_dir: &Path,
    backend: &str,
    log_file: &Path,
    active_digest: Option<&BundleDigest>,
    ephemeral_token: &str,
) -> String {
    let active = active_digest.map_or_else(
        || "none (fix manifest errors to publish)".to_owned(),
        ToString::to_string,
    );
    format!(
        "Micro Agents local dev Runtime ready\n\
         \x20 Dashboard & API : http://{http_addr}/\n\
         \x20 Local IPC socket: {}\n\
         \x20 Log file        : {}\n\
         \x20 Watched dir     : {} (mutable OCI tags allowed in dev mode only)\n\
         \x20 VMM backend     : {backend}\n\
         \x20 Active bundle   : {active}\n\
         \x20 Dev bearer token (printed once; never persisted to disk):\n\
         \x20   {ephemeral_token}\n\
         \x20 Press Ctrl+C to stop.",
        sock_path.display(),
        log_file.display(),
        manifests_dir.display(),
    )
}

/// Runs `micro-agents dev` until termination signal (`Ctrl-C` / `SIGTERM`).
///
/// # Errors
///
/// Propagates startup, manifest watcher, or daemon shutdown errors.
pub async fn execute(args: &DevArgs, config: RuntimeConfig) -> Result<String> {
    let log_path = resolve_dev_log_path(args.log_file.as_deref(), &config.runtime_dir);
    let active_log_file = init_dev_logging_with_file(args.verbose, Some(&log_path));
    tracing::info!(
        manifests_dir = %args.manifests.display(),
        backend = %args.backend,
        http_bind = %args.http_bind,
        verbose = args.verbose,
        log_file = active_log_file.as_deref().map(|p| tracing::field::display(p.display())),
        "starting micro-agents dev runtime"
    );
    let handle = start_dev_runtime(args, config, Duration::from_millis(args.debounce_ms)).await?;
    println!("{}", handle.startup_banner());

    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;

    handle.shutdown().await?;
    Ok("Dev runtime stopped cleanly.".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use notify::event::{DataChange, Flag, MetadataKind, RenameMode};
    use tempfile::TempDir;

    #[test]
    fn manifest_watcher_ignores_read_access_and_metadata_events() {
        let tmp = TempDir::new().unwrap();
        let agents_dir = tmp.path().join("agents");
        fs::create_dir_all(&agents_dir).unwrap();
        let yaml_path = agents_dir.join("dummy.yaml");
        fs::write(&yaml_path, "name: dummy\n").unwrap();

        let ignored = [
            Event::new(EventKind::Access(AccessKind::Open(AccessMode::Any)))
                .add_path(agents_dir.clone()),
            Event::new(EventKind::Access(AccessKind::Open(AccessMode::Any)))
                .add_path(yaml_path.clone()),
            Event::new(EventKind::Access(AccessKind::Read)).add_path(yaml_path.clone()),
            Event::new(EventKind::Access(AccessKind::Close(AccessMode::Read)))
                .add_path(yaml_path.clone()),
            Event::new(EventKind::Access(AccessKind::Close(AccessMode::Read))).add_path(agents_dir),
            Event::new(EventKind::Modify(ModifyKind::Metadata(
                MetadataKind::AccessTime,
            )))
            .add_path(yaml_path.clone()),
            Event::new(EventKind::Modify(ModifyKind::Metadata(MetadataKind::Any)))
                .add_path(yaml_path.clone()),
            Event::new(EventKind::Other).add_path(yaml_path),
        ];

        for event in ignored {
            assert!(
                !is_manifest_change_event(&event),
                "read-only/non-mutating event must not trigger reload: {event:?}"
            );
        }
    }

    #[test]
    fn manifest_watcher_triggers_on_yaml_and_folder_mutations_and_rescan() {
        let tmp = TempDir::new().unwrap();
        let agents_dir = tmp.path().join("agents");
        fs::create_dir_all(&agents_dir).unwrap();
        let yaml_path = agents_dir.join("dummy.yaml");
        let uppercase_yml = agents_dir.join("DUMMY.YML");
        let missing_folder = tmp.path().join("triggers");
        let txt_path = agents_dir.join("notes.txt");

        let triggering = [
            Event::new(EventKind::Create(CreateKind::File)).add_path(yaml_path.clone()),
            Event::new(EventKind::Create(CreateKind::File)).add_path(uppercase_yml),
            Event::new(EventKind::Create(CreateKind::Folder)).add_path(agents_dir),
            Event::new(EventKind::Modify(ModifyKind::Data(DataChange::Any)))
                .add_path(yaml_path.clone()),
            Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::To)))
                .add_path(yaml_path.clone()),
            Event::new(EventKind::Modify(ModifyKind::Any)).add_path(yaml_path.clone()),
            Event::new(EventKind::Remove(RemoveKind::File)).add_path(yaml_path.clone()),
            Event::new(EventKind::Remove(RemoveKind::Folder)).add_path(missing_folder),
            Event::new(EventKind::Access(AccessKind::Close(AccessMode::Write)))
                .add_path(yaml_path.clone()),
            Event::new(EventKind::Any).add_path(yaml_path),
            Event::new(EventKind::Other).set_flag(Flag::Rescan),
        ];

        for event in triggering {
            assert!(
                is_manifest_change_event(&event),
                "mutating manifest event must trigger reload: {event:?}"
            );
        }

        let non_yaml_write =
            Event::new(EventKind::Modify(ModifyKind::Data(DataChange::Any))).add_path(txt_path);
        assert!(
            !is_manifest_change_event(&non_yaml_write),
            "non-YAML file write must not trigger reload"
        );
    }
}
