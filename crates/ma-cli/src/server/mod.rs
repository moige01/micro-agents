//! Local Operator API daemon router assembly, three-listener isolation, and lifecycle management.

pub mod actions;
pub mod alerts;
pub mod audit;
pub mod auth;
pub mod bundle_cache;
pub mod bundles;
pub mod catalog;
pub mod dashboard;
pub mod listeners;
pub mod observability;
pub mod openapi;
pub mod runs;
pub mod secrets;
pub mod status;
pub mod triggers;

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::Router;
use chrono::{DateTime, Utc};
use ma_connectors::{ActionExecutor, ConnectorPoller, ConnectorRegistry};
use ma_core::config::{RuntimeConfig, detect_wsl, validate_runtime_dir_not_drvfs};
use ma_core::traits::{
    AuditStore, ObjectStore, ResourceProbe, SandboxBackend, SecretProvider, StateStore,
};
use ma_flow::FlowRunner;
use ma_flow::cron::CronRunner;
use ma_flow::triggers::{TriggerIngestor, TriggerIngestorConfig};
use ma_obs::otlp::{OtlpExporterConfig, OtlpHttpExporter};
use ma_obs::rollups::{
    DEFAULT_1H_TTL_DAYS, DEFAULT_1M_TTL_DAYS, RollupStoreConfig, SqliteMetricsStore,
};
use ma_obs::service::{ObservabilityDeps, ObservabilityService, ObservabilityServiceConfig};
use ma_proxy::audit::{DEFAULT_AUDIT_TTL_DAYS, SqliteAuditStore};
use ma_proxy::ssrf::Dialer;
use ma_scheduler::breaker::BreakerState;
use ma_scheduler::reaper::{ActiveSandboxProvider, OrphanReaper};
use ma_scheduler::scheduler::{RecoveryPolicy, SandboxScheduler, SchedulerDeps};
use ma_secrets::{
    CredentialResolver, EncryptedFileSecretProvider, EnvFileSecretProvider, MasterKey,
};
use ma_store::{BundleStore, LocalFsObjectStore, SqliteStateStore};
use ma_vmm::firecracker::CgroupResourceProbe;
use ma_vmm::vz::MacosResourceProbe;
use ma_workspace::block_builder::default_block_builder;
use ma_workspace::oci::{OciCacheConfig, OciImageCache};
use ma_workspace::preparer::WorkspacePreReservationPreparer;
use ma_workspace::workspace::{WorkspaceCache, WorkspaceCacheConfig};
use rustls::ClientConfig;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::ipc::bind_local_ipc;
use crate::server::auth::{IdempotencyCache, OperatorAuthState};
use crate::server::bundle_cache::ActiveBundleCache;
use crate::server::listeners::{
    ReloadHandle, ReloadableCertResolver, build_observability_router, build_operator_http_router,
    build_operator_uds_router, build_webhook_router, spawn_bound_http_listener,
    spawn_http_listener, validate_operator_http_bind,
};

/// How long the VMM spawn circuit breaker stays open before probing the backend again.
const SPAWN_BREAKER_COOLDOWN: Duration = Duration::from_secs(30);
/// How often the scheduler looks for queued Invocations; short enough to feel immediate.
const SCHEDULER_DISPATCH_POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Connector polling cadence; conditional `ETag` requests keep this within provider rate limits.
const CONNECTOR_POLL_INTERVAL: Duration = Duration::from_secs(30);
/// Live fleet ring-buffer sampling cadence shown on the dashboard.
const LIVE_SAMPLE_INTERVAL: Duration = Duration::from_secs(2);
/// Orphan Sandbox sweep cadence after the startup sweep.
const ORPHAN_REAP_INTERVAL: Duration = Duration::from_secs(60);
/// Audit and `1m` rollup shards are weekly, so an hourly retention sweep is ample.
const TELEMETRY_RETENTION_INTERVAL: Duration = Duration::from_secs(3600);
/// Due cron ticks are computed from the last cursor, so each schedule fires at most this late.
const CRON_TICK_INTERVAL: Duration = Duration::from_secs(15);

/// Shared application state injected into every Operator API route handler.
#[derive(Clone)]
pub struct AppState {
    /// Loaded host operational configuration.
    pub config: Arc<RuntimeConfig>,
    /// Authoritative SQLite WAL state repository.
    pub state: Arc<dyn StateStore>,
    /// Weekly-sharded SQLite WAL Credential Proxy egress audit repository.
    pub audit: Arc<dyn AuditStore>,
    /// Local filesystem Object Store.
    pub objects: Arc<LocalFsObjectStore>,
    /// Immutable content-addressed manifest bundle store.
    pub bundles: BundleStore<LocalFsObjectStore>,
    /// Host-side raw Secret provider (`encrypted_file` or `env_file`).
    pub secrets: Arc<dyn SecretProvider>,
    /// Active Sandbox VMM backend.
    pub backend: Arc<dyn SandboxBackend>,
    /// Multi-step DAG Flow execution runner.
    pub flow_runner: FlowRunner,
    /// Trigger event verification, deduplication, and dead-letter ingestion service.
    pub trigger_ingestor: TriggerIngestor,
    /// Host-only output-driven Action executor supporting approval gates.
    pub action_executor: ActionExecutor,
    /// Registry of compiled-in external system Connectors.
    pub connector_registry: ConnectorRegistry,
    /// Unified observability facade (live ring buffer, weekly rollups, Prometheus, logs, events, alerts).
    pub observability: ObservabilityService,
    /// Single-flight digest-keyed OCI rootfs image cache.
    pub oci_cache: OciImageCache,
    /// Host-staged Workspace cache (git mirrors, RO snapshots, and ephemeral `local_path` snapshots).
    pub workspaces: WorkspaceCache,
    /// Pre-reservation single-flight OCI + Workspace preparer attached to [`SandboxScheduler`].
    pub preparer: WorkspacePreReservationPreparer,
    /// Durable burst Sandbox scheduler managing budgets, circuit breaker, recovery, and drain.
    pub scheduler: SandboxScheduler,
    /// UTC timestamp when the daemon initialized.
    pub started_at: DateTime<Utc>,
    /// Parsed active manifest bundle, reused until another bundle is activated.
    pub active_bundle: ActiveBundleCache,
    /// Whether Flow Runs may use `source: local_path` Workspaces (set only by `micro-agents dev`).
    pub allow_local_path_workspaces: bool,
}

impl Debug for AppState {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("runtime_dir", &self.config.runtime_dir)
            .field("backend", &self.backend.name())
            .field("started_at", &self.started_at)
            .field(
                "allow_local_path_workspaces",
                &self.allow_local_path_workspaces,
            )
            .finish_non_exhaustive()
    }
}

/// Optional dependency overrides for [`start_daemon_with_options`] (used in E2E verification).
#[derive(Clone)]
pub struct DaemonOptions {
    /// Compiled-in or overridden external Connectors (`github`, `gitlab`, ...).
    pub connectors: ConnectorRegistry,
    /// Optional custom outbound TCP [`Dialer`] for the Credential Proxy (defaults to anti-SSRF dialer).
    pub proxy_dialer: Option<Arc<dyn Dialer>>,
    /// Optional custom upstream TLS config for the Credential Proxy (defaults to `webpki-roots`).
    pub proxy_upstream_tls: Option<Arc<ClientConfig>>,
    /// Permits plaintext `http://` git clone URLs in `WorkspaceCache` (local test servers only).
    pub allow_insecure_http_git: bool,
    /// Optional Flow step retry backoff override `(base, max)`.
    pub retry_backoff: Option<(Duration, Duration)>,
    /// Optional explicit [`OciImageCache`] wired directly into [`FlowRunner`] (used in OCI tests).
    pub oci_cache: Option<OciImageCache>,
    /// Optional custom [`ResourceProbe`] (defaults to platform `MacosResourceProbe` / `CgroupResourceProbe`).
    pub resource_probe: Option<Arc<dyn ResourceProbe>>,
    /// Permits `source: local_path` Workspaces, which snapshot host directories into Sandboxes.
    /// Only `micro-agents dev` sets it; every other daemon refuses such Flow Runs.
    pub allow_local_path_workspaces: bool,
}

impl Default for DaemonOptions {
    fn default() -> Self {
        Self {
            connectors: ConnectorRegistry::with_defaults(),
            proxy_dialer: None,
            proxy_upstream_tls: None,
            allow_insecure_http_git: false,
            retry_backoff: None,
            oci_cache: None,
            resource_probe: None,
            allow_local_path_workspaces: false,
        }
    }
}

impl Debug for DaemonOptions {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonOptions")
            .field("connectors", &self.connectors)
            .field("has_proxy_dialer", &self.proxy_dialer.is_some())
            .field("allow_insecure_http_git", &self.allow_insecure_http_git)
            .field("has_resource_probe", &self.resource_probe.is_some())
            .field(
                "allow_local_path_workspaces",
                &self.allow_local_path_workspaces,
            )
            .finish_non_exhaustive()
    }
}

/// Handle to a running Micro Agents daemon instance and its isolated listeners.
///
/// Inner state is heap-boxed so `start_daemon*` async state machines stay compact.
pub struct DaemonHandle {
    inner: Box<DaemonHandleInner>,
}

struct DaemonHandleInner {
    sock_path: PathBuf,
    operator_http_addr: Option<SocketAddr>,
    webhook_http_addr: Option<SocketAddr>,
    observability_http_addr: Option<SocketAddr>,
    observability: ObservabilityService,
    workspaces: WorkspaceCache,
    preparer: WorkspacePreReservationPreparer,
    scheduler: SandboxScheduler,
    flow_active_provider: ActiveSandboxProvider,
    bundles: BundleStore<LocalFsObjectStore>,
    poller: ConnectorPoller,
    trigger_ingestor: TriggerIngestor,
    action_executor: ActionExecutor,
    audit: Arc<dyn AuditStore>,
    reload: ReloadHandle,
    shutdown: CancellationToken,
    tasks: Vec<tokio::task::JoinHandle<Result<()>>>,
}

impl Debug for DaemonHandle {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonHandle")
            .field("sock_path", &self.inner.sock_path)
            .field("operator_http_addr", &self.inner.operator_http_addr)
            .field("webhook_http_addr", &self.inner.webhook_http_addr)
            .field(
                "observability_http_addr",
                &self.inner.observability_http_addr,
            )
            .finish_non_exhaustive()
    }
}

impl DaemonHandle {
    /// Returns the local IPC socket path (`runtime.sock`) bound by this daemon.
    #[must_use]
    pub fn sock_path(&self) -> &Path {
        &self.inner.sock_path
    }

    /// Returns the live [`ObservabilityService`] facade attached to this daemon.
    #[must_use]
    pub fn observability(&self) -> &ObservabilityService {
        &self.inner.observability
    }

    /// Returns the [`WorkspaceCache`] attached to this daemon.
    #[must_use]
    pub fn workspaces(&self) -> &WorkspaceCache {
        &self.inner.workspaces
    }

    /// Returns the [`WorkspacePreReservationPreparer`] attached to this daemon.
    #[must_use]
    pub fn preparer(&self) -> &WorkspacePreReservationPreparer {
        &self.inner.preparer
    }

    /// Returns the burst [`SandboxScheduler`] attached to this daemon.
    #[must_use]
    pub fn scheduler(&self) -> &SandboxScheduler {
        &self.inner.scheduler
    }

    /// Returns a wired [`OrphanReaper`] tracking both scheduler and `FlowRunner` live sandboxes.
    #[must_use]
    pub fn orphan_reaper(&self) -> OrphanReaper {
        self.inner
            .scheduler
            .orphan_reaper_with_active(Arc::clone(&self.inner.flow_active_provider))
    }

    /// Returns the host-only [`ActionExecutor`] attached to this daemon.
    #[must_use]
    pub fn action_executor(&self) -> &ActionExecutor {
        &self.inner.action_executor
    }

    /// Returns the weekly SQLite egress [`AuditStore`] attached to this daemon.
    #[must_use]
    pub fn audit_store(&self) -> &Arc<dyn AuditStore> {
        &self.inner.audit
    }

    /// Runs a single conditional `ETag` poll cycle across the active manifest bundle and
    /// dispatches any newly discovered canonical Trigger Events through [`TriggerIngestor`].
    ///
    /// # Errors
    ///
    /// Returns an error if loading the active bundle or dispatching a polled event fails.
    pub async fn poll_once(&self) -> Result<usize> {
        let Some(digest) = self.inner.bundles.active_digest().await? else {
            return Ok(0);
        };
        let bundle = self.inner.bundles.load_bundle(&digest).await?;
        let mut dispatched = 0_usize;
        for res in self.inner.poller.poll_bundle(&bundle, Utc::now()).await {
            let batch = res?;
            for event in batch.events {
                let outcome = self
                    .inner
                    .trigger_ingestor
                    .dispatch_canonical_event(&bundle, &digest, event)
                    .await?;
                if matches!(outcome, ma_flow::triggers::IngestOutcome::Accepted { .. }) {
                    dispatched += 1;
                }
            }
        }
        Ok(dispatched)
    }

    /// Returns the bound Operator HTTP/TLS listener address, when enabled.
    #[must_use]
    pub fn operator_http_addr(&self) -> Option<SocketAddr> {
        self.inner.operator_http_addr
    }

    /// Returns the bound External Webhook Ingress listener address, when enabled.
    #[must_use]
    pub fn webhook_http_addr(&self) -> Option<SocketAddr> {
        self.inner.webhook_http_addr
    }

    /// Returns the bound Observability & Health listener address, when enabled.
    #[must_use]
    pub fn observability_http_addr(&self) -> Option<SocketAddr> {
        self.inner.observability_http_addr
    }

    /// Returns a clone of the live [`ReloadHandle`] for reloading TLS certificates and secrets.
    #[must_use]
    pub fn reload_handle(&self) -> ReloadHandle {
        self.inner.reload.clone()
    }

    /// Returns a clone of the cooperative shutdown token.
    #[must_use]
    pub fn shutdown_token(&self) -> CancellationToken {
        self.inner.shutdown.clone()
    }

    /// Triggers graceful shutdown: drains active Sandboxes up to `shutdown_drain_timeout`,
    /// cancels background loops and listeners, and awaits task completion.
    ///
    /// # Errors
    ///
    /// Returns an error if draining fails or any listener task panicked or exited with an error.
    pub async fn shutdown(self) -> Result<()> {
        let inner = *self.inner;
        if let Err(err) = inner.scheduler.shutdown_handle().drain().await {
            tracing::warn!(%err, "sandbox scheduler drain reported an error during shutdown");
        }
        inner.shutdown.cancel();
        for task in inner.tasks {
            task.await??;
        }
        Ok(())
    }
}

/// Builds the default local Operator API [`Router`] (UDS surface).
pub fn build_operator_router(state: AppState) -> Router {
    let reload = ReloadHandle::new(Arc::clone(&state.secrets), None);
    build_operator_uds_router(state, IdempotencyCache::new(), reload)
}

/// Initializes `<runtime_dir>`, runs startup guards, opens SQLite WAL, Object Store, and
/// Secret provider, and starts all configured listeners.
///
/// # Errors
///
/// Fails fast on WSL 2 `DrvFs` `<runtime_dir>` paths, insecure non-loopback Operator HTTP binds,
/// missing/invalid secrets or TLS files, SQLite errors, or socket bind failures.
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
/// Fails fast when `is_wsl` is `true` and `<runtime_dir>` is on a Windows `DrvFs` path, or when
/// Operator HTTP bind guards or listener startup fail.
pub async fn start_daemon_with_wsl(
    config: RuntimeConfig,
    backend: Arc<dyn SandboxBackend>,
    is_wsl: bool,
) -> Result<DaemonHandle> {
    let env_vars: BTreeMap<String, String> = std::env::vars().collect();
    start_daemon_with_env(config, backend, is_wsl, &env_vars).await
}

/// Variant of [`start_daemon`] accepting explicit `is_wsl` and `env_vars` for deterministic tests.
///
/// # Errors
///
/// Fails fast on startup guards, secret store unlocking, TLS loading, or listener bind failures.
pub async fn start_daemon_with_env(
    config: RuntimeConfig,
    backend: Arc<dyn SandboxBackend>,
    is_wsl: bool,
    env_vars: &BTreeMap<String, String>,
) -> Result<DaemonHandle> {
    start_daemon_with_connectors(
        config,
        backend,
        is_wsl,
        env_vars,
        ConnectorRegistry::with_defaults(),
    )
    .await
}

/// Variant of [`start_daemon`] accepting an explicit [`ConnectorRegistry`] (useful for overriding
/// GitHub/GitLab API base URLs against local mock HTTP servers in tests).
///
/// # Errors
///
/// Fails fast on startup guards, secret store unlocking, TLS loading, or listener bind failures.
pub async fn start_daemon_with_connectors(
    config: RuntimeConfig,
    backend: Arc<dyn SandboxBackend>,
    is_wsl: bool,
    env_vars: &BTreeMap<String, String>,
    connectors: ConnectorRegistry,
) -> Result<DaemonHandle> {
    start_daemon_with_options(
        config,
        backend,
        is_wsl,
        env_vars,
        DaemonOptions {
            connectors,
            ..DaemonOptions::default()
        },
    )
    .await
}

/// Variant of [`start_daemon`] accepting full [`DaemonOptions`] for local integration tests.
///
/// # Errors
///
/// Fails fast on startup guards, secret store unlocking, TLS loading, or listener bind failures.
#[expect(
    clippy::too_many_lines,
    reason = "initializes startup guards, recovery, background tasks, and all isolated listeners"
)]
pub async fn start_daemon_with_options(
    config: RuntimeConfig,
    backend: Arc<dyn SandboxBackend>,
    is_wsl: bool,
    env_vars: &BTreeMap<String, String>,
    options: DaemonOptions,
) -> Result<DaemonHandle> {
    validate_runtime_dir_not_drvfs(&config.runtime_dir, is_wsl)?;
    validate_operator_http_bind(&config.listeners.operator)?;
    ensure_runtime_dir_layout(&config.runtime_dir)?;

    let secret_provider = open_secret_provider(&config, env_vars)?;
    let tls_resolver = load_optional_tls_resolver(&config)?;
    let sock_path = config.operator_uds_path();
    let config_arc = Arc::new(config);
    let reload = ReloadHandle::new(Arc::clone(&secret_provider), tls_resolver.clone());
    let idempotency = IdempotencyCache::new();
    let (app_state, cron_runner, poller, sqlite_audit) = build_app_state(
        Arc::clone(&config_arc),
        secret_provider,
        backend,
        env_vars,
        options,
    )?;

    // Run startup orphan reaping and recover durable queued / interrupted invocations.
    let recovery = Box::pin(
        app_state
            .scheduler
            .recover_on_startup(RecoveryPolicy::RequeueQueuedAndInterrupted),
    )
    .await
    .context("failed running scheduler startup recovery")?;
    tracing::info!(
        reaped_orphans = recovery.reaped_orphans,
        recovered_queued = recovery.recovered_queued,
        recovered_interrupted = recovery.recovered_interrupted,
        "scheduler startup recovery completed"
    );
    sync_spawn_breaker_health(&app_state.scheduler, &app_state.observability);

    let shutdown = CancellationToken::new();
    let mut tasks = Vec::with_capacity(8);
    tasks.push(spawn_cron_task(
        app_state.bundles.clone(),
        cron_runner,
        shutdown.clone(),
    ));
    tasks.push(spawn_poller_task(
        app_state.bundles.clone(),
        poller.clone(),
        app_state.trigger_ingestor.clone(),
        shutdown.clone(),
    ));
    tasks.push(spawn_live_sampler_task(
        app_state.observability.clone(),
        app_state.flow_runner.clone(),
        app_state.scheduler.clone(),
        shutdown.clone(),
    ));
    let flow_active = app_state.flow_runner.active_sandboxes();
    let flow_active_provider: ActiveSandboxProvider = Arc::new(move || flow_active.ids());
    let reaper = app_state
        .scheduler
        .orphan_reaper_with_active(Arc::clone(&flow_active_provider));
    tasks.push(spawn_orphan_reaper_task(reaper, shutdown.clone()));
    tasks.push(spawn_telemetry_retention_task(
        sqlite_audit,
        app_state.observability.metrics_store().clone(),
        shutdown.clone(),
    ));
    let observability_handle = app_state.observability.clone();
    let workspaces_handle = app_state.workspaces.clone();
    let preparer_handle = app_state.preparer.clone();
    let scheduler_handle = app_state.scheduler.clone();
    let bundles_handle = app_state.bundles.clone();
    let trigger_ingestor_handle = app_state.trigger_ingestor.clone();
    let action_executor_handle = app_state.action_executor.clone();
    let audit_handle = Arc::clone(&app_state.audit);

    // 1. Local Operator IPC (UDS on Unix; authenticated loopback rendezvous on Windows)
    let uds_router =
        build_operator_uds_router(app_state.clone(), idempotency.clone(), reload.clone());
    tasks.push(bind_local_ipc(sock_path.clone(), uds_router, shutdown.clone()).await?);

    // 2. Opt-in Operator HTTP/TLS listener
    let operator_http_addr = if let Some(bind_addr) = &config_arc.listeners.operator.http_bind {
        let tcp = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("failed binding Operator HTTP listener on '{bind_addr}'"))?;
        let bound_addr = tcp.local_addr()?;
        let auth_state = OperatorAuthState::new(
            &config_arc.listeners.operator,
            bound_addr,
            tls_resolver.is_some(),
            Arc::clone(&app_state.secrets),
        )?;
        let http_router = build_operator_http_router(app_state.clone(), auth_state, idempotency);
        tasks.push(spawn_bound_http_listener(
            tcp,
            http_router,
            tls_resolver,
            shutdown.clone(),
        )?);
        Some(bound_addr)
    } else {
        None
    };

    // 3. Opt-in External Webhook Ingress listener (ONLY /webhooks/v1/{trigger})
    let webhook_http_addr = if let Some(bind_addr) = &config_arc.listeners.webhooks.http_bind {
        let webhook_router = build_webhook_router(app_state.clone());
        let (addr, task) =
            spawn_http_listener(bind_addr, webhook_router, None, shutdown.clone()).await?;
        tasks.push(task);
        Some(addr)
    } else {
        None
    };

    // 4. Opt-in Observability & Health listener (ONLY /healthz, /readyz, /metrics)
    let observability_http_addr =
        if let Some(bind_addr) = &config_arc.listeners.observability.http_bind {
            let obs_router = build_observability_router(app_state);
            let (addr, task) =
                spawn_http_listener(bind_addr, obs_router, None, shutdown.clone()).await?;
            tasks.push(task);
            Some(addr)
        } else {
            None
        };

    Ok(DaemonHandle {
        inner: Box::new(DaemonHandleInner {
            sock_path,
            operator_http_addr,
            webhook_http_addr,
            observability_http_addr,
            observability: observability_handle,
            workspaces: workspaces_handle,
            preparer: preparer_handle,
            scheduler: scheduler_handle,
            flow_active_provider,
            bundles: bundles_handle,
            poller,
            trigger_ingestor: trigger_ingestor_handle,
            action_executor: action_executor_handle,
            audit: audit_handle,
            reload,
            shutdown,
            tasks,
        }),
    })
}

/// Opens the configured host [`SecretProvider`] (`env_file` or `encrypted_file`).
///
/// For `encrypted_file`, a fresh master key is generated only when no key source is configured
/// and `secrets.enc` does not exist yet. A configured key that is missing or malformed is an
/// error, both here and when the provider later reloads its key.
///
/// # Errors
///
/// Returns an error when the provider type is unknown, `env_file` is missing, a configured
/// master key cannot be read, or an existing `secrets.enc` cannot be unlocked.
pub fn open_secret_provider(
    config: &RuntimeConfig,
    env_vars: &BTreeMap<String, String>,
) -> Result<Arc<dyn SecretProvider>> {
    let secrets_path = config.secrets_file_path();
    match config.secrets.provider.as_str() {
        "env_file" => {
            let provider = EnvFileSecretProvider::open(&secrets_path).with_context(|| {
                format!(
                    "failed opening env_file secrets store '{}'",
                    secrets_path.display()
                )
            })?;
            Ok(Arc::new(provider))
        }
        "encrypted_file" => {
            let master_key_file = config.secrets.master_key_file.clone();
            let env_snapshot = env_vars.clone();
            let key = match MasterKey::load_from_sources(master_key_file.as_deref(), env_vars) {
                Ok(k) => k,
                Err(err) if err.is_not_found() && !secrets_path.exists() => {
                    tracing::warn!(
                        path = %secrets_path.display(),
                        "no master key configured; generating an in-memory key for a new encrypted secrets store, which cannot be reopened after restart unless a master key is configured"
                    );
                    MasterKey::generate()
                }
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "failed unlocking encrypted secrets store '{}'",
                            secrets_path.display()
                        )
                    });
                }
            };
            let fallback_key = key.clone();
            let provider = EncryptedFileSecretProvider::open_or_create(&secrets_path, key)
                .with_context(|| {
                    format!(
                        "failed opening encrypted secrets store '{}'",
                        secrets_path.display()
                    )
                })?
                .with_key_reloader(Arc::new(move || {
                    let mut merged_env = env_snapshot.clone();
                    for (k, v) in std::env::vars() {
                        merged_env.entry(k).or_insert(v);
                    }
                    match MasterKey::load_from_sources(master_key_file.as_deref(), &merged_env) {
                        Err(err) if err.is_not_found() => Ok(fallback_key.clone()),
                        loaded => loaded,
                    }
                }));
            Ok(Arc::new(provider))
        }
        other => {
            bail!("unsupported secrets.provider '{other}'; expected 'encrypted_file' or 'env_file'")
        }
    }
}

fn load_optional_tls_resolver(
    config: &RuntimeConfig,
) -> Result<Option<Arc<ReloadableCertResolver>>> {
    match (
        &config.listeners.operator.tls_cert_file,
        &config.listeners.operator.tls_key_file,
    ) {
        (Some(cert), Some(key)) => Ok(Some(Arc::new(ReloadableCertResolver::load_from_files(
            cert, key,
        )?))),
        _ => Ok(None),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "wires all real daemon stores, OciImageCache, WorkspaceCache, SandboxScheduler, ObservabilityService, ActionExecutor, FlowRunner, and Connectors"
)]
fn build_app_state(
    config: Arc<RuntimeConfig>,
    secret_provider: Arc<dyn SecretProvider>,
    backend: Arc<dyn SandboxBackend>,
    env_vars: &BTreeMap<String, String>,
    options: DaemonOptions,
) -> Result<(AppState, CronRunner, ConnectorPoller, Arc<SqliteAuditStore>)> {
    let connector_registry = options.connectors;
    let state_store = Arc::new(
        SqliteStateStore::open(config.state_db_path())
            .context("failed opening SQLite WAL state store")?,
    );
    let sqlite_audit = Arc::new(
        SqliteAuditStore::open(config.runtime_dir.join("telemetry"))
            .context("failed opening weekly SQLite egress audit store")?,
    );
    let audit_store: Arc<dyn AuditStore> = Arc::clone(&sqlite_audit) as Arc<dyn AuditStore>;
    let obj_store = Arc::new(
        LocalFsObjectStore::new(config.object_store_local_root())
            .context("failed opening local Object Store")?,
    );
    let bundles = BundleStore::new((*obj_store).clone());
    let credential_resolver = Arc::new(CredentialResolver::new(
        config.credentials.clone(),
        Arc::clone(&secret_provider),
    ));
    let action_executor = ActionExecutor::new(
        Arc::clone(&state_store) as Arc<dyn StateStore>,
        connector_registry.clone(),
        Arc::clone(&credential_resolver),
    );
    let metrics_store = SqliteMetricsStore::open(
        config.runtime_dir.join("telemetry"),
        RollupStoreConfig::default(),
    )
    .context("failed opening time-partitioned SQLite telemetry rollup store")?;
    let probe: Arc<dyn ResourceProbe> = if let Some(custom_probe) = options.resource_probe {
        custom_probe
    } else if backend.name() == "vz" {
        Arc::new(MacosResourceProbe::new(&config.runtime_dir))
    } else {
        let mut cgroup_probe = CgroupResourceProbe::auto_detect(&config.runtime_dir);
        if config.vmm.isolation_mode.eq_ignore_ascii_case("jailer") {
            let fc_cfg = ma_vmm::firecracker::FirecrackerConfig::from_runtime_config(&config);
            if let ma_vmm::firecracker::IsolationMode::Jailer(jailer) = &fc_cfg.isolation {
                cgroup_probe = cgroup_probe.with_jailer_cgroup_parent(
                    ma_vmm::firecracker::isolation::jailer_cgroup_parent_dir(
                        &fc_cfg.firecracker_binary,
                        jailer,
                    ),
                );
            }
        }
        Arc::new(cgroup_probe)
    };
    let mut obs_builder = ObservabilityService::builder(ObservabilityDeps {
        state: Arc::clone(&state_store) as Arc<dyn StateStore>,
        objects: Arc::clone(&obj_store) as Arc<dyn ObjectStore>,
        probe: Arc::clone(&probe),
        metrics: metrics_store,
    })
    .config(ObservabilityServiceConfig {
        vmm_backend_name: backend.name().to_owned(),
        ..ObservabilityServiceConfig::default()
    });
    if let Some(otlp_endpoint) = env_vars
        .get("MICRO_AGENTS_OTLP_ENDPOINT")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let exporter = OtlpHttpExporter::new(OtlpExporterConfig {
            endpoint: otlp_endpoint.to_owned(),
            ..OtlpExporterConfig::default()
        })
        .context("failed initializing opt-in OTLP/HTTP trace exporter")?;
        obs_builder = obs_builder.otlp_exporter(exporter);
    }
    let observability = obs_builder.build();

    let mut ws_cfg = WorkspaceCacheConfig::from_runtime_config(
        config.runtime_dir.join("workspaces"),
        &config.workspaces,
    );
    ws_cfg.allow_insecure_http_git = options.allow_insecure_http_git;
    let workspaces = WorkspaceCache::with_dependencies(
        ws_cfg,
        default_block_builder(),
        Some(Arc::clone(&credential_resolver)),
    )
    .context("failed initializing host WorkspaceCache")?;

    let mut oci_cfg = OciCacheConfig::new(config.runtime_dir.join("images"));
    oci_cfg.max_concurrent_image_pulls = config.scheduler.max_concurrent_image_pulls;
    let oci_cache = match options.oci_cache.clone() {
        Some(explicit) => explicit,
        None => OciImageCache::with_builder(oci_cfg, default_block_builder())
            .context("failed initializing host OciImageCache")?,
    };
    let preparer = WorkspacePreReservationPreparer::new(oci_cache.clone(), workspaces.clone());
    let scheduler = SandboxScheduler::start(SchedulerDeps {
        runtime_dir: config.runtime_dir.clone(),
        state_db_path: config.state_db_path(),
        scheduler_config: config.scheduler.clone(),
        vmm_config: config.vmm.clone(),
        backend: Arc::clone(&backend),
        probe: Arc::clone(&probe),
        state: Arc::clone(&state_store) as Arc<dyn StateStore>,
        objects: Arc::clone(&obj_store) as Arc<dyn ObjectStore>,
        preparer: Arc::new(preparer.clone()),
        breaker_cooldown: SPAWN_BREAKER_COOLDOWN,
        dispatch_poll_interval: SCHEDULER_DISPATCH_POLL_INTERVAL,
        max_sandboxes_per_flow: None,
    })
    .context("failed starting burst SandboxScheduler")?;

    let mut flow_runner = FlowRunner::new(
        Arc::clone(&state_store) as Arc<dyn StateStore>,
        Arc::clone(&obj_store) as Arc<dyn ObjectStore>,
        Arc::clone(&backend),
        config.runtime_dir.join("sandboxes"),
    )
    .with_action_executor(action_executor.clone())
    .with_workspaces(workspaces.clone())
    .with_runtime_config(Arc::clone(&config))
    .with_secrets(Arc::clone(&secret_provider))
    .with_audit_store(Arc::clone(&audit_store))
    .with_observability(observability.clone())
    .with_proxy_network(options.proxy_dialer, options.proxy_upstream_tls)
    .with_local_path_workspaces(options.allow_local_path_workspaces);
    if options.oci_cache.is_some() || matches!(backend.name(), "firecracker" | "vz") {
        flow_runner = flow_runner.with_oci_cache(oci_cache.clone());
    }
    if let Some((base, max)) = options.retry_backoff {
        flow_runner = flow_runner.with_retry_backoff(base, max);
    }

    let trigger_ingestor = TriggerIngestor::new(
        Arc::clone(&state_store) as Arc<dyn StateStore>,
        flow_runner.clone(),
        Arc::clone(&credential_resolver),
        TriggerIngestorConfig {
            max_queue_depth: config.scheduler.max_queue_depth,
            ..TriggerIngestorConfig::default()
        },
    )
    .with_connectors(connector_registry.clone())
    .with_observability(observability.clone());
    let cron_runner = CronRunner::new(
        Arc::clone(&state_store) as Arc<dyn StateStore>,
        trigger_ingestor.clone(),
    );
    let poller = ConnectorPoller::new(
        Arc::clone(&state_store) as Arc<dyn StateStore>,
        connector_registry.clone(),
        credential_resolver,
    );
    let app_state = AppState {
        config,
        state: state_store,
        audit: audit_store,
        objects: obj_store,
        bundles,
        secrets: secret_provider,
        backend,
        flow_runner,
        trigger_ingestor,
        action_executor,
        connector_registry,
        observability,
        oci_cache,
        workspaces,
        preparer,
        scheduler,
        started_at: Utc::now(),
        active_bundle: ActiveBundleCache::new(),
        allow_local_path_workspaces: options.allow_local_path_workspaces,
    };
    Ok((app_state, cron_runner, poller, sqlite_audit))
}

fn spawn_poller_task(
    bundles: BundleStore<LocalFsObjectStore>,
    poller: ConnectorPoller,
    ingestor: TriggerIngestor,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<Result<()>> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(CONNECTOR_POLL_INTERVAL);
        // Skip the immediate first tick on startup unless polling triggers are active.
        interval.tick().await;
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = interval.tick() => {
                    if let Ok(Some(digest)) = bundles.active_digest().await
                        && let Ok(bundle) = bundles.load_bundle(&digest).await
                    {
                        for res in poller.poll_bundle(&bundle, Utc::now()).await {
                            match res {
                                Ok(batch) => {
                                    for event in batch.events {
                                        if let Err(err) = ingestor
                                            .dispatch_canonical_event(&bundle, &digest, event)
                                            .await
                                        {
                                            tracing::warn!(%err, trigger = %batch.trigger_name, "failed dispatching polled trigger event");
                                        }
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(%err, "connector poll tick failed");
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    })
}

fn sync_spawn_breaker_health(scheduler: &SandboxScheduler, observability: &ObservabilityService) {
    let snap = scheduler.snapshot();
    let open = snap.spawn_breaker_state == BreakerState::Open;
    observability
        .set_spawn_breaker_open(open, Some(format!("state={:?}", snap.spawn_breaker_state)));
}

fn spawn_live_sampler_task(
    observability: ObservabilityService,
    flow_runner: FlowRunner,
    scheduler: SandboxScheduler,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<Result<()>> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(LIVE_SAMPLE_INTERVAL);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = interval.tick() => {
                    let (active, proxy_totals) = flow_runner.live_telemetry_snapshot();
                    let _ = observability.sample_live_once(&active, proxy_totals);
                    sync_spawn_breaker_health(&scheduler, &observability);
                }
            }
        }
        Ok(())
    })
}

fn spawn_orphan_reaper_task(
    reaper: OrphanReaper,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<Result<()>> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(ORPHAN_REAP_INTERVAL);
        // Startup sweep already ran inside `recover_on_startup`; wait one period for the next sweep.
        interval.tick().await;
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = interval.tick() => {
                    if let Err(err) = reaper.reap_once().await {
                        tracing::warn!(%err, "periodic orphan reaper sweep failed");
                    }
                }
            }
        }
        Ok(())
    })
}

fn spawn_telemetry_retention_task(
    audit_store: Arc<SqliteAuditStore>,
    metrics_store: SqliteMetricsStore,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<Result<()>> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(TELEMETRY_RETENTION_INTERVAL);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = interval.tick() => {
                    let now = Utc::now();
                    if let Err(err) = audit_store
                        .expire_shards_before(now, DEFAULT_AUDIT_TTL_DAYS)
                        .await
                    {
                        tracing::warn!(%err, "audit shard retention sweep failed");
                    }
                    if let Err(err) = metrics_store
                        .expire_1m_shards_before(now, DEFAULT_1M_TTL_DAYS)
                        .await
                    {
                        tracing::warn!(%err, "1m telemetry rollup shard retention sweep failed");
                    }
                    if let Err(err) = metrics_store
                        .expire_1h_rollups_before(now, DEFAULT_1H_TTL_DAYS)
                        .await
                    {
                        tracing::warn!(%err, "1h telemetry rollup retention sweep failed");
                    }
                }
            }
        }
        Ok(())
    })
}

fn spawn_cron_task(
    bundles: BundleStore<LocalFsObjectStore>,
    cron_runner: CronRunner,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<Result<()>> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(CRON_TICK_INTERVAL);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = interval.tick() => {
                    if let Ok(Some(digest)) = bundles.active_digest().await
                        && let Ok(bundle) = bundles.load_bundle(&digest).await
                        && let Err(err) = cron_runner.tick_once(&bundle, &digest, Utc::now()).await
                    {
                        tracing::warn!(%err, "cron trigger evaluation tick failed");
                    }
                }
            }
        }
        Ok(())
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
