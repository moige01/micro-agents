//! Local Operator API daemon router assembly, three-listener isolation, and lifecycle management.

pub mod actions;
pub mod alerts;
pub mod audit;
pub mod auth;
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
use ma_obs::ring_buffer::ProxyCountersSnapshot;
use ma_obs::rollups::{RollupStoreConfig, SqliteMetricsStore};
use ma_obs::service::{ObservabilityService, ObservabilityServiceConfig};
use ma_proxy::audit::SqliteAuditStore;
use ma_proxy::ssrf::Dialer;
use ma_secrets::{
    CredentialResolver, EncryptedFileSecretProvider, EnvFileSecretProvider, MasterKey,
};
use ma_store::{BundleStore, LocalFsObjectStore, SqliteStateStore};
use ma_vmm::firecracker::CgroupResourceProbe;
use ma_vmm::vz::MacosResourceProbe;
use ma_workspace::block_builder::default_block_builder;
use ma_workspace::workspace::{WorkspaceCache, WorkspaceCacheConfig};
use rustls::ClientConfig;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::ipc::bind_local_ipc;
use crate::server::auth::{IdempotencyCache, OperatorAuthState};
use crate::server::listeners::{
    ReloadHandle, ReloadableCertResolver, build_observability_router, build_operator_http_router,
    build_operator_uds_router, build_webhook_router, spawn_bound_http_listener,
    spawn_http_listener, validate_operator_http_bind,
};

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
    /// Host-staged Workspace cache (git mirrors, RO snapshots, and ephemeral `local_path` snapshots).
    pub workspaces: WorkspaceCache,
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
}

impl Default for DaemonOptions {
    fn default() -> Self {
        Self {
            connectors: ConnectorRegistry::with_defaults(),
            proxy_dialer: None,
            proxy_upstream_tls: None,
            allow_insecure_http_git: false,
            retry_backoff: None,
        }
    }
}

impl Debug for DaemonOptions {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonOptions")
            .field("connectors", &self.connectors)
            .field("has_proxy_dialer", &self.proxy_dialer.is_some())
            .field("allow_insecure_http_git", &self.allow_insecure_http_git)
            .finish_non_exhaustive()
    }
}

/// Handle to a running Micro Agents daemon instance and its isolated listeners.
pub struct DaemonHandle {
    sock_path: PathBuf,
    operator_http_addr: Option<SocketAddr>,
    webhook_http_addr: Option<SocketAddr>,
    observability_http_addr: Option<SocketAddr>,
    observability: ObservabilityService,
    workspaces: WorkspaceCache,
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
            .field("sock_path", &self.sock_path)
            .field("operator_http_addr", &self.operator_http_addr)
            .field("webhook_http_addr", &self.webhook_http_addr)
            .field("observability_http_addr", &self.observability_http_addr)
            .finish_non_exhaustive()
    }
}

impl DaemonHandle {
    /// Returns the local IPC socket path (`runtime.sock`) bound by this daemon.
    #[must_use]
    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    /// Returns the live [`ObservabilityService`] facade attached to this daemon.
    #[must_use]
    pub fn observability(&self) -> &ObservabilityService {
        &self.observability
    }

    /// Returns the [`WorkspaceCache`] attached to this daemon.
    #[must_use]
    pub fn workspaces(&self) -> &WorkspaceCache {
        &self.workspaces
    }

    /// Returns the host-only [`ActionExecutor`] attached to this daemon.
    #[must_use]
    pub fn action_executor(&self) -> &ActionExecutor {
        &self.action_executor
    }

    /// Returns the weekly SQLite egress [`AuditStore`] attached to this daemon.
    #[must_use]
    pub fn audit_store(&self) -> &Arc<dyn AuditStore> {
        &self.audit
    }

    /// Runs a single conditional `ETag` poll cycle across the active manifest bundle and
    /// dispatches any newly discovered canonical Trigger Events through [`TriggerIngestor`].
    ///
    /// # Errors
    ///
    /// Returns an error if loading the active bundle or dispatching a polled event fails.
    pub async fn poll_once(&self) -> Result<usize> {
        let Some(digest) = self.bundles.active_digest().await? else {
            return Ok(0);
        };
        let bundle = self.bundles.load_bundle(&digest).await?;
        let mut dispatched = 0_usize;
        for res in self.poller.poll_bundle(&bundle, Utc::now()).await {
            let batch = res?;
            for event in batch.events {
                let outcome = self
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
        self.operator_http_addr
    }

    /// Returns the bound External Webhook Ingress listener address, when enabled.
    #[must_use]
    pub fn webhook_http_addr(&self) -> Option<SocketAddr> {
        self.webhook_http_addr
    }

    /// Returns the bound Observability & Health listener address, when enabled.
    #[must_use]
    pub fn observability_http_addr(&self) -> Option<SocketAddr> {
        self.observability_http_addr
    }

    /// Returns a clone of the live [`ReloadHandle`] for reloading TLS certificates and secrets.
    #[must_use]
    pub fn reload_handle(&self) -> ReloadHandle {
        self.reload.clone()
    }

    /// Returns a clone of the cooperative shutdown token.
    #[must_use]
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// Triggers graceful shutdown across all listeners and awaits task completion.
    ///
    /// # Errors
    ///
    /// Returns an error if any listener task panicked or exited with an error.
    pub async fn shutdown(self) -> Result<()> {
        self.shutdown.cancel();
        for task in self.tasks {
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
    let (app_state, cron_runner, poller) =
        build_app_state(Arc::clone(&config_arc), secret_provider, backend, options)?;

    let shutdown = CancellationToken::new();
    let mut tasks = Vec::with_capacity(6);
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
        shutdown.clone(),
    ));
    let observability_handle = app_state.observability.clone();
    let workspaces_handle = app_state.workspaces.clone();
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
        sock_path,
        operator_http_addr,
        webhook_http_addr,
        observability_http_addr,
        observability: observability_handle,
        workspaces: workspaces_handle,
        bundles: bundles_handle,
        poller,
        trigger_ingestor: trigger_ingestor_handle,
        action_executor: action_executor_handle,
        audit: audit_handle,
        reload,
        shutdown,
        tasks,
    })
}

/// Opens the configured host [`SecretProvider`] (`env_file` or `encrypted_file`).
///
/// # Errors
///
/// Returns an error when the provider type is unknown, `env_file` is missing, or an existing
/// `secrets.enc` file cannot be unlocked with the configured master key.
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
                Err(_) if !secrets_path.exists() => MasterKey::generate(),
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
                        Ok(loaded) => Ok(loaded),
                        Err(_) => Ok(fallback_key.clone()),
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
    reason = "wires all real daemon stores, WorkspaceCache, ObservabilityService, ActionExecutor, FlowRunner, and Connectors"
)]
fn build_app_state(
    config: Arc<RuntimeConfig>,
    secret_provider: Arc<dyn SecretProvider>,
    backend: Arc<dyn SandboxBackend>,
    options: DaemonOptions,
) -> Result<(AppState, CronRunner, ConnectorPoller)> {
    let connector_registry = options.connectors;
    let state_store = Arc::new(
        SqliteStateStore::open(config.state_db_path())
            .context("failed opening SQLite WAL state store")?,
    );
    let audit_store: Arc<dyn AuditStore> = Arc::new(
        SqliteAuditStore::open(config.runtime_dir.join("telemetry"))
            .context("failed opening weekly SQLite egress audit store")?,
    );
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
    let probe: Arc<dyn ResourceProbe> = if backend.name() == "vz" {
        Arc::new(MacosResourceProbe::new(&config.runtime_dir))
    } else {
        Arc::new(CgroupResourceProbe::auto_detect(&config.runtime_dir))
    };
    let observability = ObservabilityService::new(
        Arc::clone(&state_store) as Arc<dyn StateStore>,
        Arc::clone(&obj_store) as Arc<dyn ObjectStore>,
        probe,
        metrics_store,
        ObservabilityServiceConfig {
            vmm_backend_name: backend.name().to_owned(),
            ..ObservabilityServiceConfig::default()
        },
    );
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
    .with_proxy_network(options.proxy_dialer, options.proxy_upstream_tls);
    if let Some((base, max)) = options.retry_backoff {
        flow_runner = flow_runner.with_retry_backoff(base, max);
    }

    let trigger_ingestor = TriggerIngestor::new(
        Arc::clone(&state_store) as Arc<dyn StateStore>,
        flow_runner.clone(),
        Arc::clone(&credential_resolver),
        TriggerIngestorConfig::default(),
    )
    .with_connectors(connector_registry.clone());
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
        workspaces,
        started_at: Utc::now(),
    };
    Ok((app_state, cron_runner, poller))
}

fn spawn_poller_task(
    bundles: BundleStore<LocalFsObjectStore>,
    poller: ConnectorPoller,
    ingestor: TriggerIngestor,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<Result<()>> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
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

fn spawn_live_sampler_task(
    observability: ObservabilityService,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<Result<()>> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = interval.tick() => {
                    let _ = observability.sample_live_once(&[], ProxyCountersSnapshot::default());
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
        let mut interval = tokio::time::interval(Duration::from_secs(15));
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
