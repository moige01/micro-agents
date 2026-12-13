//! Multi-step acyclic DAG Flow execution, concurrency control, retries, and cancellation cascade.

use std::backtrace::Backtrace;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use dashmap::DashMap;
use ma_connectors::{ActionDispatchOutcome, ActionDispatchSpec, ActionExecutor};
use ma_consult::executor::{
    CalleeEgressRuntime, CalleeExecutor, SandboxCalleeExecutor, SandboxCalleeExecutorConfig,
};
use ma_consult::mcp_config::build_mcp_runtime_config;
use ma_consult::policy::EffectiveConsultationPolicy;
use ma_consult::router::{CallerContext, ConsultationRouter};
use ma_core::config::{RuntimeConfig, VmmConfig};
use ma_core::domain::{
    ActionRecord, ActionStatus, ArtifactRecord, FailureClass, FailureCode, FlowRunRecord,
    FlowRunStatus, InvocationRecord, InvocationStatus, ListFilter, PhaseTimings, TriggerEvent,
};
use ma_core::ids::{ActionId, BundleDigest, FlowRunId, InvocationId, SandboxId};
use ma_core::manifest::{
    ActionApproval, BackoffKind, ConcurrencyConflict, FlowManifest, FlowStep, ManifestBundle,
    RetryPolicy, StepKind, WorkspaceSource, WorkspaceSpec,
};
use ma_core::traits::{
    AuditStore, MetricSample, ObjectStore, ObjectStoreError, SandboxBackend, SecretProvider,
    StateStore, StoreError, VmmError,
};
use ma_obs::llm_usage::PriceTable;
use ma_obs::otlp::{OtlpSpan, SpanId, SpanKind, SpanStatusCode, TraceId};
use ma_obs::ring_buffer::{ActiveSandboxMeta, ProxyCountersSnapshot};
use ma_obs::service::ObservabilityService;
use ma_proto::{WorkspaceMode, validate_relative_wire_path};
use ma_proxy::policy::build_invocation_egress_plan;
use ma_proxy::proxy::{CredentialProxy, CredentialProxyConfig};
use ma_proxy::ssrf::{Dialer, ProductionSsrfDialer};
use ma_workspace::oci::OciImageCache;
use ma_workspace::workspace::{
    GitWorkspaceRequest, LocalWorkspaceRequest, SubmodulePolicy, WorkspaceCache, WorkspaceLease,
    WorkspacePrepRequest,
};
use parking_lot::Mutex;
use rustls::ClientConfig;
use serde_json::{Map as JsonMap, Value, json};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::cel::{CelContext, eval_bool, eval_json, eval_string};
use crate::sandbox::{
    ActiveSandboxHandle, CompletedProxyTotals, InvocationFailure, MAX_DEADLINE_OFFSET,
    MAX_STAGED_INPUT_FILES, MAX_STAGED_INPUT_TOTAL_BYTES, MAX_STAGED_SINGLE_INPUT_BYTES,
    SandboxRunContext, SandboxTimeouts, persist_diagnostic_bundle, render_prompt,
    run_sandbox_invocation, scrub_text_and_secrets, validate_json_against_schema,
};

const DEFAULT_RETRY_BACKOFF_BASE: Duration = Duration::from_secs(1);
const DEFAULT_RETRY_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Page size for Flow Run listings walked by the runner and trigger ingress.
///
/// Matches the State Store's upper clamp for [`ListFilter::limit`], so each round trip
/// returns as many rows as the store allows.
pub(crate) const STORE_PAGE_SIZE: usize = 200;

/// Error returned when starting or orchestrating a Flow Run fails before completion.
#[derive(Debug)]
pub struct FlowError {
    kind: Box<ErrorKind>,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    NotFound(String),
    InvalidInput(String),
    Conflict(String),
    Store(StoreError),
    ObjectStore(ObjectStoreError),
    Vmm(VmmError),
    Runtime(String),
}

impl FlowError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind: Box::new(kind),
            backtrace: Backtrace::capture(),
        }
    }

    /// Returns `true` when the requested Flow, Flow Run, or Micro Agent does not exist.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(*self.kind, ErrorKind::NotFound(_))
    }

    /// Returns `true` when caller input violated the target Micro Agent's `input_schema`.
    #[must_use]
    pub fn is_invalid_input(&self) -> bool {
        matches!(*self.kind, ErrorKind::InvalidInput(_))
    }

    /// Returns `true` when an operation conflicted with current Flow Run state.
    #[must_use]
    pub fn is_conflict(&self) -> bool {
        matches!(*self.kind, ErrorKind::Conflict(_))
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for FlowError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &*self.kind {
            ErrorKind::NotFound(msg) => write!(f, "not found: {msg}"),
            ErrorKind::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            ErrorKind::Conflict(msg) => write!(f, "conflict: {msg}"),
            ErrorKind::Store(err) => write!(f, "state store error: {err}"),
            ErrorKind::ObjectStore(err) => write!(f, "object store error: {err}"),
            ErrorKind::Vmm(err) => write!(f, "sandbox backend error: {err}"),
            ErrorKind::Runtime(msg) => write!(f, "flow runtime error: {msg}"),
        }
    }
}

impl Error for FlowError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.kind {
            ErrorKind::Store(err) => Some(err),
            ErrorKind::ObjectStore(err) => Some(err),
            ErrorKind::Vmm(err) => Some(err),
            _ => None,
        }
    }
}

impl From<StoreError> for FlowError {
    fn from(err: StoreError) -> Self {
        Self::new(ErrorKind::Store(err))
    }
}

/// Treats a status write rejected because the Flow Run is already terminal as a no-op.
pub(crate) fn allow_terminal_conflict(res: Result<(), StoreError>) -> Result<(), StoreError> {
    match res {
        Err(err) if err.is_conflict() => {
            tracing::debug!(%err, "flow run already terminal; keeping persisted status");
            Ok(())
        }
        other => other,
    }
}

impl From<ObjectStoreError> for FlowError {
    fn from(err: ObjectStoreError) -> Self {
        Self::new(ErrorKind::ObjectStore(err))
    }
}

impl From<VmmError> for FlowError {
    fn from(err: VmmError) -> Self {
        Self::new(ErrorKind::Vmm(err))
    }
}

/// Completed or paused Flow Run snapshot returned by [`FlowRunner`].
#[derive(Debug, Clone)]
pub struct FlowRunResult {
    /// Final persisted Flow Run record.
    pub flow_run: FlowRunRecord,
    /// All persisted Invocations created during the run (including retried attempts).
    pub invocations: Vec<InvocationRecord>,
    /// All persisted Artifacts harvested or materialized during the run.
    pub artifacts: Vec<ArtifactRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CancelReason {
    Superseded,
    UserCancelled,
}

impl CancelReason {
    const fn failure_code(self) -> FailureCode {
        match self {
            Self::Superseded => FailureCode::Superseded,
            Self::UserCancelled => FailureCode::UserCancelled,
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::Superseded => "superseded by newer event in concurrency group",
            Self::UserCancelled => "cancelled by operator",
        }
    }
}

struct ActiveRunEntry {
    flow_name: String,
    concurrency_key: Option<String>,
    cancel_token: CancellationToken,
    cancel_reason: Arc<Mutex<Option<CancelReason>>>,
}

/// Removes a Flow Run from the active-run registry when dropped, including on panic.
struct RunRegistration {
    coordinator: Arc<ConcurrencyCoordinator>,
    run_id: FlowRunId,
}

impl Drop for RunRegistration {
    fn drop(&mut self) {
        self.coordinator.unregister_run(&self.run_id);
    }
}

#[derive(Default)]
struct ConcurrencyCoordinator {
    active_runs: DashMap<FlowRunId, ActiveRunEntry>,
    group_locks: DashMap<String, Arc<AsyncMutex<()>>>,
}

impl ConcurrencyCoordinator {
    fn register_run(
        &self,
        run_id: &FlowRunId,
        flow_name: String,
        concurrency_key: Option<String>,
    ) -> (CancellationToken, Arc<Mutex<Option<CancelReason>>>) {
        let token = CancellationToken::new();
        let reason = Arc::new(Mutex::new(None));
        self.active_runs.insert(
            run_id.clone(),
            ActiveRunEntry {
                flow_name,
                concurrency_key,
                cancel_token: token.clone(),
                cancel_reason: Arc::clone(&reason),
            },
        );
        (token, reason)
    }

    fn unregister_run(&self, run_id: &FlowRunId) {
        self.active_runs.remove(run_id);
    }

    fn cancel_run(&self, run_id: &FlowRunId, reason: CancelReason) -> bool {
        if let Some(entry) = self.active_runs.get(run_id) {
            let mut guard = entry.cancel_reason.lock();
            if guard.is_none() {
                *guard = Some(reason);
            }
            drop(guard);
            entry.cancel_token.cancel();
            true
        } else {
            false
        }
    }

    fn cancel_group(
        &self,
        flow_name: Option<&str>,
        concurrency_key: &str,
        exclude: &[FlowRunId],
    ) -> Vec<FlowRunId> {
        let mut cancelled = Vec::new();
        for entry in &self.active_runs {
            if exclude.contains(entry.key()) {
                continue;
            }
            if let Some(expected_flow) = flow_name
                && entry.flow_name != expected_flow
            {
                continue;
            }
            if entry.concurrency_key.as_deref() == Some(concurrency_key) {
                let mut guard = entry.cancel_reason.lock();
                if guard.is_none() {
                    *guard = Some(CancelReason::Superseded);
                }
                drop(guard);
                entry.cancel_token.cancel();
                cancelled.push(entry.key().clone());
            }
        }
        cancelled
    }

    /// Returns the queue lock for `lock_key` and a lease that prunes its entry once unused.
    ///
    /// Drop the lock (and any guard taken from it) before the lease, so the lease sees whether
    /// another run still holds or waits on the lock.
    fn group_lock(self: &Arc<Self>, lock_key: &str) -> (GroupLockLease, Arc<AsyncMutex<()>>) {
        let lock = Arc::clone(
            self.group_locks
                .entry(lock_key.to_owned())
                .or_insert_with(|| Arc::new(AsyncMutex::new(())))
                .value(),
        );
        let lease = GroupLockLease {
            coordinator: Arc::clone(self),
            lock_key: lock_key.to_owned(),
        };
        (lease, lock)
    }

    /// Removes the lock for `lock_key` when the map holds the only reference to it.
    ///
    /// `group_lock` clones under the same shard lock `remove_if` takes, so a count of one
    /// means no run holds, awaits, or is about to receive this lock.
    fn prune_group_lock(&self, lock_key: &str) {
        self.group_locks
            .remove_if(lock_key, |_, lock| Arc::strong_count(lock) == 1);
    }
}

/// Prunes a concurrency group's queue lock entry when the last run using it lets go.
struct GroupLockLease {
    coordinator: Arc<ConcurrencyCoordinator>,
    lock_key: String,
}

impl Drop for GroupLockLease {
    fn drop(&mut self) {
        self.coordinator.prune_group_lock(&self.lock_key);
    }
}

/// Read-only, cloneable view of the Sandboxes a [`FlowRunner`] is currently executing.
#[derive(Clone)]
pub struct ActiveSandboxes(Arc<DashMap<SandboxId, ActiveSandboxHandle>>);

impl ActiveSandboxes {
    /// Returns the identifiers of every currently executing Sandbox.
    #[must_use]
    pub fn ids(&self) -> BTreeSet<SandboxId> {
        self.0.iter().map(|entry| entry.key().clone()).collect()
    }

    /// Returns whether `sandbox_id` is currently executing.
    #[must_use]
    pub fn contains(&self, sandbox_id: &SandboxId) -> bool {
        self.0.contains_key(sandbox_id)
    }

    /// Returns the number of currently executing Sandboxes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether no Sandbox is currently executing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Debug for ActiveSandboxes {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveSandboxes")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Awaits a detached Flow Run task, turning a panicked or aborted task into a [`FlowError`].
async fn join_run_task(
    task: tokio::task::JoinHandle<Result<FlowRunResult, FlowError>>,
) -> Result<FlowRunResult, FlowError> {
    task.await.map_err(|err| {
        FlowError::new(ErrorKind::Runtime(format!(
            "flow run task terminated abnormally: {err}"
        )))
    })?
}

/// Drives single-step and multi-step DAG Flow Runs against a [`StateStore`], [`ObjectStore`],
/// and [`SandboxBackend`].
#[derive(Clone)]
pub struct FlowRunner {
    state: Arc<dyn StateStore>,
    objects: Arc<dyn ObjectStore>,
    backend: Arc<dyn SandboxBackend>,
    sandboxes_dir: PathBuf,
    coordinator: Arc<ConcurrencyCoordinator>,
    active_sandboxes: Arc<DashMap<SandboxId, ActiveSandboxHandle>>,
    completed_proxy_totals: Arc<CompletedProxyTotals>,
    action_executor: Option<ActionExecutor>,
    workspaces: Option<WorkspaceCache>,
    oci_cache: Option<OciImageCache>,
    runtime_config: Option<Arc<RuntimeConfig>>,
    secrets: Option<Arc<dyn SecretProvider>>,
    audit_store: Option<Arc<dyn AuditStore>>,
    observability: Option<ObservabilityService>,
    price_table: Option<Arc<PriceTable>>,
    proxy_dialer: Option<Arc<dyn Dialer>>,
    proxy_upstream_tls: Option<Arc<ClientConfig>>,
    retry_backoff_base: Duration,
    retry_backoff_max: Duration,
    allow_local_path_workspaces: bool,
}

impl Debug for FlowRunner {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlowRunner")
            .field("backend", &self.backend.name())
            .field("sandboxes_dir", &self.sandboxes_dir)
            .field("active_sandboxes", &self.active_sandboxes.len())
            .field("has_action_executor", &self.action_executor.is_some())
            .field("has_workspaces", &self.workspaces.is_some())
            .field("has_oci_cache", &self.oci_cache.is_some())
            .field("has_observability", &self.observability.is_some())
            .field("retry_backoff_base", &self.retry_backoff_base)
            .field("retry_backoff_max", &self.retry_backoff_max)
            .field(
                "allow_local_path_workspaces",
                &self.allow_local_path_workspaces,
            )
            .finish_non_exhaustive()
    }
}

impl FlowRunner {
    /// Creates a new [`FlowRunner`] coordinating state, object storage, and sandbox execution.
    #[must_use]
    pub fn new(
        state: Arc<dyn StateStore>,
        objects: Arc<dyn ObjectStore>,
        backend: Arc<dyn SandboxBackend>,
        sandboxes_dir: PathBuf,
    ) -> Self {
        Self {
            state,
            objects,
            backend,
            sandboxes_dir,
            coordinator: Arc::new(ConcurrencyCoordinator::default()),
            active_sandboxes: Arc::new(DashMap::new()),
            completed_proxy_totals: Arc::new(CompletedProxyTotals::default()),
            action_executor: None,
            workspaces: None,
            oci_cache: None,
            runtime_config: None,
            secrets: None,
            audit_store: None,
            observability: None,
            price_table: None,
            proxy_dialer: None,
            proxy_upstream_tls: None,
            retry_backoff_base: DEFAULT_RETRY_BACKOFF_BASE,
            retry_backoff_max: DEFAULT_RETRY_BACKOFF_MAX,
            allow_local_path_workspaces: false,
        }
    }

    /// Attaches a host-only [`ActionExecutor`] for executing `kind: action` steps.
    #[must_use]
    pub fn with_action_executor(mut self, executor: ActionExecutor) -> Self {
        self.action_executor = Some(executor);
        self
    }

    /// Attaches a host [`WorkspaceCache`] for single-flight git and `local_path` Workspace staging.
    #[must_use]
    pub fn with_workspaces(mut self, workspaces: WorkspaceCache) -> Self {
        self.workspaces = Some(workspaces);
        self
    }

    /// Permits `source: local_path` Workspaces, which snapshot a host directory into the Sandbox.
    ///
    /// Off by default: a Flow Run whose step declares a `local_path` Workspace then fails with
    /// `workspace_prep_failed` before anything is staged. Only `micro-agents dev` enables it.
    #[must_use]
    pub fn with_local_path_workspaces(mut self, allow: bool) -> Self {
        self.allow_local_path_workspaces = allow;
        self
    }

    /// Attaches a single-flight [`OciImageCache`] for pre-reservation OCI rootfs preparation.
    #[must_use]
    pub fn with_oci_cache(mut self, oci_cache: OciImageCache) -> Self {
        self.oci_cache = Some(oci_cache);
        self
    }

    /// Attaches host operational configuration (`[credentials.*]` and `[egress.ceiling]`).
    #[must_use]
    pub fn with_runtime_config(mut self, config: Arc<RuntimeConfig>) -> Self {
        self.runtime_config = Some(config);
        self
    }

    /// Attaches a host [`SecretProvider`] for Credential Proxy Sentinel Token substitution.
    #[must_use]
    pub fn with_secrets(mut self, secrets: Arc<dyn SecretProvider>) -> Self {
        self.secrets = Some(secrets);
        self
    }

    /// Attaches the weekly-sharded SQLite [`AuditStore`] for Port `5002` egress audit records.
    #[must_use]
    pub fn with_audit_store(mut self, audit_store: Arc<dyn AuditStore>) -> Self {
        self.audit_store = Some(audit_store);
        self
    }

    /// Attaches an [`ObservabilityService`] for live Port `5004` logs, rollups, and Prometheus metrics.
    #[must_use]
    pub fn with_observability(mut self, observability: ObservabilityService) -> Self {
        self.observability = Some(observability);
        self
    }

    /// Attaches an optional LLM [`PriceTable`] for per-Invocation estimated USD cost calculation.
    #[must_use]
    pub fn with_price_table(mut self, price_table: PriceTable) -> Self {
        self.price_table = Some(Arc::new(price_table));
        self
    }

    /// Returns a cheaply cloneable, read-only view of the currently executing Sandboxes.
    ///
    /// The view tracks the live registry: Sandboxes registered after this call are visible.
    #[must_use]
    pub fn active_sandboxes(&self) -> ActiveSandboxes {
        ActiveSandboxes(Arc::clone(&self.active_sandboxes))
    }

    /// Captures active Sandbox metadata and aggregated host-wide Credential Proxy counters for
    /// Tier 1 in-memory live fleet sampling (`ObservabilityService::sample_live_once`).
    #[must_use]
    pub fn live_telemetry_snapshot(&self) -> (Vec<ActiveSandboxMeta>, ProxyCountersSnapshot) {
        let mut totals = self.completed_proxy_totals.snapshot();
        let mut active = Vec::with_capacity(self.active_sandboxes.len());
        for entry in self.active_sandboxes.iter() {
            let h = entry.value();
            let proxy_snap = h
                .proxy
                .as_ref()
                .map_or_else(ProxyCountersSnapshot::default, |p| {
                    let c = p.counters_snapshot();
                    ProxyCountersSnapshot {
                        active_connections: c.active_connections,
                        requests_allowed: c.requests_allowed,
                        requests_denied: c.requests_denied,
                        bytes_sent: c.bytes_sent,
                        bytes_received: c.bytes_received,
                    }
                });
            totals.active_connections = totals
                .active_connections
                .saturating_add(proxy_snap.active_connections);
            totals.requests_allowed = totals
                .requests_allowed
                .saturating_add(proxy_snap.requests_allowed);
            totals.requests_denied = totals
                .requests_denied
                .saturating_add(proxy_snap.requests_denied);
            totals.bytes_sent = totals.bytes_sent.saturating_add(proxy_snap.bytes_sent);
            totals.bytes_received = totals
                .bytes_received
                .saturating_add(proxy_snap.bytes_received);

            active.push(ActiveSandboxMeta {
                sandbox_id: h.sandbox_id.clone(),
                invocation_id: h.invocation_id.clone(),
                agent_name: h.agent_name.clone(),
                flow_name: h.flow_name.clone(),
                pid: h.pid,
                proxy: proxy_snap,
            });
        }
        (active, totals)
    }

    /// Overrides the Credential Proxy outbound TCP [`Dialer`] and optional upstream TLS config
    /// (defaults to [`ProductionSsrfDialer`] and `webpki-roots` in production).
    #[must_use]
    pub fn with_proxy_network(
        mut self,
        dialer: Option<Arc<dyn Dialer>>,
        upstream_tls: Option<Arc<ClientConfig>>,
    ) -> Self {
        self.proxy_dialer = dialer;
        self.proxy_upstream_tls = upstream_tls;
        self
    }

    /// Configures retry backoff base and ceiling delays (useful for fast deterministic tests).
    #[must_use]
    pub const fn with_retry_backoff(mut self, base: Duration, max: Duration) -> Self {
        self.retry_backoff_base = base;
        self.retry_backoff_max = max;
        self
    }

    fn build_consultation_router(&self) -> ConsultationRouter {
        let mut cfg = SandboxCalleeExecutorConfig::new(self.sandboxes_dir.clone());
        if let Some(ref rt) = self.runtime_config {
            cfg.max_infra_retries = rt.scheduler.max_infra_retries;
            cfg.boot_timeout = rt.vmm.boot_timeout;
            cfg.teardown_grace = rt.vmm.teardown_grace;
        }
        let mut executor = SandboxCalleeExecutor::new(
            Arc::clone(&self.backend),
            Arc::clone(&self.state),
            Arc::clone(&self.objects),
            cfg,
        );
        if let (Some(rt), Some(secrets), Some(audit)) = (
            self.runtime_config.as_ref(),
            self.secrets.as_ref(),
            self.audit_store.as_ref(),
        ) {
            executor = executor.with_egress_runtime(CalleeEgressRuntime {
                runtime_config: Arc::clone(rt),
                secrets: Arc::clone(secrets),
                audit_store: Arc::clone(audit),
                dialer: self.proxy_dialer.clone(),
                upstream_tls_config: self.proxy_upstream_tls.clone(),
            });
        }
        if let Some(ref obs) = self.observability {
            executor = executor.with_observability(obs.clone());
        }
        let executor = Arc::new(executor);
        let router = ConsultationRouter::new(
            Arc::clone(&self.state),
            Arc::clone(&self.objects),
            Arc::clone(&executor) as Arc<dyn CalleeExecutor>,
        );
        executor.attach_router(&router);
        router
    }

    /// Executes a single-step Flow pinned to `bundle_digest` end to end.
    ///
    /// Delegates to [`Self::execute_flow`] for full DAG compatibility.
    ///
    /// # Errors
    ///
    /// Returns [`FlowError`] if the Flow/Agent is not found, `input` violates `input_schema`,
    /// or underlying state/object storage fails.
    pub async fn execute_single_step_flow(
        &self,
        bundle: &ManifestBundle,
        bundle_digest: BundleDigest,
        flow_name: &str,
        input: Value,
    ) -> Result<FlowRunResult, FlowError> {
        self.execute_flow(bundle, bundle_digest, flow_name, input, None)
            .await
    }

    /// Executes a Flow DAG (single-step or multi-step) pinned to `bundle_digest`, applying
    /// per-Flow concurrency policies, CEL guards, `fail_fast`, retries, and Artifact staging.
    ///
    /// The run is persisted and executed on its own task, so dropping the returned future at any
    /// point (for example when an HTTP client disconnects) does not abandon the Flow Run.
    ///
    /// # Errors
    ///
    /// Returns [`FlowError`] if the Flow/Agent does not exist, initial input violates root step
    /// `input_schema`, CEL concurrency key evaluation fails, or persistence fails.
    pub async fn execute_flow(
        &self,
        bundle: &ManifestBundle,
        bundle_digest: BundleDigest,
        flow_name: &str,
        input: Value,
        event: Option<TriggerEvent>,
    ) -> Result<FlowRunResult, FlowError> {
        let flow = bundle
            .find_flow(flow_name)
            .ok_or_else(|| FlowError::new(ErrorKind::NotFound(format!("flow '{flow_name}'"))))?;

        validate_root_direct_inputs(bundle, flow, &input)?;

        let concurrency_key = evaluate_concurrency_key(flow, &input, event.as_ref())?;
        let flow_run_id = FlowRunId::new();
        let now = Utc::now();

        let run = FlowRunRecord {
            id: flow_run_id.clone(),
            flow_name: flow_name.to_owned(),
            bundle_digest,
            trigger_event_id: event.as_ref().map(|e| e.id.clone()),
            status: FlowRunStatus::Queued,
            concurrency_key: concurrency_key.clone(),
            input_json: input,
            output_json: None,
            failure_class: None,
            failure_code: None,
            error_message: None,
            trace_id: format!("{:032x}", ulid::Ulid::new().0),
            created_at: now,
            started_at: None,
            finished_at: None,
        };
        // Persist and run on one detached task: a caller dropped before the insert completes must
        // not leave a `Queued` run that nothing will ever execute.
        let runner = self.clone();
        let bundle = bundle.clone();
        join_run_task(tokio::spawn(async move {
            runner.state.insert_flow_run(run.clone()).await?;
            tracing::info!(
                flow_run_id = %run.id,
                flow = %run.flow_name,
                bundle_digest = %run.bundle_digest,
                trigger_event_id = ?run.trigger_event_id,
                "started flow run"
            );
            runner.run_detached(&bundle, run, event).await
        }))
        .await
    }

    /// Executes an already-persisted [`FlowRunRecord`] (for example one created transactionally by
    /// `TriggerIngestor`).
    ///
    /// The run executes on its own task, so dropping the returned future (for example when an
    /// HTTP client disconnects) does not abandon the Flow Run: it still reaches a terminal state
    /// and releases its resources.
    ///
    /// # Errors
    ///
    /// Returns [`FlowError`] if the Flow is absent from `bundle`, persistence fails, or the run
    /// task terminates abnormally.
    pub async fn execute_persisted_run(
        &self,
        bundle: &ManifestBundle,
        run: FlowRunRecord,
        event: Option<TriggerEvent>,
    ) -> Result<FlowRunResult, FlowError> {
        let runner = self.clone();
        let bundle = bundle.clone();
        join_run_task(tokio::spawn(async move {
            runner.run_detached(&bundle, run, event).await
        }))
        .await
    }

    async fn run_detached(
        &self,
        bundle: &ManifestBundle,
        run: FlowRunRecord,
        event: Option<TriggerEvent>,
    ) -> Result<FlowRunResult, FlowError> {
        let flow = bundle.find_flow(&run.flow_name).ok_or_else(|| {
            FlowError::new(ErrorKind::NotFound(format!("flow '{}'", run.flow_name)))
        })?;

        let run_id = run.id.clone();
        let (run_cancel, cancel_reason) =
            self.coordinator
                .register_run(&run_id, flow.name.clone(), run.concurrency_key.clone());
        let _registration = RunRegistration {
            coordinator: Arc::clone(&self.coordinator),
            run_id: run_id.clone(),
        };

        let result = self
            .run_with_concurrency(bundle, flow, &run, event, &run_cancel, &cancel_reason)
            .await;

        if let Some(cache) = &self.workspaces
            && let Err(err) = cache.cleanup_flow_run(&run_id)
        {
            tracing::warn!(
                %err,
                flow_run_id = %run_id,
                "failed cleaning up ephemeral local_path workspaces for flow run"
            );
        }

        match &result {
            Ok(outcome) => {
                tracing::info!(
                    flow_run_id = %outcome.flow_run.id,
                    flow = %outcome.flow_run.flow_name,
                    status = ?outcome.flow_run.status,
                    invocations = outcome.invocations.len(),
                    artifacts = outcome.artifacts.len(),
                    failure_code = ?outcome.flow_run.failure_code,
                    "completed flow run"
                );
            }
            Err(err) => {
                tracing::warn!(
                    flow_run_id = %run_id,
                    flow = %flow.name,
                    %err,
                    "flow run exited with error"
                );
            }
        }
        result
    }

    /// Explicitly cancels a Flow Run (`UserCancelled`), cascading cancellation to any active
    /// Sandboxes and updating authoritative state in [`StateStore`].
    ///
    /// # Errors
    ///
    /// Returns [`FlowError`] if the Flow Run does not exist or state updates fail.
    pub async fn cancel_flow_run(&self, id: &FlowRunId) -> Result<FlowRunRecord, FlowError> {
        let Some(existing) = self.state.get_flow_run(id).await? else {
            return Err(FlowError::new(ErrorKind::NotFound(format!(
                "flow run '{id}'"
            ))));
        };

        self.coordinator.cancel_run(id, CancelReason::UserCancelled);
        tracing::info!(
            flow_run_id = %id,
            flow = %existing.flow_name,
            prior_status = ?existing.status,
            "cancelling flow run"
        );

        if existing.status == FlowRunStatus::Cancelled {
            return Ok(existing);
        }
        if existing.status.is_terminal() {
            return Err(FlowError::new(ErrorKind::Conflict(format!(
                "flow run '{id}' is already in terminal state '{:?}'",
                existing.status
            ))));
        }

        let updated = self
            .state
            .update_flow_run_status(
                id,
                FlowRunStatus::Cancelled,
                None,
                Some(FailureClass::Cancelled),
                Some(FailureCode::UserCancelled),
                Some(CancelReason::UserCancelled.message().to_owned()),
            )
            .await;

        let current = self
            .state
            .get_flow_run(id)
            .await?
            .ok_or_else(|| FlowError::new(ErrorKind::Runtime("flow run vanished".into())))?;
        match updated {
            Ok(()) => Ok(current),
            Err(err) if err.is_conflict() && current.status == FlowRunStatus::Cancelled => {
                Ok(current)
            }
            Err(err) if err.is_conflict() => Err(FlowError::new(ErrorKind::Conflict(format!(
                "flow run '{id}' is already in terminal state '{:?}'",
                current.status
            )))),
            Err(err) => Err(err.into()),
        }
    }

    /// Cascades `Superseded` cancellation to active in-memory Flow Runs in `concurrency_key`,
    /// excluding any run identifiers listed in `exclude`.
    #[must_use]
    pub fn cancel_concurrency_group(
        &self,
        flow_name: Option<&str>,
        concurrency_key: &str,
        exclude: &[FlowRunId],
    ) -> Vec<FlowRunId> {
        self.coordinator
            .cancel_group(flow_name, concurrency_key, exclude)
    }

    async fn run_with_concurrency(
        &self,
        bundle: &ManifestBundle,
        flow: &FlowManifest,
        run: &FlowRunRecord,
        event: Option<TriggerEvent>,
        run_cancel: &CancellationToken,
        cancel_reason: &Arc<Mutex<Option<CancelReason>>>,
    ) -> Result<FlowRunResult, FlowError> {
        let queue_start = Instant::now();
        let mut _queue_guard = None;

        if let (Some(cfg), Some(key)) = (&flow.concurrency, &run.concurrency_key) {
            match cfg.on_conflict {
                ConcurrencyConflict::CancelInProgress => {
                    self.supersede_prior_runs_in_group(&flow.name, key, &run.id)
                        .await?;
                }
                ConcurrencyConflict::Queue => {
                    let lock_key = format!("{}:{key}", flow.name);
                    // The lease is declared first so it drops last, after the lock and guard.
                    let (lease, group_lock) = self.coordinator.group_lock(&lock_key);
                    let guard = tokio::select! {
                        biased;
                        () = run_cancel.cancelled() => {
                            return self.finalize_cancelled_run(&run.id, cancel_reason, Vec::new()).await;
                        }
                        g = group_lock.lock_owned() => g,
                    };
                    // Tuple fields drop in order: the guard releases the lock before the lease prunes.
                    _queue_guard = Some((guard, lease));
                }
                ConcurrencyConflict::Allow => {}
            }
        }

        // Check if this run was cancelled (e.g. superseded) while waiting in queue or before start.
        if run_cancel.is_cancelled()
            || self
                .state
                .get_flow_run(&run.id)
                .await?
                .is_some_and(|r| r.status == FlowRunStatus::Cancelled)
        {
            return self
                .finalize_cancelled_run(&run.id, cancel_reason, Vec::new())
                .await;
        }

        let queue_wait_ms = u64::try_from(queue_start.elapsed().as_millis()).unwrap_or(u64::MAX);

        match self
            .state
            .update_flow_run_status(&run.id, FlowRunStatus::Running, None, None, None, None)
            .await
        {
            Ok(()) => {}
            // A concurrent supersede or cancel made the run terminal before it started.
            Err(err) if err.is_conflict() => {
                return self
                    .finalize_cancelled_run(&run.id, cancel_reason, Vec::new())
                    .await;
            }
            Err(err) => return Err(err.into()),
        }

        self.execute_dag(
            bundle,
            flow,
            run,
            event,
            queue_wait_ms,
            run_cancel,
            cancel_reason,
        )
        .await
    }

    async fn supersede_prior_runs_in_group(
        &self,
        flow_name: &str,
        concurrency_key: &str,
        exclude_run_id: &FlowRunId,
    ) -> Result<(), FlowError> {
        // 1. Cascade cancellation immediately to active in-memory runs and their Sandboxes.
        self.coordinator.cancel_group(
            Some(flow_name),
            concurrency_key,
            std::slice::from_ref(exclude_run_id),
        );

        // 2. Also transition any non-terminal runs in StateStore (including `waiting_approval`).
        for status in [
            FlowRunStatus::Queued,
            FlowRunStatus::Running,
            FlowRunStatus::WaitingApproval,
        ] {
            let mut cursor = None;
            loop {
                let page = self
                    .state
                    .list_flow_runs(ListFilter {
                        flow_name: Some(flow_name.to_owned()),
                        status: Some(status),
                        cursor,
                        limit: STORE_PAGE_SIZE,
                    })
                    .await?;
                for candidate in page.items {
                    if candidate.id != *exclude_run_id
                        && candidate.concurrency_key.as_deref() == Some(concurrency_key)
                    {
                        allow_terminal_conflict(
                            self.state
                                .update_flow_run_status(
                                    &candidate.id,
                                    FlowRunStatus::Cancelled,
                                    None,
                                    Some(FailureClass::Cancelled),
                                    Some(FailureCode::Superseded),
                                    Some(CancelReason::Superseded.message().to_owned()),
                                )
                                .await,
                        )?;
                    }
                }
                cursor = page.next_cursor;
                if cursor.is_none() {
                    break;
                }
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        reason = "DAG scheduling loop coordinates dependencies, parallel siblings, when guards, fail_fast, and finalization"
    )]
    async fn execute_dag(
        &self,
        bundle: &ManifestBundle,
        flow: &FlowManifest,
        run: &FlowRunRecord,
        event: Option<TriggerEvent>,
        queue_wait_ms: u64,
        run_cancel: &CancellationToken,
        cancel_reason: &Arc<Mutex<Option<CancelReason>>>,
    ) -> Result<FlowRunResult, FlowError> {
        let event_json = event
            .as_ref()
            .and_then(|e| serde_json::to_value(e).ok())
            .unwrap_or_else(|| Value::Object(JsonMap::new()));
        let mut cel_ctx = CelContext::new()
            .with_event(event_json)
            .with_input(run.input_json.clone());

        let step_map: BTreeMap<&str, &FlowStep> =
            flow.steps.iter().map(|s| (s.id.as_str(), s)).collect();
        let mut states: BTreeMap<String, StepState> = flow
            .steps
            .iter()
            .map(|s| (s.id.clone(), StepState::Pending))
            .collect();

        let dag_cancel = run_cancel.child_token();
        let consult_router = self.build_consultation_router();
        let bundle_arc = Arc::new(bundle.clone());
        let flow_arc = Arc::new(flow.clone());
        let mut join_set: JoinSet<StepTaskResult> = JoinSet::new();
        let mut task_steps: std::collections::HashMap<tokio::task::Id, String> =
            std::collections::HashMap::new();
        let mut all_invocations: Vec<InvocationRecord> = Vec::new();
        let mut first_failure: Option<InvocationFailure> = None;
        let mut waiting_approval = false;

        loop {
            // Propagate skipped / blocked states to pending dependents.
            let mut progressed = true;
            while progressed {
                progressed = false;
                let pending_ids: Vec<String> = states
                    .iter()
                    .filter(|(_, st)| matches!(st, StepState::Pending))
                    .map(|(id, _)| id.clone())
                    .collect();
                for step_id in pending_ids {
                    let step = step_map[step_id.as_str()];
                    let blocked = step.depends_on.iter().any(|dep| {
                        matches!(
                            states.get(dep),
                            Some(StepState::Skipped | StepState::Failed | StepState::Cancelled)
                        )
                    });
                    if blocked {
                        states.insert(step_id, StepState::Skipped);
                        progressed = true;
                    }
                }
            }

            // Launch all ready steps concurrently unless cancelled or paused for approval.
            if !dag_cancel.is_cancelled() && !waiting_approval {
                let ready_ids: Vec<String> = states
                    .iter()
                    .filter(|(_, st)| matches!(st, StepState::Pending))
                    .filter(|(id, _)| {
                        step_map[id.as_str()]
                            .depends_on
                            .iter()
                            .all(|dep| matches!(states.get(dep), Some(StepState::Succeeded { .. })))
                    })
                    .map(|(id, _)| id.clone())
                    .collect();

                let mut state_changed_sync = false;
                for step_id in ready_ids {
                    let step = step_map[step_id.as_str()];
                    if let Some(when_expr) = &step.when {
                        match eval_bool(when_expr, &cel_ctx) {
                            Ok(true) => {}
                            Ok(false) => {
                                states.insert(step_id, StepState::Skipped);
                                state_changed_sync = true;
                                continue;
                            }
                            Err(err) => {
                                let fail = InvocationFailure::new(
                                    FailureClass::Agent,
                                    FailureCode::InternalError,
                                    format!(
                                        "step '{}' when guard '{}' failed: {err}",
                                        step.id, when_expr
                                    ),
                                );
                                states.insert(step_id, StepState::Failed);
                                if first_failure.is_none() {
                                    first_failure = Some(fail);
                                }
                                if flow.fail_fast {
                                    dag_cancel.cancel();
                                }
                                state_changed_sync = true;
                                continue;
                            }
                        }
                    }

                    match step.kind {
                        StepKind::Action => {
                            match self
                                .handle_action_step(run, step, &cel_ctx, event.as_ref())
                                .await
                            {
                                Ok(ActionStepOutcome::WaitingApproval) => {
                                    waiting_approval = true;
                                    states.insert(step_id, StepState::WaitingApproval);
                                    state_changed_sync = true;
                                }
                                Ok(ActionStepOutcome::Completed(out_val)) => {
                                    cel_ctx.insert_step_state(
                                        step.id.clone(),
                                        json!({
                                            "status": "succeeded",
                                            "output": out_val,
                                            "artifacts": []
                                        }),
                                    );
                                    states.insert(
                                        step_id,
                                        StepState::Succeeded {
                                            output: out_val,
                                            artifacts: Vec::new(),
                                            is_invocation: false,
                                        },
                                    );
                                    state_changed_sync = true;
                                }
                                Err(fail) => {
                                    states.insert(step_id, StepState::Failed);
                                    if first_failure.is_none() {
                                        first_failure = Some(fail);
                                    }
                                    if flow.fail_fast {
                                        dag_cancel.cancel();
                                    }
                                    state_changed_sync = true;
                                }
                            }
                        }
                        StepKind::Invocation => {
                            let prepared = self
                                .prepare_invocation_step(
                                    &bundle_arc,
                                    &flow_arc,
                                    run,
                                    step,
                                    &cel_ctx,
                                    event.as_ref(),
                                    &states,
                                    queue_wait_ms,
                                )
                                .await;
                            match prepared {
                                Ok(task_input) => {
                                    states.insert(step_id.clone(), StepState::Running);
                                    let runner = self.clone();
                                    let router_clone = consult_router.clone();
                                    let step_cancel = dag_cancel.clone();
                                    let run_cancel_clone = run_cancel.clone();
                                    let cancel_reason_clone = Arc::clone(cancel_reason);
                                    let handle = join_set.spawn(async move {
                                        runner
                                            .run_invocation_step_with_retries(
                                                task_input,
                                                router_clone,
                                                step_cancel,
                                                run_cancel_clone,
                                                cancel_reason_clone,
                                            )
                                            .await
                                    });
                                    task_steps.insert(handle.id(), step_id);
                                }
                                Err(fail) => {
                                    states.insert(step_id, StepState::Failed);
                                    if first_failure.is_none() {
                                        first_failure = Some(fail);
                                    }
                                    if flow.fail_fast {
                                        dag_cancel.cancel();
                                    }
                                    state_changed_sync = true;
                                }
                            }
                        }
                    }
                }
                if state_changed_sync {
                    continue;
                }
            }

            if join_set.is_empty() {
                break;
            }

            if let Some(joined) = join_set.join_next_with_id().await {
                let task_res = match joined {
                    Ok((task_id, res)) => {
                        task_steps.remove(&task_id);
                        res
                    }
                    Err(err) => {
                        let step_id = task_steps.remove(&err.id()).unwrap_or_default();
                        tracing::error!(
                            flow_run_id = %run.id,
                            step = %step_id,
                            %err,
                            "flow step task terminated abnormally"
                        );
                        StepTaskResult {
                            step_id,
                            invocations: Vec::new(),
                            outcome: Err(InvocationFailure::new(
                                FailureClass::Infra,
                                FailureCode::InternalError,
                                format!("step task terminated abnormally: {err}"),
                            )),
                        }
                    }
                };
                all_invocations.extend(task_res.invocations);
                match task_res.outcome {
                    Ok((output, artifacts)) => {
                        let art_meta: Vec<Value> = artifacts
                            .iter()
                            .map(|a| {
                                json!({
                                    "id": a.id,
                                    "path": a.path,
                                    "size_bytes": a.size_bytes,
                                    "sha256": a.sha256,
                                    "content_type": a.content_type
                                })
                            })
                            .collect();
                        cel_ctx.insert_step_state(
                            task_res.step_id.clone(),
                            json!({
                                "status": "succeeded",
                                "output": output,
                                "artifacts": art_meta
                            }),
                        );
                        states.insert(
                            task_res.step_id,
                            StepState::Succeeded {
                                output,
                                artifacts,
                                is_invocation: true,
                            },
                        );
                    }
                    Err(fail) => {
                        if fail.failure_class == FailureClass::Cancelled {
                            states.insert(task_res.step_id, StepState::Cancelled);
                        } else {
                            states.insert(task_res.step_id, StepState::Failed);
                            if first_failure.is_none() {
                                first_failure = Some(fail);
                            }
                            if flow.fail_fast {
                                dag_cancel.cancel();
                            }
                        }
                    }
                }
            }
        }

        // Drain detached `async` Consultations before completing Flow Run (ADR-0007).
        let _ = consult_router.drain_async_for_flow_run(&run.id).await;

        // Finalize Flow Run status cleanly while preserving external cancellation.
        if run_cancel.is_cancelled() {
            return self
                .finalize_cancelled_run(&run.id, cancel_reason, all_invocations)
                .await;
        }

        // A run made terminal concurrently (for example superseded in SQLite) keeps that status;
        // the record re-read below reflects whichever transition won.
        let final_update = if let Some(fail) = first_failure {
            self.state
                .update_flow_run_status(
                    &run.id,
                    FlowRunStatus::Failed,
                    None,
                    Some(fail.failure_class),
                    Some(fail.failure_code),
                    Some(fail.detail),
                )
                .await
        } else if waiting_approval {
            self.state
                .update_flow_run_status(
                    &run.id,
                    FlowRunStatus::WaitingApproval,
                    None,
                    None,
                    None,
                    None,
                )
                .await
        } else {
            let final_output = collect_final_flow_output(flow, &states);
            self.state
                .update_flow_run_status(
                    &run.id,
                    FlowRunStatus::Succeeded,
                    final_output,
                    None,
                    None,
                    None,
                )
                .await
        };
        allow_terminal_conflict(final_update)?;

        let final_run = self
            .state
            .get_flow_run(&run.id)
            .await?
            .ok_or_else(|| FlowError::new(ErrorKind::Runtime("flow run vanished".into())))?;
        if let Some(ref obs) = self.observability {
            let payload = serde_json::to_value(&final_run).unwrap_or_else(|_| {
                json!({
                    "id": final_run.id.as_str(),
                    "status": final_run.status,
                })
            });
            let _ = obs.publish_event("flow_run.updated", payload);
        }
        let persisted_invs = self.state.list_invocations_for_run(&run.id).await?;
        let persisted_arts = self.state.list_artifacts_for_run(&run.id).await?;
        Ok(FlowRunResult {
            flow_run: final_run,
            invocations: if persisted_invs.is_empty() {
                all_invocations
            } else {
                persisted_invs
            },
            artifacts: persisted_arts,
        })
    }

    async fn finalize_cancelled_run(
        &self,
        run_id: &FlowRunId,
        cancel_reason: &Arc<Mutex<Option<CancelReason>>>,
        fallback_invocations: Vec<InvocationRecord>,
    ) -> Result<FlowRunResult, FlowError> {
        let reason = cancel_reason.lock().unwrap_or(CancelReason::UserCancelled);

        // Preserve already-persisted Cancelled record (e.g. set atomically in SQLite by Superseded).
        let current = self.state.get_flow_run(run_id).await?;
        if current
            .as_ref()
            .is_some_and(|r| r.status != FlowRunStatus::Cancelled)
        {
            allow_terminal_conflict(
                self.state
                    .update_flow_run_status(
                        run_id,
                        FlowRunStatus::Cancelled,
                        None,
                        Some(FailureClass::Cancelled),
                        Some(reason.failure_code()),
                        Some(reason.message().to_owned()),
                    )
                    .await,
            )?;
        }

        let final_run = self
            .state
            .get_flow_run(run_id)
            .await?
            .ok_or_else(|| FlowError::new(ErrorKind::Runtime("flow run vanished".into())))?;
        let invocations = self.state.list_invocations_for_run(run_id).await?;
        let artifacts = self.state.list_artifacts_for_run(run_id).await?;
        Ok(FlowRunResult {
            flow_run: final_run,
            invocations: if invocations.is_empty() {
                fallback_invocations
            } else {
                invocations
            },
            artifacts,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "prepares step inputs, rendered prompt, MCP consultation config, OCI image, and optional Workspace lease"
    )]
    async fn prepare_invocation_step(
        &self,
        bundle: &Arc<ManifestBundle>,
        flow: &Arc<FlowManifest>,
        run: &FlowRunRecord,
        step: &FlowStep,
        cel_ctx: &CelContext,
        event: Option<&TriggerEvent>,
        states: &BTreeMap<String, StepState>,
        queue_wait_ms: u64,
    ) -> Result<PreparedStepTask, InvocationFailure> {
        let agent_ref = step.agent.as_deref().ok_or_else(|| {
            InvocationFailure::new(
                FailureClass::Infra,
                FailureCode::InternalError,
                format!("step '{}' missing agent reference", step.id),
            )
        })?;
        let agent = bundle
            .resolve_agent(agent_ref)
            .ok_or_else(|| {
                InvocationFailure::new(
                    FailureClass::Infra,
                    FailureCode::InternalError,
                    format!("agent '{agent_ref}' not found in flow '{}'", flow.name),
                )
            })?
            .clone();

        let step_input = evaluate_step_inputs(step, cel_ctx, &run.input_json)?;
        validate_json_against_schema(&agent.input_schema, &step_input).map_err(|msg| {
            InvocationFailure::new(
                FailureClass::Agent,
                FailureCode::InvalidOutput,
                format!(
                    "step '{}' input violates '{}@{}' input_schema: {msg}",
                    step.id, agent.name, agent.version
                ),
            )
        })?;
        let rendered_prompt =
            render_prompt(&agent.prompt_template, &step_input).map_err(|msg| {
                InvocationFailure::new(FailureClass::Infra, FailureCode::InternalError, msg)
            })?;

        let mut extra_staged_files = self.stage_upstream_artifacts(step, states).await?;

        let consult_policy = EffectiveConsultationPolicy::resolve_for_step(bundle, flow, step)
            .unwrap_or_else(|_| EffectiveConsultationPolicy::empty());
        let mut extra_args = Vec::new();
        let mut extra_env = Vec::new();
        if let Some(mcp_cfg) = build_mcp_runtime_config(agent.cli.profile, &consult_policy) {
            extra_staged_files.push((mcp_cfg.relative_path, mcp_cfg.content_json.into_bytes()));
            extra_args.extend(mcp_cfg.cli_args);
            extra_env.extend(mcp_cfg.cli_env);
        }

        let img_prep_start = Instant::now();
        let image_prep_ms = if let Some(oci) = &self.oci_cache {
            let prepared = oci.prepare(&agent.image).await.map_err(|err| {
                InvocationFailure::new(
                    FailureClass::Infra,
                    FailureCode::ImagePrepFailed,
                    format!("OCI image prep for '{}' failed: {err}", agent.image),
                )
            })?;
            prepared.image_prep_ms
        } else {
            u64::try_from(img_prep_start.elapsed().as_millis()).unwrap_or(u64::MAX)
        };

        let (workspace_lease, workspace_mode) =
            if let (Some(ws_spec), Some(cache)) = (&step.workspace, &self.workspaces) {
                let (lease, ws_env) = self
                    .prepare_step_workspace(cache, run, step, ws_spec, event)
                    .await?;
                let mode = lease.mode();
                extra_env.extend(ws_env);
                (Some(lease), mode)
            } else {
                (None, WorkspaceMode::None)
            };

        Ok(PreparedStepTask {
            flow_run_id: run.id.clone(),
            flow_name: flow.name.clone(),
            trace_id: run.trace_id.clone(),
            step_id: step.id.clone(),
            agent,
            input: step_input,
            rendered_prompt,
            extra_staged_files,
            extra_args,
            extra_env,
            step_secrets: step.secrets.clone(),
            workspace_lease,
            workspace_mode,
            queue_wait_ms,
            image_prep_ms,
            consult_policy,
            bundle: Arc::clone(bundle),
            flow: Arc::clone(flow),
            retries: step.retries.clone(),
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "evaluates trusted git/local_path CEL workspace specs and prepares host WorkspaceCache lease"
    )]
    async fn prepare_step_workspace(
        &self,
        cache: &WorkspaceCache,
        run: &FlowRunRecord,
        step: &FlowStep,
        ws_spec: &WorkspaceSpec,
        event: Option<&TriggerEvent>,
    ) -> Result<(WorkspaceLease, Vec<(String, String)>), InvocationFailure> {
        let mode = match ws_spec.mode.trim() {
            "read_only" | "" => WorkspaceMode::ReadOnly,
            "read_write" => WorkspaceMode::ReadWrite,
            other => {
                return Err(InvocationFailure::new(
                    FailureClass::Policy,
                    FailureCode::WorkspacePrepFailed,
                    format!(
                        "step '{}' has unsupported workspace mode '{other}'",
                        step.id
                    ),
                ));
            }
        };

        let mut ws_env = Vec::new();
        let req = match ws_spec.source {
            WorkspaceSource::LocalPath => {
                if !self.allow_local_path_workspaces {
                    return Err(InvocationFailure::new(
                        FailureClass::Policy,
                        FailureCode::WorkspacePrepFailed,
                        format!(
                            "step '{}' uses a local_path workspace, which is only permitted in `micro-agents dev`",
                            step.id
                        ),
                    ));
                }
                let raw_path = ws_spec.path.as_deref().ok_or_else(|| {
                    InvocationFailure::new(
                        FailureClass::Connector,
                        FailureCode::WorkspacePrepFailed,
                        format!("step '{}' local_path workspace missing `path`", step.id),
                    )
                })?;
                WorkspacePrepRequest::LocalPath(LocalWorkspaceRequest {
                    path: PathBuf::from(raw_path),
                    mode,
                    flow_run_id: run.id.clone(),
                })
            }
            WorkspaceSource::Git => {
                let trusted_event_json = event
                    .and_then(|e| serde_json::to_value(e).ok())
                    .unwrap_or_else(|| Value::Object(JsonMap::new()));
                let trusted_ctx = CelContext::new()
                    .with_event(trusted_event_json)
                    .with_input(run.input_json.clone());

                let repo =
                    eval_workspace_string(ws_spec.repo.as_deref(), &trusted_ctx, &step.id, "repo")?;
                let clone_url = eval_workspace_string(
                    ws_spec.clone_url.as_deref(),
                    &trusted_ctx,
                    &step.id,
                    "clone_url",
                )?;
                let head_sha = eval_workspace_string(
                    ws_spec.head_sha.as_deref(),
                    &trusted_ctx,
                    &step.id,
                    "head_sha",
                )?;
                let base_sha = eval_workspace_string(
                    ws_spec.base_sha.as_deref(),
                    &trusted_ctx,
                    &step.id,
                    "base_sha",
                )?;

                let connector = ws_spec.connector.as_deref().map_or_else(
                    || event.map_or_else(String::new, |e| e.connector.clone()),
                    |expr| {
                        if expr.trim() == "event.connector" {
                            eval_string(expr, &trusted_ctx).unwrap_or_else(|_| {
                                event.map_or_else(String::new, |e| e.connector.clone())
                            })
                        } else {
                            expr.to_owned()
                        }
                    },
                );
                let credential_profile = ws_spec
                    .credential_by_connector
                    .get(&connector)
                    .cloned()
                    .or_else(|| ws_spec.credential.clone());
                let submodules =
                    SubmodulePolicy::parse(ws_spec.submodules.as_deref()).map_err(|err| {
                        InvocationFailure::new(
                            FailureClass::Policy,
                            FailureCode::WorkspacePrepFailed,
                            err.to_string(),
                        )
                    })?;

                ws_env.push(("MICRO_AGENTS_BASE_SHA".to_owned(), base_sha.clone()));
                ws_env.push(("MICRO_AGENTS_HEAD_SHA".to_owned(), head_sha.clone()));

                WorkspacePrepRequest::Git(GitWorkspaceRequest {
                    repo,
                    clone_url,
                    base_sha,
                    head_sha,
                    mode,
                    depth: ws_spec.depth,
                    submodules,
                    lfs: ws_spec.lfs.unwrap_or(false),
                    sparse_paths: ws_spec.sparse_paths.clone(),
                    credential_profile,
                })
            }
        };

        let lease = cache.prepare(&req).await.map_err(|err| {
            let class = if err.is_policy_violation() {
                FailureClass::Policy
            } else {
                FailureClass::Connector
            };
            InvocationFailure::new(
                class,
                FailureCode::WorkspacePrepFailed,
                format!("step '{}' workspace preparation failed: {err}", step.id),
            )
        })?;
        Ok((lease, ws_env))
    }

    async fn stage_upstream_artifacts(
        &self,
        step: &FlowStep,
        states: &BTreeMap<String, StepState>,
    ) -> Result<Vec<(String, Vec<u8>)>, InvocationFailure> {
        let mut staged = Vec::new();
        let mut total_bytes: u64 = 0;

        for dep_id in &step.depends_on {
            let Some(StepState::Succeeded { artifacts, .. }) = states.get(dep_id) else {
                continue;
            };
            for art in artifacts {
                if art.path == "logs.txt" || art.path == "output.json" {
                    continue;
                }
                let rel = art.path.strip_prefix("artifacts/").unwrap_or(&art.path);
                let wire_path = format!("inputs/{dep_id}/{rel}");
                validate_relative_wire_path(&wire_path).map_err(|err| {
                    InvocationFailure::new(
                        FailureClass::Policy,
                        FailureCode::ArtifactQuotaExceeded,
                        format!("unsafe staged input path '{wire_path}': {err}"),
                    )
                })?;

                if staged.len() >= MAX_STAGED_INPUT_FILES {
                    return Err(InvocationFailure::new(
                        FailureClass::Resource,
                        FailureCode::ArtifactQuotaExceeded,
                        format!(
                            "staged /run/inputs/* exceeded {MAX_STAGED_INPUT_FILES} file limit"
                        ),
                    ));
                }

                let bytes = self.objects.get(&art.object_key).await.map_err(|err| {
                    InvocationFailure::new(
                        FailureClass::Infra,
                        FailureCode::InternalError,
                        format!(
                            "failed fetching upstream artifact '{}' from ObjectStore: {err}",
                            art.object_key
                        ),
                    )
                })?;
                let file_len = bytes.len() as u64;
                if file_len > MAX_STAGED_SINGLE_INPUT_BYTES {
                    return Err(InvocationFailure::new(
                        FailureClass::Resource,
                        FailureCode::ArtifactQuotaExceeded,
                        format!(
                            "staged input '{wire_path}' exceeds {MAX_STAGED_SINGLE_INPUT_BYTES} byte limit"
                        ),
                    ));
                }
                total_bytes = total_bytes.saturating_add(file_len);
                if total_bytes > MAX_STAGED_INPUT_TOTAL_BYTES {
                    return Err(InvocationFailure::new(
                        FailureClass::Resource,
                        FailureCode::ArtifactQuotaExceeded,
                        format!(
                            "total staged /run/inputs/* bytes exceeded {MAX_STAGED_INPUT_TOTAL_BYTES} byte limit"
                        ),
                    ));
                }

                staged.push((wire_path, bytes.to_vec()));
            }
        }

        Ok(staged)
    }

    async fn run_invocation_step_with_retries(
        &self,
        task: PreparedStepTask,
        consult_router: ConsultationRouter,
        step_cancel: CancellationToken,
        run_cancel: CancellationToken,
        cancel_reason: Arc<Mutex<Option<CancelReason>>>,
    ) -> StepTaskResult {
        let max_retries = task.retries.as_ref().map_or(0, |r| r.max);
        let backoff_kind = task
            .retries
            .as_ref()
            .map_or(BackoffKind::Exponential, |r| r.backoff);

        let mut invocations = Vec::new();

        for attempt in 1..=max_retries.saturating_add(1) {
            if step_cancel.is_cancelled() {
                let code = resolve_cancel_code(&run_cancel, &cancel_reason);
                return StepTaskResult {
                    step_id: task.step_id,
                    invocations,
                    outcome: Err(InvocationFailure::cancelled(
                        code,
                        "step cancelled before attempt start",
                    )),
                };
            }

            match self
                .execute_single_attempt(
                    &task,
                    &consult_router,
                    attempt,
                    &step_cancel,
                    &run_cancel,
                    &cancel_reason,
                )
                .await
            {
                AttemptOutcome::Succeeded {
                    inv,
                    output,
                    artifacts,
                } => {
                    invocations.push(inv);
                    return StepTaskResult {
                        step_id: task.step_id,
                        invocations,
                        outcome: Ok((output, artifacts)),
                    };
                }
                AttemptOutcome::Failed { inv, fail } => {
                    if let Some(inv_rec) = inv {
                        let _ = consult_router
                            .cancel_async_for_parent_attempt(
                                &task.flow_run_id,
                                &inv_rec.id,
                                attempt,
                            )
                            .await;
                        invocations.push(inv_rec);
                    }

                    let retryable = !matches!(
                        fail.failure_class,
                        FailureClass::Cancelled | FailureClass::Policy
                    );
                    if !retryable || attempt > max_retries {
                        return StepTaskResult {
                            step_id: task.step_id,
                            invocations,
                            outcome: Err(fail),
                        };
                    }

                    let delay = compute_retry_delay(
                        backoff_kind,
                        attempt,
                        self.retry_backoff_base,
                        self.retry_backoff_max,
                    );
                    if !delay.is_zero() {
                        tokio::select! {
                            biased;
                            () = step_cancel.cancelled() => {
                                let code = resolve_cancel_code(&run_cancel, &cancel_reason);
                                return StepTaskResult {
                                    step_id: task.step_id,
                                    invocations,
                                    outcome: Err(InvocationFailure::cancelled(
                                        code,
                                        "step cancelled during retry backoff",
                                    )),
                                };
                            }
                            () = tokio::time::sleep(delay) => {}
                        }
                    }
                }
            }
        }

        unreachable!("retry loop always returns on final attempt")
    }

    /// Records `fail` on `inv` and ends the attempt before any Sandbox was started.
    async fn fail_attempt_before_sandbox(
        &self,
        mut inv: InvocationRecord,
        fail: InvocationFailure,
    ) -> AttemptOutcome {
        inv.status = InvocationStatus::Failed;
        inv.failure_class = Some(fail.failure_class);
        inv.failure_code = Some(fail.failure_code);
        inv.error_message = Some(fail.detail.clone());
        inv.finished_at = Some(Utc::now());
        if let Err(err) = self.state.upsert_invocation(inv.clone()).await {
            tracing::warn!(%err, invocation_id = %inv.id, "failed persisting failed invocation");
        }
        AttemptOutcome::Failed {
            inv: Some(inv),
            fail,
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "orchestrates Invocation persistence, CredentialProxy, ConsultationRouter CallerContext, Sandbox run, and Observability recording"
    )]
    async fn execute_single_attempt(
        &self,
        task: &PreparedStepTask,
        consult_router: &ConsultationRouter,
        attempt: u32,
        step_cancel: &CancellationToken,
        run_cancel: &CancellationToken,
        cancel_reason: &Arc<Mutex<Option<CancelReason>>>,
    ) -> AttemptOutcome {
        let inv_id = InvocationId::new();
        let sandbox_id = SandboxId::new();
        let now = Utc::now();
        let mut inv = InvocationRecord {
            id: inv_id,
            flow_run_id: task.flow_run_id.clone(),
            parent_invocation_id: None,
            step_id: task.step_id.clone(),
            agent_name: task.agent.name.clone(),
            agent_version: task.agent.version.clone(),
            sandbox_id: Some(sandbox_id.clone()),
            attempt,
            status: InvocationStatus::Running,
            input_json: task.input.clone(),
            output_json: None,
            exit_code: None,
            signal: None,
            failure_class: None,
            failure_code: None,
            error_message: None,
            phase_timings: PhaseTimings {
                queue_wait_ms: Some(task.queue_wait_ms),
                image_prep_ms: Some(task.image_prep_ms),
                workspace_prep_ms: Some(
                    task.workspace_lease
                        .as_ref()
                        .map_or(0, WorkspaceLease::workspace_prep_ms),
                ),
                boot_ms: None,
                exec_ms: None,
                harvest_ms: None,
                teardown_ms: None,
            },
            diagnostic_bundle_key: None,
            llm_usage: None,
            created_at: now,
            started_at: Some(now),
            finished_at: None,
        };
        if let Err(err) = self.state.upsert_invocation(inv.clone()).await {
            return AttemptOutcome::Failed {
                inv: None,
                fail: InvocationFailure::new(
                    FailureClass::Infra,
                    FailureCode::InternalError,
                    format!("failed persisting invocation: {err}"),
                ),
            };
        }

        let mut extra_env = task.extra_env.clone();
        let mut raw_secrets_to_redact = Vec::new();
        let mut proxy_opt: Option<CredentialProxy> = None;

        if let (Some(rt), Some(secrets), Some(audit)) = (
            self.runtime_config.as_ref(),
            self.secrets.as_ref(),
            self.audit_store.as_ref(),
        ) {
            match build_invocation_egress_plan(
                &task.agent.secrets,
                &task.step_secrets,
                &task.agent.egress.allow,
                &rt.egress.ceiling,
                &rt.credentials,
            ) {
                Ok(plan) => {
                    extra_env.extend(plan.sentinel_env);
                    for secret_name in &plan.bound_secret_names {
                        // A secret that cannot be read cannot be registered for redaction,
                        // so the attempt stops before the Sandbox could print it.
                        let bytes = match secrets.get_secret(secret_name).await {
                            Ok(Some(bytes)) => bytes,
                            Ok(None) => continue,
                            Err(err) => {
                                let fail = InvocationFailure::new(
                                    FailureClass::Infra,
                                    FailureCode::InternalError,
                                    format!("failed reading bound secret '{secret_name}': {err}"),
                                );
                                return self.fail_attempt_before_sandbox(inv, fail).await;
                            }
                        };
                        audit.register_redacted_secret(bytes.expose_bytes());
                        if let Ok(text) = std::str::from_utf8(bytes.expose_bytes())
                            && !text.is_empty()
                        {
                            raw_secrets_to_redact.push(text.to_owned());
                        }
                    }
                    let dialer: Arc<dyn Dialer> = self
                        .proxy_dialer
                        .clone()
                        .unwrap_or_else(|| Arc::new(ProductionSsrfDialer::new()));
                    match CredentialProxy::new(CredentialProxyConfig {
                        flow_run_id: task.flow_run_id.clone(),
                        invocation_id: inv.id.clone(),
                        policy: plan.policy,
                        secrets: Arc::clone(secrets),
                        dialer,
                        audit_store: Arc::clone(audit),
                        state_store: Some(Arc::clone(&self.state)),
                        upstream_tls_config: self.proxy_upstream_tls.clone(),
                    }) {
                        Ok(proxy) => {
                            for raw in &raw_secrets_to_redact {
                                proxy.register_redacted_secret(raw);
                            }
                            proxy_opt = Some(proxy);
                        }
                        Err(err) => {
                            let fail = InvocationFailure::new(
                                FailureClass::Infra,
                                FailureCode::InternalError,
                                format!("failed initializing CredentialProxy: {err}"),
                            );
                            return self.fail_attempt_before_sandbox(inv, fail).await;
                        }
                    }
                }
                Err(err) => {
                    let fail = InvocationFailure::new(
                        FailureClass::Policy,
                        FailureCode::InternalError,
                        format!("invalid egress policy for step '{}': {err}", task.step_id),
                    );
                    return self.fail_attempt_before_sandbox(inv, fail).await;
                }
            }
        }

        let caller_context = CallerContext {
            flow_run_id: task.flow_run_id.clone(),
            invocation_id: inv.id.clone(),
            attempt,
            agent_name: task.agent.name.clone(),
            call_chain: vec![task.agent.name.clone()],
            depth: 0,
            deadline: Instant::now() + task.agent.timeout.min(MAX_DEADLINE_OFFSET),
            workspace_lease: task.workspace_lease.clone(),
            workspace_block_path: task
                .workspace_lease
                .as_ref()
                .map(|lease| lease.image_path().to_path_buf()),
            policy: task.consult_policy.clone(),
            bundle: Arc::clone(&task.bundle),
            flow: Arc::clone(&task.flow),
            parent_cancel: step_cancel.clone(),
        };

        let default_vmm = VmmConfig::default();
        let vmm_cfg = self
            .runtime_config
            .as_ref()
            .map_or(&default_vmm, |rt| &rt.vmm);
        let timeouts = SandboxTimeouts {
            boot_timeout: vmm_cfg.boot_timeout,
            heartbeat_timeout: vmm_cfg.heartbeat_timeout,
            execution_timeout: task.agent.timeout,
            teardown_grace: vmm_cfg.teardown_grace,
        };

        let cancel_code_fn = || resolve_cancel_code(run_cancel, cancel_reason);
        let sbx_ctx = SandboxRunContext {
            state: &self.state,
            objects: &self.objects,
            backend: &self.backend,
            sandboxes_dir: &self.sandboxes_dir,
            flow_name: &task.flow_name,
            agent: &task.agent,
            input: &task.input,
            rendered_prompt: &task.rendered_prompt,
            extra_staged_files: &task.extra_staged_files,
            extra_args: &task.extra_args,
            extra_env: &extra_env,
            workspace_lease: task.workspace_lease.as_ref(),
            workspace_mode: task.workspace_mode,
            proxy: proxy_opt.as_ref(),
            consult_router: Some(consult_router),
            caller_context: Some(caller_context),
            observability: self.observability.as_ref(),
            price_table: self.price_table.as_deref(),
            active_sandboxes: Some(self.active_sandboxes.as_ref()),
            completed_proxy_totals: Some(self.completed_proxy_totals.as_ref()),
            timeouts,
            raw_secrets_to_redact: &raw_secrets_to_redact,
            sandbox_id: &sandbox_id,
            cancel: step_cancel,
            cancel_code_fn: &cancel_code_fn,
        };

        match run_sandbox_invocation(&sbx_ctx, &mut inv).await {
            Ok((output, artifacts)) => {
                inv.status = InvocationStatus::Succeeded;
                inv.output_json = Some(output.clone());
                inv.finished_at = Some(Utc::now());
                let _ = self.state.upsert_invocation(inv.clone()).await;
                if let Some(ref obs) = self.observability {
                    record_invocation_observability(obs, &task.flow_name, &task.trace_id, &inv);
                }
                AttemptOutcome::Succeeded {
                    inv,
                    output,
                    artifacts,
                }
            }
            Err(mut fail) => {
                fail.detail = scrub_text_and_secrets(&fail.detail, &raw_secrets_to_redact);
                fail.log_tail = scrub_text_and_secrets(&fail.log_tail, &raw_secrets_to_redact);
                let recent_denials = proxy_opt
                    .as_ref()
                    .map(CredentialProxy::recent_egress_denials)
                    .unwrap_or_default();
                inv.diagnostic_bundle_key = persist_diagnostic_bundle(
                    &self.objects,
                    &inv,
                    &fail,
                    &raw_secrets_to_redact,
                    recent_denials,
                )
                .await
                .ok();
                inv.status = if fail.failure_class == FailureClass::Cancelled {
                    InvocationStatus::Cancelled
                } else if fail.failure_code == FailureCode::ExecutionTimeout {
                    InvocationStatus::TimedOut
                } else {
                    InvocationStatus::Failed
                };
                inv.exit_code = fail.exit_code;
                inv.signal = fail.signal;
                inv.failure_class = Some(fail.failure_class);
                inv.failure_code = Some(fail.failure_code);
                inv.error_message = Some(fail.detail.clone());
                inv.finished_at = Some(Utc::now());
                let _ = self.state.upsert_invocation(inv.clone()).await;
                if let Some(ref obs) = self.observability {
                    record_invocation_observability(obs, &task.flow_name, &task.trace_id, &inv);
                }
                AttemptOutcome::Failed {
                    inv: Some(inv),
                    fail,
                }
            }
        }
    }

    async fn handle_action_step(
        &self,
        run: &FlowRunRecord,
        step: &FlowStep,
        cel_ctx: &CelContext,
        event: Option<&TriggerEvent>,
    ) -> Result<ActionStepOutcome, InvocationFailure> {
        // ADR-0001: Target scope (`repo`, `pr_number`, `commit_sha`) MUST bind strictly from
        // trusted Trigger Event / operator input context — NEVER from untrusted `steps.*` output.
        for (field, expr) in &step.target {
            if expr.contains("steps.") {
                return Err(InvocationFailure::new(
                    FailureClass::Policy,
                    FailureCode::InternalError,
                    format!(
                        "action step '{}' target.{field} references untrusted step output ('{expr}'); target must bind strictly from trusted Trigger Event context (ADR-0001)",
                        step.id
                    ),
                ));
            }
        }

        let trusted_event_json = event
            .and_then(|e| serde_json::to_value(e).ok())
            .unwrap_or_else(|| Value::Object(JsonMap::new()));
        let trusted_target_ctx = CelContext::new()
            .with_event(trusted_event_json)
            .with_input(run.input_json.clone());

        let connector_expr = step.connector.as_deref().unwrap_or("http");
        let connector = if connector_expr.trim() == "event.connector" {
            eval_string(connector_expr, &trusted_target_ctx).unwrap_or_else(|_| {
                event.map_or_else(|| "manual".to_owned(), |e| e.connector.clone())
            })
        } else {
            connector_expr.to_owned()
        };
        let capability = step
            .capability
            .clone()
            .unwrap_or_else(|| "action.exec".to_owned());

        let target_json = evaluate_cel_map(&step.target, &trusted_target_ctx, &step.id, "target")?;
        let params_json = evaluate_cel_map(&step.params, cel_ctx, &step.id, "params")?;
        let approval = step.approval.unwrap_or(ActionApproval::Auto);

        let credential_profile = step
            .credential_by_connector
            .get(&connector)
            .cloned()
            .or_else(|| step.credential.clone());

        if let Some(executor) = &self.action_executor {
            let spec = ActionDispatchSpec {
                flow_run_id: run.id.clone(),
                step_id: step.id.clone(),
                connector,
                capability,
                credential_profile,
                approval,
                target: target_json,
                params: params_json,
            };
            let outcome = executor.dispatch(spec).await.map_err(|err| {
                let class = if err.is_policy() {
                    FailureClass::Policy
                } else {
                    FailureClass::Connector
                };
                InvocationFailure::new(
                    class,
                    FailureCode::InternalError,
                    format!("host action step '{}' failed: {err}", step.id),
                )
            })?;
            return match outcome {
                ActionDispatchOutcome::WaitingApproval { record } => {
                    if let Some(ref obs) = self.observability {
                        let payload = serde_json::to_value(&record).unwrap_or_else(|_| {
                            json!({
                                "id": record.id.as_str(),
                                "flow_run_id": record.flow_run_id.as_str(),
                                "status": record.status,
                            })
                        });
                        let _ = obs.publish_event("action.waiting_approval", payload);
                    }
                    Ok(ActionStepOutcome::WaitingApproval)
                }
                ActionDispatchOutcome::DryRun { record } => Ok(ActionStepOutcome::Completed(
                    record
                        .result_json
                        .unwrap_or_else(|| json!({ "dry_run": true })),
                )),
                ActionDispatchOutcome::Executed { outcome, .. } => {
                    Ok(ActionStepOutcome::Completed(outcome.result))
                }
            };
        }

        self.record_fallback_action_step(
            run,
            step,
            connector,
            capability,
            approval,
            target_json,
            params_json,
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "fallback action persistence helper carries evaluated action step fields"
    )]
    async fn record_fallback_action_step(
        &self,
        run: &FlowRunRecord,
        step: &FlowStep,
        connector: String,
        capability: String,
        approval: ActionApproval,
        target_json: Value,
        params_json: Value,
    ) -> Result<ActionStepOutcome, InvocationFailure> {
        let now = Utc::now();
        let status = match approval {
            ActionApproval::RequireHuman => ActionStatus::WaitingApproval,
            ActionApproval::DryRun => ActionStatus::Succeeded,
            ActionApproval::Auto => ActionStatus::Pending,
        };
        let action_id = ActionId::new();
        let dry_run_result = (approval == ActionApproval::DryRun).then(|| {
            json!({
                "dry_run": true,
                "connector": connector,
                "capability": capability,
                "target": target_json,
                "params": params_json
            })
        });
        let record = ActionRecord {
            id: action_id.clone(),
            flow_run_id: run.id.clone(),
            step_id: step.id.clone(),
            connector,
            capability,
            status,
            target_json: target_json.clone(),
            params_json: params_json.clone(),
            idempotency_key: format!("{}:{}", run.id, step.id),
            result_json: dry_run_result.clone(),
            error_message: None,
            created_at: now,
            updated_at: now,
        };
        self.state.upsert_action(record).await.map_err(|err| {
            InvocationFailure::new(
                FailureClass::Infra,
                FailureCode::InternalError,
                format!("failed recording action step '{}': {err}", step.id),
            )
        })?;

        match approval {
            ActionApproval::RequireHuman => Ok(ActionStepOutcome::WaitingApproval),
            ActionApproval::DryRun => Ok(ActionStepOutcome::Completed(
                dry_run_result.unwrap_or_else(|| json!({"dry_run": true})),
            )),
            ActionApproval::Auto => Ok(ActionStepOutcome::Completed(json!({
                "action_id": action_id,
                "status": "pending",
                "target": target_json,
                "params": params_json
            }))),
        }
    }
}

enum StepState {
    Pending,
    Running,
    WaitingApproval,
    Succeeded {
        output: Value,
        artifacts: Vec<ArtifactRecord>,
        is_invocation: bool,
    },
    Skipped,
    Failed,
    Cancelled,
}

enum ActionStepOutcome {
    WaitingApproval,
    Completed(Value),
}

struct PreparedStepTask {
    flow_run_id: FlowRunId,
    flow_name: String,
    trace_id: String,
    step_id: String,
    agent: ma_core::manifest::AgentManifest,
    input: Value,
    rendered_prompt: String,
    extra_staged_files: Vec<(String, Vec<u8>)>,
    extra_args: Vec<String>,
    extra_env: Vec<(String, String)>,
    step_secrets: BTreeMap<String, String>,
    workspace_lease: Option<WorkspaceLease>,
    workspace_mode: WorkspaceMode,
    queue_wait_ms: u64,
    image_prep_ms: u64,
    consult_policy: EffectiveConsultationPolicy,
    bundle: Arc<ManifestBundle>,
    flow: Arc<FlowManifest>,
    retries: Option<RetryPolicy>,
}

struct StepTaskResult {
    step_id: String,
    invocations: Vec<InvocationRecord>,
    outcome: Result<(Value, Vec<ArtifactRecord>), InvocationFailure>,
}

enum AttemptOutcome {
    Succeeded {
        inv: InvocationRecord,
        output: Value,
        artifacts: Vec<ArtifactRecord>,
    },
    Failed {
        inv: Option<InvocationRecord>,
        fail: InvocationFailure,
    },
}

fn eval_workspace_string(
    expr_opt: Option<&str>,
    trusted_ctx: &CelContext,
    step_id: &str,
    field: &str,
) -> Result<String, InvocationFailure> {
    let expr = expr_opt.ok_or_else(|| {
        InvocationFailure::new(
            FailureClass::Connector,
            FailureCode::WorkspacePrepFailed,
            format!("step '{step_id}' git workspace missing required field '{field}'"),
        )
    })?;
    eval_string(expr, trusted_ctx).map_err(|err| {
        InvocationFailure::new(
            FailureClass::Connector,
            FailureCode::WorkspacePrepFailed,
            format!("step '{step_id}' workspace.{field} CEL '{expr}' failed: {err}"),
        )
    })
}

#[expect(
    clippy::cast_precision_loss,
    reason = "millisecond phase timings fit comfortably within f64 mantissa precision"
)]
fn record_invocation_observability(
    obs: &ObservabilityService,
    flow_name: &str,
    trace_id_hex: &str,
    inv: &InvocationRecord,
) {
    let mut labels = BTreeMap::new();
    labels.insert("flow".to_owned(), flow_name.to_owned());
    labels.insert("agent".to_owned(), inv.agent_name.clone());
    labels.insert(
        "status".to_owned(),
        format!("{:?}", inv.status).to_ascii_lowercase(),
    );
    let _ = obs
        .prometheus()
        .inc_counter("micro_agents_invocations_total", &labels, 1);

    let now = Utc::now();
    for (phase, val) in [
        ("queue_wait", inv.phase_timings.queue_wait_ms),
        ("image_prep", inv.phase_timings.image_prep_ms),
        ("workspace_prep", inv.phase_timings.workspace_prep_ms),
        ("boot", inv.phase_timings.boot_ms),
        ("exec", inv.phase_timings.exec_ms),
        ("harvest", inv.phase_timings.harvest_ms),
        ("teardown", inv.phase_timings.teardown_ms),
    ] {
        if let Some(ms) = val {
            let mut phase_labels = BTreeMap::new();
            phase_labels.insert("flow".to_owned(), flow_name.to_owned());
            phase_labels.insert("agent".to_owned(), inv.agent_name.clone());
            phase_labels.insert("phase".to_owned(), phase.to_owned());
            let _ = obs.prometheus().observe_histogram(
                "micro_agents_invocation_phase_duration_seconds",
                &phase_labels,
                (ms as f64) / 1000.0,
            );
            obs.metrics_store().try_record(MetricSample {
                timestamp: now,
                name: format!("invocation_{phase}_ms"),
                labels: phase_labels,
                value: ms as f64,
            });
        }
    }

    if let Some(exporter) = obs.otlp_exporter().cloned() {
        let trace_id = TraceId::from_hex(trace_id_hex).unwrap_or_else(|_| TraceId::generate());
        let start_ns = inv
            .started_at
            .unwrap_or(inv.created_at)
            .timestamp_nanos_opt()
            .and_then(|n| u64::try_from(n).ok())
            .unwrap_or(0);
        let end_ns = inv
            .finished_at
            .unwrap_or(now)
            .timestamp_nanos_opt()
            .and_then(|n| u64::try_from(n).ok())
            .unwrap_or(start_ns);
        let mut attrs = BTreeMap::new();
        attrs.insert("micro_agents.flow".to_owned(), flow_name.to_owned());
        attrs.insert("micro_agents.agent".to_owned(), inv.agent_name.clone());
        attrs.insert("micro_agents.step".to_owned(), inv.step_id.clone());
        attrs.insert(
            "micro_agents.status".to_owned(),
            format!("{:?}", inv.status).to_ascii_lowercase(),
        );
        if let Some(ref llm) = inv.llm_usage {
            attrs.insert(
                "micro_agents.llm_usage_source".to_owned(),
                llm.llm_usage_source.clone(),
            );
            attrs.insert(
                "micro_agents.llm_total_tokens".to_owned(),
                llm.total_tokens.to_string(),
            );
        }
        let span = OtlpSpan {
            trace_id,
            span_id: SpanId::generate(),
            parent_span_id: None,
            name: format!("invocation:{}", inv.agent_name),
            kind: SpanKind::Internal,
            start_time_unix_nano: start_ns,
            end_time_unix_nano: end_ns,
            attributes: attrs,
            links: Vec::new(),
            status_code: if inv.status == InvocationStatus::Succeeded {
                SpanStatusCode::Ok
            } else {
                SpanStatusCode::Error
            },
            status_message: inv.error_message.clone(),
        };
        tokio::spawn(async move {
            if let Err(err) = exporter.export_spans(&[span]).await {
                tracing::debug!(%err, "opt-in OTLP span export failed");
            }
        });
    }
}

fn validate_root_direct_inputs(
    bundle: &ManifestBundle,
    flow: &FlowManifest,
    input: &Value,
) -> Result<(), FlowError> {
    for step in &flow.steps {
        if step.kind == StepKind::Invocation && step.depends_on.is_empty() && step.inputs.is_empty()
        {
            let agent_ref = step.agent.as_deref().ok_or_else(|| {
                FlowError::new(ErrorKind::Runtime(format!(
                    "step '{}' missing agent reference",
                    step.id
                )))
            })?;
            let agent = bundle.resolve_agent(agent_ref).ok_or_else(|| {
                FlowError::new(ErrorKind::NotFound(format!(
                    "agent '{agent_ref}' in flow '{}'",
                    flow.name
                )))
            })?;
            validate_json_against_schema(&agent.input_schema, input).map_err(|msg| {
                FlowError::new(ErrorKind::InvalidInput(format!(
                    "input violates '{}@{}' input_schema: {msg}",
                    agent.name, agent.version
                )))
            })?;
        }
    }
    Ok(())
}

fn evaluate_concurrency_key(
    flow: &FlowManifest,
    input: &Value,
    event: Option<&TriggerEvent>,
) -> Result<Option<String>, FlowError> {
    let Some(cfg) = &flow.concurrency else {
        return Ok(None);
    };
    let event_json = event
        .and_then(|e| serde_json::to_value(e).ok())
        .unwrap_or_else(|| Value::Object(JsonMap::new()));
    let ctx = CelContext::new()
        .with_event(event_json)
        .with_input(input.clone());
    let key = eval_string(&cfg.group, &ctx).map_err(|err| {
        FlowError::new(ErrorKind::InvalidInput(format!(
            "flow '{}' concurrency.group '{}' failed: {err}",
            flow.name, cfg.group
        )))
    })?;
    Ok(Some(key))
}

fn evaluate_step_inputs(
    step: &FlowStep,
    cel_ctx: &CelContext,
    fallback_input: &Value,
) -> Result<Value, InvocationFailure> {
    if step.inputs.is_empty() {
        return Ok(fallback_input.clone());
    }
    evaluate_cel_map(&step.inputs, cel_ctx, &step.id, "inputs")
}

fn evaluate_cel_map(
    exprs: &BTreeMap<String, String>,
    cel_ctx: &CelContext,
    step_id: &str,
    field_name: &str,
) -> Result<Value, InvocationFailure> {
    let mut out = JsonMap::with_capacity(exprs.len());
    for (k, expr) in exprs {
        let val = eval_json(expr, cel_ctx).map_err(|err| {
            InvocationFailure::new(
                FailureClass::Agent,
                FailureCode::InternalError,
                format!("step '{step_id}' {field_name}.{k} CEL '{expr}' failed: {err}"),
            )
        })?;
        out.insert(k.clone(), val);
    }
    Ok(Value::Object(out))
}

fn compute_retry_delay(
    backoff: BackoffKind,
    attempt: u32,
    base: Duration,
    max: Duration,
) -> Duration {
    match backoff {
        BackoffKind::Fixed => base.min(max),
        BackoffKind::Exponential => {
            let shift = attempt.saturating_sub(1).min(30);
            let multiplier = 1_u32.checked_shl(shift).unwrap_or(u32::MAX);
            base.saturating_mul(multiplier).min(max)
        }
    }
}

fn resolve_cancel_code(
    run_cancel: &CancellationToken,
    cancel_reason: &Arc<Mutex<Option<CancelReason>>>,
) -> FailureCode {
    if run_cancel.is_cancelled() {
        cancel_reason
            .lock()
            .unwrap_or(CancelReason::UserCancelled)
            .failure_code()
    } else {
        // Cancelled internally due to sibling fail_fast.
        FailureCode::UserCancelled
    }
}

fn collect_final_flow_output(
    flow: &FlowManifest,
    states: &BTreeMap<String, StepState>,
) -> Option<Value> {
    let succeeded_invocations: Vec<(&str, &Value)> = flow
        .steps
        .iter()
        .filter_map(|step| match states.get(&step.id) {
            Some(StepState::Succeeded {
                output,
                is_invocation: true,
                ..
            }) => Some((step.id.as_str(), output)),
            _ => None,
        })
        .collect();

    if succeeded_invocations.is_empty() {
        return None;
    }
    if succeeded_invocations.len() == 1 {
        return Some(succeeded_invocations[0].1.clone());
    }

    // Identify sink invocation steps (no other succeeded invocation step depends on them).
    let depended_by_inv: BTreeSet<&str> = flow
        .steps
        .iter()
        .filter(|s| {
            matches!(
                states.get(&s.id),
                Some(StepState::Succeeded {
                    is_invocation: true,
                    ..
                })
            )
        })
        .flat_map(|s| s.depends_on.iter().map(String::as_str))
        .collect();

    let sinks: Vec<(&str, &Value)> = succeeded_invocations
        .iter()
        .copied()
        .filter(|(id, _)| !depended_by_inv.contains(id))
        .collect();

    if sinks.len() == 1 {
        return Some(sinks[0].1.clone());
    }

    let mut obj = JsonMap::with_capacity(sinks.len());
    for (id, out) in sinks {
        obj.insert(id.to_owned(), out.clone());
    }
    Some(Value::Object(obj))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn group_lock_entry_is_pruned_after_the_last_holder_and_waiter_leave() {
        let coordinator = Arc::new(ConcurrencyCoordinator::default());

        let (holder_lease, holder_lock) = coordinator.group_lock("flow:key");
        let guard = holder_lock.lock_owned().await;
        let (waiter_lease, waiter_lock) = coordinator.group_lock("flow:key");

        drop((guard, holder_lease));
        assert_eq!(
            coordinator.group_locks.len(),
            1,
            "a waiting run still needs the lock"
        );

        let waiter_guard = waiter_lock.lock_owned().await;
        drop((waiter_guard, waiter_lease));
        assert!(coordinator.group_locks.is_empty());
    }

    #[test]
    fn active_sandboxes_view_shares_the_live_registry() {
        let registry: Arc<DashMap<SandboxId, ActiveSandboxHandle>> = Arc::new(DashMap::new());
        let view = ActiveSandboxes(Arc::clone(&registry));
        assert!(view.is_empty());

        let sandbox_id = SandboxId::new();
        registry.insert(
            sandbox_id.clone(),
            ActiveSandboxHandle {
                sandbox_id: sandbox_id.clone(),
                invocation_id: InvocationId::new(),
                agent_name: "reviewer".to_owned(),
                flow_name: "pr-review".to_owned(),
                pid: None,
                proxy: None,
            },
        );

        let cloned = view.clone();
        assert_eq!(cloned.len(), 1);
        assert!(cloned.contains(&sandbox_id));
        assert_eq!(cloned.ids(), BTreeSet::from([sandbox_id]));
    }
}
