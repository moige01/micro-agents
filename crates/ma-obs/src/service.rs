//! Unified [`ObservabilityService`] facade, bounded SSE event bus with `Last-Event-ID` replay,
//! Runtime alert persistence/broadcast, and structured `/readyz` subsystem health evaluator.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use ma_core::domain::{AlertRecord, ArtifactRecord, FlowRunRecord, InvocationRecord, Page};
use ma_core::ids::{AlertId, FlowRunId, InvocationId, ObjectKey};
use ma_core::traits::{ObjectStore, ResourceProbe, StateStore};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::ObsError;
use crate::logs::{LogBus, LogSubscription};
use crate::otlp::OtlpHttpExporter;
use crate::prometheus::{PrometheusRegistry, RuntimeGaugeSnapshot};
use crate::ring_buffer::{
    ActiveSandboxMeta, HostLiveMetrics, LiveRingBuffer, LiveSample, LiveSnapshot,
    ProxyCountersSnapshot,
};
use crate::rollups::{QuantilePoint, QuantileQuery, SqliteMetricsStore};

/// Canonical alert code: `ma_sec_*` Sentinel Token exfiltration attempt blocked.
pub const ALERT_SENTINEL_EXFILTRATION: &str = "sentinel_exfiltration";

/// Canonical alert code: VMM `spawn_breaker` tripped open on consecutive boot faults.
pub const ALERT_SPAWN_BREAKER_OPEN: &str = "spawn_breaker_open";

/// Canonical alert code: Host memory/CPU pressure brake engaged.
pub const ALERT_HOST_PRESSURE_BRAKE_ACTIVE: &str = "host_pressure_brake_active";

/// Canonical alert code: Connector authentication or token minting failed.
pub const ALERT_CONNECTOR_AUTH_FAILED: &str = "connector_auth_failed";

/// Canonical alert code: Burst queue rejected incoming work due to `max_queue_depth`.
pub const ALERT_CAPACITY_REJECTED_BURST: &str = "capacity_rejected_burst";

/// Canonical alert code: Orphaned VMM process or stale sandbox directory reaped.
pub const ALERT_ORPHAN_REAPED: &str = "orphan_reaped";

/// Default maximum `runtime.db-wal` size (`64 MiB`) before `/readyz` reports degraded SQLite WAL health.
pub const DEFAULT_WAL_MAX_HEALTHY_BYTES: u64 = 64 * 1024 * 1024;

/// Default bounded replay ring size for multiplexed `/api/v1/events/stream` SSE events.
pub const DEFAULT_EVENT_REPLAY_CAPACITY: usize = 512;

/// Default broadcast capacity for `/api/v1/events/stream` SSE subscribers.
pub const DEFAULT_EVENT_BROADCAST_CAPACITY: usize = 1024;

/// Object key `/readyz` probes with a single `head` call, so readiness never lists the whole store.
const READYZ_PROBE_KEY: &str = "_health/readyz";

/// Single structured Runtime event emitted on `/api/v1/events/stream`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuntimeEvent {
    /// Monotonically increasing sequence ID used as SSE `id:` and `Last-Event-ID`.
    pub id: u64,
    /// Event topic (for example `alert.created`, `alert.acked`, `flow_run.updated`).
    pub event_type: String,
    /// UTC timestamp when the event was published.
    pub timestamp: DateTime<Utc>,
    /// JSON event payload.
    pub payload: Value,
}

/// Item yielded by [`EventSubscription::recv`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EventStreamItem {
    /// Normal sequenced Runtime event.
    Event(RuntimeEvent),
    /// Gap notice emitted when `Last-Event-ID` or a slow consumer lagged behind the ring buffer.
    Lagged {
        /// Number of events skipped.
        skipped: u64,
    },
}

struct EventBusInner {
    next_id: u64,
    replay_cap: usize,
    replay: VecDeque<RuntimeEvent>,
    tx: broadcast::Sender<RuntimeEvent>,
}

/// Multiplexed Runtime SSE event bus supporting bounded `Last-Event-ID` replay and lag notices.
#[derive(Clone)]
pub struct EventBus {
    inner: Arc<RwLock<EventBusInner>>,
}

impl Debug for EventBus {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let guard = self.inner.read();
        f.debug_struct("EventBus")
            .field("next_id", &guard.next_id)
            .field("buffered", &guard.replay.len())
            .field("replay_cap", &guard.replay_cap)
            .finish()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new(
            DEFAULT_EVENT_REPLAY_CAPACITY,
            DEFAULT_EVENT_BROADCAST_CAPACITY,
        )
    }
}

impl EventBus {
    /// Creates an [`EventBus`] retaining up to `replay_cap` recent events for `Last-Event-ID` replay.
    #[must_use]
    pub fn new(replay_cap: usize, broadcast_cap: usize) -> Self {
        let (tx, _rx) = broadcast::channel(broadcast_cap.max(1));
        Self {
            inner: Arc::new(RwLock::new(EventBusInner {
                next_id: 1,
                replay_cap: replay_cap.max(1),
                replay: VecDeque::with_capacity(replay_cap.min(crate::INITIAL_REPLAY_ALLOC)),
                tx,
            })),
        }
    }

    /// Publishes a new [`RuntimeEvent`] with the next monotonic sequence ID.
    pub fn publish(&self, event_type: impl Into<String>, payload: Value) -> RuntimeEvent {
        let mut guard = self.inner.write();
        let id = guard.next_id;
        guard.next_id = guard.next_id.saturating_add(1);
        let event = RuntimeEvent {
            id,
            event_type: event_type.into(),
            timestamp: Utc::now(),
            payload,
        };
        if guard.replay.len() >= guard.replay_cap {
            let _ = guard.replay.pop_front();
        }
        guard.replay.push_back(event.clone());
        let _ = guard.tx.send(event.clone());
        event
    }

    /// Subscribes to live events, replaying buffered events newer than `last_event_id`.
    ///
    /// If `last_event_id` predates the oldest event still in the replay ring, the returned
    /// [`EventSubscription`] yields [`EventStreamItem::Lagged`] before replaying available events.
    #[must_use]
    pub fn subscribe(&self, last_event_id: Option<u64>) -> EventSubscription {
        let guard = self.inner.read();
        let rx = guard.tx.subscribe();
        let mut pending = VecDeque::new();
        let mut last_replayed_id = last_event_id.unwrap_or(0);

        if let Some(after_id) = last_event_id {
            if after_id >= guard.next_id {
                // The ID comes from before a daemon restart reset the sequence: replay everything
                // still buffered and flag the gap instead of filtering out every new event.
                pending.push_back(EventStreamItem::Lagged { skipped: 0 });
                last_replayed_id = 0;
                for ev in &guard.replay {
                    last_replayed_id = ev.id;
                    pending.push_back(EventStreamItem::Event(ev.clone()));
                }
                return EventSubscription {
                    pending,
                    last_replayed_id,
                    rx,
                };
            }
            if let Some(oldest) = guard.replay.front()
                && after_id.saturating_add(1) < oldest.id
            {
                let skipped = oldest.id.saturating_sub(after_id.saturating_add(1));
                pending.push_back(EventStreamItem::Lagged { skipped });
            }
            for ev in &guard.replay {
                if ev.id > after_id {
                    last_replayed_id = ev.id;
                    pending.push_back(EventStreamItem::Event(ev.clone()));
                }
            }
        }

        EventSubscription {
            pending,
            last_replayed_id,
            rx,
        }
    }
}

/// Active subscription to [`EventBus`] yielding replay items followed by live broadcast events.
pub struct EventSubscription {
    pending: VecDeque<EventStreamItem>,
    last_replayed_id: u64,
    rx: broadcast::Receiver<RuntimeEvent>,
}

impl Debug for EventSubscription {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventSubscription")
            .field("pending_replay", &self.pending.len())
            .field("last_replayed_id", &self.last_replayed_id)
            .finish_non_exhaustive()
    }
}

impl EventSubscription {
    /// Receives the next replayed or live [`EventStreamItem`], returning `None` if the bus closed.
    pub async fn recv(&mut self) -> Option<EventStreamItem> {
        if let Some(item) = self.pending.pop_front() {
            return Some(item);
        }
        loop {
            match self.rx.recv().await {
                Ok(ev) => {
                    if ev.id <= self.last_replayed_id {
                        continue;
                    }
                    self.last_replayed_id = ev.id;
                    return Some(EventStreamItem::Event(ev));
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    return Some(EventStreamItem::Lagged { skipped });
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
}

/// Structured readiness check entry for an individual Runtime subsystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubsystemHealth {
    /// `true` when this subsystem is healthy and ready to accept work.
    pub ok: bool,
    /// Optional human-readable diagnostic detail.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Comprehensive structured readiness report evaluated for `/readyz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyzReport {
    /// Overall readiness boolean (`true` only when every subsystem is healthy).
    pub ready: bool,
    /// VMM backend status (`fake`, `firecracker`, `vz`).
    pub vmm_backend: SubsystemHealth,
    /// VMM `spawn_breaker` circuit breaker status.
    pub spawn_breaker: SubsystemHealth,
    /// Host memory/CPU pressure brake status.
    pub pressure_brake: SubsystemHealth,
    /// SQLite WAL accessibility and size threshold status.
    pub sqlite_wal: SubsystemHealth,
    /// Object Store reachability status.
    pub object_store: SubsystemHealth,
    /// Registered Connectors health status.
    pub connectors: SubsystemHealth,
    /// Current `state/runtime.db-wal` size in bytes.
    pub wal_size_bytes: u64,
}

/// Materialized Flow Run inspection view returned after dropping SQLite read transactions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowRunInspection {
    /// Persisted Flow Run record.
    pub flow_run: FlowRunRecord,
    /// All Invocations belonging to this Flow Run.
    pub invocations: Vec<InvocationRecord>,
    /// All Artifacts produced by this Flow Run.
    pub artifacts: Vec<ArtifactRecord>,
}

/// Materialized Invocation inspection view returned after dropping SQLite read transactions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvocationInspection {
    /// Persisted Invocation record.
    pub invocation: InvocationRecord,
    /// Artifacts produced specifically by this Invocation.
    pub artifacts: Vec<ArtifactRecord>,
    /// Whether this Invocation currently has an active live Port `5004` log stream.
    pub has_live_logs: bool,
}

/// Static configuration for [`ObservabilityService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservabilityServiceConfig {
    /// Active VMM backend identifier reported in `/readyz`.
    pub vmm_backend_name: String,
    /// Maximum healthy `runtime.db-wal` size in bytes before `/readyz` marks SQLite WAL unhealthy.
    pub wal_max_healthy_bytes: u64,
}

impl Default for ObservabilityServiceConfig {
    fn default() -> Self {
        Self {
            vmm_backend_name: "fake".to_owned(),
            wal_max_healthy_bytes: DEFAULT_WAL_MAX_HEALTHY_BYTES,
        }
    }
}

#[derive(Debug, Default)]
struct HealthSignals {
    vmm_healthy: bool,
    vmm_detail: Option<String>,
    spawn_breaker_open: bool,
    spawn_breaker_detail: Option<String>,
    connectors: BTreeMap<String, (bool, Option<String>)>,
}

struct ServiceInner {
    state: Arc<dyn StateStore>,
    objects: Arc<dyn ObjectStore>,
    probe: Arc<dyn ResourceProbe>,
    ring_buffer: LiveRingBuffer,
    metrics: SqliteMetricsStore,
    prometheus: PrometheusRegistry,
    log_bus: LogBus,
    event_bus: EventBus,
    otlp: Option<OtlpHttpExporter>,
    config: ObservabilityServiceConfig,
    health: RwLock<HealthSignals>,
}

/// Required stores and probes an [`ObservabilityService`] reads from.
///
/// Passed to [`ObservabilityService::builder`]; also convertible from a
/// `(state, objects, probe, metrics)` tuple.
#[derive(Clone)]
pub struct ObservabilityDeps {
    /// Persistent Runtime state (Flow Runs, Invocations, Artifacts, alerts).
    pub state: Arc<dyn StateStore>,
    /// Object Store probed by `/readyz`.
    pub objects: Arc<dyn ObjectStore>,
    /// Host and per-sandbox resource probe sampled into the live ring buffer.
    pub probe: Arc<dyn ResourceProbe>,
    /// Time-partitioned SQLite rollup store backing timeseries queries.
    pub metrics: SqliteMetricsStore,
}

impl Debug for ObservabilityDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservabilityDeps")
            .field("metrics", &self.metrics)
            .finish_non_exhaustive()
    }
}

impl
    From<(
        Arc<dyn StateStore>,
        Arc<dyn ObjectStore>,
        Arc<dyn ResourceProbe>,
        SqliteMetricsStore,
    )> for ObservabilityDeps
{
    fn from(
        (state, objects, probe, metrics): (
            Arc<dyn StateStore>,
            Arc<dyn ObjectStore>,
            Arc<dyn ResourceProbe>,
            SqliteMetricsStore,
        ),
    ) -> Self {
        Self {
            state,
            objects,
            probe,
            metrics,
        }
    }
}

/// Builder for [`ObservabilityService`], created by [`ObservabilityService::builder`].
///
/// Every optional part defaults to a fresh in-memory instance (or none, for OTLP) when its
/// setter is not called.
pub struct ObservabilityServiceBuilder {
    deps: ObservabilityDeps,
    config: ObservabilityServiceConfig,
    ring_buffer: Option<LiveRingBuffer>,
    prometheus: Option<PrometheusRegistry>,
    log_bus: Option<LogBus>,
    event_bus: Option<EventBus>,
    otlp: Option<OtlpHttpExporter>,
}

impl Debug for ObservabilityServiceBuilder {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservabilityServiceBuilder")
            .field("deps", &self.deps)
            .field("config", &self.config)
            .field("ring_buffer", &self.ring_buffer)
            .field("prometheus", &self.prometheus)
            .field("log_bus", &self.log_bus)
            .field("event_bus", &self.event_bus)
            .field("otlp_enabled", &self.otlp.is_some())
            .finish()
    }
}

impl ObservabilityServiceBuilder {
    /// Sets the static [`ObservabilityServiceConfig`] (defaults to [`ObservabilityServiceConfig::default`]).
    #[must_use]
    pub fn config(mut self, config: ObservabilityServiceConfig) -> Self {
        self.config = config;
        self
    }

    /// Sets the in-memory live [`LiveRingBuffer`] (for custom byte budgets).
    #[must_use]
    pub fn ring_buffer(mut self, ring_buffer: LiveRingBuffer) -> Self {
        self.ring_buffer = Some(ring_buffer);
        self
    }

    /// Sets the [`PrometheusRegistry`] (for custom `max_metric_series` bounds).
    #[must_use]
    pub fn prometheus(mut self, prometheus: PrometheusRegistry) -> Self {
        self.prometheus = Some(prometheus);
        self
    }

    /// Sets the live Port `5004` [`LogBus`].
    #[must_use]
    pub fn log_bus(mut self, log_bus: LogBus) -> Self {
        self.log_bus = Some(log_bus);
        self
    }

    /// Sets the multiplexed SSE [`EventBus`].
    #[must_use]
    pub fn event_bus(mut self, event_bus: EventBus) -> Self {
        self.event_bus = Some(event_bus);
        self
    }

    /// Attaches an opt-in host-only [`OtlpHttpExporter`].
    #[must_use]
    pub fn otlp_exporter(mut self, exporter: OtlpHttpExporter) -> Self {
        self.otlp = Some(exporter);
        self
    }

    /// Builds the [`ObservabilityService`], filling unset parts with their defaults.
    #[must_use]
    pub fn build(self) -> ObservabilityService {
        let ObservabilityDeps {
            state,
            objects,
            probe,
            metrics,
        } = self.deps;
        ObservabilityService {
            inner: Arc::new(ServiceInner {
                state,
                objects,
                probe,
                ring_buffer: self.ring_buffer.unwrap_or_default(),
                metrics,
                prometheus: self.prometheus.unwrap_or_default(),
                log_bus: self.log_bus.unwrap_or_default(),
                event_bus: self.event_bus.unwrap_or_default(),
                otlp: self.otlp,
                config: self.config,
                health: RwLock::new(HealthSignals {
                    vmm_healthy: true,
                    vmm_detail: None,
                    spawn_breaker_open: false,
                    spawn_breaker_detail: None,
                    connectors: BTreeMap::new(),
                }),
            }),
        }
    }
}

/// Unified observability facade powering CLI, Operator API, Web Dashboard, `/metrics`, and `/readyz`.
///
/// Clones share all state, including the health signals behind `/readyz`.
///
/// # Examples
///
/// ```no_run
/// # fn demo(deps: ma_obs::service::ObservabilityDeps) {
/// use ma_obs::service::{EventBus, ObservabilityService, ObservabilityServiceConfig};
///
/// let svc = ObservabilityService::builder(deps)
///     .config(ObservabilityServiceConfig::default())
///     .event_bus(EventBus::new(64, 64))
///     .build();
/// let _event = svc.publish_event("demo", serde_json::json!({}));
/// # }
/// ```
#[derive(Clone)]
pub struct ObservabilityService {
    inner: Arc<ServiceInner>,
}

impl Debug for ObservabilityService {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservabilityService")
            .field("vmm_backend", &self.inner.config.vmm_backend_name)
            .field("otlp_enabled", &self.inner.otlp.is_some())
            .finish_non_exhaustive()
    }
}

impl ObservabilityService {
    /// Starts an [`ObservabilityServiceBuilder`] over the required stores and probe.
    #[must_use]
    pub fn builder(deps: impl Into<ObservabilityDeps>) -> ObservabilityServiceBuilder {
        ObservabilityServiceBuilder {
            deps: deps.into(),
            config: ObservabilityServiceConfig::default(),
            ring_buffer: None,
            prometheus: None,
            log_bus: None,
            event_bus: None,
            otlp: None,
        }
    }

    /// Borrows the underlying [`SqliteMetricsStore`] (`1m` weekly + `1h` rollups).
    #[must_use]
    pub fn metrics_store(&self) -> &SqliteMetricsStore {
        &self.inner.metrics
    }

    /// Borrows the low-cardinality [`PrometheusRegistry`].
    #[must_use]
    pub fn prometheus(&self) -> &PrometheusRegistry {
        &self.inner.prometheus
    }

    /// Borrows the live Port `5004` [`LogBus`].
    #[must_use]
    pub fn log_bus(&self) -> &LogBus {
        &self.inner.log_bus
    }

    /// Borrows the multiplexed SSE [`EventBus`].
    #[must_use]
    pub fn event_bus(&self) -> &EventBus {
        &self.inner.event_bus
    }

    /// Borrows the optional host-only [`OtlpHttpExporter`].
    #[must_use]
    pub fn otlp_exporter(&self) -> Option<&OtlpHttpExporter> {
        self.inner.otlp.as_ref()
    }

    /// Samples [`ResourceProbe`] and proxy counters into the Tier 1 in-memory ring buffer.
    #[must_use]
    pub fn sample_live_once(
        &self,
        active_sandboxes: &[ActiveSandboxMeta],
        proxy_totals: ProxyCountersSnapshot,
    ) -> LiveSample {
        self.inner.ring_buffer.sample_from_probe(
            self.inner.probe.as_ref(),
            active_sandboxes,
            proxy_totals,
            Utc::now(),
        )
    }

    /// Returns the latest live fleet snapshot from the Tier 1 in-memory ring buffer, sampling
    /// the host probe on demand if the ring buffer is empty.
    #[must_use]
    pub fn live_snapshot(&self) -> LiveSnapshot {
        if let Some(snap) = self.inner.ring_buffer.snapshot() {
            return snap;
        }
        let host = HostLiveMetrics::from(self.inner.probe.host_snapshot());
        LiveSnapshot {
            sampled_at: Utc::now(),
            host,
            active_sandboxes: Vec::new(),
            proxy_totals: ProxyCountersSnapshot::default(),
            history_samples: 0,
            ring_buffer_bytes: 0,
        }
    }

    /// Queries rolled-up timeseries buckets with exact merged fixed-bucket quantiles.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if SQLite rollup queries fail.
    pub async fn query_timeseries(
        &self,
        metric: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        step_secs: u64,
        labels_filter: &BTreeMap<String, String>,
    ) -> Result<Vec<QuantilePoint>, ObsError> {
        let pts = self
            .inner
            .metrics
            .query_quantiles(&QuantileQuery {
                metric: metric.to_owned(),
                start,
                end,
                step_secs,
                labels_filter: labels_filter.clone(),
            })
            .await?;
        Ok(pts)
    }

    /// Materializes a complete [`FlowRunInspection`] from `StateStore`, dropping read transactions
    /// before returning so HTTP streaming never pins SQLite WAL snapshots.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if `StateStore` lookups fail.
    pub async fn inspect_flow_run(
        &self,
        id: &FlowRunId,
    ) -> Result<Option<FlowRunInspection>, ObsError> {
        let Some(flow_run) = self.inner.state.get_flow_run(id).await? else {
            return Ok(None);
        };
        let invocations = self.inner.state.list_invocations_for_run(id).await?;
        let artifacts = self.inner.state.list_artifacts_for_run(id).await?;
        Ok(Some(FlowRunInspection {
            flow_run,
            invocations,
            artifacts,
        }))
    }

    /// Materializes an [`InvocationInspection`] from `StateStore` and live [`LogBus`] status.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if `StateStore` lookups fail.
    pub async fn inspect_invocation(
        &self,
        id: &InvocationId,
    ) -> Result<Option<InvocationInspection>, ObsError> {
        let Some(invocation) = self.inner.state.get_invocation(id).await? else {
            return Ok(None);
        };
        let all_artifacts = self
            .inner
            .state
            .list_artifacts_for_run(&invocation.flow_run_id)
            .await?;
        let artifacts = all_artifacts
            .into_iter()
            .filter(|a| a.invocation_id == *id)
            .collect();
        let has_live_logs = self.inner.log_bus.is_live(id);
        Ok(Some(InvocationInspection {
            invocation,
            artifacts,
            has_live_logs,
        }))
    }

    /// Publishes an arbitrary Runtime SSE event onto the multiplexed event bus.
    pub fn publish_event(&self, event_type: impl Into<String>, payload: Value) -> RuntimeEvent {
        self.inner.event_bus.publish(event_type, payload)
    }

    /// Subscribes to the multiplexed Runtime SSE event stream with optional `Last-Event-ID` replay.
    #[must_use]
    pub fn subscribe_events(&self, last_event_id: Option<u64>) -> EventSubscription {
        self.inner.event_bus.subscribe(last_event_id)
    }

    /// Subscribes to an Invocation's live Port `5004` log stream with ring-buffer replay.
    #[must_use]
    pub fn subscribe_logs(&self, invocation_id: &InvocationId) -> Option<LogSubscription> {
        self.inner.log_bus.subscribe(invocation_id)
    }

    /// Persists a Runtime alert to `StateStore` and broadcasts an `alert.created` SSE event.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if `StateStore::insert_alert` fails.
    pub async fn emit_alert(
        &self,
        code: impl Into<String>,
        severity: impl Into<String>,
        message: impl Into<String>,
    ) -> Result<AlertRecord, ObsError> {
        let alert = AlertRecord {
            id: AlertId::new(),
            code: code.into(),
            severity: severity.into(),
            message: message.into(),
            acknowledged: false,
            created_at: Utc::now(),
        };
        self.inner.state.insert_alert(alert.clone()).await?;
        let _ = self.inner.event_bus.publish(
            "alert.created",
            serde_json::to_value(&alert).unwrap_or_else(|_| json!({"id": alert.id.as_str()})),
        );
        Ok(alert)
    }

    /// Lists persisted Runtime alerts using cursor pagination.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if `StateStore::list_alerts` fails.
    pub async fn list_alerts(
        &self,
        cursor: Option<String>,
        limit: usize,
    ) -> Result<Page<AlertRecord>, ObsError> {
        let page = self.inner.state.list_alerts(cursor, limit).await?;
        Ok(page)
    }

    /// Acknowledges a persisted Runtime alert by ID and broadcasts an `alert.acked` SSE event.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if the alert does not exist (`is_not_found()`) or storage fails.
    pub async fn ack_alert(&self, id: &AlertId) -> Result<(), ObsError> {
        self.inner.state.ack_alert(id).await?;
        let _ = self.inner.event_bus.publish(
            "alert.acked",
            json!({
                "id": id.as_str(),
                "acknowledged": true,
            }),
        );
        Ok(())
    }

    /// Updates live VMM backend health status reflected by `/readyz`.
    pub fn set_vmm_health(&self, healthy: bool, detail: Option<String>) {
        let mut guard = self.inner.health.write();
        guard.vmm_healthy = healthy;
        guard.vmm_detail = detail;
    }

    /// Updates live VMM `spawn_breaker` status reflected by `/readyz`.
    pub fn set_spawn_breaker_open(&self, open: bool, detail: Option<String>) {
        let mut guard = self.inner.health.write();
        guard.spawn_breaker_open = open;
        guard.spawn_breaker_detail = detail;
    }

    /// Updates health for a named Connector reflected by `/readyz`.
    pub fn set_connector_health(
        &self,
        connector: impl Into<String>,
        healthy: bool,
        detail: Option<String>,
    ) {
        self.inner
            .health
            .write()
            .connectors
            .insert(connector.into(), (healthy, detail));
    }

    /// Evaluates live readiness across VMM backend, `spawn_breaker`, pressure brake, SQLite/WAL,
    /// Object Store, and Connectors.
    pub async fn evaluate_readyz(&self) -> ReadyzReport {
        let host = self.inner.probe.host_snapshot();
        let wal_res = self.inner.state.wal_size_bytes().await;
        let obj_res = match ObjectKey::parse(READYZ_PROBE_KEY) {
            Ok(key) => self
                .inner
                .objects
                .head(&key)
                .await
                .map(|_| ())
                .map_err(|err| err.to_string()),
            Err(err) => Err(err.to_string()),
        };
        let (vmm_backend, spawn_breaker, connectors) = self.evaluate_health_signals();

        let pressure_brake = SubsystemHealth {
            ok: !host.pressure_brake_active,
            detail: Some(format!(
                "active={}, available_memory_bytes={}",
                host.pressure_brake_active, host.available_memory_bytes
            )),
        };

        let (wal_size_bytes, sqlite_wal) = match wal_res {
            Ok(wal) => {
                let ok = wal <= self.inner.config.wal_max_healthy_bytes;
                (
                    wal,
                    SubsystemHealth {
                        ok,
                        detail: Some(format!(
                            "wal_size_bytes={wal}, max_healthy_bytes={}",
                            self.inner.config.wal_max_healthy_bytes
                        )),
                    },
                )
            }
            Err(err) => (
                0,
                SubsystemHealth {
                    ok: false,
                    detail: Some(err.to_string()),
                },
            ),
        };

        let object_store = match obj_res {
            Ok(()) => SubsystemHealth {
                ok: true,
                detail: Some("reachable".to_owned()),
            },
            Err(err) => SubsystemHealth {
                ok: false,
                detail: Some(err),
            },
        };

        let ready = vmm_backend.ok
            && spawn_breaker.ok
            && pressure_brake.ok
            && sqlite_wal.ok
            && object_store.ok
            && connectors.ok;

        ReadyzReport {
            ready,
            vmm_backend,
            spawn_breaker,
            pressure_brake,
            sqlite_wal,
            object_store,
            connectors,
            wal_size_bytes,
        }
    }

    fn evaluate_health_signals(&self) -> (SubsystemHealth, SubsystemHealth, SubsystemHealth) {
        let guard = self.inner.health.read();
        let vmm = SubsystemHealth {
            ok: guard.vmm_healthy,
            detail: Some(
                guard
                    .vmm_detail
                    .clone()
                    .unwrap_or_else(|| format!("backend={}", self.inner.config.vmm_backend_name)),
            ),
        };
        let breaker = SubsystemHealth {
            ok: !guard.spawn_breaker_open,
            detail: Some(guard.spawn_breaker_detail.clone().unwrap_or_else(|| {
                if guard.spawn_breaker_open {
                    "state=open".to_owned()
                } else {
                    "state=closed".to_owned()
                }
            })),
        };
        let unhealthy: Vec<String> = guard
            .connectors
            .iter()
            .filter(|(_, (ok, _))| !*ok)
            .map(|(name, (_, detail))| match detail {
                Some(msg) => format!("{name}: {msg}"),
                None => format!("{name}: unhealthy"),
            })
            .collect();
        let conn = if unhealthy.is_empty() {
            SubsystemHealth {
                ok: true,
                detail: Some(format!("registered={}", guard.connectors.len())),
            }
        } else {
            SubsystemHealth {
                ok: false,
                detail: Some(unhealthy.join("; ")),
            }
        };
        (vmm, breaker, conn)
    }

    /// Renders the complete low-cardinality Prometheus `/metrics` body including live WAL and
    /// telemetry-drop gauges.
    pub async fn render_prometheus_metrics(&self, secrets_count: usize) -> String {
        let state_wal = self.inner.state.wal_size_bytes().await.unwrap_or(0);
        let telemetry_wal = self.inner.metrics.telemetry_wal_bytes();
        let active_sandboxes = self
            .inner
            .ring_buffer
            .snapshot()
            .map_or(0, |s| s.active_sandboxes.len());

        let snapshot = RuntimeGaugeSnapshot {
            sqlite_wal_bytes: state_wal.saturating_add(telemetry_wal),
            telemetry_dropped_total: self.inner.metrics.dropped_total(),
            secrets_count,
            active_sandboxes,
        };
        self.inner.prometheus.render_text(&snapshot)
    }
}
