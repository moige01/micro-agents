use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::Utc;
use ma_core::domain::{
    FlowRunRecord, FlowRunStatus, InvocationRecord, InvocationStatus, PhaseTimings,
};
use ma_core::ids::{BundleDigest, FlowRunId, InvocationId};
use ma_core::traits::{MetricSample, MetricsSink, ObjectStore, StateStore};
use ma_obs::logs::{LogBus, LogBusConfig};
use ma_obs::otlp::{OtlpExporterConfig, OtlpHttpExporter};
use ma_obs::prometheus::{PrometheusConfig, PrometheusRegistry};
use ma_obs::ring_buffer::{LiveRingBuffer, ProxyCountersSnapshot};
use ma_obs::rollups::{RollupStoreConfig, SqliteMetricsStore};
use ma_obs::service::{
    ALERT_HOST_PRESSURE_BRAKE_ACTIVE, ALERT_SENTINEL_EXFILTRATION, ALERT_SPAWN_BREAKER_OPEN,
    EventBus, EventStreamItem, ObservabilityDeps, ObservabilityService, ObservabilityServiceConfig,
};
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::probe::FakeResourceProbe;
use serde_json::json;
use tempfile::TempDir;

fn build_test_service(
    tmp: &TempDir,
) -> (
    ObservabilityService,
    Arc<SqliteStateStore>,
    Arc<FakeResourceProbe>,
) {
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let probe = Arc::new(FakeResourceProbe::with_capacity(8_192, 4, 20_000));
    let metrics =
        SqliteMetricsStore::open(tmp.path().join("telemetry"), RollupStoreConfig::default())
            .unwrap();

    let svc = ObservabilityService::builder(ObservabilityDeps {
        state: Arc::clone(&state) as Arc<dyn StateStore>,
        objects: Arc::clone(&objects) as Arc<dyn ObjectStore>,
        probe: Arc::clone(&probe) as Arc<_>,
        metrics,
    })
    .config(ObservabilityServiceConfig {
        vmm_backend_name: "fake".to_owned(),
        ..ObservabilityServiceConfig::default()
    })
    .ring_buffer(LiveRingBuffer::default())
    .prometheus(PrometheusRegistry::new(PrometheusConfig::default()))
    .log_bus(LogBus::new(LogBusConfig::default()))
    .event_bus(EventBus::new(4, 16))
    .build();

    (svc, state, probe)
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies run/invocation inspection, live snapshot, timeseries rollups, alerts, and Last-Event-ID replay"
)]
async fn facade_inspects_runs_queries_timeseries_and_replays_events_with_last_event_id() {
    let tmp = TempDir::new().unwrap();
    let (svc, state, _probe) = build_test_service(&tmp);

    // 1. Persist a Flow Run and Invocation and verify materialized inspection
    let run_id = FlowRunId::new();
    let inv_id = InvocationId::new();
    let digest = BundleDigest::from_hex("a".repeat(64)).unwrap();
    let now = Utc::now();

    state
        .insert_flow_run(FlowRunRecord {
            id: run_id.clone(),
            flow_name: "pr-review".to_owned(),
            bundle_digest: digest,
            trigger_event_id: None,
            status: FlowRunStatus::Running,
            concurrency_key: None,
            input_json: json!({"pr": 42}),
            output_json: None,
            failure_class: None,
            failure_code: None,
            error_message: None,
            trace_id: "0123456789abcdef0123456789abcdef".to_owned(),
            created_at: now,
            started_at: Some(now),
            finished_at: None,
        })
        .await
        .unwrap();
    state
        .upsert_invocation(InvocationRecord {
            id: inv_id.clone(),
            flow_run_id: run_id.clone(),
            parent_invocation_id: None,
            step_id: "review".to_owned(),
            agent_name: "code-reviewer".to_owned(),
            agent_version: "1.0.0".to_owned(),
            sandbox_id: None,
            attempt: 1,
            status: InvocationStatus::Running,
            input_json: json!({}),
            output_json: None,
            exit_code: None,
            signal: None,
            failure_class: None,
            failure_code: None,
            error_message: None,
            phase_timings: PhaseTimings::default(),
            diagnostic_bundle_key: None,
            llm_usage: None,
            created_at: now,
            started_at: Some(now),
            finished_at: None,
        })
        .await
        .unwrap();

    let run_view = svc.inspect_flow_run(&run_id).await.unwrap().expect("run");
    assert_eq!(run_view.flow_run.id, run_id);
    assert_eq!(run_view.invocations.len(), 1);

    let inv_view = svc
        .inspect_invocation(&inv_id)
        .await
        .unwrap()
        .expect("invocation");
    assert_eq!(inv_view.invocation.id, inv_id);
    assert!(!inv_view.has_live_logs);

    // 2. Live snapshot & timeseries query
    let _ = svc.sample_live_once(&[], ProxyCountersSnapshot::default());
    let snap = svc.live_snapshot();
    assert_eq!(snap.host.cpu_cores, 4);

    svc.metrics_store()
        .record(MetricSample {
            name: "flow_duration_seconds".to_owned(),
            labels: BTreeMap::new(),
            value: 2.5,
            timestamp: now,
        })
        .await
        .unwrap();
    svc.metrics_store().flush().await.unwrap();

    let pts = svc
        .query_timeseries(
            "flow_duration_seconds",
            now - chrono::Duration::minutes(5),
            now + chrono::Duration::minutes(5),
            60,
            &BTreeMap::new(),
        )
        .await
        .unwrap();
    assert_eq!(pts.len(), 1);
    assert!((pts[0].avg - 2.5).abs() < 1e-6);

    // 3. Emit alerts -> persisted in StateStore + replayed via Last-Event-ID SSE bus
    let alert1 = svc
        .emit_alert(
            ALERT_SENTINEL_EXFILTRATION,
            "critical",
            "token leak blocked",
        )
        .await
        .unwrap();
    let _alert2 = svc
        .emit_alert(ALERT_SPAWN_BREAKER_OPEN, "critical", "breaker opened")
        .await
        .unwrap();
    svc.ack_alert(&alert1.id).await.unwrap();

    let alerts_page = svc.list_alerts(None, 50).await.unwrap();
    assert_eq!(alerts_page.items.len(), 2);
    let found_a1 = alerts_page
        .items
        .iter()
        .find(|a| a.id == alert1.id)
        .unwrap();
    assert!(found_a1.acknowledged);

    // Replay from Last-Event-ID = 1 should return events 2 and 3
    let mut sub = svc.subscribe_events(Some(1));
    let ev2 = sub.recv().await.unwrap();
    let ev3 = sub.recv().await.unwrap();
    assert!(
        matches!(ev2, EventStreamItem::Event(e) if e.id == 2 && e.event_type == "alert.created")
    );
    assert!(matches!(ev3, EventStreamItem::Event(e) if e.id == 3 && e.event_type == "alert.acked"));

    // Push more events past the replay cap (4) and verify Last-Event-ID=1 emits Lagged
    for i in 0..6 {
        svc.publish_event("heartbeat", json!({"tick": i}));
    }
    let mut lagged_sub = svc.subscribe_events(Some(1));
    let first = lagged_sub.recv().await.unwrap();
    assert!(matches!(first, EventStreamItem::Lagged { skipped } if skipped > 0));
}

#[tokio::test]
async fn readyz_evaluates_all_subsystems_and_reacts_to_breaker_pressure_and_connectors() {
    let tmp = TempDir::new().unwrap();
    let (svc, _state, probe) = build_test_service(&tmp);

    let initial = svc.evaluate_readyz().await;
    assert!(initial.ready);
    assert!(initial.vmm_backend.ok);
    assert!(initial.spawn_breaker.ok);
    assert!(initial.pressure_brake.ok);
    assert!(initial.sqlite_wal.ok);
    assert!(initial.object_store.ok);
    assert!(initial.connectors.ok);

    // Open spawn breaker -> not ready
    svc.set_spawn_breaker_open(true, Some("3 consecutive VMM boot faults".to_owned()));
    let breaker_report = svc.evaluate_readyz().await;
    assert!(!breaker_report.ready);
    assert!(!breaker_report.spawn_breaker.ok);
    svc.set_spawn_breaker_open(false, None);

    // Activate host pressure brake -> not ready
    probe.set_pressure_brake(true);
    let _ = svc
        .emit_alert(
            ALERT_HOST_PRESSURE_BRAKE_ACTIVE,
            "warning",
            "high RAM pressure",
        )
        .await
        .unwrap();
    let pressure_report = svc.evaluate_readyz().await;
    assert!(!pressure_report.ready);
    assert!(!pressure_report.pressure_brake.ok);
    probe.set_pressure_brake(false);

    // Mark connector unhealthy -> not ready
    svc.set_connector_health("github", false, Some("HTTP 401 bad credentials".to_owned()));
    let conn_report = svc.evaluate_readyz().await;
    assert!(!conn_report.ready);
    assert!(!conn_report.connectors.ok);

    // Recover connector -> ready again
    svc.set_connector_health("github", true, None);
    let recovered = svc.evaluate_readyz().await;
    assert!(recovered.ready);
}

fn builder_deps(tmp: &TempDir) -> ObservabilityDeps {
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let probe = Arc::new(FakeResourceProbe::with_capacity(8_192, 4, 20_000));
    let metrics =
        SqliteMetricsStore::open(tmp.path().join("telemetry"), RollupStoreConfig::default())
            .unwrap();
    ObservabilityDeps {
        state,
        objects,
        probe,
        metrics,
    }
}

#[tokio::test]
async fn builder_wires_each_provided_part_into_the_service() {
    let tmp = TempDir::new().unwrap();
    let ring_buffer = LiveRingBuffer::new(1024 * 1024);
    let prometheus = PrometheusRegistry::new(PrometheusConfig::default());
    let log_bus = LogBus::new(LogBusConfig::default());
    let event_bus = EventBus::new(4, 16);
    let exporter = OtlpHttpExporter::new(OtlpExporterConfig::default()).unwrap();

    let svc = ObservabilityService::builder(builder_deps(&tmp))
        .config(ObservabilityServiceConfig {
            vmm_backend_name: "builder-vmm".to_owned(),
            ..ObservabilityServiceConfig::default()
        })
        .ring_buffer(ring_buffer.clone())
        .prometheus(prometheus.clone())
        .log_bus(log_bus.clone())
        .event_bus(event_bus.clone())
        .otlp_exporter(exporter)
        .build();

    let _sample = svc.sample_live_once(&[], ProxyCountersSnapshot::default());
    assert_eq!(
        ring_buffer.len(),
        1,
        "service sampled into the provided ring buffer"
    );

    prometheus
        .inc_counter("builder_probe_total", &BTreeMap::new(), 1)
        .unwrap();
    let rendered = svc.render_prometheus_metrics(0).await;
    assert!(
        rendered.contains("builder_probe_total"),
        "service renders the provided registry: {rendered}"
    );

    let inv_id = InvocationId::new();
    let _publisher = log_bus.register(inv_id.clone());
    assert!(
        svc.subscribe_logs(&inv_id).is_some(),
        "service reads the provided log bus"
    );

    let _event = event_bus.publish("builder.probe", json!({}));
    let mut sub = svc.subscribe_events(Some(0));
    let item = sub.recv().await.unwrap();
    assert!(
        matches!(item, EventStreamItem::Event(ref e) if e.event_type == "builder.probe"),
        "service replays the provided event bus: {item:?}"
    );

    assert!(svc.otlp_exporter().is_some());

    let report = svc.evaluate_readyz().await;
    assert_eq!(
        report.vmm_backend.detail.as_deref(),
        Some("backend=builder-vmm")
    );
}

#[tokio::test]
async fn builder_without_setters_uses_defaults() {
    let tmp = TempDir::new().unwrap();
    let svc = ObservabilityService::builder(builder_deps(&tmp)).build();

    assert!(svc.otlp_exporter().is_none());
    let report = svc.evaluate_readyz().await;
    assert!(report.ready, "{report:?}");
    assert_eq!(report.vmm_backend.detail.as_deref(), Some("backend=fake"));
}
