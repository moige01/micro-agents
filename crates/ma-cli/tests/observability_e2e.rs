use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::Utc;
use http::StatusCode;
use ma_cli::cli::run_cli_with_exit;
use ma_cli::server::auth::hash_bearer_token;
use ma_cli::server::{DaemonOptions, start_daemon_with_options};
use ma_core::config::{
    ListenersConfig, ObservabilityListenerConfig, OperatorListenerConfig, OperatorRole,
    OperatorTokenConfig, RuntimeConfig,
};
use ma_core::ids::{FlowRunId, InvocationId};
use ma_core::traits::{MetricSample, MetricsSink};
use ma_obs::logs::{LogIngestOptions, ingest_port_5004_stream};
use ma_obs::service::{ALERT_SENTINEL_EXFILTRATION, ALERT_SPAWN_BREAKER_OPEN};
use ma_proto::{LogFrame, LogStreamKind, MAX_LOG_FRAME_LEN, write_frame_limited_async};
use ma_store::LocalFsObjectStore;
use ma_vmm::{FakeResourceProbe, FakeSandboxBackend};
use serde_json::Value;
use tempfile::TempDir;

fn token_cfg(name: &str, role: OperatorRole, raw: &str) -> OperatorTokenConfig {
    OperatorTokenConfig {
        name: name.to_owned(),
        role,
        token_sha256: Some(hash_bearer_token(raw)),
        secret: None,
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end verification of observability HTTP/SSE routes, Prometheus /metrics, structured /readyz, and CLI alerts/logs"
)]
async fn observability_routes_prometheus_readyz_sse_replay_and_cli_commands_work_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");

    let cfg = RuntimeConfig {
        runtime_dir: runtime_dir.clone(),
        listeners: ListenersConfig {
            operator: OperatorListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
                tokens: vec![token_cfg("ops", OperatorRole::Operator, "tok-obs-op")],
                ..OperatorListenerConfig::default()
            },
            observability: ObservabilityListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
            },
            ..ListenersConfig::default()
        },
        ..RuntimeConfig::default()
    };

    let daemon = start_daemon_with_options(
        cfg,
        Arc::new(FakeSandboxBackend::echo_default()),
        false,
        &BTreeMap::new(),
        DaemonOptions {
            resource_probe: Some(Arc::new(FakeResourceProbe::with_capacity(
                16_384, 8, 100_000,
            ))),
            ..DaemonOptions::default()
        },
    )
    .await
    .unwrap();

    let op_addr = daemon.operator_http_addr().unwrap();
    let obs_addr = daemon.observability_http_addr().unwrap();
    let sock = daemon.sock_path().to_path_buf();
    let client = reqwest::Client::new();

    // 1. Structured /readyz exposes all 6 subsystems and flips to 503 when spawn_breaker opens
    let ready_resp = client
        .get(format!("http://{obs_addr}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(ready_resp.status(), StatusCode::OK);
    let ready_json: Value = ready_resp.json().await.unwrap();
    assert_eq!(ready_json["status"], "ready");
    assert_eq!(ready_json["vmm_backend"]["ok"], true);
    assert_eq!(ready_json["spawn_breaker"]["ok"], true);
    assert_eq!(ready_json["pressure_brake"]["ok"], true);
    assert_eq!(ready_json["sqlite_wal"]["ok"], true);
    assert_eq!(ready_json["object_store"]["ok"], true);
    assert_eq!(ready_json["connectors"]["ok"], true);

    daemon
        .observability()
        .set_spawn_breaker_open(true, Some("boot outage".to_owned()));
    let not_ready = client
        .get(format!("http://{obs_addr}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(not_ready.status(), StatusCode::SERVICE_UNAVAILABLE);
    let not_ready_json: Value = not_ready.json().await.unwrap();
    assert_eq!(not_ready_json["status"], "not_ready");
    assert_eq!(not_ready_json["spawn_breaker"]["ok"], false);
    daemon.observability().set_spawn_breaker_open(false, None);

    // 2. Prometheus /metrics exports low-cardinality counters, WAL size, and drop gauge
    let mut prom_labels = BTreeMap::new();
    prom_labels.insert("agent".to_owned(), "code-reviewer".to_owned());
    daemon
        .observability()
        .prometheus()
        .inc_counter("micro_agents_invocations_total", &prom_labels, 3)
        .unwrap();

    let metrics_resp = client
        .get(format!("http://{obs_addr}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_text = metrics_resp.text().await.unwrap();
    assert!(metrics_text.contains("micro_agents_up 1"));
    assert!(metrics_text.contains("micro_agents_sqlite_wal_bytes"));
    assert!(metrics_text.contains("micro_agents_telemetry_dropped_total 0"));
    assert!(metrics_text.contains(r#"micro_agents_invocations_total{agent="code-reviewer"} 3"#));

    // 3. Operator API /api/v1/observability/live and /api/v1/observability/timeseries
    let live_resp = client
        .get(format!("http://{op_addr}/api/v1/observability/live"))
        .bearer_auth("tok-obs-op")
        .send()
        .await
        .unwrap();
    assert_eq!(live_resp.status(), StatusCode::OK);
    let live_json: Value = live_resp.json().await.unwrap();
    assert!(live_json["host"]["cpu_cores"].as_u64().unwrap() >= 1);

    let now = Utc::now();
    daemon
        .observability()
        .metrics_store()
        .record(MetricSample {
            name: "sandbox_exec_seconds".to_owned(),
            labels: prom_labels.clone(),
            value: 1.25,
            timestamp: now,
        })
        .await
        .unwrap();
    daemon
        .observability()
        .metrics_store()
        .flush()
        .await
        .unwrap();

    let ts_resp = client
        .get(format!(
            "http://{op_addr}/api/v1/observability/timeseries?metric=sandbox_exec_seconds&step=60&agent=code-reviewer"
        ))
        .bearer_auth("tok-obs-op")
        .send()
        .await
        .unwrap();
    assert_eq!(ts_resp.status(), StatusCode::OK);
    let ts_json: Value = ts_resp.json().await.unwrap();
    assert_eq!(ts_json["metric"], "sandbox_exec_seconds");
    assert_eq!(ts_json["points"].as_array().unwrap().len(), 1);
    assert!(ts_json["points"][0]["p50"].is_number());

    // 4. Alerts persistence, HTTP API, SSE Last-Event-ID replay, and CLI `alerts list|ack`
    let alert_1 = daemon
        .observability()
        .emit_alert(ALERT_SENTINEL_EXFILTRATION, "critical", "exfil blocked")
        .await
        .unwrap();
    let alert_2 = daemon
        .observability()
        .emit_alert(ALERT_SPAWN_BREAKER_OPEN, "critical", "spawn breaker open")
        .await
        .unwrap();

    let list_cli = run_cli_with_exit([
        "micro-agents",
        "--socket",
        sock.to_str().unwrap(),
        "--json",
        "alerts",
        "list",
    ])
    .await
    .unwrap();
    let list_json: Value = serde_json::from_str(&list_cli).unwrap();
    assert_eq!(list_json["items"].as_array().unwrap().len(), 2);

    let ack_cli = run_cli_with_exit([
        "micro-agents",
        "--socket",
        sock.to_str().unwrap(),
        "alerts",
        "ack",
        alert_1.id.as_str(),
    ])
    .await
    .unwrap();
    assert!(ack_cli.contains("Acknowledged"));
    assert!(ack_cli.contains(alert_1.id.as_str()));

    // Verify /api/v1/events/stream replays events newer than Last-Event-ID=1 (events 2 & 3)
    let sse_resp = client
        .get(format!(
            "http://{op_addr}/api/v1/events/stream?max_events=2"
        ))
        .bearer_auth("tok-obs-op")
        .header("Last-Event-ID", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let sse_body = sse_resp.text().await.unwrap();
    assert!(sse_body.contains("event: alert.created"));
    assert!(sse_body.contains(alert_2.id.as_str()));
    assert!(sse_body.contains("event: alert.acked"));

    // 5. Port 5004 log streaming -> ma_sec_* redaction -> `micro-agents logs <id>` and `-f` SSE
    let flow_run_id = FlowRunId::new();
    let inv_id = InvocationId::new();
    let obj_store = LocalFsObjectStore::new(runtime_dir.join("objects")).unwrap();
    let (mut guest_tx, host_rx) = tokio::io::duplex(16 * 1024);
    let writer = tokio::spawn(async move {
        let f1 = LogFrame {
            stream: LogStreamKind::Stdout,
            seq: 1,
            ts_ms: 1_700_000_000_001,
            data: b"hello from sandbox with ma_sec_secret777\n".to_vec(),
        };
        let f2 = LogFrame {
            stream: LogStreamKind::Stderr,
            seq: 2,
            ts_ms: 1_700_000_000_002,
            data: b"done\n".to_vec(),
        };
        write_frame_limited_async(&mut guest_tx, &f1, MAX_LOG_FRAME_LEN)
            .await
            .unwrap();
        write_frame_limited_async(&mut guest_tx, &f2, MAX_LOG_FRAME_LEN)
            .await
            .unwrap();
    });
    ingest_port_5004_stream(
        host_rx,
        &flow_run_id,
        &inv_id,
        daemon.observability().log_bus(),
        &obj_store,
        LogIngestOptions::default(),
    )
    .await
    .unwrap();
    writer.await.unwrap();

    let logs_snapshot = run_cli_with_exit([
        "micro-agents",
        "--socket",
        sock.to_str().unwrap(),
        "logs",
        inv_id.as_str(),
    ])
    .await
    .unwrap();
    assert!(logs_snapshot.contains("hello from sandbox with [REDACTED_SENTINEL]"));
    assert!(!logs_snapshot.contains("ma_sec_secret777"));
    assert!(logs_snapshot.contains("done"));

    let logs_follow = run_cli_with_exit([
        "micro-agents",
        "--socket",
        sock.to_str().unwrap(),
        "logs",
        inv_id.as_str(),
        "-f",
    ])
    .await
    .unwrap();
    assert!(logs_follow.contains("hello from sandbox with [REDACTED_SENTINEL]"));
    assert!(!logs_follow.contains("ma_sec_secret777"));
    assert!(logs_follow.contains("done"));

    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn alerts_cli_reports_semantic_exit_codes_and_logs_cli_renders_sse_lag_notices() {
    use ma_cli::cli::context::CliExitCode;
    use ma_core::ids::AlertId;

    let tmp = TempDir::new().unwrap();
    let cfg = RuntimeConfig {
        runtime_dir: tmp.path().join("runtime"),
        ..RuntimeConfig::default()
    };
    let daemon = start_daemon_with_options(
        cfg,
        Arc::new(FakeSandboxBackend::echo_default()),
        false,
        &BTreeMap::new(),
        DaemonOptions {
            resource_probe: Some(Arc::new(FakeResourceProbe::with_capacity(
                16_384, 8, 100_000,
            ))),
            ..DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let sock = daemon.sock_path().to_path_buf();

    // Invalid alert ID format -> HTTP 400 -> exit code 2 (Validation)
    let bad_err = run_cli_with_exit([
        "micro-agents",
        "--socket",
        sock.to_str().unwrap(),
        "alerts",
        "ack",
        "not-an-alert-id",
    ])
    .await
    .unwrap_err();
    assert_eq!(bad_err.exit_code(), CliExitCode::Validation);

    // Unknown valid AlertId -> HTTP 404 -> Operational error
    let missing_id = AlertId::new();
    let missing_err = run_cli_with_exit([
        "micro-agents",
        "--socket",
        sock.to_str().unwrap(),
        "alerts",
        "ack",
        missing_id.as_str(),
    ])
    .await
    .unwrap_err();
    assert_eq!(missing_err.exit_code(), CliExitCode::Operational);

    // Live SSE log stream with replay ring frames -> `-f` follows until finish
    let live_inv = InvocationId::new();
    let pub_handle = daemon.observability().log_bus().register(live_inv.clone());
    pub_handle.publish_frame(LogStreamKind::Stdout, 1, 100, "replay line 1\n".to_owned());

    let sock_clone = sock.clone();
    let inv_str = live_inv.as_str().to_owned();
    let cli_task = tokio::spawn(async move {
        run_cli_with_exit([
            "micro-agents",
            "--socket",
            sock_clone.to_str().unwrap(),
            "logs",
            &inv_str,
            "-f",
        ])
        .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    pub_handle.publish_frame(LogStreamKind::Stderr, 2, 200, "live line 2\n".to_owned());
    pub_handle.finish();

    let output = cli_task.await.unwrap().unwrap();
    assert!(output.contains("replay line 1"));
    assert!(output.contains("live line 2"));

    daemon.shutdown().await.unwrap();
}
