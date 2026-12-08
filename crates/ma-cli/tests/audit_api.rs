#[path = "common/daemon.rs"]
mod daemon;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use chrono::Utc;
use daemon::start_test_daemon;
use http_body_util::BodyExt;
use ma_cli::ipc::LocalIpcClient;
use ma_cli::problem::PROBLEM_JSON_CONTENT_TYPE;
use ma_cli::server::audit::{EgressAuditListResponse, router_with_store};
use ma_core::config::RuntimeConfig;
use ma_core::ids::{FlowRunId, InvocationId};
use ma_core::traits::{AuditEntry, AuditStore};
use ma_proxy::audit::SqliteAuditStore;
use ma_vmm::fake::{FakeGuestScenario, FakeSandboxBackend};
use tempfile::TempDir;
use tower::ServiceExt;

#[tokio::test]
async fn audit_egress_endpoint_filters_paginates_and_returns_problem_json_on_bad_params() {
    let tmp = TempDir::new().expect("tempdir");
    let store =
        Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).expect("audit store"));

    let run_id = FlowRunId::new();
    let inv_id = InvocationId::new();

    store
        .record(AuditEntry {
            timestamp: Utc::now() - chrono::Duration::seconds(5),
            flow_run_id: run_id.clone(),
            invocation_id: inv_id.clone(),
            host: "api.anthropic.com".to_owned(),
            port: 443,
            method: Some("POST".to_owned()),
            decision: "allow".to_owned(),
            reason: None,
            bytes_sent: 100,
            bytes_received: 500,
        })
        .await
        .expect("record allow");
    store
        .record(AuditEntry {
            timestamp: Utc::now(),
            flow_run_id: run_id.clone(),
            invocation_id: inv_id.clone(),
            host: "evil.example".to_owned(),
            port: 443,
            method: Some("POST".to_owned()),
            decision: "deny".to_owned(),
            reason: Some("sentinel_exfiltration".to_owned()),
            bytes_sent: 0,
            bytes_received: 0,
        })
        .await
        .expect("record deny");
    store.flush().await.expect("flush");

    let app = router_with_store(Arc::clone(&store) as Arc<dyn AuditStore>);

    // 1. Page 1 with limit=1 returns newest entry + opaque cursor
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/audit/egress?flow_run_id={run_id}&limit=1"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let page1: EgressAuditListResponse = serde_json::from_slice(&body).expect("parse page1");
    assert_eq!(page1.items.len(), 1);
    assert_eq!(page1.items[0].decision, "deny");
    let cursor = page1.next_cursor.expect("next_cursor present");

    // 2. Page 2 using cursor returns second entry
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/audit/egress?flow_run_id={run_id}&cursor={cursor}&limit=10"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = resp2.into_body().collect().await.unwrap().to_bytes();
    let page2: EgressAuditListResponse = serde_json::from_slice(&body2).expect("parse page2");
    assert_eq!(page2.items.len(), 1);
    assert_eq!(page2.items[0].host, "api.anthropic.com");
    assert!(page2.next_cursor.is_none());

    // 3. Invalid decision filter returns 400 application/problem+json
    let bad = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/audit/egress?decision=maybe")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(PROBLEM_JSON_CONTENT_TYPE)
    );
}

#[tokio::test]
async fn daemon_uds_serves_api_v1_audit_egress_from_telemetry_shards() {
    let tmp = TempDir::new().expect("tempdir");
    let mut cfg = RuntimeConfig {
        runtime_dir: tmp.path().to_path_buf(),
        ..RuntimeConfig::default()
    };
    cfg.vmm.backend = "fake".to_owned();

    // Pre-populate a weekly audit shard in <runtime_dir>/telemetry/
    let store = SqliteAuditStore::open(cfg.runtime_dir.join("telemetry")).expect("audit store");
    store
        .record(AuditEntry {
            timestamp: Utc::now(),
            flow_run_id: FlowRunId::new(),
            invocation_id: InvocationId::new(),
            host: "api.github.com".to_owned(),
            port: 443,
            method: Some("GET".to_owned()),
            decision: "allow".to_owned(),
            reason: None,
            bytes_sent: 42,
            bytes_received: 128,
        })
        .await
        .expect("record");
    store.flush().await.expect("flush");
    drop(store);

    let daemon = start_test_daemon(
        cfg,
        Arc::new(FakeSandboxBackend::new(FakeGuestScenario::default())),
        &BTreeMap::new(),
    )
    .await
    .expect("start daemon");

    let client = LocalIpcClient::new(daemon.sock_path());
    let resp = client
        .request(Method::GET, "/api/v1/audit/egress?decision=allow", None)
        .await
        .expect("query /api/v1/audit/egress over IPC");
    assert_eq!(resp.status, StatusCode::OK);
    let parsed: EgressAuditListResponse =
        serde_json::from_slice(&resp.body).expect("parse response");
    assert_eq!(parsed.items.len(), 1);
    assert_eq!(parsed.items[0].host, "api.github.com");

    daemon.shutdown().await.expect("shutdown daemon");
}
