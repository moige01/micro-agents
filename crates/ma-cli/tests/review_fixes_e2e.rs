use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::time::Duration;

use http::{Method, StatusCode};
use ma_cli::ipc::LocalIpcClient;
use ma_cli::server::start_daemon_with_env;
use ma_core::config::RuntimeConfig;
use ma_vmm::{FakeGuestScenario, FakeSandboxBackend};
use serde_json::{Value, json};
use tempfile::TempDir;

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end daemon test covering OTLP, scheduler, retention sweep, triggers catalog, and full OpenAPI spec"
)]
#[tokio::test]
async fn daemon_wires_triggers_catalog_full_openapi_otlp_retention_and_scheduler_drain() {
    let tmp = TempDir::new().unwrap();
    let telemetry_dir = tmp.path().join("telemetry");
    fs::create_dir_all(&telemetry_dir).unwrap();

    // Seed expired weekly audit & 1m rollup shards from 2020 to prove retention sweep runs on boot!
    let old_audit = telemetry_dir.join("audit_2020-W01.db");
    let old_rollup = telemetry_dir.join("telemetry_1m_2020-W01.db");
    fs::write(&old_audit, b"expired-audit-shard").unwrap();
    fs::write(&old_rollup, b"expired-1m-rollup-shard").unwrap();

    let cfg = RuntimeConfig {
        runtime_dir: tmp.path().to_path_buf(),
        ..RuntimeConfig::default()
    };
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"summary":"ok"}"#.to_vec()),
        ..FakeGuestScenario::default()
    }));

    let mut env_vars = BTreeMap::new();
    env_vars.insert(
        "MICRO_AGENTS_OTLP_ENDPOINT".to_owned(),
        "http://127.0.0.1:4318/v1/traces".to_owned(),
    );

    let daemon = start_daemon_with_env(cfg, backend, false, &env_vars)
        .await
        .expect("daemon starts with scheduler, OTLP, and retention sweep");

    // 1. OTLP exporter wired from MICRO_AGENTS_OTLP_ENDPOINT
    assert!(
        daemon.observability().otlp_exporter().is_some(),
        "expected OtlpHttpExporter wired when MICRO_AGENTS_OTLP_ENDPOINT is configured"
    );

    // 2. SandboxScheduler is live and spawn_breaker health is synced into ObservabilityService
    let sched_snap = daemon.scheduler().snapshot();
    assert!(!sched_snap.draining);
    let readyz = daemon.observability().evaluate_readyz().await;
    assert!(readyz.spawn_breaker.ok);

    // 3. Telemetry retention sweep expires old 2020-W01 audit and 1m rollup shards
    tokio::time::timeout(Duration::from_secs(3), async {
        while old_audit.exists() || old_rollup.exists() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("telemetry retention sweep should expire 2020-W01 shards promptly");

    // 4. Publish a bundle containing a trigger, agent, and flow, then verify GET /api/v1/triggers
    let client = LocalIpcClient::new(daemon.sock_path());
    let digest_hex = "a".repeat(64);
    let publish_body = json!({
        "dev": false,
        "bundle": {
            "triggers": [
                {
                    "schema_version": "v1",
                    "name": "local-pr",
                    "connector": "http",
                    "mode": "push",
                    "events": ["vcs.pr.opened"]
                }
            ],
            "agents": [
                {
                    "schema_version": "v1",
                    "name": "reviewer",
                    "version": "1.0.0",
                    "description": "Test reviewer",
                    "image": format!("ghcr.io/acme/reviewer@sha256:{digest_hex}"),
                    "resources": { "vcpus": 1, "memory_mib": 512, "scratch_disk_mib": 512 },
                    "timeout": "60s",
                    "cli": { "profile": "claude", "output_mode": "file" },
                    "input_schema": { "type": "object" },
                    "output_schema": { "type": "object", "required": ["summary"] },
                    "prompt_template": "Review"
                }
            ],
            "flows": [
                {
                    "schema_version": "v1",
                    "name": "pr-review",
                    "triggers": [{ "ref": "local-pr" }],
                    "steps": [
                        {
                            "id": "review",
                            "kind": "invocation",
                            "agent": "reviewer@^1.0"
                        }
                    ]
                }
            ]
        }
    });
    let pub_resp = client
        .request(Method::POST, "/api/v1/bundles", Some(&publish_body))
        .await
        .unwrap();
    assert_eq!(
        pub_resp.status,
        StatusCode::CREATED,
        "publish failed: {}",
        String::from_utf8_lossy(&pub_resp.body)
    );

    let trig_resp = client
        .request(Method::GET, "/api/v1/triggers", None)
        .await
        .unwrap();
    assert_eq!(trig_resp.status, StatusCode::OK);
    let trig_json: Value = serde_json::from_slice(&trig_resp.body).unwrap();
    let items = trig_json["items"].as_array().expect("triggers items array");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["name"], "local-pr");

    // 5. Verify GET /api/v1/openapi.json documents all mounted /api/v1/* route groups
    let oa_resp = client
        .request(Method::GET, "/api/v1/openapi.json", None)
        .await
        .unwrap();
    assert_eq!(oa_resp.status, StatusCode::OK);
    let oa_json: Value = serde_json::from_slice(&oa_resp.body).unwrap();
    let paths = oa_json["paths"].as_object().expect("OpenAPI paths object");

    for required_path in [
        "/api/v1/status",
        "/api/v1/auth/session",
        "/api/v1/secrets",
        "/api/v1/bundles",
        "/api/v1/bundles/{digest}/activate",
        "/api/v1/flows",
        "/api/v1/flows/{name}/runs",
        "/api/v1/agents",
        "/api/v1/triggers",
        "/api/v1/triggers/{name}/events",
        "/api/v1/flow-runs",
        "/api/v1/flow-runs/{id}",
        "/api/v1/flow-runs/{id}/cancel",
        "/api/v1/invocations/{id}",
        "/api/v1/invocations/{id}/logs",
        "/api/v1/invocations/{id}/diagnostic-bundle",
        "/api/v1/artifacts/{id}",
        "/api/v1/artifacts/{id}/content",
        "/api/v1/actions",
        "/api/v1/actions/{id}/approve",
        "/api/v1/actions/{id}/reject",
        "/api/v1/actions/{id}/resubmit",
        "/api/v1/dead-letters",
        "/api/v1/dead-letters/{id}/replay",
        "/api/v1/observability/live",
        "/api/v1/observability/timeseries",
        "/api/v1/audit/egress",
        "/api/v1/alerts",
        "/api/v1/alerts/{id}/ack",
        "/api/v1/events/stream",
    ] {
        assert!(
            paths.contains_key(required_path),
            "OpenAPI spec missing required path '{required_path}'"
        );
    }

    // 6. Graceful shutdown drains SandboxScheduler and stops listeners cleanly
    daemon.shutdown().await.expect("daemon shuts down cleanly");
}
