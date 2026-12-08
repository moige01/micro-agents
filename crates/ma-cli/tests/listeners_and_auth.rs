#[path = "common/operator_token.rs"]
mod operator_token;

use operator_token::token_cfg;
use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;

use http::{StatusCode, header};
use ma_cli::problem::{PROBLEM_JSON_CONTENT_TYPE, ProblemDetails};
use ma_cli::server::auth::{IDEMPOTENCY_KEY_HEADER, IDEMPOTENCY_REPLAYED_HEADER};
use ma_cli::server::{DaemonOptions, start_daemon_with_env, start_daemon_with_options};
use ma_core::config::{
    ListenersConfig, ObservabilityListenerConfig, OperatorListenerConfig, OperatorRole,
    RuntimeConfig, SecretsConfig, WebhookListenerConfig,
};
use ma_core::domain::SecretBytes;
use ma_core::manifest::load_bundle_from_dir;
use ma_core::traits::SecretProvider;
use ma_core::validate::ValidationMode;
use ma_secrets::{EncryptedFileSecretProvider, MasterKey};
use ma_store::{BundleStore, LocalFsObjectStore};
use ma_vmm::{FakeGuestScenario, FakeResourceProbe, FakeSandboxBackend};
use serde_json::{Value, json};
use tempfile::TempDir;

fn generate_self_signed_pem(cn: &str) -> (String, String, Vec<u8>) {
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    let der = cert.der().to_vec();
    (cert.pem(), key_pair.serialize_pem(), der)
}

#[tokio::test]
async fn startup_guard_rejects_non_loopback_operator_http_without_auth_and_tls() {
    let tmp = TempDir::new().unwrap();
    let backend = Arc::new(FakeSandboxBackend::echo_default());

    // 1. Non-loopback without tokens -> fails fast
    let cfg_no_auth = RuntimeConfig {
        runtime_dir: tmp.path().join("r1"),
        listeners: ListenersConfig {
            operator: OperatorListenerConfig {
                http_bind: Some("0.0.0.0:0".to_owned()),
                trust_proxy_tls: true,
                ..OperatorListenerConfig::default()
            },
            ..ListenersConfig::default()
        },
        ..RuntimeConfig::default()
    };
    let err = start_daemon_with_env(
        cfg_no_auth,
        Arc::clone(&backend) as Arc<_>,
        false,
        &BTreeMap::new(),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("auth tokens"));

    // 2. Non-loopback with tokens but without TLS or trust_proxy_tls -> fails fast
    let cfg_no_tls = RuntimeConfig {
        runtime_dir: tmp.path().join("r2"),
        listeners: ListenersConfig {
            operator: OperatorListenerConfig {
                http_bind: Some("0.0.0.0:0".to_owned()),
                tokens: vec![token_cfg("ops", OperatorRole::Admin, "tok-secret")],
                trust_proxy_tls: false,
                ..OperatorListenerConfig::default()
            },
            ..ListenersConfig::default()
        },
        ..RuntimeConfig::default()
    };
    let err = start_daemon_with_env(
        cfg_no_tls,
        Arc::clone(&backend) as Arc<_>,
        false,
        &BTreeMap::new(),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("trust_proxy_tls"));

    // 3. Half-configured TLS (cert without key) -> fails fast
    let cfg_half_tls = RuntimeConfig {
        runtime_dir: tmp.path().join("r3"),
        listeners: ListenersConfig {
            operator: OperatorListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
                tls_cert_file: Some(tmp.path().join("cert.pem")),
                tls_key_file: None,
                ..OperatorListenerConfig::default()
            },
            ..ListenersConfig::default()
        },
        ..RuntimeConfig::default()
    };
    let err = start_daemon_with_env(
        cfg_half_tls,
        Arc::clone(&backend) as Arc<_>,
        false,
        &BTreeMap::new(),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("tls_key_file"));

    // 4. Non-loopback with auth + trust_proxy_tls = true -> succeeds
    let cfg_proxy_tls = RuntimeConfig {
        runtime_dir: tmp.path().join("r4"),
        listeners: ListenersConfig {
            operator: OperatorListenerConfig {
                http_bind: Some("0.0.0.0:0".to_owned()),
                tokens: vec![token_cfg("ops", OperatorRole::Admin, "tok-secret")],
                trust_proxy_tls: true,
                ..OperatorListenerConfig::default()
            },
            ..ListenersConfig::default()
        },
        ..RuntimeConfig::default()
    };
    let handle = start_daemon_with_env(cfg_proxy_tls, backend, false, &BTreeMap::new())
        .await
        .unwrap();
    assert!(handle.operator_http_addr().is_some());
    handle.shutdown().await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies strict route isolation across all three independent daemon listeners"
)]
async fn three_listeners_strictly_isolate_operator_webhook_and_observability_routes() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let enc_path = runtime_dir.join("secrets.enc");
    let key_path = tmp.path().join("master.key");
    let key = MasterKey::generate();
    fs::write(&key_path, key.to_hex().as_str()).unwrap();

    let sec_provider = EncryptedFileSecretProvider::open_or_create(&enc_path, key).unwrap();
    sec_provider
        .set_secret(
            "anthropic_api_key",
            SecretBytes::new(b"sk-ant-never-over-http".to_vec()),
        )
        .await
        .unwrap();

    let cfg = RuntimeConfig {
        runtime_dir: runtime_dir.clone(),
        secrets: SecretsConfig {
            provider: "encrypted_file".to_owned(),
            file: Some(enc_path),
            master_key_file: Some(key_path),
        },
        listeners: ListenersConfig {
            operator: OperatorListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
                tokens: vec![token_cfg("admin-tok", OperatorRole::Admin, "admin-raw")],
                ..OperatorListenerConfig::default()
            },
            webhooks: WebhookListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
            },
            observability: ObservabilityListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
            },
        },
        ..RuntimeConfig::default()
    };

    // A fake probe keeps `/readyz` independent of the host's memory and PSI pressure.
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
    let wh_addr = daemon.webhook_http_addr().unwrap();
    let obs_addr = daemon.observability_http_addr().unwrap();
    let client = reqwest::Client::new();

    // 1. Operator listener: GET /api/v1/secrets returns metadata only, NEVER raw secret material
    let secrets_resp = client
        .get(format!("http://{op_addr}/api/v1/secrets"))
        .bearer_auth("admin-raw")
        .send()
        .await
        .unwrap();
    assert_eq!(secrets_resp.status(), StatusCode::OK);
    let secrets_text = secrets_resp.text().await.unwrap();
    assert!(!secrets_text.contains("sk-ant-never-over-http"));
    let secrets_json: Value = serde_json::from_str(&secrets_text).unwrap();
    assert_eq!(secrets_json["items"][0]["name"], "anthropic_api_key");
    assert!(secrets_json["items"][0]["updated_at"].is_string());

    // Secret writes and local reload are rejected / nonexistent on HTTP
    let post_sec = client
        .post(format!("http://{op_addr}/api/v1/secrets"))
        .bearer_auth("admin-raw")
        .json(&json!({"name": "evil", "value": "123"}))
        .send()
        .await
        .unwrap();
    assert!(
        post_sec.status() == StatusCode::METHOD_NOT_ALLOWED
            || post_sec.status() == StatusCode::NOT_FOUND
    );
    let put_sec = client
        .put(format!("http://{op_addr}/api/v1/secrets/anthropic_api_key"))
        .bearer_auth("admin-raw")
        .json(&json!({"value": "123"}))
        .send()
        .await
        .unwrap();
    assert_eq!(put_sec.status(), StatusCode::NOT_FOUND);
    let local_reload_http = client
        .post(format!("http://{op_addr}/_local/reload"))
        .bearer_auth("admin-raw")
        .send()
        .await
        .unwrap();
    assert_eq!(local_reload_http.status(), StatusCode::NOT_FOUND);

    // Operator listener serves OpenAPI 3.1 schema and returns 404 for webhook/observability routes
    let openapi_resp = client
        .get(format!("http://{op_addr}/api/v1/openapi.json"))
        .bearer_auth("admin-raw")
        .send()
        .await
        .unwrap();
    assert_eq!(openapi_resp.status(), StatusCode::OK);
    let openapi_json: Value = openapi_resp.json().await.unwrap();
    assert!(openapi_json["openapi"].as_str().unwrap().starts_with("3.1"));
    assert!(openapi_json["paths"]["/api/v1/secrets"].is_object());
    assert!(openapi_json["paths"]["/api/v1/auth/session"].is_object());

    assert_eq!(
        client
            .post(format!("http://{op_addr}/webhooks/v1/github-pr"))
            .bearer_auth("admin-raw")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        client
            .get(format!("http://{op_addr}/healthz"))
            .bearer_auth("admin-raw")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // 2. Webhook Ingress listener: Operator & Observability routes MUST return 404
    for path in [
        "/api/v1/status",
        "/api/v1/secrets",
        "/api/v1/bundles",
        "/healthz",
        "/readyz",
        "/metrics",
    ] {
        let resp = client
            .get(format!("http://{wh_addr}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "webhook listener must 404 on {path}"
        );
    }
    let unknown_hook = client
        .post(format!("http://{wh_addr}/webhooks/v1/does-not-exist"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_hook.status(), StatusCode::NOT_FOUND);

    // 3. Observability listener: /healthz, /readyz, /metrics work; Operator & Webhook routes MUST return 404
    let healthz = client
        .get(format!("http://{obs_addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(healthz.status(), StatusCode::OK);
    let healthz_json: Value = healthz.json().await.unwrap();
    assert_eq!(healthz_json["status"], "ok");
    assert_eq!(healthz_json["database"], "ok");

    let readyz = client
        .get(format!("http://{obs_addr}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(readyz.status(), StatusCode::OK);
    let readyz_json: Value = readyz.json().await.unwrap();
    assert_eq!(readyz_json["status"], "ready");
    assert_eq!(readyz_json["database"]["ok"], true);
    assert_eq!(readyz_json["secrets"]["ok"], true);

    let metrics = client
        .get(format!("http://{obs_addr}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(metrics.status(), StatusCode::OK);
    let metrics_body = metrics.text().await.unwrap();
    assert!(metrics_body.contains("micro_agents_up 1"));
    assert!(metrics_body.contains("micro_agents_secrets_count 1"));

    for path in [
        "/api/v1/status",
        "/api/v1/secrets",
        "/webhooks/v1/github-pr",
    ] {
        let resp = client
            .get(format!("http://{obs_addr}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "observability listener must 404 on {path}"
        );
    }

    daemon.shutdown().await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies scoped RBAC bearer tokens, signed HttpOnly SameSite=Strict session cookies, and Host/Origin CSRF guards"
)]
async fn operator_http_enforces_scoped_bearer_tokens_and_cookie_csrf_guards() {
    let tmp = TempDir::new().unwrap();
    let cfg = RuntimeConfig {
        runtime_dir: tmp.path().join("runtime"),
        listeners: ListenersConfig {
            operator: OperatorListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
                trust_proxy_tls: true,
                tokens: vec![
                    token_cfg("admin-u", OperatorRole::Admin, "tok-admin"),
                    token_cfg("op-u", OperatorRole::Operator, "tok-operator"),
                    token_cfg("ing-u", OperatorRole::Ingest, "tok-ingest"),
                    token_cfg("ro-u", OperatorRole::ReadOnly, "tok-readonly"),
                ],
                ..OperatorListenerConfig::default()
            },
            ..ListenersConfig::default()
        },
        ..RuntimeConfig::default()
    };

    let daemon = start_daemon_with_env(
        cfg,
        Arc::new(FakeSandboxBackend::echo_default()),
        false,
        &BTreeMap::new(),
    )
    .await
    .unwrap();
    let op_addr = daemon.operator_http_addr().unwrap();
    let base = format!("http://{op_addr}");
    let client = reqwest::Client::new();

    // Missing / wrong bearer token -> 401 RFC 9457 ProblemDetails
    let unauth = client
        .get(format!("{base}/api/v1/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        unauth
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(PROBLEM_JSON_CONTENT_TYPE)
    );
    let bad_tok = client
        .get(format!("{base}/api/v1/status"))
        .bearer_auth("wrong-token")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_tok.status(), StatusCode::UNAUTHORIZED);

    // Scope enforcement: read_only & ingest can GET but cannot POST /api/v1/flows/*/runs
    assert_eq!(
        client
            .get(format!("{base}/api/v1/status"))
            .bearer_auth("tok-readonly")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{base}/api/v1/flows/pr-review/runs"))
            .bearer_auth("tok-readonly")
            .json(&json!({"input": {}}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base}/api/v1/flows/pr-review/runs"))
            .bearer_auth("tok-ingest")
            .json(&json!({"input": {}}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    // operator passes RBAC (gets 404 because no bundle is published yet, not 403)
    assert_eq!(
        client
            .post(format!("{base}/api/v1/flows/pr-review/runs"))
            .bearer_auth("tok-operator")
            .json(&json!({"input": {}}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // Exchange bearer token for signed HttpOnly; SameSite=Strict; Secure session cookie
    let sess_resp = client
        .post(format!("{base}/api/v1/auth/session"))
        .bearer_auth("tok-operator")
        .send()
        .await
        .unwrap();
    assert_eq!(sess_resp.status(), StatusCode::OK);
    let set_cookie = sess_resp
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();
    assert!(set_cookie.contains("ma_session="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(set_cookie.contains("Secure"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();

    // Valid cookie works for GET
    let ok_cookie = client
        .get(format!("{base}/api/v1/status"))
        .header(header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_cookie.status(), StatusCode::OK);

    // Tampered cookie signature is rejected with 401
    let mut tampered = cookie_pair.clone();
    tampered.push('X');
    let bad_cookie = client
        .get(format!("{base}/api/v1/status"))
        .header(header::COOKIE, &tampered)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_cookie.status(), StatusCode::UNAUTHORIZED);

    // DNS-rebinding: disallowed Host header -> 403 Forbidden
    let bad_host = client
        .get(format!("{base}/api/v1/status"))
        .header(header::HOST, "evil.attacker.invalid")
        .bearer_auth("tok-admin")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

    // Anti-CSRF: foreign Origin on POST -> 403 Forbidden
    let bad_origin = client
        .post(format!("{base}/api/v1/flows/pr-review/runs"))
        .header(header::ORIGIN, "https://evil.attacker.invalid")
        .header(header::COOKIE, &cookie_pair)
        .json(&json!({"input": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    // Anti-CSRF: cookie-authenticated POST without Origin -> 403 Forbidden
    let no_origin = client
        .post(format!("{base}/api/v1/flows/pr-review/runs"))
        .header(header::COOKIE, &cookie_pair)
        .json(&json!({"input": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_origin.status(), StatusCode::FORBIDDEN);

    // Same-origin Origin on cookie-authenticated POST passes auth/CSRF (404 no bundle)
    let same_origin = client
        .post(format!("{base}/api/v1/flows/pr-review/runs"))
        .header(header::ORIGIN, &base)
        .header(header::COOKIE, &cookie_pair)
        .json(&json!({"input": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(same_origin.status(), StatusCode::NOT_FOUND);

    // Logout clears cookie
    let logout = client
        .delete(format!("{base}/api/v1/auth/session"))
        .header(header::ORIGIN, &base)
        .header(header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    assert!(
        logout
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .contains("Max-Age=0")
    );

    daemon.shutdown().await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies Idempotency-Key replay and 409 Conflict payload-divergence detection on mutating POSTs"
)]
async fn idempotency_key_replays_identical_post_and_rejects_divergent_payload_with_409() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let manifest_dir = tmp.path().join("manifests");
    fs::create_dir_all(manifest_dir.join("agents")).unwrap();
    fs::create_dir_all(manifest_dir.join("flows")).unwrap();

    let image = format!("ghcr.io/acme/claude@sha256:{}", "b".repeat(64));
    fs::write(
        manifest_dir.join("agents/echo.yaml"),
        format!(
            r#"
schema_version: "v1"
name: echo
version: "1.0.0"
description: "Echo agent"
image: "{image}"
resources: {{ vcpus: 1, memory_mib: 512, scratch_disk_mib: 512 }}
timeout: "1m"
cli: {{ profile: claude, output_mode: file }}
input_schema:
  type: object
  required: [msg]
  properties:
    msg: {{ type: string }}
output_schema:
  type: object
  required: [ok]
  properties:
    ok: {{ type: boolean }}
prompt_template: "Say {{{{ input.msg }}}}"
"#
        ),
    )
    .unwrap();
    fs::write(
        manifest_dir.join("flows/echo-flow.yaml"),
        r#"
schema_version: "v1"
name: echo-flow
fail_fast: true
steps:
  - id: step1
    kind: invocation
    agent: "echo@^1.0"
"#,
    )
    .unwrap();

    let bundle = load_bundle_from_dir(&manifest_dir).unwrap();
    let obj_store = LocalFsObjectStore::new(runtime_dir.join("objects")).unwrap();
    BundleStore::new(obj_store)
        .publish(&bundle, ValidationMode::Strict, None)
        .await
        .unwrap();

    let fake = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"ok":true}"#.to_vec()),
        exit_code: Some(0),
        ..FakeGuestScenario::default()
    }));

    let cfg = RuntimeConfig {
        runtime_dir,
        listeners: ListenersConfig {
            operator: OperatorListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
                tokens: vec![token_cfg("ops", OperatorRole::Operator, "tok-op")],
                ..OperatorListenerConfig::default()
            },
            ..ListenersConfig::default()
        },
        ..RuntimeConfig::default()
    };

    let daemon = start_daemon_with_env(cfg, fake, false, &BTreeMap::new())
        .await
        .unwrap();
    let op_addr = daemon.operator_http_addr().unwrap();
    let client = reqwest::Client::new();

    let first = client
        .post(format!("http://{op_addr}/api/v1/flows/echo-flow/runs"))
        .bearer_auth("tok-op")
        .header(IDEMPOTENCY_KEY_HEADER, "idem-run-001")
        .json(&json!({"input": {"msg": "hello"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::CREATED);
    assert!(first.headers().get(IDEMPOTENCY_REPLAYED_HEADER).is_none());
    let first_json: Value = first.json().await.unwrap();
    let first_run_id = first_json["flow_run"]["id"].as_str().unwrap().to_owned();

    // Identical POST with same Idempotency-Key replays cached response without running again
    let replay = client
        .post(format!("http://{op_addr}/api/v1/flows/echo-flow/runs"))
        .bearer_auth("tok-op")
        .header(IDEMPOTENCY_KEY_HEADER, "idem-run-001")
        .json(&json!({"input": {"msg": "hello"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::CREATED);
    assert_eq!(
        replay
            .headers()
            .get(IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let replay_json: Value = replay.json().await.unwrap();
    assert_eq!(replay_json["flow_run"]["id"], first_run_id);

    // Divergent payload with same Idempotency-Key -> 409 Conflict
    let conflict = client
        .post(format!("http://{op_addr}/api/v1/flows/echo-flow/runs"))
        .bearer_auth("tok-op")
        .header(IDEMPOTENCY_KEY_HEADER, "idem-run-001")
        .json(&json!({"input": {"msg": "different"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    let prob: ProblemDetails = conflict.json().await.unwrap();
    assert_eq!(prob.status, 409);

    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn reload_handle_live_reloads_secrets_and_tls_certificates_without_restarting_listener() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let enc_path = runtime_dir.join("secrets.enc");
    let key_path = tmp.path().join("master.key");
    let cert_path = tmp.path().join("server.crt");
    let tls_key_path = tmp.path().join("server.key");

    let master_key = MasterKey::generate();
    fs::write(&key_path, master_key.to_hex().as_str()).unwrap();
    let writer = EncryptedFileSecretProvider::open_or_create(&enc_path, master_key).unwrap();
    writer
        .set_secret("alpha", SecretBytes::new(b"val-alpha".to_vec()))
        .await
        .unwrap();

    let (cert1_pem, key1_pem, cert1_der) = generate_self_signed_pem("cert-one");
    let (cert2_pem, key2_pem, cert2_der) = generate_self_signed_pem("cert-two");
    fs::write(&cert_path, &cert1_pem).unwrap();
    fs::write(&tls_key_path, &key1_pem).unwrap();

    let cfg = RuntimeConfig {
        runtime_dir,
        secrets: SecretsConfig {
            provider: "encrypted_file".to_owned(),
            file: Some(enc_path),
            master_key_file: Some(key_path),
        },
        listeners: ListenersConfig {
            operator: OperatorListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
                tls_cert_file: Some(cert_path.clone()),
                tls_key_file: Some(tls_key_path.clone()),
                tokens: vec![token_cfg("admin", OperatorRole::Admin, "tls-admin-tok")],
                ..OperatorListenerConfig::default()
            },
            ..ListenersConfig::default()
        },
        ..RuntimeConfig::default()
    };

    let daemon = start_daemon_with_env(
        cfg,
        Arc::new(FakeSandboxBackend::echo_default()),
        false,
        &BTreeMap::new(),
    )
    .await
    .unwrap();
    let tls_addr = daemon.operator_http_addr().unwrap();

    // 1. Verify initial TLS cert1 and initial secret ["alpha"]
    let peer_der_1 = fetch_peer_cert_der(tls_addr, &cert1_pem).await;
    assert_eq!(peer_der_1, cert1_der);

    let client1 = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(cert1_pem.as_bytes()).unwrap())
        .build()
        .unwrap();
    let sec1: Value = client1
        .get(format!(
            "https://127.0.0.1:{}/api/v1/secrets",
            tls_addr.port()
        ))
        .bearer_auth("tls-admin-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sec1["items"].as_array().unwrap().len(), 1);
    assert_eq!(sec1["items"][0]["name"], "alpha");

    // 2. Update cert2 on disk and add secret "beta", then live-reload WITHOUT restarting listener
    fs::write(&cert_path, &cert2_pem).unwrap();
    fs::write(&tls_key_path, &key2_pem).unwrap();
    writer
        .set_secret("beta", SecretBytes::new(b"val-beta".to_vec()))
        .await
        .unwrap();

    let report = daemon.reload_handle().reload().await.unwrap();
    assert!(report.secrets_reloaded);
    assert!(report.tls_reloaded);
    assert_eq!(report.secrets_count, 2);

    // 3. Same listening socket now serves cert2 AND updated secrets ["alpha", "beta"]
    let peer_der_2 = fetch_peer_cert_der(tls_addr, &cert2_pem).await;
    assert_eq!(peer_der_2, cert2_der);
    assert_ne!(peer_der_1, peer_der_2);

    let client2 = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(cert2_pem.as_bytes()).unwrap())
        .build()
        .unwrap();
    let sec2: Value = client2
        .get(format!(
            "https://127.0.0.1:{}/api/v1/secrets",
            tls_addr.port()
        ))
        .bearer_auth("tls-admin-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sec2["items"].as_array().unwrap().len(), 2);

    daemon.shutdown().await.unwrap();
}

async fn fetch_peer_cert_der(addr: std::net::SocketAddr, root_pem: &str) -> Vec<u8> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut root_store = rustls::RootCertStore::empty();
    let mut reader = std::io::Cursor::new(root_pem.as_bytes());
    for cert in rustls_pemfile::certs(&mut reader) {
        root_store.add(cert.unwrap()).unwrap();
    }
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls_stream = connector.connect(server_name, stream).await.unwrap();
    let (_, conn) = tls_stream.get_ref();
    conn.peer_certificates().unwrap()[0].as_ref().to_vec()
}
