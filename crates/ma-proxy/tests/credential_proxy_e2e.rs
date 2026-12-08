use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ma_core::config::EgressCeilingConfig;
use ma_core::domain::{FailureClass, FailureCode, SecretBytes, SecretMeta};
use ma_core::ids::{FlowRunId, InvocationId};
use ma_core::traits::{
    AuditFilter, AuditStore, ObjectStore, SecretError, SecretProvider, StateStore,
};
use ma_proxy::audit::SqliteAuditStore;
use ma_proxy::ca::SandboxCa;
use ma_proxy::policy::{CredentialBinding, EffectiveEgressPolicy, EgressQuotas, L7Profile};
use ma_proxy::proxy::{CredentialProxy, CredentialProxyConfig};
use ma_proxy::sse::LlmTokenUsage;
use ma_proxy::ssrf::{HostResolver, OverrideDialer, ProductionSsrfDialer};
use ma_secrets::SentinelToken;
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use parking_lot::RwLock;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[derive(Default)]
struct InMemorySecretProvider {
    map: RwLock<BTreeMap<String, SecretBytes>>,
}

impl InMemorySecretProvider {
    fn with_secret(name: &str, value: &str) -> Self {
        let mut map = BTreeMap::new();
        map.insert(name.to_owned(), SecretBytes::new(value.as_bytes().to_vec()));
        Self {
            map: RwLock::new(map),
        }
    }
}

#[async_trait]
impl SecretProvider for InMemorySecretProvider {
    async fn get_secret(&self, name: &str) -> Result<Option<SecretBytes>, SecretError> {
        Ok(self.map.read().get(name).cloned())
    }

    async fn list_metadata(&self) -> Result<Vec<SecretMeta>, SecretError> {
        Ok(self
            .map
            .read()
            .keys()
            .map(|k| SecretMeta {
                name: k.clone(),
                updated_at: None,
            })
            .collect())
    }

    async fn set_secret(&self, name: &str, value: SecretBytes) -> Result<(), SecretError> {
        self.map.write().insert(name.to_owned(), value);
        Ok(())
    }

    async fn delete_secret(&self, name: &str) -> Result<(), SecretError> {
        self.map.write().remove(name);
        Ok(())
    }

    async fn reload(&self) -> Result<(), SecretError> {
        Ok(())
    }
}

struct FixedResolver(Vec<SocketAddr>);

#[async_trait]
impl HostResolver for FixedResolver {
    async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<SocketAddr>, std::io::Error> {
        Ok(self.0.clone())
    }
}

fn tls_client_config_trusting_pem(ca_pem: &[u8]) -> Arc<ClientConfig> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = RootCertStore::empty();
    let mut reader = std::io::Cursor::new(ca_pem);
    for cert in rustls_pemfile::certs(&mut reader) {
        roots.add(cert.expect("parse CA cert")).expect("add root");
    }
    let mut cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

/// Upper bound for polling asynchronous proxy side effects; generous for slow CI hosts.
const WAIT_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);
/// Interval between polls of asynchronous proxy side effects.
const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(10);

/// Spawns a local HTTPS server using its own ephemeral CA for `host` and returns `(addr, ca_pem)`.
async fn spawn_https_server<F, Fut, B>(host: &str, handler: F) -> (SocketAddr, Vec<u8>)
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let ca = SandboxCa::generate().expect("generate test server CA");
    let ca_pem = ca.ca_pem().to_vec();
    let server_cfg = ca.server_config_for_host(host).expect("server config");
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let _ = server_http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(tls),
                        service_fn(move |req| {
                            let h = Arc::clone(&handler);
                            async move { Ok::<_, std::convert::Infallible>(h(req).await) }
                        }),
                    )
                    .await;
            });
        }
    });

    (addr, ca_pem)
}

/// Sends a raw HTTP/1.1 `CONNECT host:port` request over a duplex Port 5002 stream and returns
/// `(status_code, remaining_duplex_stream)`.
async fn open_connect_tunnel(
    proxy: &CredentialProxy,
    authority: &str,
) -> (u16, tokio::io::DuplexStream) {
    let (mut client_io, host_io) = tokio::io::duplex(64 * 1024);
    let proxy_clone = proxy.clone();
    tokio::spawn(async move {
        let _ = proxy_clone.handle_stream(Box::new(host_io)).await;
    });

    let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    client_io
        .write_all(req.as_bytes())
        .await
        .expect("write CONNECT");

    let mut header_buf = Vec::new();
    let mut byte = [0_u8; 1];
    while !header_buf.ends_with(b"\r\n\r\n") {
        let n = client_io.read(&mut byte).await.expect("read status");
        assert!(n > 0, "unexpected EOF while reading CONNECT response");
        header_buf.push(byte[0]);
    }
    let header_str = std::str::from_utf8(&header_buf).expect("UTF-8 CONNECT response");
    let status_line = header_str.lines().next().expect("status line");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code token")
        .parse()
        .expect("numeric status code");
    (code, client_io)
}

async fn https_request_through_proxy(
    proxy: &CredentialProxy,
    connect_host: &str,
    tls_sni: &str,
    client_tls_cfg: Arc<ClientConfig>,
    req: Request<Full<Bytes>>,
) -> Result<Response<Incoming>, String> {
    let (code, tunnel) = open_connect_tunnel(proxy, &format!("{connect_host}:443")).await;
    if code != 200 {
        return Err(format!("CONNECT returned HTTP {code}"));
    }
    let server_name =
        ServerName::try_from(tls_sni.to_owned()).map_err(|e| format!("bad server name: {e}"))?;
    let tls = TlsConnector::from(client_tls_cfg)
        .connect(server_name, tunnel)
        .await
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|e| format!("HTTP handshake failed: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
        .send_request(req)
        .await
        .map_err(|e| format!("HTTP send_request failed: {e}"))
}

#[tokio::test]
async fn air_gapped_invocation_disables_egress_and_closes_port_5002_stream_immediately() {
    let tmp = TempDir::new().expect("tempdir");
    let audit = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).expect("audit"));
    let policy = EffectiveEgressPolicy::builder().build().expect("air gap");

    let proxy = CredentialProxy::new(CredentialProxyConfig {
        flow_run_id: FlowRunId::new(),
        invocation_id: InvocationId::new(),
        policy,
        secrets: Arc::new(InMemorySecretProvider::default()),
        dialer: Arc::new(ProductionSsrfDialer::new()),
        audit_store: Arc::clone(&audit) as Arc<dyn AuditStore>,
        state_store: None,
        upstream_tls_config: None,
    })
    .expect("construct air-gapped proxy");

    assert!(!proxy.egress_enabled());
    assert!(proxy.ca_pem().is_none());

    let (mut guest_io, host_io) = tokio::io::duplex(4096);
    proxy
        .handle_stream(Box::new(host_io))
        .await
        .expect("air-gapped handle_stream closes cleanly");

    let _ = guest_io
        .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
        .await;
    let mut buf = [0_u8; 64];
    let n = guest_io.read(&mut buf).await.expect("read EOF");
    assert_eq!(
        n, 0,
        "air-gapped Port 5002 stream must be closed immediately"
    );

    audit.flush().await.expect("flush audit");
    let page = audit
        .query(AuditFilter {
            decision: Some("deny".to_owned()),
            limit: 10,
            ..AuditFilter::default()
        })
        .await
        .expect("query audit");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].reason.as_deref(), Some("egress_disabled"));
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end test covering MITM substitution, blind CONNECT, SNI mismatch, and plaintext denial"
)]
#[tokio::test]
async fn selective_mitm_substitutes_sentinel_on_bound_host_and_blind_connect_preserves_upstream_cert_with_sni_check()
 {
    let tmp = TempDir::new().expect("tempdir");
    let audit = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).expect("audit"));

    // 1. Upstream LLM server on api.anthropic.com echoing received x-api-key header
    let (llm_addr, llm_ca_pem) = spawn_https_server("api.anthropic.com", |req| async move {
        let received_key = req
            .headers()
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from(format!("key={received_key}"))))
            .unwrap()
    })
    .await;

    // 2. Upstream plain allowlisted registry server on registry.npmjs.org (uses its OWN CA!)
    let (reg_addr, reg_ca_pem) = spawn_https_server("registry.npmjs.org", |_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"package-tarball-ok")))
            .unwrap()
    })
    .await;

    let sentinel = SentinelToken::generate();
    let policy = EffectiveEgressPolicy::builder()
        .allow_domains(["registry.npmjs.org"])
        .credential(CredentialBinding {
            sentinel: sentinel.clone(),
            secret_name: "anthropic_api_key".to_owned(),
            allowed_hosts: vec!["api.anthropic.com".to_owned()],
            header: Some("x-api-key".to_owned()),
            prefix: None,
        })
        .build()
        .expect("build policy");

    let dialer = OverrideDialer::new()
        .with_route("api.anthropic.com", llm_addr)
        .with_route("registry.npmjs.org", reg_addr);

    let proxy = CredentialProxy::new(CredentialProxyConfig {
        flow_run_id: FlowRunId::new(),
        invocation_id: InvocationId::new(),
        policy,
        secrets: Arc::new(InMemorySecretProvider::with_secret(
            "anthropic_api_key",
            "sk-ant-real-secret-999",
        )),
        dialer: Arc::new(dialer),
        audit_store: Arc::clone(&audit) as Arc<dyn AuditStore>,
        state_store: None,
        upstream_tls_config: Some(tls_client_config_trusting_pem(&llm_ca_pem)),
    })
    .expect("build proxy");

    assert!(proxy.egress_enabled());
    let sandbox_ca_pem = proxy.ca_pem().expect("ephemeral CA PEM present");

    // A. Credential-injected host uses selective MITM (guest trusts ONLY ephemeral SandboxCa)
    // and substitutes ma_sec_* with real secret on authorized host!
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/messages")
        .header("host", "api.anthropic.com")
        .header("x-api-key", sentinel.expose_str())
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap();
    let resp = https_request_through_proxy(
        &proxy,
        "api.anthropic.com",
        "api.anthropic.com",
        tls_client_config_trusting_pem(sandbox_ca_pem),
        req,
    )
    .await
    .expect("selective MITM request succeeds");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), b"key=sk-ant-real-secret-999");

    // B. Plain allowlisted domain uses blind CONNECT tunnel WITHOUT TLS termination:
    // guest trusts ONLY the upstream server's own cert (NOT SandboxCa)!
    let req = Request::builder()
        .method(Method::GET)
        .uri("/lodash")
        .header("host", "registry.npmjs.org")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = https_request_through_proxy(
        &proxy,
        "registry.npmjs.org",
        "registry.npmjs.org",
        tls_client_config_trusting_pem(&reg_ca_pem),
        req,
    )
    .await
    .expect("blind CONNECT tunnel succeeds with pinned upstream cert");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), b"package-tarball-ok");

    // C. Domain-fronting attempt (CONNECT registry.npmjs.org:443 with mismatched SNI evil.example)
    // must be rejected by SNI check!
    let req = Request::builder()
        .method(Method::GET)
        .uri("/")
        .header("host", "evil.example")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let err = https_request_through_proxy(
        &proxy,
        "registry.npmjs.org",
        "evil.example",
        tls_client_config_trusting_pem(&reg_ca_pem),
        req,
    )
    .await
    .expect_err("mismatched SNI must be rejected on blind CONNECT tunnel");
    assert!(err.contains("TLS handshake failed"));

    // D. Plaintext HTTP request denied by default with 403
    let (mut client_io, host_io) = tokio::io::duplex(4096);
    let proxy_clone = proxy.clone();
    tokio::spawn(async move {
        let _ = proxy_clone.handle_stream(Box::new(host_io)).await;
    });
    client_io
        .write_all(b"GET http://registry.npmjs.org/ HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n")
        .await
        .unwrap();
    let mut resp_buf = vec![0_u8; 256];
    let n = client_io.read(&mut resp_buf).await.unwrap();
    let resp_str = std::str::from_utf8(&resp_buf[..n]).unwrap();
    assert!(resp_str.starts_with("HTTP/1.1 403"));

    // Verify SNI mismatch and plaintext denial recorded in audit (written by spawned proxy tasks).
    let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    loop {
        audit.flush().await.expect("flush audit");
        let denies = audit
            .query(AuditFilter {
                decision: Some("deny".to_owned()),
                limit: 20,
                ..AuditFilter::default()
            })
            .await
            .expect("query denies");
        let reasons: Vec<Option<&str>> = denies.items.iter().map(|e| e.reason.as_deref()).collect();
        if reasons.contains(&Some("sni_mismatch"))
            && reasons.contains(&Some("plaintext_http_denied"))
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected sni_mismatch and plaintext_http_denied audit entries, got {reasons:?}"
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

#[tokio::test]
async fn production_dialer_blocks_ssrf_ips_with_403_and_records_egress_audit() {
    let tmp = TempDir::new().expect("tempdir");
    let audit = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).expect("audit"));

    let ssrf_cases = [
        ("loopback.test", "127.0.0.1:443"),
        ("rfc1918.test", "10.0.0.5:443"),
        ("metadata.test", "169.254.169.254:443"),
        ("cgnat.test", "100.64.0.1:443"),
        ("ula.test", "[fc00::1]:443"),
        ("v4mapped.test", "[::ffff:169.254.169.254]:443"),
    ];

    for (host, target_addr) in ssrf_cases {
        let policy = EffectiveEgressPolicy::builder()
            .allow_domains([host])
            .build()
            .expect("policy");
        let dialer = ProductionSsrfDialer::with_resolver(Arc::new(FixedResolver(vec![
            target_addr.parse().expect("addr"),
        ])));
        let proxy = CredentialProxy::new(CredentialProxyConfig {
            flow_run_id: FlowRunId::new(),
            invocation_id: InvocationId::new(),
            policy,
            secrets: Arc::new(InMemorySecretProvider::default()),
            dialer: Arc::new(dialer),
            audit_store: Arc::clone(&audit) as Arc<dyn AuditStore>,
            state_store: None,
            upstream_tls_config: None,
        })
        .expect("proxy");

        let (code, _stream) = open_connect_tunnel(&proxy, &format!("{host}:443")).await;
        assert_eq!(
            code, 403,
            "SSRF target {host} ({target_addr}) must return 403"
        );
    }

    audit.flush().await.expect("flush");
    let denies = audit
        .query(AuditFilter {
            decision: Some("deny".to_owned()),
            limit: 20,
            ..AuditFilter::default()
        })
        .await
        .expect("query denies");
    assert_eq!(denies.items.len(), ssrf_cases.len());
    assert!(
        denies
            .items
            .iter()
            .all(|e| e.reason.as_deref() == Some("ssrf_blocked"))
    );
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end test comparing block_and_flag and terminate_sandbox exfiltration modes"
)]
#[tokio::test]
async fn sentinel_exfiltration_block_and_flag_vs_terminate_sandbox() {
    let tmp = TempDir::new().expect("tempdir");
    let audit = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).expect("audit"));
    let state_store = Arc::new(
        SqliteStateStore::open(tmp.path().join("state").join("runtime.db")).expect("state db"),
    );

    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&upstream_hits);
    let (github_addr, github_ca_pem) =
        spawn_https_server::<_, _, Full<Bytes>>("api.github.com", move |_req| {
            hits.fetch_add(1, Ordering::SeqCst);
            async {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            }
        })
        .await;

    let sentinel = SentinelToken::generate();

    // 1. Default mode: block_and_flag (returns 403, persists critical alert, does NOT terminate)
    let policy_flag = EffectiveEgressPolicy::builder()
        .ceiling(EgressCeilingConfig {
            deny_domains: Vec::new(),
            sentinel_exfiltration_mode: "block_and_flag".to_owned(),
        })
        .credential(CredentialBinding {
            sentinel: sentinel.clone(),
            secret_name: "anthropic_api_key".to_owned(),
            allowed_hosts: vec!["api.anthropic.com".to_owned()],
            header: Some("x-api-key".to_owned()),
            prefix: None,
        })
        .l7_profile("api.github.com", L7Profile::RestReadOnly)
        .build()
        .expect("policy flag");

    let proxy_flag = CredentialProxy::new(CredentialProxyConfig {
        flow_run_id: FlowRunId::new(),
        invocation_id: InvocationId::new(),
        policy: policy_flag,
        secrets: Arc::new(InMemorySecretProvider::with_secret(
            "anthropic_api_key",
            "sk-ant-real-secret",
        )),
        dialer: Arc::new(OverrideDialer::new().with_route("api.github.com", github_addr)),
        audit_store: Arc::clone(&audit) as Arc<dyn AuditStore>,
        state_store: Some(Arc::clone(&state_store) as Arc<dyn StateStore>),
        upstream_tls_config: Some(tls_client_config_trusting_pem(&github_ca_pem)),
    })
    .expect("proxy flag");

    let exfil_req = Request::builder()
        .method(Method::GET)
        .uri("/repos/acme/payments")
        .header("host", "api.github.com")
        .header("x-leaked", sentinel.expose_str())
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = https_request_through_proxy(
        &proxy_flag,
        "api.github.com",
        "api.github.com",
        tls_client_config_trusting_pem(proxy_flag.ca_pem().unwrap()),
        exfil_req,
    )
    .await
    .expect("block_and_flag responds with 403");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(!proxy_flag.termination_token().is_cancelled());
    assert!(proxy_flag.termination_reason().is_none());

    let alerts = state_store.list_alerts(None, 10).await.expect("alerts");
    assert_eq!(alerts.items.len(), 1);
    assert_eq!(alerts.items[0].code, "sentinel_exfiltration");
    assert_eq!(alerts.items[0].severity, "critical");
    assert!(!alerts.items[0].message.contains(sentinel.expose_str()));

    // 2. Opt-in mode: terminate_sandbox (returns 403/closes + cancels token with (Policy, SentinelExfiltration))
    let policy_kill = EffectiveEgressPolicy::builder()
        .ceiling(EgressCeilingConfig {
            deny_domains: Vec::new(),
            sentinel_exfiltration_mode: "terminate_sandbox".to_owned(),
        })
        .credential(CredentialBinding {
            sentinel: sentinel.clone(),
            secret_name: "anthropic_api_key".to_owned(),
            allowed_hosts: vec!["api.anthropic.com".to_owned()],
            header: Some("x-api-key".to_owned()),
            prefix: None,
        })
        .l7_profile("api.github.com", L7Profile::RestReadOnly)
        .build()
        .expect("policy kill");

    let proxy_kill = CredentialProxy::new(CredentialProxyConfig {
        flow_run_id: FlowRunId::new(),
        invocation_id: InvocationId::new(),
        policy: policy_kill,
        secrets: Arc::new(InMemorySecretProvider::with_secret(
            "anthropic_api_key",
            "sk-ant-real-secret",
        )),
        dialer: Arc::new(OverrideDialer::new().with_route("api.github.com", github_addr)),
        audit_store: Arc::clone(&audit) as Arc<dyn AuditStore>,
        state_store: Some(Arc::clone(&state_store) as Arc<dyn StateStore>),
        upstream_tls_config: Some(tls_client_config_trusting_pem(&github_ca_pem)),
    })
    .expect("proxy kill");

    let exfil_req2 = Request::builder()
        .method(Method::GET)
        .uri("/repos/acme/payments")
        .header("host", "api.github.com")
        .header("authorization", format!("Bearer {}", sentinel.expose_str()))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let _ = https_request_through_proxy(
        &proxy_kill,
        "api.github.com",
        "api.github.com",
        tls_client_config_trusting_pem(proxy_kill.ca_pem().unwrap()),
        exfil_req2,
    )
    .await;

    assert!(proxy_kill.termination_token().is_cancelled());
    let term = proxy_kill
        .termination_reason()
        .expect("termination reason set");
    assert_eq!(term.failure_class, FailureClass::Policy);
    assert_eq!(term.failure_code, FailureCode::SentinelExfiltration);

    let alerts_after = state_store.list_alerts(None, 10).await.expect("alerts");
    assert_eq!(alerts_after.items.len(), 2);
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        0,
        "sentinel requests must never reach upstream"
    );
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end test verifying rest_read_only and git_read_only L7 profiles over HTTPS MITM"
)]
#[tokio::test]
async fn l7_profiles_enforce_rest_read_only_and_git_read_only_over_https_mitm() {
    let tmp = TempDir::new().expect("tempdir");
    let audit = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).expect("audit"));

    let (rest_addr, rest_ca_pem) = spawn_https_server("api.github.com", |req| async move {
        let m = req.method().as_str().to_owned();
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from(format!("upstream:{m}"))))
            .unwrap()
    })
    .await;

    let (git_addr, git_ca_pem) = spawn_https_server("github.com", |req| async move {
        let p = req.uri().to_string();
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from(format!("git-ok:{p}"))))
            .unwrap()
    })
    .await;

    let mut combined_ca = rest_ca_pem.clone();
    combined_ca.extend_from_slice(&git_ca_pem);

    let policy = EffectiveEgressPolicy::builder()
        .l7_profile("api.github.com", L7Profile::RestReadOnly)
        .l7_profile(
            "github.com",
            L7Profile::GitReadOnly {
                allowed_repos: vec!["acme/payments".to_owned()],
            },
        )
        .build()
        .expect("policy");

    let proxy = CredentialProxy::new(CredentialProxyConfig {
        flow_run_id: FlowRunId::new(),
        invocation_id: InvocationId::new(),
        policy,
        secrets: Arc::new(InMemorySecretProvider::default()),
        dialer: Arc::new(
            OverrideDialer::new()
                .with_route("api.github.com", rest_addr)
                .with_route("github.com", git_addr),
        ),
        audit_store: Arc::clone(&audit) as Arc<dyn AuditStore>,
        state_store: None,
        upstream_tls_config: Some(tls_client_config_trusting_pem(&combined_ca)),
    })
    .expect("proxy");

    let guest_tls = tls_client_config_trusting_pem(proxy.ca_pem().unwrap());

    // rest_read_only: GET & HEAD permitted
    for method in [Method::GET, Method::HEAD] {
        let req = Request::builder()
            .method(method)
            .uri("/repos/acme/payments/pulls/42")
            .header("host", "api.github.com")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = https_request_through_proxy(
            &proxy,
            "api.github.com",
            "api.github.com",
            Arc::clone(&guest_tls),
            req,
        )
        .await
        .expect("GET/HEAD allowed");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // rest_read_only: POST, PUT, PATCH, DELETE rejected with 403
    for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        let req = Request::builder()
            .method(method.clone())
            .uri("/repos/acme/payments/pulls/42/reviews")
            .header("host", "api.github.com")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        let resp = https_request_through_proxy(
            &proxy,
            "api.github.com",
            "api.github.com",
            Arc::clone(&guest_tls),
            req,
        )
        .await
        .expect("403 response");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{method} must be 403");
    }

    // git_read_only: git-upload-pack on scoped repo permitted
    let git_get = Request::builder()
        .method(Method::GET)
        .uri("/acme/payments.git/info/refs?service=git-upload-pack")
        .header("host", "github.com")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = https_request_through_proxy(
        &proxy,
        "github.com",
        "github.com",
        Arc::clone(&guest_tls),
        git_get,
    )
    .await
    .expect("git-upload-pack info/refs allowed");
    assert_eq!(resp.status(), StatusCode::OK);

    let git_post = Request::builder()
        .method(Method::POST)
        .uri("/acme/payments.git/git-upload-pack")
        .header("host", "github.com")
        .body(Full::new(Bytes::from_static(b"0000")))
        .unwrap();
    let resp = https_request_through_proxy(
        &proxy,
        "github.com",
        "github.com",
        Arc::clone(&guest_tls),
        git_post,
    )
    .await
    .expect("git-upload-pack POST allowed");
    assert_eq!(resp.status(), StatusCode::OK);

    // git_read_only: git-receive-pack rejected with 403
    let git_push = Request::builder()
        .method(Method::POST)
        .uri("/acme/payments.git/git-receive-pack")
        .header("host", "github.com")
        .body(Full::new(Bytes::from_static(b"0000")))
        .unwrap();
    let resp = https_request_through_proxy(
        &proxy,
        "github.com",
        "github.com",
        Arc::clone(&guest_tls),
        git_push,
    )
    .await
    .expect("git-receive-pack 403");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // git_read_only: out-of-scope repo rejected with 403
    let git_other = Request::builder()
        .method(Method::GET)
        .uri("/acme/private-keys.git/info/refs?service=git-upload-pack")
        .header("host", "github.com")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = https_request_through_proxy(
        &proxy,
        "github.com",
        "github.com",
        Arc::clone(&guest_tls),
        git_other,
    )
    .await
    .expect("out-of-scope repo 403");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

struct ChannelBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(None) => Poll::Ready(None),
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end test verifying zero-buffer SSE streaming, token observation, quotas, and JSONL audit artifact"
)]
#[tokio::test]
async fn zero_buffer_sse_streams_chunks_incrementally_extracts_tokens_enforces_quotas_and_archives_audit()
 {
    let tmp = TempDir::new().expect("tempdir");
    let audit = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).expect("audit"));
    let objects = LocalFsObjectStore::new(tmp.path().join("objects")).expect("object store");

    let release_chunk2 = Arc::new(Notify::new());
    let release_clone = Arc::clone(&release_chunk2);

    let (sse_addr, sse_ca_pem) = spawn_https_server("api.anthropic.com", move |_req| {
        let gate = Arc::clone(&release_clone);
        async move {
            let (tx, rx) = mpsc::channel::<Bytes>(4);
            tokio::spawn(async move {
                let _ = tx
                    .send(Bytes::from_static(
                        b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":333,\"cache_read_input_tokens\":12,\"output_tokens\":0}}}\n\n",
                    ))
                    .await;
                // Wait until guest proves it already received chunk 1 before sending chunk 2!
                gate.notified().await;
                let _ = tx
                    .send(Bytes::from_static(
                        b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"NEVER_STORED_PROMPT_OR_COMPLETION\"}}\n\n",
                    ))
                    .await;
                let _ = tx
                    .send(Bytes::from_static(
                        b"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":77}}\n\n",
                    ))
                    .await;
            });
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .body(ChannelBody { rx })
                .unwrap()
        }
    })
    .await;

    let sentinel = SentinelToken::generate();
    let policy = EffectiveEgressPolicy::builder()
        .credential(CredentialBinding {
            sentinel: sentinel.clone(),
            secret_name: "anthropic_api_key".to_owned(),
            allowed_hosts: vec!["api.anthropic.com".to_owned()],
            header: Some("x-api-key".to_owned()),
            prefix: None,
        })
        .quotas(EgressQuotas {
            max_concurrent_connections: 4,
            max_total_bytes: 16 * 1024,
            max_requests_per_minute: 1, // 2nd request must hit 429 quota!
            ..EgressQuotas::default()
        })
        .build()
        .expect("policy");

    let run_id = FlowRunId::new();
    let inv_id = InvocationId::new();
    let proxy = CredentialProxy::new(CredentialProxyConfig {
        flow_run_id: run_id.clone(),
        invocation_id: inv_id.clone(),
        policy,
        secrets: Arc::new(InMemorySecretProvider::with_secret(
            "anthropic_api_key",
            "sk-ant-streaming-real-secret",
        )),
        dialer: Arc::new(OverrideDialer::new().with_route("api.anthropic.com", sse_addr)),
        audit_store: Arc::clone(&audit) as Arc<dyn AuditStore>,
        state_store: None,
        upstream_tls_config: Some(tls_client_config_trusting_pem(&sse_ca_pem)),
    })
    .expect("proxy");

    let guest_tls = tls_client_config_trusting_pem(proxy.ca_pem().unwrap());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/messages")
        .header("host", "api.anthropic.com")
        .header("x-api-key", sentinel.expose_str())
        .body(Full::new(Bytes::from_static(b"{\"stream\":true}")))
        .unwrap();

    let mut resp = https_request_through_proxy(
        &proxy,
        "api.anthropic.com",
        "api.anthropic.com",
        Arc::clone(&guest_tls),
        req,
    )
    .await
    .expect("SSE response headers arrive immediately");
    assert_eq!(resp.status(), StatusCode::OK);

    // Read chunk 1 BEFORE releasing chunk 2 — proves zero-buffer incremental streaming!
    let first_frame =
        tokio::time::timeout(std::time::Duration::from_secs(2), resp.body_mut().frame())
            .await
            .expect("chunk 1 must arrive without waiting for response EOF")
            .expect("some frame")
            .expect("ok frame");
    let first_bytes = first_frame.into_data().expect("data frame");
    assert!(
        std::str::from_utf8(&first_bytes)
            .unwrap()
            .contains("message_start")
    );

    // Now release remaining chunks and drain stream
    release_chunk2.notify_one();
    let mut remaining = Vec::new();
    while let Some(frame) = resp.body_mut().frame().await {
        if let Ok(data) = frame.expect("ok frame").into_data() {
            remaining.extend_from_slice(&data);
        }
    }
    assert!(
        std::str::from_utf8(&remaining)
            .unwrap()
            .contains("\"output_tokens\":77")
    );

    // Usage is recorded by a spawned audit task after the body completes; poll until it lands.
    let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    while proxy.llm_usage().output_tokens == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "llm usage never recorded"
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }
    assert_eq!(
        proxy.llm_usage(),
        LlmTokenUsage {
            input_tokens: 333,
            output_tokens: 77,
            cache_read_tokens: 12,
            cache_creation_tokens: 0,
        }
    );

    // Second request exceeds max_requests_per_minute = 1 -> 429 Too Many Requests
    let req2 = Request::builder()
        .method(Method::POST)
        .uri("/v1/messages")
        .header("host", "api.anthropic.com")
        .header("x-api-key", sentinel.expose_str())
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap();
    let resp2 = https_request_through_proxy(
        &proxy,
        "api.anthropic.com",
        "api.anthropic.com",
        guest_tls,
        req2,
    )
    .await
    .expect("quota response");
    assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);

    // Flush SQLite weekly audit store and archive JSONL artifact to ObjectStore
    audit.flush().await.expect("flush audit");
    let page = audit
        .query(AuditFilter {
            flow_run_id: Some(run_id),
            invocation_id: Some(inv_id),
            limit: 10,
            ..AuditFilter::default()
        })
        .await
        .expect("query audit");
    assert_eq!(page.items.len(), 2);

    let meta = proxy
        .archive_audit_artifact(&objects)
        .await
        .expect("archive jsonl artifact");
    let artifact_bytes = objects.get(&meta.key).await.expect("read jsonl");
    let artifact_text = std::str::from_utf8(&artifact_bytes).expect("utf-8 jsonl");
    assert_eq!(artifact_text.lines().count(), 2);
    assert!(!artifact_text.contains("sk-ant-streaming-real-secret"));
    assert!(!artifact_text.contains(sentinel.expose_str()));
    assert!(!artifact_text.contains("NEVER_STORED_PROMPT_OR_COMPLETION"));
}

#[tokio::test]
async fn selective_mitm_reaps_idle_keep_alive_connections_and_logs_authority_on_quota_denial() {
    let tmp = TempDir::new().expect("tempdir");
    let audit = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).expect("audit"));

    let (upstream_addr, upstream_ca_pem) = spawn_https_server("openrouter.ai", |_req| async {
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"ok")))
            .unwrap()
    })
    .await;

    let sentinel = SentinelToken::generate();
    let policy = EffectiveEgressPolicy::builder()
        .credential(CredentialBinding {
            sentinel: sentinel.clone(),
            secret_name: "openrouter_api_key".to_owned(),
            allowed_hosts: vec!["openrouter.ai".to_owned()],
            header: Some("authorization".to_owned()),
            prefix: Some("Bearer ".to_owned()),
        })
        .quotas(EgressQuotas {
            max_concurrent_connections: 1,
            idle_timeout: std::time::Duration::from_millis(150),
            ..EgressQuotas::default()
        })
        .build()
        .expect("policy");

    let proxy = CredentialProxy::new(CredentialProxyConfig {
        flow_run_id: FlowRunId::new(),
        invocation_id: InvocationId::new(),
        policy,
        secrets: Arc::new(InMemorySecretProvider::with_secret(
            "openrouter_api_key",
            "sk-or-real-secret",
        )),
        dialer: Arc::new(OverrideDialer::new().with_route("openrouter.ai", upstream_addr)),
        audit_store: Arc::clone(&audit) as Arc<dyn AuditStore>,
        state_store: None,
        upstream_tls_config: Some(tls_client_config_trusting_pem(&upstream_ca_pem)),
    })
    .expect("proxy");

    let guest_tls = tls_client_config_trusting_pem(proxy.ca_pem().unwrap());

    // 1. Open a Selective-MITM tunnel, complete one POST, and hold the client connection idle.
    let (code1, tunnel1) = open_connect_tunnel(&proxy, "openrouter.ai:443").await;
    assert_eq!(code1, 200);
    let tls1 = TlsConnector::from(Arc::clone(&guest_tls))
        .connect(
            ServerName::try_from("openrouter.ai".to_owned()).unwrap(),
            tunnel1,
        )
        .await
        .expect("tls1");
    let (mut sender1, conn1) = hyper::client::conn::http1::handshake(TokioIo::new(tls1))
        .await
        .expect("http1");
    let _conn1_task = tokio::spawn(conn1);

    let req1 = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/chat/completions")
        .header("host", "openrouter.ai")
        .header("authorization", format!("Bearer {}", sentinel.expose_str()))
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap();
    let resp1 = sender1.send_request(req1).await.expect("resp1");
    assert_eq!(resp1.status(), StatusCode::OK);
    let _body1 = resp1.into_body().collect().await.expect("body1");
    assert_eq!(proxy.counters_snapshot().active_connections, 1);

    // 2. While tunnel #1 is active, a 2nd concurrent CONNECT exceeds quota=1 and MUST record
    //    the real host:port (`openrouter.ai:443`), never `:0`.
    let (code2, _tunnel2) = open_connect_tunnel(&proxy, "openrouter.ai:443").await;
    assert_eq!(code2, 429);
    assert_eq!(
        proxy.recent_egress_denials(),
        vec!["openrouter.ai:443 (quota_connections_exceeded)".to_owned()]
    );

    // 3. Keep `sender1` alive in the idle keep-alive pool past `idle_timeout` (150ms).
    //    Selective-MITM MUST reap the idle tunnel and release its connection permit without
    //    recording a false-positive egress denial.
    let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    while proxy.counters_snapshot().active_connections != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "idle tunnel was never reaped"
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }
    assert_eq!(
        proxy.recent_egress_denials(),
        vec!["openrouter.ai:443 (quota_connections_exceeded)".to_owned()]
    );
    drop(sender1);

    // 4. Subsequent request over a new CONNECT tunnel succeeds now that the slot was released.
    let req3 = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/chat/completions")
        .header("host", "openrouter.ai")
        .header("authorization", format!("Bearer {}", sentinel.expose_str()))
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap();
    let resp3 =
        https_request_through_proxy(&proxy, "openrouter.ai", "openrouter.ai", guest_tls, req3)
            .await
            .expect("request 3 succeeds after idle reap");
    assert_eq!(resp3.status(), StatusCode::OK);
}

async fn flushed_deny_reasons(audit: &SqliteAuditStore) -> Vec<String> {
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    audit.flush().await.expect("flush audit");
    audit
        .query(AuditFilter {
            decision: Some("deny".to_owned()),
            limit: 100,
            ..AuditFilter::default()
        })
        .await
        .expect("query denies")
        .items
        .into_iter()
        .filter_map(|e| e.reason)
        .collect()
}

fn proxy_for(
    policy: EffectiveEgressPolicy,
    audit: &Arc<SqliteAuditStore>,
    secrets: InMemorySecretProvider,
    dialer: OverrideDialer,
    upstream_ca_pem: Option<&[u8]>,
) -> CredentialProxy {
    CredentialProxy::new(CredentialProxyConfig {
        flow_run_id: FlowRunId::new(),
        invocation_id: InvocationId::new(),
        policy,
        secrets: Arc::new(secrets),
        dialer: Arc::new(dialer),
        audit_store: Arc::clone(audit) as Arc<dyn AuditStore>,
        state_store: None,
        upstream_tls_config: upstream_ca_pem.map(tls_client_config_trusting_pem),
    })
    .expect("proxy")
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end test walking every Host pinning and sentinel placement case over one MITM host"
)]
#[tokio::test]
async fn mitm_pins_upstream_host_and_substitutes_sentinels_only_in_their_bound_header() {
    let tmp = TempDir::new().expect("tempdir");
    let audit = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).expect("audit"));
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_server = Arc::clone(&hits);
    let (addr, ca_pem) = spawn_https_server("api.anthropic.com", move |req| {
        hits_server.fetch_add(1, Ordering::SeqCst);
        async move {
            let header = |name: &str| {
                req.headers()
                    .get(name)
                    .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                    .unwrap_or_default()
            };
            let body = format!(
                "host={};uri={};key={};auth={}",
                header("host"),
                req.uri(),
                header("x-api-key"),
                header("authorization")
            );
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        }
    })
    .await;

    let api_key = SentinelToken::generate();
    let bearer = SentinelToken::generate();
    let policy = EffectiveEgressPolicy::builder()
        .credential(CredentialBinding {
            sentinel: api_key.clone(),
            secret_name: "anthropic_api_key".to_owned(),
            allowed_hosts: vec!["api.anthropic.com".to_owned()],
            header: Some("x-api-key".to_owned()),
            prefix: None,
        })
        .credential(CredentialBinding {
            sentinel: bearer.clone(),
            secret_name: "anthropic_bearer".to_owned(),
            allowed_hosts: vec!["api.anthropic.com".to_owned()],
            header: Some("authorization".to_owned()),
            prefix: Some("Bearer ".to_owned()),
        })
        .build()
        .expect("policy");
    let secrets = InMemorySecretProvider::with_secret("anthropic_api_key", "sk-ant-real-key");
    secrets
        .set_secret(
            "anthropic_bearer",
            SecretBytes::new(b"sk-ant-real-bearer".to_vec()),
        )
        .await
        .expect("set bearer secret");
    let proxy = proxy_for(
        policy,
        &audit,
        secrets,
        OverrideDialer::new().with_route("api.anthropic.com", addr),
        Some(&ca_pem),
    );
    let guest_tls = tls_client_config_trusting_pem(proxy.ca_pem().expect("ca"));
    let send = |req: Request<Full<Bytes>>| {
        let proxy = proxy.clone();
        let guest_tls = Arc::clone(&guest_tls);
        async move {
            let resp = https_request_through_proxy(
                &proxy,
                "api.anthropic.com",
                "api.anthropic.com",
                guest_tls,
                req,
            )
            .await
            .expect("response through MITM tunnel");
            let status = resp.status();
            let body = resp.into_body().collect().await.expect("body").to_bytes();
            (status, String::from_utf8_lossy(&body).into_owned())
        }
    };
    let get = || Request::builder().method(Method::GET);

    // A Host header naming another site is refused before anything reaches upstream.
    let (status, _) = send(
        get()
            .uri("/v1/models")
            .header("host", "evil.example")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // So is an absolute-form URI naming another site.
    let (status, _) = send(
        get()
            .uri("https://evil.example/v1/models")
            .header("host", "api.anthropic.com")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // A case/trailing-dot variant of the tunnel host is accepted; upstream sees the canonical
    // Host and an origin-form URI, and both bound headers are substituted.
    let (status, body) = send(
        get()
            .uri("https://API.anthropic.com./v1/models?x=1")
            .header("host", "API.Anthropic.com.")
            .header("x-api-key", api_key.expose_str())
            .header("authorization", format!("Bearer {}", bearer.expose_str()))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        "host=api.anthropic.com;uri=/v1/models?x=1;key=sk-ant-real-key;auth=Bearer sk-ant-real-bearer"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Sentinels outside their bound header are never substituted or forwarded.
    let misplaced = [
        get()
            .uri(format!("/v1/models?key={}", api_key.expose_str()))
            .header("host", "api.anthropic.com"),
        get()
            .uri("/v1/models")
            .header("host", "api.anthropic.com")
            .header("x-api-key", api_key.expose_str())
            .header("x-debug", api_key.expose_str()),
        get()
            .uri("/v1/models")
            .header("host", "api.anthropic.com")
            .header("authorization", format!("Token {}", bearer.expose_str())),
        get()
            .uri("/v1/models")
            .header("host", "api.anthropic.com")
            .header("x-api-key", format!("{},extra", api_key.expose_str())),
    ];
    for builder in misplaced {
        let (status, _) = send(builder.body(Full::new(Bytes::new())).unwrap()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let reasons = flushed_deny_reasons(&audit).await;
    assert_eq!(
        reasons
            .iter()
            .filter(|r| r.as_str() == "host_header_mismatch")
            .count(),
        2
    );
    assert_eq!(
        reasons
            .iter()
            .filter(|r| r.as_str() == "sentinel_misplaced")
            .count(),
        4
    );
}

#[tokio::test]
async fn connect_to_a_port_no_rule_names_is_denied_with_port_not_allowed() {
    let tmp = TempDir::new().expect("tempdir");
    let audit = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).expect("audit"));
    let policy = EffectiveEgressPolicy::builder()
        .allow_domains(["registry.npmjs.org"])
        .build()
        .expect("policy");
    let proxy = proxy_for(
        policy,
        &audit,
        InMemorySecretProvider::default(),
        OverrideDialer::new(),
        None,
    );

    let (code, _tunnel) = open_connect_tunnel(&proxy, "registry.npmjs.org:8443").await;
    assert_eq!(code, 403);
    let (code, _tunnel) = open_connect_tunnel(&proxy, "registry.npmjs.org:22").await;
    assert_eq!(code, 403);

    let reasons = flushed_deny_reasons(&audit).await;
    assert_eq!(reasons, vec!["port_not_allowed", "port_not_allowed"]);
}

#[tokio::test]
async fn denied_connects_count_against_the_request_rate_quota() {
    let tmp = TempDir::new().expect("tempdir");
    let audit = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).expect("audit"));
    let policy = EffectiveEgressPolicy::builder()
        .allow_domains(["registry.npmjs.org"])
        .quotas(EgressQuotas {
            max_requests_per_minute: 2,
            ..EgressQuotas::default()
        })
        .build()
        .expect("policy");
    let proxy = proxy_for(
        policy,
        &audit,
        InMemorySecretProvider::default(),
        OverrideDialer::new(),
        None,
    );

    let mut codes = Vec::new();
    for _ in 0..3 {
        let (code, _tunnel) = open_connect_tunnel(&proxy, "evil.example:443").await;
        codes.push(code);
    }
    assert_eq!(codes, vec![403, 403, 429]);
    let reasons = flushed_deny_reasons(&audit).await;
    assert!(reasons.contains(&"quota_rate_exceeded".to_owned()));
}

#[tokio::test]
async fn mitm_request_outlives_idle_timeout_while_upstream_is_slow_and_updates_counters() {
    let tmp = TempDir::new().expect("tempdir");
    let audit = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).expect("audit"));
    let (addr, ca_pem) = spawn_https_server("api.github.com", |_req| async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"slow-ok")))
            .unwrap()
    })
    .await;
    let policy = EffectiveEgressPolicy::builder()
        .l7_profile("api.github.com", L7Profile::RestReadOnly)
        .quotas(EgressQuotas {
            idle_timeout: std::time::Duration::from_millis(150),
            ..EgressQuotas::default()
        })
        .build()
        .expect("policy");
    let proxy = proxy_for(
        policy,
        &audit,
        InMemorySecretProvider::default(),
        OverrideDialer::new().with_route("api.github.com", addr),
        Some(&ca_pem),
    );

    let req = Request::builder()
        .method(Method::GET)
        .uri("/repos/acme/payments")
        .header("host", "api.github.com")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = https_request_through_proxy(
        &proxy,
        "api.github.com",
        "api.github.com",
        tls_client_config_trusting_pem(proxy.ca_pem().expect("ca")),
        req,
    )
    .await
    .expect("slow upstream response");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(body.as_ref(), b"slow-ok");

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let counters = proxy.counters_snapshot();
    assert_eq!(counters.requests_allowed, 1);
    assert_eq!(counters.bytes_received, 7);
}

#[tokio::test]
async fn blind_tunnel_keeps_streaming_download_while_client_is_silent() {
    let tmp = TempDir::new().expect("tempdir");
    let audit = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).expect("audit"));
    let (addr, ca_pem) = spawn_https_server("registry.npmjs.org", |_req| async {
        let (tx, rx) = mpsc::channel::<Bytes>(8);
        tokio::spawn(async move {
            for _ in 0..6 {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                let _ = tx.send(Bytes::from_static(b"chunk;")).await;
            }
        });
        Response::builder()
            .status(StatusCode::OK)
            .body(ChannelBody { rx })
            .unwrap()
    })
    .await;
    let policy = EffectiveEgressPolicy::builder()
        .allow_domains(["registry.npmjs.org"])
        .quotas(EgressQuotas {
            idle_timeout: std::time::Duration::from_millis(250),
            ..EgressQuotas::default()
        })
        .build()
        .expect("policy");
    let proxy = proxy_for(
        policy,
        &audit,
        InMemorySecretProvider::default(),
        OverrideDialer::new().with_route("registry.npmjs.org", addr),
        None,
    );

    let req = Request::builder()
        .method(Method::GET)
        .uri("/big.tgz")
        .header("host", "registry.npmjs.org")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = https_request_through_proxy(
        &proxy,
        "registry.npmjs.org",
        "registry.npmjs.org",
        tls_client_config_trusting_pem(&ca_pem),
        req,
    )
    .await
    .expect("blind tunnel response");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(body.as_ref(), "chunk;".repeat(6).as_bytes());
}
