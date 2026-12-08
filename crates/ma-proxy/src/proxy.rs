//! Port `5002` Selective-MITM Zero-Trust Credential Proxy.

use std::fmt::{self, Debug, Formatter};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use chrono::Utc;
use http::header::HeaderValue;
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use http_body_util::Full;
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ma_core::domain::{AlertRecord, FailureClass, FailureCode, find_sentinel_tokens};
use ma_core::ids::{AlertId, FlowRunId, InvocationId};
use ma_core::traits::{
    AsyncStream, AuditEntry, AuditStore, ObjectMeta, ObjectStore, SecretProvider, StateStore,
};
use parking_lot::Mutex;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Notify;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

use crate::ProxyError;
use crate::audit::InvocationAuditLog;
use crate::ca::{SandboxCa, ensure_rustls_crypto_provider};
use crate::policy::{
    EffectiveEgressPolicy, ExfiltrationMode, HostDecision, L7Profile, QuotaTracker,
};
use crate::sni;
use crate::sse::{LlmTokenUsage, LlmUsageAccumulator, LlmUsageStreamObserver};
use crate::ssrf::Dialer;

/// Copy chunk buffer size for blind `CONNECT` tunnels (16 KiB).
const TUNNEL_COPY_BUF_BYTES: usize = 16 * 1024;

/// Reason recorded when the Credential Proxy triggers immediate Sandbox termination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxTermination {
    /// Canonical failure class (`FailureClass::Policy`).
    pub failure_class: FailureClass,
    /// Canonical failure code (`FailureCode::SentinelExfiltration`).
    pub failure_code: FailureCode,
    /// Secret-redacted detail message.
    pub detail: String,
}

/// Construction parameters for [`CredentialProxy`].
pub struct CredentialProxyConfig {
    /// Owning Flow Run identifier.
    pub flow_run_id: FlowRunId,
    /// Owning Invocation identifier.
    pub invocation_id: InvocationId,
    /// Compiled effective default-deny Egress Policy.
    pub policy: EffectiveEgressPolicy,
    /// Host Secret provider used for host-locked Sentinel Token substitution.
    pub secrets: Arc<dyn SecretProvider>,
    /// Outbound TCP dialer (defaults to [`crate::ssrf::ProductionSsrfDialer`]).
    pub dialer: Arc<dyn Dialer>,
    /// Weekly SQLite egress audit repository.
    pub audit_store: Arc<dyn AuditStore>,
    /// Optional authoritative `StateStore` for persisting `sentinel_exfiltration` alerts.
    pub state_store: Option<Arc<dyn StateStore>>,
    /// Optional upstream TLS client configuration (defaults to `webpki-roots`).
    pub upstream_tls_config: Option<Arc<ClientConfig>>,
}

impl Debug for CredentialProxyConfig {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialProxyConfig")
            .field("flow_run_id", &self.flow_run_id)
            .field("invocation_id", &self.invocation_id)
            .field("egress_enabled", &self.policy.egress_enabled())
            .finish_non_exhaustive()
    }
}

/// Point-in-time live egress counters exposed by a [`CredentialProxy`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProxyCounters {
    /// Currently open outbound proxy connections.
    pub active_connections: u64,
    /// Cumulative allowed outbound requests.
    pub requests_allowed: u64,
    /// Cumulative policy-denied outbound requests.
    pub requests_denied: u64,
    /// Cumulative outbound bytes sent.
    pub bytes_sent: u64,
    /// Cumulative inbound bytes received.
    pub bytes_received: u64,
}

struct ProxyInner {
    flow_run_id: FlowRunId,
    invocation_id: InvocationId,
    policy: EffectiveEgressPolicy,
    ca: Option<SandboxCa>,
    secrets: Arc<dyn SecretProvider>,
    dialer: Arc<dyn Dialer>,
    audit_log: Arc<InvocationAuditLog>,
    state_store: Option<Arc<dyn StateStore>>,
    upstream_tls: Arc<ClientConfig>,
    quotas: Arc<QuotaTracker>,
    llm_usage: Arc<LlmUsageAccumulator>,
    requests_allowed: AtomicU64,
    requests_denied: AtomicU64,
    bytes_sent_total: AtomicU64,
    bytes_received_total: AtomicU64,
    termination_token: CancellationToken,
    termination_reason: Mutex<Option<SandboxTermination>>,
}

/// Host-side per-Sandbox Credential Proxy serving `virtio-vsock` Port `5002`.
#[derive(Clone)]
pub struct CredentialProxy {
    inner: Arc<ProxyInner>,
}

impl Debug for CredentialProxy {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialProxy")
            .field("flow_run_id", &self.inner.flow_run_id)
            .field("invocation_id", &self.inner.invocation_id)
            .field("egress_enabled", &self.egress_enabled())
            .finish_non_exhaustive()
    }
}

impl CredentialProxy {
    /// Creates a new per-Sandbox [`CredentialProxy`], generating its ephemeral ECDSA P-256 CA
    /// when egress is enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] if ephemeral CA generation or TLS configuration fails.
    pub fn new(config: CredentialProxyConfig) -> Result<Self, ProxyError> {
        ensure_rustls_crypto_provider();

        let ca = if config.policy.egress_enabled() {
            Some(SandboxCa::generate()?)
        } else {
            None
        };

        let upstream_tls = match config.upstream_tls_config {
            Some(cfg) => cfg,
            None => default_upstream_tls_config(),
        };

        let audit_log = Arc::new(InvocationAuditLog::new(
            config.flow_run_id.clone(),
            config.invocation_id.clone(),
            config.audit_store,
        ));
        let quotas = Arc::new(QuotaTracker::new(config.policy.quotas()));

        Ok(Self {
            inner: Arc::new(ProxyInner {
                flow_run_id: config.flow_run_id,
                invocation_id: config.invocation_id,
                policy: config.policy,
                ca,
                secrets: config.secrets,
                dialer: config.dialer,
                audit_log,
                state_store: config.state_store,
                upstream_tls,
                quotas,
                llm_usage: Arc::new(LlmUsageAccumulator::new()),
                requests_allowed: AtomicU64::new(0),
                requests_denied: AtomicU64::new(0),
                bytes_sent_total: AtomicU64::new(0),
                bytes_received_total: AtomicU64::new(0),
                termination_token: CancellationToken::new(),
                termination_reason: Mutex::new(None),
            }),
        })
    }

    /// Returns `true` when outbound egress is enabled for this Sandbox (`!is_air_gapped`).
    #[must_use]
    pub fn egress_enabled(&self) -> bool {
        self.inner.policy.egress_enabled()
    }

    /// Returns the ephemeral per-Sandbox CA PEM bytes for `Prepare.proxy_ca_pem`, or `None`
    /// when air-gapped.
    #[must_use]
    pub fn ca_pem(&self) -> Option<&[u8]> {
        self.inner.ca.as_ref().map(SandboxCa::ca_pem)
    }

    /// Borrows the ephemeral [`SandboxCa`] when egress is enabled.
    #[must_use]
    pub fn sandbox_ca(&self) -> Option<&SandboxCa> {
        self.inner.ca.as_ref()
    }

    /// Returns a clone of the cancellation token triggered under `terminate_sandbox`.
    #[must_use]
    pub fn termination_token(&self) -> CancellationToken {
        self.inner.termination_token.clone()
    }

    /// Returns the recorded termination reason if `terminate_sandbox` was triggered.
    #[must_use]
    pub fn termination_reason(&self) -> Option<SandboxTermination> {
        self.inner.termination_reason.lock().clone()
    }

    /// Returns passively observed LLM token usage across all proxied responses.
    #[must_use]
    pub fn llm_usage(&self) -> LlmTokenUsage {
        self.inner.llm_usage.snapshot()
    }

    /// Returns a point-in-time snapshot of live proxy connection, request, and byte counters.
    #[must_use]
    pub fn counters_snapshot(&self) -> ProxyCounters {
        ProxyCounters {
            active_connections: self.inner.quotas.active_connections(),
            requests_allowed: self.inner.requests_allowed.load(Ordering::Relaxed),
            requests_denied: self.inner.requests_denied.load(Ordering::Relaxed),
            bytes_sent: self.inner.bytes_sent_total.load(Ordering::Relaxed),
            bytes_received: self.inner.bytes_received_total.load(Ordering::Relaxed),
        }
    }

    /// Registers a raw secret string to be scrubbed from this Invocation's audit records and JSONL artifact.
    pub fn register_redacted_secret(&self, secret: impl AsRef<str>) {
        self.inner.audit_log.register_secret(secret);
    }

    /// Returns recent denied egress reason lines recorded for this Sandbox (for Diagnostic Bundles).
    #[must_use]
    pub fn recent_egress_denials(&self) -> Vec<String> {
        self.inner
            .audit_log
            .snapshot()
            .into_iter()
            .filter(|e| e.decision == "deny")
            .map(|e| {
                format!(
                    "{}:{} ({})",
                    e.host,
                    e.port,
                    e.reason.unwrap_or_else(|| "denied".to_owned())
                )
            })
            .collect()
    }

    /// Handles a single incoming Guest-to-Host Port `5002` byte stream.
    ///
    /// Immediately closes the stream and writes a `deny` audit entry when `egress_enabled` is
    /// `false`.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] on unrecoverable proxy transport errors.
    pub async fn handle_stream(&self, mut stream: Box<dyn AsyncStream>) -> Result<(), ProxyError> {
        if !self.egress_enabled() {
            let _ = stream.shutdown().await;
            drop(stream);
            self.inner
                .record_audit("air-gapped", 0, None, "deny", Some("egress_disabled"), 0, 0)
                .await;
            return Ok(());
        }

        if self.inner.termination_token.is_cancelled() {
            let _ = stream.shutdown().await;
            drop(stream);
            return Ok(());
        }

        let inner = Arc::clone(&self.inner);
        let activity = Arc::new(Notify::new());
        let io = TokioIo::new(ActivityTrackingIo {
            inner: stream,
            activity: Arc::clone(&activity),
        });
        let conn = server_http1::Builder::new()
            .preserve_header_case(true)
            .title_case_headers(true)
            .serve_connection(
                io,
                service_fn(move |req| {
                    let inner = Arc::clone(&inner);
                    async move {
                        Ok::<_, std::convert::Infallible>(handle_proxy_request(inner, req).await)
                    }
                }),
            )
            .with_upgrades();

        let idle = self.inner.quotas.idle_timeout();
        let term = self.inner.termination_token.clone();
        tokio::select! {
            res = conn => {
                if let Err(err) = res {
                    tracing::debug!(error = %err, "Port 5002 proxy HTTP connection ended");
                }
            }
            () = wait_for_idle(&activity, idle) => {
                tracing::debug!(
                    idle_secs = idle.as_secs(),
                    "Port 5002 proxy HTTP connection closed due to idle timeout"
                );
            }
            () = term.cancelled() => {
                tracing::info!("Port 5002 proxy connection closed due to sandbox termination");
            }
        }
        Ok(())
    }

    /// Archives this Invocation's secret-redacted egress audit JSONL Artifact into `object_store`.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] if serialization or Object Store write fails.
    pub async fn archive_audit_artifact(
        &self,
        object_store: &dyn ObjectStore,
    ) -> Result<ObjectMeta, ProxyError> {
        self.inner
            .audit_log
            .archive_to_object_store(object_store)
            .await
    }
}

impl ProxyInner {
    #[expect(
        clippy::too_many_arguments,
        reason = "maps 1:1 to AuditEntry fields for concise audit emission"
    )]
    async fn record_audit(
        &self,
        host: &str,
        port: u16,
        method: Option<&str>,
        decision: &str,
        reason: Option<&str>,
        bytes_sent: u64,
        bytes_received: u64,
    ) {
        if decision == "allow" {
            self.requests_allowed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.requests_denied.fetch_add(1, Ordering::Relaxed);
        }
        self.bytes_sent_total
            .fetch_add(bytes_sent, Ordering::Relaxed);
        self.bytes_received_total
            .fetch_add(bytes_received, Ordering::Relaxed);
        self.audit_log
            .record(AuditEntry {
                timestamp: Utc::now(),
                flow_run_id: self.flow_run_id.clone(),
                invocation_id: self.invocation_id.clone(),
                host: host.to_owned(),
                port,
                method: method.map(str::to_owned),
                decision: decision.to_owned(),
                reason: reason.map(str::to_owned),
                bytes_sent,
                bytes_received,
            })
            .await;
    }

    async fn trigger_sentinel_exfiltration(&self, host: &str, port: u16, method: Option<&str>) {
        self.record_audit(
            host,
            port,
            method,
            "deny",
            Some("sentinel_exfiltration"),
            0,
            0,
        )
        .await;

        let alert = AlertRecord {
            id: AlertId::new(),
            code: "sentinel_exfiltration".to_owned(),
            severity: "critical".to_owned(),
            message: format!(
                "Blocked Sentinel Token exfiltration attempt to unauthorized host '{host}' (flow_run={}, invocation={})",
                self.flow_run_id, self.invocation_id
            ),
            acknowledged: false,
            created_at: Utc::now(),
        };

        if let Some(ref state_store) = self.state_store
            && let Err(err) = state_store.insert_alert(alert).await
        {
            tracing::error!(error = %err, "failed persisting sentinel_exfiltration alert");
        }

        if self.policy.exfiltration_mode() == ExfiltrationMode::TerminateSandbox {
            let mut guard = self.termination_reason.lock();
            if guard.is_none() {
                *guard = Some(SandboxTermination {
                    failure_class: FailureClass::Policy,
                    failure_code: FailureCode::SentinelExfiltration,
                    detail: format!(
                        "terminated Sandbox after Sentinel Token exfiltration attempt to '{host}'"
                    ),
                });
            }
            drop(guard);
            self.termination_token.cancel();
        }
    }
}

async fn handle_proxy_request(
    inner: Arc<ProxyInner>,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    if inner.termination_token.is_cancelled() {
        return text_response(StatusCode::FORBIDDEN, "sandbox terminated");
    }

    if req.method() == Method::CONNECT {
        handle_connect(inner, req).await
    } else {
        handle_plaintext_http(inner, req).await
    }
}

async fn deny_and_audit(
    inner: &ProxyInner,
    host: &str,
    port: u16,
    method: &str,
    reason: &str,
    status: StatusCode,
    body: &'static str,
) -> Response<ProxyBody> {
    inner
        .record_audit(host, port, Some(method), "deny", Some(reason), 0, 0)
        .await;
    text_response(status, body)
}

async fn dial_with_audit(
    inner: &ProxyInner,
    host: &str,
    port: u16,
    method: &str,
) -> Result<Box<dyn AsyncStream>, Response<ProxyBody>> {
    match inner.dialer.connect(host, port).await {
        Ok(stream) => Ok(stream),
        Err(err) if err.is_ssrf_blocked() => Err(deny_and_audit(
            inner,
            host,
            port,
            method,
            "ssrf_blocked",
            StatusCode::FORBIDDEN,
            "egress blocked by anti-SSRF",
        )
        .await),
        Err(err) => {
            tracing::debug!(host = %host, error = %err, "upstream dial failed");
            Err(deny_and_audit(
                inner,
                host,
                port,
                method,
                "upstream_connect_failed",
                StatusCode::BAD_GATEWAY,
                "upstream connect failed",
            )
            .await)
        }
    }
}

async fn check_sentinels_or_deny(
    inner: &ProxyInner,
    req: &mut Request<Incoming>,
    host: &str,
    port: u16,
    method: &str,
    is_tls: bool,
) -> Option<Response<ProxyBody>> {
    match inspect_and_substitute_sentinels(inner, req, host, is_tls).await {
        SentinelCheck::Ok => None,
        SentinelCheck::Exfiltration => {
            inner
                .trigger_sentinel_exfiltration(host, port, Some(method))
                .await;
            Some(text_response(
                StatusCode::FORBIDDEN,
                "sentinel token exfiltration blocked",
            ))
        }
        SentinelCheck::PlaintextDenied => Some(
            deny_and_audit(
                inner,
                host,
                port,
                method,
                "plaintext_sentinel_denied",
                StatusCode::FORBIDDEN,
                "plaintext sentinel injection denied",
            )
            .await,
        ),
        SentinelCheck::SecretLookupFailed(msg) => {
            tracing::error!(host = %host, error = %msg, "failed resolving bound secret");
            Some(
                deny_and_audit(
                    inner,
                    host,
                    port,
                    method,
                    "secret_resolution_failed",
                    StatusCode::BAD_GATEWAY,
                    "secret resolution failed",
                )
                .await,
            )
        }
    }
}

async fn handle_connect(inner: Arc<ProxyInner>, req: Request<Incoming>) -> Response<ProxyBody> {
    let Some((host, port)) = extract_connect_authority(req.uri()) else {
        return deny_and_audit(
            &inner,
            "",
            0,
            "CONNECT",
            "invalid_connect_authority",
            StatusCode::BAD_REQUEST,
            "invalid CONNECT authority",
        )
        .await;
    };

    let Ok(permit) = inner.quotas.try_acquire_owned_connection() else {
        return deny_and_audit(
            &inner,
            &host,
            port,
            "CONNECT",
            "quota_connections_exceeded",
            StatusCode::TOO_MANY_REQUESTS,
            "egress connection quota exceeded",
        )
        .await;
    };

    match inner.policy.evaluate_host(&host) {
        HostDecision::Deny { reason } => {
            deny_and_audit(
                &inner,
                &host,
                port,
                "CONNECT",
                reason,
                StatusCode::FORBIDDEN,
                "egress denied by policy",
            )
            .await
        }
        HostDecision::BlindTunnel => {
            if inner.quotas.record_request().is_err() {
                return deny_and_audit(
                    &inner,
                    &host,
                    port,
                    "CONNECT",
                    "quota_rate_exceeded",
                    StatusCode::TOO_MANY_REQUESTS,
                    "egress rate quota exceeded",
                )
                .await;
            }
            let upstream = match dial_with_audit(&inner, &host, port, "CONNECT").await {
                Ok(stream) => stream,
                Err(resp) => return resp,
            };
            let inner_task = Arc::clone(&inner);
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(upgraded) = hyper::upgrade::on(req).await {
                    run_blind_tunnel(inner_task, TokioIo::new(upgraded), upstream, host, port)
                        .await;
                }
            });
            Response::builder()
                .status(StatusCode::OK)
                .body(ProxyBody::empty())
                .expect("200 CONNECT response must build")
        }
        HostDecision::SelectiveMitm { l7_profile } => {
            let pre_dialed = match dial_with_audit(&inner, &host, port, "CONNECT").await {
                Ok(stream) => stream,
                Err(resp) => return resp,
            };
            let inner_task = Arc::clone(&inner);
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(upgraded) = hyper::upgrade::on(req).await {
                    run_selective_mitm(
                        inner_task,
                        TokioIo::new(upgraded),
                        pre_dialed,
                        host,
                        port,
                        l7_profile,
                    )
                    .await;
                }
            });
            Response::builder()
                .status(StatusCode::OK)
                .body(ProxyBody::empty())
                .expect("200 CONNECT response must build")
        }
    }
}

async fn read_and_verify_sni<C>(
    inner: &ProxyInner,
    client: &mut C,
    host: &str,
    port: u16,
    idle: Duration,
) -> Option<Vec<u8>>
where
    C: AsyncRead + Unpin + Send,
{
    let (raw_hello, sni_opt) =
        match tokio::time::timeout(idle, sni::read_client_hello_and_sni(client)).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(_)) => {
                inner
                    .record_audit(
                        host,
                        port,
                        Some("CONNECT"),
                        "deny",
                        Some("invalid_client_hello"),
                        0,
                        0,
                    )
                    .await;
                return None;
            }
            Err(_) => {
                inner
                    .record_audit(
                        host,
                        port,
                        Some("CONNECT"),
                        "deny",
                        Some("idle_timeout"),
                        0,
                        0,
                    )
                    .await;
                return None;
            }
        };

    let Some(sni_host) = sni_opt else {
        inner
            .record_audit(
                host,
                port,
                Some("CONNECT"),
                "deny",
                Some("sni_missing"),
                0,
                0,
            )
            .await;
        return None;
    };

    if !sni_host.eq_ignore_ascii_case(host) {
        inner
            .record_audit(
                host,
                port,
                Some("CONNECT"),
                "deny",
                Some("sni_mismatch"),
                0,
                0,
            )
            .await;
        return None;
    }

    Some(raw_hello)
}

async fn run_blind_tunnel<C>(
    inner: Arc<ProxyInner>,
    mut client: C,
    mut upstream: Box<dyn AsyncStream>,
    host: String,
    port: u16,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send,
{
    let idle = inner.quotas.idle_timeout();
    let Some(raw_hello) = read_and_verify_sni(&inner, &mut client, &host, port, idle).await else {
        let _ = client.shutdown().await;
        let _ = upstream.shutdown().await;
        return;
    };

    let hello_len = raw_hello.len() as u64;
    if inner.quotas.record_bytes(hello_len).is_err() {
        inner
            .record_audit(
                &host,
                port,
                Some("CONNECT"),
                "deny",
                Some("quota_bytes_exceeded"),
                0,
                0,
            )
            .await;
        let _ = client.shutdown().await;
        let _ = upstream.shutdown().await;
        return;
    }

    if upstream.write_all(&raw_hello).await.is_err() {
        let _ = client.shutdown().await;
        return;
    }

    let (sent, received, quota_hit) = copy_bidirectional_with_quota(
        client,
        upstream,
        Arc::clone(&inner.quotas),
        idle,
        inner.termination_token.clone(),
    )
    .await;

    let total_sent = hello_len.saturating_add(sent);
    if quota_hit {
        inner
            .record_audit(
                &host,
                port,
                Some("CONNECT"),
                "deny",
                Some("quota_bytes_exceeded"),
                total_sent,
                received,
            )
            .await;
    } else {
        inner
            .record_audit(
                &host,
                port,
                Some("CONNECT"),
                "allow",
                None,
                total_sent,
                received,
            )
            .await;
    }
}

async fn run_selective_mitm<C>(
    inner: Arc<ProxyInner>,
    client: C,
    pre_dialed: Box<dyn AsyncStream>,
    host: String,
    port: u16,
    l7_profile: L7Profile,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(ref ca) = inner.ca else {
        return;
    };
    let Ok(server_cfg) = ca.server_config_for_host(&host) else {
        inner
            .record_audit(
                &host,
                port,
                Some("CONNECT"),
                "deny",
                Some("mitm_cert_mint_failed"),
                0,
                0,
            )
            .await;
        return;
    };

    let idle = inner.quotas.idle_timeout();
    let tls_stream = match tokio::time::timeout(idle, TlsAcceptor::from(server_cfg).accept(client))
        .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            tracing::debug!(host = %host, error = %err, "guest TLS handshake to MITM proxy failed");
            return;
        }
        Err(_) => {
            inner
                .record_audit(
                    &host,
                    port,
                    Some("CONNECT"),
                    "deny",
                    Some("idle_timeout"),
                    0,
                    0,
                )
                .await;
            return;
        }
    };

    let first_upstream = Arc::new(Mutex::new(Some(pre_dialed)));
    let inner_svc = Arc::clone(&inner);
    let host_svc = host.clone();
    let l7_svc = l7_profile.clone();

    let activity = Arc::new(Notify::new());
    let tracked_tls = ActivityTrackingIo {
        inner: tls_stream,
        activity: Arc::clone(&activity),
    };

    let conn = server_http1::Builder::new()
        .preserve_header_case(true)
        .serve_connection(
            TokioIo::new(tracked_tls),
            service_fn(move |req| {
                let inner = Arc::clone(&inner_svc);
                let first_upstream = Arc::clone(&first_upstream);
                let host = host_svc.clone();
                let l7 = l7_svc.clone();
                async move {
                    Ok::<_, std::convert::Infallible>(
                        handle_mitm_http_request(inner, req, &host, port, &l7, first_upstream)
                            .await,
                    )
                }
            }),
        );

    let term = inner.termination_token.clone();
    tokio::select! {
        res = conn => {
            if let Err(err) = res {
                tracing::debug!(host = %host, error = %err, "MITM HTTP connection closed");
            }
        }
        () = wait_for_idle(&activity, idle) => {
            tracing::debug!(
                host = %host,
                idle_secs = idle.as_secs(),
                "MITM HTTP connection closed due to idle timeout"
            );
        }
        () = term.cancelled() => {
            tracing::info!(host = %host, "MITM HTTP connection terminated due to sandbox kill");
        }
    }
}

async fn handle_mitm_http_request(
    inner: Arc<ProxyInner>,
    mut req: Request<Incoming>,
    host: &str,
    port: u16,
    l7_profile: &L7Profile,
    first_upstream: Arc<Mutex<Option<Box<dyn AsyncStream>>>>,
) -> Response<ProxyBody> {
    let method_str = req.method().as_str().to_owned();
    if inner.termination_token.is_cancelled() {
        return text_response(StatusCode::FORBIDDEN, "sandbox terminated");
    }
    if inner.quotas.record_request().is_err() {
        return deny_and_audit(
            &inner,
            host,
            port,
            &method_str,
            "quota_rate_exceeded",
            StatusCode::TOO_MANY_REQUESTS,
            "egress rate quota exceeded",
        )
        .await;
    }

    if let Some(resp) =
        check_sentinels_or_deny(&inner, &mut req, host, port, &method_str, true).await
    {
        return resp;
    }

    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    if let Err(reason) = l7_profile.check_request(req.method(), path_and_query) {
        return deny_and_audit(
            &inner,
            host,
            port,
            &method_str,
            reason,
            StatusCode::FORBIDDEN,
            "request denied by L7 profile",
        )
        .await;
    }

    let pre_dialed_opt = first_upstream.lock().take();
    let tcp_stream = match pre_dialed_opt {
        Some(existing) => existing,
        None => match dial_with_audit(&inner, host, port, &method_str).await {
            Ok(stream) => stream,
            Err(resp) => return resp,
        },
    };

    let Ok(server_name) = ServerName::try_from(host.to_owned()) else {
        return text_response(StatusCode::BAD_REQUEST, "invalid upstream server name");
    };
    let tls_connector = TlsConnector::from(Arc::clone(&inner.upstream_tls));
    let idle = inner.quotas.idle_timeout();
    let upstream_tls =
        match tokio::time::timeout(idle, tls_connector.connect(server_name, tcp_stream)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => {
                tracing::debug!(host = %host, error = %err, "upstream TLS handshake failed");
                return deny_and_audit(
                    &inner,
                    host,
                    port,
                    &method_str,
                    "upstream_tls_failed",
                    StatusCode::BAD_GATEWAY,
                    "upstream TLS handshake failed",
                )
                .await;
            }
            Err(_) => {
                return deny_and_audit(
                    &inner,
                    host,
                    port,
                    &method_str,
                    "idle_timeout",
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream TLS handshake timed out",
                )
                .await;
            }
        };

    forward_http_over_stream(inner, req, upstream_tls, host, port, &method_str).await
}

async fn handle_plaintext_http(
    inner: Arc<ProxyInner>,
    mut req: Request<Incoming>,
) -> Response<ProxyBody> {
    let method_str = req.method().as_str().to_owned();
    let Some((host, port)) = extract_http_host_port(&req) else {
        return deny_and_audit(
            &inner,
            "",
            80,
            &method_str,
            "missing_host",
            StatusCode::BAD_REQUEST,
            "missing target host",
        )
        .await;
    };

    if let Some(resp) =
        check_sentinels_or_deny(&inner, &mut req, &host, port, &method_str, false).await
    {
        return resp;
    }

    if !inner.policy.allow_plaintext_http() {
        return deny_and_audit(
            &inner,
            &host,
            port,
            &method_str,
            "plaintext_http_denied",
            StatusCode::FORBIDDEN,
            "plaintext HTTP egress denied by default",
        )
        .await;
    }

    let Ok(_permit) = inner.quotas.try_acquire_owned_connection() else {
        return deny_and_audit(
            &inner,
            &host,
            port,
            &method_str,
            "quota_connections_exceeded",
            StatusCode::TOO_MANY_REQUESTS,
            "egress connection quota exceeded",
        )
        .await;
    };

    if inner.quotas.record_request().is_err() {
        return deny_and_audit(
            &inner,
            &host,
            port,
            &method_str,
            "quota_rate_exceeded",
            StatusCode::TOO_MANY_REQUESTS,
            "egress rate quota exceeded",
        )
        .await;
    }

    let l7_profile = match inner.policy.evaluate_host(&host) {
        HostDecision::Deny { reason } => {
            return deny_and_audit(
                &inner,
                &host,
                port,
                &method_str,
                reason,
                StatusCode::FORBIDDEN,
                "egress denied by policy",
            )
            .await;
        }
        HostDecision::BlindTunnel => L7Profile::None,
        HostDecision::SelectiveMitm { l7_profile } => l7_profile,
    };

    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    if let Err(reason) = l7_profile.check_request(req.method(), path_and_query) {
        return deny_and_audit(
            &inner,
            &host,
            port,
            &method_str,
            reason,
            StatusCode::FORBIDDEN,
            "request denied by L7 profile",
        )
        .await;
    }

    let upstream = match dial_with_audit(&inner, &host, port, &method_str).await {
        Ok(stream) => stream,
        Err(resp) => return resp,
    };

    if let Ok(origin_uri) = path_and_query.parse::<Uri>() {
        *req.uri_mut() = origin_uri;
    }

    forward_http_over_stream(inner, req, upstream, &host, port, &method_str).await
}

async fn forward_http_over_stream<S>(
    inner: Arc<ProxyInner>,
    req: Request<Incoming>,
    upstream_stream: S,
    host: &str,
    port: u16,
    method_str: &str,
) -> Response<ProxyBody>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) =
        match hyper::client::conn::http1::handshake(TokioIo::new(upstream_stream)).await {
            Ok(pair) => pair,
            Err(err) => {
                tracing::debug!(host = %host, error = %err, "upstream HTTP handshake failed");
                return text_response(StatusCode::BAD_GATEWAY, "upstream HTTP handshake failed");
            }
        };

    tokio::spawn(async move {
        if let Err(err) = conn.await {
            tracing::debug!(error = %err, "upstream HTTP client connection ended");
        }
    });

    let bytes_sent = Arc::new(AtomicU64::new(0));
    let (mut parts, body) = req.into_parts();
    parts.headers.remove("proxy-connection");
    parts.headers.remove("proxy-authorization");
    if !parts.headers.contains_key(http::header::HOST)
        && let Ok(val) = HeaderValue::from_str(host)
    {
        parts.headers.insert(http::header::HOST, val);
    }

    let counting_body = CountingRequestBody {
        inner: body,
        quotas: Arc::clone(&inner.quotas),
        bytes_sent: Arc::clone(&bytes_sent),
    };
    let out_req = Request::from_parts(parts, counting_body);

    let idle = inner.quotas.idle_timeout();
    let resp = match tokio::time::timeout(idle, sender.send_request(out_req)).await {
        Ok(Ok(resp)) => resp,
        Ok(Err(err)) => {
            tracing::debug!(host = %host, error = %err, "upstream HTTP request failed");
            inner
                .record_audit(
                    host,
                    port,
                    Some(method_str),
                    "deny",
                    Some("upstream_request_failed"),
                    bytes_sent.load(Ordering::Acquire),
                    0,
                )
                .await;
            return text_response(StatusCode::BAD_GATEWAY, "upstream request failed");
        }
        Err(_) => {
            inner
                .record_audit(
                    host,
                    port,
                    Some(method_str),
                    "deny",
                    Some("idle_timeout"),
                    bytes_sent.load(Ordering::Acquire),
                    0,
                )
                .await;
            return text_response(StatusCode::GATEWAY_TIMEOUT, "upstream request timed out");
        }
    };

    let (resp_parts, resp_body) = resp.into_parts();
    let observed = ObservedBody {
        inner: resp_body,
        observer: LlmUsageStreamObserver::new(Arc::clone(&inner.llm_usage)),
        quotas: Arc::clone(&inner.quotas),
        audit_log: Arc::clone(&inner.audit_log),
        flow_run_id: inner.flow_run_id.clone(),
        invocation_id: inner.invocation_id.clone(),
        host: host.to_owned(),
        port,
        method: method_str.to_owned(),
        bytes_sent,
        bytes_received: 0,
        quota_exceeded: false,
        finalized: false,
    };

    Response::from_parts(resp_parts, ProxyBody::Stream(Box::new(observed)))
}

enum SentinelCheck {
    Ok,
    Exfiltration,
    PlaintextDenied,
    SecretLookupFailed(String),
}

async fn inspect_and_substitute_sentinels(
    inner: &ProxyInner,
    req: &mut Request<Incoming>,
    host: &str,
    is_tls: bool,
) -> SentinelCheck {
    // Collect all ma_sec_* tokens appearing in headers and URI
    let mut found_tokens: Vec<String> = Vec::new();
    collect_sentinels_from_str(req.uri().to_string().as_str(), &mut found_tokens);
    collect_sentinels_from_headers(req.headers(), &mut found_tokens);

    if found_tokens.is_empty() {
        return SentinelCheck::Ok;
    }

    // Verify EVERY token is authorized for `host` before resolving any secret
    let mut replacements: Vec<(String, String)> = Vec::with_capacity(found_tokens.len());
    for token in found_tokens {
        let Some(binding) = inner.policy.find_credential_by_sentinel(&token) else {
            return SentinelCheck::Exfiltration;
        };
        if !inner.policy.is_host_authorized_for_binding(binding, host) {
            return SentinelCheck::Exfiltration;
        }
        if !is_tls && !inner.policy.allow_plaintext_sentinel() {
            return SentinelCheck::PlaintextDenied;
        }

        let secret_bytes = match inner.secrets.get_secret(&binding.secret_name).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                return SentinelCheck::SecretLookupFailed(format!(
                    "bound secret '{}' not found",
                    binding.secret_name
                ));
            }
            Err(err) => {
                return SentinelCheck::SecretLookupFailed(err.to_string());
            }
        };
        let Ok(secret_str) = std::str::from_utf8(secret_bytes.expose_bytes()) else {
            return SentinelCheck::SecretLookupFailed(format!(
                "bound secret '{}' is not valid UTF-8",
                binding.secret_name
            ));
        };
        inner.audit_log.register_secret(secret_str);
        replacements.push((token, secret_str.to_owned()));
    }

    // Perform in-place substitution in URI if needed
    let uri_str = req.uri().to_string();
    let mut new_uri_str = uri_str.clone();
    for (token, secret) in &replacements {
        if new_uri_str.contains(token.as_str()) {
            new_uri_str = new_uri_str.replace(token.as_str(), secret);
        }
    }
    if new_uri_str != uri_str
        && let Ok(parsed) = new_uri_str.parse::<Uri>()
    {
        *req.uri_mut() = parsed;
    }

    // Perform in-place substitution in HTTP headers
    let headers = req.headers_mut();
    let keys: Vec<http::header::HeaderName> = headers.keys().cloned().collect();
    for key in keys {
        let values: Vec<HeaderValue> = headers.get_all(&key).iter().cloned().collect();
        let mut modified = false;
        let mut new_values = Vec::with_capacity(values.len());
        for val in values {
            if let Ok(s) = val.to_str() {
                let mut replaced = s.to_owned();
                for (token, secret) in &replacements {
                    if replaced.contains(token.as_str()) {
                        replaced = replaced.replace(token.as_str(), secret);
                        modified = true;
                    }
                }
                if modified {
                    match HeaderValue::from_str(&replaced) {
                        Ok(hv) => new_values.push(hv),
                        Err(err) => {
                            return SentinelCheck::SecretLookupFailed(format!(
                                "substituted secret produced invalid HTTP header value: {err}"
                            ));
                        }
                    }
                } else {
                    new_values.push(val);
                }
            } else {
                new_values.push(val);
            }
        }
        if modified {
            headers.remove(&key);
            for hv in new_values {
                headers.append(&key, hv);
            }
        }
    }

    SentinelCheck::Ok
}

fn collect_sentinels_from_headers(headers: &HeaderMap, out: &mut Vec<String>) {
    for val in headers.values() {
        if let Ok(s) = val.to_str() {
            collect_sentinels_from_str(s, out);
        }
    }
}

fn collect_sentinels_from_str(text: &str, out: &mut Vec<String>) {
    for token in find_sentinel_tokens(text) {
        if !out.iter().any(|existing| existing == token) {
            out.push(token.to_owned());
        }
    }
}

fn extract_connect_authority(uri: &Uri) -> Option<(String, u16)> {
    let auth = uri.authority()?;
    let host = auth.host().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return None;
    }
    let port = auth.port_u16().unwrap_or(443);
    Some((host.to_ascii_lowercase(), port))
}

fn extract_http_host_port(req: &Request<Incoming>) -> Option<(String, u16)> {
    if let Some(auth) = req.uri().authority() {
        let host = auth.host().trim_start_matches('[').trim_end_matches(']');
        if !host.is_empty() {
            let port = auth.port_u16().unwrap_or(80);
            return Some((host.to_ascii_lowercase(), port));
        }
    }
    let host_hdr = req.headers().get(http::header::HOST)?.to_str().ok()?;
    let trimmed = host_hdr.trim();
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return Some((h.to_ascii_lowercase(), port));
    }
    Some((trimmed.to_ascii_lowercase(), 80))
}

fn default_upstream_tls_config() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

fn text_response(status: StatusCode, body: &'static str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(ProxyBody::Full(Full::new(Bytes::from_static(
            body.as_bytes(),
        ))))
        .expect("static text response must build")
}

/// Async stream wrapper notifying `activity` whenever bytes are read or written so idle
/// HTTP/1.1 keep-alive connections can be reaped cleanly after `EgressQuotas::idle_timeout`.
struct ActivityTrackingIo<S> {
    inner: S,
    activity: Arc<Notify>,
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityTrackingIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.activity.notify_one();
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityTrackingIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            self.activity.notify_one();
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn wait_for_idle(activity: &Notify, idle: Duration) {
    let sleep = tokio::time::sleep(idle);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            () = activity.notified() => {
                sleep.as_mut().reset(tokio::time::Instant::now() + idle);
            }
            () = &mut sleep => break,
        }
    }
}

async fn copy_bidirectional_with_quota<A, B>(
    a: A,
    b: B,
    quotas: Arc<QuotaTracker>,
    idle: Duration,
    term: CancellationToken,
) -> (u64, u64, bool)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);

    let q1 = Arc::clone(&quotas);
    let t1 = term.clone();
    let a_to_b = async move { copy_one_way(&mut ar, &mut bw, &q1, idle, &t1).await };

    let q2 = quotas;
    let t2 = term;
    let b_to_a = async move { copy_one_way(&mut br, &mut aw, &q2, idle, &t2).await };

    let ((sent, q_hit_1), (recv, q_hit_2)) = tokio::join!(a_to_b, b_to_a);
    (sent, recv, q_hit_1 || q_hit_2)
}

async fn copy_one_way<R, W>(
    reader: &mut R,
    writer: &mut W,
    quotas: &QuotaTracker,
    idle: Duration,
    term: &CancellationToken,
) -> (u64, bool)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0_u8; TUNNEL_COPY_BUF_BYTES];
    let mut total = 0_u64;
    loop {
        let read_res = tokio::select! {
            () = term.cancelled() => return (total, false),
            res = tokio::time::timeout(idle, reader.read(&mut buf)) => res,
        };
        let n = match read_res {
            Ok(Ok(0) | Err(_)) | Err(_) => break,
            Ok(Ok(n)) => n,
        };
        total = total.saturating_add(n as u64);
        if quotas.record_bytes(n as u64).is_err() {
            let _ = writer.shutdown().await;
            return (total, true);
        }
        if tokio::time::timeout(idle, writer.write_all(&buf[..n]))
            .await
            .is_err()
        {
            break;
        }
    }
    let _ = writer.shutdown().await;
    (total, false)
}

/// Request body wrapper enforcing byte quotas while streaming zero-buffer upstream.
struct CountingRequestBody {
    inner: Incoming,
    quotas: Arc<QuotaTracker>,
    bytes_sent: Arc<AtomicU64>,
}

impl Body for CountingRequestBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(std::io::Error::other(err)))),
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let len = data.len() as u64;
                    self.bytes_sent.fetch_add(len, Ordering::AcqRel);
                    if self.quotas.record_bytes(len).is_err() {
                        return Poll::Ready(Some(Err(std::io::Error::other(
                            "sandbox egress byte quota exceeded",
                        ))));
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
        }
    }
}

/// Zero-buffer streaming response body wrapping upstream `Incoming`, passively feeding chunks
/// into [`LlmUsageStreamObserver`] and emitting the final [`AuditEntry`] on completion.
struct ObservedBody {
    inner: Incoming,
    observer: LlmUsageStreamObserver,
    quotas: Arc<QuotaTracker>,
    audit_log: Arc<InvocationAuditLog>,
    flow_run_id: FlowRunId,
    invocation_id: InvocationId,
    host: String,
    port: u16,
    method: String,
    bytes_sent: Arc<AtomicU64>,
    bytes_received: u64,
    quota_exceeded: bool,
    finalized: bool,
}

impl ObservedBody {
    fn finalize_once(&mut self) {
        if self.finalized {
            return;
        }
        self.finalized = true;
        self.observer.finish();

        let entry = AuditEntry {
            timestamp: Utc::now(),
            flow_run_id: self.flow_run_id.clone(),
            invocation_id: self.invocation_id.clone(),
            host: self.host.clone(),
            port: self.port,
            method: Some(self.method.clone()),
            decision: if self.quota_exceeded {
                "deny".to_owned()
            } else {
                "allow".to_owned()
            },
            reason: self
                .quota_exceeded
                .then(|| "quota_bytes_exceeded".to_owned()),
            bytes_sent: self.bytes_sent.load(Ordering::Acquire),
            bytes_received: self.bytes_received,
        };
        let audit_log = Arc::clone(&self.audit_log);
        tokio::spawn(async move {
            audit_log.record(entry).await;
        });
    }
}

impl Drop for ObservedBody {
    fn drop(&mut self) {
        self.finalize_once();
    }
}

impl Body for ObservedBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.finalize_once();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(err))) => {
                self.finalize_once();
                Poll::Ready(Some(Err(std::io::Error::other(err))))
            }
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let len = data.len() as u64;
                    self.bytes_received = self.bytes_received.saturating_add(len);
                    if self.quotas.record_bytes(len).is_err() {
                        self.quota_exceeded = true;
                        self.finalize_once();
                        return Poll::Ready(Some(Err(std::io::Error::other(
                            "sandbox egress byte quota exceeded",
                        ))));
                    }
                    self.observer.observe_chunk(data);
                }
                Poll::Ready(Some(Ok(frame)))
            }
        }
    }
}

enum ProxyBody {
    Full(Full<Bytes>),
    Stream(Box<ObservedBody>),
}

impl ProxyBody {
    fn empty() -> Self {
        Self::Full(Full::new(Bytes::new()))
    }
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Full(full) => match Pin::new(full).poll_frame(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(never))) => match never {},
            },
            Self::Stream(stream) => Pin::new(stream).poll_frame(cx),
        }
    }
}
