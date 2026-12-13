//! Three-listener network isolation (Operator HTTP/TLS, Webhook Ingress, Observability),
//! startup bind guards, live TLS certificate reload, and `ReloadHandle`.

use std::fmt::{self, Debug, Formatter};
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderValue, Request, StatusCode, Uri, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hyper::server::conn::http1 as server_http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use ma_core::config::OperatorListenerConfig;
use ma_core::ids::BundleDigest;
use ma_core::traits::SecretProvider;
use rustls::ServerConfig;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tower::Service;

use crate::problem::{ApiResult, ProblemDetails};
use crate::server::AppState;
use crate::server::auth::{
    IdempotencyCache, OperatorAuthState, idempotency_middleware, operator_http_auth_middleware,
    session_router,
};
use crate::server::{
    actions, alerts, audit, bundles, catalog, dashboard, observability, openapi, runs, secrets,
    status, triggers,
};

/// Prometheus text exposition content type.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Validates Operator HTTP listener bind configuration at startup.
///
/// Refuses non-loopback Operator HTTP binds unless both scoped auth tokens AND TLS
/// (`tls_cert_file` + `tls_key_file`) or explicit `trust_proxy_tls = true` are configured.
///
/// # Errors
///
/// Returns an error if TLS is half-configured or a non-loopback bind lacks required auth/TLS.
pub fn validate_operator_http_bind(cfg: &OperatorListenerConfig) -> Result<()> {
    match (&cfg.tls_cert_file, &cfg.tls_key_file) {
        (Some(_), None) | (None, Some(_)) => {
            bail!(
                "listeners.operator requires both `tls_cert_file` and `tls_key_file` when configuring TLS"
            );
        }
        _ => {}
    }

    let Some(bind_str) = &cfg.http_bind else {
        return Ok(());
    };

    let is_loopback = is_loopback_bind(bind_str)?;
    if !is_loopback {
        if cfg.tokens.is_empty() {
            bail!(
                "refusing non-loopback Operator HTTP bind '{bind_str}' without configured auth tokens (`listeners.operator.tokens`)"
            );
        }
        let has_tls = cfg.tls_cert_file.is_some() && cfg.tls_key_file.is_some();
        if !has_tls && !cfg.trust_proxy_tls {
            bail!(
                "refusing non-loopback Operator HTTP bind '{bind_str}' without TLS (`tls_cert_file` + `tls_key_file`) or explicit `trust_proxy_tls = true`"
            );
        }
    }

    Ok(())
}

fn is_loopback_bind(bind_str: &str) -> Result<bool> {
    if let Ok(addr) = bind_str.parse::<SocketAddr>() {
        return Ok(addr.ip().is_loopback());
    }
    let Some((host, port_str)) = bind_str.rsplit_once(':') else {
        bail!("invalid listeners.operator.http_bind '{bind_str}': expected host:port");
    };
    let _port: u16 = port_str.parse().map_err(|err| {
        anyhow::anyhow!("invalid port in listeners.operator.http_bind '{bind_str}': {err}")
    })?;
    Ok(host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]")
}

/// Live-reloadable TLS certificate resolver backed by [`ArcSwap<CertifiedKey>`].
pub struct ReloadableCertResolver {
    cert_path: PathBuf,
    key_path: PathBuf,
    active: ArcSwap<CertifiedKey>,
}

impl Debug for ReloadableCertResolver {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReloadableCertResolver")
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .finish_non_exhaustive()
    }
}

impl ReloadableCertResolver {
    /// Loads a PEM certificate chain and private key from disk.
    ///
    /// # Errors
    ///
    /// Returns an error if the PEM files cannot be read or contain invalid TLS key material.
    pub fn load_from_files(
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
    ) -> Result<Self> {
        ensure_rustls_crypto_provider();
        let cert_path = cert_path.as_ref().to_path_buf();
        let key_path = key_path.as_ref().to_path_buf();
        let certified_key = load_certified_key(&cert_path, &key_path)?;
        Ok(Self {
            cert_path,
            key_path,
            active: ArcSwap::from_pointee(certified_key),
        })
    }

    /// Re-reads the PEM certificate and private key from disk and atomically swaps them in
    /// without restarting the active TLS listener.
    ///
    /// # Errors
    ///
    /// Leaves the previously active certificate untouched and returns an error if reloading fails.
    pub fn reload(&self) -> Result<()> {
        let next = load_certified_key(&self.cert_path, &self.key_path)?;
        self.active.store(Arc::new(next));
        Ok(())
    }
}

impl ResolvesServerCert for ReloadableCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.active.load_full())
    }
}

fn ensure_rustls_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn load_certified_key(cert_path: &Path, key_path: &Path) -> Result<CertifiedKey> {
    let cert_file = File::open(cert_path)
        .with_context(|| format!("failed opening TLS cert file '{}'", cert_path.display()))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("failed parsing PEM certs from '{}'", cert_path.display()))?;
    if certs.is_empty() {
        bail!(
            "TLS certificate file '{}' contained zero PEM certificates",
            cert_path.display()
        );
    }

    let key_file = File::open(key_path)
        .with_context(|| format!("failed opening TLS key file '{}'", key_path.display()))?;
    let mut key_reader = BufReader::new(key_file);
    let key_der = rustls_pemfile::private_key(&mut key_reader)
        .with_context(|| {
            format!(
                "failed parsing TLS private key from '{}'",
                key_path.display()
            )
        })?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "TLS private key file '{}' contained no supported private key",
                key_path.display()
            )
        })?;

    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)
        .map_err(|err| anyhow::anyhow!("unsupported TLS private key algorithm: {err}"))?;
    Ok(CertifiedKey::new(certs, signing_key))
}

/// Summary returned by [`ReloadHandle::reload`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadReport {
    /// Whether the host `SecretProvider` reloaded cleanly.
    pub secrets_reloaded: bool,
    /// Number of secrets currently loaded after reload.
    pub secrets_count: usize,
    /// Whether TLS certificates were reloaded (false when TLS is not enabled).
    pub tls_reloaded: bool,
}

/// Live-reload handle invoked by `SIGHUP` (Unix), local IPC `/_local/reload`, or tests.
///
/// Reloads `secrets.enc` / `env_file` and TLS certificates without restarting active listeners,
/// while leaving restart-required operational configuration (`runtime.toml`) unchanged.
#[derive(Clone)]
pub struct ReloadHandle {
    secrets: Arc<dyn SecretProvider>,
    tls_resolver: Option<Arc<ReloadableCertResolver>>,
}

impl Debug for ReloadHandle {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReloadHandle")
            .field("tls_enabled", &self.tls_resolver.is_some())
            .finish_non_exhaustive()
    }
}

impl ReloadHandle {
    /// Creates a new [`ReloadHandle`] targeting `secrets` and optional `tls_resolver`.
    #[must_use]
    pub fn new(
        secrets: Arc<dyn SecretProvider>,
        tls_resolver: Option<Arc<ReloadableCertResolver>>,
    ) -> Self {
        Self {
            secrets,
            tls_resolver,
        }
    }

    /// Reloads secrets and TLS certificates in place without restarting active listeners.
    ///
    /// # Errors
    ///
    /// Returns an error if secret reloading or TLS certificate parsing fails.
    pub async fn reload(&self) -> Result<ReloadReport> {
        self.secrets
            .reload()
            .await
            .context("failed reloading host secrets")?;
        let secrets_count = self
            .secrets
            .list_metadata()
            .await
            .map_or(0, |items| items.len());

        let tls_reloaded = if let Some(resolver) = &self.tls_resolver {
            resolver
                .reload()
                .context("failed reloading TLS certificate and key")?;
            true
        } else {
            false
        };

        tracing::info!(
            secrets_count,
            tls_reloaded,
            "reloaded host secrets and TLS certificates"
        );

        Ok(ReloadReport {
            secrets_reloaded: true,
            secrets_count,
            tls_reloaded,
        })
    }
}

/// Builds the common Operator `/api/v1/*` domain routes (never containing secret write routes).
fn base_operator_routes(state: AppState) -> Router {
    Router::new()
        .merge(status::router(state.clone()))
        .merge(bundles::router(state.clone()))
        .merge(catalog::router(state.clone()))
        .merge(runs::router(state.clone()))
        .merge(triggers::router(state.clone()))
        .merge(actions::router(state.clone()))
        .merge(audit::router(state.clone()))
        .merge(observability::router(state.clone()))
        .merge(alerts::router(state.clone()))
        .merge(secrets::router(state))
        .merge(openapi::router())
}

/// Builds the local IPC (UDS) Operator Control API [`Router`].
///
/// Includes the local-IPC-only `/_local/reload` endpoint invoked by `micro-agents secrets`
/// mutations; never mounted on HTTP listeners.
pub fn build_operator_uds_router(
    state: AppState,
    idempotency: IdempotencyCache,
    reload: ReloadHandle,
) -> Router {
    let local_reload_router = Router::new()
        .route("/_local/reload", post(handle_local_reload))
        .with_state(reload);

    base_operator_routes(state)
        .merge(local_reload_router)
        .layer(middleware::from_fn_with_state(
            idempotency,
            idempotency_middleware,
        ))
        .fallback(not_found_fallback)
}

async fn handle_local_reload(State(reload): State<ReloadHandle>) -> ApiResult<Json<ReloadReport>> {
    let report = reload
        .reload()
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?;
    Ok(Json(report))
}

/// Builds the authenticated Operator Control API HTTP [`Router`].
///
/// Enforces `Host`/`Origin` anti-CSRF & DNS-rebinding guards, constant-time scoped bearer token
/// and signed `HttpOnly; SameSite=Strict` cookie authentication, `Idempotency-Key` support, and
/// strictly read-only `/api/v1/secrets` metadata (zero secret write routes).
pub fn build_operator_http_router(
    state: AppState,
    auth: OperatorAuthState,
    idempotency: IdempotencyCache,
) -> Router {
    base_operator_routes(state)
        .merge(session_router(auth.clone()))
        .fallback(dashboard::serve_dashboard_fallback)
        .layer(middleware::from_fn_with_state(
            idempotency,
            idempotency_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            auth,
            operator_http_auth_middleware,
        ))
}

/// Builds the strictly isolated External Webhook Ingress [`Router`].
///
/// Serves ONLY `POST /webhooks/v1/{trigger}`. All Operator API, Dashboard, and Observability
/// routes return `404 Not Found`.
pub fn build_webhook_router(state: AppState) -> Router {
    Router::new()
        .route(
            "/webhooks/v1/{trigger}",
            post(triggers::handle_webhook_ingress),
        )
        .with_state(state)
        .fallback(not_found_fallback)
}

/// Response body for `GET /healthz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthzResponse {
    /// Liveness status (`"ok"`).
    pub status: String,
    /// SQLite database probe status (`"ok"`).
    pub database: String,
    /// Current `state/runtime.db-wal` size in bytes.
    pub wal_size_bytes: u64,
}

/// Structured readiness check entry in `GET /readyz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessCheck {
    /// Whether this subsystem check is healthy.
    pub ok: bool,
    /// Optional detail string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Structured response body for `GET /readyz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyzResponse {
    /// Overall readiness (`"ready"` or `"not_ready"`).
    pub status: String,
    /// Active manifest bundle digest, if published.
    pub active_bundle_digest: Option<BundleDigest>,
    /// Database subsystem readiness.
    pub database: ReadinessCheck,
    /// Host secrets provider readiness.
    pub secrets: ReadinessCheck,
    /// Active VMM backend readiness.
    pub vmm_backend: ReadinessCheck,
    /// VMM `spawn_breaker` circuit breaker readiness.
    pub spawn_breaker: ReadinessCheck,
    /// Host memory/CPU pressure brake readiness.
    pub pressure_brake: ReadinessCheck,
    /// SQLite WAL size and reachability check.
    pub sqlite_wal: ReadinessCheck,
    /// Pluggable Object Store reachability check.
    pub object_store: ReadinessCheck,
    /// Registered Connectors health check.
    pub connectors: ReadinessCheck,
}

/// Builds the strictly isolated Observability & Health [`Router`].
///
/// Serves ONLY `/healthz`, `/readyz`, and `/metrics`. All Operator API and Webhook routes
/// return `404 Not Found`.
pub fn build_observability_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(get_healthz))
        .route("/readyz", get(get_readyz))
        .route("/metrics", get(get_metrics))
        .with_state(state)
        .fallback(not_found_fallback)
}

async fn get_healthz(State(state): State<AppState>) -> ApiResult<Json<HealthzResponse>> {
    let wal_size_bytes = state.state.wal_size_bytes().await.map_err(|err| {
        tracing::error!(%err, "healthz database probe failed");
        ProblemDetails::service_unavailable("runtime.db unavailable")
    })?;
    Ok(Json(HealthzResponse {
        status: "ok".to_owned(),
        database: "ok".to_owned(),
        wal_size_bytes,
    }))
}

async fn get_readyz(State(state): State<AppState>) -> Response {
    let report = state.observability.evaluate_readyz().await;
    let secrets_res = state.secrets.list_metadata().await;
    let bundle_res = state.bundles.active_digest().await;

    let secrets_check = match &secrets_res {
        Ok(items) => ReadinessCheck {
            ok: true,
            detail: Some(format!("count={}", items.len())),
        },
        Err(err) => {
            tracing::error!(%err, "readyz secrets provider probe failed");
            ReadinessCheck {
                ok: false,
                detail: Some("secrets provider unavailable".to_owned()),
            }
        }
    };
    let to_check = |sub: ma_obs::service::SubsystemHealth| ReadinessCheck {
        ok: sub.ok,
        detail: sub.detail,
    };
    let db_check = to_check(report.sqlite_wal.clone());
    let active_bundle_digest = bundle_res.ok().flatten();
    let ready = report.ready && secrets_check.ok;
    let status_code = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    let payload = ReadyzResponse {
        status: if ready {
            "ready".to_owned()
        } else {
            "not_ready".to_owned()
        },
        active_bundle_digest,
        database: db_check,
        secrets: secrets_check,
        vmm_backend: to_check(report.vmm_backend),
        spawn_breaker: to_check(report.spawn_breaker),
        pressure_brake: to_check(report.pressure_brake),
        sqlite_wal: to_check(report.sqlite_wal),
        object_store: to_check(report.object_store),
        connectors: to_check(report.connectors),
    };
    (status_code, Json(payload)).into_response()
}

async fn get_metrics(State(state): State<AppState>) -> Response {
    let secrets_count = state
        .secrets
        .list_metadata()
        .await
        .map_or(0, |items| items.len());
    let body = state
        .observability
        .render_prometheus_metrics(secrets_count)
        .await;
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(PROMETHEUS_CONTENT_TYPE),
    );
    resp
}

async fn not_found_fallback(uri: Uri) -> ProblemDetails {
    ProblemDetails::not_found(format!("route '{}' does not exist", uri.path()))
        .with_instance(uri.path())
}

/// Binds a TCP listener (plain HTTP or live-reloadable TLS) and serves `router` until `shutdown`.
///
/// # Errors
///
/// Returns an error if binding the TCP socket or configuring TLS fails.
pub async fn spawn_http_listener(
    bind_addr: &str,
    router: Router,
    tls_resolver: Option<Arc<ReloadableCertResolver>>,
    shutdown: CancellationToken,
) -> Result<(SocketAddr, tokio::task::JoinHandle<Result<()>>)> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed binding HTTP listener on '{bind_addr}'"))?;
    let local_addr = listener.local_addr()?;
    let task = spawn_bound_http_listener(listener, router, tls_resolver, shutdown)?;
    Ok((local_addr, task))
}

/// Per-listener connection limits applied by [`spawn_bound_http_listener_with_limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// Longest a client may take to complete the TLS handshake before the socket is closed.
    pub tls_handshake_timeout: Duration,
    /// Longest a client may take to send a complete request head, including the idle gap
    /// between keep-alive requests, before the connection is closed.
    pub header_read_timeout: Duration,
    /// Most connections served at once; further clients wait in the kernel accept backlog.
    pub max_connections: usize,
    /// Longest shutdown waits for in-flight requests before closing their connections.
    pub drain_timeout: Duration,
}

/// TLS handshakes finish in a few round trips; ten seconds only accommodates slow links.
const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Matches hyper's own default header read timeout.
const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Bounds the file descriptors and memory one listener holds, well under a typical `ulimit -n`.
const DEFAULT_MAX_CONNECTIONS: usize = 1024;
/// Long enough for ordinary API calls to finish; long-lived SSE streams are cut after it.
const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            tls_handshake_timeout: DEFAULT_TLS_HANDSHAKE_TIMEOUT,
            header_read_timeout: DEFAULT_HEADER_READ_TIMEOUT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            drain_timeout: DEFAULT_DRAIN_TIMEOUT,
        }
    }
}

/// Serves `router` over an already-bound [`TcpListener`] (plain HTTP or live-reloadable TLS)
/// until `shutdown` triggers, under the default [`ConnectionLimits`].
///
/// # Errors
///
/// Returns an error if configuring TLS fails.
pub fn spawn_bound_http_listener(
    listener: TcpListener,
    router: Router,
    tls_resolver: Option<Arc<ReloadableCertResolver>>,
    shutdown: CancellationToken,
) -> Result<tokio::task::JoinHandle<Result<()>>> {
    spawn_bound_http_listener_with_limits(
        listener,
        router,
        tls_resolver,
        shutdown,
        ConnectionLimits::default(),
    )
}

/// Serves `router` over an already-bound [`TcpListener`] under explicit [`ConnectionLimits`].
///
/// Stops accepting when `shutdown` triggers, then lets in-flight requests finish for up to
/// `limits.drain_timeout`. The returned task completes once every connection has closed.
///
/// # Errors
///
/// Returns an error if configuring TLS fails.
pub fn spawn_bound_http_listener_with_limits(
    listener: TcpListener,
    router: Router,
    tls_resolver: Option<Arc<ReloadableCertResolver>>,
    shutdown: CancellationToken,
    limits: ConnectionLimits,
) -> Result<tokio::task::JoinHandle<Result<()>>> {
    let tls_acceptor = match tls_resolver {
        Some(resolver) => {
            ensure_rustls_crypto_provider();
            let mut server_cfg = ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(resolver);
            server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Some(TlsAcceptor::from(Arc::new(server_cfg)))
        }
        None => None,
    };

    let task = tokio::spawn(async move {
        let slots = Arc::new(Semaphore::new(limits.max_connections));
        let connections = TaskTracker::new();
        loop {
            let permit = tokio::select! {
                () = shutdown.cancelled() => break,
                permit = Arc::clone(&slots).acquire_owned() => match permit {
                    Ok(permit) => permit,
                    Err(_closed) => break,
                },
            };
            let stream = tokio::select! {
                () = shutdown.cancelled() => break,
                accepted = listener.accept() => match accepted {
                    Ok((stream, _peer)) => stream,
                    Err(err) => {
                        tracing::warn!(%err, "HTTP listener accept failed");
                        continue;
                    }
                },
            };
            let app = router.clone();
            let acceptor = tls_acceptor.clone();
            let conn_shutdown = shutdown.clone();
            connections.spawn(async move {
                let _permit = permit;
                if let Some(tls) = acceptor {
                    match tokio::time::timeout(limits.tls_handshake_timeout, tls.accept(stream))
                        .await
                    {
                        Ok(Ok(tls_stream)) => {
                            serve_http1_stream(tls_stream, app, limits, conn_shutdown).await;
                        }
                        Ok(Err(err)) => tracing::debug!(%err, "TLS handshake failed"),
                        Err(_elapsed) => tracing::debug!("TLS handshake timed out"),
                    }
                } else {
                    serve_http1_stream(stream, app, limits, conn_shutdown).await;
                }
            });
        }
        drop(listener);
        connections.close();
        connections.wait().await;
        Ok(())
    });

    Ok(task)
}

async fn serve_http1_stream<S>(
    stream: S,
    router: Router,
    limits: ConnectionLimits,
    shutdown: CancellationToken,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
        let mut r = router.clone();
        async move {
            let (parts, body) = req.into_parts();
            let axum_req = Request::from_parts(parts, Body::new(body));
            r.call(axum_req).await
        }
    });
    let mut builder = server_http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_read_timeout);
    let conn = builder.serve_connection(io, svc);
    let mut conn = std::pin::pin!(conn);
    let result = tokio::select! {
        result = conn.as_mut() => result,
        () = shutdown.cancelled() => {
            conn.as_mut().graceful_shutdown();
            if let Ok(result) = tokio::time::timeout(limits.drain_timeout, conn.as_mut()).await {
                result
            } else {
                tracing::debug!("HTTP connection drain timed out");
                return;
            }
        }
    };
    if let Err(err) = result
        && !ma_proxy::proxy::is_benign_http_shutdown(&err)
    {
        tracing::debug!(%err, "HTTP connection closed");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use axum::Router;
    use axum::routing::get;
    use bytes::Bytes;
    use http::{Method, Request, StatusCode};
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::TokioIo;
    use tokio::io::AsyncWriteExt;
    use tokio_util::sync::CancellationToken;

    use super::{ConnectionLimits, serve_http1_stream};
    use crate::test_util::{LogCapture, ShutdownFailStream};

    async fn send_ping_and_shut_down(
        router: Router,
        limits: ConnectionLimits,
        cancel_for_drain: bool,
    ) -> LogCapture {
        let capture = LogCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let fail_shutdown = Arc::new(AtomicBool::new(false));
        let wrapped = ShutdownFailStream::new(server_io, Arc::clone(&fail_shutdown));
        let shutdown = CancellationToken::new();
        let server_task = tokio::spawn(serve_http1_stream(
            wrapped,
            router,
            limits,
            shutdown.clone(),
        ));

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
            .await
            .expect("handshake");
        let conn_task = tokio::spawn(conn);
        let req = Request::builder()
            .method(Method::GET)
            .uri("/ping")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.expect("send_request");
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.expect("body");

        fail_shutdown.store(true, Ordering::Release);
        if cancel_for_drain {
            shutdown.cancel();
        }
        drop(sender);
        let _ = conn_task.await;
        server_task.await.expect("server join");
        capture
    }

    #[tokio::test(flavor = "current_thread")]
    async fn http_listener_suppresses_benign_shutdown_and_logs_errors() {
        let router = Router::new().route("/ping", get(|| async { "pong" }));
        let limits = ConnectionLimits::default();

        let capture = send_ping_and_shut_down(router.clone(), limits, false).await;
        assert!(
            !capture.has_debug_or_higher("HTTP connection closed"),
            "benign HTTP listener shutdown must not log: {:?}",
            capture.events()
        );
        assert!(
            !capture.has_debug_or_higher("error shutting down connection"),
            "benign HTTP listener shutdown error must be suppressed: {:?}",
            capture.events()
        );

        let drain_limits = ConnectionLimits {
            drain_timeout: Duration::from_secs(2),
            ..ConnectionLimits::default()
        };
        let drain_capture = send_ping_and_shut_down(router.clone(), drain_limits, true).await;
        assert!(
            !drain_capture.has_debug_or_higher("HTTP connection closed"),
            "benign HTTP graceful drain shutdown must not log: {:?}",
            drain_capture.events()
        );
        assert!(
            !drain_capture.has_debug_or_higher("error shutting down connection"),
            "benign HTTP graceful drain shutdown error must be suppressed: {:?}",
            drain_capture.events()
        );

        let error_capture = LogCapture::default();
        let _guard = tracing::subscriber::set_default(error_capture.clone());
        let (mut client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(serve_http1_stream(
            server_io,
            router,
            limits,
            CancellationToken::new(),
        ));
        client_io
            .write_all(b"NOT_HTTP\r\n\r\n")
            .await
            .expect("write bad HTTP");
        drop(client_io);
        server_task.await.expect("server join");

        assert!(
            error_capture
                .find_error_event("HTTP connection closed")
                .is_some(),
            "genuine HTTP listener failure must still log with err field: {:?}",
            error_capture.events()
        );
    }
}
