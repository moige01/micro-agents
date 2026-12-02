//! Three-listener network isolation (Operator HTTP/TLS, Webhook Ingress, Observability),
//! startup bind guards, live TLS certificate reload, and `ReloadHandle`.

use std::fmt::{self, Debug, Formatter};
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderValue, Request, StatusCode, Uri, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hyper::server::conn::http1 as server_http1;
use hyper_util::rt::TokioIo;
use ma_core::config::OperatorListenerConfig;
use ma_core::ids::BundleDigest;
use ma_core::traits::SecretProvider;
use rustls::ServerConfig;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tower::Service;

use crate::problem::{ApiResult, ProblemDetails};
use crate::server::AppState;
use crate::server::auth::{
    IdempotencyCache, OperatorAuthState, idempotency_middleware, operator_http_auth_middleware,
    session_router,
};
use crate::server::{bundles, catalog, openapi, runs, secrets, status};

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
        .fallback(not_found_fallback)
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
        .route("/webhooks/v1/{trigger}", post(webhook_ingress_stub))
        .with_state(state)
        .fallback(not_found_fallback)
}

async fn webhook_ingress_stub(
    State(state): State<AppState>,
    AxumPath(trigger_name): AxumPath<String>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let Some(digest) = state
        .bundles
        .active_digest()
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?
    else {
        return Err(ProblemDetails::not_found(format!(
            "webhook trigger '{trigger_name}' not found"
        ))
        .with_instance(format!("/webhooks/v1/{trigger_name}"))
        .into());
    };

    let bundle = state
        .bundles
        .load_bundle(&digest)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?;

    let exists = bundle.triggers.iter().any(|t| t.name == trigger_name);
    if !exists {
        return Err(ProblemDetails::not_found(format!(
            "webhook trigger '{trigger_name}' not found"
        ))
        .with_instance(format!("/webhooks/v1/{trigger_name}"))
        .into());
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "status": "accepted",
            "trigger": trigger_name,
        })),
    ))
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
        ProblemDetails::service_unavailable(format!("runtime.db unavailable: {err}"))
    })?;
    Ok(Json(HealthzResponse {
        status: "ok".to_owned(),
        database: "ok".to_owned(),
        wal_size_bytes,
    }))
}

async fn get_readyz(State(state): State<AppState>) -> Response {
    let db_res = state.state.wal_size_bytes().await;
    let secrets_res = state.secrets.list_metadata().await;
    let bundle_res = state.bundles.active_digest().await;

    let db_check = match &db_res {
        Ok(wal) => ReadinessCheck {
            ok: true,
            detail: Some(format!("wal_size_bytes={wal}")),
        },
        Err(err) => ReadinessCheck {
            ok: false,
            detail: Some(err.to_string()),
        },
    };
    let secrets_check = match &secrets_res {
        Ok(items) => ReadinessCheck {
            ok: true,
            detail: Some(format!("count={}", items.len())),
        },
        Err(err) => ReadinessCheck {
            ok: false,
            detail: Some(err.to_string()),
        },
    };
    let active_bundle_digest = bundle_res.ok().flatten();
    let ready = db_check.ok && secrets_check.ok;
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
    };
    (status_code, Json(payload)).into_response()
}

async fn get_metrics(State(state): State<AppState>) -> Response {
    let wal_size = state.state.wal_size_bytes().await.unwrap_or(0);
    let secrets_count = state
        .secrets
        .list_metadata()
        .await
        .map_or(0, |items| items.len());
    let body = format!(
        "# HELP micro_agents_up Whether the Micro Agents runtime is running.\n\
         # TYPE micro_agents_up gauge\n\
         micro_agents_up 1\n\
         # HELP micro_agents_sqlite_wal_bytes Current runtime.db WAL size in bytes.\n\
         # TYPE micro_agents_sqlite_wal_bytes gauge\n\
         micro_agents_sqlite_wal_bytes {wal_size}\n\
         # HELP micro_agents_secrets_count Number of configured host secrets.\n\
         # TYPE micro_agents_secrets_count gauge\n\
         micro_agents_secrets_count {secrets_count}\n"
    );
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

/// Serves `router` over an already-bound [`TcpListener`] (plain HTTP or live-reloadable TLS)
/// until `shutdown` triggers.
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
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                accepted = listener.accept() => {
                    let (stream, _peer) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!(%err, "HTTP listener accept failed");
                            continue;
                        }
                    };
                    let app = router.clone();
                    let acceptor = tls_acceptor.clone();
                    tokio::spawn(async move {
                        if let Some(tls) = acceptor {
                            match tls.accept(stream).await {
                                Ok(tls_stream) => {
                                    serve_http1_stream(tls_stream, app).await;
                                }
                                Err(err) => {
                                    tracing::debug!(%err, "TLS handshake failed");
                                }
                            }
                        } else {
                            serve_http1_stream(stream, app).await;
                        }
                    });
                }
            }
        }
        Ok(())
    });

    Ok(task)
}

async fn serve_http1_stream<S>(stream: S, router: Router)
where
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
    if let Err(err) = server_http1::Builder::new().serve_connection(io, svc).await {
        tracing::debug!(%err, "HTTP connection closed");
    }
}
