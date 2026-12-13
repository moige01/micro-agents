//! Operator HTTP authentication, scoped RBAC, signed session cookies, Host/Origin CSRF checks,
//! and `Idempotency-Key` replay protection.

use std::collections::BTreeSet;
use std::fmt::{self, Debug, Formatter};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::Router;
use axum::body::{Body, HttpBody, to_bytes};
use axum::extract::{Extension, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use lru::LruCache;
use ma_core::config::{OperatorListenerConfig, OperatorRole, OperatorTokenConfig};
use ma_core::traits::SecretProvider;
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;
use zeroize::Zeroizing;

use crate::problem::ProblemDetails;

/// Name of the signed Operator session cookie minted by `POST /api/v1/auth/session`.
pub const SESSION_COOKIE_NAME: &str = "ma_session";

/// Header carrying caller-supplied idempotency keys on mutating `POST` requests.
pub const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";

/// Response header attached when a cached response is replayed for an `Idempotency-Key`.
pub const IDEMPOTENCY_REPLAYED_HEADER: &str = "idempotency-replayed";

/// Default signed session cookie lifetime (`12h`).
const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(12 * 3600);

/// Maximum request body size buffered for `Idempotency-Key` hashing (`4 MiB`).
const MAX_IDEMPOTENT_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Maximum cached idempotent responses kept in memory.
const IDEMPOTENCY_CACHE_CAPACITY: NonZeroUsize = NonZeroUsize::new(1024).unwrap();

/// Maximum permitted length of an `Idempotency-Key` header value.
const MAX_IDEMPOTENCY_KEY_LEN: usize = 256;

/// Longest accepted `listeners.operator.session_ttl` (one year); longer sessions defeat expiry.
const MAX_SESSION_TTL: Duration = Duration::from_secs(365 * 24 * 3600);

/// Validates that `session_ttl` is strictly positive and does not exceed [`MAX_SESSION_TTL`].
pub(crate) fn validate_session_ttl(session_ttl: Duration) -> anyhow::Result<()> {
    if session_ttl.is_zero() || session_ttl_delta(session_ttl).is_none() {
        anyhow::bail!(
            "listeners.operator.session_ttl must be greater than zero and at most {} seconds, got {} seconds",
            MAX_SESSION_TTL.as_secs(),
            session_ttl.as_secs()
        );
    }
    Ok(())
}

type HmacSha256 = Hmac<Sha256>;

/// Converts a configured session TTL into a signed delta, or `None` above [`MAX_SESSION_TTL`].
fn session_ttl_delta(ttl: Duration) -> Option<chrono::Duration> {
    if ttl > MAX_SESSION_TTL {
        return None;
    }
    chrono::Duration::from_std(ttl).ok()
}

/// Computes the canonical lowercase hexadecimal SHA-256 digest of a raw bearer token.
#[must_use]
pub fn hash_bearer_token(raw_token: &str) -> String {
    let digest = Sha256::digest(raw_token.as_bytes());
    hex::encode(digest)
}

/// Authenticated principal attached to Operator HTTP request extensions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPrincipal {
    /// Subject name of the matched token or session.
    pub subject: String,
    /// Granted RBAC role.
    pub role: OperatorRole,
    /// Authentication mechanism used for this request.
    pub mechanism: AuthMechanism,
}

/// Mechanism by which an Operator HTTP request authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMechanism {
    /// `Authorization: Bearer <token>` header.
    Bearer,
    /// Signed `ma_session` `HttpOnly; SameSite=Strict` cookie.
    Cookie,
}

#[derive(Clone)]
struct TokenRecord {
    name: String,
    role: OperatorRole,
    static_sha256: Option<[u8; 32]>,
    secret_name: Option<String>,
}

/// Shared Operator HTTP authentication and anti-CSRF verification state.
#[derive(Clone)]
pub struct OperatorAuthState {
    tokens: Arc<Vec<TokenRecord>>,
    secrets: Arc<dyn SecretProvider>,
    signing_key: Arc<Zeroizing<[u8; 32]>>,
    allowed_hosts: Arc<BTreeSet<String>>,
    secure_cookies: bool,
    session_ttl: Duration,
}

impl Debug for OperatorAuthState {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperatorAuthState")
            .field("token_count", &self.tokens.len())
            .field("allowed_hosts", &self.allowed_hosts)
            .field("secure_cookies", &self.secure_cookies)
            .field("session_ttl", &self.session_ttl)
            .finish_non_exhaustive()
    }
}

impl OperatorAuthState {
    /// Constructs [`OperatorAuthState`] from `config`, bound socket address, TLS flag, and `secrets`.
    ///
    /// # Errors
    ///
    /// Returns an error if any configured `token_sha256` is not a valid 64-character hex string,
    /// or if `session_ttl` is zero or longer than one year.
    pub fn new(
        config: &OperatorListenerConfig,
        bound_addr: SocketAddr,
        tls_enabled: bool,
        secrets: Arc<dyn SecretProvider>,
    ) -> anyhow::Result<Self> {
        let mut records = Vec::with_capacity(config.tokens.len());
        for tok in &config.tokens {
            records.push(compile_token_record(tok)?);
        }

        let mut signing_key = [0_u8; 32];
        rand::rng().fill_bytes(&mut signing_key);

        let allowed_hosts = build_allowed_hosts(bound_addr, &config.allowed_hosts);
        let secure_cookies = tls_enabled || config.trust_proxy_tls;
        let session_ttl = config.session_ttl.unwrap_or(DEFAULT_SESSION_TTL);
        validate_session_ttl(session_ttl)?;

        Ok(Self {
            tokens: Arc::new(records),
            secrets,
            signing_key: Arc::new(Zeroizing::new(signing_key)),
            allowed_hosts: Arc::new(allowed_hosts),
            secure_cookies,
            session_ttl,
        })
    }

    /// Verifies a raw bearer token in constant time against all configured tokens.
    pub async fn verify_bearer(&self, raw_token: &str) -> Option<AuthPrincipal> {
        if raw_token.is_empty() {
            return None;
        }
        let candidate_digest: [u8; 32] = Sha256::digest(raw_token.as_bytes()).into();

        let mut matched: Option<(String, OperatorRole)> = None;
        for record in self.tokens.iter() {
            if let Some(expected) = record.static_sha256
                && bool::from(candidate_digest.ct_eq(&expected))
            {
                matched = Some((record.name.clone(), record.role));
            }
            if let Some(secret_name) = &record.secret_name
                && let Ok(Some(secret_bytes)) = self.secrets.get_secret(secret_name).await
            {
                let expected: [u8; 32] = Sha256::digest(secret_bytes.expose_bytes()).into();
                if bool::from(candidate_digest.ct_eq(&expected)) {
                    matched = Some((record.name.clone(), record.role));
                }
            }
        }

        matched.map(|(subject, role)| AuthPrincipal {
            subject,
            role,
            mechanism: AuthMechanism::Bearer,
        })
    }

    /// Mints a signed `ma_session` cookie value and its expiration timestamp.
    ///
    /// # Errors
    ///
    /// Returns an error if session claim serialization or HMAC initialization fails.
    pub fn mint_session_cookie(
        &self,
        principal: &AuthPrincipal,
    ) -> anyhow::Result<(String, DateTime<Utc>)> {
        let expires_at = session_ttl_delta(self.session_ttl)
            .and_then(|ttl| Utc::now().checked_add_signed(ttl))
            .context("session expiry is out of range")?;
        let mut nonce = [0_u8; 16];
        rand::rng().fill_bytes(&mut nonce);

        let claims = SessionClaims {
            sub: principal.subject.clone(),
            role: principal.role,
            exp: expires_at.timestamp(),
            nonce: hex::encode(nonce),
        };
        let payload_json = serde_json::to_vec(&claims)?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);

        let mut mac = HmacSha256::new_from_slice(&self.signing_key[..])
            .map_err(|err| anyhow::anyhow!("HMAC key initialization failed: {err}"))?;
        mac.update(payload_b64.as_bytes());
        let sig = mac.finalize().into_bytes();
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig);

        Ok((format!("{payload_b64}.{sig_b64}"), expires_at))
    }

    /// Verifies a signed `ma_session` cookie value in constant time and checks expiration.
    #[must_use]
    pub fn verify_session_cookie(&self, cookie_val: &str) -> Option<AuthPrincipal> {
        let (payload_b64, sig_b64) = cookie_val.split_once('.')?;
        let provided_sig = URL_SAFE_NO_PAD.decode(sig_b64).ok()?;
        let mut mac = HmacSha256::new_from_slice(&self.signing_key[..]).ok()?;
        mac.update(payload_b64.as_bytes());
        let expected_sig = mac.finalize().into_bytes();
        if provided_sig.len() != expected_sig.len()
            || !bool::from(provided_sig.as_slice().ct_eq(expected_sig.as_slice()))
        {
            return None;
        }

        let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
        let claims: SessionClaims = serde_json::from_slice(&payload_bytes).ok()?;
        if claims.exp <= Utc::now().timestamp() {
            return None;
        }
        Some(AuthPrincipal {
            subject: claims.sub,
            role: claims.role,
            mechanism: AuthMechanism::Cookie,
        })
    }

    /// Formats a `Set-Cookie` header value with `HttpOnly; SameSite=Strict` (+ `Secure` on TLS).
    #[must_use]
    pub fn format_set_cookie(&self, signed_value: &str) -> String {
        let max_age = self.session_ttl.as_secs();
        if self.secure_cookies {
            format!(
                "{SESSION_COOKIE_NAME}={signed_value}; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age={max_age}"
            )
        } else {
            format!(
                "{SESSION_COOKIE_NAME}={signed_value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}"
            )
        }
    }

    /// Formats a cookie-clearing `Set-Cookie` header for logout.
    #[must_use]
    pub fn format_clear_cookie(&self) -> String {
        if self.secure_cookies {
            format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=0")
        } else {
            format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
        }
    }

    /// Validates the HTTP `Host` header against configured / loopback allowed hosts.
    #[must_use]
    pub fn validate_host(&self, headers: &HeaderMap) -> Option<String> {
        let raw_host = headers.get(header::HOST)?.to_str().ok()?.trim();
        if raw_host.is_empty() {
            return None;
        }
        let normalized = normalize_host_header(raw_host)?;
        if self.allowed_hosts.contains(&normalized) {
            return Some(normalized);
        }
        let host_only = strip_port(&normalized);
        if self.allowed_hosts.contains(host_only) {
            return Some(normalized);
        }
        None
    }
}

#[derive(Serialize, Deserialize)]
struct SessionClaims {
    sub: String,
    role: OperatorRole,
    exp: i64,
    nonce: String,
}

fn compile_token_record(tok: &OperatorTokenConfig) -> anyhow::Result<TokenRecord> {
    if tok.token_sha256.is_none() && tok.secret.is_none() {
        anyhow::bail!(
            "operator token '{}' must configure either `token_sha256` or `secret`",
            tok.name
        );
    }
    let static_sha256 = match &tok.token_sha256 {
        Some(hex_str) => {
            let trimmed = hex_str.trim();
            let decoded = hex::decode(trimmed).map_err(|err| {
                anyhow::anyhow!(
                    "operator token '{}' has invalid hex `token_sha256`: {err}",
                    tok.name
                )
            })?;
            let arr: [u8; 32] = decoded.try_into().map_err(|_bytes| {
                anyhow::anyhow!(
                    "operator token '{}' `token_sha256` must be exactly 64 hex characters",
                    tok.name
                )
            })?;
            Some(arr)
        }
        None => None,
    };
    Ok(TokenRecord {
        name: tok.name.clone(),
        role: tok.role,
        static_sha256,
        secret_name: tok.secret.clone(),
    })
}

fn build_allowed_hosts(bound_addr: SocketAddr, explicit: &[String]) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let port = bound_addr.port();

    if bound_addr.ip().is_loopback() {
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            set.insert(host.to_owned());
            set.insert(format!("{host}:{port}"));
        }
    } else if !bound_addr.ip().is_unspecified() {
        let ip_str = match bound_addr {
            SocketAddr::V4(v4) => v4.ip().to_string(),
            SocketAddr::V6(v6) => format!("[{}]", v6.ip()),
        };
        set.insert(ip_str.clone());
        set.insert(format!("{ip_str}:{port}"));
    } else {
        // Unspecified bind (0.0.0.0 / ::) still permits loopback addresses when accessed locally
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            set.insert(host.to_owned());
            set.insert(format!("{host}:{port}"));
        }
    }

    for raw in explicit {
        if let Some(norm) = normalize_host_header(raw) {
            set.insert(norm.clone());
            set.insert(strip_port(&norm).to_owned());
        }
    }

    set
}

fn normalize_host_header(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('@') || trimmed.contains(' ')
    {
        return None;
    }
    Some(trimmed)
}

fn strip_port(host: &str) -> &str {
    if let Some(bracket_end) = host.rfind(']') {
        return &host[..=bracket_end];
    }
    host.split(':').next().unwrap_or(host)
}

fn extract_origin_host_port(origin: &str) -> Option<String> {
    let url = Url::parse(origin).ok()?;
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    match url.port() {
        Some(port) => Some(format!("{formatted_host}:{port}")),
        None => Some(formatted_host),
    }
}

fn origins_match_host(origin_host_port: &str, request_host: &str) -> bool {
    if origin_host_port.eq_ignore_ascii_case(request_host) {
        return true;
    }
    // Allow default port omission (e.g. Host: example.com:443 vs Origin: https://example.com)
    let origin_bare = strip_port(origin_host_port);
    let host_bare = strip_port(request_host);
    if origin_bare.eq_ignore_ascii_case(host_bare) {
        let origin_has_port = origin_host_port.len() > origin_bare.len();
        let host_has_port = request_host.len() > host_bare.len();
        if !origin_has_port && host_has_port {
            return request_host.ends_with(":80") || request_host.ends_with(":443");
        }
        if origin_has_port && !host_has_port {
            return origin_host_port.ends_with(":80") || origin_host_port.ends_with(":443");
        }
    }
    false
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    raw.strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == SESSION_COOKIE_NAME
                && !v.trim().is_empty()
            {
                return Some(v.trim().to_owned());
            }
        }
    }
    None
}

fn is_mutating_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn is_role_authorized(role: OperatorRole, method: &Method, path: &str) -> bool {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return true;
    }
    if path == "/api/v1/auth/session" {
        return true;
    }
    match role {
        OperatorRole::Admin => true,
        OperatorRole::Operator => {
            path.starts_with("/api/v1/flows/")
                || path.starts_with("/api/v1/bundles")
                || path.starts_with("/api/v1/triggers/")
                || path.starts_with("/api/v1/actions/")
                || path.starts_with("/api/v1/dead-letters/")
                || path.starts_with("/api/v1/alerts/")
                || path.starts_with("/api/v1/flow-runs/")
        }
        OperatorRole::Ingest => {
            *method == Method::POST
                && path.starts_with("/api/v1/triggers/")
                && path.ends_with("/events")
        }
        OperatorRole::ReadOnly => false,
    }
}

/// Request payload for `POST /api/v1/auth/session`.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct CreateSessionRequest {
    /// Optional raw bearer token (may alternatively be passed via `Authorization: Bearer`).
    #[serde(default)]
    pub token: Option<String>,
}

impl Debug for CreateSessionRequest {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateSessionRequest")
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Response payload for `POST /api/v1/auth/session`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSessionResponse {
    /// Authenticated token subject name.
    pub subject: String,
    /// Granted RBAC role.
    pub role: OperatorRole,
    /// Session cookie expiration timestamp.
    pub expires_at: DateTime<Utc>,
}

/// Response payload for `GET /api/v1/auth/session`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStatusResponse {
    /// Authenticated token or cookie subject name.
    pub subject: String,
    /// Granted RBAC role.
    pub role: OperatorRole,
}

/// Builds the `/api/v1/auth/session` sub-router for Operator HTTP listeners.
pub fn session_router(auth: OperatorAuthState) -> Router {
    Router::new()
        .route(
            "/api/v1/auth/session",
            get(get_session).post(create_session).delete(delete_session),
        )
        .with_state(auth)
}

async fn get_session(principal: Option<Extension<AuthPrincipal>>) -> Response {
    match principal {
        Some(Extension(p)) => (
            StatusCode::OK,
            axum::Json(SessionStatusResponse {
                subject: p.subject,
                role: p.role,
            }),
        )
            .into_response(),
        None => unauthorized_response(
            "valid scoped bearer token or signed session cookie is required",
            "/api/v1/auth/session",
        ),
    }
}

async fn create_session(
    State(auth): State<OperatorAuthState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body_token = if body.is_empty() {
        None
    } else {
        match serde_json::from_slice::<CreateSessionRequest>(&body) {
            Ok(req) => req.token,
            Err(err) => {
                return ProblemDetails::bad_request(format!("invalid session request JSON: {err}"))
                    .with_instance("/api/v1/auth/session")
                    .into_response();
            }
        }
    };

    let raw_token = extract_bearer_token(&headers)
        .map(ToOwned::to_owned)
        .or(body_token);
    let Some(token) = raw_token else {
        return unauthorized_response(
            "missing bearer token for session exchange",
            "/api/v1/auth/session",
        );
    };

    let Some(principal) = auth.verify_bearer(&token).await else {
        return unauthorized_response("invalid bearer token", "/api/v1/auth/session");
    };

    let (signed_cookie, expires_at) = match auth.mint_session_cookie(&principal) {
        Ok(pair) => pair,
        Err(err) => {
            return ProblemDetails::internal(err.to_string())
                .with_instance("/api/v1/auth/session")
                .into_response();
        }
    };

    let resp_body = CreateSessionResponse {
        subject: principal.subject,
        role: principal.role,
        expires_at,
    };
    let mut resp = (StatusCode::OK, axum::Json(resp_body)).into_response();
    if let Ok(cookie_hdr) = HeaderValue::from_str(&auth.format_set_cookie(&signed_cookie)) {
        resp.headers_mut().insert(header::SET_COOKIE, cookie_hdr);
    }
    resp
}

async fn delete_session(State(auth): State<OperatorAuthState>) -> Response {
    let mut resp = StatusCode::NO_CONTENT.into_response();
    if let Ok(cookie_hdr) = HeaderValue::from_str(&auth.format_clear_cookie()) {
        resp.headers_mut().insert(header::SET_COOKIE, cookie_hdr);
    }
    resp
}

/// Axum middleware enforcing `Host`/`Origin` anti-CSRF & DNS-rebinding checks, constant-time
/// bearer/cookie authentication, and scoped RBAC on the Operator HTTP listener.
pub async fn operator_http_auth_middleware(
    State(auth): State<OperatorAuthState>,
    mut req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_owned();
    let method = req.method().clone();

    // 1. Validate Host header against allowlist (DNS-rebinding protection).
    let Some(validated_host) = auth.validate_host(req.headers()) else {
        return ProblemDetails::forbidden(
            "missing or disallowed Host header (blocked by DNS-rebinding guard)",
        )
        .with_instance(&path)
        .into_response();
    };

    // 2. Validate Origin header whenever present on mutating requests.
    let origin_header = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    if is_mutating_method(&method)
        && let Some(origin) = &origin_header
    {
        let valid_origin = extract_origin_host_port(origin)
            .is_some_and(|origin_hp| origins_match_host(&origin_hp, &validated_host));
        if !valid_origin {
            return ProblemDetails::forbidden(
                "mismatched Origin header (blocked by anti-CSRF guard)",
            )
            .with_instance(&path)
            .into_response();
        }
    }

    // `POST /api/v1/auth/session` performs its own bearer verification; `DELETE /api/v1/auth/session`
    // clears the cookie (still protected by Host + Origin above).
    if path == "/api/v1/auth/session" && (method == Method::POST || method == Method::DELETE) {
        if method == Method::DELETE
            && extract_session_cookie(req.headers()).is_some()
            && origin_header.is_none()
        {
            return ProblemDetails::forbidden(
                "missing Origin header for cookie-authenticated session logout",
            )
            .with_instance(&path)
            .into_response();
        }
        return next.run(req).await;
    }

    // Embedded Web Dashboard static assets and client-side SPA routes (GET/HEAD outside /api/*
    // and reserved listener paths) are served without a pre-existing session cookie so browsers
    // can load the sign-in gate, while still enforcing the Host DNS-rebinding guard above.
    if crate::server::dashboard::is_dashboard_path(&method, &path) {
        return next.run(req).await;
    }

    // 3. Authenticate via Bearer token (preferred) or signed `ma_session` cookie.
    let principal = if let Some(bearer) = extract_bearer_token(req.headers()) {
        auth.verify_bearer(bearer).await
    } else if let Some(cookie) = extract_session_cookie(req.headers()) {
        auth.verify_session_cookie(&cookie)
    } else {
        None
    };

    let Some(principal) = principal else {
        return unauthorized_response(
            "valid scoped bearer token or signed session cookie is required",
            &path,
        );
    };

    // 4. Require explicit same-origin `Origin` on cookie-authenticated state-changing requests.
    if principal.mechanism == AuthMechanism::Cookie
        && is_mutating_method(&method)
        && origin_header.is_none()
    {
        return ProblemDetails::forbidden(
            "Origin header is required for cookie-authenticated mutating requests",
        )
        .with_instance(&path)
        .into_response();
    }

    // 5. Enforce scoped RBAC permissions.
    if !is_role_authorized(principal.role, &method, &path) {
        return ProblemDetails::forbidden(format!(
            "role '{}' is not permitted to perform {} {}",
            principal.role, method, path
        ))
        .with_instance(&path)
        .into_response();
    }

    req.extensions_mut().insert(principal);
    next.run(req).await
}

fn unauthorized_response(detail: &str, instance: &str) -> Response {
    let mut resp = ProblemDetails::unauthorized(detail)
        .with_instance(instance)
        .into_response();
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"micro-agents\""),
    );
    resp
}

#[derive(Clone)]
struct CachedIdempotentResponse {
    request_hash: [u8; 32],
    status: StatusCode,
    content_type: Option<HeaderValue>,
    body: Bytes,
}

/// State of one `Idempotency-Key`: reserved while its first request runs, then its response.
#[derive(Clone)]
enum IdempotencySlot {
    InFlight { request_hash: [u8; 32] },
    Done(CachedIdempotentResponse),
}

/// Bounded in-memory cache powering `Idempotency-Key` replay and payload-mismatch detection
/// on mutating `POST` requests.
///
/// Keys are scoped to the authenticated principal, so two callers never share an entry.
#[derive(Clone)]
pub struct IdempotencyCache {
    inner: Arc<Mutex<LruCache<String, IdempotencySlot>>>,
}

impl Default for IdempotencyCache {
    fn default() -> Self {
        Self::new()
    }
}

impl IdempotencyCache {
    /// Creates a new bounded [`IdempotencyCache`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(LruCache::new(IDEMPOTENCY_CACHE_CAPACITY))),
        }
    }

    /// Returns the existing slot for `key`, or reserves it as in flight and returns `None`.
    fn reserve(&self, key: &str, request_hash: [u8; 32]) -> Option<IdempotencySlot> {
        let mut slots = self.inner.lock();
        if let Some(slot) = slots.get(key) {
            return Some(slot.clone());
        }
        slots.put(key.to_owned(), IdempotencySlot::InFlight { request_hash });
        None
    }
}

impl Debug for IdempotencyCache {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdempotencyCache")
            .field("entries", &self.inner.lock().len())
            .finish_non_exhaustive()
    }
}

/// Releases an in-flight reservation unless the request completed with a cacheable response.
///
/// Dropping it (handler error, oversized response, or the client going away) frees the key
/// so the caller can retry.
struct InFlightReservation {
    cache: IdempotencyCache,
    key: Option<String>,
}

impl InFlightReservation {
    fn complete(mut self, response: CachedIdempotentResponse) {
        if let Some(key) = self.key.take() {
            self.cache
                .inner
                .lock()
                .put(key, IdempotencySlot::Done(response));
        }
    }
}

impl Drop for InFlightReservation {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut slots = self.cache.inner.lock();
            if matches!(slots.peek(&key), Some(IdempotencySlot::InFlight { .. })) {
                slots.pop(&key);
            }
        }
    }
}

/// Axum middleware enforcing `Idempotency-Key` deduplication on mutating `POST` routes.
///
/// A repeated key with the same payload replays the stored response, a different payload gets
/// `409 Conflict`, and a repeat that arrives while the first request still runs also gets
/// `409 Conflict`. Server errors and responses above the buffering cap are not stored.
pub async fn idempotency_middleware(
    State(cache): State<IdempotencyCache>,
    req: Request,
    next: Next,
) -> Response {
    if *req.method() != Method::POST {
        return next.run(req).await;
    }

    let path = req.uri().path().to_owned();
    if path == "/api/v1/auth/session" || path.starts_with("/_local/") {
        return next.run(req).await;
    }

    let Some(raw_key) = req.headers().get(IDEMPOTENCY_KEY_HEADER) else {
        return next.run(req).await;
    };
    let Ok(key_str) = raw_key.to_str() else {
        return ProblemDetails::bad_request("Idempotency-Key header must be valid ASCII")
            .with_instance(&path)
            .into_response();
    };
    let key_trimmed = key_str.trim();
    if key_trimmed.is_empty() || key_trimmed.len() > MAX_IDEMPOTENCY_KEY_LEN {
        return ProblemDetails::bad_request(
            "Idempotency-Key header must be between 1 and 256 characters",
        )
        .with_instance(&path)
        .into_response();
    }

    let scope = req
        .extensions()
        .get::<AuthPrincipal>()
        .map_or_else(|| "local".to_owned(), |p| format!("http:{}", p.subject));
    let cache_key = format!("{scope}\0POST:{path}:{key_trimmed}");
    let (parts, body) = req.into_parts();
    let body_bytes = match to_bytes(body, MAX_IDEMPOTENT_BODY_BYTES).await {
        Ok(b) => b,
        Err(err) => {
            return ProblemDetails::bad_request(format!(
                "request body too large or unreadable for Idempotency-Key: {err}"
            ))
            .with_instance(&path)
            .into_response();
        }
    };
    let request_hash: [u8; 32] = Sha256::digest(&body_bytes).into();

    match cache.reserve(&cache_key, request_hash) {
        Some(IdempotencySlot::Done(cached)) if cached.request_hash == request_hash => {
            return replay_response(cached);
        }
        Some(IdempotencySlot::InFlight {
            request_hash: first,
        }) if first == request_hash => {
            return ProblemDetails::conflict(
                "a request with this Idempotency-Key is still in progress",
            )
            .with_instance(&path)
            .into_response();
        }
        Some(_) => {
            return ProblemDetails::conflict(
                "Idempotency-Key was already used with a different request payload",
            )
            .with_instance(&path)
            .into_response();
        }
        None => {}
    }
    let reservation = InFlightReservation {
        cache,
        key: Some(cache_key),
    };

    let reconstructed = Request::from_parts(parts, Body::from(body_bytes));
    let response = next.run(reconstructed).await;
    let status = response.status();
    let fits_cache = response
        .body()
        .size_hint()
        .upper()
        .is_some_and(|len| len <= MAX_IDEMPOTENT_BODY_BYTES as u64);
    if status.is_server_error() || !fits_cache {
        return response;
    }

    let (resp_parts, resp_body) = response.into_parts();
    let resp_bytes = match to_bytes(resp_body, MAX_IDEMPOTENT_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::error!(%err, path = %path, "failed buffering response body for Idempotency-Key");
            return ProblemDetails::internal("failed buffering response body for Idempotency-Key")
                .with_instance(&path)
                .into_response();
        }
    };
    let content_type = resp_parts.headers.get(header::CONTENT_TYPE).cloned();

    reservation.complete(CachedIdempotentResponse {
        request_hash,
        status,
        content_type,
        body: resp_bytes.clone(),
    });

    Response::from_parts(resp_parts, Body::from(resp_bytes))
}

fn replay_response(cached: CachedIdempotentResponse) -> Response {
    let mut resp = (cached.status, cached.body).into_response();
    if let Some(ct) = cached.content_type {
        resp.headers_mut().insert(header::CONTENT_TYPE, ct);
    }
    resp.headers_mut().insert(
        HeaderName::from_static(IDEMPOTENCY_REPLAYED_HEADER),
        HeaderValue::from_static("true"),
    );
    resp
}
