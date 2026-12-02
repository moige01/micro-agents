//! `utoipa`-generated `OpenAPI` 3.1 schema route (`/api/v1/openapi.json`).

use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{OpenApi, ToSchema};

use crate::server::secrets::{SecretMetaItem, SecretsListResponse};

/// `OpenAPI` schema representation of RFC 9457 `application/problem+json` error payloads.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct OpenApiProblemDetails {
    /// Problem type URI reference.
    #[serde(rename = "type")]
    pub problem_type: String,
    /// Short summary of the problem type.
    pub title: String,
    /// HTTP status code.
    pub status: u16,
    /// Human-readable error detail.
    pub detail: String,
    /// Optional request instance URI.
    pub instance: Option<String>,
}

/// `OpenAPI` schema representation of `GET /api/v1/status`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct OpenApiStatusResponse {
    /// Overall status string (`"ok"`).
    pub status: String,
    /// Active VMM backend name.
    pub backend: String,
    /// Configured `<runtime_dir>`.
    pub runtime_dir: String,
    /// Active immutable manifest bundle digest, if published.
    pub active_bundle_digest: Option<String>,
    /// Current `state/runtime.db-wal` file size in bytes.
    pub wal_size_bytes: u64,
    /// Daemon startup timestamp.
    pub started_at: DateTime<Utc>,
}

/// `OpenAPI` schema representation of `POST /api/v1/auth/session` request.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct OpenApiSessionRequest {
    /// Scoped Operator bearer token to exchange for a signed `HttpOnly; SameSite=Strict` cookie.
    pub token: Option<String>,
}

/// `OpenAPI` schema representation of `POST /api/v1/auth/session` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct OpenApiSessionResponse {
    /// Authenticated token subject name.
    pub subject: String,
    /// Granted RBAC role (`admin`, `operator`, `ingest`, `read_only`).
    pub role: String,
    /// Session cookie expiration timestamp.
    pub expires_at: DateTime<Utc>,
}

#[utoipa::path(
    get,
    path = "/api/v1/status",
    responses(
        (status = 200, description = "Daemon status summary", body = OpenApiStatusResponse)
    ),
    tag = "operator"
)]
#[expect(dead_code, reason = "utoipa path spec for /api/v1/status")]
fn spec_status() {}

#[utoipa::path(
    post,
    path = "/api/v1/auth/session",
    request_body = OpenApiSessionRequest,
    responses(
        (status = 200, description = "Mints signed HttpOnly SameSite=Strict session cookie", body = OpenApiSessionResponse),
        (status = 401, description = "Invalid or missing bearer token", body = OpenApiProblemDetails),
        (status = 403, description = "Host or Origin policy violation", body = OpenApiProblemDetails)
    ),
    tag = "auth"
)]
#[expect(dead_code, reason = "utoipa path spec for /api/v1/auth/session")]
fn spec_create_session() {}

#[utoipa::path(
    delete,
    path = "/api/v1/auth/session",
    responses(
        (status = 204, description = "Clears active Operator session cookie")
    ),
    tag = "auth"
)]
#[expect(dead_code, reason = "utoipa path spec for DELETE /api/v1/auth/session")]
fn spec_delete_session() {}

/// Canonical `OpenAPI` 3.1 document for the Micro Agents Operator Control API.
#[derive(Debug, OpenApi)]
#[openapi(
    info(
        title = "Micro Agents Operator Control API",
        version = "1.0.0",
        description = "Versioned Operator Control API served over local IPC (runtime.sock) and opt-in authenticated HTTP."
    ),
    paths(
        spec_status,
        spec_create_session,
        spec_delete_session,
        crate::server::secrets::list_secrets
    ),
    components(schemas(
        OpenApiProblemDetails,
        OpenApiStatusResponse,
        OpenApiSessionRequest,
        OpenApiSessionResponse,
        SecretMetaItem,
        SecretsListResponse
    )),
    tags(
        (name = "operator", description = "Daemon health and status"),
        (name = "auth", description = "Session cookie exchange"),
        (name = "secrets", description = "Read-only Secret metadata")
    )
)]
pub struct OperatorApiDoc;

/// Builds the `OpenAPI` schema sub-router (`/api/v1/openapi.json`).
pub fn router() -> Router {
    Router::new().route("/api/v1/openapi.json", get(serve_openapi))
}

async fn serve_openapi() -> Json<utoipa::openapi::OpenApi> {
    Json(OperatorApiDoc::openapi())
}
