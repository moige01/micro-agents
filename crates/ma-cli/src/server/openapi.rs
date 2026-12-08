//! `utoipa`-generated `OpenAPI` 3.1 schema route (`/api/v1/openapi.json`).

use std::fmt::{self, Debug, Formatter};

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
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct OpenApiSessionRequest {
    /// Scoped Operator bearer token to exchange for a signed `HttpOnly; SameSite=Strict` cookie.
    pub token: Option<String>,
}

impl Debug for OpenApiSessionRequest {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenApiSessionRequest")
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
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
    get,
    path = "/api/v1/auth/session",
    responses(
        (status = 200, description = "Returns current authenticated session subject and role", body = OpenApiSessionResponse),
        (status = 401, description = "No active authenticated session", body = OpenApiProblemDetails)
    ),
    tag = "auth"
)]
#[expect(dead_code, reason = "utoipa path spec for GET /api/v1/auth/session")]
fn spec_get_session() {}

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
#[expect(dead_code, reason = "utoipa path spec for POST /api/v1/auth/session")]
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

#[utoipa::path(
    get,
    path = "/api/v1/bundles",
    responses((status = 200, description = "Lists immutable published manifest bundles")),
    tag = "bundles"
)]
#[expect(dead_code, reason = "utoipa path spec for GET /api/v1/bundles")]
fn spec_list_bundles() {}

#[utoipa::path(
    post,
    path = "/api/v1/bundles",
    responses(
        (status = 201, description = "Validates and publishes an immutable manifest bundle"),
        (status = 403, description = "Dev-mode publish over HTTP without the admin role", body = OpenApiProblemDetails),
        (status = 422, description = "Manifest validation failed", body = OpenApiProblemDetails)
    ),
    tag = "bundles"
)]
#[expect(dead_code, reason = "utoipa path spec for POST /api/v1/bundles")]
fn spec_publish_bundle() {}

#[utoipa::path(
    post,
    path = "/api/v1/bundles/{digest}/activate",
    params(("digest" = String, Path, description = "Content-addressed bundle sha256 digest")),
    responses(
        (status = 200, description = "Activates a previously published bundle digest"),
        (status = 404, description = "Bundle digest not found", body = OpenApiProblemDetails)
    ),
    tag = "bundles"
)]
#[expect(
    dead_code,
    reason = "utoipa path spec for POST /api/v1/bundles/{digest}/activate"
)]
fn spec_activate_bundle() {}

#[utoipa::path(
    get,
    path = "/api/v1/flows",
    responses((status = 200, description = "Lists Flows in the active manifest bundle")),
    tag = "catalog"
)]
#[expect(dead_code, reason = "utoipa path spec for GET /api/v1/flows")]
fn spec_list_flows() {}

#[utoipa::path(
    post,
    path = "/api/v1/flows/{name}/runs",
    params(("name" = String, Path, description = "Flow manifest name")),
    responses(
        (status = 201, description = "Runs the Flow to completion and returns the finished Flow Run"),
        (status = 403, description = "Flow uses a local_path workspace outside `micro-agents dev`", body = OpenApiProblemDetails),
        (status = 404, description = "Flow not found", body = OpenApiProblemDetails),
        (status = 409, description = "Idempotency-Key reused with another payload or still in progress", body = OpenApiProblemDetails)
    ),
    tag = "flow-runs"
)]
#[expect(
    dead_code,
    reason = "utoipa path spec for POST /api/v1/flows/{name}/runs"
)]
fn spec_start_flow_run() {}

#[utoipa::path(
    get,
    path = "/api/v1/agents",
    responses((status = 200, description = "Lists Micro Agents in the active manifest bundle")),
    tag = "catalog"
)]
#[expect(dead_code, reason = "utoipa path spec for GET /api/v1/agents")]
fn spec_list_agents() {}

#[utoipa::path(
    get,
    path = "/api/v1/triggers",
    responses((status = 200, description = "Lists Triggers in the active manifest bundle")),
    tag = "catalog"
)]
#[expect(dead_code, reason = "utoipa path spec for GET /api/v1/triggers")]
fn spec_list_triggers() {}

#[utoipa::path(
    post,
    path = "/api/v1/triggers/{name}/events",
    params(("name" = String, Path, description = "Trigger manifest name")),
    responses(
        (status = 202, description = "Accepts and deduplicates a local Trigger Event"),
        (status = 404, description = "Trigger not found", body = OpenApiProblemDetails)
    ),
    tag = "triggers"
)]
#[expect(
    dead_code,
    reason = "utoipa path spec for POST /api/v1/triggers/{name}/events"
)]
fn spec_ingest_trigger_event() {}

#[utoipa::path(
    get,
    path = "/api/v1/flow-runs",
    responses((status = 200, description = "Cursor-paginated list of Flow Runs")),
    tag = "flow-runs"
)]
#[expect(dead_code, reason = "utoipa path spec for GET /api/v1/flow-runs")]
fn spec_list_flow_runs() {}

#[utoipa::path(
    get,
    path = "/api/v1/flow-runs/{id}",
    params(("id" = String, Path, description = "Flow Run identifier")),
    responses(
        (status = 200, description = "Inspects a Flow Run with its Invocations and Artifacts"),
        (status = 404, description = "Flow Run not found", body = OpenApiProblemDetails)
    ),
    tag = "flow-runs"
)]
#[expect(dead_code, reason = "utoipa path spec for GET /api/v1/flow-runs/{id}")]
fn spec_get_flow_run() {}

#[utoipa::path(
    post,
    path = "/api/v1/flow-runs/{id}/cancel",
    params(("id" = String, Path, description = "Flow Run identifier")),
    responses(
        (status = 200, description = "Cancels an active or waiting Flow Run"),
        (status = 404, description = "Flow Run not found", body = OpenApiProblemDetails),
        (status = 409, description = "Flow Run already terminal", body = OpenApiProblemDetails)
    ),
    tag = "flow-runs"
)]
#[expect(
    dead_code,
    reason = "utoipa path spec for POST /api/v1/flow-runs/{id}/cancel"
)]
fn spec_cancel_flow_run() {}

#[utoipa::path(
    get,
    path = "/api/v1/invocations/{id}",
    params(("id" = String, Path, description = "Invocation identifier")),
    responses(
        (status = 200, description = "Inspects an Invocation record and produced Artifacts"),
        (status = 404, description = "Invocation not found", body = OpenApiProblemDetails)
    ),
    tag = "invocations"
)]
#[expect(
    dead_code,
    reason = "utoipa path spec for GET /api/v1/invocations/{id}"
)]
fn spec_get_invocation() {}

#[utoipa::path(
    get,
    path = "/api/v1/invocations/{id}/logs",
    params(("id" = String, Path, description = "Invocation identifier")),
    responses(
        (status = 200, description = "Streams live SSE or archived redacted Invocation logs"),
        (status = 404, description = "Invocation not found", body = OpenApiProblemDetails)
    ),
    tag = "invocations"
)]
#[expect(
    dead_code,
    reason = "utoipa path spec for GET /api/v1/invocations/{id}/logs"
)]
fn spec_get_invocation_logs() {}

#[utoipa::path(
    get,
    path = "/api/v1/invocations/{id}/diagnostic-bundle",
    params(("id" = String, Path, description = "Invocation identifier")),
    responses(
        (status = 200, description = "Fetches structured Diagnostic Bundle for an abnormal Invocation"),
        (status = 404, description = "Diagnostic Bundle not found", body = OpenApiProblemDetails)
    ),
    tag = "invocations"
)]
#[expect(
    dead_code,
    reason = "utoipa path spec for GET /api/v1/invocations/{id}/diagnostic-bundle"
)]
fn spec_get_diagnostic_bundle() {}

#[utoipa::path(
    get,
    path = "/api/v1/artifacts/{id}",
    params(("id" = String, Path, description = "Artifact identifier")),
    responses(
        (status = 200, description = "Fetches Artifact metadata"),
        (status = 404, description = "Artifact not found", body = OpenApiProblemDetails)
    ),
    tag = "artifacts"
)]
#[expect(dead_code, reason = "utoipa path spec for GET /api/v1/artifacts/{id}")]
fn spec_get_artifact() {}

#[utoipa::path(
    get,
    path = "/api/v1/artifacts/{id}/content",
    params(("id" = String, Path, description = "Artifact identifier")),
    responses(
        (status = 200, description = "Downloads raw Artifact bytes with hardened attachment headers"),
        (status = 404, description = "Artifact not found", body = OpenApiProblemDetails)
    ),
    tag = "artifacts"
)]
#[expect(
    dead_code,
    reason = "utoipa path spec for GET /api/v1/artifacts/{id}/content"
)]
fn spec_get_artifact_content() {}

#[utoipa::path(
    get,
    path = "/api/v1/artifacts/{id}/preview",
    params(("id" = String, Path, description = "Artifact identifier")),
    responses(
        (status = 200, description = "Returns bounded inline text/JSON preview capped at 1 MiB"),
        (status = 404, description = "Artifact not found", body = OpenApiProblemDetails)
    ),
    tag = "artifacts"
)]
#[expect(
    dead_code,
    reason = "utoipa path spec for GET /api/v1/artifacts/{id}/preview"
)]
fn spec_get_artifact_preview() {}

#[utoipa::path(
    get,
    path = "/api/v1/actions",
    responses((status = 200, description = "Cursor-paginated list of host Actions")),
    tag = "actions"
)]
#[expect(dead_code, reason = "utoipa path spec for GET /api/v1/actions")]
fn spec_list_actions() {}

#[utoipa::path(
    get,
    path = "/api/v1/actions/{id}",
    params(("id" = String, Path, description = "Action identifier")),
    responses(
        (status = 200, description = "Fetches a single Action record"),
        (status = 404, description = "Action not found", body = OpenApiProblemDetails)
    ),
    tag = "actions"
)]
#[expect(dead_code, reason = "utoipa path spec for GET /api/v1/actions/{id}")]
fn spec_get_action() {}

#[utoipa::path(
    post,
    path = "/api/v1/actions/{id}/approve",
    params(("id" = String, Path, description = "Action identifier")),
    responses(
        (status = 200, description = "Approves and executes a waiting Action"),
        (status = 409, description = "Action not awaiting approval or already cancelled", body = OpenApiProblemDetails)
    ),
    tag = "actions"
)]
#[expect(
    dead_code,
    reason = "utoipa path spec for POST /api/v1/actions/{id}/approve"
)]
fn spec_approve_action() {}

#[utoipa::path(
    post,
    path = "/api/v1/actions/{id}/reject",
    params(("id" = String, Path, description = "Action identifier")),
    responses(
        (status = 200, description = "Rejects a waiting Action"),
        (status = 409, description = "Action not awaiting approval", body = OpenApiProblemDetails)
    ),
    tag = "actions"
)]
#[expect(
    dead_code,
    reason = "utoipa path spec for POST /api/v1/actions/{id}/reject"
)]
fn spec_reject_action() {}

#[utoipa::path(
    post,
    path = "/api/v1/actions/{id}/resubmit",
    params(("id" = String, Path, description = "Action identifier")),
    responses(
        (status = 200, description = "Resubmits a failed Action"),
        (status = 409, description = "Action cannot be resubmitted", body = OpenApiProblemDetails)
    ),
    tag = "actions"
)]
#[expect(
    dead_code,
    reason = "utoipa path spec for POST /api/v1/actions/{id}/resubmit"
)]
fn spec_resubmit_action() {}

#[utoipa::path(
    get,
    path = "/api/v1/dead-letters",
    responses((status = 200, description = "Cursor-paginated list of dead-letter Trigger Events")),
    tag = "triggers"
)]
#[expect(dead_code, reason = "utoipa path spec for GET /api/v1/dead-letters")]
fn spec_list_dead_letters() {}

#[utoipa::path(
    post,
    path = "/api/v1/dead-letters/{id}/replay",
    params(("id" = String, Path, description = "Dead-letter identifier")),
    responses(
        (status = 202, description = "Replays a dead-letter Trigger Event"),
        (status = 404, description = "Dead-letter entry not found", body = OpenApiProblemDetails)
    ),
    tag = "triggers"
)]
#[expect(
    dead_code,
    reason = "utoipa path spec for POST /api/v1/dead-letters/{id}/replay"
)]
fn spec_replay_dead_letter() {}

#[utoipa::path(
    get,
    path = "/api/v1/observability/live",
    responses((status = 200, description = "Returns latest in-memory host and active Sandbox telemetry snapshot")),
    tag = "observability"
)]
#[expect(
    dead_code,
    reason = "utoipa path spec for GET /api/v1/observability/live"
)]
fn spec_observability_live() {}

#[utoipa::path(
    get,
    path = "/api/v1/observability/timeseries",
    responses((status = 200, description = "Queries 1m or 1h rolled-up metric quantiles")),
    tag = "observability"
)]
#[expect(
    dead_code,
    reason = "utoipa path spec for GET /api/v1/observability/timeseries"
)]
fn spec_observability_timeseries() {}

#[utoipa::path(
    get,
    path = "/api/v1/audit/egress",
    responses((status = 200, description = "Cursor-paginated Credential Proxy egress audit entries")),
    tag = "observability"
)]
#[expect(dead_code, reason = "utoipa path spec for GET /api/v1/audit/egress")]
fn spec_audit_egress() {}

#[utoipa::path(
    get,
    path = "/api/v1/alerts",
    responses((status = 200, description = "Cursor-paginated Runtime alerts")),
    tag = "alerts"
)]
#[expect(dead_code, reason = "utoipa path spec for GET /api/v1/alerts")]
fn spec_list_alerts() {}

#[utoipa::path(
    post,
    path = "/api/v1/alerts/{id}/ack",
    params(("id" = String, Path, description = "Alert identifier")),
    responses(
        (status = 200, description = "Acknowledges a Runtime alert"),
        (status = 404, description = "Alert not found", body = OpenApiProblemDetails)
    ),
    tag = "alerts"
)]
#[expect(
    dead_code,
    reason = "utoipa path spec for POST /api/v1/alerts/{id}/ack"
)]
fn spec_ack_alert() {}

#[utoipa::path(
    get,
    path = "/api/v1/events/stream",
    responses((status = 200, description = "Multiplexed Runtime Server-Sent Events stream with Last-Event-ID replay")),
    tag = "observability"
)]
#[expect(dead_code, reason = "utoipa path spec for GET /api/v1/events/stream")]
fn spec_events_stream() {}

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
        spec_get_session,
        spec_create_session,
        spec_delete_session,
        crate::server::secrets::list_secrets,
        spec_list_bundles,
        spec_publish_bundle,
        spec_activate_bundle,
        spec_list_flows,
        spec_start_flow_run,
        spec_list_agents,
        spec_list_triggers,
        spec_ingest_trigger_event,
        spec_list_flow_runs,
        spec_get_flow_run,
        spec_cancel_flow_run,
        spec_get_invocation,
        spec_get_invocation_logs,
        spec_get_diagnostic_bundle,
        spec_get_artifact,
        spec_get_artifact_content,
        spec_get_artifact_preview,
        spec_list_actions,
        spec_get_action,
        spec_approve_action,
        spec_reject_action,
        spec_resubmit_action,
        spec_list_dead_letters,
        spec_replay_dead_letter,
        spec_observability_live,
        spec_observability_timeseries,
        spec_audit_egress,
        spec_list_alerts,
        spec_ack_alert,
        spec_events_stream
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
        (name = "secrets", description = "Read-only Secret metadata"),
        (name = "bundles", description = "Immutable manifest bundles"),
        (name = "catalog", description = "Active Flows, Micro Agents, and Triggers"),
        (name = "triggers", description = "Trigger ingest and dead-letter replay"),
        (name = "flow-runs", description = "Flow Run lifecycle and cancellation"),
        (name = "invocations", description = "Invocation inspection, logs, and Diagnostic Bundles"),
        (name = "artifacts", description = "Artifact metadata, content, and inline preview"),
        (name = "actions", description = "Host Action approvals and resubmission"),
        (name = "observability", description = "Live telemetry, rollups, egress audit, and SSE stream"),
        (name = "alerts", description = "Runtime alerts and acknowledgements")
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
