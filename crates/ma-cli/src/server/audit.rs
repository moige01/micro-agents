//! Read-only `/api/v1/audit/egress` Operator API route querying weekly SQLite egress audit shards.

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use ma_core::ids::{FlowRunId, InvocationId};
use ma_core::traits::{AuditEntry, AuditFilter, AuditStore};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::problem::{ApiResult, ProblemDetails};
use crate::server::AppState;

const DEFAULT_AUDIT_LIMIT: usize = 50;

/// Query parameters accepted by `GET /api/v1/audit/egress`.
#[derive(Debug, Default, Deserialize)]
pub struct EgressAuditQuery {
    /// Optional Flow Run identifier filter (`run_...`).
    pub flow_run_id: Option<String>,
    /// Optional Invocation identifier filter (`inv_...`).
    pub invocation_id: Option<String>,
    /// Optional policy decision filter (`allow` or `deny`).
    pub decision: Option<String>,
    /// Opaque pagination cursor returned by a previous page.
    pub cursor: Option<String>,
    /// Maximum number of entries to return (default `50`, clamped to `1..=200`).
    pub limit: Option<usize>,
}

/// Single secret-redacted egress audit record returned by `GET /api/v1/audit/egress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EgressAuditItem {
    /// Event timestamp in UTC.
    pub timestamp: DateTime<Utc>,
    /// Owning Flow Run identifier.
    pub flow_run_id: String,
    /// Owning Invocation identifier.
    pub invocation_id: String,
    /// Target hostname.
    pub host: String,
    /// Target port.
    pub port: u16,
    /// HTTP method when inspected via selective MITM or `CONNECT`.
    pub method: Option<String>,
    /// Decision (`allow` or `deny`).
    pub decision: String,
    /// Optional policy or denial reason.
    pub reason: Option<String>,
    /// Bytes sent to upstream.
    pub bytes_sent: u64,
    /// Bytes received from upstream.
    pub bytes_received: u64,
}

impl From<AuditEntry> for EgressAuditItem {
    fn from(entry: AuditEntry) -> Self {
        Self {
            timestamp: entry.timestamp,
            flow_run_id: entry.flow_run_id.as_str().to_owned(),
            invocation_id: entry.invocation_id.as_str().to_owned(),
            host: entry.host,
            port: entry.port,
            method: entry.method,
            decision: entry.decision,
            reason: entry.reason,
            bytes_sent: entry.bytes_sent,
            bytes_received: entry.bytes_received,
        }
    }
}

/// Cursor-paginated response payload returned by `GET /api/v1/audit/egress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EgressAuditListResponse {
    /// Redacted egress audit entries ordered newest-first.
    pub items: Vec<EgressAuditItem>,
    /// Opaque cursor for fetching the next page, if additional entries exist.
    pub next_cursor: Option<String>,
}

/// Builds the `/api/v1/audit/egress` sub-router wired to [`AppState`].
pub fn router(state: AppState) -> Router {
    router_with_store(state.audit)
}

/// Builds a standalone `/api/v1/audit/egress` sub-router backed directly by `store`.
pub fn router_with_store(store: Arc<dyn AuditStore>) -> Router {
    Router::new()
        .route("/api/v1/audit/egress", get(list_egress_audit))
        .with_state(store)
}

#[utoipa::path(
    get,
    path = "/api/v1/audit/egress",
    responses(
        (status = 200, description = "Paginated secret-redacted egress audit entries", body = EgressAuditListResponse)
    ),
    tag = "audit"
)]
pub(crate) async fn list_egress_audit(
    State(store): State<Arc<dyn AuditStore>>,
    Query(query): Query<EgressAuditQuery>,
) -> ApiResult<Json<EgressAuditListResponse>> {
    let flow_run_id = query
        .flow_run_id
        .as_deref()
        .map(str::parse::<FlowRunId>)
        .transpose()
        .map_err(|err| ProblemDetails::bad_request(format!("invalid flow_run_id: {err}")))?;

    let invocation_id = query
        .invocation_id
        .as_deref()
        .map(str::parse::<InvocationId>)
        .transpose()
        .map_err(|err| ProblemDetails::bad_request(format!("invalid invocation_id: {err}")))?;

    let decision = match query.decision {
        None => None,
        Some(raw) if raw == "allow" || raw == "deny" => Some(raw),
        Some(other) => {
            return Err(ProblemDetails::bad_request(format!(
                "invalid decision filter '{other}'; expected 'allow' or 'deny'"
            ))
            .into());
        }
    };

    let filter = AuditFilter {
        flow_run_id,
        invocation_id,
        decision,
        cursor: query.cursor,
        limit: query.limit.unwrap_or(DEFAULT_AUDIT_LIMIT),
    };

    let page = store.query(filter).await.map_err(|err| {
        if err.is_invalid_input() {
            ProblemDetails::bad_request(err.to_string())
        } else {
            ProblemDetails::internal(err.to_string())
        }
    })?;

    let items = page.items.into_iter().map(EgressAuditItem::from).collect();
    Ok(Json(EgressAuditListResponse {
        items,
        next_cursor: page.next_cursor,
    }))
}
