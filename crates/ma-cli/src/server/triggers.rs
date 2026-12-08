//! Trigger event ingestion, Generic HTTP Push webhook ingress, and dead-letter queue routes.

use std::collections::BTreeMap;

use axum::body::{Body, to_bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use chrono::Utc;
use ma_core::domain::{DeadLetterRecord, Page};
use ma_core::traits::WebhookRequest;
use ma_flow::triggers::{IngestError, IngestOutcome};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::problem::{ApiResult, ProblemDetails};
use crate::server::AppState;

/// Fixed `detail` for `500` responses on the public webhook listener.
const WEBHOOK_INTERNAL_ERROR_DETAIL: &str = "internal error";

/// Query parameters for cursor-paginated `GET /api/v1/dead-letters`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ListDeadLettersQuery {
    /// Opaque pagination cursor.
    pub cursor: Option<String>,
    /// Maximum number of dead-letter entries per page.
    pub limit: Option<usize>,
}

/// Optional request body for `POST /api/v1/dead-letters/{id}/replay`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReplayDeadLetterRequest {
    /// Optional corrected JSON event payload overriding the stored dead-letter body.
    #[serde(default)]
    pub payload: Option<Value>,
}

/// Builds the `/api/v1/triggers/{name}/events` and `/api/v1/dead-letters*` sub-router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/triggers/{name}/events", post(ingest_local_event))
        .route("/api/v1/dead-letters", get(list_dead_letters))
        .route("/api/v1/dead-letters/{id}/replay", post(replay_dead_letter))
        .with_state(state)
}

/// Handles `POST /webhooks/v1/{trigger}` on the isolated External Webhook Ingress listener.
///
/// Enforces max payload limits, constant-time HMAC/token verification, replay-window checks,
/// transactional deduplication, and dead-letter persistence, returning `202 Accepted` promptly
/// after persistence without blocking on Sandbox execution.
///
/// # Errors
///
/// Returns RFC 9457 [`ProblemDetails`] on `404 Not Found`, `401 Unauthorized`,
/// `413 Payload Too Large`, `400 Bad Request`, or `500 Internal Server Error`.
pub async fn handle_webhook_ingress(
    State(state): State<AppState>,
    Path(trigger_name): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<(StatusCode, Json<IngestOutcome>)> {
    let instance = format!("/webhooks/v1/{trigger_name}");
    let max_bytes = state.trigger_ingestor.max_webhook_payload_bytes();

    let Some((digest, bundle)) = state
        .active_bundle
        .load_active(&state.bundles)
        .await
        .map_err(|err| {
            tracing::error!(%err, trigger = %trigger_name, "webhook ingress failed loading the active bundle");
            ProblemDetails::internal(WEBHOOK_INTERNAL_ERROR_DETAIL).with_instance(&instance)
        })?
    else {
        return Err(ProblemDetails::not_found(format!(
            "webhook trigger '{trigger_name}' not found"
        ))
        .with_instance(&instance)
        .into());
    };

    if !bundle.triggers.iter().any(|t| t.name == trigger_name) {
        return Err(ProblemDetails::not_found(format!(
            "webhook trigger '{trigger_name}' not found"
        ))
        .with_instance(&instance)
        .into());
    }

    let raw_body = to_bytes(body, max_bytes).await.map_err(|_err| {
        ProblemDetails::payload_too_large(format!(
            "webhook payload exceeds maximum allowed size of {max_bytes} bytes"
        ))
        .with_instance(&instance)
    })?;

    let mut header_map = BTreeMap::new();
    for (name, value) in &headers {
        if let Ok(v) = value.to_str() {
            header_map.insert(name.as_str().to_ascii_lowercase(), v.to_owned());
        }
    }

    let req = WebhookRequest {
        headers: header_map,
        body: raw_body,
    };

    let outcome = state
        .trigger_ingestor
        .ingest_http_webhook(&bundle, &digest, &trigger_name, &req, Utc::now())
        .await
        .map_err(|err| map_webhook_ingest_error(&err, &trigger_name, &instance))?;

    Ok((StatusCode::ACCEPTED, Json(outcome)))
}

async fn ingest_local_event(
    State(state): State<AppState>,
    Path(trigger_name): Path<String>,
    Json(payload): Json<Value>,
) -> ApiResult<(StatusCode, Json<IngestOutcome>)> {
    let instance = format!("/api/v1/triggers/{trigger_name}/events");
    let Some(digest) = state
        .bundles
        .active_digest()
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()).with_instance(&instance))?
    else {
        return Err(ProblemDetails::not_found(
            "no active manifest bundle published; run `micro-agents publish` first",
        )
        .with_instance(&instance)
        .into());
    };

    let bundle = state
        .bundles
        .load_bundle(&digest)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()).with_instance(&instance))?;

    let outcome = state
        .trigger_ingestor
        .ingest_local_event(&bundle, &digest, &trigger_name, payload, Utc::now())
        .await
        .map_err(|err| map_ingest_error(&err, &instance))?;

    Ok((StatusCode::ACCEPTED, Json(outcome)))
}

async fn list_dead_letters(
    State(state): State<AppState>,
    Query(query): Query<ListDeadLettersQuery>,
) -> ApiResult<Json<Page<DeadLetterRecord>>> {
    let page = state
        .state
        .list_dead_letters(query.cursor, query.limit.unwrap_or(50))
        .await
        .map_err(|err| {
            if err.is_invalid_input() {
                ProblemDetails::bad_request(err.to_string()).with_instance("/api/v1/dead-letters")
            } else {
                ProblemDetails::internal(err.to_string()).with_instance("/api/v1/dead-letters")
            }
        })?;
    Ok(Json(page))
}

async fn replay_dead_letter(
    State(state): State<AppState>,
    Path(dlq_id): Path<String>,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<IngestOutcome>)> {
    let instance = format!("/api/v1/dead-letters/{dlq_id}/replay");
    let req = if body.is_empty() {
        ReplayDeadLetterRequest::default()
    } else {
        serde_json::from_slice::<ReplayDeadLetterRequest>(&body).map_err(|err| {
            ProblemDetails::bad_request(format!("invalid dead-letter replay JSON: {err}"))
                .with_instance(&instance)
        })?
    };

    let Some(digest) = state
        .bundles
        .active_digest()
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()).with_instance(&instance))?
    else {
        return Err(ProblemDetails::not_found(
            "no active manifest bundle published; run `micro-agents publish` first",
        )
        .with_instance(&instance)
        .into());
    };

    let bundle = state
        .bundles
        .load_bundle(&digest)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()).with_instance(&instance))?;

    let outcome = state
        .trigger_ingestor
        .replay_dead_letter(&bundle, &digest, &dlq_id, req.payload)
        .await
        .map_err(|err| map_ingest_error(&err, &instance))?;

    Ok((StatusCode::ACCEPTED, Json(outcome)))
}

/// Public webhook callers only learn that the runtime failed, never why; the cause is logged.
fn map_webhook_ingest_error(
    err: &IngestError,
    trigger_name: &str,
    instance: &str,
) -> crate::problem::ApiError {
    let is_caller_error = err.is_not_found()
        || err.is_unauthorized()
        || err.is_forbidden()
        || err.is_payload_too_large()
        || err.is_bad_request();
    if is_caller_error {
        return map_ingest_error(err, instance);
    }
    tracing::error!(%err, trigger = %trigger_name, "webhook ingestion failed");
    ProblemDetails::internal(WEBHOOK_INTERNAL_ERROR_DETAIL)
        .with_instance(instance)
        .into()
}

fn map_ingest_error(err: &IngestError, instance: &str) -> crate::problem::ApiError {
    if err.is_not_found() {
        ProblemDetails::not_found(err.to_string())
            .with_instance(instance)
            .into()
    } else if err.is_unauthorized() {
        ProblemDetails::unauthorized(err.to_string())
            .with_instance(instance)
            .into()
    } else if err.is_forbidden() {
        ProblemDetails::forbidden(err.to_string())
            .with_instance(instance)
            .into()
    } else if err.is_payload_too_large() {
        ProblemDetails::payload_too_large(err.to_string())
            .with_instance(instance)
            .into()
    } else if err.is_bad_request() {
        ProblemDetails::bad_request(err.to_string())
            .with_instance(instance)
            .into()
    } else {
        ProblemDetails::internal(err.to_string())
            .with_instance(instance)
            .into()
    }
}
