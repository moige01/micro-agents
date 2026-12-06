//! Operator API Runtime alert routes (`GET /api/v1/alerts`, `POST /api/v1/alerts/{id}/ack`).

use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use ma_core::domain::{AlertRecord, Page};
use ma_core::ids::AlertId;
use serde::{Deserialize, Serialize};

use crate::problem::{ApiResult, ProblemDetails};
use crate::server::AppState;

const DEFAULT_ALERTS_LIMIT: usize = 50;

/// Query parameters for cursor-paginated `GET /api/v1/alerts`.
#[derive(Debug, Default, Deserialize)]
pub struct ListAlertsQuery {
    /// Opaque pagination cursor from a previous page.
    pub cursor: Option<String>,
    /// Maximum alerts to return (default `50`, clamped to `1..=200`).
    pub limit: Option<usize>,
}

/// Response body returned by `POST /api/v1/alerts/{id}/ack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckAlertResponse {
    /// Acknowledged Alert identifier.
    pub id: AlertId,
    /// Confirmation boolean (`true`).
    pub acknowledged: bool,
}

/// Builds the `/api/v1/alerts` sub-router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/alerts", get(list_alerts))
        .route("/api/v1/alerts/{id}/ack", post(ack_alert))
        .with_state(state)
}

async fn list_alerts(
    State(state): State<AppState>,
    Query(query): Query<ListAlertsQuery>,
) -> ApiResult<Json<Page<AlertRecord>>> {
    let page = state
        .observability
        .list_alerts(query.cursor, query.limit.unwrap_or(DEFAULT_ALERTS_LIMIT))
        .await
        .map_err(|err| {
            if err.is_invalid_input() {
                ProblemDetails::bad_request(err.to_string()).with_instance("/api/v1/alerts")
            } else {
                ProblemDetails::internal(err.to_string()).with_instance("/api/v1/alerts")
            }
        })?;
    Ok(Json(page))
}

async fn ack_alert(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
) -> ApiResult<Json<AckAlertResponse>> {
    let instance = format!("/api/v1/alerts/{raw_id}/ack");
    let id: AlertId = raw_id.parse().map_err(|err| {
        ProblemDetails::bad_request(format!("invalid alert id '{raw_id}': {err}"))
            .with_instance(&instance)
    })?;

    state.observability.ack_alert(&id).await.map_err(|err| {
        if err.is_not_found() {
            ProblemDetails::not_found(err.to_string()).with_instance(&instance)
        } else {
            ProblemDetails::internal(err.to_string()).with_instance(&instance)
        }
    })?;

    Ok(Json(AckAlertResponse {
        id,
        acknowledged: true,
    }))
}
