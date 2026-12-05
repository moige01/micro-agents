//! Host-only Action inspection and explicit-ID approval/rejection/resubmit routes (`/api/v1/actions`).

use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use ma_connectors::ActionError;
use ma_core::domain::{ActionListFilter, ActionRecord, ActionStatus, Page};
use ma_core::ids::{ActionId, FlowRunId};
use serde::{Deserialize, Serialize};

use crate::problem::{ApiError, ApiResult, ProblemDetails};
use crate::server::AppState;

/// Query parameters for cursor-paginated `GET /api/v1/actions`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ListActionsQuery {
    /// Optional Action status filter (`waiting_approval`, `succeeded`, `rejected`, `timed_out`, `cancelled`, ...).
    pub status: Option<ActionStatus>,
    /// Optional owning Flow Run identifier (`run_...`).
    pub flow_run_id: Option<String>,
    /// Opaque pagination cursor.
    pub cursor: Option<String>,
    /// Maximum number of Actions per page.
    pub limit: Option<usize>,
}

/// Optional request body for `POST /api/v1/actions/{id}/reject`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RejectActionRequest {
    /// Optional human-readable rejection reason recorded in the Action audit state.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Builds the `/api/v1/actions*` sub-router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/actions", get(list_actions))
        .route("/api/v1/actions/{id}", get(get_action))
        .route("/api/v1/actions/{id}/approve", post(approve_action))
        .route("/api/v1/actions/{id}/reject", post(reject_action))
        .route("/api/v1/actions/{id}/resubmit", post(resubmit_action))
        .with_state(state)
}

async fn list_actions(
    State(state): State<AppState>,
    Query(query): Query<ListActionsQuery>,
) -> ApiResult<Json<Page<ActionRecord>>> {
    let instance = "/api/v1/actions";
    let flow_run_id = query
        .flow_run_id
        .as_deref()
        .map(|raw| {
            raw.parse::<FlowRunId>().map_err(|err| {
                ApiError::from(
                    ProblemDetails::bad_request(format!("invalid flow_run_id '{raw}': {err}"))
                        .with_instance(instance),
                )
            })
        })
        .transpose()?;

    let page = state
        .state
        .list_actions(ActionListFilter {
            status: query.status,
            flow_run_id,
            cursor: query.cursor,
            limit: query.limit.unwrap_or(50),
        })
        .await
        .map_err(|err| {
            if err.is_invalid_input() {
                ProblemDetails::bad_request(err.to_string()).with_instance(instance)
            } else {
                ProblemDetails::internal(err.to_string()).with_instance(instance)
            }
        })?;
    Ok(Json(page))
}

async fn get_action(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
) -> ApiResult<Json<ActionRecord>> {
    let instance = format!("/api/v1/actions/{raw_id}");
    let id: ActionId = raw_id.parse().map_err(|err| {
        ProblemDetails::bad_request(format!("invalid action id '{raw_id}': {err}"))
            .with_instance(&instance)
    })?;

    let Some(action) = state
        .state
        .get_action(&id)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()).with_instance(&instance))?
    else {
        return Err(
            ProblemDetails::not_found(format!("action '{id}' not found"))
                .with_instance(&instance)
                .into(),
        );
    };

    Ok(Json(action))
}

async fn approve_action(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
) -> ApiResult<Json<ActionRecord>> {
    let instance = format!("/api/v1/actions/{raw_id}/approve");
    let id: ActionId = raw_id.parse().map_err(|err| {
        ProblemDetails::bad_request(format!("invalid action id '{raw_id}': {err}"))
            .with_instance(&instance)
    })?;

    let cred_profile = resolve_action_credential_profile(&state, &id, &instance).await?;

    let updated = state
        .action_executor
        .approve_action(&id, cred_profile.as_deref())
        .await
        .map_err(|err| map_action_error(&err, &instance))?;

    publish_action_updated(&state, &updated);
    Ok(Json(updated))
}

async fn reject_action(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<ActionRecord>> {
    let instance = format!("/api/v1/actions/{raw_id}/reject");
    let id: ActionId = raw_id.parse().map_err(|err| {
        ProblemDetails::bad_request(format!("invalid action id '{raw_id}': {err}"))
            .with_instance(&instance)
    })?;

    let req = if body.is_empty() {
        RejectActionRequest::default()
    } else {
        serde_json::from_slice::<RejectActionRequest>(&body).map_err(|err| {
            ProblemDetails::bad_request(format!("invalid reject request JSON: {err}"))
                .with_instance(&instance)
        })?
    };

    let updated = state
        .action_executor
        .reject_action(&id, req.reason)
        .await
        .map_err(|err| map_action_error(&err, &instance))?;

    publish_action_updated(&state, &updated);
    Ok(Json(updated))
}

async fn resubmit_action(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
) -> ApiResult<Json<ActionRecord>> {
    let instance = format!("/api/v1/actions/{raw_id}/resubmit");
    let id: ActionId = raw_id.parse().map_err(|err| {
        ProblemDetails::bad_request(format!("invalid action id '{raw_id}': {err}"))
            .with_instance(&instance)
    })?;

    let updated = state
        .action_executor
        .resubmit_action(&id)
        .await
        .map_err(|err| map_action_error(&err, &instance))?;

    publish_action_updated(&state, &updated);
    Ok(Json(updated))
}

fn publish_action_updated(state: &AppState, action: &ActionRecord) {
    let payload = serde_json::to_value(action).unwrap_or_else(|_| {
        serde_json::json!({
            "id": action.id.as_str(),
            "flow_run_id": action.flow_run_id.as_str(),
            "status": action.status,
        })
    });
    let _ = state.observability.publish_event("action.updated", payload);
}

async fn resolve_action_credential_profile(
    state: &AppState,
    action_id: &ActionId,
    instance: &str,
) -> ApiResult<Option<String>> {
    let Some(action) = state
        .state
        .get_action(action_id)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()).with_instance(instance))?
    else {
        return Err(
            ProblemDetails::not_found(format!("action '{action_id}' not found"))
                .with_instance(instance)
                .into(),
        );
    };

    let Some(run) = state
        .state
        .get_flow_run(&action.flow_run_id)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()).with_instance(instance))?
    else {
        return Ok(None);
    };

    let Ok(bundle) = state.bundles.load_bundle(&run.bundle_digest).await else {
        return Ok(None);
    };
    let Some(flow) = bundle.find_flow(&run.flow_name) else {
        return Ok(None);
    };
    let Some(step) = flow.steps.iter().find(|s| s.id == action.step_id) else {
        return Ok(None);
    };

    Ok(step
        .credential_by_connector
        .get(&action.connector)
        .cloned()
        .or_else(|| step.credential.clone()))
}

fn map_action_error(err: &ActionError, instance: &str) -> ApiError {
    if err.is_not_found() {
        ProblemDetails::not_found(err.to_string())
            .with_instance(instance)
            .into()
    } else if err.is_conflict() {
        ProblemDetails::conflict(err.to_string())
            .with_instance(instance)
            .into()
    } else if err.is_invalid_input() {
        ProblemDetails::bad_request(err.to_string())
            .with_instance(instance)
            .into()
    } else if err.is_policy() {
        ProblemDetails::forbidden(err.to_string())
            .with_instance(instance)
            .into()
    } else {
        ProblemDetails::internal(err.to_string())
            .with_instance(instance)
            .into()
    }
}
