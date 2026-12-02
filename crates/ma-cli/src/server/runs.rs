//! Flow Run execution, inspection, Invocation lookup, and Artifact retrieval routes.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ma_core::domain::{ArtifactRecord, FlowRunRecord, InvocationRecord, ListFilter, Page};
use ma_core::ids::{ArtifactId, FlowRunId, InvocationId};
use ma_core::traits::ObjectStore;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::problem::{ApiResult, ProblemDetails};
use crate::server::AppState;

/// Request payload for `POST /api/v1/flows/{name}/runs`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartFlowRunRequest {
    /// Structured JSON input passed to the Flow's initial step.
    #[serde(default)]
    pub input: Value,
}

/// Detailed response for `POST /api/v1/flows/{name}/runs` and `GET /api/v1/flow-runs/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowRunDetailResponse {
    /// Flow Run state record pinned to its immutable bundle digest.
    pub flow_run: FlowRunRecord,
    /// Invocations belonging to this Flow Run.
    pub invocations: Vec<InvocationRecord>,
    /// Artifacts produced by this Flow Run.
    pub artifacts: Vec<ArtifactRecord>,
}

/// Query parameters for cursor-paginated `GET /api/v1/flow-runs`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ListRunsQuery {
    /// Optional Flow name filter.
    pub flow: Option<String>,
    /// Opaque pagination cursor.
    pub cursor: Option<String>,
    /// Page size limit.
    pub limit: Option<usize>,
}

/// Builds the flow-runs, invocations, and artifacts sub-router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/flows/{name}/runs", post(start_flow_run))
        .route("/api/v1/flow-runs", get(list_flow_runs))
        .route("/api/v1/flow-runs/{id}", get(get_flow_run))
        .route("/api/v1/flow-runs/{id}/cancel", post(cancel_flow_run))
        .route("/api/v1/invocations/{id}", get(get_invocation))
        .route("/api/v1/artifacts/{id}", get(get_artifact))
        .route("/api/v1/artifacts/{id}/content", get(get_artifact_content))
        .with_state(state)
}

async fn start_flow_run(
    State(state): State<AppState>,
    Path(flow_name): Path<String>,
    Json(req): Json<StartFlowRunRequest>,
) -> ApiResult<(StatusCode, Json<FlowRunDetailResponse>)> {
    let Some(digest) = state
        .bundles
        .active_digest()
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?
    else {
        return Err(ProblemDetails::not_found(
            "no active manifest bundle published; run `micro-agents publish` first",
        )
        .with_instance(format!("/api/v1/flows/{flow_name}/runs"))
        .into());
    };

    let bundle = state
        .bundles
        .load_bundle(&digest)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?;

    let input = if req.input.is_null() {
        serde_json::json!({})
    } else {
        req.input
    };

    let result = state
        .flow_runner
        .execute_flow(&bundle, digest, &flow_name, input, None)
        .await
        .map_err(|err| {
            let instance = format!("/api/v1/flows/{flow_name}/runs");
            if err.is_not_found() {
                ProblemDetails::not_found(err.to_string()).with_instance(instance)
            } else if err.is_invalid_input() {
                ProblemDetails::unprocessable(err.to_string(), Vec::new()).with_instance(instance)
            } else {
                ProblemDetails::internal(err.to_string()).with_instance(instance)
            }
        })?;

    Ok((
        StatusCode::CREATED,
        Json(FlowRunDetailResponse {
            flow_run: result.flow_run,
            invocations: result.invocations,
            artifacts: result.artifacts,
        }),
    ))
}

async fn list_flow_runs(
    State(state): State<AppState>,
    Query(query): Query<ListRunsQuery>,
) -> ApiResult<Json<Page<FlowRunRecord>>> {
    let page = state
        .state
        .list_flow_runs(ListFilter {
            flow_name: query.flow,
            status: None,
            cursor: query.cursor,
            limit: query.limit.unwrap_or(50),
        })
        .await
        .map_err(|err| {
            if err.is_invalid_input() {
                ProblemDetails::bad_request(err.to_string())
            } else {
                ProblemDetails::internal(err.to_string())
            }
        })?;
    Ok(Json(page))
}

async fn get_flow_run(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
) -> ApiResult<Json<FlowRunDetailResponse>> {
    let id: FlowRunId = raw_id.parse().map_err(|err| {
        ProblemDetails::bad_request(format!("invalid flow run id '{raw_id}': {err}"))
            .with_instance(format!("/api/v1/flow-runs/{raw_id}"))
    })?;

    let Some(flow_run) = state
        .state
        .get_flow_run(&id)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?
    else {
        return Err(
            ProblemDetails::not_found(format!("flow run '{id}' not found"))
                .with_instance(format!("/api/v1/flow-runs/{id}"))
                .into(),
        );
    };

    let invocations = state
        .state
        .list_invocations_for_run(&id)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?;
    let artifacts = state
        .state
        .list_artifacts_for_run(&id)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?;

    Ok(Json(FlowRunDetailResponse {
        flow_run,
        invocations,
        artifacts,
    }))
}

async fn cancel_flow_run(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
) -> ApiResult<Json<FlowRunRecord>> {
    let instance = format!("/api/v1/flow-runs/{raw_id}/cancel");
    let id: FlowRunId = raw_id.parse().map_err(|err| {
        ProblemDetails::bad_request(format!("invalid flow run id '{raw_id}': {err}"))
            .with_instance(&instance)
    })?;

    let updated = state
        .flow_runner
        .cancel_flow_run(&id)
        .await
        .map_err(|err| {
            if err.is_not_found() {
                ProblemDetails::not_found(err.to_string()).with_instance(&instance)
            } else if err.is_conflict() {
                ProblemDetails::conflict(err.to_string()).with_instance(&instance)
            } else {
                ProblemDetails::internal(err.to_string()).with_instance(&instance)
            }
        })?;

    Ok(Json(updated))
}

async fn get_invocation(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
) -> ApiResult<Json<InvocationRecord>> {
    let id: InvocationId = raw_id.parse().map_err(|err| {
        ProblemDetails::bad_request(format!("invalid invocation id '{raw_id}': {err}"))
            .with_instance(format!("/api/v1/invocations/{raw_id}"))
    })?;
    let Some(inv) = state
        .state
        .get_invocation(&id)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?
    else {
        return Err(
            ProblemDetails::not_found(format!("invocation '{id}' not found"))
                .with_instance(format!("/api/v1/invocations/{id}"))
                .into(),
        );
    };
    Ok(Json(inv))
}

async fn get_artifact(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
) -> ApiResult<Json<ArtifactRecord>> {
    let id: ArtifactId = raw_id.parse().map_err(|err| {
        ProblemDetails::bad_request(format!("invalid artifact id '{raw_id}': {err}"))
            .with_instance(format!("/api/v1/artifacts/{raw_id}"))
    })?;
    let Some(art) = state
        .state
        .get_artifact(&id)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?
    else {
        return Err(
            ProblemDetails::not_found(format!("artifact '{id}' not found"))
                .with_instance(format!("/api/v1/artifacts/{id}"))
                .into(),
        );
    };
    Ok(Json(art))
}

async fn get_artifact_content(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
) -> ApiResult<Response> {
    let id: ArtifactId = raw_id.parse().map_err(|err| {
        ProblemDetails::bad_request(format!("invalid artifact id '{raw_id}': {err}"))
            .with_instance(format!("/api/v1/artifacts/{raw_id}/content"))
    })?;
    let Some(art) = state
        .state
        .get_artifact(&id)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?
    else {
        return Err(
            ProblemDetails::not_found(format!("artifact '{id}' not found"))
                .with_instance(format!("/api/v1/artifacts/{id}/content"))
                .into(),
        );
    };
    let bytes = state
        .objects
        .get(&art.object_key)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?;

    let mut resp = (StatusCode::OK, bytes).into_response();
    if let Ok(ct) = HeaderValue::from_str(&art.content_type) {
        resp.headers_mut().insert(header::CONTENT_TYPE, ct);
    }
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment"),
    );
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(resp)
}
