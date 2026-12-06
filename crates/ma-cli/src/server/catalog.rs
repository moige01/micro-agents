//! `/api/v1/flows`, `/api/v1/agents`, and `/api/v1/triggers` catalog routes for the active manifest bundle.

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use ma_core::ids::BundleDigest;
use ma_core::manifest::{AgentManifest, FlowManifest, TriggerManifest};
use serde::{Deserialize, Serialize};

use crate::problem::{ApiResult, ProblemDetails};
use crate::server::AppState;

/// Response payload for `GET /api/v1/flows`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowsListResponse {
    /// Active bundle digest supplying these flows.
    pub bundle_digest: Option<BundleDigest>,
    /// Flows declared in the active bundle.
    pub items: Vec<FlowManifest>,
}

/// Response payload for `GET /api/v1/agents`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentsListResponse {
    /// Active bundle digest supplying these Micro Agents.
    pub bundle_digest: Option<BundleDigest>,
    /// Micro Agents declared in the active bundle.
    pub items: Vec<AgentManifest>,
}

/// Response payload for `GET /api/v1/triggers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriggersListResponse {
    /// Active bundle digest supplying these Triggers.
    pub bundle_digest: Option<BundleDigest>,
    /// Triggers declared in the active bundle.
    pub items: Vec<TriggerManifest>,
}

/// Builds the flows, agents, and triggers catalog sub-router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/flows", get(list_flows))
        .route("/api/v1/agents", get(list_agents))
        .route("/api/v1/triggers", get(list_triggers))
        .with_state(state)
}

async fn list_flows(State(state): State<AppState>) -> ApiResult<Json<FlowsListResponse>> {
    let Some(digest) = state
        .bundles
        .active_digest()
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?
    else {
        return Ok(Json(FlowsListResponse {
            bundle_digest: None,
            items: Vec::new(),
        }));
    };
    let bundle = state
        .bundles
        .load_bundle(&digest)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?;
    Ok(Json(FlowsListResponse {
        bundle_digest: Some(digest),
        items: bundle.flows,
    }))
}

async fn list_agents(State(state): State<AppState>) -> ApiResult<Json<AgentsListResponse>> {
    let Some(digest) = state
        .bundles
        .active_digest()
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?
    else {
        return Ok(Json(AgentsListResponse {
            bundle_digest: None,
            items: Vec::new(),
        }));
    };
    let bundle = state
        .bundles
        .load_bundle(&digest)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?;
    Ok(Json(AgentsListResponse {
        bundle_digest: Some(digest),
        items: bundle.agents,
    }))
}

async fn list_triggers(State(state): State<AppState>) -> ApiResult<Json<TriggersListResponse>> {
    let Some(digest) = state
        .bundles
        .active_digest()
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?
    else {
        return Ok(Json(TriggersListResponse {
            bundle_digest: None,
            items: Vec::new(),
        }));
    };
    let bundle = state
        .bundles
        .load_bundle(&digest)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?;
    Ok(Json(TriggersListResponse {
        bundle_digest: Some(digest),
        items: bundle.triggers,
    }))
}
