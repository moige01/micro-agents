//! `/api/v1/status` health and daemon metadata route.

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use ma_core::ids::BundleDigest;
use serde::{Deserialize, Serialize};

use crate::problem::{ApiResult, ProblemDetails};
use crate::server::AppState;

/// Response body for `GET /api/v1/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusResponse {
    /// Overall daemon status (`"ok"`).
    pub status: String,
    /// Active VMM backend identifier.
    pub backend: String,
    /// Configured `<runtime_dir>` path.
    pub runtime_dir: String,
    /// Active immutable manifest bundle digest, if one has been published.
    pub active_bundle_digest: Option<BundleDigest>,
    /// Current `state/runtime.db-wal` file size in bytes.
    pub wal_size_bytes: u64,
    /// Timestamp when the daemon started.
    pub started_at: DateTime<Utc>,
}

/// Builds the status sub-router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/status", get(get_status))
        .with_state(state)
}

async fn get_status(State(state): State<AppState>) -> ApiResult<Json<StatusResponse>> {
    let active_bundle_digest = state
        .bundles
        .active_digest()
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?;
    let wal_size_bytes = state
        .state
        .wal_size_bytes()
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?;

    Ok(Json(StatusResponse {
        status: "ok".to_owned(),
        backend: state.backend.name().to_owned(),
        runtime_dir: state.config.runtime_dir.display().to_string(),
        active_bundle_digest,
        wal_size_bytes,
        started_at: state.started_at,
    }))
}
