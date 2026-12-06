//! `/api/v1/bundles` listing, publishing, and atomic activation routes.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use ma_core::ids::BundleDigest;
use ma_core::manifest::ManifestBundle;
use ma_core::validate::ValidationMode;
use serde::{Deserialize, Serialize};

use crate::problem::{ApiResult, ProblemDetails};
use crate::server::AppState;

/// Response payload for `GET /api/v1/bundles`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundlesListResponse {
    /// Currently active bundle digest, if any.
    pub active_digest: Option<BundleDigest>,
    /// All published immutable bundle digests.
    pub bundles: Vec<BundleDigest>,
}

/// Request payload for `POST /api/v1/bundles`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishBundleRequest {
    /// Manifest bundle to validate and publish.
    pub bundle: ManifestBundle,
    /// When `true`, relaxes `@sha256` OCI digest pinning (dev mode).
    #[serde(default)]
    pub dev: bool,
}

/// Response payload for `POST /api/v1/bundles` and `POST /api/v1/bundles/{digest}/activate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleActivationResponse {
    /// Published or activated immutable bundle digest.
    pub digest: BundleDigest,
}

/// Builds the manifest bundles sub-router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/bundles", get(list_bundles).post(publish_bundle))
        .route("/api/v1/bundles/{digest}/activate", post(activate_bundle))
        .with_state(state)
}

async fn list_bundles(State(state): State<AppState>) -> ApiResult<Json<BundlesListResponse>> {
    let active_digest = state
        .bundles
        .active_digest()
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?;
    let bundles = state
        .bundles
        .list_bundles()
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?;
    Ok(Json(BundlesListResponse {
        active_digest,
        bundles,
    }))
}

async fn publish_bundle(
    State(state): State<AppState>,
    Json(req): Json<PublishBundleRequest>,
) -> ApiResult<(StatusCode, Json<BundleActivationResponse>)> {
    let mode = if req.dev {
        ValidationMode::Dev
    } else {
        ValidationMode::Strict
    };
    let digest = state
        .bundles
        .publish(&req.bundle, mode, None)
        .await
        .map_err(|err| {
            if let Some(val_err) = err.validation_error() {
                ProblemDetails::unprocessable(
                    "manifest bundle validation failed",
                    val_err.report().issues.clone(),
                )
            } else {
                ProblemDetails::internal(err.to_string())
            }
        })?;
    Ok((
        StatusCode::CREATED,
        Json(BundleActivationResponse { digest }),
    ))
}

async fn activate_bundle(
    State(state): State<AppState>,
    Path(raw_digest): Path<String>,
) -> ApiResult<Json<BundleActivationResponse>> {
    let digest: BundleDigest = raw_digest
        .parse()
        .map_err(|err| ProblemDetails::bad_request(format!("invalid bundle digest: {err}")))?;
    state.bundles.activate(&digest).await.map_err(|err| {
        if err.is_not_found() {
            ProblemDetails::not_found(err.to_string())
        } else {
            ProblemDetails::internal(err.to_string())
        }
    })?;
    Ok(Json(BundleActivationResponse { digest }))
}
