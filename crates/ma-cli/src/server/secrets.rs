//! Strictly read-only `/api/v1/secrets` metadata route (zero secret values, no HTTP mutations).

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::problem::{ApiResult, ProblemDetails};
use crate::server::AppState;

/// Non-sensitive metadata entry returned by `GET /api/v1/secrets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SecretMetaItem {
    /// Logical secret name referenced by Credential Profiles.
    pub name: String,
    /// UTC timestamp when the secret was last updated, when known.
    pub updated_at: Option<DateTime<Utc>>,
}

/// Response payload for `GET /api/v1/secrets` (metadata only, never secret values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SecretsListResponse {
    /// Non-sensitive metadata for configured secrets.
    pub items: Vec<SecretMetaItem>,
}

/// Builds the read-only secrets metadata sub-router.
///
/// Write routes (`POST`, `PUT`, `PATCH`, `DELETE`) are intentionally omitted; raw Secret
/// mutations are strictly local CLI/UDS operations (ADR-0009).
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/secrets", get(list_secrets))
        .with_state(state)
}

#[utoipa::path(
    get,
    path = "/api/v1/secrets",
    responses(
        (status = 200, description = "Read-only secret metadata (never values)", body = SecretsListResponse)
    ),
    tag = "secrets"
)]
pub(crate) async fn list_secrets(
    State(state): State<AppState>,
) -> ApiResult<Json<SecretsListResponse>> {
    let entries = state
        .secrets
        .list_metadata()
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?;
    let items = entries
        .into_iter()
        .map(|meta| SecretMetaItem {
            name: meta.name,
            updated_at: meta.updated_at,
        })
        .collect();
    Ok(Json(SecretsListResponse { items }))
}
