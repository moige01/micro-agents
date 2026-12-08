//! Flow Run execution, inspection, Invocation lookup, and Artifact retrieval routes.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ma_consult::router::{CallTreeNode, build_call_tree};
use ma_core::domain::{
    ArtifactRecord, DiagnosticBundle, FlowRunRecord, InvocationRecord, ListFilter, Page,
};
use ma_core::ids::{ArtifactId, FlowRunId, InvocationId};
use ma_core::manifest::{FlowManifest, WorkspaceSource};
use ma_core::traits::ObjectStore;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::problem::{ApiResult, ProblemDetails};
use crate::server::AppState;

/// Maximum Artifact size eligible for safe inline browser preview (`1 MiB`, ADR-0009).
pub const MAX_ARTIFACT_PREVIEW_BYTES: usize = 1024 * 1024;

/// Largest Artifact served by `GET /api/v1/artifacts/{id}/content` (`64 MiB`).
///
/// Downloads are buffered in memory, and harvest already caps a single Artifact at `50 MiB`, so
/// anything larger is refused rather than loaded.
pub const MAX_ARTIFACT_DOWNLOAD_BYTES: u64 = 64 * 1024 * 1024;

/// Strict Content-Security-Policy applied to all Artifact download and preview responses.
pub const ARTIFACT_CSP: &str = "default-src 'self'; script-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'";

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
    /// Reconstructed parent-to-child Consultation call tree for this Flow Run.
    #[serde(default)]
    pub call_tree: Vec<CallTreeNode>,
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

/// Query parameters for `GET /api/v1/artifacts/{id}/content`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ArtifactContentQuery {
    /// When set (`1`, `true`, `yes`), enforces the `1 MiB` safe plain-text/JSON/Markdown inline
    /// preview cap instead of attachment download.
    pub preview: Option<String>,
}

impl ArtifactContentQuery {
    fn is_preview(&self) -> bool {
        self.preview.as_deref().is_some_and(|v| {
            let trimmed = v.trim();
            trimmed == "1"
                || trimmed.eq_ignore_ascii_case("true")
                || trimmed.eq_ignore_ascii_case("yes")
        })
    }
}

/// Builds the flow-runs, invocations, and artifacts sub-router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/flows/{name}/runs", post(start_flow_run))
        .route("/api/v1/flow-runs", get(list_flow_runs))
        .route("/api/v1/flow-runs/{id}", get(get_flow_run))
        .route("/api/v1/flow-runs/{id}/cancel", post(cancel_flow_run))
        .route("/api/v1/invocations/{id}", get(get_invocation))
        .route(
            "/api/v1/invocations/{id}/diagnostic-bundle",
            get(get_invocation_diagnostic_bundle),
        )
        .route("/api/v1/artifacts/{id}", get(get_artifact))
        .route("/api/v1/artifacts/{id}/content", get(get_artifact_content))
        .route("/api/v1/artifacts/{id}/preview", get(get_artifact_preview))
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

    tracing::debug!(
        flow = %flow_name,
        bundle_digest = %digest,
        available_flows = bundle.flows.len(),
        "received operator request to start flow run"
    );

    let input = if req.input.is_null() {
        serde_json::json!({})
    } else {
        req.input
    };

    let instance = format!("/api/v1/flows/{flow_name}/runs");
    if !state.allow_local_path_workspaces
        && bundle
            .find_flow(&flow_name)
            .is_some_and(declares_local_path_workspace)
    {
        return Err(ProblemDetails::forbidden(format!(
            "flow '{flow_name}' uses a local_path workspace, which is only permitted in `micro-agents dev`"
        ))
        .with_instance(instance)
        .into());
    }

    // The Flow Run runs in its own task so that a client disconnect, which drops this handler
    // future, cannot abandon a half-executed run. The runner stages and removes any
    // `local_path` Workspace snapshots itself.
    let bundle_digest_for_log = digest.clone();
    let available_flows = bundle.flows.len();
    let runner = state.flow_runner.clone();
    let run_flow_name = flow_name.clone();
    let flow_result = tokio::spawn(async move {
        runner
            .execute_flow(&bundle, digest, &run_flow_name, input, None)
            .await
    })
    .await
    .map_err(|err| {
        tracing::error!(flow = %flow_name, %err, "flow run task failed");
        ProblemDetails::internal("flow run task failed").with_instance(&instance)
    })?;

    let result = flow_result.map_err(|err| {
        if err.is_not_found() {
            tracing::warn!(
                flow = %flow_name,
                bundle_digest = %bundle_digest_for_log,
                available_flows,
                "flow not found in active manifest bundle"
            );
            ProblemDetails::not_found(err.to_string()).with_instance(instance)
        } else if err.is_invalid_input() {
            tracing::warn!(flow = %flow_name, %err, "flow run input rejected");
            ProblemDetails::unprocessable(err.to_string(), Vec::new()).with_instance(instance)
        } else {
            tracing::error!(flow = %flow_name, %err, "flow run execution failed");
            ProblemDetails::internal(err.to_string()).with_instance(instance)
        }
    })?;

    let call_tree = build_call_tree(&result.invocations);
    Ok((
        StatusCode::CREATED,
        Json(FlowRunDetailResponse {
            flow_run: result.flow_run,
            invocations: result.invocations,
            call_tree,
            artifacts: result.artifacts,
        }),
    ))
}

fn declares_local_path_workspace(flow: &FlowManifest) -> bool {
    flow.steps.iter().any(|step| {
        step.workspace
            .as_ref()
            .is_some_and(|ws| ws.source == WorkspaceSource::LocalPath)
    })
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

    let call_tree = build_call_tree(&invocations);
    Ok(Json(FlowRunDetailResponse {
        flow_run,
        invocations,
        call_tree,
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

    let payload = serde_json::to_value(&updated).unwrap_or_else(|_| {
        serde_json::json!({
            "id": updated.id.as_str(),
            "status": updated.status,
        })
    });
    let _ = state
        .observability
        .publish_event("flow_run.updated", payload);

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

async fn get_invocation_diagnostic_bundle(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
) -> ApiResult<Json<DiagnosticBundle>> {
    let instance = format!("/api/v1/invocations/{raw_id}/diagnostic-bundle");
    let id: InvocationId = raw_id.parse().map_err(|err| {
        ProblemDetails::bad_request(format!("invalid invocation id '{raw_id}': {err}"))
            .with_instance(&instance)
    })?;
    let Some(inv) = state
        .state
        .get_invocation(&id)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()).with_instance(&instance))?
    else {
        return Err(
            ProblemDetails::not_found(format!("invocation '{id}' not found"))
                .with_instance(&instance)
                .into(),
        );
    };
    let Some(bundle_key) = inv.diagnostic_bundle_key else {
        return Err(ProblemDetails::not_found(format!(
            "invocation '{id}' has no diagnostic bundle"
        ))
        .with_instance(&instance)
        .into());
    };
    let bytes = state.objects.get(&bundle_key).await.map_err(|err| {
        if err.is_not_found() {
            ProblemDetails::not_found(format!("diagnostic bundle for '{id}' not found"))
                .with_instance(&instance)
        } else {
            ProblemDetails::internal(err.to_string()).with_instance(&instance)
        }
    })?;
    let bundle: DiagnosticBundle = serde_json::from_slice(&bytes).map_err(|err| {
        ProblemDetails::internal(format!("failed decoding diagnostic bundle JSON: {err}"))
            .with_instance(&instance)
    })?;
    Ok(Json(bundle))
}

async fn get_artifact_content(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
    Query(query): Query<ArtifactContentQuery>,
) -> ApiResult<Response> {
    serve_artifact_bytes(
        &state,
        &raw_id,
        query.is_preview(),
        &format!("/api/v1/artifacts/{raw_id}/content"),
    )
    .await
}

async fn get_artifact_preview(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
) -> ApiResult<Response> {
    serve_artifact_bytes(
        &state,
        &raw_id,
        true,
        &format!("/api/v1/artifacts/{raw_id}/preview"),
    )
    .await
}

async fn serve_artifact_bytes(
    state: &AppState,
    raw_id: &str,
    preview: bool,
    instance: &str,
) -> ApiResult<Response> {
    let id: ArtifactId = raw_id.parse().map_err(|err| {
        ProblemDetails::bad_request(format!("invalid artifact id '{raw_id}': {err}"))
            .with_instance(instance)
    })?;
    let Some(art) = state
        .state
        .get_artifact(&id)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()).with_instance(instance))?
    else {
        return Err(
            ProblemDetails::not_found(format!("artifact '{id}' not found"))
                .with_instance(instance)
                .into(),
        );
    };

    if preview {
        if art.size_bytes > MAX_ARTIFACT_PREVIEW_BYTES as u64 {
            return Err(ProblemDetails::payload_too_large(format!(
                "artifact '{}' ({} bytes) exceeds the 1 MiB ({} bytes) safe inline preview cap; download as attachment instead",
                art.path, art.size_bytes, MAX_ARTIFACT_PREVIEW_BYTES
            ))
            .with_instance(instance)
            .into());
        }
        let preview_ct = classify_safe_preview_content_type(&art).ok_or_else(|| {
            ProblemDetails::unsupported_media_type(format!(
                "artifact '{}' ({}) is not eligible for safe inline preview; download as attachment instead",
                art.path, art.content_type
            ))
            .with_instance(instance)
        })?;

        let bytes = state
            .objects
            .get(&art.object_key)
            .await
            .map_err(|err| ProblemDetails::internal(err.to_string()).with_instance(instance))?;

        if bytes.len() > MAX_ARTIFACT_PREVIEW_BYTES {
            return Err(ProblemDetails::payload_too_large(format!(
                "artifact '{}' ({} bytes) exceeds the 1 MiB ({} bytes) safe inline preview cap; download as attachment instead",
                art.path,
                bytes.len(),
                MAX_ARTIFACT_PREVIEW_BYTES
            ))
            .with_instance(instance)
            .into());
        }
        if std::str::from_utf8(&bytes).is_err() {
            return Err(ProblemDetails::unsupported_media_type(format!(
                "artifact '{}' is not valid UTF-8 text and cannot be previewed inline",
                art.path
            ))
            .with_instance(instance)
            .into());
        }

        let mut resp = (StatusCode::OK, bytes).into_response();
        let headers = resp.headers_mut();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(preview_ct));
        headers.insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("inline"),
        );
        attach_hardened_artifact_headers(headers);
        return Ok(resp);
    }

    if art.size_bytes > MAX_ARTIFACT_DOWNLOAD_BYTES {
        return Err(ProblemDetails::payload_too_large(format!(
            "artifact '{}' ({} bytes) exceeds the {MAX_ARTIFACT_DOWNLOAD_BYTES}-byte download cap",
            art.path, art.size_bytes
        ))
        .with_instance(instance)
        .into());
    }

    let bytes = state
        .objects
        .get(&art.object_key)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()).with_instance(instance))?;

    let mut resp = (StatusCode::OK, bytes).into_response();
    let headers = resp.headers_mut();
    if let Ok(ct) = HeaderValue::from_str(&art.content_type) {
        headers.insert(header::CONTENT_TYPE, ct);
    }
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment"),
    );
    attach_hardened_artifact_headers(headers);
    Ok(resp)
}

fn attach_hardened_artifact_headers(headers: &mut axum::http::HeaderMap) {
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(ARTIFACT_CSP),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
}

fn classify_safe_preview_content_type(art: &ArtifactRecord) -> Option<&'static str> {
    let mime = art
        .content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let ext = std::path::Path::new(&art.path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let ext_str = ext.as_deref();

    // Never preview active/HTML/SVG/script content inline.
    if matches!(
        mime.as_str(),
        "text/html"
            | "application/xhtml+xml"
            | "image/svg+xml"
            | "application/javascript"
            | "text/javascript"
    ) || matches!(ext_str, Some("html" | "htm" | "svg"))
    {
        return None;
    }

    if mime == "application/json"
        || mime.ends_with("+json")
        || matches!(ext_str, Some("json" | "jsonl"))
    {
        return Some("application/json; charset=utf-8");
    }

    if matches!(
        mime.as_str(),
        "text/plain"
            | "text/markdown"
            | "text/x-markdown"
            | "text/csv"
            | "text/yaml"
            | "text/x-diff"
            | "text/x-patch"
            | "application/yaml"
            | "application/toml"
    ) || matches!(
        ext_str,
        Some("md" | "markdown" | "txt" | "log" | "diff" | "patch" | "yaml" | "yml")
    ) {
        return Some("text/plain; charset=utf-8");
    }

    None
}
