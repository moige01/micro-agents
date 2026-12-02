//! `micro-agents run` and `micro-agents inspect` subcommands over local IPC `runtime.sock`.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use clap::Args;
use http::Method;
use serde_json::Value;

use crate::ipc::LocalIpcClient;
use crate::problem::ProblemDetails;
use crate::server::runs::{FlowRunDetailResponse, StartFlowRunRequest};

/// Arguments for `micro-agents run`.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// Name of the Flow to execute from the active manifest bundle.
    pub flow: String,
    /// Structured JSON input string or `@<file>` path containing JSON input.
    #[arg(long)]
    pub input: Option<String>,
    /// Follow execution until the Flow Run reaches a terminal status.
    #[arg(long)]
    pub follow: bool,
}

/// Arguments for `micro-agents inspect`.
#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Entity identifier (`run_...`, `inv_...`, or `art_...`).
    pub id: String,
}

/// Executes `micro-agents run <flow> [--input @file] [--follow]` against the daemon over `runtime.sock`.
///
/// # Errors
///
/// Returns an error if input JSON cannot be loaded/parsed, the daemon is unreachable, or the
/// API returns an RFC 9457 error response.
pub async fn execute_run(args: &RunArgs, sock_path: &Path, json_output: bool) -> Result<String> {
    let input_val = parse_input_arg(args.input.as_deref())?;
    let client = LocalIpcClient::new(sock_path);
    let body = serde_json::to_value(StartFlowRunRequest { input: input_val })?;
    let resp = client
        .request(
            Method::POST,
            &format!("/api/v1/flows/{}/runs", args.flow),
            Some(&body),
        )
        .await?;

    if !resp.status.is_success() {
        return Err(format_api_error(resp.status, &resp.body));
    }

    let detail: FlowRunDetailResponse = serde_json::from_slice(&resp.body)
        .context("failed decoding flow run response from daemon")?;

    if json_output {
        return Ok(serde_json::to_string_pretty(&detail)?);
    }

    let mut summary = format!(
        "Flow Run {} ({}) -> {:?} [bundle={}]",
        detail.flow_run.id,
        detail.flow_run.flow_name,
        detail.flow_run.status,
        detail.flow_run.bundle_digest
    );
    if args.follow {
        if let Some(output) = &detail.flow_run.output_json {
            let _ = write!(summary, "\nOutput: {output}");
        }
        if let (Some(class), Some(code)) =
            (detail.flow_run.failure_class, detail.flow_run.failure_code)
        {
            let _ = write!(summary, "\nFailure: ({class:?}, {code:?})");
            if let Some(msg) = &detail.flow_run.error_message {
                let _ = write!(summary, ": {msg}");
            }
        }
        let _ = write!(summary, "\nArtifacts: {}", detail.artifacts.len());
    }
    Ok(summary)
}

/// Executes `micro-agents inspect <id>` against the daemon over `runtime.sock`.
///
/// # Errors
///
/// Returns an error if the ID prefix is unrecognized, the daemon is unreachable, or the API
/// returns an RFC 9457 error response.
pub async fn execute_inspect(
    args: &InspectArgs,
    sock_path: &Path,
    json_output: bool,
) -> Result<String> {
    let route = if args.id.starts_with("run_") {
        format!("/api/v1/flow-runs/{}", args.id)
    } else if args.id.starts_with("inv_") {
        format!("/api/v1/invocations/{}", args.id)
    } else if args.id.starts_with("art_") {
        format!("/api/v1/artifacts/{}", args.id)
    } else {
        bail!(
            "unrecognized identifier '{}'; expected prefix run_, inv_, or art_",
            args.id
        );
    };

    let client = LocalIpcClient::new(sock_path);
    let resp = client.request(Method::GET, &route, None).await?;
    if !resp.status.is_success() {
        return Err(format_api_error(resp.status, &resp.body));
    }

    let value: Value =
        serde_json::from_slice(&resp.body).context("failed decoding inspect response JSON")?;
    if json_output {
        return Ok(serde_json::to_string_pretty(&value)?);
    }
    Ok(serde_json::to_string_pretty(&value)?)
}

fn parse_input_arg(raw: Option<&str>) -> Result<Value> {
    let Some(spec) = raw else {
        return Ok(serde_json::json!({}));
    };
    let text = if let Some(path) = spec.strip_prefix('@') {
        fs::read_to_string(path).with_context(|| format!("failed reading input file '{path}'"))?
    } else {
        spec.to_owned()
    };
    serde_json::from_str(&text).context("failed parsing --input JSON")
}

fn format_api_error(status: http::StatusCode, body: &[u8]) -> anyhow::Error {
    if let Ok(problem) = serde_json::from_slice::<ProblemDetails>(body) {
        anyhow::anyhow!(
            "API error {} ({}): {}",
            problem.status,
            problem.title,
            problem.detail
        )
    } else {
        anyhow::anyhow!(
            "API error {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(body)
        )
    }
}
