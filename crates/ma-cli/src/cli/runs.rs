//! `micro-agents run` and `micro-agents inspect` subcommands over local UDS or remote HTTP `--context`.

use std::fmt::Write as _;
use std::fs;

use clap::Args;
use http::Method;
use serde_json::Value;

use crate::cli::context::{CliError, OperatorClient, OutputStyle};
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
    /// Optional `Idempotency-Key` header sent on the mutating `POST` request.
    #[arg(long)]
    pub idempotency_key: Option<String>,
}

/// Arguments for `micro-agents inspect`.
#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Entity identifier (`run_...`, `inv_...`, or `art_...`).
    pub id: String,
}

/// Executes `micro-agents run <flow> [--input @file] [--follow]` against the daemon.
///
/// # Errors
///
/// Returns [`CliError`] with semantic exit code `2` on invalid input JSON, `3` when the daemon
/// is unreachable, `4` on auth/policy/conflict responses, or `1` on operational errors.
pub async fn execute_run(
    args: &RunArgs,
    client: &OperatorClient,
    json_output: bool,
    style: OutputStyle,
) -> Result<String, CliError> {
    let input_val = parse_input_arg(args.input.as_deref())?;
    let body = serde_json::to_value(StartFlowRunRequest { input: input_val })
        .map_err(|err| CliError::operational(err.to_string()))?;
    let resp = client
        .request_unbounded(
            Method::POST,
            &format!(
                "/api/v1/flows/{}/runs",
                super::encode_path_segment(&args.flow)
            ),
            Some(&body),
            args.idempotency_key.as_deref(),
        )
        .await?;

    if !resp.status.is_success() {
        return Err(CliError::from_http_status(resp.status, &resp.body));
    }

    let detail: FlowRunDetailResponse = serde_json::from_slice(&resp.body).map_err(|err| {
        CliError::operational(format!("failed decoding flow run response: {err}"))
    })?;

    if json_output {
        return serde_json::to_string_pretty(&detail)
            .map_err(|err| CliError::operational(err.to_string()));
    }

    let mut summary = format!(
        "{} {} ({}) -> {:?} [bundle={}]",
        style.bold("Flow Run"),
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

/// Executes `micro-agents inspect <id>` against the daemon.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `2` for unrecognized ID prefixes, `3` when unreachable,
/// `4` on auth/policy denial, or `1` on operational failures.
pub async fn execute_inspect(
    args: &InspectArgs,
    client: &OperatorClient,
    json_output: bool,
) -> Result<String, CliError> {
    let id = super::encode_path_segment(&args.id);
    let route = if args.id.starts_with("run_") {
        format!("/api/v1/flow-runs/{id}")
    } else if args.id.starts_with("inv_") {
        format!("/api/v1/invocations/{id}")
    } else if args.id.starts_with("art_") {
        format!("/api/v1/artifacts/{id}")
    } else {
        return Err(CliError::validation(format!(
            "unrecognized identifier '{}'; expected prefix run_, inv_, or art_",
            args.id
        )));
    };

    let resp = client.request(Method::GET, &route, None, None).await?;
    if !resp.status.is_success() {
        return Err(CliError::from_http_status(resp.status, &resp.body));
    }

    let value: Value = serde_json::from_slice(&resp.body)
        .map_err(|err| CliError::operational(format!("failed decoding inspect response: {err}")))?;
    let _ = json_output;
    serde_json::to_string_pretty(&value).map_err(|err| CliError::operational(err.to_string()))
}

fn parse_input_arg(raw: Option<&str>) -> Result<Value, CliError> {
    let Some(spec) = raw else {
        return Ok(serde_json::json!({}));
    };
    let text = if let Some(path) = spec.strip_prefix('@') {
        fs::read_to_string(path).map_err(|err| {
            CliError::validation(format!("failed reading input file '{path}': {err}"))
        })?
    } else {
        spec.to_owned()
    };
    serde_json::from_str(&text)
        .map_err(|err| CliError::validation(format!("failed parsing --input JSON: {err}")))
}
