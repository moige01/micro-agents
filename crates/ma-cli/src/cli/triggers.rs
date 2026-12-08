//! `micro-agents trigger` and `micro-agents cancel` CLI subcommands.

use std::fs;

use clap::Args;
use http::Method;
use ma_core::domain::FlowRunRecord;
use ma_flow::triggers::IngestOutcome;
use serde_json::Value;

use crate::cli::context::{CliError, OperatorClient, OutputStyle};

/// Arguments for `micro-agents trigger <name> --event <JSON|@file>`.
#[derive(Debug, Args)]
pub struct TriggerArgs {
    /// Target Trigger manifest name.
    pub name: String,
    /// JSON event payload string or `@<file>` path containing the event JSON.
    #[arg(long)]
    pub event: String,
    /// Optional `Idempotency-Key` header sent on the mutating `POST` request.
    #[arg(long)]
    pub idempotency_key: Option<String>,
}

/// Arguments for `micro-agents cancel <flow-run-id>`.
#[derive(Debug, Args)]
pub struct CancelArgs {
    /// Flow Run identifier (`run_...`) to cancel.
    pub flow_run_id: String,
}

/// Executes `micro-agents trigger <name> --event <JSON|@file>` via `POST /api/v1/triggers/{name}/events`.
///
/// # Errors
///
/// Returns [`CliError`] with semantic exit codes `2` on invalid JSON/file, `3` when daemon is
/// unreachable, `4` on auth/policy denial, or `1` on operational failures.
pub async fn execute_trigger(
    args: &TriggerArgs,
    client: &OperatorClient,
    json_output: bool,
    style: OutputStyle,
) -> Result<String, CliError> {
    let payload = parse_json_or_file(&args.event, "--event")?;
    let resp = client
        .request(
            Method::POST,
            &format!(
                "/api/v1/triggers/{}/events",
                super::encode_path_segment(&args.name)
            ),
            Some(&payload),
            args.idempotency_key.as_deref(),
        )
        .await?;
    if !resp.status.is_success() {
        return Err(CliError::from_http_status(resp.status, &resp.body));
    }

    let outcome: IngestOutcome = serde_json::from_slice(&resp.body).map_err(|err| {
        CliError::operational(format!("failed decoding trigger ingest response: {err}"))
    })?;

    if json_output {
        return serde_json::to_string_pretty(&outcome)
            .map_err(|err| CliError::operational(err.to_string()));
    }

    let summary = match &outcome {
        IngestOutcome::Accepted {
            event_id,
            flow_run_ids,
        } => format!(
            "{} trigger '{}' event {} -> {} flow run(s)",
            style.ok("Accepted"),
            args.name,
            event_id,
            flow_run_ids.len()
        ),
        IngestOutcome::Deduplicated { idempotency_key } => format!(
            "Deduplicated trigger '{}' (idempotency_key={idempotency_key})",
            args.name
        ),
        IngestOutcome::Ignored { reason } => {
            format!("Ignored trigger '{}' event: {reason}", args.name)
        }
        IngestOutcome::DeadLettered {
            dead_letter_id,
            reason,
        } => format!(
            "Dead-lettered trigger '{}' event ({dead_letter_id}): {reason}",
            args.name
        ),
    };
    Ok(summary)
}

/// Executes `micro-agents cancel <flow-run-id>` via `POST /api/v1/flow-runs/{id}/cancel`.
///
/// # Errors
///
/// Returns [`CliError`] with semantic exit code `2` on invalid ID prefix, `3` when unreachable,
/// `4` on auth/conflict responses, or `1` on operational errors.
pub async fn execute_cancel(
    args: &CancelArgs,
    client: &OperatorClient,
    json_output: bool,
    style: OutputStyle,
) -> Result<String, CliError> {
    if !args.flow_run_id.starts_with("run_") {
        return Err(CliError::validation(format!(
            "invalid flow run id '{}'; expected 'run_' prefix",
            args.flow_run_id
        )));
    }
    let resp = client
        .request(
            Method::POST,
            &format!(
                "/api/v1/flow-runs/{}/cancel",
                super::encode_path_segment(&args.flow_run_id)
            ),
            None,
            None,
        )
        .await?;
    if !resp.status.is_success() {
        return Err(CliError::from_http_status(resp.status, &resp.body));
    }

    let record: FlowRunRecord = serde_json::from_slice(&resp.body)
        .map_err(|err| CliError::operational(format!("failed decoding cancel response: {err}")))?;

    if json_output {
        return serde_json::to_string_pretty(&record)
            .map_err(|err| CliError::operational(err.to_string()));
    }

    Ok(format!(
        "{} Flow Run {} ({}) -> {:?}",
        style.ok("Cancelled"),
        record.id,
        record.flow_name,
        record.status
    ))
}

pub(crate) fn parse_json_or_file(raw: &str, flag_name: &str) -> Result<Value, CliError> {
    let text = if let Some(path) = raw.strip_prefix('@') {
        fs::read_to_string(path).map_err(|err| {
            CliError::validation(format!("failed reading {flag_name} file '{path}': {err}"))
        })?
    } else {
        raw.to_owned()
    };
    serde_json::from_str(&text)
        .map_err(|err| CliError::validation(format!("failed parsing {flag_name} JSON: {err}")))
}
