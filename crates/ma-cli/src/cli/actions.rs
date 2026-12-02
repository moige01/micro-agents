//! `micro-agents approve <action_id>`, `micro-agents reject <action_id> [--reason ...]`,
//! and `micro-agents actions list|resubmit` CLI subcommands (explicitly rejecting `--all`).

use std::fmt::Write as _;

use clap::{Args, Subcommand};
use http::Method;
use ma_core::domain::{ActionRecord, Page};

use crate::cli::context::{CliError, OperatorClient, OutputStyle};
use crate::server::actions::RejectActionRequest;

/// Arguments for `micro-agents approve <action_id>`.
#[derive(Debug, Args)]
pub struct ApproveArgs {
    /// Explicit Action identifier (`act_...`) to approve.
    pub action_id: Option<String>,
    /// Explicitly captured and rejected with exit code `2` (bulk approval is prohibited).
    #[arg(long, hide = true)]
    pub all: bool,
}

/// Arguments for `micro-agents reject <action_id> [--reason ...]`.
#[derive(Debug, Args)]
pub struct RejectArgs {
    /// Explicit Action identifier (`act_...`) to reject.
    pub action_id: Option<String>,
    /// Optional rejection reason recorded in the Action audit trail.
    #[arg(long)]
    pub reason: Option<String>,
    /// Explicitly captured and rejected with exit code `2` (bulk rejection is prohibited).
    #[arg(long, hide = true)]
    pub all: bool,
}

/// Arguments for `micro-agents actions`.
#[derive(Debug, Args)]
pub struct ActionsArgs {
    /// Action management subcommand (`list` or `resubmit`).
    #[command(subcommand)]
    pub command: ActionsCommand,
}

/// Subcommands under `micro-agents actions`.
#[derive(Debug, Subcommand)]
pub enum ActionsCommand {
    /// List persisted host-only Actions (optionally filtered by status or Flow Run).
    List {
        /// Filter by Action status (`waiting_approval`, `succeeded`, `rejected`, `timed_out`, `cancelled`).
        #[arg(long)]
        status: Option<String>,
        /// Filter by owning Flow Run identifier (`run_...`).
        #[arg(long)]
        flow_run: Option<String>,
        /// Maximum Actions per page.
        #[arg(long)]
        limit: Option<usize>,
        /// Opaque pagination cursor from a previous listing.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Resubmit a `rejected`, `timed_out`, or `failed` Action back into `waiting_approval`.
    Resubmit {
        /// Explicit Action identifier (`act_...`) to resubmit.
        action_id: String,
    },
}

/// Validates [`ApproveArgs`] upfront, explicitly rejecting `--all` or missing `<action_id>`
/// with semantic exit code `2` before contacting the daemon.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `2` when `--all` is supplied or `<action_id>` is omitted.
pub fn validate_approve_args(args: &ApproveArgs) -> Result<&str, CliError> {
    if args.all {
        return Err(CliError::validation(
            "bulk approval with `--all` is prohibited; specify an explicit `<action_id>`",
        ));
    }
    args.action_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            CliError::validation(
                "missing required `<action_id>` argument (usage: `micro-agents approve <action_id>`)",
            )
        })
}

/// Validates [`RejectArgs`] upfront, explicitly rejecting `--all` or missing `<action_id>`
/// with semantic exit code `2` before contacting the daemon.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `2` when `--all` is supplied or `<action_id>` is omitted.
pub fn validate_reject_args(args: &RejectArgs) -> Result<&str, CliError> {
    if args.all {
        return Err(CliError::validation(
            "bulk rejection with `--all` is prohibited; specify an explicit `<action_id>`",
        ));
    }
    args.action_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            CliError::validation(
                "missing required `<action_id>` argument (usage: `micro-agents reject <action_id> [--reason ...]`)",
            )
        })
}

/// Executes `micro-agents approve <action_id>` via `POST /api/v1/actions/{id}/approve`.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `2` on invalid arguments/`--all`, `4` on `409 Conflict`
/// (superseded/already resolved), `3` when unreachable, or `1` on operational failures.
pub async fn execute_approve(
    args: &ApproveArgs,
    client: &OperatorClient,
    json_output: bool,
    style: OutputStyle,
) -> Result<String, CliError> {
    let action_id = validate_approve_args(args)?;
    let resp = client
        .request(
            Method::POST,
            &format!("/api/v1/actions/{action_id}/approve"),
            None,
            None,
        )
        .await?;
    if !resp.status.is_success() {
        return Err(CliError::from_http_status(resp.status, &resp.body));
    }
    let record: ActionRecord = serde_json::from_slice(&resp.body)
        .map_err(|err| CliError::operational(format!("failed decoding action JSON: {err}")))?;
    if json_output {
        return serde_json::to_string_pretty(&record)
            .map_err(|err| CliError::operational(err.to_string()));
    }
    Ok(format!(
        "{} action {} ({}/{}, status={:?})",
        style.ok("Approved"),
        record.id,
        record.connector,
        record.capability,
        record.status
    ))
}

/// Executes `micro-agents reject <action_id> [--reason ...]` via `POST /api/v1/actions/{id}/reject`.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `2` on invalid arguments/`--all`, `4` on `409 Conflict`,
/// `3` when unreachable, or `1` on operational failures.
pub async fn execute_reject(
    args: &RejectArgs,
    client: &OperatorClient,
    json_output: bool,
    style: OutputStyle,
) -> Result<String, CliError> {
    let action_id = validate_reject_args(args)?;
    let body = serde_json::to_value(RejectActionRequest {
        reason: args.reason.clone(),
    })
    .map_err(|err| CliError::operational(err.to_string()))?;

    let resp = client
        .request(
            Method::POST,
            &format!("/api/v1/actions/{action_id}/reject"),
            Some(&body),
            None,
        )
        .await?;
    if !resp.status.is_success() {
        return Err(CliError::from_http_status(resp.status, &resp.body));
    }
    let record: ActionRecord = serde_json::from_slice(&resp.body)
        .map_err(|err| CliError::operational(format!("failed decoding action JSON: {err}")))?;
    if json_output {
        return serde_json::to_string_pretty(&record)
            .map_err(|err| CliError::operational(err.to_string()));
    }
    Ok(format!(
        "{} action {} (status={:?})",
        style.ok("Rejected"),
        record.id,
        record.status
    ))
}

/// Executes `micro-agents actions list|resubmit`.
///
/// # Errors
///
/// Returns [`CliError`] with semantic exit codes `1`–`4`.
pub async fn execute_actions(
    args: &ActionsArgs,
    client: &OperatorClient,
    json_output: bool,
    style: OutputStyle,
) -> Result<String, CliError> {
    match &args.command {
        ActionsCommand::List {
            status,
            flow_run,
            limit,
            cursor,
        } => {
            let mut route = "/api/v1/actions".to_owned();
            let mut params = Vec::new();
            if let Some(st) = status {
                params.push(format!("status={st}"));
            }
            if let Some(run_id) = flow_run {
                params.push(format!("flow_run_id={run_id}"));
            }
            if let Some(lim) = limit {
                params.push(format!("limit={lim}"));
            }
            if let Some(cur) = cursor {
                params.push(format!("cursor={cur}"));
            }
            if !params.is_empty() {
                route.push('?');
                route.push_str(&params.join("&"));
            }

            let resp = client.request(Method::GET, &route, None, None).await?;
            if !resp.status.is_success() {
                return Err(CliError::from_http_status(resp.status, &resp.body));
            }
            let page: Page<ActionRecord> = serde_json::from_slice(&resp.body).map_err(|err| {
                CliError::operational(format!("failed decoding actions list JSON: {err}"))
            })?;
            if json_output {
                return serde_json::to_string_pretty(&page)
                    .map_err(|err| CliError::operational(err.to_string()));
            }
            if page.items.is_empty() {
                return Ok("No actions found.".to_owned());
            }

            let mut out = String::new();
            for item in &page.items {
                let _ = writeln!(
                    out,
                    "{} [{:?}] run={} step={} connector={} capability={} target={}",
                    style.bold(item.id.as_str()),
                    item.status,
                    item.flow_run_id,
                    item.step_id,
                    item.connector,
                    item.capability,
                    item.target_json
                );
            }
            if let Some(next) = &page.next_cursor {
                let _ = writeln!(out, "next_cursor={next}");
            }
            Ok(out.trim_end().to_owned())
        }
        ActionsCommand::Resubmit { action_id } => {
            let resp = client
                .request(
                    Method::POST,
                    &format!("/api/v1/actions/{action_id}/resubmit"),
                    None,
                    None,
                )
                .await?;
            if !resp.status.is_success() {
                return Err(CliError::from_http_status(resp.status, &resp.body));
            }
            let record: ActionRecord = serde_json::from_slice(&resp.body).map_err(|err| {
                CliError::operational(format!("failed decoding resubmit response: {err}"))
            })?;
            if json_output {
                return serde_json::to_string_pretty(&record)
                    .map_err(|err| CliError::operational(err.to_string()));
            }
            Ok(format!(
                "{} action {} (status={:?})",
                style.ok("Resubmitted"),
                record.id,
                record.status
            ))
        }
    }
}
