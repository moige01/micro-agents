//! `micro-agents dlq list|replay` CLI subcommands for inspecting and replaying dead-lettered events.

use std::fmt::Write as _;

use clap::{Args, Subcommand};
use http::Method;
use ma_core::domain::{DeadLetterRecord, Page};
use ma_flow::triggers::IngestOutcome;

use crate::cli::context::{CliError, OperatorClient, OutputStyle};
use crate::cli::triggers::parse_json_or_file;
use crate::server::triggers::ReplayDeadLetterRequest;

/// Arguments for `micro-agents dlq`.
#[derive(Debug, Args)]
pub struct DlqArgs {
    /// Dead-letter queue action (`list` or `replay`).
    #[command(subcommand)]
    pub action: DlqCommand,
}

/// Subcommands under `micro-agents dlq`.
#[derive(Debug, Subcommand)]
pub enum DlqCommand {
    /// List persisted dead-lettered trigger events.
    List {
        /// Maximum entries to return per page.
        #[arg(long)]
        limit: Option<usize>,
        /// Opaque pagination cursor from a previous listing.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Replay a persisted dead-letter entry against the active manifest bundle.
    Replay {
        /// Dead-letter entry identifier (`dlq_...`).
        id: String,
        /// Optional corrected JSON payload string or `@<file>` path overriding the stored body.
        #[arg(long)]
        payload: Option<String>,
    },
}

/// Executes `micro-agents dlq list|replay` against `/api/v1/dead-letters`.
///
/// # Errors
///
/// Returns [`CliError`] with semantic exit codes `2` on invalid payload JSON, `3` when unreachable,
/// `4` on auth/policy denial, or `1` on operational failures.
pub async fn execute(
    args: &DlqArgs,
    client: &OperatorClient,
    json_output: bool,
    style: OutputStyle,
) -> Result<String, CliError> {
    match &args.action {
        DlqCommand::List { limit, cursor } => {
            let mut route = "/api/v1/dead-letters".to_owned();
            let mut params = Vec::new();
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
            let page: Page<DeadLetterRecord> =
                serde_json::from_slice(&resp.body).map_err(|err| {
                    CliError::operational(format!("failed decoding dead-letters JSON: {err}"))
                })?;

            if json_output {
                return serde_json::to_string_pretty(&page)
                    .map_err(|err| CliError::operational(err.to_string()));
            }

            if page.items.is_empty() {
                return Ok("No dead-lettered events.".to_owned());
            }

            let mut out = String::new();
            for item in &page.items {
                let status = if item.replayed { "replayed" } else { "pending" };
                let _ = writeln!(
                    out,
                    "{} [{}] trigger={} created={} reason={}",
                    style.bold(&item.id),
                    status,
                    item.trigger_name,
                    item.created_at.to_rfc3339(),
                    item.reason
                );
            }
            if let Some(next) = &page.next_cursor {
                let _ = writeln!(out, "next_cursor={next}");
            }
            Ok(out.trim_end().to_owned())
        }
        DlqCommand::Replay { id, payload } => {
            let override_payload = payload
                .as_deref()
                .map(|raw| parse_json_or_file(raw, "--payload"))
                .transpose()?;
            let body = serde_json::to_value(ReplayDeadLetterRequest {
                payload: override_payload,
            })
            .map_err(|err| CliError::operational(err.to_string()))?;

            let resp = client
                .request(
                    Method::POST,
                    &format!("/api/v1/dead-letters/{id}/replay"),
                    Some(&body),
                    None,
                )
                .await?;
            if !resp.status.is_success() {
                return Err(CliError::from_http_status(resp.status, &resp.body));
            }
            let outcome: IngestOutcome = serde_json::from_slice(&resp.body).map_err(|err| {
                CliError::operational(format!("failed decoding replay response: {err}"))
            })?;

            if json_output {
                return serde_json::to_string_pretty(&outcome)
                    .map_err(|err| CliError::operational(err.to_string()));
            }

            Ok(format!(
                "{} dead-letter {} -> {outcome:?}",
                style.ok("Replayed"),
                id
            ))
        }
    }
}
