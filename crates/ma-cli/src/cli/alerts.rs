//! `micro-agents alerts list|ack` CLI subcommands for triaging persisted Runtime alerts.

use std::fmt::Write as _;

use clap::{Args, Subcommand};
use http::Method;
use ma_core::domain::{AlertRecord, Page};

use crate::cli::context::{CliError, OperatorClient, OutputStyle};
use crate::server::alerts::AckAlertResponse;

/// Arguments for `micro-agents alerts`.
#[derive(Debug, Args)]
pub struct AlertsArgs {
    /// Alert subcommand (`list` or `ack`).
    #[command(subcommand)]
    pub action: AlertsCommand,
}

/// Subcommands under `micro-agents alerts`.
#[derive(Debug, Subcommand)]
pub enum AlertsCommand {
    /// List persisted Runtime alerts with cursor pagination.
    List {
        /// Maximum alerts to return per page.
        #[arg(long)]
        limit: Option<usize>,
        /// Opaque pagination cursor from a previous listing.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Acknowledge a persisted Runtime alert by ID (`alt_...`).
    Ack {
        /// Alert identifier (`alt_...`).
        id: String,
    },
}

/// Executes `micro-agents alerts list|ack` against `/api/v1/alerts`.
///
/// # Errors
///
/// Returns [`CliError`] with semantic exit codes (`2` validation, `3` unreachable, `4` auth/policy, `1` operational).
pub async fn execute(
    args: &AlertsArgs,
    client: &OperatorClient,
    json_output: bool,
    style: OutputStyle,
) -> Result<String, CliError> {
    match &args.action {
        AlertsCommand::List { limit, cursor } => {
            let mut route = "/api/v1/alerts".to_owned();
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
            let page: Page<AlertRecord> = serde_json::from_slice(&resp.body).map_err(|err| {
                CliError::operational(format!("failed decoding alerts JSON: {err}"))
            })?;

            if json_output {
                return serde_json::to_string_pretty(&page)
                    .map_err(|err| CliError::operational(err.to_string()));
            }

            if page.items.is_empty() {
                return Ok("No Runtime alerts.".to_owned());
            }

            let mut out = String::new();
            for item in &page.items {
                let state = if item.acknowledged { "acked" } else { "open" };
                let _ = writeln!(
                    out,
                    "{} [{}] severity={} code={} created={} message={}",
                    style.bold(item.id.as_str()),
                    state,
                    item.severity,
                    item.code,
                    item.created_at.to_rfc3339(),
                    item.message
                );
            }
            if let Some(next) = &page.next_cursor {
                let _ = writeln!(out, "next_cursor={next}");
            }
            Ok(out.trim_end().to_owned())
        }
        AlertsCommand::Ack { id } => {
            let resp = client
                .request(
                    Method::POST,
                    &format!("/api/v1/alerts/{id}/ack"),
                    None,
                    None,
                )
                .await?;
            if !resp.status.is_success() {
                return Err(CliError::from_http_status(resp.status, &resp.body));
            }
            let acked: AckAlertResponse = serde_json::from_slice(&resp.body).map_err(|err| {
                CliError::operational(format!("failed decoding alert ack response: {err}"))
            })?;

            if json_output {
                return serde_json::to_string_pretty(&acked)
                    .map_err(|err| CliError::operational(err.to_string()));
            }

            Ok(format!("{} alert {}", style.ok("Acknowledged"), acked.id))
        }
    }
}
