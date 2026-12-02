//! `micro-agents logs <invocation-id> [-f]` CLI subcommand for archived and live SSE log streaming.

use std::fmt::Write as _;

use clap::Args;
use http::Method;
use ma_obs::logs::LogEntry;
use serde_json::Value;

use crate::cli::context::{CliError, OperatorClient};
use crate::server::observability::InvocationLogsResponse;

/// Arguments for `micro-agents logs`.
#[derive(Debug, Args)]
pub struct LogsArgs {
    /// Target Invocation identifier (`inv_...`).
    pub invocation_id: String,
    /// Follow live SSE log frames with ring-buffer replay and explicit `Lagged(n)` gap notices.
    #[arg(short = 'f', long = "follow")]
    pub follow: bool,
}

/// Executes `micro-agents logs <invocation-id> [-f]` against `/api/v1/invocations/{id}/logs`.
///
/// # Errors
///
/// Returns [`CliError`] with semantic exit codes (`2` validation, `3` unreachable, `4` auth/policy, `1` operational).
pub async fn execute(
    args: &LogsArgs,
    client: &OperatorClient,
    json_output: bool,
) -> Result<String, CliError> {
    let route = if args.follow {
        format!(
            "/api/v1/invocations/{}/logs?follow=true",
            args.invocation_id
        )
    } else {
        format!("/api/v1/invocations/{}/logs", args.invocation_id)
    };

    let resp = client.request(Method::GET, &route, None, None).await?;
    if !resp.status.is_success() {
        return Err(CliError::from_http_status(resp.status, &resp.body));
    }

    if args.follow {
        let raw_sse = String::from_utf8_lossy(&resp.body);
        return Ok(format_sse_logs(&raw_sse, json_output));
    }

    let payload: InvocationLogsResponse = serde_json::from_slice(&resp.body).map_err(|err| {
        CliError::operational(format!("failed decoding invocation logs JSON: {err}"))
    })?;

    if json_output {
        return serde_json::to_string_pretty(&payload)
            .map_err(|err| CliError::operational(err.to_string()));
    }

    let mut out = String::new();
    for entry in &payload.entries {
        out.push_str(&entry.text);
    }
    Ok(out)
}

fn format_sse_logs(raw_sse: &str, json_output: bool) -> String {
    let mut out = String::new();
    let mut current_event: Option<String> = None;
    let mut data_lines: Vec<String> = Vec::new();

    for line in raw_sse.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            flush_sse_event(
                current_event.take().as_deref(),
                &mut data_lines,
                json_output,
                &mut out,
            );
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(ev) = line.strip_prefix("event:") {
            current_event = Some(ev.trim().to_owned());
        } else if let Some(data) = line.strip_prefix("data:") {
            data_lines.push(data.trim_start().to_owned());
        }
    }
    if !data_lines.is_empty() {
        flush_sse_event(
            current_event.take().as_deref(),
            &mut data_lines,
            json_output,
            &mut out,
        );
    }

    out
}

fn flush_sse_event(
    event_name: Option<&str>,
    data_lines: &mut Vec<String>,
    json_output: bool,
    out: &mut String,
) {
    if data_lines.is_empty() {
        return;
    }
    let data = data_lines.join("\n");
    data_lines.clear();

    match event_name.unwrap_or("log") {
        "log" => {
            if json_output {
                let _ = writeln!(out, "{data}");
            } else if let Ok(entry) = serde_json::from_str::<LogEntry>(&data) {
                out.push_str(&entry.text);
            }
        }
        "lagged" => {
            let skipped = serde_json::from_str::<Value>(&data)
                .ok()
                .and_then(|v| v.get("skipped").and_then(Value::as_u64))
                .unwrap_or(0);
            if json_output {
                let _ = writeln!(out, "{{\"event\":\"lagged\",\"skipped\":{skipped}}}");
            } else {
                let _ = writeln!(out, "[Lagged({skipped}): skipped {skipped} log frames]");
            }
        }
        _ => {}
    }
}
