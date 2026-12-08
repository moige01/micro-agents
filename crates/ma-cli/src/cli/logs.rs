//! `micro-agents logs <invocation-id> [-f]` CLI subcommand for archived and live SSE log streaming.

use std::fmt::Write as _;
use std::io::{ErrorKind, Write};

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
/// With `--follow`, each log event is written to `out` as soon as the daemon sends it and the
/// returned string is empty; otherwise the archived log is returned.
///
/// # Errors
///
/// Returns [`CliError`] with semantic exit codes (`2` validation, `3` unreachable, `4` auth/policy, `1` operational).
pub async fn execute(
    args: &LogsArgs,
    client: &OperatorClient,
    json_output: bool,
    out: &mut (dyn Write + Send),
) -> Result<String, CliError> {
    let invocation = super::encode_path_segment(&args.invocation_id);
    if args.follow {
        let route = format!("/api/v1/invocations/{invocation}/logs?follow=true");
        return follow(client, &route, json_output, out).await;
    }

    let route = format!("/api/v1/invocations/{invocation}/logs");
    let resp = client.request(Method::GET, &route, None, None).await?;
    if !resp.status.is_success() {
        return Err(CliError::from_http_status(resp.status, &resp.body));
    }

    let payload: InvocationLogsResponse = serde_json::from_slice(&resp.body).map_err(|err| {
        CliError::operational(format!("failed decoding invocation logs JSON: {err}"))
    })?;

    if json_output {
        return serde_json::to_string_pretty(&payload)
            .map_err(|err| CliError::operational(err.to_string()));
    }

    let mut text = String::new();
    for entry in &payload.entries {
        text.push_str(&entry.text);
    }
    Ok(text)
}

async fn follow(
    client: &OperatorClient,
    route: &str,
    json_output: bool,
    out: &mut (dyn Write + Send),
) -> Result<String, CliError> {
    let mut resp = client.request_stream(Method::GET, route).await?;
    if !resp.status.is_success() {
        let body = resp.collect_body().await?;
        return Err(CliError::from_http_status(resp.status, &body));
    }

    let mut renderer = SseLogRenderer::new(json_output);
    let mut text = String::new();
    while let Some(chunk) = resp.next_chunk().await? {
        renderer.feed(&chunk, &mut text);
        if !write_rendered(out, &mut text)? {
            return Ok(String::new());
        }
    }
    renderer.finish(&mut text);
    write_rendered(out, &mut text)?;
    Ok(String::new())
}

/// Writes and clears `rendered`, returning `Ok(false)` once the reader has gone away.
fn write_rendered(out: &mut (dyn Write + Send), rendered: &mut String) -> Result<bool, CliError> {
    if rendered.is_empty() {
        return Ok(true);
    }
    let written = out
        .write_all(rendered.as_bytes())
        .and_then(|()| out.flush());
    rendered.clear();
    match written {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == ErrorKind::BrokenPipe => Ok(false),
        Err(err) => Err(CliError::operational(format!(
            "failed writing log output: {err}"
        ))),
    }
}

/// Incremental Server-Sent Events decoder that renders each log event once it is complete.
#[derive(Debug)]
struct SseLogRenderer {
    json_output: bool,
    pending: Vec<u8>,
    current_event: Option<String>,
    data_lines: Vec<String>,
}

impl SseLogRenderer {
    const fn new(json_output: bool) -> Self {
        Self {
            json_output,
            pending: Vec::new(),
            current_event: None,
            data_lines: Vec::new(),
        }
    }

    /// Consumes `chunk` and appends every event it completes to `out`.
    fn feed(&mut self, chunk: &[u8], out: &mut String) {
        self.pending.extend_from_slice(chunk);
        while let Some(newline) = self.pending.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=newline).collect();
            let text = String::from_utf8_lossy(&line[..newline]);
            self.process_line(text.trim_end_matches('\r'), out);
        }
    }

    /// Flushes a trailing line or event left open when the stream ended.
    fn finish(&mut self, out: &mut String) {
        if !self.pending.is_empty() {
            let rest = std::mem::take(&mut self.pending);
            let text = String::from_utf8_lossy(&rest);
            self.process_line(text.trim_end_matches('\r'), out);
        }
        self.flush_event(out);
    }

    fn process_line(&mut self, line: &str, out: &mut String) {
        if line.is_empty() {
            self.flush_event(out);
        } else if line.starts_with(':') {
            // SSE comment / keep-alive.
        } else if let Some(ev) = line.strip_prefix("event:") {
            self.current_event = Some(ev.trim().to_owned());
        } else if let Some(data) = line.strip_prefix("data:") {
            self.data_lines.push(data.trim_start().to_owned());
        }
    }

    fn flush_event(&mut self, out: &mut String) {
        let event_name = self.current_event.take();
        if self.data_lines.is_empty() {
            return;
        }
        let data = self.data_lines.join("\n");
        self.data_lines.clear();

        match event_name.as_deref().unwrap_or("log") {
            "log" => {
                if self.json_output {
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
                if self.json_output {
                    let _ = writeln!(out, "{{\"event\":\"lagged\",\"skipped\":{skipped}}}");
                } else {
                    let _ = writeln!(out, "[Lagged({skipped}): skipped {skipped} log frames]");
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{SseLogRenderer, write_rendered};

    const EVENT: &str = "event: log\ndata: {\"invocation_id\":\"inv_01ARZ3NDEKTSV4RRFFQ69G5FAV\",\"seq\":1,\"stream\":\"stdout\",\"ts_ms\":1,\"text\":\"hello\\n\"}\n\n";

    #[test]
    fn an_event_renders_as_soon_as_its_terminating_blank_line_arrives() {
        let mut renderer = SseLogRenderer::new(false);
        let mut out = String::new();
        let (head, tail) = EVENT.split_at(EVENT.len() - 1);

        renderer.feed(head.as_bytes(), &mut out);
        assert!(out.is_empty(), "incomplete event rendered early: {out:?}");

        renderer.feed(tail.as_bytes(), &mut out);
        assert_eq!(out, "hello\n");
    }

    #[test]
    fn lag_notices_render_inline_and_trailing_events_flush_on_finish() {
        let mut renderer = SseLogRenderer::new(false);
        let mut out = String::new();
        renderer.feed(b"event: lagged\r\ndata: {\"skipped\":3}\r\n\r\n", &mut out);
        assert_eq!(out, "[Lagged(3): skipped 3 log frames]\n");

        out.clear();
        renderer.feed(&EVENT.as_bytes()[..EVENT.len() - 2], &mut out);
        assert_eq!(out, "");
        renderer.finish(&mut out);
        assert_eq!(out, "hello\n");
    }

    #[test]
    fn a_closed_reader_stops_output_without_an_error() {
        struct ClosedPipe;
        impl std::io::Write for ClosedPipe {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut rendered = "line\n".to_owned();
        assert!(!write_rendered(&mut ClosedPipe, &mut rendered).unwrap());
    }
}
