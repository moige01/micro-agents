//! Operator API observability routes: live snapshots, historical quantile timeseries,
//! multiplexed `/api/v1/events/stream` SSE with `Last-Event-ID` replay, and Invocation log SSE.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io::Read;
use std::time::Duration;

use async_stream::stream;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use flate2::read::GzDecoder;
use ma_core::domain::{FlowRunStatus, ListFilter};
use ma_core::ids::{InvocationId, ObjectKey};
use ma_core::traits::ObjectStore;
use ma_obs::logs::{LogEntry, LogStreamEvent};
use ma_obs::ring_buffer::LiveSnapshot;
use ma_obs::rollups::QuantilePoint;
use ma_obs::service::EventStreamItem;
use ma_proto::LogStreamKind;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::problem::{ApiResult, ProblemDetails};
use crate::server::AppState;

const DEFAULT_TIMESERIES_STEP_SECS: u64 = 60;
/// Resolution of the hourly rollup database.
const HOURLY_ROLLUP_STEP_SECS: u64 = 3600;
/// The state store's own page-size ceiling, so each call returns a full page.
const QUEUE_DEPTH_PAGE_LIMIT: usize = 200;
/// Most decompressed bytes served from one archived log: the live spool keeps at most
/// `1 MiB` head + `9 MiB` tail, so a larger archive is truncated rather than inflated.
const MAX_ARCHIVED_LOG_BYTES: u64 = 16 * 1024 * 1024;
const DEFAULT_TIMESERIES_WINDOW_SECS: i64 = 3600;
const SSE_KEEPALIVE_SECS: u64 = 15;

/// Query parameters for `GET /api/v1/observability/timeseries`.
#[derive(Debug, Default, Deserialize)]
pub struct TimeseriesParams {
    /// Metric name to query.
    pub metric: String,
    /// Optional inclusive RFC 3339 start timestamp (defaults to `end - 1h`).
    pub start: Option<String>,
    /// Optional inclusive RFC 3339 end timestamp (defaults to `now`).
    pub end: Option<String>,
    /// Rollup granularity in seconds (`60` for `1m` weekly shards, `3600` for `1h`).
    pub step: Option<u64>,
    /// Optional low-cardinality `agent` label filter.
    pub agent: Option<String>,
    /// Optional low-cardinality `flow` label filter.
    pub flow: Option<String>,
    /// Optional low-cardinality `failure_class` label filter (`infra`, `resource`, `agent`, `policy`, `connector`, `cancelled`).
    pub failure_class: Option<String>,
}

/// JSON response payload returned by `GET /api/v1/observability/timeseries`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimeseriesResponse {
    /// Queried metric name.
    pub metric: String,
    /// Effective rollup step granularity in seconds.
    pub step_secs: u64,
    /// Rolled-up points with exact merged fixed-bucket histograms and `p50`/`p95`/`p99`.
    pub points: Vec<QuantilePoint>,
}

/// Query parameters for `GET /api/v1/events/stream`.
#[derive(Debug, Default, Deserialize)]
pub struct EventStreamParams {
    /// Optional fallback query parameter if `Last-Event-ID` header is not supplied.
    pub last_event_id: Option<u64>,
    /// Optional maximum number of events to emit before closing (useful for bounded snapshots/tests).
    pub max_events: Option<usize>,
}

/// Query parameters for `GET /api/v1/invocations/{id}/logs`.
#[derive(Debug, Default, Deserialize)]
pub struct InvocationLogsParams {
    /// When `true`, streams live & replayed Port `5004` frames via SSE (`text/event-stream`).
    #[serde(default)]
    pub follow: bool,
}

/// JSON response payload returned by non-streaming `GET /api/v1/invocations/{id}/logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocationLogsResponse {
    /// Target Invocation identifier.
    pub invocation_id: InvocationId,
    /// Whether the Invocation's Port `5004` stream is currently live.
    pub live: bool,
    /// Redacted log entries from live replay ring or decompressed Object Store archive.
    pub entries: Vec<LogEntry>,
}

/// Builds the observability & streaming Operator API sub-router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/observability/live", get(get_live_snapshot))
        .route("/api/v1/observability/timeseries", get(get_timeseries))
        .route("/api/v1/events/stream", get(stream_events))
        .route("/api/v1/invocations/{id}/logs", get(get_invocation_logs))
        .with_state(state)
}

/// Enriched live fleet response for `GET /api/v1/observability/live`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveFleetResponse {
    /// Core Tier 1 live host and Sandbox ring-buffer snapshot.
    #[serde(flatten)]
    pub snapshot: LiveSnapshot,
    /// Whether the VMM `spawn_breaker` circuit breaker is currently open.
    pub spawn_breaker_open: bool,
    /// Optional detail describing `spawn_breaker` state.
    pub spawn_breaker_detail: Option<String>,
    /// Current queued Flow Run count awaiting scheduler capacity.
    pub scheduler_queue_depth: usize,
    /// Configured `scheduler.max_queue_depth` cap.
    pub max_queue_depth: u32,
    /// Configured consultation headroom ratio (`0.0..=1.0`).
    pub consultation_headroom_ratio: f64,
    /// Configured minimum consultation headroom memory floor in MiB.
    pub consultation_min_memory_mib: u64,
    /// Configured minimum consultation headroom vCPU floor.
    pub consultation_min_vcpus: u32,
    /// Active VMM backend identifier.
    pub vmm_backend: String,
}

async fn get_live_snapshot(State(state): State<AppState>) -> Json<LiveFleetResponse> {
    let snapshot = state.observability.live_snapshot();
    let readyz = state.observability.evaluate_readyz().await;
    let scheduler_queue_depth = count_queued_flow_runs(&state).await;
    let sched = &state.config.scheduler;
    Json(LiveFleetResponse {
        snapshot,
        spawn_breaker_open: !readyz.spawn_breaker.ok,
        spawn_breaker_detail: readyz.spawn_breaker.detail,
        scheduler_queue_depth,
        max_queue_depth: sched.max_queue_depth,
        consultation_headroom_ratio: sched.reserved_consult_ratio,
        consultation_min_memory_mib: sched.reserved_consult_min_memory_mib,
        consultation_min_vcpus: sched.reserved_consult_min_vcpus,
        vmm_backend: state.backend.name().to_owned(),
    })
}

/// Counts queued Flow Runs across every page; a store error reports zero and is logged.
async fn count_queued_flow_runs(state: &AppState) -> usize {
    let mut total = 0_usize;
    let mut cursor = None;
    loop {
        let page = match state
            .state
            .list_flow_runs(ListFilter {
                flow_name: None,
                status: Some(FlowRunStatus::Queued),
                cursor,
                limit: QUEUE_DEPTH_PAGE_LIMIT,
            })
            .await
        {
            Ok(page) => page,
            Err(err) => {
                tracing::warn!(%err, "failed counting queued flow runs");
                return 0;
            }
        };
        total += page.items.len();
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => return total,
        }
    }
}

/// Maps a requested step onto the rollup resolution that actually serves it.
///
/// Steps of an hour or more read the `1h` rollups; anything shorter reads the `1m` shards.
fn effective_timeseries_step(requested_secs: u64) -> u64 {
    if requested_secs >= HOURLY_ROLLUP_STEP_SECS {
        HOURLY_ROLLUP_STEP_SECS
    } else {
        DEFAULT_TIMESERIES_STEP_SECS
    }
}

async fn get_timeseries(
    State(state): State<AppState>,
    Query(params): Query<TimeseriesParams>,
) -> ApiResult<Json<TimeseriesResponse>> {
    if params.metric.trim().is_empty() {
        return Err(
            ProblemDetails::bad_request("query parameter 'metric' must not be empty")
                .with_instance("/api/v1/observability/timeseries")
                .into(),
        );
    }

    let end = match params.end.as_deref() {
        Some(raw) => parse_rfc3339(raw, "end")?,
        None => Utc::now(),
    };
    let start = match params.start.as_deref() {
        Some(raw) => parse_rfc3339(raw, "start")?,
        None => end - chrono::Duration::seconds(DEFAULT_TIMESERIES_WINDOW_SECS),
    };
    if start > end {
        return Err(
            ProblemDetails::bad_request("'start' timestamp must be <= 'end' timestamp")
                .with_instance("/api/v1/observability/timeseries")
                .into(),
        );
    }

    let step_secs = effective_timeseries_step(params.step.unwrap_or(DEFAULT_TIMESERIES_STEP_SECS));
    let mut labels = BTreeMap::new();
    if let Some(agent) = params.agent.filter(|s| !s.is_empty()) {
        labels.insert("agent".to_owned(), agent);
    }
    if let Some(flow) = params.flow.filter(|s| !s.is_empty()) {
        labels.insert("flow".to_owned(), flow);
    }
    if let Some(failure_class) = params.failure_class.filter(|s| !s.is_empty()) {
        labels.insert("failure_class".to_owned(), failure_class);
    }

    let points = state
        .observability
        .query_timeseries(&params.metric, start, end, step_secs, &labels)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?;

    Ok(Json(TimeseriesResponse {
        metric: params.metric,
        step_secs,
        points,
    }))
}

async fn stream_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<EventStreamParams>,
) -> Sse<impl futures::Stream<Item = Result<Event, Infallible>>> {
    let header_last_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let last_event_id = header_last_id.or(params.last_event_id);
    let max_events = params.max_events;

    let mut sub = state.observability.subscribe_events(last_event_id);

    let sse_stream = stream! {
        let mut emitted = 0_usize;
        while let Some(item) = sub.recv().await {
            let sse_event = match item {
                EventStreamItem::Event(ev) => {
                    let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_owned());
                    Event::default()
                        .id(ev.id.to_string())
                        .event(ev.event_type)
                        .data(data)
                }
                EventStreamItem::Lagged { skipped } => {
                    let data = json!({ "skipped": skipped }).to_string();
                    Event::default().event("lagged").data(data)
                }
            };
            yield Ok(sse_event);
            emitted += 1;
            if max_events.is_some_and(|cap| emitted >= cap) {
                break;
            }
        }
    };

    Sse::new(sse_stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(SSE_KEEPALIVE_SECS))
            .text("keep-alive"),
    )
}

async fn get_invocation_logs(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
    Query(params): Query<InvocationLogsParams>,
) -> ApiResult<Response> {
    let instance = format!("/api/v1/invocations/{raw_id}/logs");
    let inv_id: InvocationId = raw_id.parse().map_err(|err| {
        ProblemDetails::bad_request(format!("invalid invocation id '{raw_id}': {err}"))
            .with_instance(&instance)
    })?;

    if params.follow {
        if let Some(mut sub) = state.observability.subscribe_logs(&inv_id) {
            let sse_stream = stream! {
                while let Some(ev) = sub.recv().await {
                    match ev {
                        LogStreamEvent::Frame(entry) => {
                            let data = serde_json::to_string(&entry).unwrap_or_else(|_| "{}".to_owned());
                            yield Ok::<Event, Infallible>(
                                Event::default()
                                    .id(entry.seq.to_string())
                                    .event("log")
                                    .data(data)
                            );
                        }
                        LogStreamEvent::Lagged { skipped } => {
                            let data = json!({ "skipped": skipped }).to_string();
                            yield Ok(Event::default().event("lagged").data(data));
                        }
                        LogStreamEvent::EndOfStream => {
                            yield Ok(Event::default().event("end").data("{}"));
                            break;
                        }
                    }
                }
            };
            return Ok(Sse::new(sse_stream)
                .keep_alive(
                    KeepAlive::new()
                        .interval(Duration::from_secs(SSE_KEEPALIVE_SECS))
                        .text("keep-alive"),
                )
                .into_response());
        }

        // Fall back to archived gzipped logs as a finite SSE sequence if invocation already finished
        if let Some(entries) = load_archived_log_entries(&state, &inv_id).await? {
            let sse_stream = stream! {
                for entry in entries {
                    let data = serde_json::to_string(&entry).unwrap_or_else(|_| "{}".to_owned());
                    yield Ok::<Event, Infallible>(
                        Event::default()
                            .id(entry.seq.to_string())
                            .event("log")
                            .data(data)
                    );
                }
                yield Ok(Event::default().event("end").data("{}"));
            };
            return Ok(Sse::new(sse_stream).into_response());
        }

        return Err(
            ProblemDetails::not_found(format!("no logs found for invocation '{inv_id}'"))
                .with_instance(&instance)
                .into(),
        );
    }

    // Non-follow snapshot mode: prefer live replay ring, then archived gzipped Object Store artifact
    if let Some(entries) = state.observability.log_bus().snapshot_replay(&inv_id) {
        let live = state.observability.log_bus().is_live(&inv_id);
        return Ok(Json(InvocationLogsResponse {
            invocation_id: inv_id,
            live,
            entries,
        })
        .into_response());
    }

    if let Some(entries) = load_archived_log_entries(&state, &inv_id).await? {
        return Ok(Json(InvocationLogsResponse {
            invocation_id: inv_id,
            live: false,
            entries,
        })
        .into_response());
    }

    Err(
        ProblemDetails::not_found(format!("no logs found for invocation '{inv_id}'"))
            .with_instance(&instance)
            .into(),
    )
}

async fn load_archived_log_entries(
    state: &AppState,
    inv_id: &InvocationId,
) -> ApiResult<Option<Vec<LogEntry>>> {
    let Some(inv) = state
        .state
        .get_invocation(inv_id)
        .await
        .map_err(|err| ProblemDetails::internal(err.to_string()))?
    else {
        return Ok(None);
    };

    let key_str = format!("runs/{}/{inv_id}/logs.txt.gz", inv.flow_run_id);
    let key =
        ObjectKey::parse(&key_str).map_err(|err| ProblemDetails::internal(err.to_string()))?;
    let gz_bytes = match state.objects.get(&key).await {
        Ok(bytes) => bytes,
        Err(err) if err.is_not_found() => return Ok(Some(Vec::new())),
        Err(err) => return Err(ProblemDetails::internal(err.to_string()).into()),
    };

    let text = decompress_archived_log(&gz_bytes, MAX_ARCHIVED_LOG_BYTES).map_err(|err| {
        ProblemDetails::internal(format!("failed decompressing archived log artifact: {err}"))
    })?;

    let mut entries = Vec::new();
    for (idx, line) in text.split_inclusive('\n').enumerate() {
        entries.push(LogEntry {
            invocation_id: inv_id.clone(),
            stream: LogStreamKind::Stdout,
            seq: u64::try_from(idx + 1).unwrap_or(u64::MAX),
            ts_ms: u64::try_from(inv.created_at.timestamp_millis().max(0)).unwrap_or(0),
            text: line.to_owned(),
        });
    }
    Ok(Some(entries))
}

/// Inflates a gzip log archive, keeping at most `max_bytes` and replacing invalid UTF-8.
fn decompress_archived_log(gz_bytes: &[u8], max_bytes: u64) -> std::io::Result<String> {
    let mut raw = Vec::new();
    GzDecoder::new(gz_bytes)
        .take(max_bytes)
        .read_to_end(&mut raw)?;
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

fn parse_rfc3339(raw: &str, name: &str) -> ApiResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|err| {
            ProblemDetails::bad_request(format!("invalid '{name}' RFC 3339 timestamp: {err}"))
                .with_instance("/api/v1/observability/timeseries")
                .into()
        })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn archived_log_decompression_stops_at_the_byte_cap() {
        let archive = gzip(&[b'a'; 4096]);

        let text = decompress_archived_log(&archive, 100).unwrap();

        assert_eq!(text.len(), 100);
    }

    #[test]
    fn archived_log_decompression_keeps_small_logs_whole() {
        let archive = gzip(b"line one\nline two\n");

        let text = decompress_archived_log(&archive, 1024).unwrap();

        assert_eq!(text, "line one\nline two\n");
    }

    #[test]
    fn archived_log_decompression_replaces_invalid_utf8() {
        let archive = gzip(&[b'o', b'k', 0xFF]);

        let text = decompress_archived_log(&archive, 1024).unwrap();

        assert_eq!(text, "ok\u{FFFD}");
    }

    #[test]
    fn timeseries_step_maps_to_the_rollup_resolution_served() {
        assert_eq!(effective_timeseries_step(1), 60);
        assert_eq!(effective_timeseries_step(3599), 60);
        assert_eq!(effective_timeseries_step(3600), 3600);
        assert_eq!(effective_timeseries_step(86_400), 3600);
    }
}
