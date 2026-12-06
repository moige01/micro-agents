//! Isolated Port `5004` log streaming, redaction, live fan-out bus, and `10 MiB` spooling.
//!
//! Reads CBOR log frames, scrubs `ma_sec_*` Sentinel Tokens and bound raw secrets, broadcasts
//! live frames with ring-buffer replay and explicit `Lagged(n)` gap notices, and archives gzipped
//! `1 MiB` head + `9 MiB` rolling tail logs to the Object Store without deadlocking guests.

use std::collections::{HashMap, VecDeque};
use std::fmt::{self, Debug, Formatter};
use std::io::Write;
use std::sync::Arc;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use ma_core::domain::{scrub_sentinel_tokens, scrub_sentinel_tokens_in_json};
use ma_core::ids::{FlowRunId, InvocationId, ObjectKey};
use ma_core::manifest::CliProfile;
use ma_core::traits::{ObjectMeta, ObjectStore};
use ma_proto::{LogFrame, LogStreamKind, MAX_LOG_FRAME_LEN, read_frame_limited_async};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::AsyncRead;
use tokio::sync::broadcast;

use crate::ObsError;
use crate::llm_usage::{CliLlmUsageReport, extract_cli_llm_usage};

/// Default preserved head size (`1 MiB`) before rolling tail truncation.
pub const DEFAULT_LOG_HEAD_BYTES: usize = 1024 * 1024;

/// Default preserved rolling tail size (`9 MiB`) after the head region.
pub const DEFAULT_LOG_TAIL_BYTES: usize = 9 * 1024 * 1024;

/// Default total uncompressed log spool ceiling (`10 MiB` = `1 MiB` head + `9 MiB` rolling tail).
pub const DEFAULT_LOG_SPOOL_MAX_BYTES: usize = DEFAULT_LOG_HEAD_BYTES + DEFAULT_LOG_TAIL_BYTES;

/// Default per-Invocation replay ring buffer capacity in frames.
pub const DEFAULT_REPLAY_RING_FRAMES: usize = 256;

/// Default live `tokio::sync::broadcast` channel capacity per Invocation.
pub const DEFAULT_BROADCAST_CAPACITY: usize = 512;

/// Default maximum number of Invocations retained in the in-memory [`LogBus`].
pub const DEFAULT_MAX_TRACKED_INVOCATIONS: usize = 256;

/// Maximum redacted stdout bytes retained in memory for host `cli_profile` JSON/usage parsing (`2 MiB`).
const MAX_STDOUT_PARSE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum redacted log tail bytes returned for `DiagnosticBundle` capture (`64 KiB`).
const DIAGNOSTIC_LOG_TAIL_BYTES: usize = 64 * 1024;

/// Marker inserted between the preserved head and rolling tail when a log stream exceeds the cap.
pub const TRUNCATION_MARKER: &[u8] =
    b"\n--- [micro-agents: log truncated to 1 MiB head + 9 MiB rolling tail] ---\n";

/// Configuration for the bounded [`HeadTailLogSpool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogSpoolConfig {
    /// Bytes preserved verbatim at the beginning of the log stream.
    pub head_bytes: usize,
    /// Rolling tail bytes preserved at the end of the log stream.
    pub tail_bytes: usize,
}

impl Default for LogSpoolConfig {
    fn default() -> Self {
        Self {
            head_bytes: DEFAULT_LOG_HEAD_BYTES,
            tail_bytes: DEFAULT_LOG_TAIL_BYTES,
        }
    }
}

impl LogSpoolConfig {
    /// Returns the combined maximum uncompressed spool capacity in bytes.
    #[must_use]
    pub const fn max_bytes(self) -> usize {
        self.head_bytes.saturating_add(self.tail_bytes)
    }
}

/// Configuration for the in-memory [`LogBus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogBusConfig {
    /// `tokio::sync::broadcast` channel capacity per Invocation.
    pub broadcast_capacity: usize,
    /// Bounded replay ring capacity in frames per Invocation.
    pub replay_ring_frames: usize,
    /// Maximum Invocations retained in the bus before evicting the oldest finished stream.
    pub max_tracked_invocations: usize,
}

impl Default for LogBusConfig {
    fn default() -> Self {
        Self {
            broadcast_capacity: DEFAULT_BROADCAST_CAPACITY,
            replay_ring_frames: DEFAULT_REPLAY_RING_FRAMES,
            max_tracked_invocations: DEFAULT_MAX_TRACKED_INVOCATIONS,
        }
    }
}

/// Single redacted Port `5004` log frame emitted over the live fan-out bus and SSE streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// Owning Invocation identifier.
    pub invocation_id: InvocationId,
    /// Originating stream (`stdout` or `stderr`).
    pub stream: LogStreamKind,
    /// Monotonically increasing guest sequence number.
    pub seq: u64,
    /// Guest timestamp in Unix epoch milliseconds.
    pub ts_ms: u64,
    /// UTF-8 (lossy) log text scrubbed of `ma_sec_*` Sentinel Tokens and bound raw secrets.
    pub text: String,
}

/// Event yielded by a [`LogSubscription`] on live attach or SSE streaming.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum LogStreamEvent {
    /// Redacted log chunk from Port `5004`.
    Frame(LogEntry),
    /// Explicit gap notice emitted when a slow consumer lags behind the live broadcast ring.
    Lagged {
        /// Number of frames dropped from this consumer's live stream.
        skipped: u64,
    },
    /// Terminal sentinel indicating the Invocation's Port `5004` log stream closed cleanly.
    EndOfStream,
}

struct InvocationChannel {
    replay: VecDeque<LogEntry>,
    replay_cap: usize,
    tx: broadcast::Sender<LogStreamEvent>,
    finished: bool,
}

struct LogBusInner {
    config: LogBusConfig,
    channels: HashMap<InvocationId, InvocationChannel>,
    order: VecDeque<InvocationId>,
}

/// In-memory live fan-out bus powering `micro-agents logs -f` and `/api/v1/invocations/{id}/logs`.
#[derive(Clone)]
pub struct LogBus {
    inner: Arc<RwLock<LogBusInner>>,
}

impl Debug for LogBus {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let guard = self.inner.read();
        f.debug_struct("LogBus")
            .field("config", &guard.config)
            .field("tracked_invocations", &guard.channels.len())
            .finish()
    }
}

impl Default for LogBus {
    fn default() -> Self {
        Self::new(LogBusConfig::default())
    }
}

impl LogBus {
    /// Creates a new [`LogBus`] with the provided bounded ring and broadcast configuration.
    #[must_use]
    pub fn new(config: LogBusConfig) -> Self {
        let safe_config = LogBusConfig {
            broadcast_capacity: config.broadcast_capacity.max(1),
            replay_ring_frames: config.replay_ring_frames.max(1),
            max_tracked_invocations: config.max_tracked_invocations.max(1),
        };
        Self {
            inner: Arc::new(RwLock::new(LogBusInner {
                config: safe_config,
                channels: HashMap::new(),
                order: VecDeque::new(),
            })),
        }
    }

    /// Registers a live Invocation log stream and returns a scoped [`LogPublisher`].
    #[must_use]
    pub fn register(&self, invocation_id: InvocationId) -> LogPublisher {
        let mut guard = self.inner.write();
        if !guard.channels.contains_key(&invocation_id) {
            let (tx, _rx) = broadcast::channel(guard.config.broadcast_capacity);
            let replay_cap = guard.config.replay_ring_frames;
            guard.channels.insert(
                invocation_id.clone(),
                InvocationChannel {
                    replay: VecDeque::with_capacity(replay_cap.min(64)),
                    replay_cap,
                    tx,
                    finished: false,
                },
            );
            guard.order.push_back(invocation_id.clone());
            evict_if_needed(&mut guard);
        }
        LogPublisher {
            bus: self.clone(),
            invocation_id,
        }
    }

    /// Publishes a redacted [`LogEntry`] into the Invocation's replay ring and live subscribers.
    pub fn publish(&self, entry: LogEntry) {
        let mut guard = self.inner.write();
        let broadcast_capacity = guard.config.broadcast_capacity;
        let replay_cap = guard.config.replay_ring_frames;
        let entry_inv = entry.invocation_id.clone();
        let channel = guard.channels.entry(entry_inv.clone()).or_insert_with(|| {
            let (tx, _rx) = broadcast::channel(broadcast_capacity);
            InvocationChannel {
                replay: VecDeque::with_capacity(replay_cap.min(64)),
                replay_cap,
                tx,
                finished: false,
            }
        });
        if channel.replay.len() >= channel.replay_cap {
            let _ = channel.replay.pop_front();
        }
        channel.replay.push_back(entry.clone());
        let _ = channel.tx.send(LogStreamEvent::Frame(entry));
        if !guard.order.contains(&entry_inv) {
            guard.order.push_back(entry_inv);
            evict_if_needed(&mut guard);
        }
    }

    /// Marks an Invocation's log stream as finished and broadcasts [`LogStreamEvent::EndOfStream`].
    pub fn finish(&self, invocation_id: &InvocationId) {
        let mut guard = self.inner.write();
        if let Some(channel) = guard.channels.get_mut(invocation_id)
            && !channel.finished
        {
            channel.finished = true;
            let _ = channel.tx.send(LogStreamEvent::EndOfStream);
        }
    }

    /// Subscribes to `invocation_id`, returning buffered replay frames followed by live frames.
    #[must_use]
    pub fn subscribe(&self, invocation_id: &InvocationId) -> Option<LogSubscription> {
        let guard = self.inner.read();
        let channel = guard.channels.get(invocation_id)?;
        let replay: VecDeque<LogEntry> = channel.replay.clone();
        let last_replay_seq = replay.back().map(|e| e.seq);
        let rx = if channel.finished {
            None
        } else {
            Some(channel.tx.subscribe())
        };
        Some(LogSubscription {
            replay,
            last_replay_seq,
            rx,
            finished: channel.finished,
            emitted_eos: false,
        })
    }

    /// Returns a point-in-time snapshot of buffered replay frames for `invocation_id`.
    #[must_use]
    pub fn snapshot_replay(&self, invocation_id: &InvocationId) -> Option<Vec<LogEntry>> {
        let guard = self.inner.read();
        let channel = guard.channels.get(invocation_id)?;
        Some(channel.replay.iter().cloned().collect())
    }

    /// Returns `true` when `invocation_id` has an active (unfinished) live log stream.
    #[must_use]
    pub fn is_live(&self, invocation_id: &InvocationId) -> bool {
        let guard = self.inner.read();
        guard
            .channels
            .get(invocation_id)
            .is_some_and(|ch| !ch.finished)
    }
}

fn evict_if_needed(inner: &mut LogBusInner) {
    while inner.channels.len() > inner.config.max_tracked_invocations {
        let Some(pos) = inner
            .order
            .iter()
            .position(|id| inner.channels.get(id).is_some_and(|ch| ch.finished))
        else {
            break;
        };
        if let Some(evicted_id) = inner.order.remove(pos) {
            inner.channels.remove(&evicted_id);
        }
    }
}

/// Scoped publisher handle for pushing redacted frames for one Invocation into a [`LogBus`].
#[derive(Debug, Clone)]
pub struct LogPublisher {
    bus: LogBus,
    invocation_id: InvocationId,
}

impl LogPublisher {
    /// Publishes one redacted log frame for this Invocation.
    pub fn publish_frame(&self, stream: LogStreamKind, seq: u64, ts_ms: u64, text: String) {
        self.bus.publish(LogEntry {
            invocation_id: self.invocation_id.clone(),
            stream,
            seq,
            ts_ms,
            text,
        });
    }

    /// Signals that this Invocation's Port `5004` stream has closed.
    pub fn finish(&self) {
        self.bus.finish(&self.invocation_id);
    }
}

/// Live log stream subscription with ring-buffer replay and explicit [`LogStreamEvent::Lagged`] notices.
pub struct LogSubscription {
    replay: VecDeque<LogEntry>,
    last_replay_seq: Option<u64>,
    rx: Option<broadcast::Receiver<LogStreamEvent>>,
    finished: bool,
    emitted_eos: bool,
}

impl Debug for LogSubscription {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogSubscription")
            .field("replay_remaining", &self.replay.len())
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl LogSubscription {
    /// Receives the next replay or live [`LogStreamEvent`], returning `None` after stream completion.
    pub async fn recv(&mut self) -> Option<LogStreamEvent> {
        if let Some(entry) = self.replay.pop_front() {
            return Some(LogStreamEvent::Frame(entry));
        }
        if self.finished {
            if !self.emitted_eos {
                self.emitted_eos = true;
                return Some(LogStreamEvent::EndOfStream);
            }
            return None;
        }
        let rx = self.rx.as_mut()?;
        loop {
            match rx.recv().await {
                Ok(LogStreamEvent::Frame(entry)) => {
                    if self
                        .last_replay_seq
                        .is_some_and(|last_seq| entry.seq <= last_seq)
                    {
                        continue;
                    }
                    return Some(LogStreamEvent::Frame(entry));
                }
                Ok(LogStreamEvent::Lagged { skipped })
                | Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    return Some(LogStreamEvent::Lagged { skipped });
                }
                Ok(LogStreamEvent::EndOfStream) => {
                    self.finished = true;
                    self.emitted_eos = true;
                    return Some(LogStreamEvent::EndOfStream);
                }
                Err(broadcast::error::RecvError::Closed) => {
                    self.finished = true;
                    if !self.emitted_eos {
                        self.emitted_eos = true;
                        return Some(LogStreamEvent::EndOfStream);
                    }
                    return None;
                }
            }
        }
    }
}

/// Bounded log spool retaining `head_bytes` (`1 MiB`) + rolling `tail_bytes` (`9 MiB`) with
/// truncation marker while accepting unlimited drained input without blocking.
#[derive(Debug, Clone)]
pub struct HeadTailLogSpool {
    config: LogSpoolConfig,
    head: Vec<u8>,
    tail: VecDeque<u8>,
    total_bytes: u64,
    dropped_bytes: u64,
    truncated: bool,
}

impl Default for HeadTailLogSpool {
    fn default() -> Self {
        Self::new(LogSpoolConfig::default())
    }
}

impl HeadTailLogSpool {
    /// Creates an empty [`HeadTailLogSpool`] enforcing `config`.
    #[must_use]
    pub fn new(config: LogSpoolConfig) -> Self {
        Self {
            config,
            head: Vec::new(),
            tail: VecDeque::new(),
            total_bytes: 0,
            dropped_bytes: 0,
            truncated: false,
        }
    }

    /// Appends `chunk` into the head+tail buffer, rolling the tail once the configured cap is crossed.
    pub fn push(&mut self, mut chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        self.total_bytes = self
            .total_bytes
            .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));

        if self.head.len() < self.config.head_bytes {
            let take = (self.config.head_bytes - self.head.len()).min(chunk.len());
            self.head.extend_from_slice(&chunk[..take]);
            chunk = &chunk[take..];
        }
        if chunk.is_empty() {
            return;
        }

        if self.config.tail_bytes == 0 {
            self.truncated = true;
            self.dropped_bytes = self
                .dropped_bytes
                .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            return;
        }

        let effective_truncated_tail_cap = self
            .config
            .tail_bytes
            .saturating_sub(TRUNCATION_MARKER.len());

        if !self.truncated && self.tail.len().saturating_add(chunk.len()) <= self.config.tail_bytes
        {
            self.tail.extend(chunk.iter().copied());
            return;
        }

        self.truncated = true;
        if effective_truncated_tail_cap == 0 {
            let prev = self.tail.len();
            self.tail.clear();
            self.dropped_bytes = self
                .dropped_bytes
                .saturating_add(u64::try_from(prev + chunk.len()).unwrap_or(u64::MAX));
            return;
        }

        if chunk.len() >= effective_truncated_tail_cap {
            let prev = self.tail.len();
            let skip = chunk.len() - effective_truncated_tail_cap;
            self.tail.clear();
            self.tail.extend(chunk[skip..].iter().copied());
            self.dropped_bytes = self
                .dropped_bytes
                .saturating_add(u64::try_from(prev + skip).unwrap_or(u64::MAX));
            return;
        }

        let target_before_push = effective_truncated_tail_cap - chunk.len();
        if self.tail.len() > target_before_push {
            let excess = self.tail.len() - target_before_push;
            self.tail.drain(..excess);
            self.dropped_bytes = self
                .dropped_bytes
                .saturating_add(u64::try_from(excess).unwrap_or(u64::MAX));
        }
        self.tail.extend(chunk.iter().copied());
    }

    /// Returns total uncompressed bytes received before any truncation.
    #[must_use]
    pub const fn total_bytes_received(&self) -> u64 {
        self.total_bytes
    }

    /// Returns `true` when incoming bytes exceeded the configured head+tail cap.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Returns the number of middle bytes dropped from the spooled log artifact.
    #[must_use]
    pub const fn dropped_bytes(&self) -> u64 {
        self.dropped_bytes
    }

    /// Materializes the bounded uncompressed log bytes (`<= head_bytes + tail_bytes`).
    #[must_use]
    pub fn materialize(&self) -> Vec<u8> {
        let extra = if self.truncated {
            TRUNCATION_MARKER.len()
        } else {
            0
        };
        let mut out = Vec::with_capacity(self.head.len() + extra + self.tail.len());
        out.extend_from_slice(&self.head);
        if self.truncated {
            out.extend_from_slice(TRUNCATION_MARKER);
        }
        let (a, b) = self.tail.as_slices();
        out.extend_from_slice(a);
        out.extend_from_slice(b);
        out
    }

    /// Compresses the materialized bounded log bytes using gzip.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if gzip encoding fails.
    pub fn materialize_gzip(&self) -> Result<Vec<u8>, ObsError> {
        let plain = self.materialize();
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&plain)?;
        let compressed = encoder.finish()?;
        Ok(compressed)
    }

    /// Returns a bounded UTF-8 tail string suitable for persisting inside a `DiagnosticBundle`.
    #[must_use]
    pub fn diagnostic_tail(&self, max_bytes: usize) -> String {
        let plain = self.materialize();
        let start = plain.len().saturating_sub(max_bytes);
        String::from_utf8_lossy(&plain[start..]).into_owned()
    }
}

/// Output produced by the host `cli_profile` stdout parser hook.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CliStdoutResult {
    /// Structured JSON extracted for `output_mode: stdout_json` (scrubbed of `ma_sec_*`).
    pub stdout_json: Option<Value>,
    /// Numeric LLM token usage report extracted from the CLI envelope when present.
    pub llm_usage: Option<CliLlmUsageReport>,
}

/// Options controlling Port `5004` log ingestion, secret redaction, spooling, and stdout parsing.
#[derive(Debug, Clone)]
pub struct LogIngestOptions {
    /// Coding agent CLI profile used to parse structured stdout and token usage.
    pub cli_profile: CliProfile,
    /// Additional bound raw secret values to scrub alongside `ma_sec_*` Sentinel Tokens.
    pub extra_secrets: Vec<String>,
    /// Bounded head+tail Object Store spool configuration.
    pub spool: LogSpoolConfig,
}

impl Default for LogIngestOptions {
    fn default() -> Self {
        Self {
            cli_profile: CliProfile::Custom,
            extra_secrets: Vec::new(),
            spool: LogSpoolConfig::default(),
        }
    }
}

/// Summary returned after draining a Sandbox's Port `5004` log stream to EOF.
#[derive(Debug, Clone, PartialEq)]
pub struct Port5004IngestResult {
    /// Metadata of the compressed gzipped log Artifact persisted in [`ObjectStore`].
    pub log_artifact: Option<ObjectMeta>,
    /// Total CBOR [`LogFrame`] messages drained from Port `5004`.
    pub total_frames: u64,
    /// Total redacted log bytes drained from Port `5004`.
    pub total_bytes: u64,
    /// `true` when log output exceeded the spool cap and middle bytes were truncated.
    pub truncated: bool,
    /// Number of middle bytes omitted from the archived log Artifact.
    pub dropped_bytes: u64,
    /// Host `cli_profile` stdout parsing output (`stdout_json` + `llm_usage`).
    pub stdout_parsed: CliStdoutResult,
    /// Bounded redacted log tail captured for `DiagnosticBundle` diagnostics.
    pub log_tail: String,
}

/// Redacts `ma_sec_*` Sentinel Tokens and any bound raw secrets from `input`.
#[must_use]
pub fn redact_log_text(input: &str, extra_secrets: &[String]) -> String {
    let mut scrubbed = scrub_sentinel_tokens(input);
    for secret in extra_secrets {
        if !secret.is_empty() && scrubbed.contains(secret.as_str()) {
            scrubbed = scrubbed.replace(secret.as_str(), "[REDACTED_SECRET]");
        }
    }
    scrubbed
}

/// Drains a Port `5004` CBOR [`LogFrame`] stream until EOF, redacting secrets, feeding [`LogBus`],
/// spooling a bounded gzipped Artifact to `object_store`, and driving the host `cli_profile` parser.
///
/// Always continues draining frames past the `10 MiB` spool cap so guest stdout/stderr pipes can
/// never deadlock.
///
/// # Errors
///
/// Returns [`ObsError`] on wire framing/CBOR corruption (other than clean EOF) or Object Store failure.
pub async fn ingest_port_5004_stream<R>(
    mut stream: R,
    flow_run_id: &FlowRunId,
    invocation_id: &InvocationId,
    bus: &LogBus,
    object_store: &dyn ObjectStore,
    options: LogIngestOptions,
) -> Result<Port5004IngestResult, ObsError>
where
    R: AsyncRead + Unpin + Send,
{
    let publisher = bus.register(invocation_id.clone());
    let mut spool = HeadTailLogSpool::new(options.spool);
    let mut stdout_parse_buf = VecDeque::<u8>::new();
    let mut total_frames = 0_u64;

    loop {
        match read_frame_limited_async::<_, LogFrame>(&mut stream, MAX_LOG_FRAME_LEN).await {
            Ok(frame) => {
                total_frames = total_frames.saturating_add(1);
                let raw_text = String::from_utf8_lossy(&frame.data);
                let redacted = redact_log_text(&raw_text, &options.extra_secrets);

                publisher.publish_frame(frame.stream, frame.seq, frame.ts_ms, redacted.clone());
                spool.push(redacted.as_bytes());

                if frame.stream == LogStreamKind::Stdout {
                    append_bounded_tail(
                        &mut stdout_parse_buf,
                        redacted.as_bytes(),
                        MAX_STDOUT_PARSE_BYTES,
                    );
                }
            }
            Err(err) if err.is_eof() => break,
            Err(err) => {
                publisher.finish();
                return Err(ObsError::from(err));
            }
        }
    }

    publisher.finish();

    let stdout_str = {
        let mut bytes = Vec::with_capacity(stdout_parse_buf.len());
        let (a, b) = stdout_parse_buf.as_slices();
        bytes.extend_from_slice(a);
        bytes.extend_from_slice(b);
        String::from_utf8_lossy(&bytes).into_owned()
    };

    let stdout_parsed = parse_cli_stdout(options.cli_profile, &stdout_str);
    let log_tail = spool.diagnostic_tail(DIAGNOSTIC_LOG_TAIL_BYTES);

    let log_artifact = if total_frames > 0 {
        let gz = spool.materialize_gzip()?;
        let key_str = format!("runs/{flow_run_id}/{invocation_id}/logs.txt.gz");
        let key = ObjectKey::parse(&key_str)
            .map_err(|err| ObsError::invalid_input(format!("invalid log artifact key: {err}")))?;
        let meta = object_store.put(&key, Bytes::from(gz)).await?;
        Some(meta)
    } else {
        None
    };

    Ok(Port5004IngestResult {
        log_artifact,
        total_frames,
        total_bytes: spool.total_bytes_received(),
        truncated: spool.is_truncated(),
        dropped_bytes: spool.dropped_bytes(),
        stdout_parsed,
        log_tail,
    })
}

/// Parses both structured `stdout_json` (scrubbed of `ma_sec_*`) and `llm_usage` from redacted stdout.
#[must_use]
pub fn parse_cli_stdout(profile: CliProfile, redacted_stdout: &str) -> CliStdoutResult {
    let llm_usage = extract_cli_llm_usage(profile, redacted_stdout);
    let mut stdout_json = extract_stdout_json_value(profile, redacted_stdout);
    if let Some(ref mut val) = stdout_json {
        scrub_sentinel_tokens_in_json(val);
    }
    CliStdoutResult {
        stdout_json,
        llm_usage,
    }
}

fn append_bounded_tail(buf: &mut VecDeque<u8>, bytes: &[u8], cap: usize) {
    if cap == 0 || bytes.is_empty() {
        return;
    }
    if bytes.len() >= cap {
        buf.clear();
        buf.extend(bytes[bytes.len() - cap..].iter().copied());
        return;
    }
    let overflow = buf.len().saturating_add(bytes.len()).saturating_sub(cap);
    if overflow > 0 {
        buf.drain(..overflow);
    }
    buf.extend(bytes.iter().copied());
}

fn extract_stdout_json_value(profile: CliProfile, raw_stdout: &str) -> Option<Value> {
    let trimmed = raw_stdout.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
        return Some(unwrap_cli_envelope(profile, parsed));
    }
    for line in trimmed.lines().rev() {
        let candidate = line.trim();
        if candidate.is_empty() {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(candidate) {
            return Some(unwrap_cli_envelope(profile, parsed));
        }
    }
    None
}

fn unwrap_cli_envelope(profile: CliProfile, value: Value) -> Value {
    if !matches!(
        profile,
        CliProfile::Claude | CliProfile::Codex | CliProfile::Opencode
    ) {
        return value;
    }
    let Some(obj) = value.as_object() else {
        return value;
    };
    if let Some(structured) = obj.get("structured_output")
        && !structured.is_null()
    {
        return structured.clone();
    }
    if obj.get("type").and_then(Value::as_str) == Some("result")
        && let Some(result_val) = obj.get("result")
    {
        if let Some(result_str) = result_val.as_str()
            && let Ok(inner) = serde_json::from_str::<Value>(result_str)
        {
            return inner;
        }
        if result_val.is_object() || result_val.is_array() {
            return result_val.clone();
        }
    }
    value
}
