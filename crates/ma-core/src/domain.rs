//! Canonical domain models, failure taxonomy, lifecycle timings, and secret redaction.

use std::fmt::{self, Debug, Formatter};
use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::ids::{
    ActionId, AlertId, ArtifactId, BundleDigest, FlowRunId, InvocationId, ObjectKey, SandboxId,
    TriggerEventId,
};

/// Canonical high-level failure classification across all Runtime subsystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    /// Host or hypervisor infrastructure failure (VMM crash, boot/heartbeat timeout, image prep).
    Infra,
    /// Resource quota or limit breach (`oom_killed`, `execution_timeout`, `artifact_quota_exceeded`).
    Resource,
    /// Coding agent CLI failure (`non_zero_exit`, `invalid_output`).
    Agent,
    /// Security or egress policy violation (`sentinel_exfiltration`).
    Policy,
    /// External Connector or workspace repository failure (`workspace_prep_failed`).
    Connector,
    /// Deliberate cancellation (`superseded`, `user_cancelled`).
    Cancelled,
}

/// Canonical machine-readable failure codes paired with [`FailureClass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureCode {
    /// OCI rootfs image preparation failed.
    ImagePrepFailed,
    /// Host workspace mirror or block snapshot preparation failed.
    WorkspacePrepFailed,
    /// `MicroVM` did not emit `Ready` before `boot_timeout`.
    BootTimeout,
    /// Guest stopped sending `Heartbeat` frames past `heartbeat_timeout`.
    HeartbeatTimeout,
    /// VMM child process exited abnormally or crashed.
    VmmCrashed,
    /// Daemon received `SIGTERM` during an active invocation.
    DaemonInterrupted,
    /// Sandbox cgroup triggered OOM kill.
    OomKilled,
    /// Agent CLI exceeded its configured execution timeout.
    ExecutionTimeout,
    /// Harvested output or artifacts exceeded configured wire quotas.
    ArtifactQuotaExceeded,
    /// Agent CLI exited with a non-zero exit code or signal.
    NonZeroExit,
    /// Agent output was missing, malformed JSON, or violated `output_schema`.
    InvalidOutput,
    /// Agent attempted to send a `ma_sec_*` Sentinel Token to an unauthorized host.
    SentinelExfiltration,
    /// Flow Run was superseded by a newer event under `cancel_in_progress`.
    Superseded,
    /// Operator explicitly cancelled the Flow Run.
    UserCancelled,
    /// Unexpected internal runtime error.
    InternalError,
}

/// Seven lifecycle phase durations recorded per Invocation in milliseconds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseTimings {
    /// Time spent queued waiting for scheduler admission.
    pub queue_wait_ms: Option<u64>,
    /// Pre-reservation OCI rootfs preparation time.
    pub image_prep_ms: Option<u64>,
    /// Pre-reservation git/local workspace snapshot preparation time.
    pub workspace_prep_ms: Option<u64>,
    /// Sandbox boot + `Prepare` + `Stage` time until `Exec` begins.
    pub boot_ms: Option<u64>,
    /// Agent CLI execution time until `Exited`.
    pub exec_ms: Option<u64>,
    /// Port `5005` harvest and output validation time.
    pub harvest_ms: Option<u64>,
    /// Graceful shutdown, VMM reap, and scratch cleanup time.
    pub teardown_ms: Option<u64>,
}

/// Bounded failure diagnostic bundle persisted on abnormal Invocation termination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticBundle {
    /// Failing Invocation identifier.
    pub invocation_id: InvocationId,
    /// Owning Flow Run identifier.
    pub flow_run_id: FlowRunId,
    /// Canonical failure class.
    pub failure_class: FailureClass,
    /// Canonical failure code.
    pub failure_code: FailureCode,
    /// Agent process exit code when available.
    pub exit_code: Option<i32>,
    /// Agent process termination signal when available.
    pub signal: Option<i32>,
    /// Whether the sandbox cgroup reported an OOM kill.
    pub oom_killed: bool,
    /// Peak cgroup memory usage in bytes when available.
    pub cgroup_memory_peak_bytes: Option<u64>,
    /// Bounded VMM console tail output.
    pub vmm_console_tail: String,
    /// Bounded scrubbed agent stdout/stderr log tail.
    pub log_tail: String,
    /// Recent Credential Proxy egress denials for this sandbox.
    pub recent_egress_denials: Vec<String>,
    /// Lifecycle phase durations observed prior to termination.
    pub phase_timings: PhaseTimings,
    /// Human-readable error detail explaining the failure.
    pub detail: String,
    /// Timestamp when the diagnostic bundle was captured.
    pub captured_at: DateTime<Utc>,
}

/// Canonical normalized Trigger Event envelope emitted by Connectors or local ingest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriggerEvent {
    /// Unique Trigger Event identifier.
    pub id: TriggerEventId,
    /// Trigger manifest name (for example `github-pr` or `manual`).
    pub trigger: String,
    /// Connector name (for example `github`, `gitlab`, `http`, `manual`).
    pub connector: String,
    /// Canonical event type (for example `vcs.pr.synchronized`), serialized as `"type"`.
    #[serde(rename = "type")]
    pub event_type: String,
    /// Timestamp when the event occurred.
    pub occurred_at: DateTime<Utc>,
    /// Semantic deduplication key.
    pub idempotency_key: String,
    /// Concurrency group key for `cancel_in_progress` / `queue`.
    pub concurrency_key: String,
    /// Optional provider-supplied delivery identifier (for example `X-GitHub-Delivery`).
    pub provider_delivery_id: Option<String>,
    /// Normalized provider-independent payload fields.
    pub data: Value,
    /// Raw unmodified provider payload.
    pub raw: Value,
}

/// Lifecycle state of a persisted Flow Run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowRunStatus {
    /// Waiting to begin execution.
    Queued,
    /// Actively executing steps.
    Running,
    /// Paused awaiting human approval on an Action.
    WaitingApproval,
    /// Completed successfully.
    Succeeded,
    /// Terminated due to a step or action failure.
    Failed,
    /// Cancelled by operator or superseded by `cancel_in_progress`.
    Cancelled,
    /// Rejected due to `max_queue_depth` backpressure.
    RejectedCapacity,
    /// Interrupted by daemon shutdown (`SIGTERM`).
    Interrupted,
}

impl FlowRunStatus {
    /// Returns `true` when the Flow Run has reached a terminal state.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded
                | Self::Failed
                | Self::Cancelled
                | Self::RejectedCapacity
                | Self::Interrupted
        )
    }
}

/// Lifecycle state of a persisted Micro Agent Invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvocationStatus {
    /// Queued in the scheduler.
    Queued,
    /// Preparing OCI image or Workspace block image.
    Preparing,
    /// Executing inside a Sandbox.
    Running,
    /// Exited `0` with schema-validated output.
    Succeeded,
    /// Failed with a canonical `(failure_class, failure_code)`.
    Failed,
    /// Cancelled before completion.
    Cancelled,
    /// Exceeded its configured execution timeout.
    TimedOut,
    /// Interrupted by daemon shutdown.
    Interrupted,
}

/// Lifecycle state of a host-executed Action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    /// Created and ready for dispatch.
    Pending,
    /// Awaiting explicit operator approval.
    WaitingApproval,
    /// Approved by an operator and queued for host execution.
    Approved,
    /// Rejected by an operator (non-retried).
    Rejected,
    /// Approval wait window expired before operator decision (non-retried).
    TimedOut,
    /// Currently executing against the external Connector.
    Executing,
    /// Completed successfully.
    Succeeded,
    /// Failed during execution.
    Failed,
    /// Cancelled or superseded before execution.
    Cancelled,
}

impl ActionStatus {
    /// Returns `true` when the Action has reached a terminal state.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Rejected | Self::TimedOut | Self::Succeeded | Self::Failed | Self::Cancelled
        )
    }
}

/// Persisted Flow Run state record in `state/runtime.db`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowRunRecord {
    /// Unique Flow Run identifier.
    pub id: FlowRunId,
    /// Flow manifest name.
    pub flow_name: String,
    /// Immutable manifest bundle digest pinned when the Flow Run was created.
    pub bundle_digest: BundleDigest,
    /// Trigger Event identifier that initiated this run (when triggered via an event).
    pub trigger_event_id: Option<TriggerEventId>,
    /// Current Flow Run status.
    pub status: FlowRunStatus,
    /// Optional concurrency group key.
    pub concurrency_key: Option<String>,
    /// Initial input payload JSON supplied to the Flow Run.
    pub input_json: Value,
    /// Final validated output JSON produced by the Flow Run (when succeeded).
    pub output_json: Option<Value>,
    /// Failure class when status is `failed` / `cancelled` / `interrupted`.
    pub failure_class: Option<FailureClass>,
    /// Failure code when status is `failed` / `cancelled` / `interrupted`.
    pub failure_code: Option<FailureCode>,
    /// Human-readable error summary when failed.
    pub error_message: Option<String>,
    /// W3C trace identifier minted by the host Runtime.
    pub trace_id: String,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Start timestamp.
    pub started_at: Option<DateTime<Utc>>,
    /// Terminal completion timestamp.
    pub finished_at: Option<DateTime<Utc>>,
}

/// Reconciled per-Invocation dual-source LLM token telemetry summary (strictly numeric).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvocationLlmUsage {
    /// Authoritative telemetry source (`"cli_profile"`, `"credential_proxy"`, or `"none"`).
    pub llm_usage_source: String,
    /// Optional model identifier associated with this usage summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Input / prompt tokens.
    pub input_tokens: u64,
    /// Output / completion tokens.
    pub output_tokens: u64,
    /// Cache-read input tokens.
    pub cache_read_tokens: u64,
    /// Cache-creation input tokens.
    pub cache_creation_tokens: u64,
    /// Sum of all token counters.
    pub total_tokens: u64,
    /// `true` when CLI and Credential Proxy totals diverged by more than `25%`.
    pub discrepancy_detected: bool,
    /// Relative discrepancy ratio when both sources reported counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discrepancy_ratio: Option<f64>,
    /// Optional estimated cost in USD when a matching model price is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_cost_usd: Option<f64>,
}

/// Persisted Micro Agent Invocation record in `state/runtime.db`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvocationRecord {
    /// Unique Invocation identifier.
    pub id: InvocationId,
    /// Owning Flow Run identifier.
    pub flow_run_id: FlowRunId,
    /// Parent Invocation identifier when spawned as a Consultation.
    pub parent_invocation_id: Option<InvocationId>,
    /// Flow step ID (or consultation binding name).
    pub step_id: String,
    /// Resolved Micro Agent name.
    pub agent_name: String,
    /// Resolved Micro Agent semver string.
    pub agent_version: String,
    /// Ephemeral Sandbox identifier assigned to this attempt.
    pub sandbox_id: Option<SandboxId>,
    /// 1-based attempt number.
    pub attempt: u32,
    /// Current Invocation status.
    pub status: InvocationStatus,
    /// Input JSON staged to `/run/input.json`.
    pub input_json: Value,
    /// Validated output JSON when succeeded.
    pub output_json: Option<Value>,
    /// Agent process exit code when observed.
    pub exit_code: Option<i32>,
    /// Agent termination signal when observed.
    pub signal: Option<i32>,
    /// Canonical failure class on failure.
    pub failure_class: Option<FailureClass>,
    /// Canonical failure code on failure.
    pub failure_code: Option<FailureCode>,
    /// Human-readable error summary on failure.
    pub error_message: Option<String>,
    /// Seven lifecycle phase durations.
    pub phase_timings: PhaseTimings,
    /// Object Store key of the Diagnostic Bundle when captured.
    pub diagnostic_bundle_key: Option<ObjectKey>,
    /// Reconciled dual-source LLM token usage summary when observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_usage: Option<InvocationLlmUsage>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Execution start timestamp.
    pub started_at: Option<DateTime<Utc>>,
    /// Terminal completion timestamp.
    pub finished_at: Option<DateTime<Utc>>,
}

/// Persisted Artifact metadata referencing an immutable Object Store blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRecord {
    /// Unique Artifact identifier.
    pub id: ArtifactId,
    /// Owning Flow Run identifier.
    pub flow_run_id: FlowRunId,
    /// Producing Invocation identifier.
    pub invocation_id: InvocationId,
    /// Logical path relative to the invocation (for example `output.json`, `artifacts/report.md`).
    pub path: String,
    /// Content-addressed Object Store key.
    pub object_key: ObjectKey,
    /// MIME media type.
    pub content_type: String,
    /// Payload size in bytes.
    pub size_bytes: u64,
    /// Lowercase hex SHA-256 digest of the stored bytes.
    pub sha256: String,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Persisted host-executed Action record in `state/runtime.db`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionRecord {
    /// Unique Action identifier.
    pub id: ActionId,
    /// Owning Flow Run identifier.
    pub flow_run_id: FlowRunId,
    /// Flow step ID.
    pub step_id: String,
    /// Connector name (for example `github`).
    pub connector: String,
    /// Capability identifier (for example `vcs.pr.create_review`).
    pub capability: String,
    /// Current Action lifecycle status.
    pub status: ActionStatus,
    /// Trusted host-bound target JSON.
    pub target_json: Value,
    /// Rendered parameter payload JSON.
    pub params_json: Value,
    /// Deterministic idempotency key.
    pub idempotency_key: String,
    /// Optional outcome JSON after execution.
    pub result_json: Option<Value>,
    /// Optional error message on failure.
    pub error_message: Option<String>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Persisted dead-letter record for failed webhook or trigger normalization.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeadLetterRecord {
    /// Dead-letter ULID identifier.
    pub id: String,
    /// Originating trigger name.
    pub trigger_name: String,
    /// Reason the payload could not be processed.
    pub reason: String,
    /// Raw captured payload JSON.
    pub payload_json: Value,
    /// Whether this dead-letter entry has been replayed.
    pub replayed: bool,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Persisted Runtime alert record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertRecord {
    /// Unique Alert identifier.
    pub id: AlertId,
    /// Alert code (for example `sentinel_exfiltration`, `spawn_breaker_open`).
    pub code: String,
    /// Severity level (`info`, `warning`, `critical`).
    pub severity: String,
    /// Human-readable alert message.
    pub message: String,
    /// Whether an operator has acknowledged this alert.
    pub acknowledged: bool,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Persisted Connector polling cursor (`ETag` / watermark).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorRecord {
    /// Trigger manifest name.
    pub trigger_name: String,
    /// Scoped resource key (for example repo slug).
    pub scope: String,
    /// Opaque cursor value (`ETag` or timestamp watermark).
    pub cursor: String,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Cursor-paginated list response shared across storage and API layers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    /// Items in the current page.
    pub items: Vec<T>,
    /// Opaque cursor for fetching the next page, if more items exist.
    pub next_cursor: Option<String>,
}

/// Query parameters for cursor-paginated Flow Run listing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListFilter {
    /// Optional Flow name filter.
    pub flow_name: Option<String>,
    /// Optional Flow Run status filter.
    pub status: Option<FlowRunStatus>,
    /// Opaque pagination cursor from a previous [`Page`].
    pub cursor: Option<String>,
    /// Maximum items to return (clamped to `1..=200`).
    pub limit: usize,
}

/// Query parameters for cursor-paginated Action listing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionListFilter {
    /// Optional Action status filter.
    pub status: Option<ActionStatus>,
    /// Optional owning Flow Run filter.
    pub flow_run_id: Option<FlowRunId>,
    /// Opaque pagination cursor from a previous [`Page`].
    pub cursor: Option<String>,
    /// Maximum items to return (clamped to `1..=200`).
    pub limit: usize,
}

/// Raw sensitive secret bytes zeroized on drop, redacted in [`Debug`], and compared in
/// constant time.
#[derive(Clone)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice().ct_eq(other.0.as_slice()).into()
    }
}

impl Eq for SecretBytes {}

impl SecretBytes {
    /// Wraps raw secret bytes in a zeroizing, debug-redacted container.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrows the underlying raw secret bytes.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Debug for SecretBytes {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

/// Non-sensitive metadata describing a stored Secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMeta {
    /// Logical secret name referenced by Credential Profiles.
    pub name: String,
    /// Timestamp when the secret was last updated.
    pub updated_at: Option<DateTime<Utc>>,
}

/// Replaces any `ma_sec_*` Sentinel Tokens in `text` with `[REDACTED_SENTINEL]`.
#[must_use]
pub fn scrub_sentinel_tokens(text: &str) -> String {
    sentinel_regex()
        .replace_all(text, "[REDACTED_SENTINEL]")
        .into_owned()
}

/// Returns `true` when `text` contains a `ma_sec_*` Sentinel Token pattern.
#[must_use]
pub fn contains_sentinel_token(text: &str) -> bool {
    sentinel_regex().is_match(text)
}

/// Returns all `ma_sec_*` Sentinel Token substrings found in `text` in order of appearance.
#[must_use]
pub fn find_sentinel_tokens(text: &str) -> Vec<&str> {
    sentinel_regex()
        .find_iter(text)
        .map(|m| m.as_str())
        .collect()
}

/// Recursively scrubs `ma_sec_*` Sentinel Tokens from all string values and object keys inside
/// a JSON tree.
pub fn scrub_sentinel_tokens_in_json(value: &mut Value) {
    match value {
        Value::String(s) => {
            if contains_sentinel_token(s) {
                *s = scrub_sentinel_tokens(s);
            }
        }
        Value::Array(items) => {
            for item in items {
                scrub_sentinel_tokens_in_json(item);
            }
        }
        Value::Object(map) => {
            if map.keys().any(|k| contains_sentinel_token(k)) {
                *map = std::mem::take(map)
                    .into_iter()
                    .map(|(k, v)| {
                        if contains_sentinel_token(&k) {
                            (scrub_sentinel_tokens(&k), v)
                        } else {
                            (k, v)
                        }
                    })
                    .collect();
            }
            for val in map.values_mut() {
                scrub_sentinel_tokens_in_json(val);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn sentinel_regex() -> &'static Regex {
    static REGEX: OnceLock<Regex> = OnceLock::new();
    REGEX.get_or_init(|| {
        Regex::new(r"ma_sec_[A-Za-z0-9_-]+").expect("static sentinel token regex must compile")
    })
}
