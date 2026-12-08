//! Narrow runtime traits and canonical error types shared across workspace crates.

use std::backtrace::Backtrace;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::domain::{
    ActionListFilter, ActionRecord, ActionStatus, AlertRecord, ArtifactRecord, CursorRecord,
    DeadLetterRecord, FailureClass, FailureCode, FlowRunRecord, FlowRunStatus, InvocationRecord,
    ListFilter, Page, SecretBytes, SecretMeta, TriggerEvent,
};
use crate::ids::{ActionId, AlertId, ArtifactId, FlowRunId, InvocationId, ObjectKey, SandboxId};
use crate::manifest::TriggerManifest;

macro_rules! define_canonical_error {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug)]
        pub struct $name {
            kind: DomainErrorKind,
            source: Option<Box<dyn Error + Send + Sync + 'static>>,
            backtrace: Backtrace,
        }

        impl $name {
            /// Creates a not-found error with contextual detail.
            #[must_use]
            pub fn not_found(msg: impl Into<String>) -> Self {
                Self::new(DomainErrorKind::NotFound(msg.into()))
            }

            /// Creates a conflict error (for example CAS state transition mismatch).
            #[must_use]
            pub fn conflict(msg: impl Into<String>) -> Self {
                Self::new(DomainErrorKind::Conflict(msg.into()))
            }

            /// Creates an invalid-input error.
            #[must_use]
            pub fn invalid_input(msg: impl Into<String>) -> Self {
                Self::new(DomainErrorKind::InvalidInput(msg.into()))
            }

            /// Creates an internal or backend error.
            #[must_use]
            pub fn backend(msg: impl Into<String>) -> Self {
                Self::new(DomainErrorKind::Backend(msg.into()))
            }

            /// Creates an unauthorized error (for example failed webhook signature or token check).
            #[must_use]
            pub fn unauthorized(msg: impl Into<String>) -> Self {
                Self::new(DomainErrorKind::Unauthorized(msg.into()))
            }

            /// Creates a forbidden error (for example policy or repository allowlist rejection).
            #[must_use]
            pub fn forbidden(msg: impl Into<String>) -> Self {
                Self::new(DomainErrorKind::Forbidden(msg.into()))
            }

            /// Creates an unsupported operation error.
            #[must_use]
            pub fn unsupported(msg: impl Into<String>) -> Self {
                Self::new(DomainErrorKind::Unsupported(msg.into()))
            }

            fn new(kind: DomainErrorKind) -> Self {
                Self {
                    kind,
                    source: None,
                    backtrace: Backtrace::capture(),
                }
            }

            /// Attaches the lower-level error that caused this one, exposed via [`Error::source`].
            #[must_use]
            pub fn with_source(mut self, source: impl Error + Send + Sync + 'static) -> Self {
                self.source = Some(Box::new(source));
                self
            }

            /// Returns `true` when the requested entity or key was not found.
            #[must_use]
            pub fn is_not_found(&self) -> bool {
                matches!(self.kind, DomainErrorKind::NotFound(_))
            }

            /// Returns `true` when a compare-and-swap or uniqueness conflict occurred.
            #[must_use]
            pub fn is_conflict(&self) -> bool {
                matches!(self.kind, DomainErrorKind::Conflict(_))
            }

            /// Returns `true` when caller input failed validation or quota ceilings.
            #[must_use]
            pub fn is_invalid_input(&self) -> bool {
                matches!(self.kind, DomainErrorKind::InvalidInput(_))
            }

            /// Returns `true` when authentication or signature verification failed.
            #[must_use]
            pub fn is_unauthorized(&self) -> bool {
                matches!(self.kind, DomainErrorKind::Unauthorized(_))
            }

            /// Returns `true` when a policy or allowlist check rejected the operation.
            #[must_use]
            pub fn is_forbidden(&self) -> bool {
                matches!(self.kind, DomainErrorKind::Forbidden(_))
            }

            /// Returns `true` when an internal or backend failure occurred.
            #[must_use]
            pub fn is_backend(&self) -> bool {
                matches!(self.kind, DomainErrorKind::Backend(_))
            }

            /// Returns `true` when the implementation does not support the operation.
            #[must_use]
            pub fn is_unsupported(&self) -> bool {
                matches!(self.kind, DomainErrorKind::Unsupported(_))
            }

            /// Returns the captured backtrace for diagnostics.
            #[must_use]
            pub fn backtrace(&self) -> &Backtrace {
                &self.backtrace
            }
        }

        impl Display for $name {
            fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
                match &self.kind {
                    DomainErrorKind::NotFound(msg) => write!(f, "not found: {msg}"),
                    DomainErrorKind::Conflict(msg) => write!(f, "conflict: {msg}"),
                    DomainErrorKind::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
                    DomainErrorKind::Unauthorized(msg) => write!(f, "unauthorized: {msg}"),
                    DomainErrorKind::Forbidden(msg) => write!(f, "forbidden: {msg}"),
                    DomainErrorKind::Backend(msg) => write!(f, "backend error: {msg}"),
                    DomainErrorKind::Unsupported(msg) => write!(f, "unsupported: {msg}"),
                }
            }
        }

        impl Error for $name {
            fn source(&self) -> Option<&(dyn Error + 'static)> {
                self.source
                    .as_deref()
                    .map(|err| err as &(dyn Error + 'static))
            }
        }
    };
}

#[derive(Debug)]
enum DomainErrorKind {
    NotFound(String),
    Conflict(String),
    InvalidInput(String),
    Unauthorized(String),
    Forbidden(String),
    Backend(String),
    Unsupported(String),
}

define_canonical_error!(
    StoreError,
    "Error returned by [`StateStore`] persistence operations."
);
define_canonical_error!(
    ObjectStoreError,
    "Error returned by [`ObjectStore`] blob operations."
);
define_canonical_error!(
    VmmError,
    "Error returned by [`SandboxBackend`] or [`SandboxHandle`] operations."
);
define_canonical_error!(
    SecretError,
    "Error returned by [`SecretProvider`] operations."
);
define_canonical_error!(
    ConnectorError,
    "Error returned by [`Connector`] operations."
);
define_canonical_error!(AuditError, "Error returned by [`AuditStore`] operations.");
define_canonical_error!(
    MetricsError,
    "Error returned by [`MetricsSink`] or [`MetricsQuery`] operations."
);

/// Metadata returned when writing or inspecting an Object Store blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectMeta {
    /// Relative Object Store key.
    pub key: ObjectKey,
    /// Payload size in bytes.
    pub size_bytes: u64,
    /// Lowercase hex SHA-256 digest of the stored content.
    pub sha256: String,
}

/// Concurrency group of one Flow whose in-flight runs a new Trigger Event supersedes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SupersededGroup {
    /// Flow whose runs are superseded; runs of other Flows sharing the key are untouched.
    pub flow_name: String,
    /// Evaluated concurrency key shared by the superseded runs.
    pub concurrency_key: String,
}

/// Authoritative transactional state repository backed by SQLite WAL in V1.
#[async_trait]
pub trait StateStore: Send + Sync {
    /// Atomically deduplicates a Trigger Event and inserts any triggered Flow Runs.
    ///
    /// When `supersede` is set, queued, running and waiting-approval runs of that Flow in that
    /// concurrency group (and their pending Actions) are cancelled in the same transaction.
    /// Returns `false` when the event was a duplicate and nothing was inserted.
    ///
    /// # Errors
    ///
    /// Returns a backend error when the transaction fails.
    async fn insert_trigger_event_and_runs(
        &self,
        event: TriggerEvent,
        runs: Vec<FlowRunRecord>,
        supersede: Option<SupersededGroup>,
    ) -> Result<bool, StoreError>;

    /// Inserts a newly created Flow Run record.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] backend on storage failure, including a duplicate Flow Run id.
    async fn insert_flow_run(&self, run: FlowRunRecord) -> Result<(), StoreError>;

    /// Loads a Flow Run by identifier.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] backend on storage or decoding failure; a missing run is `Ok(None)`.
    async fn get_flow_run(&self, id: &FlowRunId) -> Result<Option<FlowRunRecord>, StoreError>;

    /// Lists Flow Runs using cursor pagination.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] invalid-input for a malformed cursor, or backend on storage failure.
    async fn list_flow_runs(&self, filter: ListFilter) -> Result<Page<FlowRunRecord>, StoreError>;

    /// Updates a Flow Run's status, optional output, and optional failure metadata.
    ///
    /// A terminal Flow Run keeps its status: only a repeat of the same status, or the
    /// `failed` → `waiting_approval` transition used by Action resubmission, is applied.
    ///
    /// # Errors
    ///
    /// Returns a not-found error when the Flow Run does not exist, and a conflict error when
    /// the Flow Run is already terminal and the transition is not permitted.
    async fn update_flow_run_status(
        &self,
        id: &FlowRunId,
        status: FlowRunStatus,
        output_json: Option<Value>,
        failure_class: Option<FailureClass>,
        failure_code: Option<FailureCode>,
        error_message: Option<String>,
    ) -> Result<(), StoreError>;

    /// Inserts or updates an Invocation record.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] backend on storage failure.
    async fn upsert_invocation(&self, inv: InvocationRecord) -> Result<(), StoreError>;

    /// Loads an Invocation by identifier.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] backend on storage or decoding failure; a missing Invocation is `Ok(None)`.
    async fn get_invocation(
        &self,
        id: &InvocationId,
    ) -> Result<Option<InvocationRecord>, StoreError>;

    /// Lists all Invocations belonging to a Flow Run ordered by creation time.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] backend on storage or decoding failure.
    async fn list_invocations_for_run(
        &self,
        flow_run_id: &FlowRunId,
    ) -> Result<Vec<InvocationRecord>, StoreError>;

    /// Records persisted Artifact metadata referencing an Object Store blob.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] backend on storage failure, including a duplicate Artifact id.
    async fn record_artifact(&self, artifact: ArtifactRecord) -> Result<(), StoreError>;

    /// Loads Artifact metadata by identifier.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] backend on storage or decoding failure; a missing Artifact is `Ok(None)`.
    async fn get_artifact(&self, id: &ArtifactId) -> Result<Option<ArtifactRecord>, StoreError>;

    /// Lists all Artifacts produced by a Flow Run.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] backend on storage or decoding failure.
    async fn list_artifacts_for_run(
        &self,
        flow_run_id: &FlowRunId,
    ) -> Result<Vec<ArtifactRecord>, StoreError>;

    /// Inserts or updates an Action record.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] backend on storage failure.
    async fn upsert_action(&self, action: ActionRecord) -> Result<(), StoreError>;

    /// Loads an Action record by identifier.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] backend on storage or decoding failure; a missing Action is `Ok(None)`.
    async fn get_action(&self, id: &ActionId) -> Result<Option<ActionRecord>, StoreError>;

    /// Lists Action records using cursor pagination and optional filters.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] invalid-input for a malformed cursor, or backend on storage failure.
    async fn list_actions(
        &self,
        filter: ActionListFilter,
    ) -> Result<Page<ActionRecord>, StoreError>;

    /// Lists all Actions belonging to a Flow Run ordered by creation time.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] backend on storage or decoding failure.
    async fn list_actions_for_run(
        &self,
        flow_run_id: &FlowRunId,
    ) -> Result<Vec<ActionRecord>, StoreError>;

    /// Transitions an Action status using compare-and-swap semantics (`expected` -> `next`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] not-found if the Action does not exist, conflict if its current status is not `expected`, or backend on storage failure.
    async fn transition_action(
        &self,
        id: &ActionId,
        expected: ActionStatus,
        next: ActionStatus,
        result_json: Option<Value>,
        error_message: Option<String>,
    ) -> Result<ActionRecord, StoreError>;

    /// Cancels all `pending` or `waiting_approval` Actions belonging to `flow_run_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] backend on storage failure.
    async fn cancel_actions_for_run(
        &self,
        flow_run_id: &FlowRunId,
        reason: &str,
    ) -> Result<u64, StoreError>;

    /// Reads a Connector polling cursor.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] backend on storage or decoding failure; a missing cursor is `Ok(None)`.
    async fn get_cursor(
        &self,
        trigger_name: &str,
        scope: &str,
    ) -> Result<Option<CursorRecord>, StoreError>;

    /// Upserts a Connector polling cursor.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] backend on storage failure.
    async fn set_cursor(&self, cursor: CursorRecord) -> Result<(), StoreError>;

    /// Inserts a dead-letter entry for a failed webhook or trigger event.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] backend on storage failure.
    async fn insert_dead_letter(&self, record: DeadLetterRecord) -> Result<(), StoreError>;

    /// Lists dead-letter entries with cursor pagination.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] invalid-input for a malformed cursor, or backend on storage failure.
    async fn list_dead_letters(
        &self,
        cursor: Option<String>,
        limit: usize,
    ) -> Result<Page<DeadLetterRecord>, StoreError>;

    /// Marks a dead-letter entry as replayed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] not-found if no dead-letter entry has `id`, or backend on storage failure.
    async fn mark_dead_letter_replayed(&self, id: &str) -> Result<(), StoreError>;

    /// Inserts a Runtime alert.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] backend on storage failure.
    async fn insert_alert(&self, alert: AlertRecord) -> Result<(), StoreError>;

    /// Lists Runtime alerts with cursor pagination.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] invalid-input for a malformed cursor, or backend on storage failure.
    async fn list_alerts(
        &self,
        cursor: Option<String>,
        limit: usize,
    ) -> Result<Page<AlertRecord>, StoreError>;

    /// Acknowledges a Runtime alert by identifier.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] not-found if no alert has `id`, or backend on storage failure.
    async fn ack_alert(&self, id: &AlertId) -> Result<(), StoreError>;

    /// Returns the current SQLite `-wal` file size in bytes (or `0` if absent).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] backend if the WAL file metadata cannot be read.
    async fn wal_size_bytes(&self) -> Result<u64, StoreError>;
}

/// Pluggable immutable blob storage defaulting to `file://<runtime_dir>/objects`.
#[async_trait]
pub trait ObjectStore: Send + Sync {
    /// Atomically writes `data` under `key`, returning its size and SHA-256 digest.
    ///
    /// # Errors
    ///
    /// Returns [`ObjectStoreError`] backend if the blob cannot be written atomically.
    async fn put(&self, key: &ObjectKey, data: Bytes) -> Result<ObjectMeta, ObjectStoreError>;

    /// Streams bytes from `reader` under `key`, rejecting payloads exceeding `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`ObjectStoreError`] invalid-input if the stream exceeds `max_bytes`, or backend on read or write failure.
    async fn put_stream(
        &self,
        key: &ObjectKey,
        reader: &mut (dyn AsyncRead + Unpin + Send),
        max_bytes: u64,
    ) -> Result<ObjectMeta, ObjectStoreError>;

    /// Reads the complete payload stored under `key`.
    ///
    /// # Errors
    ///
    /// Returns [`ObjectStoreError`] not-found if `key` does not exist, or backend on read failure.
    async fn get(&self, key: &ObjectKey) -> Result<Bytes, ObjectStoreError>;

    /// Returns metadata for `key` if it exists.
    ///
    /// # Errors
    ///
    /// Returns [`ObjectStoreError`] backend on read failure; a missing key is `Ok(None)`.
    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectStoreError>;

    /// Lists object keys matching `prefix` in lexicographical order.
    ///
    /// # Errors
    ///
    /// Returns [`ObjectStoreError`] backend if the store cannot be enumerated.
    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectKey>, ObjectStoreError>;

    /// Deletes the object stored under `key` if present.
    ///
    /// # Errors
    ///
    /// Returns [`ObjectStoreError`] backend if an existing object cannot be removed.
    async fn delete(&self, key: &ObjectKey) -> Result<(), ObjectStoreError>;
}

/// Combined async byte stream trait for 5-port Guest-to-Host `virtio-vsock` connections.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

/// Specification provided to [`SandboxBackend::spawn`] to instantiate an ephemeral Sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxSpec {
    /// Unique Sandbox identifier.
    pub sandbox_id: SandboxId,
    /// Owning Invocation identifier.
    pub invocation_id: InvocationId,
    /// Target Micro Agent name.
    pub agent_name: String,
    /// Target Micro Agent version.
    pub agent_version: String,
    /// OCI rootfs image reference.
    pub image: String,
    /// Virtual CPU allocation.
    pub vcpus: u32,
    /// Guest RAM allocation in MiB.
    pub memory_mib: u64,
    /// Scratch ext4 disk size in MiB.
    pub scratch_disk_mib: u64,
    /// Optional path to host-staged RO Workspace block image.
    pub workspace_block_path: Option<PathBuf>,
    /// Guest workspace mount mode.
    pub workspace_mode: ma_proto::WorkspaceMode,
    /// Whether outbound egress over Port `5002` is enabled.
    pub egress_enabled: bool,
    /// Ephemeral sandbox directory under `<runtime_dir>/sandboxes/<sandbox_id>`.
    pub sandbox_dir: PathBuf,
}

/// Exit metadata observed when a Sandbox VMM child process terminates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmmExitStatus {
    /// VMM process exit code when available.
    pub exit_code: Option<i32>,
    /// VMM termination signal when available.
    pub signal: Option<i32>,
    /// Whether cgroup OOM killed the sandbox.
    pub oom_killed: bool,
}

/// Identifier of an optional warm-pool `MicroVM` snapshot (ADR-0003).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct SnapshotId(String);

impl SnapshotId {
    /// Parses and validates a non-empty snapshot identifier containing no whitespace or control characters.
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] with [`VmmError::is_invalid_input`] if `raw` is empty or contains
    /// whitespace or control characters.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, VmmError> {
        let s = raw.as_ref();
        if s.is_empty() {
            return Err(VmmError::invalid_input("snapshot id must not be empty"));
        }
        if s.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
            return Err(VmmError::invalid_input(
                "snapshot id must not contain whitespace or control characters",
            ));
        }
        Ok(Self(s.to_owned()))
    }

    /// Borrows the validated snapshot identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for SnapshotId {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for SnapshotId {
    type Err = VmmError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for SnapshotId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Optional warm-pool snapshot capability exposed by VMM backends supporting save/restore.
#[async_trait]
pub trait SnapshotCapable: Send + Sync {
    /// Captures a paused Sandbox memory and device snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] not-found for an unknown Sandbox, unsupported if the backend cannot snapshot, or backend on VMM failure.
    async fn snapshot(&self, sandbox_id: &SandboxId) -> Result<SnapshotId, VmmError>;
    /// Restores a new Sandbox from a previously captured snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] not-found for an unknown snapshot, or backend on VMM failure.
    async fn restore(
        &self,
        snapshot_id: &SnapshotId,
        spec: SandboxSpec,
    ) -> Result<Box<dyn SandboxHandle>, VmmError>;
}

/// Narrow per-OS VMM abstraction isolating Sandbox spawning and orphan cleanup (ADR-0003).
#[async_trait]
pub trait SandboxBackend: Send + Sync {
    /// Static backend name (for example `fake`, `firecracker`, `vz`).
    fn name(&self) -> &'static str;

    /// Spawns a freshly cold-booted Sandbox and binds all 5 Guest-to-Host ports.
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] if the VMM process cannot be launched or configured.
    async fn spawn(&self, spec: SandboxSpec) -> Result<Box<dyn SandboxHandle>, VmmError>;

    /// Reaps orphaned VMM processes and stale `<runtime_dir>/sandboxes/*` directories.
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] backend if leftover VMM processes or directories cannot be inspected or removed.
    async fn reap_orphans(&self, runtime_dir: &Path) -> Result<u32, VmmError>;

    /// Returns an optional [`SnapshotCapable`] handle when supported by the backend.
    fn as_snapshot_capable(&self) -> Option<&dyn SnapshotCapable> {
        None
    }
}

/// Live handle to a single running `MicroVM` Sandbox.
#[async_trait]
pub trait SandboxHandle: Send + Sync {
    /// Returns the unique Sandbox identifier.
    fn id(&self) -> &SandboxId;

    /// Returns the OS PID of the child VMM process when backed by an OS process.
    fn pid(&self) -> Option<u32>;

    /// Accepts the next Guest-to-Host stream arriving on `port` (`5001`–`5005`).
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] if the guest never connects on `port` or the Sandbox stopped.
    async fn accept_port(&self, port: u32) -> Result<Box<dyn AsyncStream>, VmmError>;

    /// Stops the Sandbox cleanly within `grace` before forcing termination.
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] backend if the VMM process cannot be signalled or awaited.
    async fn stop(&self, grace: Duration) -> Result<VmmExitStatus, VmmError>;

    /// Destroys remaining Sandbox runtime files and resources.
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] backend if VMM resources cannot be released.
    async fn destroy(&self) -> Result<(), VmmError>;
}

/// Host-side raw Secret storage provider (`env_file`, `encrypted_file`).
#[async_trait]
pub trait SecretProvider: Send + Sync {
    /// Retrieves a secret value by logical name.
    ///
    /// # Errors
    ///
    /// Returns [`SecretError`] backend if the provider cannot be read; a missing secret is `Ok(None)`.
    async fn get_secret(&self, name: &str) -> Result<Option<SecretBytes>, SecretError>;

    /// Lists non-sensitive metadata for all known secrets.
    ///
    /// # Errors
    ///
    /// Returns [`SecretError`] backend if the provider cannot be read.
    async fn list_metadata(&self) -> Result<Vec<SecretMeta>, SecretError>;

    /// Creates or updates a secret value (local CLI/UDS only).
    ///
    /// # Errors
    ///
    /// Returns [`SecretError`] invalid-input for an invalid name, unsupported for read-only providers, or backend on write failure.
    async fn set_secret(&self, name: &str, value: SecretBytes) -> Result<(), SecretError>;

    /// Deletes a secret by logical name.
    ///
    /// # Errors
    ///
    /// Returns [`SecretError`] not-found if the secret does not exist, unsupported for read-only providers, or backend on write failure.
    async fn delete_secret(&self, name: &str) -> Result<(), SecretError>;

    /// Reloads secrets from backing storage (for example on `SIGHUP`).
    ///
    /// # Errors
    ///
    /// Returns [`SecretError`] if the backing store or rotated master key cannot be read or decrypted.
    async fn reload(&self) -> Result<(), SecretError>;
}

/// Point-in-time host resource utilization snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct HostResourceSnapshot {
    /// Total host RAM in bytes.
    pub total_memory_bytes: u64,
    /// Available host RAM in bytes.
    pub available_memory_bytes: u64,
    /// Logical host CPU core count.
    pub cpu_cores: u32,
    /// Available disk bytes on `<runtime_dir>` filesystem.
    pub disk_free_bytes: u64,
    /// Whether the host pressure brake is active.
    pub pressure_brake_active: bool,
}

/// Point-in-time per-Sandbox resource utilization snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxResourceSnapshot {
    /// Current memory usage in bytes.
    pub memory_current_bytes: u64,
    /// Peak memory usage in bytes.
    pub memory_peak_bytes: u64,
    /// Cumulative CPU time in milliseconds.
    pub cpu_time_ms: u64,
    /// Whether cgroup OOM kill has triggered.
    pub oom_killed: bool,
    /// Scratch disk bytes consumed.
    pub scratch_bytes: u64,
}

/// OS-specific host and Sandbox resource utilization probe.
pub trait ResourceProbe: Send + Sync {
    /// Samples current host memory, CPU, disk, and pressure status.
    fn host_snapshot(&self) -> HostResourceSnapshot;

    /// Samples current resource usage for a specific Sandbox.
    fn sandbox_snapshot(&self, id: &SandboxId, pid: Option<u32>)
    -> Option<SandboxResourceSnapshot>;
}

/// Inbound HTTP webhook request handed to a [`Connector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookRequest {
    /// Lowercase HTTP request headers.
    pub headers: BTreeMap<String, String>,
    /// Raw HTTP request body bytes.
    pub body: Bytes,
}

/// Resolved host-side credential material passed to a [`Connector`].
#[derive(Debug, Clone, Default)]
pub struct ResolvedCredential {
    /// Logical Credential Profile name.
    pub profile_name: String,
    /// Secret material bound to the profile.
    pub secret: Option<SecretBytes>,
    /// Optional additional parameters (such as host or app metadata).
    pub extra: BTreeMap<String, String>,
}

/// Batch of normalized Trigger Events and updated cursor returned by [`Connector::poll`].
#[derive(Debug, Clone, PartialEq)]
pub struct PollBatch {
    /// Normalized Trigger Events discovered during this poll cycle.
    pub events: Vec<TriggerEvent>,
    /// Updated cursor (`ETag` or watermark) to persist.
    pub next_cursor: Option<String>,
}

/// Host-side Action execution request handed to a [`Connector`].
#[derive(Debug, Clone, PartialEq)]
pub struct ActionRequest {
    /// Unique Action identifier.
    pub action_id: ActionId,
    /// Owning Flow Run identifier.
    pub flow_run_id: FlowRunId,
    /// Flow step ID.
    pub step_id: String,
    /// Capability identifier (for example `vcs.pr.create_review`).
    pub capability: String,
    /// Trusted host-bound target object.
    pub target: Value,
    /// Rendered parameter payload.
    pub params: Value,
    /// Deterministic idempotency key.
    pub idempotency_key: String,
}

/// Outcome returned by [`Connector::execute_action`].
#[derive(Debug, Clone, PartialEq)]
pub struct ActionOutcome {
    /// Structured external provider response summary.
    pub result: Value,
    /// Non-fatal warnings (for example folded out-of-diff inline comments).
    pub warnings: Vec<String>,
}

/// Compiled-in external system Connector (`github`, `gitlab`, `http`, `cron`).
#[async_trait]
pub trait Connector: Send + Sync {
    /// Static Connector name (`github`, `gitlab`, `http`, `cron`).
    fn name(&self) -> &'static str;

    /// Verifies webhook authenticity and normalizes into canonical Trigger Events.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError`] unauthorized when the signature or token check fails, or invalid-input for a malformed payload.
    async fn verify_and_parse_webhook(
        &self,
        req: &WebhookRequest,
        trigger: &TriggerManifest,
        creds: &ResolvedCredential,
    ) -> Result<Vec<TriggerEvent>, ConnectorError>;

    /// Performs one conditional poll cycle returning normalized events and next cursor.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError`] on provider API, authentication or rate-limit failures.
    async fn poll(
        &self,
        trigger: &TriggerManifest,
        cursor: Option<&str>,
        creds: &ResolvedCredential,
    ) -> Result<PollBatch, ConnectorError>;

    /// Executes a trusted host-only Action against the external provider.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError`] on provider API or authentication failures, or invalid-input for unsupported capabilities.
    async fn execute_action(
        &self,
        req: &ActionRequest,
        creds: &ResolvedCredential,
    ) -> Result<ActionOutcome, ConnectorError>;
}

/// Single redacted Credential Proxy egress audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Event timestamp.
    pub timestamp: DateTime<Utc>,
    /// Owning Flow Run identifier.
    pub flow_run_id: FlowRunId,
    /// Owning Invocation identifier.
    pub invocation_id: InvocationId,
    /// Target host name.
    pub host: String,
    /// Target port.
    pub port: u16,
    /// HTTP method when inspected via selective MITM.
    pub method: Option<String>,
    /// Decision (`allow` or `deny`).
    pub decision: String,
    /// Optional denial or policy reason.
    pub reason: Option<String>,
    /// Bytes transferred.
    pub bytes_sent: u64,
    /// Bytes received.
    pub bytes_received: u64,
}

/// Filter parameters for querying weekly egress audit shards.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditFilter {
    /// Optional Flow Run filter.
    pub flow_run_id: Option<FlowRunId>,
    /// Optional Invocation filter.
    pub invocation_id: Option<InvocationId>,
    /// Optional decision filter (`allow` or `deny`).
    pub decision: Option<String>,
    /// Opaque pagination cursor.
    pub cursor: Option<String>,
    /// Maximum rows to return.
    pub limit: usize,
}

/// Egress audit persistence and query repository (backed by weekly SQLite shards).
#[async_trait]
pub trait AuditStore: Send + Sync {
    /// Enqueues an egress audit entry for asynchronous batched persistence.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError`] backend if the entry cannot be persisted.
    async fn record(&self, entry: AuditEntry) -> Result<(), AuditError>;

    /// Queries egress audit entries across active weekly shards.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError`] invalid-input for a malformed cursor, or backend on storage failure.
    async fn query(&self, filter: AuditFilter) -> Result<Page<AuditEntry>, AuditError>;

    /// Registers raw secret bytes to scrub from persisted audit records.
    fn register_redacted_secret(&self, _secret: &[u8]) {}
}

/// Low-cardinality metric sample accepted by [`MetricsSink`].
#[derive(Debug, Clone, PartialEq)]
pub struct MetricSample {
    /// Metric name.
    pub name: String,
    /// Low-cardinality label pairs.
    pub labels: BTreeMap<String, String>,
    /// Numeric observation value.
    pub value: f64,
    /// Observation timestamp.
    pub timestamp: DateTime<Utc>,
}

/// Query parameters for rolled-up timeseries metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeseriesQuery {
    /// Metric name.
    pub metric: String,
    /// Start of query window.
    pub start: DateTime<Utc>,
    /// End of query window.
    pub end: DateTime<Utc>,
    /// Rollup step granularity in seconds (`60` or `3600`).
    pub step_secs: u64,
}

/// Single rolled-up timeseries data point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimeseriesPoint {
    /// Bucket timestamp.
    pub timestamp: DateTime<Utc>,
    /// Aggregated value.
    pub value: f64,
}

/// Asynchronous low-cardinality metrics recording interface.
#[async_trait]
pub trait MetricsSink: Send + Sync {
    /// Records a metric observation without blocking callers.
    ///
    /// # Errors
    ///
    /// Returns [`MetricsError`] backend if the sample cannot be recorded.
    async fn record(&self, sample: MetricSample) -> Result<(), MetricsError>;
}

/// Historical `1m`/`1h` rollup query interface.
#[async_trait]
pub trait MetricsQuery: Send + Sync {
    /// Queries rolled-up timeseries buckets over the requested window.
    ///
    /// # Errors
    ///
    /// Returns [`MetricsError`] invalid-input for an unsupported query, or backend on storage failure.
    async fn query(&self, query: TimeseriesQuery) -> Result<Vec<TimeseriesPoint>, MetricsError>;
}
