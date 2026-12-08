//! Per-Sandbox lifecycle state machine enforcing all 4 timeout classes, 7 phase timings,
//! canonical failure taxonomy, bounded Diagnostic Bundles, and two-stage teardown.

use std::fmt::{self, Debug, Formatter};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::Utc;
use ma_core::config::VmmConfig;
use ma_core::domain::{
    ArtifactRecord, DiagnosticBundle, FailureClass, FailureCode, InvocationRecord,
    InvocationStatus, PhaseTimings, scrub_sentinel_tokens, scrub_sentinel_tokens_in_json,
};
use ma_core::ids::{ArtifactId, FlowRunId, InvocationId, ObjectKey, SandboxId};
use ma_core::manifest::OutputMode;
use ma_core::traits::{
    AsyncStream, ObjectStore, ResourceProbe, SandboxBackend, SandboxHandle, SandboxSpec, StateStore,
};
use ma_proto::{
    GuestControlMsg, HostControlMsg, LogFrame, LogStreamKind, MAX_CHUNK_LEN, MAX_CONTROL_FRAME_LEN,
    MAX_LOG_FRAME_LEN, MAX_TRANSFER_FRAME_LEN, PORT_CONTROL, PORT_LOGS, PORT_TRANSFER,
    PROTOCOL_VERSION, StageFileEntry, StageManifest, TransferMsg, WorkspaceMode,
    read_frame_limited_async, validate_relative_wire_path, write_frame_limited_async,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::budget::ResourceRequest;
use crate::error::SchedulerError;
use crate::redact::SentinelCarry;

/// Largest accepted `/run/output.json` (`1 MiB`): structured agent output, not bulk data, and
/// it is parsed and schema-validated in memory.
const MAX_OUTPUT_BYTES: u64 = 1024 * 1024;
/// Most Artifact files harvested per Invocation, matching the guest supervisor's harvest cap.
const MAX_HARVEST_ARTIFACT_FILES: u32 = 100;
/// Aggregate harvested Artifact bytes per Invocation (`100 MiB`), matching the guest cap.
const MAX_HARVEST_ARTIFACT_BYTES: u64 = 100 * 1024 * 1024;
/// Largest single harvested Artifact (`50 MiB`), matching the guest supervisor's per-file cap.
const MAX_SINGLE_ARTIFACT_BYTES: u64 = 50 * 1024 * 1024;
/// Guest deadline for best-effort diagnostic harvests after a cancel or failed exit (`5s`).
const PARTIAL_HARVEST_DEADLINE_MS: u64 = 5_000;
/// Guest deadline for the full post-exit harvest (`15s`), enough for the Artifact quota at
/// vsock throughput.
const DEFAULT_HARVEST_DEADLINE_MS: u64 = 15_000;
/// Extra host-side wait past the guest harvest deadline for the final frames and `Harvested` ack.
const HARVEST_ACK_GRACE: Duration = Duration::from_secs(2);
/// UID the agent runs as inside the guest; the rootfs images create their agent user with it.
const DEFAULT_AGENT_UID: u32 = 1000;
/// GID the agent runs as inside the guest, paired with [`DEFAULT_AGENT_UID`].
const DEFAULT_AGENT_GID: u32 = 1000;
/// Log tail (`32 KiB`) kept in a Diagnostic Bundle: enough context without bloating the record.
const MAX_DIAG_LOG_TAIL_BYTES: usize = 32 * 1024;
/// VMM console tail (`16 KiB`) kept in a Diagnostic Bundle.
const MAX_DIAG_CONSOLE_TAIL_BYTES: usize = 16 * 1024;
/// Time (`250ms`) the Port `5004` drain task gets to reach EOF after the agent stopped.
const LOG_DRAIN_GRACE: Duration = Duration::from_millis(250);
/// Raw stdout tail (`2 MiB`) retained in memory for `stdout_json` output parsing.
const MAX_CAPTURED_STDOUT_BYTES: usize = 2 * 1024 * 1024;
/// Scrubbed combined log tail (`10 MiB`) retained in memory and archived as `logs.txt`.
const MAX_CAPTURED_LOG_BYTES: usize = 10 * 1024 * 1024;
/// Marker prepended to the archived log when its head was dropped to stay within the cap.
const LOG_TRUNCATION_MARKER: &str = "--- [micro-agents: earlier log output truncated] ---\n";
/// `SIGKILL`, reported when the VMM had to be force-stopped without an exit signal of its own.
const SIGKILL: i32 = 9;
/// `SIGTERM`, reported when the host asked the agent to stop.
const SIGTERM: i32 = 15;
/// Ceiling (`1 year`) for deadlines whose configured timeout would overflow [`tokio::time::Instant`].
const MAX_DEADLINE: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// Returns `now + timeout`, clamped so a huge configured timeout cannot overflow the clock.
pub(crate) fn deadline_after(timeout: Duration) -> tokio::time::Instant {
    let now = tokio::time::Instant::now();
    now.checked_add(timeout)
        .unwrap_or_else(|| now + MAX_DEADLINE)
}

/// Cause of an explicit or daemon-initiated Invocation cancellation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelReason {
    /// Operator explicitly cancelled the Flow Run or Invocation.
    UserCancelled,
    /// Newer Trigger Event superseded this run under `concurrency.on_conflict: cancel_in_progress`.
    Superseded,
    /// Daemon received `SIGTERM` and could not finish draining within `shutdown_drain_timeout`.
    DaemonInterrupted,
}

impl CancelReason {
    /// Maps this cancellation reason to its canonical `(FailureClass, FailureCode)` pair.
    #[must_use]
    pub const fn taxonomy(self) -> (FailureClass, FailureCode) {
        match self {
            Self::UserCancelled => (FailureClass::Cancelled, FailureCode::UserCancelled),
            Self::Superseded => (FailureClass::Cancelled, FailureCode::Superseded),
            Self::DaemonInterrupted => (FailureClass::Infra, FailureCode::DaemonInterrupted),
        }
    }

    /// Maps this cancellation reason to the corresponding terminal [`InvocationStatus`].
    #[must_use]
    pub const fn invocation_status(self) -> InvocationStatus {
        match self {
            Self::UserCancelled | Self::Superseded => InvocationStatus::Cancelled,
            Self::DaemonInterrupted => InvocationStatus::Interrupted,
        }
    }
}

/// Cooperative cancellation handle carrying a typed [`CancelReason`].
#[derive(Clone, Default)]
pub struct CancelSignal {
    token: CancellationToken,
    reason: Arc<Mutex<Option<CancelReason>>>,
}

impl Debug for CancelSignal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelSignal")
            .field("cancelled", &self.token.is_cancelled())
            .field("reason", &*self.reason.lock())
            .finish()
    }
}

impl CancelSignal {
    /// Creates an active, uncancelled [`CancelSignal`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancels the signal with `reason` (first reason wins if already cancelled).
    pub fn cancel(&self, reason: CancelReason) {
        let mut guard = self.reason.lock();
        if guard.is_none() {
            *guard = Some(reason);
        }
        drop(guard);
        self.token.cancel();
    }

    /// Returns `true` when cancellation has been triggered.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    /// Returns the recorded [`CancelReason`] if cancelled.
    #[must_use]
    pub fn reason(&self) -> Option<CancelReason> {
        *self.reason.lock()
    }

    /// Awaits cancellation notification.
    pub async fn cancelled(&self) {
        self.token.cancelled().await;
    }
}

/// Full execution parameters for a single Sandbox attempt driven by [`SandboxLifecycle`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionRequest {
    /// Unique Invocation identifier.
    pub invocation_id: InvocationId,
    /// Owning Flow Run identifier.
    pub flow_run_id: FlowRunId,
    /// Parent Invocation identifier for Consultation Invocations.
    pub parent_invocation_id: Option<InvocationId>,
    /// Flow step ID or consultation binding name.
    pub step_id: String,
    /// Target Micro Agent name.
    pub agent_name: String,
    /// Target Micro Agent semver version.
    pub agent_version: String,
    /// OCI rootfs image reference.
    pub image: String,
    /// Compute and scratch-disk resource footprint.
    pub resources: ResourceRequest,
    /// Structured output extraction mode (`file` or `stdout_json`).
    pub output_mode: OutputMode,
    /// JSON Schema Draft 2020-12 validating the Invocation output.
    pub output_schema: Value,
    /// Validated input JSON staged to `/run/input.json`.
    pub input_json: Value,
    /// Rendered prompt staged to `/run/prompt.md`.
    pub rendered_prompt: String,
    /// Coding CLI executable name or path.
    pub command: String,
    /// Coding CLI argument list.
    pub args: Vec<String>,
    /// Guest environment variables.
    pub env: Vec<(String, String)>,
    /// Guest working directory (typically `/workspace`).
    pub workdir: String,
    /// Per-Invocation maximum execution duration (`execution_timeout`).
    pub execution_timeout: Duration,
    /// Guest Workspace mount mode.
    pub workspace_mode: WorkspaceMode,
    /// Optional host-staged RO Workspace block path.
    pub workspace_block_path: Option<PathBuf>,
    /// Whether outbound egress over Port `5002` is enabled.
    pub egress_enabled: bool,
    /// 1-based attempt number.
    pub attempt: u32,
    /// Observed queue wait duration in milliseconds before dispatch.
    pub queue_wait_ms: u64,
    /// Observed pre-reservation OCI image preparation duration in milliseconds.
    pub image_prep_ms: u64,
    /// Observed pre-reservation Workspace preparation duration in milliseconds.
    pub workspace_prep_ms: u64,
}

/// Dependencies required to construct a [`SandboxLifecycle`].
pub struct LifecycleDeps {
    /// VMM timeout configuration (`boot_timeout`, `heartbeat_timeout`, `teardown_grace`).
    pub vmm_config: VmmConfig,
    /// Directory hosting ephemeral per-Sandbox working directories (`<runtime_dir>/sandboxes`).
    pub sandboxes_dir: PathBuf,
    /// Underlying per-OS or fake VMM backend.
    pub backend: Arc<dyn SandboxBackend>,
    /// Host and per-Sandbox resource probe (for cgroup OOM & peak memory detection).
    pub probe: Arc<dyn ResourceProbe>,
    /// Authoritative SQLite state store.
    pub state: Arc<dyn StateStore>,
    /// Object Store for harvested Artifacts, logs, and Diagnostic Bundles.
    pub objects: Arc<dyn ObjectStore>,
}

impl Debug for LifecycleDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("LifecycleDeps")
            .field("vmm_config", &self.vmm_config)
            .field("sandboxes_dir", &self.sandboxes_dir)
            .field("backend", &self.backend.name())
            .finish_non_exhaustive()
    }
}

/// Completed outcome of a single [`SandboxLifecycle::execute`] attempt.
#[derive(Debug, Clone)]
pub struct LifecycleResult {
    /// Final persisted Invocation record (with 7 phase timings and taxonomy).
    pub invocation: InvocationRecord,
    /// Ephemeral Sandbox identifier used for this attempt.
    pub sandbox_id: SandboxId,
    /// Harvested and log Artifacts recorded during this attempt.
    pub artifacts: Vec<ArtifactRecord>,
    /// Persisted Diagnostic Bundle when the attempt exited abnormally.
    pub diagnostic_bundle: Option<DiagnosticBundle>,
    /// `true` ONLY for VMM spawn or `boot_timeout` faults that feed `spawn_breaker`.
    pub vmm_boot_fault: bool,
    /// `true` when the failure is a transient infra fault eligible for `max_infra_retries`.
    pub infra_retryable: bool,
}

/// Manages a single Sandbox attempt from directory creation through two-stage teardown and cleanup.
#[derive(Clone)]
pub struct SandboxLifecycle {
    deps: Arc<LifecycleDeps>,
}

impl Debug for SandboxLifecycle {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxLifecycle")
            .field("sandboxes_dir", &self.deps.sandboxes_dir)
            .field("backend", &self.deps.backend.name())
            .finish()
    }
}

impl SandboxLifecycle {
    /// Creates a new [`SandboxLifecycle`] manager.
    #[must_use]
    pub fn new(deps: LifecycleDeps) -> Self {
        Self {
            deps: Arc::new(deps),
        }
    }

    /// Executes a single Sandbox attempt using a freshly minted [`SandboxId`].
    ///
    /// Guarantees two-stage teardown and unlinking of `<sandboxes_dir>/<sandbox_id>/` before returning.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] only if persisting state/artifacts fails critically.
    pub async fn execute(
        &self,
        req: &ExecutionRequest,
        cancel: CancelSignal,
    ) -> Result<LifecycleResult, SchedulerError> {
        self.execute_with_sandbox_id(req, SandboxId::new(), cancel)
            .await
    }

    /// Executes a single Sandbox attempt using the caller-provided `sandbox_id` (allowing the
    /// scheduler to persist active leases before spawning).
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] only if creating the sandbox directory or persisting state fails.
    #[expect(
        clippy::too_many_lines,
        reason = "coordinates directory setup, spawn, protocol execution, two-stage teardown, OOM reconciliation, and persistence"
    )]
    pub async fn execute_with_sandbox_id(
        &self,
        req: &ExecutionRequest,
        sandbox_id: SandboxId,
        cancel: CancelSignal,
    ) -> Result<LifecycleResult, SchedulerError> {
        let now = Utc::now();
        let sandbox_dir = self.deps.sandboxes_dir.join(sandbox_id.as_str());
        let dir_to_create = sandbox_dir.clone();
        tokio::task::spawn_blocking(move || fs::create_dir_all(&dir_to_create))
            .await
            .map_err(|err| {
                std::io::Error::other(format!("sandbox directory task failed: {err}"))
            })??;

        let mut inv = InvocationRecord {
            id: req.invocation_id.clone(),
            flow_run_id: req.flow_run_id.clone(),
            parent_invocation_id: req.parent_invocation_id.clone(),
            step_id: req.step_id.clone(),
            agent_name: req.agent_name.clone(),
            agent_version: req.agent_version.clone(),
            sandbox_id: Some(sandbox_id.clone()),
            attempt: req.attempt,
            status: InvocationStatus::Running,
            input_json: req.input_json.clone(),
            output_json: None,
            exit_code: None,
            signal: None,
            failure_class: None,
            failure_code: None,
            error_message: None,
            phase_timings: PhaseTimings {
                queue_wait_ms: Some(req.queue_wait_ms),
                image_prep_ms: Some(req.image_prep_ms),
                workspace_prep_ms: Some(req.workspace_prep_ms),
                ..PhaseTimings::default()
            },
            diagnostic_bundle_key: None,
            llm_usage: None,
            created_at: now,
            started_at: Some(now),
            finished_at: None,
        };
        self.deps.state.upsert_invocation(inv.clone()).await?;

        let boot_start = Instant::now();
        let spec = SandboxSpec {
            sandbox_id: sandbox_id.clone(),
            invocation_id: req.invocation_id.clone(),
            agent_name: req.agent_name.clone(),
            agent_version: req.agent_version.clone(),
            image: req.image.clone(),
            vcpus: req.resources.vcpus,
            memory_mib: req.resources.memory_mib,
            scratch_disk_mib: req.resources.scratch_disk_mib,
            workspace_block_path: req.workspace_block_path.clone(),
            workspace_mode: req.workspace_mode,
            egress_enabled: req.egress_enabled,
            sandbox_dir: sandbox_dir.clone(),
        };

        let handle = match self.deps.backend.spawn(spec).await {
            Ok(h) => h,
            Err(err) => {
                inv.phase_timings.boot_ms = Some(elapsed_ms(boot_start));
                let teardown_start = Instant::now();
                cleanup_sandbox_dir(sandbox_dir.clone()).await;
                inv.phase_timings.teardown_ms = Some(elapsed_ms(teardown_start));

                let fail = FailureInfo {
                    status: InvocationStatus::Failed,
                    failure_class: FailureClass::Infra,
                    failure_code: FailureCode::VmmCrashed,
                    exit_code: None,
                    signal: None,
                    oom_killed: false,
                    cgroup_memory_peak_bytes: None,
                    log_tail: String::new(),
                    detail: format!("VMM spawn failed: {err}"),
                    vmm_boot_fault: true,
                    infra_retryable: true,
                };
                return self
                    .finalize_failure(inv, sandbox_id, Vec::new(), fail)
                    .await;
            }
        };

        let run_res = self
            .drive_protocol(req, &mut inv, handle.as_ref(), boot_start, &cancel)
            .await;

        // Always perform two-stage teardown and unlink sandbox_dir BEFORE returning!
        let teardown_start = Instant::now();
        let vmm_exit = handle.stop(self.deps.vmm_config.teardown_grace).await.ok();
        let probe_snap = self.deps.probe.sandbox_snapshot(&sandbox_id, handle.pid());
        if let Err(err) = handle.destroy().await {
            tracing::warn!(
                name: "lifecycle.teardown.destroy_failed",
                sandbox_id = %sandbox_id,
                error = %err,
                "failed destroying sandbox during teardown"
            );
        }
        cleanup_sandbox_dir(sandbox_dir.clone()).await;
        let teardown_elapsed = elapsed_ms(teardown_start);
        inv.phase_timings.teardown_ms = Some(
            inv.phase_timings
                .teardown_ms
                .unwrap_or(0)
                .saturating_add(teardown_elapsed),
        );

        let detected_oom = vmm_exit.as_ref().is_some_and(|e| e.oom_killed)
            || probe_snap.as_ref().is_some_and(|s| s.oom_killed);
        let peak_mem = probe_snap.as_ref().map(|s| s.memory_peak_bytes);

        match run_res {
            Ok((output_val, artifacts)) if !detected_oom => {
                inv.status = InvocationStatus::Succeeded;
                inv.output_json = Some(output_val);
                inv.finished_at = Some(Utc::now());
                self.deps.state.upsert_invocation(inv.clone()).await?;
                Ok(LifecycleResult {
                    invocation: inv,
                    sandbox_id,
                    artifacts,
                    diagnostic_bundle: None,
                    vmm_boot_fault: false,
                    infra_retryable: false,
                })
            }
            Ok((_, artifacts)) => {
                // OOM observed at cgroup/VMM level overrides exit classification.
                let fail = FailureInfo {
                    status: InvocationStatus::Failed,
                    failure_class: FailureClass::Resource,
                    failure_code: FailureCode::OomKilled,
                    exit_code: vmm_exit.as_ref().and_then(|e| e.exit_code),
                    signal: vmm_exit.as_ref().and_then(|e| e.signal).or(Some(SIGKILL)),
                    oom_killed: true,
                    cgroup_memory_peak_bytes: peak_mem,
                    log_tail: String::new(),
                    detail: "sandbox terminated by cgroup OOM killer".to_owned(),
                    vmm_boot_fault: false,
                    infra_retryable: false,
                };
                inv.phase_timings.harvest_ms = None;
                self.finalize_failure(inv, sandbox_id, artifacts, fail)
                    .await
            }
            Err((mut fail, artifacts)) => {
                if detected_oom {
                    fail.status = InvocationStatus::Failed;
                    fail.failure_class = FailureClass::Resource;
                    fail.failure_code = FailureCode::OomKilled;
                    fail.oom_killed = true;
                    fail.signal = vmm_exit.as_ref().and_then(|e| e.signal).or(Some(SIGKILL));
                    fail.vmm_boot_fault = false;
                    fail.infra_retryable = false;
                    "sandbox terminated by cgroup OOM killer".clone_into(&mut fail.detail);
                }
                if fail.cgroup_memory_peak_bytes.is_none() {
                    fail.cgroup_memory_peak_bytes = peak_mem;
                }
                self.finalize_failure(inv, sandbox_id, artifacts, fail)
                    .await
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "orchestrates the 6-phase 5-port Guest-to-Host protocol with timeout and cancellation handling"
    )]
    async fn drive_protocol(
        &self,
        req: &ExecutionRequest,
        inv: &mut InvocationRecord,
        handle: &dyn SandboxHandle,
        boot_start: Instant,
        cancel: &CancelSignal,
    ) -> Result<(Value, Vec<ArtifactRecord>), (FailureInfo, Vec<ArtifactRecord>)> {
        // Phase 1-3: Ready -> Prepare -> Stage under boot_timeout.
        let boot_fut = async {
            let mut ctrl = handshake_ready_and_prepare(req, handle).await?;
            stage_run_files(
                handle,
                &mut ctrl,
                &req.input_json,
                &req.rendered_prompt,
                &req.output_schema,
            )
            .await?;
            Ok::<Box<dyn AsyncStream>, FailureInfo>(ctrl)
        };

        let mut ctrl = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                inv.phase_timings.boot_ms = Some(elapsed_ms(boot_start));
                let reason = cancel.reason().unwrap_or(CancelReason::UserCancelled);
                return Err((FailureInfo::from_cancel(reason, String::new()), Vec::new()));
            }
            res = tokio::time::timeout(self.deps.vmm_config.boot_timeout, boot_fut) => {
                inv.phase_timings.boot_ms = Some(elapsed_ms(boot_start));
                match res {
                    Ok(Ok(ctrl)) => ctrl,
                    Ok(Err(fail)) => return Err((fail, Vec::new())),
                    Err(_elapsed) => {
                        return Err((
                            FailureInfo {
                                status: InvocationStatus::Failed,
                                failure_class: FailureClass::Infra,
                                failure_code: FailureCode::BootTimeout,
                                exit_code: None,
                                signal: None,
                                oom_killed: false,
                                cgroup_memory_peak_bytes: None,
                                log_tail: String::new(),
                                detail: format!(
                                    "sandbox did not reach Staged within boot_timeout ({:?})",
                                    self.deps.vmm_config.boot_timeout
                                ),
                                vmm_boot_fault: true,
                                infra_retryable: true,
                            },
                            Vec::new(),
                        ));
                    }
                }
            }
        };

        // Phase 4: Exec with execution_timeout, heartbeat_timeout, and CancelSignal.
        let exec_start = Instant::now();
        let exec_outcome = self
            .exec_and_capture_logs(req, handle, &mut ctrl, cancel)
            .await;
        inv.phase_timings.exec_ms = Some(elapsed_ms(exec_start));

        let mut artifacts = Vec::new();
        let captured_logs = match &exec_outcome {
            ExecOutcome::Exited { logs, .. }
            | ExecOutcome::ExecutionTimeout { logs }
            | ExecOutcome::HeartbeatTimeout { logs }
            | ExecOutcome::Cancelled { logs, .. }
            | ExecOutcome::StreamDropped { logs, .. } => logs,
        };

        if !captured_logs.scrubbed_combined.is_empty()
            && let Ok(log_art) = self
                .persist_artifact(
                    inv,
                    "logs.txt",
                    "text/plain; charset=utf-8",
                    captured_logs.scrubbed_combined.as_bytes(),
                )
                .await
        {
            artifacts.push(log_art);
        }

        match exec_outcome {
            ExecOutcome::Cancelled { reason, logs } => {
                // Two-stage teardown: Cancel -> wait up to teardown_grace -> escalate in outer stop/destroy.
                // Skip Port 5005 harvest on cancelled teardowns (ADR-0005 / ADR-0010).
                let grace_start = Instant::now();
                let _ = send_cancel_and_wait_grace(&mut ctrl, self.deps.vmm_config.teardown_grace)
                    .await;
                inv.phase_timings.teardown_ms = Some(elapsed_ms(grace_start));
                Err((
                    FailureInfo::from_cancel(reason, logs.scrubbed_combined),
                    artifacts,
                ))
            }
            ExecOutcome::HeartbeatTimeout { logs } => {
                let grace_start = Instant::now();
                let _ = send_cancel_and_wait_grace(&mut ctrl, self.deps.vmm_config.teardown_grace)
                    .await;
                inv.phase_timings.teardown_ms = Some(elapsed_ms(grace_start));
                Err((
                    FailureInfo {
                        status: InvocationStatus::Failed,
                        failure_class: FailureClass::Infra,
                        failure_code: FailureCode::HeartbeatTimeout,
                        exit_code: None,
                        signal: None,
                        oom_killed: false,
                        cgroup_memory_peak_bytes: None,
                        log_tail: logs.scrubbed_combined,
                        detail: format!(
                            "guest silent past heartbeat_timeout ({:?})",
                            self.deps.vmm_config.heartbeat_timeout
                        ),
                        vmm_boot_fault: false,
                        infra_retryable: true,
                    },
                    artifacts,
                ))
            }
            ExecOutcome::ExecutionTimeout { logs } => {
                let grace_start = Instant::now();
                let exited_cleanly =
                    send_cancel_and_wait_grace(&mut ctrl, self.deps.vmm_config.teardown_grace)
                        .await;
                inv.phase_timings.teardown_ms = Some(elapsed_ms(grace_start));

                if exited_cleanly {
                    // Best-effort bounded partial diagnostic harvest (never passes output.json downstream).
                    let harvest_start = Instant::now();
                    if let Ok(partial) = harvest_run_files(
                        handle,
                        &mut ctrl,
                        false,
                        true,
                        PARTIAL_HARVEST_DEADLINE_MS,
                        None,
                    )
                    .await
                    {
                        for (rel_path, data) in partial.artifacts {
                            let ct = guess_content_type(&rel_path);
                            if let Ok(art) = self.persist_artifact(inv, &rel_path, ct, &data).await
                            {
                                artifacts.push(art);
                            }
                        }
                    }
                    inv.phase_timings.harvest_ms = Some(elapsed_ms(harvest_start));
                    let _ = write_frame_limited_async(
                        &mut ctrl,
                        &HostControlMsg::Shutdown,
                        MAX_CONTROL_FRAME_LEN,
                    )
                    .await;
                }

                Err((
                    FailureInfo {
                        status: InvocationStatus::TimedOut,
                        failure_class: FailureClass::Resource,
                        failure_code: FailureCode::ExecutionTimeout,
                        exit_code: None,
                        signal: Some(SIGTERM),
                        oom_killed: false,
                        cgroup_memory_peak_bytes: None,
                        log_tail: logs.scrubbed_combined,
                        detail: format!(
                            "agent CLI exceeded execution_timeout ({:?})",
                            req.execution_timeout
                        ),
                        vmm_boot_fault: false,
                        infra_retryable: false,
                    },
                    artifacts,
                ))
            }
            ExecOutcome::StreamDropped { detail, logs } => {
                // Could be cgroup OOM (upgraded after stop/probe check in outer caller) or VMM crash.
                Err((
                    FailureInfo {
                        status: InvocationStatus::Failed,
                        failure_class: FailureClass::Infra,
                        failure_code: FailureCode::VmmCrashed,
                        exit_code: None,
                        signal: None,
                        oom_killed: false,
                        cgroup_memory_peak_bytes: None,
                        log_tail: logs.scrubbed_combined,
                        detail,
                        vmm_boot_fault: false,
                        infra_retryable: true,
                    },
                    artifacts,
                ))
            }
            ExecOutcome::Exited {
                exit_code,
                signal,
                logs,
            } => {
                inv.exit_code = exit_code;
                inv.signal = signal;

                if exit_code != Some(0) || signal.is_some() {
                    // Best-effort partial diagnostic harvest on agent non-zero exit (never passes output.json).
                    let harvest_start = Instant::now();
                    if let Ok(partial) = harvest_run_files(
                        handle,
                        &mut ctrl,
                        false,
                        true,
                        PARTIAL_HARVEST_DEADLINE_MS,
                        None,
                    )
                    .await
                    {
                        for (rel_path, data) in partial.artifacts {
                            let ct = guess_content_type(&rel_path);
                            if let Ok(art) = self.persist_artifact(inv, &rel_path, ct, &data).await
                            {
                                artifacts.push(art);
                            }
                        }
                    }
                    inv.phase_timings.harvest_ms = Some(elapsed_ms(harvest_start));
                    let _ = write_frame_limited_async(
                        &mut ctrl,
                        &HostControlMsg::Shutdown,
                        MAX_CONTROL_FRAME_LEN,
                    )
                    .await;
                    return Err((
                        FailureInfo {
                            status: InvocationStatus::Failed,
                            failure_class: FailureClass::Agent,
                            failure_code: FailureCode::NonZeroExit,
                            exit_code,
                            signal,
                            oom_killed: false,
                            cgroup_memory_peak_bytes: None,
                            log_tail: logs.scrubbed_combined,
                            detail: format!(
                                "agent exited abnormally (exit_code={exit_code:?}, signal={signal:?})"
                            ),
                            vmm_boot_fault: false,
                            infra_retryable: false,
                        },
                        artifacts,
                    ));
                }

                // Phase 5: Full Harvest over Port 5005 + output validation.
                let harvest_start = Instant::now();
                let include_output = req.output_mode == OutputMode::File;
                let harvested = match harvest_run_files(
                    handle,
                    &mut ctrl,
                    include_output,
                    false,
                    DEFAULT_HARVEST_DEADLINE_MS,
                    Some(cancel),
                )
                .await
                {
                    Ok(h) => h,
                    Err(mut fail) => {
                        inv.phase_timings.harvest_ms = Some(elapsed_ms(harvest_start));
                        fail.log_tail = logs.scrubbed_combined;
                        return Err((fail, artifacts));
                    }
                };

                let output_val =
                    match extract_and_validate_output(req, inv, &logs, harvested.output_json) {
                        Ok(v) => v,
                        Err(fail) => {
                            inv.phase_timings.harvest_ms = Some(elapsed_ms(harvest_start));
                            let _ = write_frame_limited_async(
                                &mut ctrl,
                                &HostControlMsg::Shutdown,
                                MAX_CONTROL_FRAME_LEN,
                            )
                            .await;
                            return Err((fail, artifacts));
                        }
                    };

                let output_bytes = match serde_json::to_vec_pretty(&output_val) {
                    Ok(b) => b,
                    Err(err) => {
                        inv.phase_timings.harvest_ms = Some(elapsed_ms(harvest_start));
                        return Err((
                            FailureInfo::internal(format!(
                                "failed serializing validated output: {err}"
                            )),
                            artifacts,
                        ));
                    }
                };
                match self
                    .persist_artifact(inv, "output.json", "application/json", &output_bytes)
                    .await
                {
                    Ok(art) => artifacts.push(art),
                    Err(err) => {
                        inv.phase_timings.harvest_ms = Some(elapsed_ms(harvest_start));
                        return Err((
                            FailureInfo::internal(format!("failed persisting output.json: {err}")),
                            artifacts,
                        ));
                    }
                }

                for (rel_path, data) in harvested.artifacts {
                    let ct = guess_content_type(&rel_path);
                    match self.persist_artifact(inv, &rel_path, ct, &data).await {
                        Ok(art) => artifacts.push(art),
                        Err(err) => {
                            inv.phase_timings.harvest_ms = Some(elapsed_ms(harvest_start));
                            return Err((
                                FailureInfo::internal(format!(
                                    "failed persisting artifact '{rel_path}': {err}"
                                )),
                                artifacts,
                            ));
                        }
                    }
                }
                inv.phase_timings.harvest_ms = Some(elapsed_ms(harvest_start));

                // Phase 6: Shutdown.
                let _ = write_frame_limited_async(
                    &mut ctrl,
                    &HostControlMsg::Shutdown,
                    MAX_CONTROL_FRAME_LEN,
                )
                .await;

                Ok((output_val, artifacts))
            }
        }
    }

    async fn exec_and_capture_logs(
        &self,
        req: &ExecutionRequest,
        handle: &dyn SandboxHandle,
        ctrl: &mut Box<dyn AsyncStream>,
        cancel: &CancelSignal,
    ) -> ExecOutcome {
        if let Err(err) = write_frame_limited_async(
            &mut *ctrl,
            &HostControlMsg::Exec {
                command: req.command.clone(),
                args: req.args.clone(),
                env: req.env.clone(),
                workdir: req.workdir.clone(),
            },
            MAX_CONTROL_FRAME_LEN,
        )
        .await
        {
            return ExecOutcome::StreamDropped {
                detail: format!("failed sending Exec frame: {err}"),
                logs: CapturedLogs::default(),
            };
        }

        let logs_stream = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return ExecOutcome::Cancelled {
                    reason: cancel.reason().unwrap_or(CancelReason::UserCancelled),
                    logs: CapturedLogs::default(),
                };
            }
            res = tokio::time::timeout(self.deps.vmm_config.heartbeat_timeout, handle.accept_port(PORT_LOGS)) => {
                match res {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(err)) => {
                        return ExecOutcome::StreamDropped {
                            detail: format!("failed accepting Port 5004 logs stream: {err}"),
                            logs: CapturedLogs::default(),
                        };
                    }
                    Err(_elapsed) => {
                        return ExecOutcome::HeartbeatTimeout {
                            logs: CapturedLogs::default(),
                        };
                    }
                }
            }
        };

        let log_sink = Arc::new(Mutex::new(LogSink::default()));
        let log_task = tokio::spawn(drain_port_5004_logs(logs_stream, Arc::clone(&log_sink)));

        let exec_deadline = deadline_after(req.execution_timeout);
        let hb_timeout = self.deps.vmm_config.heartbeat_timeout;

        let wait_result = loop {
            let hb_deadline = deadline_after(hb_timeout);
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    break WaitOutcome::Cancelled(cancel.reason().unwrap_or(CancelReason::UserCancelled));
                }
                () = tokio::time::sleep_until(exec_deadline) => {
                    break WaitOutcome::ExecutionTimeout;
                }
                () = tokio::time::sleep_until(hb_deadline) => {
                    break WaitOutcome::HeartbeatTimeout;
                }
                frame = read_frame_limited_async::<_, GuestControlMsg>(&mut *ctrl, MAX_CONTROL_FRAME_LEN) => {
                    match frame {
                        Ok(GuestControlMsg::Heartbeat { .. }) => {}
                        Ok(GuestControlMsg::Exited { exit_code, signal }) => {
                            break WaitOutcome::Exited { exit_code, signal };
                        }
                        Ok(GuestControlMsg::Error { code, message }) => {
                            break WaitOutcome::StreamDropped(format!(
                                "guest supervisor error ({code}): {message}"
                            ));
                        }
                        Ok(other) => {
                            break WaitOutcome::StreamDropped(format!(
                                "unexpected control frame during Exec: {other:?}"
                            ));
                        }
                        Err(err) => {
                            break WaitOutcome::StreamDropped(format!(
                                "control stream interrupted during Exec: {err}"
                            ));
                        }
                    }
                }
            }
        };

        let logs = collect_logs(log_task, &log_sink, &req.invocation_id).await;

        match wait_result {
            WaitOutcome::Exited { exit_code, signal } => ExecOutcome::Exited {
                exit_code,
                signal,
                logs,
            },
            WaitOutcome::ExecutionTimeout => ExecOutcome::ExecutionTimeout { logs },
            WaitOutcome::HeartbeatTimeout => ExecOutcome::HeartbeatTimeout { logs },
            WaitOutcome::Cancelled(reason) => ExecOutcome::Cancelled { reason, logs },
            WaitOutcome::StreamDropped(detail) => ExecOutcome::StreamDropped { detail, logs },
        }
    }

    async fn persist_artifact(
        &self,
        inv: &InvocationRecord,
        rel_path: &str,
        content_type: &str,
        data: &[u8],
    ) -> Result<ArtifactRecord, SchedulerError> {
        let key = ObjectKey::parse(format!("runs/{}/{}/{rel_path}", inv.flow_run_id, inv.id))
            .map_err(|err| SchedulerError::invalid_request(err.to_string()))?;
        let meta = self
            .deps
            .objects
            .put(&key, Bytes::copy_from_slice(data))
            .await?;
        let record = ArtifactRecord {
            id: ArtifactId::new(),
            flow_run_id: inv.flow_run_id.clone(),
            invocation_id: inv.id.clone(),
            path: rel_path.to_owned(),
            object_key: meta.key,
            content_type: content_type.to_owned(),
            size_bytes: meta.size_bytes,
            sha256: meta.sha256,
            created_at: Utc::now(),
        };
        self.deps.state.record_artifact(record.clone()).await?;
        Ok(record)
    }

    async fn finalize_failure(
        &self,
        mut inv: InvocationRecord,
        sandbox_id: SandboxId,
        artifacts: Vec<ArtifactRecord>,
        fail: FailureInfo,
    ) -> Result<LifecycleResult, SchedulerError> {
        let diag = DiagnosticBundle {
            invocation_id: inv.id.clone(),
            flow_run_id: inv.flow_run_id.clone(),
            failure_class: fail.failure_class,
            failure_code: fail.failure_code,
            exit_code: fail.exit_code,
            signal: fail.signal,
            oom_killed: fail.oom_killed,
            cgroup_memory_peak_bytes: fail.cgroup_memory_peak_bytes,
            vmm_console_tail: truncate_tail_utf8("", MAX_DIAG_CONSOLE_TAIL_BYTES),
            log_tail: truncate_tail_utf8(
                &scrub_sentinel_tokens(&fail.log_tail),
                MAX_DIAG_LOG_TAIL_BYTES,
            ),
            recent_egress_denials: Vec::new(),
            phase_timings: inv.phase_timings.clone(),
            detail: scrub_sentinel_tokens(&fail.detail),
            captured_at: Utc::now(),
        };

        let diag_key = ObjectKey::parse(format!(
            "runs/{}/{}/diagnostic-bundle.json",
            inv.flow_run_id, inv.id
        ))
        .map_err(|err| SchedulerError::invalid_request(err.to_string()))?;

        if let Ok(bytes) = serde_json::to_vec_pretty(&diag)
            && self
                .deps
                .objects
                .put(&diag_key, Bytes::from(bytes))
                .await
                .is_ok()
        {
            inv.diagnostic_bundle_key = Some(diag_key);
        }

        inv.status = fail.status;
        inv.exit_code = fail.exit_code;
        inv.signal = fail.signal;
        inv.failure_class = Some(fail.failure_class);
        inv.failure_code = Some(fail.failure_code);
        inv.error_message = Some(diag.detail.clone());
        inv.finished_at = Some(Utc::now());
        self.deps.state.upsert_invocation(inv.clone()).await?;

        Ok(LifecycleResult {
            invocation: inv,
            sandbox_id,
            artifacts,
            diagnostic_bundle: Some(diag),
            vmm_boot_fault: fail.vmm_boot_fault,
            infra_retryable: fail.infra_retryable,
        })
    }
}

enum WaitOutcome {
    Exited {
        exit_code: Option<i32>,
        signal: Option<i32>,
    },
    ExecutionTimeout,
    HeartbeatTimeout,
    Cancelled(CancelReason),
    StreamDropped(String),
}

enum ExecOutcome {
    Exited {
        exit_code: Option<i32>,
        signal: Option<i32>,
        logs: CapturedLogs,
    },
    ExecutionTimeout {
        logs: CapturedLogs,
    },
    HeartbeatTimeout {
        logs: CapturedLogs,
    },
    Cancelled {
        reason: CancelReason,
        logs: CapturedLogs,
    },
    StreamDropped {
        detail: String,
        logs: CapturedLogs,
    },
}

struct FailureInfo {
    status: InvocationStatus,
    failure_class: FailureClass,
    failure_code: FailureCode,
    exit_code: Option<i32>,
    signal: Option<i32>,
    oom_killed: bool,
    cgroup_memory_peak_bytes: Option<u64>,
    log_tail: String,
    detail: String,
    vmm_boot_fault: bool,
    infra_retryable: bool,
}

impl FailureInfo {
    fn from_cancel(reason: CancelReason, log_tail: String) -> Self {
        let (failure_class, failure_code) = reason.taxonomy();
        Self {
            status: reason.invocation_status(),
            failure_class,
            failure_code,
            exit_code: None,
            signal: Some(SIGTERM),
            oom_killed: false,
            cgroup_memory_peak_bytes: None,
            log_tail,
            detail: format!("invocation terminated: {reason:?}"),
            vmm_boot_fault: false,
            infra_retryable: false,
        }
    }

    fn internal(detail: impl Into<String>) -> Self {
        Self {
            status: InvocationStatus::Failed,
            failure_class: FailureClass::Infra,
            failure_code: FailureCode::InternalError,
            exit_code: None,
            signal: None,
            oom_killed: false,
            cgroup_memory_peak_bytes: None,
            log_tail: String::new(),
            detail: detail.into(),
            vmm_boot_fault: false,
            infra_retryable: false,
        }
    }
}

#[derive(Default)]
struct CapturedLogs {
    raw_stdout: String,
    scrubbed_combined: String,
}

struct HarvestedFiles {
    output_json: Option<Vec<u8>>,
    artifacts: Vec<(String, Vec<u8>)>,
}

async fn send_cancel_and_wait_grace(ctrl: &mut Box<dyn AsyncStream>, grace: Duration) -> bool {
    let grace_ms = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX);
    if write_frame_limited_async(
        &mut *ctrl,
        &HostControlMsg::Cancel { grace_ms },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .is_err()
    {
        return false;
    }

    let deadline = deadline_after(grace);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return false;
        }
        match tokio::time::timeout(
            remaining,
            read_frame_limited_async::<_, GuestControlMsg>(&mut *ctrl, MAX_CONTROL_FRAME_LEN),
        )
        .await
        {
            Ok(Ok(GuestControlMsg::Exited { .. })) => return true,
            Ok(Ok(GuestControlMsg::Heartbeat { .. })) => {}
            _ => return false,
        }
    }
}

async fn handshake_ready_and_prepare(
    req: &ExecutionRequest,
    handle: &dyn SandboxHandle,
) -> Result<Box<dyn AsyncStream>, FailureInfo> {
    let mut ctrl = handle
        .accept_port(PORT_CONTROL)
        .await
        .map_err(|err| FailureInfo {
            status: InvocationStatus::Failed,
            failure_class: FailureClass::Infra,
            failure_code: FailureCode::VmmCrashed,
            exit_code: None,
            signal: None,
            oom_killed: false,
            cgroup_memory_peak_bytes: None,
            log_tail: String::new(),
            detail: format!("failed accepting Port 5001 control stream: {err}"),
            vmm_boot_fault: true,
            infra_retryable: true,
        })?;

    let ready: GuestControlMsg = read_frame_limited_async(&mut ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .map_err(|err| boot_proto_err("Ready", &err))?;

    match ready {
        GuestControlMsg::Ready {
            protocol_version, ..
        } if protocol_version == PROTOCOL_VERSION => {}
        other => {
            return Err(FailureInfo {
                status: InvocationStatus::Failed,
                failure_class: FailureClass::Infra,
                failure_code: FailureCode::VmmCrashed,
                exit_code: None,
                signal: None,
                oom_killed: false,
                cgroup_memory_peak_bytes: None,
                log_tail: String::new(),
                detail: format!("unexpected initial guest control frame: {other:?}"),
                vmm_boot_fault: true,
                infra_retryable: true,
            });
        }
    }

    write_frame_limited_async(
        &mut ctrl,
        &HostControlMsg::Prepare {
            workspace_mode: req.workspace_mode,
            egress_enabled: req.egress_enabled,
            proxy_ca_pem: None,
            agent_uid: DEFAULT_AGENT_UID,
            agent_gid: DEFAULT_AGENT_GID,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .map_err(|err| boot_proto_err("Prepare", &err))?;

    let prepared: GuestControlMsg = read_frame_limited_async(&mut ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .map_err(|err| boot_proto_err("Prepared", &err))?;
    if !matches!(prepared, GuestControlMsg::Prepared { .. }) {
        return Err(FailureInfo {
            status: InvocationStatus::Failed,
            failure_class: FailureClass::Infra,
            failure_code: FailureCode::VmmCrashed,
            exit_code: None,
            signal: None,
            oom_killed: false,
            cgroup_memory_peak_bytes: None,
            log_tail: String::new(),
            detail: format!("expected Prepared, got {prepared:?}"),
            vmm_boot_fault: true,
            infra_retryable: true,
        });
    }

    Ok(ctrl)
}

#[expect(
    clippy::too_many_lines,
    reason = "sequential Port 5005 staging handshake over CBOR chunks"
)]
async fn stage_run_files(
    handle: &dyn SandboxHandle,
    ctrl: &mut Box<dyn AsyncStream>,
    input: &Value,
    rendered_prompt: &str,
    output_schema: &Value,
) -> Result<(), FailureInfo> {
    let input_bytes = serde_json::to_vec_pretty(input)
        .map_err(|err| FailureInfo::internal(format!("failed serializing input.json: {err}")))?;
    let schema_bytes = serde_json::to_vec_pretty(output_schema).map_err(|err| {
        FailureInfo::internal(format!("failed serializing output-schema.json: {err}"))
    })?;

    let files: Vec<(&str, Vec<u8>)> = vec![
        ("input.json", input_bytes),
        ("prompt.md", rendered_prompt.as_bytes().to_vec()),
        ("runtime/output-schema.json", schema_bytes),
    ];

    let manifest_entries: Vec<StageFileEntry> = files
        .iter()
        .map(|(path, data)| StageFileEntry {
            path: (*path).to_owned(),
            size_bytes: data.len() as u64,
            sha256: hex::encode(Sha256::digest(data)),
            read_only: true,
        })
        .collect();

    write_frame_limited_async(
        &mut *ctrl,
        &HostControlMsg::Stage {
            manifest: StageManifest {
                files: manifest_entries,
            },
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .map_err(|err| boot_proto_err("Stage", &err))?;

    let mut transfer = handle
        .accept_port(PORT_TRANSFER)
        .await
        .map_err(|err| FailureInfo {
            status: InvocationStatus::Failed,
            failure_class: FailureClass::Infra,
            failure_code: FailureCode::VmmCrashed,
            exit_code: None,
            signal: None,
            oom_killed: false,
            cgroup_memory_peak_bytes: None,
            log_tail: String::new(),
            detail: format!("failed accepting Port 5005 stage stream: {err}"),
            vmm_boot_fault: true,
            infra_retryable: true,
        })?;

    let mut total_bytes: u64 = 0;
    for (path, data) in &files {
        let sha = hex::encode(Sha256::digest(data));
        write_frame_limited_async(
            &mut transfer,
            &TransferMsg::StageFileStart {
                path: (*path).to_owned(),
                size_bytes: data.len() as u64,
                sha256: sha.clone(),
                read_only: true,
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await
        .map_err(|err| boot_proto_err("StageFileStart", &err))?;

        for chunk in data.chunks(MAX_CHUNK_LEN) {
            write_frame_limited_async(
                &mut transfer,
                &TransferMsg::Chunk {
                    data: chunk.to_vec(),
                },
                MAX_TRANSFER_FRAME_LEN,
            )
            .await
            .map_err(|err| boot_proto_err("Stage Chunk", &err))?;
        }

        write_frame_limited_async(
            &mut transfer,
            &TransferMsg::FileEnd { sha256: sha },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await
        .map_err(|err| boot_proto_err("Stage FileEnd", &err))?;
        total_bytes = total_bytes.saturating_add(data.len() as u64);
    }

    let file_count = u32::try_from(files.len()).unwrap_or(u32::MAX);
    write_frame_limited_async(
        &mut transfer,
        &TransferMsg::TransferDone {
            file_count,
            total_bytes,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await
    .map_err(|err| boot_proto_err("Stage TransferDone", &err))?;
    drop(transfer);

    let staged: GuestControlMsg = read_frame_limited_async(&mut *ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .map_err(|err| boot_proto_err("Staged", &err))?;
    if !matches!(staged, GuestControlMsg::Staged) {
        return Err(FailureInfo {
            status: InvocationStatus::Failed,
            failure_class: FailureClass::Infra,
            failure_code: FailureCode::VmmCrashed,
            exit_code: None,
            signal: None,
            oom_killed: false,
            cgroup_memory_peak_bytes: None,
            log_tail: String::new(),
            detail: format!("expected Staged, got {staged:?}"),
            vmm_boot_fault: true,
            infra_retryable: true,
        });
    }

    Ok(())
}

/// Gives the drain task [`LOG_DRAIN_GRACE`] to reach EOF, aborts it otherwise, and returns
/// everything captured so far.
async fn collect_logs(
    log_task: tokio::task::JoinHandle<()>,
    sink: &Mutex<LogSink>,
    invocation_id: &InvocationId,
) -> CapturedLogs {
    let abort = log_task.abort_handle();
    if tokio::time::timeout(LOG_DRAIN_GRACE, log_task)
        .await
        .is_err()
    {
        abort.abort();
        tracing::warn!(
            name: "lifecycle.logs.drain_timeout",
            invocation_id = %invocation_id,
            "Port 5004 log stream still open after the agent stopped; keeping logs read so far"
        );
    }
    std::mem::take(&mut *sink.lock()).into_captured()
}

/// Bounded in-memory capture of one Sandbox's Port `5004` output, shared with the drain task.
#[derive(Debug, Default)]
struct LogSink {
    raw_stdout: Vec<u8>,
    scrubbed_combined: String,
    combined_truncated: bool,
}

impl LogSink {
    fn push_stdout(&mut self, bytes: &[u8]) {
        self.raw_stdout.extend_from_slice(bytes);
        let excess = self
            .raw_stdout
            .len()
            .saturating_sub(MAX_CAPTURED_STDOUT_BYTES);
        if excess > MAX_CAPTURED_STDOUT_BYTES / 2 {
            self.raw_stdout.drain(..excess);
        }
    }

    fn push_scrubbed(&mut self, text: &str) {
        self.scrubbed_combined.push_str(text);
        let excess = self
            .scrubbed_combined
            .len()
            .saturating_sub(MAX_CAPTURED_LOG_BYTES);
        if excess > MAX_CAPTURED_LOG_BYTES / 2 {
            let mut cut = excess;
            while !self.scrubbed_combined.is_char_boundary(cut) {
                cut += 1;
            }
            self.scrubbed_combined.drain(..cut);
            self.combined_truncated = true;
        }
    }

    fn into_captured(self) -> CapturedLogs {
        let stdout_start = self
            .raw_stdout
            .len()
            .saturating_sub(MAX_CAPTURED_STDOUT_BYTES);
        let mut scrubbed_combined = self.scrubbed_combined;
        let mut truncated = self.combined_truncated;
        if scrubbed_combined.len() > MAX_CAPTURED_LOG_BYTES {
            scrubbed_combined = truncate_tail_utf8(&scrubbed_combined, MAX_CAPTURED_LOG_BYTES);
            truncated = true;
        }
        if truncated {
            scrubbed_combined.insert_str(0, LOG_TRUNCATION_MARKER);
        }
        CapturedLogs {
            raw_stdout: String::from_utf8_lossy(&self.raw_stdout[stdout_start..]).into_owned(),
            scrubbed_combined,
        }
    }
}

async fn drain_port_5004_logs(mut stream: Box<dyn AsyncStream>, sink: Arc<Mutex<LogSink>>) {
    let mut stdout_carry = SentinelCarry::default();
    let mut stderr_carry = SentinelCarry::default();
    while let Ok(frame) =
        read_frame_limited_async::<_, LogFrame>(&mut stream, MAX_LOG_FRAME_LEN).await
    {
        let scrubbed = match frame.stream {
            LogStreamKind::Stdout => stdout_carry.push(&frame.data),
            LogStreamKind::Stderr => stderr_carry.push(&frame.data),
        };
        let mut guard = sink.lock();
        if frame.stream == LogStreamKind::Stdout {
            guard.push_stdout(&frame.data);
        }
        guard.push_scrubbed(&scrubbed);
    }
    let mut guard = sink.lock();
    guard.push_scrubbed(&stdout_carry.finish());
    guard.push_scrubbed(&stderr_carry.finish());
}

async fn harvest_run_files(
    handle: &dyn SandboxHandle,
    ctrl: &mut Box<dyn AsyncStream>,
    include_output: bool,
    partial: bool,
    deadline_ms: u64,
    cancel: Option<&CancelSignal>,
) -> Result<HarvestedFiles, FailureInfo> {
    write_frame_limited_async(
        &mut *ctrl,
        &HostControlMsg::Harvest {
            include_output,
            partial,
            deadline_ms,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .map_err(|err| exec_proto_err("Harvest", &err))?;

    let mut stream = tokio::time::timeout(
        Duration::from_millis(deadline_ms),
        handle.accept_port(PORT_TRANSFER),
    )
    .await
    .map_err(|_elapsed| FailureInfo::internal("Port 5005 harvest accept timed out"))?
    .map_err(|err| FailureInfo {
        status: InvocationStatus::Failed,
        failure_class: FailureClass::Infra,
        failure_code: FailureCode::VmmCrashed,
        exit_code: None,
        signal: None,
        oom_killed: false,
        cgroup_memory_peak_bytes: None,
        log_tail: String::new(),
        detail: format!("failed accepting Port 5005 harvest stream: {err}"),
        vmm_boot_fault: false,
        infra_retryable: true,
    })?;

    let budget = Duration::from_millis(deadline_ms).saturating_add(HARVEST_ACK_GRACE);
    let receive = tokio::time::timeout(budget, receive_harvest(&mut stream, ctrl, include_output));
    let received = match cancel {
        Some(cancel) => tokio::select! {
            biased;
            () = cancel.cancelled() => {
                let reason = cancel.reason().unwrap_or(CancelReason::UserCancelled);
                return Err(FailureInfo::from_cancel(reason, String::new()));
            }
            res = receive => res,
        },
        None => receive.await,
    };
    received.map_err(|_elapsed| {
        FailureInfo::internal(format!(
            "Port 5005 harvest did not finish within {}ms",
            budget.as_millis()
        ))
    })?
}

#[expect(
    clippy::too_many_lines,
    reason = "sequential Port 5005 frame validation with wire quota enforcement and SHA-256 verification"
)]
async fn receive_harvest(
    stream: &mut Box<dyn AsyncStream>,
    ctrl: &mut Box<dyn AsyncStream>,
    include_output: bool,
) -> Result<HarvestedFiles, FailureInfo> {
    let mut output_json: Option<Vec<u8>> = None;
    let mut artifacts: Vec<(String, Vec<u8>)> = Vec::new();
    let mut current_path: Option<String> = None;
    let mut current_declared: u64 = 0;
    let mut current_buf: Vec<u8> = Vec::new();
    let mut artifact_bytes_total: u64 = 0;

    loop {
        let msg: TransferMsg = read_frame_limited_async(&mut *stream, MAX_TRANSFER_FRAME_LEN)
            .await
            .map_err(|err| exec_proto_err("Harvest frame", &err))?;
        match msg {
            TransferMsg::HarvestFileStart { path, size_bytes } => {
                if let Some(open) = &current_path {
                    return Err(FailureInfo::internal(format!(
                        "harvest started '{path}' while '{open}' was still open"
                    )));
                }
                validate_relative_wire_path(&path).map_err(|err| quota_failure(err.to_string()))?;
                if path == "output.json" {
                    if size_bytes > MAX_OUTPUT_BYTES {
                        return Err(quota_failure(format!(
                            "output.json size {size_bytes} exceeds limit {MAX_OUTPUT_BYTES}"
                        )));
                    }
                } else {
                    if size_bytes > MAX_SINGLE_ARTIFACT_BYTES {
                        return Err(quota_failure(format!(
                            "artifact '{path}' size {size_bytes} exceeds single-file cap"
                        )));
                    }
                    let count = u32::try_from(artifacts.len()).unwrap_or(u32::MAX);
                    if count >= MAX_HARVEST_ARTIFACT_FILES {
                        return Err(quota_failure(
                            "harvested artifact file count limit exceeded",
                        ));
                    }
                    artifact_bytes_total = artifact_bytes_total.saturating_add(size_bytes);
                    if artifact_bytes_total > MAX_HARVEST_ARTIFACT_BYTES {
                        return Err(quota_failure(
                            "harvested artifact total bytes limit exceeded",
                        ));
                    }
                }
                current_path = Some(path);
                current_declared = size_bytes;
                current_buf.clear();
            }
            TransferMsg::Chunk { data } => {
                let Some(path) = current_path.as_deref() else {
                    return Err(FailureInfo::internal(
                        "harvest Chunk frame without an open file",
                    ));
                };
                let received =
                    u64::try_from(current_buf.len().saturating_add(data.len())).unwrap_or(u64::MAX);
                if received > current_declared {
                    return Err(quota_failure(format!(
                        "harvested '{path}' exceeded its declared size {current_declared}"
                    )));
                }
                current_buf.extend_from_slice(&data);
            }
            TransferMsg::FileEnd { sha256 } => {
                let Some(path) = current_path.take() else {
                    return Err(FailureInfo::internal(
                        "harvest FileEnd frame without an open file",
                    ));
                };
                let actual_sha = hex::encode(Sha256::digest(&current_buf));
                if actual_sha != sha256 {
                    return Err(FailureInfo::internal(format!(
                        "harvest SHA-256 mismatch for '{path}'"
                    )));
                }
                let bytes = std::mem::take(&mut current_buf);
                if path == "output.json" {
                    if include_output {
                        output_json = Some(bytes);
                    }
                } else {
                    artifacts.push((path, bytes));
                }
            }
            TransferMsg::TransferDone { .. } => {
                if let Some(open) = current_path {
                    return Err(FailureInfo::internal(format!(
                        "harvest finished while '{open}' was still open"
                    )));
                }
                break;
            }
            TransferMsg::HarvestError { path, message } => {
                let target = path.as_deref().unwrap_or("<unknown>");
                return Err(quota_failure(format!(
                    "guest harvest error on '{target}': {message}"
                )));
            }
            TransferMsg::StageFileStart { .. } => {
                return Err(FailureInfo::internal(
                    "unexpected StageFileStart frame during harvest",
                ));
            }
        }
    }

    let harvested_ack: GuestControlMsg =
        read_frame_limited_async(&mut *ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .map_err(|err| exec_proto_err("Harvested", &err))?;
    if !matches!(harvested_ack, GuestControlMsg::Harvested { .. }) {
        return Err(FailureInfo::internal(format!(
            "expected Harvested, got {harvested_ack:?}"
        )));
    }

    Ok(HarvestedFiles {
        output_json,
        artifacts,
    })
}

fn extract_and_validate_output(
    req: &ExecutionRequest,
    inv: &InvocationRecord,
    logs: &CapturedLogs,
    harvested_output: Option<Vec<u8>>,
) -> Result<Value, FailureInfo> {
    let mut parsed: Value = match req.output_mode {
        OutputMode::File => {
            let bytes = harvested_output.ok_or_else(|| {
                invalid_output_failure(inv, logs, "agent exited 0 without writing /run/output.json")
            })?;
            serde_json::from_slice(&bytes).map_err(|err| {
                invalid_output_failure(inv, logs, format!("malformed /run/output.json: {err}"))
            })?
        }
        OutputMode::StdoutJson => {
            let trimmed = logs.raw_stdout.trim();
            if trimmed.is_empty() {
                return Err(invalid_output_failure(
                    inv,
                    logs,
                    "stdout_json mode received empty stdout",
                ));
            }
            serde_json::from_str::<Value>(trimmed)
                .or_else(|_| {
                    trimmed
                        .lines()
                        .rev()
                        .find_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
                        .ok_or_else(|| "no valid JSON found in stdout".to_owned())
                })
                .map_err(|msg| invalid_output_failure(inv, logs, msg))?
        }
    };

    scrub_sentinel_tokens_in_json(&mut parsed);

    let validator = jsonschema::validator_for(&req.output_schema)
        .map_err(|err| FailureInfo::internal(format!("invalid output_schema: {err}")))?;
    if let Err(err) = validator.validate(&parsed) {
        return Err(invalid_output_failure(
            inv,
            logs,
            format!("output violates output_schema: {err}"),
        ));
    }

    Ok(parsed)
}

fn invalid_output_failure(
    inv: &InvocationRecord,
    logs: &CapturedLogs,
    detail: impl Into<String>,
) -> FailureInfo {
    FailureInfo {
        status: InvocationStatus::Failed,
        failure_class: FailureClass::Agent,
        failure_code: FailureCode::InvalidOutput,
        exit_code: inv.exit_code,
        signal: inv.signal,
        oom_killed: false,
        cgroup_memory_peak_bytes: None,
        log_tail: logs.scrubbed_combined.clone(),
        detail: detail.into(),
        vmm_boot_fault: false,
        infra_retryable: false,
    }
}

fn quota_failure(detail: impl Into<String>) -> FailureInfo {
    FailureInfo {
        status: InvocationStatus::Failed,
        failure_class: FailureClass::Resource,
        failure_code: FailureCode::ArtifactQuotaExceeded,
        exit_code: None,
        signal: None,
        oom_killed: false,
        cgroup_memory_peak_bytes: None,
        log_tail: String::new(),
        detail: detail.into(),
        vmm_boot_fault: false,
        infra_retryable: false,
    }
}

fn boot_proto_err(stage: &str, err: &impl std::fmt::Display) -> FailureInfo {
    FailureInfo {
        status: InvocationStatus::Failed,
        failure_class: FailureClass::Infra,
        failure_code: FailureCode::VmmCrashed,
        exit_code: None,
        signal: None,
        oom_killed: false,
        cgroup_memory_peak_bytes: None,
        log_tail: String::new(),
        detail: format!("control protocol failure during {stage}: {err}"),
        vmm_boot_fault: true,
        infra_retryable: true,
    }
}

fn exec_proto_err(stage: &str, err: &impl std::fmt::Display) -> FailureInfo {
    FailureInfo {
        status: InvocationStatus::Failed,
        failure_class: FailureClass::Infra,
        failure_code: FailureCode::VmmCrashed,
        exit_code: None,
        signal: None,
        oom_killed: false,
        cgroup_memory_peak_bytes: None,
        log_tail: String::new(),
        detail: format!("control protocol failure during {stage}: {err}"),
        vmm_boot_fault: false,
        infra_retryable: true,
    }
}

/// Unlinks an ephemeral sandbox directory off the async runtime, logging any failure.
async fn cleanup_sandbox_dir(sandbox_dir: PathBuf) {
    let shown = sandbox_dir.display().to_string();
    let res = tokio::task::spawn_blocking(move || {
        if sandbox_dir.exists() {
            fs::remove_dir_all(&sandbox_dir)
        } else {
            Ok(())
        }
    })
    .await;
    let err = match res {
        Ok(Ok(())) => return,
        Ok(Err(err)) => err.to_string(),
        Err(join_err) => join_err.to_string(),
    };
    tracing::warn!(
        name: "lifecycle.teardown.cleanup_failed",
        path = %shown,
        error = %err,
        "failed removing ephemeral sandbox directory during teardown"
    );
}

fn guess_content_type(path: &str) -> &'static str {
    let guess = mime_guess::from_path(path).first_raw();
    guess.unwrap_or("application/octet-stream")
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn truncate_tail_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut start = input.len() - max_bytes;
    while !input.is_char_boundary(start) && start < input.len() {
        start += 1;
    }
    input[start..].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn run_harvest(frames: Vec<TransferMsg>) -> Result<HarvestedFiles, FailureInfo> {
        let (mut guest_tx, host_rx) = tokio::io::duplex(64 * 1024);
        let (_ctrl_guest, ctrl_host) = tokio::io::duplex(1024);
        for frame in &frames {
            write_frame_limited_async(&mut guest_tx, frame, MAX_TRANSFER_FRAME_LEN)
                .await
                .expect("test frame fits the transfer limit");
        }
        let mut stream: Box<dyn AsyncStream> = Box::new(host_rx);
        let mut ctrl: Box<dyn AsyncStream> = Box::new(ctrl_host);
        receive_harvest(&mut stream, &mut ctrl, true).await
    }

    fn sha(data: &[u8]) -> String {
        hex::encode(Sha256::digest(data))
    }

    #[tokio::test]
    async fn harvest_rejects_chunk_without_open_file() {
        let err = run_harvest(vec![TransferMsg::Chunk {
            data: b"orphan".to_vec(),
        }])
        .await
        .err()
        .expect("orphan chunk is rejected");
        assert!(
            err.detail.contains("without an open file"),
            "{}",
            err.detail
        );
    }

    #[tokio::test]
    async fn harvest_rejects_file_end_without_open_file() {
        let err = run_harvest(vec![TransferMsg::FileEnd { sha256: sha(b"") }])
            .await
            .err()
            .expect("orphan FileEnd is rejected");
        assert!(
            err.detail.contains("without an open file"),
            "{}",
            err.detail
        );
    }

    #[tokio::test]
    async fn harvest_rejects_chunks_beyond_declared_size() {
        let err = run_harvest(vec![
            TransferMsg::HarvestFileStart {
                path: "notes.txt".to_owned(),
                size_bytes: 4,
            },
            TransferMsg::Chunk {
                data: b"too many bytes".to_vec(),
            },
        ])
        .await
        .err()
        .expect("oversized file is rejected");
        assert_eq!(err.failure_code, FailureCode::ArtifactQuotaExceeded);
    }

    #[tokio::test]
    async fn harvest_rejects_nested_file_start() {
        let err = run_harvest(vec![
            TransferMsg::HarvestFileStart {
                path: "a.txt".to_owned(),
                size_bytes: 1,
            },
            TransferMsg::HarvestFileStart {
                path: "b.txt".to_owned(),
                size_bytes: 1,
            },
        ])
        .await
        .err()
        .expect("nested file start is rejected");
        assert!(err.detail.contains("still open"), "{}", err.detail);
    }

    #[test]
    fn log_sink_keeps_bounded_tail_and_marks_truncation() {
        let mut sink = LogSink::default();
        let line = "x".repeat(1024 * 1024);
        for _ in 0..24 {
            sink.push_scrubbed(&line);
            sink.push_stdout(line.as_bytes());
        }
        assert!(sink.scrubbed_combined.len() <= MAX_CAPTURED_LOG_BYTES * 3 / 2 + line.len());
        let captured = sink.into_captured();
        assert!(
            captured
                .scrubbed_combined
                .starts_with(LOG_TRUNCATION_MARKER)
        );
        assert!(
            captured.scrubbed_combined.len()
                <= MAX_CAPTURED_LOG_BYTES + LOG_TRUNCATION_MARKER.len()
        );
        assert_eq!(captured.raw_stdout.len(), MAX_CAPTURED_STDOUT_BYTES);
    }

    #[test]
    fn deadline_after_saturates_instead_of_overflowing() {
        let deadline = deadline_after(Duration::MAX);
        assert!(deadline > tokio::time::Instant::now());
    }
}
