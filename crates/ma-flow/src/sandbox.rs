//! Per-Invocation 5-port CBOR Sandbox execution, cancellation cascade, staging, and harvest.

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::Utc;
use dashmap::DashMap;
use ma_consult::router::{CallerContext, ConsultationRouter};
use ma_core::domain::{
    ArtifactRecord, DiagnosticBundle, FailureClass, FailureCode, InvocationLlmUsage,
    InvocationRecord, scrub_sentinel_tokens, scrub_sentinel_tokens_in_json,
};
use ma_core::ids::{ArtifactId, InvocationId, ObjectKey, SandboxId};
use ma_core::manifest::{AgentManifest, CliProfile, OutputMode};
use ma_core::traits::{
    AsyncStream, ObjectStore, SandboxBackend, SandboxHandle, SandboxSpec, StateStore,
};
use ma_obs::llm_usage::{
    CliLlmUsageReport, LlmUsageSource, PriceTable, extract_cli_llm_usage, reconcile_llm_usage,
};
use ma_obs::logs::{
    DEFAULT_LOG_TAIL_BYTES, LogIngestOptions, LogSpoolConfig, ingest_port_5004_stream,
};
use ma_obs::ring_buffer::ProxyCountersSnapshot;
use ma_obs::service::ObservabilityService;
use ma_proto::{
    GuestControlMsg, HostControlMsg, LogFrame, LogStreamKind, MAX_CHUNK_LEN, MAX_CONTROL_FRAME_LEN,
    MAX_LOG_FRAME_LEN, MAX_TRANSFER_FRAME_LEN, PORT_CONTROL, PORT_EGRESS_PROXY, PORT_LOGS,
    PORT_TRANSFER, PROTOCOL_VERSION, StageFileEntry, StageManifest, TransferMsg, WorkspaceMode,
    read_frame_limited_async, validate_relative_wire_path, write_frame_limited_async,
};
use ma_proxy::proxy::{CredentialProxy, ProxyCounters};
use ma_workspace::workspace::WorkspaceLease;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::cli_profile::{build_cli_command, extract_stdout_json};

const MAX_OUTPUT_BYTES: u64 = 1024 * 1024;
const MAX_HARVEST_ARTIFACT_FILES: u32 = 100;
const MAX_HARVEST_ARTIFACT_BYTES: u64 = 100 * 1024 * 1024;
const MAX_SINGLE_ARTIFACT_BYTES: u64 = 50 * 1024 * 1024;
pub(crate) const MAX_STAGED_INPUT_FILES: usize = 64;
pub(crate) const MAX_STAGED_INPUT_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const MAX_STAGED_SINGLE_INPUT_BYTES: u64 = 32 * 1024 * 1024;
const DEFAULT_AGENT_UID: u32 = 1000;
const DEFAULT_AGENT_GID: u32 = 1000;
const DEFAULT_HARVEST_DEADLINE_MS: u64 = 5000;
const PARTIAL_HARVEST_DEADLINE: Duration = Duration::from_secs(5);
const PARTIAL_HARVEST_DEADLINE_MS: u64 = 5000;
const DEFAULT_CANCEL_GRACE_MS: u64 = 2000;

/// Host-side limit on a full harvest, from the first transfer frame to the guest's `Harvested`.
///
/// The guest stops starting new files after `DEFAULT_HARVEST_DEADLINE_MS` (5 s); the remaining
/// 25 s lets an already started file of up to `MAX_SINGLE_ARTIFACT_BYTES` finish over vsock, so
/// only a wedged guest reaches this limit.
const HARVEST_HOST_DEADLINE: Duration = Duration::from_secs(30);

/// Longest wait for the rest of a control frame once its first byte has arrived.
///
/// The guest writes each control frame (at most `MAX_CONTROL_FRAME_LEN` bytes) in one flush, so
/// a frame still incomplete after this long means the guest is wedged.
const CTRL_FRAME_COMPLETION_TIMEOUT: Duration = Duration::from_secs(5);

/// Log bytes kept by `collect_logs` for each of the stdout and combined views.
///
/// Matches the rolling tail the observability ingest keeps, so both paths retain the same
/// amount of log output and the end of a long run (where CLI results appear) survives.
const MAX_COLLECTED_LOG_BYTES: usize = DEFAULT_LOG_TAIL_BYTES;

/// How long cancellation and timeout paths wait for the log task to drain Port 5004.
///
/// The guest closes the log stream as the process group exits; a short wait collects the
/// final lines without delaying teardown noticeably.
const LOG_DRAIN_WAIT: Duration = Duration::from_millis(250);

/// Shortest wait for the guest's `Exited` frame after sending `Cancel` on execution timeout.
///
/// Used when the configured teardown grace is shorter, so a fast guest still gets a chance to
/// report its exit before the partial harvest starts.
const MIN_EXIT_DRAIN_WAIT: Duration = Duration::from_millis(250);

/// Longest offset used when turning a manifest timeout into a deadline.
///
/// Manifest timeouts can bypass validation in dev mode; clamping keeps `Instant + timeout`
/// from overflowing (which panics). A year is far beyond any real run, so clamping never
/// shortens a legitimate timeout.
pub(crate) const MAX_DEADLINE_OFFSET: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// Returns the deadline `timeout` from now, clamped so the addition cannot overflow.
pub(crate) fn deadline_after(timeout: Duration) -> tokio::time::Instant {
    tokio::time::Instant::now() + timeout.min(MAX_DEADLINE_OFFSET)
}

/// Active Sandbox handle tracked by `FlowRunner` for live Tier 1 fleet sampling.
#[derive(Clone)]
pub struct ActiveSandboxHandle {
    /// Ephemeral Sandbox identifier.
    pub sandbox_id: SandboxId,
    /// Owning Invocation identifier.
    pub invocation_id: InvocationId,
    /// Micro Agent name running inside this Sandbox.
    pub agent_name: String,
    /// Owning Flow name.
    pub flow_name: String,
    /// Optional OS PID of the child VMM process.
    pub pid: Option<u32>,
    /// Optional host-side Credential Proxy bound to this Sandbox.
    pub proxy: Option<CredentialProxy>,
}

impl Debug for ActiveSandboxHandle {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveSandboxHandle")
            .field("sandbox_id", &self.sandbox_id)
            .field("invocation_id", &self.invocation_id)
            .field("agent_name", &self.agent_name)
            .field("flow_name", &self.flow_name)
            .field("pid", &self.pid)
            .field("has_proxy", &self.proxy.is_some())
            .finish()
    }
}

/// Monotonic cumulative Credential Proxy counters accumulated across completed Sandboxes.
#[derive(Debug, Default)]
pub(crate) struct CompletedProxyTotals {
    requests_allowed: AtomicU64,
    requests_denied: AtomicU64,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
}

impl CompletedProxyTotals {
    pub(crate) fn add(&self, counters: ProxyCounters) {
        self.requests_allowed
            .fetch_add(counters.requests_allowed, Ordering::Relaxed);
        self.requests_denied
            .fetch_add(counters.requests_denied, Ordering::Relaxed);
        self.bytes_sent
            .fetch_add(counters.bytes_sent, Ordering::Relaxed);
        self.bytes_received
            .fetch_add(counters.bytes_received, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> ProxyCountersSnapshot {
        ProxyCountersSnapshot {
            active_connections: 0,
            requests_allowed: self.requests_allowed.load(Ordering::Relaxed),
            requests_denied: self.requests_denied.load(Ordering::Relaxed),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
        }
    }
}

/// Four distinct lifecycle timeouts enforced per Sandbox Invocation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SandboxTimeouts {
    pub(crate) boot_timeout: Duration,
    pub(crate) heartbeat_timeout: Duration,
    pub(crate) execution_timeout: Duration,
    pub(crate) teardown_grace: Duration,
}

/// Scrubs all `ma_sec_*` Sentinel Tokens and any bound raw secret values from `text`.
pub(crate) fn scrub_text_and_secrets(text: &str, raw_secrets: &[String]) -> String {
    let mut scrubbed = scrub_sentinel_tokens(text);
    for secret in raw_secrets {
        if !secret.is_empty() && scrubbed.contains(secret.as_str()) {
            scrubbed = scrubbed.replace(secret.as_str(), "[REDACTED_SECRET]");
        }
    }
    scrubbed
}

#[derive(Debug, Clone)]
pub(crate) struct InvocationFailure {
    pub(crate) failure_class: FailureClass,
    pub(crate) failure_code: FailureCode,
    pub(crate) exit_code: Option<i32>,
    pub(crate) signal: Option<i32>,
    pub(crate) log_tail: String,
    pub(crate) detail: String,
}

impl InvocationFailure {
    pub(crate) fn new(
        failure_class: FailureClass,
        failure_code: FailureCode,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            failure_class,
            failure_code,
            exit_code: None,
            signal: None,
            log_tail: String::new(),
            detail: detail.into(),
        }
    }

    pub(crate) fn with_logs(
        failure_class: FailureClass,
        failure_code: FailureCode,
        exit_code: Option<i32>,
        signal: Option<i32>,
        log_tail: String,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            failure_class,
            failure_code,
            exit_code,
            signal,
            log_tail,
            detail: detail.into(),
        }
    }

    pub(crate) fn cancelled(code: FailureCode, detail: impl Into<String>) -> Self {
        Self::new(FailureClass::Cancelled, code, detail)
    }
}

#[derive(Default)]
struct CapturedLogs {
    raw_stdout: String,
    parsed_stdout_json: Option<Value>,
    cli_llm_usage: Option<CliLlmUsageReport>,
    scrubbed_combined: String,
    archived_gz_recorded: bool,
}

#[derive(Debug)]
struct HarvestedFiles {
    output_json: Option<Vec<u8>>,
    artifacts: Vec<(String, Vec<u8>)>,
}

pub(crate) struct SandboxRunContext<'a> {
    pub(crate) state: &'a Arc<dyn StateStore>,
    pub(crate) objects: &'a Arc<dyn ObjectStore>,
    pub(crate) backend: &'a Arc<dyn SandboxBackend>,
    pub(crate) sandboxes_dir: &'a Path,
    pub(crate) flow_name: &'a str,
    pub(crate) agent: &'a AgentManifest,
    pub(crate) input: &'a Value,
    pub(crate) rendered_prompt: &'a str,
    pub(crate) extra_staged_files: &'a [(String, Vec<u8>)],
    pub(crate) extra_args: &'a [String],
    pub(crate) extra_env: &'a [(String, String)],
    pub(crate) workspace_lease: Option<&'a WorkspaceLease>,
    pub(crate) workspace_mode: WorkspaceMode,
    pub(crate) proxy: Option<&'a CredentialProxy>,
    pub(crate) consult_router: Option<&'a ConsultationRouter>,
    pub(crate) caller_context: Option<CallerContext>,
    pub(crate) observability: Option<&'a ObservabilityService>,
    pub(crate) price_table: Option<&'a PriceTable>,
    pub(crate) active_sandboxes: Option<&'a DashMap<SandboxId, ActiveSandboxHandle>>,
    pub(crate) completed_proxy_totals: Option<&'a CompletedProxyTotals>,
    pub(crate) timeouts: SandboxTimeouts,
    pub(crate) raw_secrets_to_redact: &'a [String],
    pub(crate) sandbox_id: &'a SandboxId,
    pub(crate) cancel: &'a CancellationToken,
    pub(crate) cancel_code_fn: &'a (dyn Fn() -> FailureCode + Send + Sync),
}

struct ActiveSandboxSlotGuard<'a> {
    active: Option<&'a DashMap<SandboxId, ActiveSandboxHandle>>,
    sandbox_id: SandboxId,
}

impl Drop for ActiveSandboxSlotGuard<'_> {
    fn drop(&mut self) {
        if let Some(active) = self.active {
            active.remove(&self.sandbox_id);
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "orchestrates full 5-port Sandbox lifecycle with concurrent Port 5002 proxy and Port 5003 consultation loops"
)]
pub(crate) async fn run_sandbox_invocation(
    ctx: &SandboxRunContext<'_>,
    inv: &mut InvocationRecord,
) -> Result<(Value, Vec<ArtifactRecord>), InvocationFailure> {
    if ctx.cancel.is_cancelled() {
        return Err(InvocationFailure::cancelled(
            (ctx.cancel_code_fn)(),
            "invocation cancelled before sandbox spawn",
        ));
    }

    let egress_enabled = ctx.proxy.is_some_and(CredentialProxy::egress_enabled);
    let workspace_block_path = ctx
        .workspace_lease
        .map(|lease| lease.image_path().to_path_buf());
    let workspace_mode = if workspace_block_path.is_some() {
        ctx.workspace_mode
    } else {
        WorkspaceMode::None
    };

    let boot_start = Instant::now();
    tracing::info!(
        sandbox_id = %ctx.sandbox_id,
        invocation_id = %inv.id,
        flow = %ctx.flow_name,
        step_id = %inv.step_id,
        agent = %ctx.agent.name,
        backend = %ctx.backend.name(),
        egress_enabled,
        workspace_mode = ?workspace_mode,
        "starting sandbox invocation"
    );
    let spec = SandboxSpec {
        sandbox_id: ctx.sandbox_id.clone(),
        invocation_id: inv.id.clone(),
        agent_name: ctx.agent.name.clone(),
        agent_version: ctx.agent.version.clone(),
        image: ctx.agent.image.clone(),
        vcpus: ctx.agent.resources.vcpus,
        memory_mib: ctx.agent.resources.memory_mib,
        scratch_disk_mib: ctx.agent.resources.scratch_disk_mib,
        workspace_block_path,
        workspace_mode,
        egress_enabled,
        sandbox_dir: ctx.sandboxes_dir.join(ctx.sandbox_id.as_str()),
    };

    // Register before `backend.spawn()` so periodic orphan reaping never races with VM startup.
    if let Some(active) = ctx.active_sandboxes {
        active.insert(
            ctx.sandbox_id.clone(),
            ActiveSandboxHandle {
                sandbox_id: ctx.sandbox_id.clone(),
                invocation_id: inv.id.clone(),
                agent_name: ctx.agent.name.clone(),
                flow_name: ctx.flow_name.to_owned(),
                pid: None,
                proxy: ctx.proxy.cloned(),
            },
        );
    }
    let active_slot_guard = ActiveSandboxSlotGuard {
        active: ctx.active_sandboxes,
        sandbox_id: ctx.sandbox_id.clone(),
    };

    let handle_box = tokio::select! {
        biased;
        () = ctx.cancel.cancelled() => {
            return Err(InvocationFailure::cancelled(
                (ctx.cancel_code_fn)(),
                "invocation cancelled while spawning sandbox",
            ));
        }
        spawned = tokio::time::timeout(ctx.timeouts.boot_timeout, ctx.backend.spawn(spec)) => {
            match spawned {
                Ok(Ok(h)) => h,
                Ok(Err(err)) => {
                    return Err(InvocationFailure::new(
                        FailureClass::Infra,
                        FailureCode::VmmCrashed,
                        format!("failed spawning sandbox: {err}"),
                    ));
                }
                Err(_) => {
                    return Err(InvocationFailure::new(
                        FailureClass::Infra,
                        FailureCode::BootTimeout,
                        format!(
                            "sandbox spawn exceeded boot_timeout ({:?})",
                            ctx.timeouts.boot_timeout
                        ),
                    ));
                }
            }
        }
    };
    let handle: Arc<dyn SandboxHandle> = Arc::from(handle_box);

    if let Some(active) = ctx.active_sandboxes
        && let Some(mut entry) = active.get_mut(ctx.sandbox_id)
    {
        entry.pid = handle.pid();
    }

    let port_stop = CancellationToken::new();
    let attempt_cancel = ctx.cancel.child_token();

    // Forward CredentialProxy terminate_sandbox signals into attempt_cancel.
    let term_forwarder = ctx.proxy.map(|proxy| {
        let term = proxy.termination_token();
        let cancel_clone = attempt_cancel.clone();
        let stop = port_stop.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = stop.cancelled() => {}
                () = term.cancelled() => cancel_clone.cancel(),
            }
        })
    });

    // Port 5002 CredentialProxy accept loop. Connection tasks live in a JoinSet so none outlives
    // the Sandbox: they are aborted once `port_stop` fires.
    let proxy_task = ctx.proxy.map(|proxy| {
        let p = proxy.clone();
        let h = Arc::clone(&handle);
        let stop = port_stop.clone();
        tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let stream = tokio::select! {
                    () = stop.cancelled() => break,
                    Some(_) = connections.join_next(), if !connections.is_empty() => continue,
                    accepted = h.accept_port(PORT_EGRESS_PROXY) => match accepted {
                        Ok(s) => s,
                        Err(_) => break,
                    },
                };
                let p_clone = p.clone();
                connections.spawn(async move {
                    let _ = p_clone.handle_stream(stream).await;
                });
            }
            // When accepting failed first, open connections may finish until the Sandbox stops.
            tokio::select! {
                () = stop.cancelled() => {}
                () = async { while connections.join_next().await.is_some() {} } => {}
            }
            connections.shutdown().await;
        })
    });

    // Port 5003 ConsultationRouter accept loop.
    let consult_task = match (ctx.consult_router, ctx.caller_context.clone()) {
        (Some(router), Some(caller_ctx)) => {
            let r = router.clone();
            let h = Arc::clone(&handle);
            let stop = port_stop.clone();
            Some(tokio::spawn(async move {
                r.accept_loop(h, caller_ctx, stop).await;
            }))
        }
        _ => None,
    };

    let mut cli_llm_usage: Option<CliLlmUsageReport> = None;
    let mut result = drive_sandbox_protocol(
        ctx,
        inv,
        handle.as_ref(),
        boot_start,
        workspace_mode,
        egress_enabled,
        &attempt_cancel,
        &mut cli_llm_usage,
    )
    .await;

    port_stop.cancel();
    if let Some(t) = term_forwarder {
        let _ = t.await;
    }
    if let Some(t) = proxy_task {
        let _ = t.await;
    }
    if let Some(t) = consult_task {
        let _ = t.await;
    }

    // Reconcile dual-source LLM usage (CLI stdout profile primary + passive Credential Proxy fallback).
    reconcile_and_attach_llm_usage(inv, cli_llm_usage.as_ref(), ctx.proxy, ctx.price_table);

    if let Some(proxy) = ctx.proxy {
        if proxy.egress_enabled() {
            let _ = proxy.archive_audit_artifact(ctx.objects.as_ref()).await;
        }
        if let Some(term) = proxy.termination_reason() {
            result = Err(InvocationFailure::new(
                term.failure_class,
                term.failure_code,
                term.detail,
            ));
        }
    }

    let teardown_start = Instant::now();
    let stop_status = handle.stop(ctx.timeouts.teardown_grace).await;
    let _ = handle.destroy().await;
    inv.phase_timings.teardown_ms = Some(elapsed_ms(teardown_start));

    drop(active_slot_guard);
    if let (Some(totals), Some(proxy)) = (ctx.completed_proxy_totals, ctx.proxy) {
        totals.add(proxy.counters_snapshot());
    }

    if let Ok(status) = stop_status
        && status.oom_killed
        && let Err(ref mut fail) = result
    {
        fail.failure_class = FailureClass::Resource;
        fail.failure_code = FailureCode::OomKilled;
        "sandbox terminated by cgroup OOM killer".clone_into(&mut fail.detail);
    }

    match &result {
        Ok((_out, artifacts)) => {
            tracing::info!(
                sandbox_id = %ctx.sandbox_id,
                invocation_id = %inv.id,
                agent = %ctx.agent.name,
                artifacts = artifacts.len(),
                boot_ms = ?inv.phase_timings.boot_ms,
                exec_ms = ?inv.phase_timings.exec_ms,
                harvest_ms = ?inv.phase_timings.harvest_ms,
                teardown_ms = ?inv.phase_timings.teardown_ms,
                "sandbox invocation succeeded"
            );
        }
        Err(fail) => {
            tracing::warn!(
                sandbox_id = %ctx.sandbox_id,
                invocation_id = %inv.id,
                agent = %ctx.agent.name,
                failure_class = ?fail.failure_class,
                failure_code = ?fail.failure_code,
                exit_code = ?fail.exit_code,
                detail = %fail.detail,
                boot_ms = ?inv.phase_timings.boot_ms,
                exec_ms = ?inv.phase_timings.exec_ms,
                teardown_ms = ?inv.phase_timings.teardown_ms,
                "sandbox invocation failed"
            );
        }
    }

    result
}

fn reconcile_and_attach_llm_usage(
    inv: &mut InvocationRecord,
    cli_report: Option<&CliLlmUsageReport>,
    proxy: Option<&CredentialProxy>,
    price_table: Option<&PriceTable>,
) {
    let cli_usage = cli_report.map(|r| r.usage);
    let model = cli_report.and_then(|r| r.model.as_deref());
    let proxy_usage = proxy.map(CredentialProxy::llm_usage);
    let summary = reconcile_llm_usage(cli_usage, proxy_usage, model, price_table);
    if summary.source != LlmUsageSource::None {
        inv.llm_usage = Some(InvocationLlmUsage {
            llm_usage_source: match summary.source {
                LlmUsageSource::CliProfile => "cli_profile".to_owned(),
                LlmUsageSource::CredentialProxy => "credential_proxy".to_owned(),
                LlmUsageSource::None => "none".to_owned(),
            },
            model: summary.model,
            input_tokens: summary.input_tokens,
            output_tokens: summary.output_tokens,
            cache_read_tokens: summary.cache_read_tokens,
            cache_creation_tokens: summary.cache_creation_tokens,
            total_tokens: summary.total_tokens,
            discrepancy_detected: summary.discrepancy_detected,
            discrepancy_ratio: summary.discrepancy_ratio,
            estimated_cost_usd: summary.estimated_cost_usd,
        });
    }
}

async fn boot_and_stage(
    ctx: &SandboxRunContext<'_>,
    handle: &dyn SandboxHandle,
    workspace_mode: WorkspaceMode,
    egress_enabled: bool,
    attempt_cancel: &CancellationToken,
) -> Result<Box<dyn AsyncStream>, InvocationFailure> {
    let proxy_ca_pem = ctx.proxy.and_then(|p| p.ca_pem().map(<[u8]>::to_vec));
    let mut ctrl = tokio::select! {
        biased;
        () = attempt_cancel.cancelled() => {
            return Err(InvocationFailure::cancelled(
                (ctx.cancel_code_fn)(),
                "invocation cancelled during sandbox boot",
            ));
        }
        res = handshake_ready_and_prepare(handle, workspace_mode, egress_enabled, proxy_ca_pem) => res?,
    };
    tracing::debug!(
        sandbox_id = %ctx.sandbox_id,
        agent = %ctx.agent.name,
        workspace_mode = ?workspace_mode,
        egress_enabled,
        "guest supervisor Ready/Prepare handshake completed"
    );

    tokio::select! {
        biased;
        () = attempt_cancel.cancelled() => {
            return Err(InvocationFailure::cancelled(
                (ctx.cancel_code_fn)(),
                "invocation cancelled during file staging",
            ));
        }
        res = stage_run_files(
            handle,
            &mut ctrl,
            ctx.input,
            ctx.rendered_prompt,
            &ctx.agent.output_schema,
            ctx.extra_staged_files,
        ) => res?,
    }
    tracing::debug!(
        sandbox_id = %ctx.sandbox_id,
        agent = %ctx.agent.name,
        extra_files = ctx.extra_staged_files.len(),
        "staged /run files into sandbox"
    );
    Ok(ctrl)
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "coordinates full 5-port boot/stage/exec/harvest/shutdown protocol with captured LLM telemetry"
)]
async fn drive_sandbox_protocol(
    ctx: &SandboxRunContext<'_>,
    inv: &mut InvocationRecord,
    handle: &dyn SandboxHandle,
    boot_start: Instant,
    workspace_mode: WorkspaceMode,
    egress_enabled: bool,
    attempt_cancel: &CancellationToken,
    cli_llm_usage_out: &mut Option<CliLlmUsageReport>,
) -> Result<(Value, Vec<ArtifactRecord>), InvocationFailure> {
    let remaining_boot = ctx
        .timeouts
        .boot_timeout
        .saturating_sub(boot_start.elapsed());
    let mut ctrl = match tokio::time::timeout(
        remaining_boot,
        boot_and_stage(ctx, handle, workspace_mode, egress_enabled, attempt_cancel),
    )
    .await
    {
        Ok(res) => res?,
        Err(_) => {
            return Err(InvocationFailure::new(
                FailureClass::Infra,
                FailureCode::BootTimeout,
                format!(
                    "sandbox boot/stage exceeded boot_timeout ({:?})",
                    ctx.timeouts.boot_timeout
                ),
            ));
        }
    };
    inv.phase_timings.boot_ms = Some(elapsed_ms(boot_start));

    let exec_start = Instant::now();
    let exec_res = exec_and_capture_logs(ctx, handle, &mut ctrl, inv, attempt_cancel).await;
    inv.phase_timings.exec_ms = Some(elapsed_ms(exec_start));

    let captured_logs = match exec_res {
        Ok(logs) => logs,
        Err(boxed) => {
            let (fail, partial_logs) = *boxed;
            if let Some(logs) = partial_logs {
                *cli_llm_usage_out = logs.cli_llm_usage;
            }
            // Preserve any streamed Port 5004 logs even on timeout/cancellation/error.
            if !fail.log_tail.is_empty() {
                let _ = persist_artifact(
                    ctx.state,
                    ctx.objects,
                    inv,
                    "logs.txt",
                    "text/plain; charset=utf-8",
                    fail.log_tail.as_bytes(),
                )
                .await;
            }
            // On ExecutionTimeout, run a bounded 5s best-effort partial diagnostic harvest
            // (never trusting /run/output.json) before Shutdown; skip harvest on Cancelled/OOM/crash.
            if fail.failure_code == FailureCode::ExecutionTimeout {
                harvest_partial_diagnostic_artifacts(ctx, inv, handle, &mut ctrl).await;
                let _ = write_frame_limited_async(
                    &mut ctrl,
                    &HostControlMsg::Shutdown,
                    MAX_CONTROL_FRAME_LEN,
                )
                .await;
            }
            return Err(fail);
        }
    };

    cli_llm_usage_out.clone_from(&captured_logs.cli_llm_usage);

    let mut artifacts = Vec::new();
    if !captured_logs.archived_gz_recorded
        && let Ok(log_art) = persist_artifact(
            ctx.state,
            ctx.objects,
            inv,
            "logs.txt",
            "text/plain; charset=utf-8",
            captured_logs.scrubbed_combined.as_bytes(),
        )
        .await
    {
        artifacts.push(log_art);
    }

    if inv.exit_code != Some(0) || inv.signal.is_some() {
        // Best-effort 5s partial diagnostic harvest on non-zero exit (NEVER trusting /run/output.json).
        harvest_partial_diagnostic_artifacts(ctx, inv, handle, &mut ctrl).await;
        let _ =
            write_frame_limited_async(&mut ctrl, &HostControlMsg::Shutdown, MAX_CONTROL_FRAME_LEN)
                .await;
        return Err(InvocationFailure {
            failure_class: FailureClass::Agent,
            failure_code: FailureCode::NonZeroExit,
            exit_code: inv.exit_code,
            signal: inv.signal,
            log_tail: captured_logs.scrubbed_combined,
            detail: format!(
                "agent exited abnormally (exit_code={:?}, signal={:?})",
                inv.exit_code, inv.signal
            ),
        });
    }

    if attempt_cancel.is_cancelled() {
        return Err(InvocationFailure::with_logs(
            FailureClass::Cancelled,
            (ctx.cancel_code_fn)(),
            inv.exit_code,
            inv.signal,
            captured_logs.scrubbed_combined,
            "invocation cancelled prior to harvest",
        ));
    }

    let harvest_start = Instant::now();
    let output_val = harvest_and_persist_outputs(
        ctx,
        inv,
        handle,
        &mut ctrl,
        &captured_logs,
        &mut artifacts,
        attempt_cancel,
    )
    .await?;
    inv.phase_timings.harvest_ms = Some(elapsed_ms(harvest_start));

    let _ = write_frame_limited_async(&mut ctrl, &HostControlMsg::Shutdown, MAX_CONTROL_FRAME_LEN)
        .await;

    Ok((output_val, artifacts))
}

async fn harvest_and_persist_outputs(
    ctx: &SandboxRunContext<'_>,
    inv: &InvocationRecord,
    handle: &dyn SandboxHandle,
    ctrl: &mut Box<dyn AsyncStream>,
    captured_logs: &CapturedLogs,
    artifacts: &mut Vec<ArtifactRecord>,
    attempt_cancel: &CancellationToken,
) -> Result<Value, InvocationFailure> {
    let include_output = ctx.agent.cli.output_mode == OutputMode::File;
    let harvested = tokio::select! {
        biased;
        () = attempt_cancel.cancelled() => {
            return Err(InvocationFailure::with_logs(
                FailureClass::Cancelled,
                (ctx.cancel_code_fn)(),
                inv.exit_code,
                inv.signal,
                captured_logs.scrubbed_combined.clone(),
                "invocation cancelled during harvest",
            ));
        }
        res = harvest_run_files(handle, ctrl, include_output) => res?,
    };
    let output_val =
        extract_and_validate_output(ctx.agent, inv, captured_logs, harvested.output_json)?;

    let output_bytes = serde_json::to_vec_pretty(&output_val).map_err(|err| {
        InvocationFailure::new(
            FailureClass::Infra,
            FailureCode::InternalError,
            format!("failed serializing validated output: {err}"),
        )
    })?;
    artifacts.push(
        persist_artifact(
            ctx.state,
            ctx.objects,
            inv,
            "output.json",
            "application/json",
            &output_bytes,
        )
        .await
        .map_err(|err| {
            InvocationFailure::new(
                FailureClass::Infra,
                FailureCode::InternalError,
                format!("failed persisting output.json: {err}"),
            )
        })?,
    );
    for (rel_path, data) in harvested.artifacts {
        let content_type = guess_content_type(&rel_path);
        artifacts.push(
            persist_artifact(ctx.state, ctx.objects, inv, &rel_path, content_type, &data)
                .await
                .map_err(|err| {
                    InvocationFailure::new(
                        FailureClass::Infra,
                        FailureCode::InternalError,
                        format!("failed persisting artifact '{rel_path}': {err}"),
                    )
                })?,
        );
    }
    Ok(output_val)
}

pub(crate) async fn persist_diagnostic_bundle(
    objects: &Arc<dyn ObjectStore>,
    inv: &InvocationRecord,
    fail: &InvocationFailure,
    raw_secrets_to_redact: &[String],
    recent_egress_denials: Vec<String>,
) -> Result<ObjectKey, String> {
    let scrubbed_denials = recent_egress_denials
        .into_iter()
        .map(|line| scrub_text_and_secrets(&line, raw_secrets_to_redact))
        .collect();
    let diag = DiagnosticBundle {
        invocation_id: inv.id.clone(),
        flow_run_id: inv.flow_run_id.clone(),
        failure_class: fail.failure_class,
        failure_code: fail.failure_code,
        exit_code: fail.exit_code,
        signal: fail.signal,
        oom_killed: fail.failure_code == FailureCode::OomKilled,
        cgroup_memory_peak_bytes: None,
        vmm_console_tail: scrub_text_and_secrets("", raw_secrets_to_redact),
        log_tail: scrub_text_and_secrets(&fail.log_tail, raw_secrets_to_redact),
        recent_egress_denials: scrubbed_denials,
        phase_timings: inv.phase_timings.clone(),
        detail: scrub_text_and_secrets(&fail.detail, raw_secrets_to_redact),
        captured_at: Utc::now(),
    };
    let bytes = serde_json::to_vec_pretty(&diag).map_err(|err| err.to_string())?;
    let key = ObjectKey::parse(format!(
        "runs/{}/{}/diagnostic-bundle.json",
        inv.flow_run_id, inv.id
    ))
    .map_err(|err| err.to_string())?;
    objects
        .put(&key, Bytes::from(bytes))
        .await
        .map_err(|err| err.to_string())?;
    Ok(key)
}

async fn persist_artifact(
    state: &Arc<dyn StateStore>,
    objects: &Arc<dyn ObjectStore>,
    inv: &InvocationRecord,
    rel_path: &str,
    content_type: &str,
    data: &[u8],
) -> Result<ArtifactRecord, String> {
    let key = ObjectKey::parse(format!("runs/{}/{}/{rel_path}", inv.flow_run_id, inv.id))
        .map_err(|err| err.to_string())?;
    let meta = objects
        .put(&key, Bytes::copy_from_slice(data))
        .await
        .map_err(|err| err.to_string())?;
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
    state
        .record_artifact(record.clone())
        .await
        .map_err(|err| err.to_string())?;
    Ok(record)
}

async fn stage_run_files(
    handle: &dyn SandboxHandle,
    ctrl: &mut Box<dyn AsyncStream>,
    input: &Value,
    rendered_prompt: &str,
    output_schema: &Value,
    extra_staged_files: &[(String, Vec<u8>)],
) -> Result<(), InvocationFailure> {
    let input_bytes = serde_json::to_vec_pretty(input).map_err(|err| {
        InvocationFailure::new(
            FailureClass::Infra,
            FailureCode::InternalError,
            format!("failed serializing input.json: {err}"),
        )
    })?;
    let schema_bytes = serde_json::to_vec_pretty(output_schema).map_err(|err| {
        InvocationFailure::new(
            FailureClass::Infra,
            FailureCode::InternalError,
            format!("failed serializing output-schema.json: {err}"),
        )
    })?;

    let mut files: Vec<(String, Vec<u8>)> = Vec::with_capacity(3 + extra_staged_files.len());
    files.push(("input.json".to_owned(), input_bytes));
    files.push(("prompt.md".to_owned(), rendered_prompt.as_bytes().to_vec()));
    files.push(("runtime/output-schema.json".to_owned(), schema_bytes));
    for (path, data) in extra_staged_files {
        files.push((path.clone(), data.clone()));
    }

    let manifest_entries: Vec<StageFileEntry> = files
        .iter()
        .map(|(path, data)| StageFileEntry {
            path: path.clone(),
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
    .map_err(infra_proto_err("Stage"))?;

    let mut transfer = handle.accept_port(PORT_TRANSFER).await.map_err(|err| {
        InvocationFailure::new(
            FailureClass::Infra,
            FailureCode::VmmCrashed,
            format!("failed accepting Port 5005 stage stream: {err}"),
        )
    })?;
    stream_staged_files(&mut transfer, &files).await?;
    drop(transfer);

    let staged: GuestControlMsg = read_frame_limited_async(&mut *ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .map_err(infra_proto_err("Staged"))?;
    if !matches!(staged, GuestControlMsg::Staged) {
        return Err(InvocationFailure::new(
            FailureClass::Infra,
            FailureCode::VmmCrashed,
            format!("expected Staged, got {staged:?}"),
        ));
    }

    Ok(())
}

async fn stream_staged_files(
    transfer: &mut Box<dyn AsyncStream>,
    files: &[(String, Vec<u8>)],
) -> Result<(), InvocationFailure> {
    let mut total_bytes: u64 = 0;
    for (path, data) in files {
        let sha = hex::encode(Sha256::digest(data));
        write_frame_limited_async(
            &mut *transfer,
            &TransferMsg::StageFileStart {
                path: path.clone(),
                size_bytes: data.len() as u64,
                sha256: sha.clone(),
                read_only: true,
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await
        .map_err(infra_proto_err("StageFileStart"))?;

        for chunk in data.chunks(MAX_CHUNK_LEN) {
            write_frame_limited_async(
                &mut *transfer,
                &TransferMsg::Chunk {
                    data: chunk.to_vec(),
                },
                MAX_TRANSFER_FRAME_LEN,
            )
            .await
            .map_err(infra_proto_err("Stage Chunk"))?;
        }

        write_frame_limited_async(
            &mut *transfer,
            &TransferMsg::FileEnd { sha256: sha },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await
        .map_err(infra_proto_err("Stage FileEnd"))?;
        total_bytes = total_bytes.saturating_add(data.len() as u64);
    }

    let file_count = u32::try_from(files.len()).unwrap_or(u32::MAX);
    write_frame_limited_async(
        &mut *transfer,
        &TransferMsg::TransferDone {
            file_count,
            total_bytes,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await
    .map_err(infra_proto_err("Stage TransferDone"))
}

async fn handshake_ready_and_prepare(
    handle: &dyn SandboxHandle,
    workspace_mode: WorkspaceMode,
    egress_enabled: bool,
    proxy_ca_pem: Option<Vec<u8>>,
) -> Result<Box<dyn AsyncStream>, InvocationFailure> {
    let mut ctrl = handle.accept_port(PORT_CONTROL).await.map_err(|err| {
        InvocationFailure::new(
            FailureClass::Infra,
            FailureCode::BootTimeout,
            format!("failed accepting Port 5001 control stream: {err}"),
        )
    })?;

    let ready: GuestControlMsg = read_frame_limited_async(&mut ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .map_err(infra_proto_err("Ready"))?;
    match ready {
        GuestControlMsg::Ready {
            protocol_version, ..
        } if protocol_version == PROTOCOL_VERSION => {}
        other => {
            return Err(InvocationFailure::new(
                FailureClass::Infra,
                FailureCode::VmmCrashed,
                format!("unexpected initial guest control frame: {other:?}"),
            ));
        }
    }

    write_frame_limited_async(
        &mut ctrl,
        &HostControlMsg::Prepare {
            workspace_mode,
            egress_enabled,
            proxy_ca_pem,
            agent_uid: DEFAULT_AGENT_UID,
            agent_gid: DEFAULT_AGENT_GID,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .map_err(infra_proto_err("Prepare"))?;

    let prepared: GuestControlMsg = read_frame_limited_async(&mut ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .map_err(infra_proto_err("Prepared"))?;
    if !matches!(prepared, GuestControlMsg::Prepared { .. }) {
        return Err(InvocationFailure::new(
            FailureClass::Infra,
            FailureCode::VmmCrashed,
            format!("expected Prepared, got {prepared:?}"),
        ));
    }
    Ok(ctrl)
}

type ExecLogsError = Box<(InvocationFailure, Option<CapturedLogs>)>;

#[expect(
    clippy::too_many_lines,
    reason = "sends Exec, attaches Port 5004 redacted log ingestion or collector, and enforces heartbeat/execution timeouts"
)]
async fn exec_and_capture_logs(
    ctx: &SandboxRunContext<'_>,
    handle: &dyn SandboxHandle,
    ctrl: &mut Box<dyn AsyncStream>,
    inv: &mut InvocationRecord,
    attempt_cancel: &CancellationToken,
) -> Result<CapturedLogs, ExecLogsError> {
    let mut cli_spec = build_cli_command(ctx.agent);
    cli_spec.args.extend(ctx.extra_args.iter().cloned());
    cli_spec.env.extend(ctx.extra_env.iter().cloned());

    write_frame_limited_async(
        &mut *ctrl,
        &HostControlMsg::Exec {
            command: cli_spec.command,
            args: cli_spec.args,
            env: cli_spec.env,
            workdir: cli_spec.workdir,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .map_err(|err| Box::new((infra_proto_err("Exec")(err), None)))?;

    let logs_stream = tokio::select! {
        biased;
        () = attempt_cancel.cancelled() => {
            let _ = write_frame_limited_async(
                &mut *ctrl,
                &HostControlMsg::Cancel { grace_ms: DEFAULT_CANCEL_GRACE_MS },
                MAX_CONTROL_FRAME_LEN,
            ).await;
            return Err(Box::new((InvocationFailure::cancelled(
                (ctx.cancel_code_fn)(),
                "invocation cancelled while opening log stream",
            ), None)));
        }
        res = handle.accept_port(PORT_LOGS) => res.map_err(|err| {
            Box::new((InvocationFailure::new(
                FailureClass::Infra,
                FailureCode::VmmCrashed,
                format!("failed accepting Port 5004 log stream: {err}"),
            ), None))
        })?,
    };

    let cli_profile = ctx.agent.cli.profile;
    let extra_secrets = ctx.raw_secrets_to_redact.to_vec();
    let log_task = if let Some(obs) = ctx.observability.cloned() {
        let flow_run_id = inv.flow_run_id.clone();
        let inv_id = inv.id.clone();
        let objects = Arc::clone(ctx.objects);
        tokio::spawn(async move {
            match ingest_port_5004_stream(
                logs_stream,
                &flow_run_id,
                &inv_id,
                obs.log_bus(),
                objects.as_ref(),
                LogIngestOptions {
                    cli_profile,
                    extra_secrets,
                    spool: LogSpoolConfig::default(),
                },
            )
            .await
            {
                Ok(res) => CapturedLogs {
                    raw_stdout: res.log_tail.clone(),
                    parsed_stdout_json: res.stdout_parsed.stdout_json,
                    cli_llm_usage: res.stdout_parsed.llm_usage,
                    scrubbed_combined: res.log_tail,
                    archived_gz_recorded: res.log_artifact.is_some(),
                },
                Err(_) => CapturedLogs::default(),
            }
        })
    } else {
        tokio::spawn(collect_logs(logs_stream, cli_profile, extra_secrets))
    };

    let wait_res = tokio::select! {
        biased;
        () = attempt_cancel.cancelled() => {
            let _ = write_frame_limited_async(
                &mut *ctrl,
                &HostControlMsg::Cancel { grace_ms: DEFAULT_CANCEL_GRACE_MS },
                MAX_CONTROL_FRAME_LEN,
            ).await;
            let _ = write_frame_limited_async(
                &mut *ctrl,
                &HostControlMsg::Shutdown,
                MAX_CONTROL_FRAME_LEN,
            ).await;
            let logs = join_log_task(log_task).await.unwrap_or_default();
            return Err(Box::new((
                InvocationFailure::with_logs(
                    FailureClass::Cancelled,
                    (ctx.cancel_code_fn)(),
                    None,
                    None,
                    logs.scrubbed_combined.clone(),
                    "invocation cancelled while running in sandbox",
                ),
                Some(logs),
            )));
        }
        res = wait_for_exit(
            ctrl,
            ctx.timeouts.heartbeat_timeout,
            ctx.timeouts.execution_timeout,
        ) => res,
    };

    match wait_res {
        Ok((exit_code, signal)) => {
            inv.exit_code = exit_code;
            inv.signal = signal;
            Ok(log_task.await.unwrap_or_default())
        }
        Err(mut fail) => {
            if fail.failure_code == FailureCode::ExecutionTimeout {
                let grace_ms = u64::try_from(ctx.timeouts.teardown_grace.as_millis())
                    .unwrap_or(DEFAULT_CANCEL_GRACE_MS)
                    .min(DEFAULT_CANCEL_GRACE_MS);
                let _ = write_frame_limited_async(
                    &mut *ctrl,
                    &HostControlMsg::Cancel { grace_ms },
                    MAX_CONTROL_FRAME_LEN,
                )
                .await;
                // Wait briefly for guest to reap process group and send Exited so Port 5005
                // partial diagnostic harvest can run cleanly.
                let drain_wait = Duration::from_millis(grace_ms).max(MIN_EXIT_DRAIN_WAIT);
                drain_until_exited(ctrl, deadline_after(drain_wait)).await;
            }
            let logs = join_log_task(log_task).await;
            if let Some(ref l) = logs {
                fail.log_tail.clone_from(&l.scrubbed_combined);
            }
            Err(Box::new((fail, logs)))
        }
    }
}

/// Waits up to [`LOG_DRAIN_WAIT`] for the log task, aborting it if it has not finished.
///
/// Returns `None` when the task was aborted or panicked.
async fn join_log_task(
    mut log_task: tokio::task::JoinHandle<CapturedLogs>,
) -> Option<CapturedLogs> {
    if let Ok(joined) = tokio::time::timeout(LOG_DRAIN_WAIT, &mut log_task).await {
        joined.ok()
    } else {
        log_task.abort();
        None
    }
}

/// Reads the next guest control frame, giving up at `deadline` only between frames.
///
/// The deadline applies while no byte of the next frame has been read (a single-byte `read` is
/// cancel safe), so returning `Ok(None)` at the deadline leaves `ctrl` on a frame boundary and
/// the stream stays usable. Once a frame has started, the rest must arrive within
/// [`CTRL_FRAME_COMPLETION_TIMEOUT`]; a stall past that is an error, after which `ctrl` is
/// positioned mid-frame and must not be read again.
async fn read_ctrl_frame_until(
    ctrl: &mut Box<dyn AsyncStream>,
    deadline: tokio::time::Instant,
    stage: &'static str,
) -> Result<Option<GuestControlMsg>, InvocationFailure> {
    use tokio::io::AsyncReadExt;

    let mut first = [0_u8; 1];
    let read = match tokio::time::timeout_at(deadline, ctrl.read(&mut first)).await {
        Err(_elapsed) => return Ok(None),
        Ok(read) => read,
    };
    match read {
        Ok(0) => {
            return Err(InvocationFailure::new(
                FailureClass::Infra,
                FailureCode::VmmCrashed,
                format!("control stream closed while waiting for {stage}"),
            ));
        }
        Ok(_) => {}
        Err(err) => {
            return Err(InvocationFailure::new(
                FailureClass::Infra,
                FailureCode::VmmCrashed,
                format!("control stream I/O error while waiting for {stage}: {err}"),
            ));
        }
    }
    let rest = (&first[..]).chain(&mut *ctrl);
    let msg = tokio::time::timeout(
        CTRL_FRAME_COMPLETION_TIMEOUT,
        read_frame_limited_async(rest, MAX_CONTROL_FRAME_LEN),
    )
    .await
    .map_err(|_elapsed| {
        InvocationFailure::new(
            FailureClass::Infra,
            FailureCode::HeartbeatTimeout,
            format!("guest stalled mid control frame while sending {stage}"),
        )
    })?
    .map_err(infra_proto_err(stage))?;
    Ok(Some(msg))
}

/// Reads control frames until `Exited` or `Error` arrives, the stream fails, or `deadline`.
async fn drain_until_exited(ctrl: &mut Box<dyn AsyncStream>, deadline: tokio::time::Instant) {
    while let Ok(Some(msg)) = read_ctrl_frame_until(ctrl, deadline, "Exited").await {
        if matches!(
            msg,
            GuestControlMsg::Exited { .. } | GuestControlMsg::Error { .. }
        ) {
            break;
        }
    }
}

async fn wait_for_exit(
    ctrl: &mut Box<dyn AsyncStream>,
    heartbeat_timeout: Duration,
    execution_timeout: Duration,
) -> Result<(Option<i32>, Option<i32>), InvocationFailure> {
    let exec_deadline = deadline_after(execution_timeout);
    let mut hb_deadline = deadline_after(heartbeat_timeout);

    loop {
        let next_deadline = exec_deadline.min(hb_deadline);
        let Some(msg) = read_ctrl_frame_until(ctrl, next_deadline, "Exited").await? else {
            if exec_deadline <= hb_deadline {
                return Err(InvocationFailure::new(
                    FailureClass::Resource,
                    FailureCode::ExecutionTimeout,
                    format!("agent execution exceeded timeout ({execution_timeout:?})"),
                ));
            }
            return Err(InvocationFailure::new(
                FailureClass::Infra,
                FailureCode::HeartbeatTimeout,
                format!("guest supervisor missed heartbeat deadline ({heartbeat_timeout:?})"),
            ));
        };
        match msg {
            GuestControlMsg::Heartbeat { .. } => {
                if tokio::time::Instant::now() >= exec_deadline {
                    return Err(InvocationFailure::new(
                        FailureClass::Resource,
                        FailureCode::ExecutionTimeout,
                        format!("agent execution exceeded timeout ({execution_timeout:?})"),
                    ));
                }
                hb_deadline = deadline_after(heartbeat_timeout);
            }
            GuestControlMsg::Exited { exit_code, signal } => return Ok((exit_code, signal)),
            GuestControlMsg::Error { code, message } => {
                return Err(InvocationFailure::new(
                    FailureClass::Infra,
                    FailureCode::VmmCrashed,
                    format!("guest supervisor error ({code}): {message}"),
                ));
            }
            other => {
                return Err(InvocationFailure::new(
                    FailureClass::Infra,
                    FailureCode::VmmCrashed,
                    format!("unexpected control frame during Exec: {other:?}"),
                ));
            }
        }
    }
}

fn extract_and_validate_output(
    agent: &AgentManifest,
    inv: &InvocationRecord,
    captured_logs: &CapturedLogs,
    harvested_output: Option<Vec<u8>>,
) -> Result<Value, InvocationFailure> {
    let mut output_val = match agent.cli.output_mode {
        OutputMode::File => {
            let raw_bytes = harvested_output.ok_or_else(|| {
                InvocationFailure::with_logs(
                    FailureClass::Agent,
                    FailureCode::InvalidOutput,
                    inv.exit_code,
                    inv.signal,
                    captured_logs.scrubbed_combined.clone(),
                    "agent did not produce /run/output.json in output_mode: file",
                )
            })?;
            serde_json::from_slice::<Value>(&raw_bytes).map_err(|err| {
                InvocationFailure::with_logs(
                    FailureClass::Agent,
                    FailureCode::InvalidOutput,
                    inv.exit_code,
                    inv.signal,
                    captured_logs.scrubbed_combined.clone(),
                    format!("invalid JSON in /run/output.json: {err}"),
                )
            })?
        }
        OutputMode::StdoutJson => captured_logs.parsed_stdout_json.clone().map_or_else(
            || {
                extract_stdout_json(agent.cli.profile, &captured_logs.raw_stdout).map_err(|msg| {
                    InvocationFailure::with_logs(
                        FailureClass::Agent,
                        FailureCode::InvalidOutput,
                        inv.exit_code,
                        inv.signal,
                        captured_logs.scrubbed_combined.clone(),
                        msg,
                    )
                })
            },
            Ok,
        )?,
    };

    scrub_sentinel_tokens_in_json(&mut output_val);
    validate_json_against_schema(&agent.output_schema, &output_val).map_err(|msg| {
        InvocationFailure::with_logs(
            FailureClass::Agent,
            FailureCode::InvalidOutput,
            inv.exit_code,
            inv.signal,
            captured_logs.scrubbed_combined.clone(),
            format!("output violated output_schema: {msg}"),
        )
    })?;
    Ok(output_val)
}

/// Appends `text` to `buf`, then drops the oldest bytes so at most `cap` bytes remain.
///
/// Trimming waits until `buf` reaches twice `cap`, keeping the copy amortized, and always cuts
/// on a UTF-8 character boundary.
fn push_tail(buf: &mut String, text: &str, cap: usize) {
    buf.push_str(text);
    if buf.len() > cap.saturating_mul(2) {
        trim_to_tail(buf, cap);
    }
}

fn trim_to_tail(buf: &mut String, cap: usize) {
    if buf.len() <= cap {
        return;
    }
    let mut cut = buf.len() - cap;
    while !buf.is_char_boundary(cut) {
        cut += 1;
    }
    buf.drain(..cut);
}

/// Collects Port 5004 log frames, keeping the last `MAX_COLLECTED_LOG_BYTES` of each view.
async fn collect_logs(
    mut stream: Box<dyn AsyncStream>,
    cli_profile: CliProfile,
    raw_secrets_to_redact: Vec<String>,
) -> CapturedLogs {
    let mut raw_stdout = String::new();
    let mut combined = String::new();
    while let Ok(frame) =
        read_frame_limited_async::<_, LogFrame>(&mut stream, MAX_LOG_FRAME_LEN).await
    {
        let text = String::from_utf8_lossy(&frame.data);
        let scrubbed = scrub_text_and_secrets(&text, &raw_secrets_to_redact);
        if frame.stream == LogStreamKind::Stdout {
            push_tail(&mut raw_stdout, &scrubbed, MAX_COLLECTED_LOG_BYTES);
        }
        push_tail(&mut combined, &scrubbed, MAX_COLLECTED_LOG_BYTES);
    }
    trim_to_tail(&mut raw_stdout, MAX_COLLECTED_LOG_BYTES);
    trim_to_tail(&mut combined, MAX_COLLECTED_LOG_BYTES);
    let cli_llm_usage = extract_cli_llm_usage(cli_profile, &raw_stdout);
    CapturedLogs {
        raw_stdout,
        parsed_stdout_json: None,
        cli_llm_usage,
        scrubbed_combined: combined,
        archived_gz_recorded: false,
    }
}

/// Runs a bounded `5s` best-effort `partial: true` diagnostic artifact harvest on abnormal exits
/// (`NonZeroExit` or `ExecutionTimeout`). Never trusts or persists `/run/output.json`.
async fn harvest_partial_diagnostic_artifacts(
    ctx: &SandboxRunContext<'_>,
    inv: &mut InvocationRecord,
    handle: &dyn SandboxHandle,
    ctrl: &mut Box<dyn AsyncStream>,
) {
    let harvest_start = Instant::now();
    let deadline = deadline_after(PARTIAL_HARVEST_DEADLINE);
    // The reads inside stop at `deadline` between frames; the outer limit adds room for a
    // started control frame to finish so the stream is never abandoned mid-frame.
    let harvested_res = tokio::time::timeout_at(deadline + CTRL_FRAME_COMPLETION_TIMEOUT, async {
        write_frame_limited_async(
            &mut *ctrl,
            &HostControlMsg::Harvest {
                include_output: false,
                partial: true,
                deadline_ms: PARTIAL_HARVEST_DEADLINE_MS,
            },
            MAX_CONTROL_FRAME_LEN,
        )
        .await
        .map_err(infra_proto_err("Partial Harvest"))?;

        let mut transfer = handle.accept_port(PORT_TRANSFER).await.map_err(|err| {
            InvocationFailure::new(
                FailureClass::Infra,
                FailureCode::VmmCrashed,
                format!("failed accepting Port 5005 partial harvest stream: {err}"),
            )
        })?;
        let harvested = receive_harvest_stream(&mut transfer, deadline).await?;
        drop(transfer);

        // Best effort: the acknowledgement only keeps the control stream in step.
        let _ = read_ctrl_frame_until(ctrl, deadline, "Harvested").await;
        Ok::<_, InvocationFailure>(harvested)
    })
    .await;

    inv.phase_timings.harvest_ms = Some(elapsed_ms(harvest_start));

    match harvested_res {
        Ok(Ok(harvested)) => {
            // Explicitly discard any `output.json` sent by the guest on abnormal exit!
            if harvested.output_json.is_some() {
                tracing::warn!(
                    invocation_id = %inv.id,
                    "discarded untrusted /run/output.json received during abnormal partial harvest"
                );
            }
            for (rel_path, data) in harvested.artifacts {
                if rel_path == "output.json" {
                    continue;
                }
                let content_type = guess_content_type(&rel_path);
                if let Err(err) =
                    persist_artifact(ctx.state, ctx.objects, inv, &rel_path, content_type, &data)
                        .await
                {
                    tracing::warn!(
                        invocation_id = %inv.id,
                        path = %rel_path,
                        %err,
                        "failed persisting partial diagnostic artifact"
                    );
                }
            }
        }
        Ok(Err(err)) => {
            tracing::debug!(
                invocation_id = %inv.id,
                detail = %err.detail,
                "best-effort partial diagnostic harvest skipped or failed"
            );
        }
        Err(_) => {
            tracing::debug!(
                invocation_id = %inv.id,
                "best-effort partial diagnostic harvest hit 5s deadline"
            );
        }
    }
}

async fn harvest_run_files(
    handle: &dyn SandboxHandle,
    ctrl: &mut Box<dyn AsyncStream>,
    include_output: bool,
) -> Result<HarvestedFiles, InvocationFailure> {
    write_frame_limited_async(
        &mut *ctrl,
        &HostControlMsg::Harvest {
            include_output,
            partial: false,
            deadline_ms: DEFAULT_HARVEST_DEADLINE_MS,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .map_err(infra_proto_err("Harvest"))?;

    let mut transfer = handle.accept_port(PORT_TRANSFER).await.map_err(|err| {
        InvocationFailure::new(
            FailureClass::Infra,
            FailureCode::VmmCrashed,
            format!("failed accepting Port 5005 harvest stream: {err}"),
        )
    })?;

    let deadline = deadline_after(HARVEST_HOST_DEADLINE);
    let harvested = receive_harvest_stream(&mut transfer, deadline).await?;
    drop(transfer);

    let harvested_ack = read_ctrl_frame_until(ctrl, deadline, "Harvested")
        .await?
        .ok_or_else(|| {
            InvocationFailure::new(
                FailureClass::Infra,
                FailureCode::VmmCrashed,
                "guest did not acknowledge Harvest before the host harvest deadline",
            )
        })?;
    if !matches!(harvested_ack, GuestControlMsg::Harvested { .. }) {
        return Err(InvocationFailure::new(
            FailureClass::Infra,
            FailureCode::VmmCrashed,
            format!("expected Harvested, got {harvested_ack:?}"),
        ));
    }

    Ok(harvested)
}

/// File being received during a harvest, with the size the guest declared for it.
struct OpenHarvestFile {
    path: String,
    declared_bytes: u64,
    buf: Vec<u8>,
}

/// Receives one Port 5005 harvest session, giving up at `deadline`.
///
/// Every file must be `output.json` or under `artifacts/`, stay within its declared size and the
/// per-file and total quotas, and match the SHA-256 the guest reports in `FileEnd`.
async fn receive_harvest_stream(
    transfer: &mut Box<dyn AsyncStream>,
    deadline: tokio::time::Instant,
) -> Result<HarvestedFiles, InvocationFailure> {
    let mut output_json: Option<Vec<u8>> = None;
    let mut artifacts: Vec<(String, Vec<u8>)> = Vec::new();
    let mut artifact_bytes_total: u64 = 0;
    let mut artifact_file_count: u32 = 0;
    let mut current: Option<OpenHarvestFile> = None;

    loop {
        let msg: TransferMsg = tokio::time::timeout_at(
            deadline,
            read_frame_limited_async(&mut *transfer, MAX_TRANSFER_FRAME_LEN),
        )
        .await
        .map_err(|_elapsed| {
            InvocationFailure::new(
                FailureClass::Infra,
                FailureCode::VmmCrashed,
                "harvest transfer exceeded the host harvest deadline",
            )
        })?
        .map_err(infra_proto_err("Harvest frame"))?;
        match msg {
            TransferMsg::HarvestFileStart { path, size_bytes } => {
                validate_harvest_start(&path, size_bytes, &mut artifact_file_count)?;
                current = Some(OpenHarvestFile {
                    path,
                    declared_bytes: size_bytes,
                    buf: Vec::new(),
                });
            }
            TransferMsg::Chunk { data } => {
                let file = current
                    .as_mut()
                    .ok_or_else(|| harvest_framing_err("Chunk without HarvestFileStart"))?;
                let cap = if file.path == "output.json" {
                    MAX_OUTPUT_BYTES
                } else {
                    MAX_SINGLE_ARTIFACT_BYTES
                };
                let new_len = (file.buf.len() as u64).saturating_add(data.len() as u64);
                if new_len > cap || new_len > file.declared_bytes {
                    return Err(InvocationFailure::new(
                        FailureClass::Resource,
                        FailureCode::ArtifactQuotaExceeded,
                        format!(
                            "harvested file '{}' exceeded its declared size or byte ceiling",
                            file.path
                        ),
                    ));
                }
                file.buf.extend_from_slice(&data);
            }
            TransferMsg::FileEnd { sha256 } => {
                let file = current
                    .take()
                    .ok_or_else(|| harvest_framing_err("FileEnd without HarvestFileStart"))?;
                let actual = hex::encode(Sha256::digest(&file.buf));
                if !actual.eq_ignore_ascii_case(&sha256) {
                    return Err(InvocationFailure::new(
                        FailureClass::Infra,
                        FailureCode::VmmCrashed,
                        format!(
                            "harvested file '{}' failed sha256 verification (expected {sha256}, got {actual})",
                            file.path
                        ),
                    ));
                }
                if file.path == "output.json" {
                    output_json = Some(file.buf);
                } else {
                    artifact_bytes_total =
                        artifact_bytes_total.saturating_add(file.buf.len() as u64);
                    if artifact_bytes_total > MAX_HARVEST_ARTIFACT_BYTES {
                        return Err(InvocationFailure::new(
                            FailureClass::Resource,
                            FailureCode::ArtifactQuotaExceeded,
                            "total harvested artifact bytes exceeded ceiling",
                        ));
                    }
                    artifacts.push((file.path, file.buf));
                }
            }
            TransferMsg::TransferDone { .. } => break,
            TransferMsg::HarvestError { path, message } => {
                tracing::warn!(?path, %message, "guest reported harvest warning");
            }
            TransferMsg::StageFileStart { .. } => {
                return Err(InvocationFailure::new(
                    FailureClass::Infra,
                    FailureCode::VmmCrashed,
                    "unexpected StageFileStart during Harvest",
                ));
            }
        }
    }

    Ok(HarvestedFiles {
        output_json,
        artifacts,
    })
}

fn harvest_framing_err(what: &str) -> InvocationFailure {
    InvocationFailure::new(
        FailureClass::Infra,
        FailureCode::VmmCrashed,
        format!("malformed harvest stream: {what}"),
    )
}

fn validate_harvest_start(
    path: &str,
    size_bytes: u64,
    artifact_file_count: &mut u32,
) -> Result<(), InvocationFailure> {
    validate_relative_wire_path(path).map_err(|err| {
        InvocationFailure::new(
            FailureClass::Policy,
            FailureCode::ArtifactQuotaExceeded,
            format!("unsafe harvest path '{path}': {err}"),
        )
    })?;
    if path != "output.json" && !path.starts_with("artifacts/") {
        return Err(InvocationFailure::new(
            FailureClass::Policy,
            FailureCode::ArtifactQuotaExceeded,
            format!("harvest path '{path}' is neither output.json nor under artifacts/"),
        ));
    }
    if path == "output.json" {
        if size_bytes > MAX_OUTPUT_BYTES {
            return Err(InvocationFailure::new(
                FailureClass::Resource,
                FailureCode::ArtifactQuotaExceeded,
                format!("output.json exceeds {MAX_OUTPUT_BYTES} byte limit"),
            ));
        }
    } else {
        *artifact_file_count += 1;
        if *artifact_file_count > MAX_HARVEST_ARTIFACT_FILES
            || size_bytes > MAX_SINGLE_ARTIFACT_BYTES
        {
            return Err(InvocationFailure::new(
                FailureClass::Resource,
                FailureCode::ArtifactQuotaExceeded,
                format!("harvested artifact '{path}' exceeded quota"),
            ));
        }
    }
    Ok(())
}

pub(crate) fn render_prompt(template: &str, input: &Value) -> Result<String, String> {
    let mut env = minijinja::Environment::new();
    env.add_template("prompt", template)
        .map_err(|err| format!("failed compiling prompt template: {err}"))?;
    let tmpl = env
        .get_template("prompt")
        .map_err(|err| format!("failed loading prompt template: {err}"))?;
    let ctx = BTreeMap::from([("input", input)]);
    tmpl.render(ctx)
        .map_err(|err| format!("failed rendering prompt template: {err}"))
}

pub(crate) fn validate_json_against_schema(schema: &Value, payload: &Value) -> Result<(), String> {
    let validator = jsonschema::draft202012::options()
        .build(schema)
        .map_err(|err| err.to_string())?;
    let errors: Vec<String> = validator
        .iter_errors(payload)
        .map(|err| err.to_string())
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn guess_content_type(path: &str) -> &'static str {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    if ext.eq_ignore_ascii_case("json") {
        "application/json"
    } else if ext.eq_ignore_ascii_case("md") {
        "text/markdown; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("txt") || ext.eq_ignore_ascii_case("log") {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn infra_proto_err(stage: &'static str) -> impl FnOnce(ma_proto::ProtoError) -> InvocationFailure {
    move |err| {
        InvocationFailure::new(
            FailureClass::Infra,
            FailureCode::VmmCrashed,
            format!("protocol error during {stage}: {err}"),
        )
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncWriteExt, DuplexStream, duplex};

    use super::*;

    fn stream_pair() -> (Box<dyn AsyncStream>, DuplexStream) {
        let (host, guest) = duplex(1024 * 1024);
        (Box::new(host), guest)
    }

    async fn send(guest: &mut DuplexStream, msg: &TransferMsg) {
        write_frame_limited_async(guest, msg, MAX_TRANSFER_FRAME_LEN)
            .await
            .expect("duplex write succeeds while the host end is open");
    }

    async fn send_file(guest: &mut DuplexStream, path: &str, data: &[u8], sha256: String) {
        send(
            guest,
            &TransferMsg::HarvestFileStart {
                path: path.to_owned(),
                size_bytes: data.len() as u64,
            },
        )
        .await;
        send(
            guest,
            &TransferMsg::Chunk {
                data: data.to_vec(),
            },
        )
        .await;
        send(guest, &TransferMsg::FileEnd { sha256 }).await;
    }

    async fn send_done(guest: &mut DuplexStream) {
        send(
            guest,
            &TransferMsg::TransferDone {
                file_count: 0,
                total_bytes: 0,
            },
        )
        .await;
    }

    fn sha(data: &[u8]) -> String {
        hex::encode(Sha256::digest(data))
    }

    fn soon() -> tokio::time::Instant {
        deadline_after(Duration::from_secs(5))
    }

    #[tokio::test]
    async fn harvest_accepts_output_and_artifacts_with_matching_digests() {
        let (mut host, mut guest) = stream_pair();
        send_file(&mut guest, "output.json", b"{}", sha(b"{}")).await;
        send_file(&mut guest, "artifacts/report.txt", b"hi", sha(b"hi")).await;
        send_done(&mut guest).await;

        let harvested = receive_harvest_stream(&mut host, soon()).await.unwrap();
        assert_eq!(harvested.output_json.as_deref(), Some(&b"{}"[..]));
        assert_eq!(
            harvested.artifacts,
            vec![("artifacts/report.txt".to_owned(), b"hi".to_vec())]
        );
    }

    #[tokio::test]
    async fn harvest_rejects_paths_outside_output_and_artifacts() {
        let (mut host, mut guest) = stream_pair();
        send_file(&mut guest, "workspace/secret.txt", b"x", sha(b"x")).await;
        send_done(&mut guest).await;

        let err = receive_harvest_stream(&mut host, soon()).await.unwrap_err();
        assert_eq!(err.failure_class, FailureClass::Policy, "{}", err.detail);
    }

    #[tokio::test]
    async fn harvest_rejects_a_file_whose_digest_does_not_match() {
        let (mut host, mut guest) = stream_pair();
        send_file(&mut guest, "artifacts/a.bin", b"data", "0".repeat(64)).await;
        send_done(&mut guest).await;

        let err = receive_harvest_stream(&mut host, soon()).await.unwrap_err();
        assert!(err.detail.contains("sha256"), "{}", err.detail);
    }

    #[tokio::test]
    async fn harvest_rejects_chunks_and_file_ends_without_an_open_file() {
        let (mut host, mut guest) = stream_pair();
        send(
            &mut guest,
            &TransferMsg::Chunk {
                data: b"x".to_vec(),
            },
        )
        .await;
        send_done(&mut guest).await;
        let err = receive_harvest_stream(&mut host, soon()).await.unwrap_err();
        assert!(err.detail.contains("without"), "{}", err.detail);

        let (mut host, mut guest) = stream_pair();
        send(&mut guest, &TransferMsg::FileEnd { sha256: sha(b"") }).await;
        send_done(&mut guest).await;
        let err = receive_harvest_stream(&mut host, soon()).await.unwrap_err();
        assert!(err.detail.contains("without"), "{}", err.detail);
    }

    #[tokio::test]
    async fn harvest_rejects_more_bytes_than_the_declared_size() {
        let (mut host, mut guest) = stream_pair();
        send(
            &mut guest,
            &TransferMsg::HarvestFileStart {
                path: "artifacts/a.bin".to_owned(),
                size_bytes: 2,
            },
        )
        .await;
        send(
            &mut guest,
            &TransferMsg::Chunk {
                data: b"too long".to_vec(),
            },
        )
        .await;
        send(
            &mut guest,
            &TransferMsg::FileEnd {
                sha256: sha(b"too long"),
            },
        )
        .await;
        send_done(&mut guest).await;

        let err = receive_harvest_stream(&mut host, soon()).await.unwrap_err();
        assert_eq!(err.failure_code, FailureCode::ArtifactQuotaExceeded);
    }

    #[tokio::test]
    async fn harvest_gives_up_at_its_deadline_when_the_guest_stalls() {
        let (mut host, _guest) = stream_pair();
        let deadline = deadline_after(Duration::from_millis(50));

        let err = tokio::time::timeout(
            Duration::from_secs(5),
            receive_harvest_stream(&mut host, deadline),
        )
        .await
        .expect("harvest returns once its deadline passes")
        .unwrap_err();
        assert!(err.detail.contains("deadline"), "{}", err.detail);
    }

    #[tokio::test]
    async fn control_read_deadline_never_splits_a_frame() {
        let (mut host, mut guest) = stream_pair();
        let mut frame = Vec::new();
        write_frame_limited_async(
            &mut frame,
            &GuestControlMsg::Heartbeat { uptime_ms: 7 },
            MAX_CONTROL_FRAME_LEN,
        )
        .await
        .unwrap();

        // The first bytes arrive before the deadline, the rest only after it.
        guest.write_all(&frame[..2]).await.unwrap();
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            guest.write_all(&frame[2..]).await.unwrap();
            write_frame_limited_async(
                &mut guest,
                &GuestControlMsg::Exited {
                    exit_code: Some(0),
                    signal: None,
                },
                MAX_CONTROL_FRAME_LEN,
            )
            .await
            .unwrap();
            guest
        });

        let deadline = deadline_after(Duration::from_millis(20));
        let first = read_ctrl_frame_until(&mut host, deadline, "test")
            .await
            .unwrap();
        assert!(matches!(
            first,
            Some(GuestControlMsg::Heartbeat { uptime_ms: 7 })
        ));
        let second = read_ctrl_frame_until(&mut host, soon(), "test")
            .await
            .unwrap();
        assert!(matches!(
            second,
            Some(GuestControlMsg::Exited {
                exit_code: Some(0),
                ..
            })
        ));
        drop(writer.await.unwrap());
    }

    #[tokio::test]
    async fn control_read_returns_none_at_the_deadline_when_idle() {
        let (mut host, _guest) = stream_pair();
        let deadline = deadline_after(Duration::from_millis(20));
        let res = read_ctrl_frame_until(&mut host, deadline, "test")
            .await
            .unwrap();
        assert!(res.is_none());
    }

    #[tokio::test]
    async fn collected_logs_keep_only_a_bounded_tail() {
        let (host, mut guest) = stream_pair();
        let chunk = vec![b'a'; 100 * 1024];
        let frames = MAX_COLLECTED_LOG_BYTES / chunk.len() + 4;
        let writer = tokio::spawn(async move {
            for seq in 0..frames {
                write_frame_limited_async(
                    &mut guest,
                    &LogFrame {
                        stream: LogStreamKind::Stdout,
                        seq: seq as u64,
                        ts_ms: 0,
                        data: chunk.clone(),
                    },
                    MAX_LOG_FRAME_LEN,
                )
                .await
                .unwrap();
            }
            write_frame_limited_async(
                &mut guest,
                &LogFrame {
                    stream: LogStreamKind::Stdout,
                    seq: frames as u64,
                    ts_ms: 0,
                    data: b"END".to_vec(),
                },
                MAX_LOG_FRAME_LEN,
            )
            .await
            .unwrap();
        });

        let logs = collect_logs(host, CliProfile::Custom, Vec::new()).await;
        writer.await.unwrap();
        assert!(logs.raw_stdout.len() <= MAX_COLLECTED_LOG_BYTES);
        assert!(logs.scrubbed_combined.len() <= MAX_COLLECTED_LOG_BYTES);
        assert!(logs.raw_stdout.ends_with("END"));
    }
}
