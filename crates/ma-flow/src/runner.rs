//! Single-step Flow execution driving the 5-port CBOR Sandbox lifecycle and Artifact persistence.

use std::backtrace::Backtrace;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::Utc;
use ma_core::domain::{
    ArtifactRecord, DiagnosticBundle, FailureClass, FailureCode, FlowRunRecord, FlowRunStatus,
    InvocationRecord, InvocationStatus, PhaseTimings, scrub_sentinel_tokens,
    scrub_sentinel_tokens_in_json,
};
use ma_core::ids::{ArtifactId, BundleDigest, FlowRunId, InvocationId, ObjectKey, SandboxId};
use ma_core::manifest::{AgentManifest, ManifestBundle, OutputMode, StepKind};
use ma_core::traits::{
    ObjectStore, ObjectStoreError, SandboxBackend, SandboxHandle, SandboxSpec, StateStore,
    StoreError, VmmError,
};
use ma_proto::{
    GuestControlMsg, HostControlMsg, LogFrame, LogStreamKind, MAX_CHUNK_LEN, MAX_CONTROL_FRAME_LEN,
    MAX_LOG_FRAME_LEN, MAX_TRANSFER_FRAME_LEN, PORT_CONTROL, PORT_LOGS, PORT_TRANSFER,
    PROTOCOL_VERSION, StageFileEntry, StageManifest, TransferMsg, WorkspaceMode,
    read_frame_limited_async, validate_relative_wire_path, write_frame_limited_async,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::cli_profile::{build_cli_command, extract_stdout_json};

const MAX_OUTPUT_BYTES: u64 = 1024 * 1024;
const MAX_HARVEST_ARTIFACT_FILES: u32 = 100;
const MAX_HARVEST_ARTIFACT_BYTES: u64 = 100 * 1024 * 1024;
const MAX_SINGLE_ARTIFACT_BYTES: u64 = 50 * 1024 * 1024;
const DEFAULT_AGENT_UID: u32 = 1000;
const DEFAULT_AGENT_GID: u32 = 1000;
const DEFAULT_HARVEST_DEADLINE_MS: u64 = 5000;
const DEFAULT_TEARDOWN_GRACE: Duration = Duration::from_secs(5);

/// Error returned when starting or orchestrating a Flow Run fails before completion.
#[derive(Debug)]
pub struct FlowError {
    kind: Box<ErrorKind>,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    NotFound(String),
    InvalidInput(String),
    Store(StoreError),
    ObjectStore(ObjectStoreError),
    Vmm(VmmError),
    Runtime(String),
}

impl FlowError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind: Box::new(kind),
            backtrace: Backtrace::capture(),
        }
    }

    /// Returns `true` when the requested Flow or Micro Agent does not exist in the bundle.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(*self.kind, ErrorKind::NotFound(_))
    }

    /// Returns `true` when caller input violated the target Micro Agent's `input_schema`.
    #[must_use]
    pub fn is_invalid_input(&self) -> bool {
        matches!(*self.kind, ErrorKind::InvalidInput(_))
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for FlowError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &*self.kind {
            ErrorKind::NotFound(msg) => write!(f, "not found: {msg}"),
            ErrorKind::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            ErrorKind::Store(err) => write!(f, "state store error: {err}"),
            ErrorKind::ObjectStore(err) => write!(f, "object store error: {err}"),
            ErrorKind::Vmm(err) => write!(f, "sandbox backend error: {err}"),
            ErrorKind::Runtime(msg) => write!(f, "flow runtime error: {msg}"),
        }
    }
}

impl Error for FlowError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.kind {
            ErrorKind::Store(err) => Some(err),
            ErrorKind::ObjectStore(err) => Some(err),
            ErrorKind::Vmm(err) => Some(err),
            _ => None,
        }
    }
}

impl From<StoreError> for FlowError {
    fn from(err: StoreError) -> Self {
        Self::new(ErrorKind::Store(err))
    }
}

impl From<ObjectStoreError> for FlowError {
    fn from(err: ObjectStoreError) -> Self {
        Self::new(ErrorKind::ObjectStore(err))
    }
}

impl From<VmmError> for FlowError {
    fn from(err: VmmError) -> Self {
        Self::new(ErrorKind::Vmm(err))
    }
}

/// Completed Flow Run snapshot returned by [`FlowRunner::execute_single_step_flow`].
#[derive(Debug, Clone)]
pub struct FlowRunResult {
    /// Final persisted Flow Run record.
    pub flow_run: FlowRunRecord,
    /// All persisted Invocations created during the run.
    pub invocations: Vec<InvocationRecord>,
    /// All persisted Artifacts harvested or materialized during the run.
    pub artifacts: Vec<ArtifactRecord>,
}

/// Drives Flow Runs against a [`StateStore`], [`ObjectStore`], and [`SandboxBackend`].
#[derive(Clone)]
pub struct FlowRunner {
    state: Arc<dyn StateStore>,
    objects: Arc<dyn ObjectStore>,
    backend: Arc<dyn SandboxBackend>,
    sandboxes_dir: PathBuf,
}

impl Debug for FlowRunner {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlowRunner")
            .field("backend", &self.backend.name())
            .field("sandboxes_dir", &self.sandboxes_dir)
            .finish_non_exhaustive()
    }
}

impl FlowRunner {
    /// Creates a new [`FlowRunner`] coordinating state, object storage, and sandbox execution.
    #[must_use]
    pub fn new(
        state: Arc<dyn StateStore>,
        objects: Arc<dyn ObjectStore>,
        backend: Arc<dyn SandboxBackend>,
        sandboxes_dir: PathBuf,
    ) -> Self {
        Self {
            state,
            objects,
            backend,
            sandboxes_dir,
        }
    }

    /// Executes a single-step Flow pinned to `bundle_digest` end to end.
    ///
    /// # Errors
    ///
    /// Returns [`FlowError`] if the Flow/Agent is not found, `input` violates `input_schema`,
    /// or underlying state/object storage fails.
    pub async fn execute_single_step_flow(
        &self,
        bundle: &ManifestBundle,
        bundle_digest: BundleDigest,
        flow_name: &str,
        input: Value,
    ) -> Result<FlowRunResult, FlowError> {
        let (step_id, agent, rendered_prompt) =
            resolve_and_validate_step(bundle, flow_name, &input)?;
        let flow_run_id = FlowRunId::new();
        let inv_id = InvocationId::new();
        let sandbox_id = SandboxId::new();
        let now = Utc::now();

        self.state
            .insert_flow_run(FlowRunRecord {
                id: flow_run_id.clone(),
                flow_name: flow_name.to_owned(),
                bundle_digest,
                trigger_event_id: None,
                status: FlowRunStatus::Running,
                concurrency_key: None,
                input_json: input.clone(),
                output_json: None,
                failure_class: None,
                failure_code: None,
                error_message: None,
                trace_id: format!("{:032x}", ulid::Ulid::new().0),
                created_at: now,
                started_at: Some(now),
                finished_at: None,
            })
            .await?;

        let mut inv = InvocationRecord {
            id: inv_id,
            flow_run_id: flow_run_id.clone(),
            parent_invocation_id: None,
            step_id,
            agent_name: agent.name.clone(),
            agent_version: agent.version.clone(),
            sandbox_id: Some(sandbox_id.clone()),
            attempt: 1,
            status: InvocationStatus::Running,
            input_json: input.clone(),
            output_json: None,
            exit_code: None,
            signal: None,
            failure_class: None,
            failure_code: None,
            error_message: None,
            phase_timings: PhaseTimings::default(),
            diagnostic_bundle_key: None,
            created_at: now,
            started_at: Some(now),
            finished_at: None,
        };
        self.state.upsert_invocation(inv.clone()).await?;

        let outcome = self
            .run_sandbox_invocation(agent, &mut inv, &input, &rendered_prompt, &sandbox_id)
            .await;

        self.finalize_flow_run(&flow_run_id, inv, outcome).await
    }

    async fn finalize_flow_run(
        &self,
        flow_run_id: &FlowRunId,
        mut inv: InvocationRecord,
        outcome: Result<(Value, Vec<ArtifactRecord>), InvocationFailure>,
    ) -> Result<FlowRunResult, FlowError> {
        let artifacts = match outcome {
            Ok((output_val, artifacts)) => {
                inv.status = InvocationStatus::Succeeded;
                inv.output_json = Some(output_val.clone());
                inv.finished_at = Some(Utc::now());
                self.state.upsert_invocation(inv.clone()).await?;
                self.state
                    .update_flow_run_status(
                        flow_run_id,
                        FlowRunStatus::Succeeded,
                        Some(output_val),
                        None,
                        None,
                        None,
                    )
                    .await?;
                artifacts
            }
            Err(fail) => {
                inv.diagnostic_bundle_key = self.persist_diagnostic_bundle(&inv, &fail).await.ok();
                inv.status = InvocationStatus::Failed;
                inv.exit_code = fail.exit_code;
                inv.signal = fail.signal;
                inv.failure_class = Some(fail.failure_class);
                inv.failure_code = Some(fail.failure_code);
                inv.error_message = Some(fail.detail.clone());
                inv.finished_at = Some(Utc::now());
                self.state.upsert_invocation(inv.clone()).await?;
                self.state
                    .update_flow_run_status(
                        flow_run_id,
                        FlowRunStatus::Failed,
                        None,
                        Some(fail.failure_class),
                        Some(fail.failure_code),
                        Some(fail.detail),
                    )
                    .await?;
                self.state.list_artifacts_for_run(flow_run_id).await?
            }
        };

        let final_run = self
            .state
            .get_flow_run(flow_run_id)
            .await?
            .ok_or_else(|| FlowError::new(ErrorKind::Runtime("flow run vanished".into())))?;
        Ok(FlowRunResult {
            flow_run: final_run,
            invocations: vec![inv],
            artifacts,
        })
    }

    async fn run_sandbox_invocation(
        &self,
        agent: &AgentManifest,
        inv: &mut InvocationRecord,
        input: &Value,
        rendered_prompt: &str,
        sandbox_id: &SandboxId,
    ) -> Result<(Value, Vec<ArtifactRecord>), InvocationFailure> {
        let boot_start = Instant::now();
        let spec = SandboxSpec {
            sandbox_id: sandbox_id.clone(),
            invocation_id: inv.id.clone(),
            agent_name: agent.name.clone(),
            agent_version: agent.version.clone(),
            image: agent.image.clone(),
            vcpus: agent.resources.vcpus,
            memory_mib: agent.resources.memory_mib,
            scratch_disk_mib: agent.resources.scratch_disk_mib,
            workspace_block_path: None,
            workspace_mode: WorkspaceMode::None,
            egress_enabled: false,
            sandbox_dir: self.sandboxes_dir.join(sandbox_id.as_str()),
        };

        let handle = self.backend.spawn(spec).await.map_err(|err| {
            InvocationFailure::new(
                FailureClass::Infra,
                FailureCode::VmmCrashed,
                format!("failed spawning sandbox: {err}"),
            )
        })?;

        let result = self
            .drive_sandbox_protocol(
                agent,
                inv,
                input,
                rendered_prompt,
                handle.as_ref(),
                boot_start,
            )
            .await;

        let teardown_start = Instant::now();
        let _ = handle.stop(DEFAULT_TEARDOWN_GRACE).await;
        let _ = handle.destroy().await;
        inv.phase_timings.teardown_ms = Some(elapsed_ms(teardown_start));

        result
    }

    async fn drive_sandbox_protocol(
        &self,
        agent: &AgentManifest,
        inv: &mut InvocationRecord,
        input: &Value,
        rendered_prompt: &str,
        handle: &dyn SandboxHandle,
        boot_start: Instant,
    ) -> Result<(Value, Vec<ArtifactRecord>), InvocationFailure> {
        let mut ctrl = handshake_ready_and_prepare(handle).await?;
        stage_run_files(
            handle,
            &mut ctrl,
            input,
            rendered_prompt,
            &agent.output_schema,
        )
        .await?;
        inv.phase_timings.boot_ms = Some(elapsed_ms(boot_start));

        let exec_start = Instant::now();
        let captured_logs = exec_and_capture_logs(agent, handle, &mut ctrl, inv).await?;
        inv.phase_timings.exec_ms = Some(elapsed_ms(exec_start));

        let mut artifacts = Vec::new();
        if let Ok(log_art) = self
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

        if inv.exit_code != Some(0) || inv.signal.is_some() {
            let _ = write_frame_limited_async(
                &mut ctrl,
                &HostControlMsg::Shutdown,
                MAX_CONTROL_FRAME_LEN,
            )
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

        let harvest_start = Instant::now();
        let include_output = agent.cli.output_mode == OutputMode::File;
        let harvested = harvest_run_files(handle, &mut ctrl, include_output).await?;
        let output_val =
            extract_and_validate_output(agent, inv, &captured_logs, harvested.output_json)?;

        let output_bytes = serde_json::to_vec_pretty(&output_val).map_err(|err| {
            InvocationFailure::new(
                FailureClass::Infra,
                FailureCode::InternalError,
                format!("failed serializing validated output: {err}"),
            )
        })?;
        artifacts.push(
            self.persist_artifact(inv, "output.json", "application/json", &output_bytes)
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
                self.persist_artifact(inv, &rel_path, content_type, &data)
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
        inv.phase_timings.harvest_ms = Some(elapsed_ms(harvest_start));

        let _ =
            write_frame_limited_async(&mut ctrl, &HostControlMsg::Shutdown, MAX_CONTROL_FRAME_LEN)
                .await;

        Ok((output_val, artifacts))
    }

    async fn persist_artifact(
        &self,
        inv: &InvocationRecord,
        rel_path: &str,
        content_type: &str,
        data: &[u8],
    ) -> Result<ArtifactRecord, FlowError> {
        let key = ObjectKey::parse(format!("runs/{}/{}/{rel_path}", inv.flow_run_id, inv.id))
            .map_err(|err| FlowError::new(ErrorKind::Runtime(err.to_string())))?;
        let meta = self.objects.put(&key, Bytes::copy_from_slice(data)).await?;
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
        self.state.record_artifact(record.clone()).await?;
        Ok(record)
    }

    async fn persist_diagnostic_bundle(
        &self,
        inv: &InvocationRecord,
        fail: &InvocationFailure,
    ) -> Result<ObjectKey, FlowError> {
        let diag = DiagnosticBundle {
            invocation_id: inv.id.clone(),
            flow_run_id: inv.flow_run_id.clone(),
            failure_class: fail.failure_class,
            failure_code: fail.failure_code,
            exit_code: fail.exit_code,
            signal: fail.signal,
            oom_killed: fail.failure_code == FailureCode::OomKilled,
            cgroup_memory_peak_bytes: None,
            vmm_console_tail: String::new(),
            log_tail: fail.log_tail.clone(),
            recent_egress_denials: Vec::new(),
            phase_timings: inv.phase_timings.clone(),
            detail: fail.detail.clone(),
            captured_at: Utc::now(),
        };
        let bytes = serde_json::to_vec_pretty(&diag)
            .map_err(|err| FlowError::new(ErrorKind::Runtime(err.to_string())))?;
        let key = ObjectKey::parse(format!(
            "runs/{}/{}/diagnostic-bundle.json",
            inv.flow_run_id, inv.id
        ))
        .map_err(|err| FlowError::new(ErrorKind::Runtime(err.to_string())))?;
        self.objects.put(&key, Bytes::from(bytes)).await?;
        Ok(key)
    }
}

struct InvocationFailure {
    failure_class: FailureClass,
    failure_code: FailureCode,
    exit_code: Option<i32>,
    signal: Option<i32>,
    log_tail: String,
    detail: String,
}

impl InvocationFailure {
    fn new(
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

    fn with_logs(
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

async fn stage_run_files(
    handle: &dyn SandboxHandle,
    ctrl: &mut Box<dyn ma_core::traits::AsyncStream>,
    input: &Value,
    rendered_prompt: &str,
    output_schema: &Value,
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
    transfer: &mut Box<dyn ma_core::traits::AsyncStream>,
    files: &[(&str, Vec<u8>)],
) -> Result<(), InvocationFailure> {
    let mut total_bytes: u64 = 0;
    for (path, data) in files {
        let sha = hex::encode(Sha256::digest(data));
        write_frame_limited_async(
            &mut *transfer,
            &TransferMsg::StageFileStart {
                path: (*path).to_owned(),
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

async fn wait_for_exit(
    ctrl: &mut Box<dyn ma_core::traits::AsyncStream>,
) -> Result<(Option<i32>, Option<i32>), InvocationFailure> {
    loop {
        let msg: GuestControlMsg = read_frame_limited_async(&mut *ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .map_err(infra_proto_err("Exited"))?;
        match msg {
            GuestControlMsg::Heartbeat { .. } => {}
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

fn resolve_and_validate_step<'a>(
    bundle: &'a ManifestBundle,
    flow_name: &str,
    input: &Value,
) -> Result<(String, &'a AgentManifest, String), FlowError> {
    let flow = bundle
        .find_flow(flow_name)
        .ok_or_else(|| FlowError::new(ErrorKind::NotFound(format!("flow '{flow_name}'"))))?;
    let step = flow
        .steps
        .iter()
        .find(|s| s.kind == StepKind::Invocation)
        .ok_or_else(|| {
            FlowError::new(ErrorKind::NotFound(format!(
                "flow '{flow_name}' has no invocation step"
            )))
        })?;
    let agent_ref = step.agent.as_deref().ok_or_else(|| {
        FlowError::new(ErrorKind::Runtime(format!(
            "step '{}' missing agent reference",
            step.id
        )))
    })?;
    let agent = bundle.resolve_agent(agent_ref).ok_or_else(|| {
        FlowError::new(ErrorKind::NotFound(format!(
            "agent '{agent_ref}' in flow '{flow_name}'"
        )))
    })?;
    validate_json_against_schema(&agent.input_schema, input).map_err(|msg| {
        FlowError::new(ErrorKind::InvalidInput(format!(
            "input violates '{}@{}' input_schema: {msg}",
            agent.name, agent.version
        )))
    })?;
    let rendered_prompt = render_prompt(&agent.prompt_template, input)
        .map_err(|msg| FlowError::new(ErrorKind::Runtime(msg)))?;
    Ok((step.id.clone(), agent, rendered_prompt))
}

async fn handshake_ready_and_prepare(
    handle: &dyn SandboxHandle,
) -> Result<Box<dyn ma_core::traits::AsyncStream>, InvocationFailure> {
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
            workspace_mode: WorkspaceMode::None,
            egress_enabled: false,
            proxy_ca_pem: None,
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

async fn exec_and_capture_logs(
    agent: &AgentManifest,
    handle: &dyn SandboxHandle,
    ctrl: &mut Box<dyn ma_core::traits::AsyncStream>,
    inv: &mut InvocationRecord,
) -> Result<CapturedLogs, InvocationFailure> {
    let cli_spec = build_cli_command(agent);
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
    .map_err(infra_proto_err("Exec"))?;

    let logs_stream = handle.accept_port(PORT_LOGS).await.map_err(|err| {
        InvocationFailure::new(
            FailureClass::Infra,
            FailureCode::VmmCrashed,
            format!("failed accepting Port 5004 log stream: {err}"),
        )
    })?;
    let log_task = tokio::spawn(collect_logs(logs_stream));

    let (exit_code, signal) = wait_for_exit(ctrl).await?;
    inv.exit_code = exit_code;
    inv.signal = signal;
    Ok(log_task.await.unwrap_or_default())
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
        OutputMode::StdoutJson => extract_stdout_json(agent.cli.profile, &captured_logs.raw_stdout)
            .map_err(|msg| {
                InvocationFailure::with_logs(
                    FailureClass::Agent,
                    FailureCode::InvalidOutput,
                    inv.exit_code,
                    inv.signal,
                    captured_logs.scrubbed_combined.clone(),
                    msg,
                )
            })?,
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

async fn collect_logs(mut stream: Box<dyn ma_core::traits::AsyncStream>) -> CapturedLogs {
    let mut raw_stdout = String::new();
    let mut combined = String::new();
    while let Ok(frame) =
        read_frame_limited_async::<_, LogFrame>(&mut stream, MAX_LOG_FRAME_LEN).await
    {
        let text = String::from_utf8_lossy(&frame.data);
        if frame.stream == LogStreamKind::Stdout {
            raw_stdout.push_str(&text);
        }
        combined.push_str(&scrub_sentinel_tokens(&text));
    }
    CapturedLogs {
        raw_stdout,
        scrubbed_combined: combined,
    }
}

async fn harvest_run_files(
    handle: &dyn SandboxHandle,
    ctrl: &mut Box<dyn ma_core::traits::AsyncStream>,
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

    let harvested = receive_harvest_stream(&mut transfer).await?;
    drop(transfer);

    let harvested_ack: GuestControlMsg =
        read_frame_limited_async(&mut *ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .map_err(infra_proto_err("Harvested"))?;
    if !matches!(harvested_ack, GuestControlMsg::Harvested { .. }) {
        return Err(InvocationFailure::new(
            FailureClass::Infra,
            FailureCode::VmmCrashed,
            format!("expected Harvested, got {harvested_ack:?}"),
        ));
    }

    Ok(harvested)
}

async fn receive_harvest_stream(
    transfer: &mut Box<dyn ma_core::traits::AsyncStream>,
) -> Result<HarvestedFiles, InvocationFailure> {
    let mut output_json: Option<Vec<u8>> = None;
    let mut artifacts: Vec<(String, Vec<u8>)> = Vec::new();
    let mut artifact_bytes_total: u64 = 0;
    let mut artifact_file_count: u32 = 0;
    let mut current_path: Option<String> = None;
    let mut current_buf: Vec<u8> = Vec::new();

    loop {
        let msg: TransferMsg = read_frame_limited_async(&mut *transfer, MAX_TRANSFER_FRAME_LEN)
            .await
            .map_err(infra_proto_err("Harvest frame"))?;
        match msg {
            TransferMsg::HarvestFileStart { path, size_bytes } => {
                validate_harvest_start(&path, size_bytes, &mut artifact_file_count)?;
                current_path = Some(path);
                current_buf.clear();
            }
            TransferMsg::Chunk { data } => {
                current_buf.extend_from_slice(&data);
                let cap = if current_path.as_deref() == Some("output.json") {
                    MAX_OUTPUT_BYTES
                } else {
                    MAX_SINGLE_ARTIFACT_BYTES
                };
                if (current_buf.len() as u64) > cap {
                    return Err(InvocationFailure::new(
                        FailureClass::Resource,
                        FailureCode::ArtifactQuotaExceeded,
                        "harvested file stream exceeded byte ceiling",
                    ));
                }
            }
            TransferMsg::FileEnd { .. } => {
                if let Some(path) = current_path.take() {
                    let bytes = std::mem::take(&mut current_buf);
                    if path == "output.json" {
                        output_json = Some(bytes);
                    } else {
                        artifact_bytes_total =
                            artifact_bytes_total.saturating_add(bytes.len() as u64);
                        if artifact_bytes_total > MAX_HARVEST_ARTIFACT_BYTES {
                            return Err(InvocationFailure::new(
                                FailureClass::Resource,
                                FailureCode::ArtifactQuotaExceeded,
                                "total harvested artifact bytes exceeded ceiling",
                            ));
                        }
                        artifacts.push((path, bytes));
                    }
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

fn render_prompt(template: &str, input: &Value) -> Result<String, String> {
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

fn validate_json_against_schema(schema: &Value, payload: &Value) -> Result<(), String> {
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
    let ext = std::path::Path::new(path)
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
