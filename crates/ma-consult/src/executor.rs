//! Callee execution seam and real Sandbox-backed Consultation executor.

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use ma_core::config::RuntimeConfig;
use ma_core::domain::{
    ArtifactRecord, FailureClass, FailureCode, InvocationRecord, InvocationStatus, PhaseTimings,
    scrub_sentinel_tokens, scrub_sentinel_tokens_in_json,
};
use ma_core::ids::{ArtifactId, FlowRunId, InvocationId, ObjectKey, SandboxId};
use ma_core::manifest::{AgentManifest, CliProfile, InheritWorkspace, OutputMode};
use ma_core::traits::{
    AsyncStream, AuditStore, MetricSample, ObjectStore, SandboxBackend, SandboxHandle, SandboxSpec,
    SecretProvider, StateStore,
};
use ma_obs::logs::{LogIngestOptions, LogSpoolConfig, ingest_port_5004_stream};
use ma_obs::service::ObservabilityService;
use ma_proto::{
    ConsultArtifactDescriptor, GuestControlMsg, HostControlMsg, LogFrame, LogStreamKind,
    MAX_CHUNK_LEN, MAX_CONTROL_FRAME_LEN, MAX_LOG_FRAME_LEN, MAX_TRANSFER_FRAME_LEN, PORT_CONTROL,
    PORT_EGRESS_PROXY, PORT_LOGS, PORT_TRANSFER, PROTOCOL_VERSION, StageFileEntry, StageManifest,
    TransferMsg, WorkspaceMode, read_frame_limited_async, validate_relative_wire_path,
    write_frame_limited_async,
};
use ma_proxy::policy::build_invocation_egress_plan;
use ma_proxy::proxy::{CredentialProxy, CredentialProxyConfig};
use ma_proxy::ssrf::{Dialer, ProductionSsrfDialer};
use ma_workspace::workspace::WorkspaceLease;
use rustls::ClientConfig;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::mcp_config::build_mcp_runtime_config;
use crate::policy::{AuthorizedTarget, ConsultMode, EffectiveConsultationPolicy};

const DEFAULT_AGENT_UID: u32 = 1000;
const DEFAULT_AGENT_GID: u32 = 1000;
const MAX_OUTPUT_BYTES: u64 = 1024 * 1024;
const MAX_HARVEST_ARTIFACT_FILES: u32 = 100;
const MAX_HARVEST_ARTIFACT_BYTES: u64 = 100 * 1024 * 1024;
const MAX_SINGLE_ARTIFACT_BYTES: u64 = 50 * 1024 * 1024;
const DEFAULT_HARVEST_DEADLINE_MS: u64 = 15_000;

/// Validated caller attachment staged into the callee's read-only `/run/inputs/*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedAttachment {
    /// Safe relative path under `/run/` (for example `inputs/diff.patch`).
    pub relative_path: String,
    /// Raw attachment payload bytes.
    pub bytes: Bytes,
    /// Verified lowercase hex SHA-256 digest.
    pub sha256: String,
}

/// Complete launch specification for executing a single Consultation callee Invocation.
#[derive(Debug)]
pub struct CalleeLaunchRequest {
    /// Freshly minted child Invocation identifier.
    pub invocation_id: InvocationId,
    /// Owning Flow Run identifier.
    pub flow_run_id: FlowRunId,
    /// Immediate parent Invocation identifier.
    pub parent_invocation_id: InvocationId,
    /// Full lineage chain including this callee (for example `["code-reviewer", "sheriff"]`).
    pub call_chain: Vec<String>,
    /// Nesting depth of this child Invocation (`>= 1`).
    pub depth: u32,
    /// Authorized target metadata and Flow bindings.
    pub target: AuthorizedTarget,
    /// Invocation mode (`sync` or `async`).
    pub mode: ConsultMode,
    /// Schema-validated JSON input payload staged to `/run/input.json`.
    pub input_json: Value,
    /// Caller `--attach` files staged read-only to `/run/inputs/*`.
    pub attachments: Vec<StagedAttachment>,
    /// Effective clamped execution timeout.
    pub timeout: Duration,
    /// Optional ref-counted Workspace lease cloned zero-copy when `inherit_workspace == read_only_base`.
    pub workspace_lease: Option<WorkspaceLease>,
    /// Optional raw host RO Workspace block path when no [`WorkspaceLease`] is attached.
    pub workspace_block_path: Option<PathBuf>,
    /// Effective nested Consultation policy computed for this callee.
    pub nested_policy: EffectiveConsultationPolicy,
    /// Cancellation token triggered by stream EOF, explicit `Cancel`, or parent retry/cancel.
    pub cancel: CancellationToken,
}

/// Terminal outcome returned by [`CalleeExecutor::execute`].
#[derive(Debug, Clone, PartialEq)]
pub enum CalleeOutcome {
    /// Callee exited `0` with schema-validated output and optional harvested Artifacts.
    Succeeded {
        /// Child Invocation identifier.
        invocation_id: InvocationId,
        /// Scrubbed, schema-validated JSON output.
        output_json: Value,
        /// Harvested Artifact descriptors downloadable via `FetchArtifact`.
        artifacts: Vec<ConsultArtifactDescriptor>,
    },
    /// Callee failed with a structured non-fatal error returned to the caller.
    Failed {
        /// Child Invocation identifier.
        invocation_id: InvocationId,
        /// Machine-readable consultation error code.
        code: String,
        /// Human-readable diagnostic message.
        message: String,
        /// Whether the caller may retry.
        retryable: bool,
        /// Canonical Runtime failure class.
        failure_class: FailureClass,
        /// Canonical Runtime failure code.
        failure_code: FailureCode,
    },
    /// Callee was cancelled before completing.
    Cancelled {
        /// Child Invocation identifier.
        invocation_id: InvocationId,
    },
}

/// Execution seam invoked by [`crate::router::ConsultationRouter`] to run a callee Invocation.
#[async_trait]
pub trait CalleeExecutor: Send + Sync {
    /// Launches, monitors, and tears down a single callee Invocation.
    async fn execute(&self, req: CalleeLaunchRequest) -> CalleeOutcome;
}

/// Configuration for [`SandboxCalleeExecutor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCalleeExecutorConfig {
    /// Directory hosting ephemeral per-Sandbox directories (`<runtime_dir>/sandboxes`).
    pub sandboxes_dir: PathBuf,
    /// Maximum transparent host retries on transient infrastructure faults (`max_infra_retries`).
    pub max_infra_retries: u32,
    /// Maximum wait for `GuestControlMsg::Ready`.
    pub boot_timeout: Duration,
    /// Grace window before forcing Sandbox stop on cancellation or timeout.
    pub teardown_grace: Duration,
}

impl SandboxCalleeExecutorConfig {
    /// Creates a configuration rooted at `sandboxes_dir` with V1 defaults (`max_infra_retries = 1`).
    #[must_use]
    pub fn new(sandboxes_dir: impl Into<PathBuf>) -> Self {
        Self {
            sandboxes_dir: sandboxes_dir.into(),
            max_infra_retries: 1,
            boot_timeout: Duration::from_secs(10),
            teardown_grace: Duration::from_secs(5),
        }
    }
}

/// Optional host Credential Proxy runtime dependencies attached to [`SandboxCalleeExecutor`].
#[derive(Clone)]
pub struct CalleeEgressRuntime {
    /// Loaded host operational configuration containing `[credentials.*]` and `[egress.ceiling]`.
    pub runtime_config: Arc<RuntimeConfig>,
    /// Host Secret provider used for Sentinel Token substitution and log redaction.
    pub secrets: Arc<dyn SecretProvider>,
    /// Weekly SQLite egress audit repository.
    pub audit_store: Arc<dyn AuditStore>,
    /// Optional custom outbound dialer (defaults to [`ProductionSsrfDialer`]).
    pub dialer: Option<Arc<dyn Dialer>>,
    /// Optional custom upstream TLS client configuration.
    pub upstream_tls_config: Option<Arc<ClientConfig>>,
}

impl Debug for CalleeEgressRuntime {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CalleeEgressRuntime")
            .field("has_custom_dialer", &self.dialer.is_some())
            .finish_non_exhaustive()
    }
}

/// Real [`CalleeExecutor`] running Consultation callees inside [`SandboxBackend`] instances,
/// persisting SQLite lineage and Object Store Artifacts.
pub struct SandboxCalleeExecutor {
    backend: Arc<dyn SandboxBackend>,
    state: Arc<dyn StateStore>,
    objects: Arc<dyn ObjectStore>,
    config: SandboxCalleeExecutorConfig,
    egress_runtime: Option<CalleeEgressRuntime>,
    observability: Option<ObservabilityService>,
}

impl Debug for SandboxCalleeExecutor {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxCalleeExecutor")
            .field("backend", &self.backend.name())
            .field("config", &self.config)
            .field("has_egress_runtime", &self.egress_runtime.is_some())
            .field("has_observability", &self.observability.is_some())
            .finish_non_exhaustive()
    }
}

impl SandboxCalleeExecutor {
    /// Constructs a new [`SandboxCalleeExecutor`].
    #[must_use]
    pub fn new(
        backend: Arc<dyn SandboxBackend>,
        state: Arc<dyn StateStore>,
        objects: Arc<dyn ObjectStore>,
        config: SandboxCalleeExecutorConfig,
    ) -> Self {
        Self {
            backend,
            state,
            objects,
            config,
            egress_runtime: None,
            observability: None,
        }
    }

    /// Attaches host Credential Proxy runtime dependencies so callees with bound Credential
    /// Profiles execute behind real Port `5002` selective TLS MITM and `ma_sec_*` substitution.
    #[must_use]
    pub fn with_egress_runtime(mut self, runtime: CalleeEgressRuntime) -> Self {
        self.egress_runtime = Some(runtime);
        self
    }

    /// Attaches an [`ObservabilityService`] so callee Port `5004` logs, phase timings, and metrics
    /// flow into the live log bus, weekly rollups, and Prometheus `/metrics`.
    #[must_use]
    pub fn with_observability(mut self, observability: ObservabilityService) -> Self {
        self.observability = Some(observability);
        self
    }

    #[expect(
        clippy::too_many_lines,
        reason = "orchestrates callee sandbox spawn, optional Port 5002 CredentialProxy, protocol drive, teardown, and metrics"
    )]
    async fn run_single_attempt(
        &self,
        req: &CalleeLaunchRequest,
        attempt: u32,
        rendered_prompt: &str,
    ) -> AttemptOutcome {
        let now = Utc::now();
        let sandbox_id = SandboxId::new();
        let sandbox_dir = self.config.sandboxes_dir.join(sandbox_id.as_str());
        if let Err(err) = fs::create_dir_all(&sandbox_dir) {
            return AttemptOutcome::Failed {
                code: "callee_infra_failed".to_owned(),
                message: format!("failed creating callee sandbox directory: {err}"),
                retryable: true,
                infra_fault: true,
                failure_class: FailureClass::Infra,
                failure_code: FailureCode::InternalError,
            };
        }

        let workspace_block_path = match req.target.inherit_workspace {
            InheritWorkspace::ReadOnlyBase => req
                .workspace_lease
                .as_ref()
                .map(|lease| lease.image_path().to_path_buf())
                .or_else(|| req.workspace_block_path.clone()),
            InheritWorkspace::None => None,
        };
        let workspace_mode = if workspace_block_path.is_some() {
            WorkspaceMode::ReadOnly
        } else {
            WorkspaceMode::None
        };

        let mut proxy_opt: Option<CredentialProxy> = None;
        let mut sentinel_env: Vec<(String, String)> = Vec::new();
        let mut raw_secrets_to_redact: Vec<String> = Vec::new();

        if let Some(ref egress_rt) = self.egress_runtime {
            match build_invocation_egress_plan(
                &req.target.callee.secrets,
                &req.target.secrets,
                &req.target.egress.allow,
                &egress_rt.runtime_config.egress.ceiling,
                &egress_rt.runtime_config.credentials,
            ) {
                Ok(plan) => {
                    sentinel_env = plan.sentinel_env;
                    for secret_name in &plan.bound_secret_names {
                        if let Ok(Some(bytes)) = egress_rt.secrets.get_secret(secret_name).await {
                            egress_rt
                                .audit_store
                                .register_redacted_secret(bytes.expose_bytes());
                            if let Ok(text) = std::str::from_utf8(bytes.expose_bytes())
                                && !text.is_empty()
                            {
                                raw_secrets_to_redact.push(text.to_owned());
                            }
                        }
                    }
                    let dialer: Arc<dyn Dialer> = egress_rt
                        .dialer
                        .clone()
                        .unwrap_or_else(|| Arc::new(ProductionSsrfDialer::new()));
                    match CredentialProxy::new(CredentialProxyConfig {
                        flow_run_id: req.flow_run_id.clone(),
                        invocation_id: req.invocation_id.clone(),
                        policy: plan.policy,
                        secrets: Arc::clone(&egress_rt.secrets),
                        dialer,
                        audit_store: Arc::clone(&egress_rt.audit_store),
                        state_store: Some(Arc::clone(&self.state)),
                        upstream_tls_config: egress_rt.upstream_tls_config.clone(),
                    }) {
                        Ok(proxy) => {
                            for raw in &raw_secrets_to_redact {
                                proxy.register_redacted_secret(raw);
                            }
                            proxy_opt = Some(proxy);
                        }
                        Err(err) => {
                            let _ = fs::remove_dir_all(&sandbox_dir);
                            return AttemptOutcome::Failed {
                                code: "callee_infra_failed".to_owned(),
                                message: format!(
                                    "failed initializing callee CredentialProxy: {err}"
                                ),
                                retryable: true,
                                infra_fault: true,
                                failure_class: FailureClass::Infra,
                                failure_code: FailureCode::InternalError,
                            };
                        }
                    }
                }
                Err(err) => {
                    let _ = fs::remove_dir_all(&sandbox_dir);
                    return AttemptOutcome::Failed {
                        code: "callee_policy_error".to_owned(),
                        message: format!("invalid callee egress policy: {err}"),
                        retryable: false,
                        infra_fault: false,
                        failure_class: FailureClass::Policy,
                        failure_code: FailureCode::InternalError,
                    };
                }
            }
        }

        let egress_enabled = proxy_opt.as_ref().map_or_else(
            || !req.target.egress.allow.is_empty() || !req.target.secrets.is_empty(),
            CredentialProxy::egress_enabled,
        );
        let proxy_ca_pem = proxy_opt
            .as_ref()
            .and_then(|p| p.ca_pem().map(<[u8]>::to_vec));

        let mut inv = initial_running_record(req, &sandbox_id, attempt, now);
        inv.phase_timings.queue_wait_ms = Some(0);
        inv.phase_timings.image_prep_ms = Some(0);
        inv.phase_timings.workspace_prep_ms = Some(0);
        let _ = self.state.upsert_invocation(inv.clone()).await;

        let boot_start = Instant::now();
        let spec = SandboxSpec {
            sandbox_id: sandbox_id.clone(),
            invocation_id: req.invocation_id.clone(),
            agent_name: req.target.callee.name.clone(),
            agent_version: req.target.callee.version.clone(),
            image: req.target.callee.image.clone(),
            vcpus: req.target.callee.resources.vcpus,
            memory_mib: req.target.callee.resources.memory_mib,
            scratch_disk_mib: req.target.callee.resources.scratch_disk_mib,
            workspace_block_path,
            workspace_mode,
            egress_enabled,
            sandbox_dir: sandbox_dir.clone(),
        };

        let handle: Arc<dyn SandboxHandle> = match self.backend.spawn(spec).await {
            Ok(h) => Arc::from(h),
            Err(err) => {
                let _ = fs::remove_dir_all(&sandbox_dir);
                inv.status = InvocationStatus::Failed;
                inv.failure_class = Some(FailureClass::Infra);
                inv.failure_code = Some(FailureCode::VmmCrashed);
                inv.error_message = Some(err.to_string());
                inv.finished_at = Some(Utc::now());
                let _ = self.state.upsert_invocation(inv).await;
                return AttemptOutcome::Failed {
                    code: "callee_infra_failed".to_owned(),
                    message: format!("failed spawning callee sandbox: {err}"),
                    retryable: true,
                    infra_fault: true,
                    failure_class: FailureClass::Infra,
                    failure_code: FailureCode::VmmCrashed,
                };
            }
        };

        let port_stop = CancellationToken::new();
        let proxy_task = proxy_opt.as_ref().map(|proxy| {
            let p = proxy.clone();
            let h = Arc::clone(&handle);
            let stop = port_stop.clone();
            tokio::spawn(async move {
                loop {
                    let stream = tokio::select! {
                        () = stop.cancelled() => break,
                        accepted = h.accept_port(PORT_EGRESS_PROXY) => match accepted {
                            Ok(s) => s,
                            Err(_) => break,
                        },
                    };
                    let p_clone = p.clone();
                    tokio::spawn(async move {
                        let _ = p_clone.handle_stream(stream).await;
                    });
                }
            })
        });

        let outcome = self
            .drive_sandbox(
                req,
                handle.as_ref(),
                rendered_prompt,
                workspace_mode,
                egress_enabled,
                proxy_ca_pem,
                sentinel_env,
                raw_secrets_to_redact,
                boot_start,
                &mut inv,
            )
            .await;

        port_stop.cancel();
        if let Some(task) = proxy_task {
            let _ = task.await;
        }
        if let Some(proxy) = &proxy_opt
            && proxy.egress_enabled()
        {
            let _ = proxy.archive_audit_artifact(self.objects.as_ref()).await;
        }

        let teardown_start = Instant::now();
        let _ = handle.stop(self.config.teardown_grace).await;
        let _ = handle.destroy().await;
        let _ = fs::remove_dir_all(&sandbox_dir);
        inv.phase_timings.teardown_ms = Some(elapsed_ms(teardown_start));
        inv.finished_at = Some(Utc::now());
        let _ = self.state.upsert_invocation(inv.clone()).await;

        if let Some(obs) = &self.observability {
            record_callee_observability(obs, &inv);
        }

        outcome
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "drives sequential 5-port CBOR Sandbox handshake for a Consultation callee"
    )]
    async fn drive_sandbox(
        &self,
        req: &CalleeLaunchRequest,
        handle: &dyn SandboxHandle,
        rendered_prompt: &str,
        workspace_mode: WorkspaceMode,
        egress_enabled: bool,
        proxy_ca_pem: Option<Vec<u8>>,
        sentinel_env: Vec<(String, String)>,
        raw_secrets_to_redact: Vec<String>,
        boot_start: Instant,
        inv: &mut InvocationRecord,
    ) -> AttemptOutcome {
        let mut ctrl =
            match tokio::time::timeout(self.config.boot_timeout, handle.accept_port(PORT_CONTROL))
                .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    return mark_failed(
                        inv,
                        FailureClass::Infra,
                        FailureCode::VmmCrashed,
                        "callee_infra_failed",
                        format!("control port failed: {err}"),
                        true,
                        true,
                    );
                }
                Err(_) => {
                    return mark_failed(
                        inv,
                        FailureClass::Infra,
                        FailureCode::BootTimeout,
                        "callee_boot_timeout",
                        "callee sandbox timed out waiting for Port 5001".to_owned(),
                        true,
                        true,
                    );
                }
            };

        // 1. Ready
        match tokio::time::timeout(
            self.config.boot_timeout,
            read_frame_limited_async::<_, GuestControlMsg>(&mut ctrl, MAX_CONTROL_FRAME_LEN),
        )
        .await
        {
            Ok(Ok(GuestControlMsg::Ready {
                protocol_version, ..
            })) if protocol_version == PROTOCOL_VERSION => {}
            Ok(Ok(other)) => {
                return mark_failed(
                    inv,
                    FailureClass::Infra,
                    FailureCode::VmmCrashed,
                    "callee_infra_failed",
                    format!("unexpected initial control frame: {other:?}"),
                    true,
                    true,
                );
            }
            Ok(Err(err)) => {
                return mark_failed(
                    inv,
                    FailureClass::Infra,
                    FailureCode::VmmCrashed,
                    "callee_infra_failed",
                    format!("control stream error during Ready: {err}"),
                    true,
                    true,
                );
            }
            Err(_) => {
                return mark_failed(
                    inv,
                    FailureClass::Infra,
                    FailureCode::BootTimeout,
                    "callee_boot_timeout",
                    "callee sandbox timed out waiting for Ready".to_owned(),
                    true,
                    true,
                );
            }
        }

        // 2. Prepare
        let prepare = HostControlMsg::Prepare {
            workspace_mode,
            egress_enabled,
            proxy_ca_pem,
            agent_uid: DEFAULT_AGENT_UID,
            agent_gid: DEFAULT_AGENT_GID,
        };
        if let Err(err) =
            write_frame_limited_async(&mut ctrl, &prepare, MAX_CONTROL_FRAME_LEN).await
        {
            return mark_failed(
                inv,
                FailureClass::Infra,
                FailureCode::VmmCrashed,
                "callee_infra_failed",
                format!("failed sending Prepare: {err}"),
                true,
                true,
            );
        }
        match read_frame_limited_async::<_, GuestControlMsg>(&mut ctrl, MAX_CONTROL_FRAME_LEN).await
        {
            Ok(GuestControlMsg::Prepared { .. }) => {}
            Ok(other) => {
                return mark_failed(
                    inv,
                    FailureClass::Infra,
                    FailureCode::VmmCrashed,
                    "callee_infra_failed",
                    format!("expected Prepared, got {other:?}"),
                    true,
                    true,
                );
            }
            Err(err) => {
                return mark_failed(
                    inv,
                    FailureClass::Infra,
                    FailureCode::VmmCrashed,
                    "callee_infra_failed",
                    format!("failed awaiting Prepared: {err}"),
                    true,
                    true,
                );
            }
        }

        // 3. Stage (/run/input.json, /run/prompt.md, /run/inputs/*, /run/runtime/*)
        let staged_files = build_staged_files(req, rendered_prompt);
        let stage_manifest = StageManifest {
            files: staged_files
                .iter()
                .map(|(path, bytes)| StageFileEntry {
                    path: path.clone(),
                    size_bytes: bytes.len() as u64,
                    sha256: sha256_hex(bytes),
                    read_only: true,
                })
                .collect(),
        };
        if let Err(err) = write_frame_limited_async(
            &mut ctrl,
            &HostControlMsg::Stage {
                manifest: stage_manifest,
            },
            MAX_CONTROL_FRAME_LEN,
        )
        .await
        {
            return mark_failed(
                inv,
                FailureClass::Infra,
                FailureCode::VmmCrashed,
                "callee_infra_failed",
                format!("failed sending Stage: {err}"),
                true,
                true,
            );
        }
        match handle.accept_port(PORT_TRANSFER).await {
            Ok(mut transfer) => {
                if let Err(err) = stream_stage_files(&mut transfer, &staged_files).await {
                    return mark_failed(
                        inv,
                        FailureClass::Infra,
                        FailureCode::VmmCrashed,
                        "callee_infra_failed",
                        format!("Port 5005 stage transfer failed: {err}"),
                        true,
                        true,
                    );
                }
            }
            Err(err) => {
                return mark_failed(
                    inv,
                    FailureClass::Infra,
                    FailureCode::VmmCrashed,
                    "callee_infra_failed",
                    format!("Port 5005 stage accept failed: {err}"),
                    true,
                    true,
                );
            }
        }
        match read_frame_limited_async::<_, GuestControlMsg>(&mut ctrl, MAX_CONTROL_FRAME_LEN).await
        {
            Ok(GuestControlMsg::Staged) => {}
            Ok(other) => {
                return mark_failed(
                    inv,
                    FailureClass::Infra,
                    FailureCode::VmmCrashed,
                    "callee_infra_failed",
                    format!("expected Staged, got {other:?}"),
                    true,
                    true,
                );
            }
            Err(err) => {
                return mark_failed(
                    inv,
                    FailureClass::Infra,
                    FailureCode::VmmCrashed,
                    "callee_infra_failed",
                    format!("failed reading Staged: {err}"),
                    true,
                    true,
                );
            }
        }

        inv.phase_timings.boot_ms = Some(elapsed_ms(boot_start));

        // 4. Exec + Port 5004 log capture
        let (command, args, mut env, workdir) =
            build_callee_command(&req.target.callee, &req.nested_policy);
        env.extend(sentinel_env);
        let exec_start = Instant::now();
        if let Err(err) = write_frame_limited_async(
            &mut ctrl,
            &HostControlMsg::Exec {
                command,
                args,
                env,
                workdir,
            },
            MAX_CONTROL_FRAME_LEN,
        )
        .await
        {
            return mark_failed(
                inv,
                FailureClass::Infra,
                FailureCode::VmmCrashed,
                "callee_infra_failed",
                format!("failed sending Exec: {err}"),
                true,
                true,
            );
        }

        let log_task = match handle.accept_port(PORT_LOGS).await {
            Ok(log_stream) => {
                if let Some(obs) = self.observability.clone() {
                    let flow_run_id = req.flow_run_id.clone();
                    let inv_id = req.invocation_id.clone();
                    let objects = Arc::clone(&self.objects);
                    let cli_profile = req.target.callee.cli.profile;
                    Some(tokio::spawn(async move {
                        match ingest_port_5004_stream(
                            log_stream,
                            &flow_run_id,
                            &inv_id,
                            obs.log_bus(),
                            objects.as_ref(),
                            LogIngestOptions {
                                cli_profile,
                                extra_secrets: raw_secrets_to_redact,
                                spool: LogSpoolConfig::default(),
                            },
                        )
                        .await
                        {
                            Ok(res) => {
                                if let Some(val) = res.stdout_parsed.stdout_json {
                                    serde_json::to_string(&val).unwrap_or(res.log_tail)
                                } else {
                                    res.log_tail
                                }
                            }
                            Err(_) => String::new(),
                        }
                    }))
                } else {
                    Some(tokio::spawn(collect_stdout_logs(log_stream)))
                }
            }
            Err(_) => None,
        };

        let deadline = tokio::time::Instant::now() + req.timeout;
        let exit_outcome = loop {
            tokio::select! {
                () = req.cancel.cancelled() => {
                    let _ = write_frame_limited_async(
                        &mut ctrl,
                        &HostControlMsg::Cancel {
                            grace_ms: u64::try_from(self.config.teardown_grace.as_millis()).unwrap_or(5_000),
                        },
                        MAX_CONTROL_FRAME_LEN,
                    ).await;
                    inv.phase_timings.exec_ms = Some(elapsed_ms(exec_start));
                    inv.status = InvocationStatus::Cancelled;
                    inv.failure_class = Some(FailureClass::Cancelled);
                    inv.failure_code = Some(FailureCode::UserCancelled);
                    inv.error_message = Some("consultation cancelled".to_owned());
                    if let Some(task) = log_task {
                        let _ = task.await;
                    }
                    return AttemptOutcome::Cancelled;
                }
                () = tokio::time::sleep_until(deadline) => {
                    let _ = write_frame_limited_async(
                        &mut ctrl,
                        &HostControlMsg::Cancel {
                            grace_ms: u64::try_from(self.config.teardown_grace.as_millis()).unwrap_or(5_000),
                        },
                        MAX_CONTROL_FRAME_LEN,
                    ).await;
                    inv.phase_timings.exec_ms = Some(elapsed_ms(exec_start));
                    inv.status = InvocationStatus::TimedOut;
                    inv.failure_class = Some(FailureClass::Resource);
                    inv.failure_code = Some(FailureCode::ExecutionTimeout);
                    inv.error_message = Some(format!(
                        "callee '{}' exceeded timeout {:?}",
                        req.target.callee.name, req.timeout
                    ));
                    if let Some(task) = log_task {
                        let _ = task.await;
                    }
                    return AttemptOutcome::Failed {
                        code: "callee_timed_out".to_owned(),
                        message: inv.error_message.clone().unwrap_or_default(),
                        retryable: true,
                        infra_fault: false,
                        failure_class: FailureClass::Resource,
                        failure_code: FailureCode::ExecutionTimeout,
                    };
                }
                frame = read_frame_limited_async::<_, GuestControlMsg>(&mut ctrl, MAX_CONTROL_FRAME_LEN) => {
                    match frame {
                        Ok(GuestControlMsg::Heartbeat { .. }) => {}
                        Ok(GuestControlMsg::Exited { exit_code, signal }) => {
                            inv.exit_code = exit_code;
                            inv.signal = signal;
                            break Ok((exit_code, signal));
                        }
                        Ok(GuestControlMsg::Error { code, message }) => {
                            break Err(mark_failed(
                                inv,
                                FailureClass::Infra,
                                FailureCode::VmmCrashed,
                                "callee_infra_failed",
                                format!("guest error ({code}): {message}"),
                                true,
                                true,
                            ));
                        }
                        Ok(other) => {
                            break Err(mark_failed(
                                inv,
                                FailureClass::Infra,
                                FailureCode::VmmCrashed,
                                "callee_infra_failed",
                                format!("unexpected control frame during Exec: {other:?}"),
                                true,
                                true,
                            ));
                        }
                        Err(err) => {
                            break Err(mark_failed(
                                inv,
                                FailureClass::Infra,
                                FailureCode::VmmCrashed,
                                "callee_infra_failed",
                                format!("control stream closed during Exec: {err}"),
                                true,
                                true,
                            ));
                        }
                    }
                }
            }
        };

        inv.phase_timings.exec_ms = Some(elapsed_ms(exec_start));
        let raw_stdout = match log_task {
            Some(task) => task.await.unwrap_or_default(),
            None => String::new(),
        };

        let (exit_code, signal) = match exit_outcome {
            Ok(pair) => pair,
            Err(failed) => return failed,
        };

        if exit_code != Some(0) || signal.is_some() {
            let _ = write_frame_limited_async(
                &mut ctrl,
                &HostControlMsg::Shutdown,
                MAX_CONTROL_FRAME_LEN,
            )
            .await;
            return mark_failed(
                inv,
                FailureClass::Agent,
                FailureCode::NonZeroExit,
                "callee_failed",
                format!(
                    "callee '{}' exited abnormally (exit_code={exit_code:?}, signal={signal:?})",
                    req.target.callee.name
                ),
                false,
                false,
            );
        }

        // 5. Harvest over Port 5005
        let harvest_start = Instant::now();
        let include_output = req.target.callee.cli.output_mode == OutputMode::File;
        if let Err(err) = write_frame_limited_async(
            &mut ctrl,
            &HostControlMsg::Harvest {
                include_output,
                partial: false,
                deadline_ms: DEFAULT_HARVEST_DEADLINE_MS,
            },
            MAX_CONTROL_FRAME_LEN,
        )
        .await
        {
            return mark_failed(
                inv,
                FailureClass::Infra,
                FailureCode::VmmCrashed,
                "callee_infra_failed",
                format!("failed sending Harvest: {err}"),
                true,
                true,
            );
        }

        let harvested = match handle.accept_port(PORT_TRANSFER).await {
            Ok(mut stream) => receive_harvest_files(&mut stream, include_output).await,
            Err(err) => Err(format!("Port 5005 harvest accept failed: {err}")),
        };
        let _ =
            read_frame_limited_async::<_, GuestControlMsg>(&mut ctrl, MAX_CONTROL_FRAME_LEN).await;
        let _ =
            write_frame_limited_async(&mut ctrl, &HostControlMsg::Shutdown, MAX_CONTROL_FRAME_LEN)
                .await;

        let (raw_output_file, harvested_artifacts) = match harvested {
            Ok(res) => res,
            Err(msg) => {
                return mark_failed(
                    inv,
                    FailureClass::Resource,
                    FailureCode::ArtifactQuotaExceeded,
                    "callee_harvest_failed",
                    msg,
                    false,
                    false,
                );
            }
        };

        // Extract, scrub, and validate output JSON
        let mut output_json = match req.target.callee.cli.output_mode {
            OutputMode::File => {
                let Some(bytes) = raw_output_file else {
                    return mark_failed(
                        inv,
                        FailureClass::Agent,
                        FailureCode::InvalidOutput,
                        "callee_invalid_output",
                        "callee did not produce /run/output.json".to_owned(),
                        false,
                        false,
                    );
                };
                match serde_json::from_slice::<Value>(&bytes) {
                    Ok(v) => v,
                    Err(err) => {
                        return mark_failed(
                            inv,
                            FailureClass::Agent,
                            FailureCode::InvalidOutput,
                            "callee_invalid_output",
                            format!("callee /run/output.json is invalid JSON: {err}"),
                            false,
                            false,
                        );
                    }
                }
            }
            OutputMode::StdoutJson => {
                let scrubbed_stdout = scrub_sentinel_tokens(&raw_stdout);
                match extract_stdout_json(req.target.callee.cli.profile, &scrubbed_stdout) {
                    Ok(v) => v,
                    Err(err) => {
                        return mark_failed(
                            inv,
                            FailureClass::Agent,
                            FailureCode::InvalidOutput,
                            "callee_invalid_output",
                            format!("failed extracting stdout_json from callee: {err}"),
                            false,
                            false,
                        );
                    }
                }
            }
        };

        scrub_sentinel_tokens_in_json(&mut output_json);
        if let Err(err) = validate_output_schema(&req.target.callee.output_schema, &output_json) {
            return mark_failed(
                inv,
                FailureClass::Agent,
                FailureCode::InvalidOutput,
                "callee_invalid_output",
                err,
                false,
                false,
            );
        }

        // Persist output.json and harvested artifacts in ObjectStore + StateStore
        if let Ok(output_bytes) = serde_json::to_vec(&output_json)
            && let Ok(key) = ObjectKey::parse(format!(
                "runs/{}/{}/output.json",
                req.flow_run_id, req.invocation_id
            ))
        {
            let _ = self.objects.put(&key, Bytes::from(output_bytes)).await;
        }

        let mut descriptors = Vec::with_capacity(harvested_artifacts.len());
        for (rel_path, bytes) in harvested_artifacts {
            let logical_name = rel_path
                .strip_prefix("artifacts/")
                .unwrap_or(&rel_path)
                .to_owned();
            let Ok(object_key) = ObjectKey::parse(format!(
                "runs/{}/{}/{rel_path}",
                req.flow_run_id, req.invocation_id
            )) else {
                continue;
            };
            let Ok(meta) = self.objects.put(&object_key, Bytes::from(bytes)).await else {
                continue;
            };
            let content_type = mime_guess::from_path(&logical_name)
                .first_or_octet_stream()
                .essence_str()
                .to_owned();
            let artifact_id = ArtifactId::new();
            let record = ArtifactRecord {
                id: artifact_id.clone(),
                flow_run_id: req.flow_run_id.clone(),
                invocation_id: req.invocation_id.clone(),
                path: rel_path,
                object_key,
                content_type: content_type.clone(),
                size_bytes: meta.size_bytes,
                sha256: meta.sha256.clone(),
                created_at: Utc::now(),
            };
            if self.state.record_artifact(record).await.is_ok() {
                descriptors.push(ConsultArtifactDescriptor {
                    artifact_id: artifact_id.as_str().to_owned(),
                    name: logical_name,
                    content_type,
                    size_bytes: meta.size_bytes,
                    sha256: meta.sha256,
                });
            }
        }

        inv.phase_timings.harvest_ms = Some(elapsed_ms(harvest_start));
        inv.status = InvocationStatus::Succeeded;
        inv.output_json = Some(output_json.clone());

        AttemptOutcome::Succeeded {
            output_json,
            artifacts: descriptors,
        }
    }
}

#[async_trait]
impl CalleeExecutor for SandboxCalleeExecutor {
    async fn execute(&self, req: CalleeLaunchRequest) -> CalleeOutcome {
        let rendered_prompt =
            match render_prompt(&req.target.callee.prompt_template, &req.input_json) {
                Ok(rendered) => rendered,
                Err(err) => {
                    let now = Utc::now();
                    let _ = self
                        .state
                        .upsert_invocation(InvocationRecord {
                            id: req.invocation_id.clone(),
                            flow_run_id: req.flow_run_id.clone(),
                            parent_invocation_id: Some(req.parent_invocation_id.clone()),
                            step_id: req.target.binding_name.clone(),
                            agent_name: req.target.callee.name.clone(),
                            agent_version: req.target.callee.version.clone(),
                            sandbox_id: None,
                            attempt: 1,
                            status: InvocationStatus::Failed,
                            input_json: req.input_json.clone(),
                            output_json: None,
                            exit_code: None,
                            signal: None,
                            failure_class: Some(FailureClass::Infra),
                            failure_code: Some(FailureCode::InternalError),
                            error_message: Some(err.clone()),
                            phase_timings: PhaseTimings::default(),
                            diagnostic_bundle_key: None,
                            llm_usage: None,
                            created_at: now,
                            started_at: Some(now),
                            finished_at: Some(now),
                        })
                        .await;
                    return CalleeOutcome::Failed {
                        invocation_id: req.invocation_id,
                        code: "callee_prompt_error".to_owned(),
                        message: err,
                        retryable: false,
                        failure_class: FailureClass::Infra,
                        failure_code: FailureCode::InternalError,
                    };
                }
            };

        let mut infra_retries_used: u32 = 0;
        let mut binding_retries_used: u32 = 0;
        let mut attempt: u32 = 1;

        loop {
            if req.cancel.is_cancelled() {
                return CalleeOutcome::Cancelled {
                    invocation_id: req.invocation_id,
                };
            }

            match self
                .run_single_attempt(&req, attempt, &rendered_prompt)
                .await
            {
                AttemptOutcome::Succeeded {
                    output_json,
                    artifacts,
                } => {
                    return CalleeOutcome::Succeeded {
                        invocation_id: req.invocation_id,
                        output_json,
                        artifacts,
                    };
                }
                AttemptOutcome::Cancelled => {
                    return CalleeOutcome::Cancelled {
                        invocation_id: req.invocation_id,
                    };
                }
                AttemptOutcome::Failed {
                    code,
                    message,
                    retryable,
                    infra_fault,
                    failure_class,
                    failure_code,
                } => {
                    if infra_fault && infra_retries_used < self.config.max_infra_retries {
                        infra_retries_used += 1;
                        attempt += 1;
                        continue;
                    }
                    if !infra_fault && binding_retries_used < req.target.retries {
                        binding_retries_used += 1;
                        attempt += 1;
                        continue;
                    }
                    return CalleeOutcome::Failed {
                        invocation_id: req.invocation_id,
                        code,
                        message,
                        retryable,
                        failure_class,
                        failure_code,
                    };
                }
            }
        }
    }
}

enum AttemptOutcome {
    Succeeded {
        output_json: Value,
        artifacts: Vec<ConsultArtifactDescriptor>,
    },
    Failed {
        code: String,
        message: String,
        retryable: bool,
        infra_fault: bool,
        failure_class: FailureClass,
        failure_code: FailureCode,
    },
    Cancelled,
}

fn initial_running_record(
    req: &CalleeLaunchRequest,
    sandbox_id: &SandboxId,
    attempt: u32,
    now: chrono::DateTime<Utc>,
) -> InvocationRecord {
    InvocationRecord {
        id: req.invocation_id.clone(),
        flow_run_id: req.flow_run_id.clone(),
        parent_invocation_id: Some(req.parent_invocation_id.clone()),
        step_id: req.target.binding_name.clone(),
        agent_name: req.target.callee.name.clone(),
        agent_version: req.target.callee.version.clone(),
        sandbox_id: Some(sandbox_id.clone()),
        attempt,
        status: InvocationStatus::Running,
        input_json: req.input_json.clone(),
        output_json: None,
        exit_code: None,
        signal: None,
        failure_class: None,
        failure_code: None,
        error_message: None,
        phase_timings: PhaseTimings::default(),
        diagnostic_bundle_key: None,
        llm_usage: None,
        created_at: now,
        started_at: Some(now),
        finished_at: None,
    }
}

fn mark_failed(
    inv: &mut InvocationRecord,
    failure_class: FailureClass,
    failure_code: FailureCode,
    code: &str,
    message: String,
    retryable: bool,
    infra_fault: bool,
) -> AttemptOutcome {
    inv.status = InvocationStatus::Failed;
    inv.failure_class = Some(failure_class);
    inv.failure_code = Some(failure_code);
    inv.error_message = Some(message.clone());
    AttemptOutcome::Failed {
        code: code.to_owned(),
        message,
        retryable,
        infra_fault,
        failure_class,
        failure_code,
    }
}

fn build_staged_files(req: &CalleeLaunchRequest, rendered_prompt: &str) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    let input_bytes = serde_json::to_vec_pretty(&req.input_json).unwrap_or_else(|_| b"{}".to_vec());
    files.push(("input.json".to_owned(), input_bytes));
    files.push(("prompt.md".to_owned(), rendered_prompt.as_bytes().to_vec()));

    for attachment in &req.attachments {
        files.push((attachment.relative_path.clone(), attachment.bytes.to_vec()));
    }

    if req.target.callee.cli.output_mode == OutputMode::StdoutJson
        && let Ok(schema_bytes) = serde_json::to_vec_pretty(&req.target.callee.output_schema)
    {
        files.push(("runtime/output-schema.json".to_owned(), schema_bytes));
    }

    if let Some(mcp_cfg) =
        build_mcp_runtime_config(req.target.callee.cli.profile, &req.nested_policy)
    {
        files.push((mcp_cfg.relative_path, mcp_cfg.content_json.into_bytes()));
    }

    files
}

fn build_callee_command(
    agent: &AgentManifest,
    nested_policy: &EffectiveConsultationPolicy,
) -> (String, Vec<String>, Vec<(String, String)>, String) {
    let workdir = agent
        .cli
        .workdir
        .clone()
        .unwrap_or_else(|| "/workspace".to_owned());

    let (command, mut args) = match agent.cli.profile {
        CliProfile::Claude => {
            let cmd = agent
                .cli
                .command
                .clone()
                .unwrap_or_else(|| "claude".to_owned());
            let args = if agent.cli.args.is_empty() {
                let mut defaults = vec![
                    "--print".to_owned(),
                    "--dangerously-skip-permissions".to_owned(),
                    "--prompt-file".to_owned(),
                    "/run/prompt.md".to_owned(),
                ];
                if agent.cli.output_mode == OutputMode::StdoutJson {
                    defaults.push("--output-format".to_owned());
                    defaults.push("json".to_owned());
                    defaults.push("--json-schema".to_owned());
                    defaults.push("/run/runtime/output-schema.json".to_owned());
                }
                defaults
            } else {
                agent.cli.args.clone()
            };
            (cmd, args)
        }
        CliProfile::Codex => {
            let cmd = agent
                .cli
                .command
                .clone()
                .unwrap_or_else(|| "codex".to_owned());
            let args = if agent.cli.args.is_empty() {
                vec!["exec".to_owned(), "--json".to_owned()]
            } else {
                agent.cli.args.clone()
            };
            (cmd, args)
        }
        CliProfile::Opencode => {
            let cmd = agent
                .cli
                .command
                .clone()
                .unwrap_or_else(|| "opencode".to_owned());
            let args = if agent.cli.args.is_empty() {
                vec!["run".to_owned(), "--format".to_owned(), "json".to_owned()]
            } else {
                agent.cli.args.clone()
            };
            (cmd, args)
        }
        CliProfile::Custom => {
            let cmd = agent
                .cli
                .command
                .clone()
                .unwrap_or_else(|| "/bin/sh".to_owned());
            (cmd, agent.cli.args.clone())
        }
    };

    let mut env: Vec<(String, String)> = agent
        .env
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    env.push((
        "MICRO_AGENTS_INPUT_PATH".to_owned(),
        "/run/input.json".to_owned(),
    ));
    env.push((
        "MICRO_AGENTS_PROMPT_PATH".to_owned(),
        "/run/prompt.md".to_owned(),
    ));
    env.push((
        "MICRO_AGENTS_OUTPUT_PATH".to_owned(),
        "/run/output.json".to_owned(),
    ));

    if let Some(mcp_cfg) = build_mcp_runtime_config(agent.cli.profile, nested_policy) {
        args.extend(mcp_cfg.cli_args);
        env.extend(mcp_cfg.cli_env);
    }

    (command, args, env, workdir)
}

async fn stream_stage_files(
    stream: &mut Box<dyn AsyncStream>,
    files: &[(String, Vec<u8>)],
) -> Result<(), String> {
    let mut total_bytes: u64 = 0;
    let mut file_count: u32 = 0;

    for (path, bytes) in files {
        validate_relative_wire_path(path).map_err(|err| err.to_string())?;
        let digest = sha256_hex(bytes);
        write_frame_limited_async(
            &mut *stream,
            &TransferMsg::StageFileStart {
                path: path.clone(),
                size_bytes: bytes.len() as u64,
                sha256: digest.clone(),
                read_only: true,
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await
        .map_err(|err| err.to_string())?;

        for chunk in bytes.chunks(MAX_CHUNK_LEN) {
            write_frame_limited_async(
                &mut *stream,
                &TransferMsg::Chunk {
                    data: chunk.to_vec(),
                },
                MAX_TRANSFER_FRAME_LEN,
            )
            .await
            .map_err(|err| err.to_string())?;
        }

        write_frame_limited_async(
            &mut *stream,
            &TransferMsg::FileEnd { sha256: digest },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await
        .map_err(|err| err.to_string())?;

        file_count = file_count.saturating_add(1);
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
    }

    write_frame_limited_async(
        &mut *stream,
        &TransferMsg::TransferDone {
            file_count,
            total_bytes,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await
    .map_err(|err| err.to_string())
}

type HarvestedFiles = (Option<Vec<u8>>, Vec<(String, Vec<u8>)>);

async fn receive_harvest_files(
    stream: &mut Box<dyn AsyncStream>,
    include_output: bool,
) -> Result<HarvestedFiles, String> {
    let mut output_json: Option<Vec<u8>> = None;
    let mut artifacts: Vec<(String, Vec<u8>)> = Vec::new();
    let mut current_path: Option<String> = None;
    let mut current_buf: Vec<u8> = Vec::new();
    let mut artifact_count: u32 = 0;
    let mut artifact_total_bytes: u64 = 0;

    loop {
        let msg: TransferMsg = read_frame_limited_async(&mut *stream, MAX_TRANSFER_FRAME_LEN)
            .await
            .map_err(|err| format!("Port 5005 harvest read error: {err}"))?;
        match msg {
            TransferMsg::HarvestFileStart { path, size_bytes } => {
                validate_relative_wire_path(&path).map_err(|err| err.to_string())?;
                if path == "output.json" {
                    if !include_output {
                        return Err("unexpected output.json in stdout_json mode".to_owned());
                    }
                    if size_bytes > MAX_OUTPUT_BYTES {
                        return Err("harvested output.json exceeded 1 MiB ceiling".to_owned());
                    }
                } else {
                    artifact_count = artifact_count.saturating_add(1);
                    if artifact_count > MAX_HARVEST_ARTIFACT_FILES {
                        return Err("harvested artifact file count exceeded limit".to_owned());
                    }
                    if size_bytes > MAX_SINGLE_ARTIFACT_BYTES {
                        return Err("harvested artifact exceeded 50 MiB ceiling".to_owned());
                    }
                }
                current_path = Some(path);
                current_buf.clear();
            }
            TransferMsg::Chunk { data } => {
                let Some(path) = current_path.as_deref() else {
                    return Err("received Chunk without HarvestFileStart".to_owned());
                };
                if path == "output.json" {
                    if (current_buf.len() as u64).saturating_add(data.len() as u64)
                        > MAX_OUTPUT_BYTES
                    {
                        return Err("harvested output.json exceeded 1 MiB ceiling".to_owned());
                    }
                } else {
                    artifact_total_bytes = artifact_total_bytes.saturating_add(data.len() as u64);
                    if artifact_total_bytes > MAX_HARVEST_ARTIFACT_BYTES
                        || (current_buf.len() as u64).saturating_add(data.len() as u64)
                            > MAX_SINGLE_ARTIFACT_BYTES
                    {
                        return Err("harvested artifacts exceeded quota".to_owned());
                    }
                }
                current_buf.extend_from_slice(&data);
            }
            TransferMsg::FileEnd { sha256 } => {
                let Some(path) = current_path.take() else {
                    return Err("received FileEnd without HarvestFileStart".to_owned());
                };
                let actual = sha256_hex(&current_buf);
                if actual != sha256 {
                    return Err(format!(
                        "SHA-256 mismatch on harvested '{path}': expected {sha256}, got {actual}"
                    ));
                }
                let bytes = std::mem::take(&mut current_buf);
                if path == "output.json" {
                    output_json = Some(bytes);
                } else {
                    artifacts.push((path, bytes));
                }
            }
            TransferMsg::TransferDone { .. } => return Ok((output_json, artifacts)),
            TransferMsg::HarvestError { path, message } => {
                return Err(format!("guest harvest error ({path:?}): {message}"));
            }
            TransferMsg::StageFileStart { .. } => {
                return Err("unexpected StageFileStart during harvest".to_owned());
            }
        }
    }
}

async fn collect_stdout_logs(mut stream: Box<dyn AsyncStream>) -> String {
    let mut stdout = Vec::new();
    while let Ok(frame) =
        read_frame_limited_async::<_, LogFrame>(&mut stream, MAX_LOG_FRAME_LEN).await
    {
        if frame.stream == LogStreamKind::Stdout {
            stdout.extend_from_slice(&frame.data);
        }
    }
    String::from_utf8_lossy(&stdout).into_owned()
}

fn render_prompt(template: &str, input: &Value) -> Result<String, String> {
    let mut env = minijinja::Environment::new();
    env.add_template("prompt", template)
        .map_err(|err| format!("failed compiling callee prompt_template: {err}"))?;
    let tmpl = env
        .get_template("prompt")
        .map_err(|err| format!("failed loading compiled prompt template: {err}"))?;
    tmpl.render(minijinja::context! { input => input })
        .map_err(|err| format!("failed rendering callee prompt_template: {err}"))
}

fn validate_output_schema(schema: &Value, output: &Value) -> Result<(), String> {
    let validator = jsonschema::draft202012::new(schema)
        .map_err(|err| format!("invalid callee output_schema: {err}"))?;
    let errors: Vec<String> = validator
        .iter_errors(output)
        .map(|err| err.to_string())
        .collect();
    if !errors.is_empty() {
        return Err(format!(
            "callee output violated output_schema: {}",
            errors.join("; ")
        ));
    }
    Ok(())
}

fn extract_stdout_json(profile: CliProfile, raw_stdout: &str) -> Result<Value, String> {
    let trimmed = raw_stdout.trim();
    if trimmed.is_empty() {
        return Err("stdout was empty in stdout_json mode".to_owned());
    }
    if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
        return Ok(unwrap_profile_envelope(profile, parsed));
    }
    for line in trimmed.lines().rev() {
        let candidate = line.trim();
        if candidate.is_empty() {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(candidate) {
            return Ok(unwrap_profile_envelope(profile, parsed));
        }
    }
    Err("failed to parse structured JSON from stdout".to_owned())
}

fn unwrap_profile_envelope(profile: CliProfile, value: Value) -> Value {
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

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[expect(
    clippy::cast_precision_loss,
    reason = "millisecond phase timings fit comfortably within f64 mantissa precision"
)]
fn record_callee_observability(obs: &ObservabilityService, inv: &InvocationRecord) {
    let mut labels = BTreeMap::new();
    labels.insert("agent".to_owned(), inv.agent_name.clone());
    labels.insert(
        "status".to_owned(),
        format!("{:?}", inv.status).to_ascii_lowercase(),
    );
    let _ = obs
        .prometheus()
        .inc_counter("micro_agents_invocations_total", &labels, 1);

    let now = Utc::now();
    for (phase, val) in [
        ("queue_wait", inv.phase_timings.queue_wait_ms),
        ("image_prep", inv.phase_timings.image_prep_ms),
        ("workspace_prep", inv.phase_timings.workspace_prep_ms),
        ("boot", inv.phase_timings.boot_ms),
        ("exec", inv.phase_timings.exec_ms),
        ("harvest", inv.phase_timings.harvest_ms),
        ("teardown", inv.phase_timings.teardown_ms),
    ] {
        if let Some(ms) = val {
            let mut phase_labels = BTreeMap::new();
            phase_labels.insert("agent".to_owned(), inv.agent_name.clone());
            phase_labels.insert("phase".to_owned(), phase.to_owned());
            let secs = (ms as f64) / 1000.0;
            let _ = obs.prometheus().observe_histogram(
                "micro_agents_invocation_phase_duration_seconds",
                &phase_labels,
                secs,
            );
            obs.metrics_store().try_record(MetricSample {
                timestamp: now,
                name: format!("invocation_{phase}_ms"),
                labels: phase_labels,
                value: ms as f64,
            });
        }
    }
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Convenience helper for converting a guest `--attach` file path into a `/run/inputs/<rel>` path.
#[must_use]
pub fn inputs_relative_path(raw: &str) -> String {
    let trimmed = raw.strip_prefix("inputs/").unwrap_or(raw);
    format!("inputs/{trimmed}")
}

/// Checks that `path` exists as a regular file on disk before staging.
#[must_use]
pub fn is_existing_file(path: &Path) -> bool {
    path.is_file()
}
