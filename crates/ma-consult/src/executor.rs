//! Callee execution seam and real Sandbox-backed Consultation executor.

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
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
use ma_core::manifest::{
    AgentManifest, CliProfile, FlowManifest, InheritWorkspace, ManifestBundle, OutputMode,
};
use ma_core::traits::{
    AsyncStream, AuditStore, MetricSample, ObjectStore, SandboxBackend, SandboxHandle, SandboxSpec,
    SecretProvider, StateStore,
};
use ma_obs::logs::{LogIngestOptions, LogSpoolConfig, ingest_port_5004_stream};
use ma_obs::service::ObservabilityService;
use ma_proto::{
    ConsultArtifactDescriptor, GuestControlMsg, HostControlMsg, LogFrame, LogStreamKind,
    MAX_CONTROL_FRAME_LEN, MAX_LOG_FRAME_LEN, MAX_TRANSFER_FRAME_LEN, PORT_CONTROL,
    PORT_EGRESS_PROXY, PORT_LOGS, PORT_TRANSFER, PROTOCOL_VERSION, StageFileEntry, StageManifest,
    TransferMsg, WorkspaceMode, read_frame_limited_async, validate_relative_wire_path,
    write_frame_limited_async,
};
use ma_proxy::policy::build_invocation_egress_plan;
use ma_proxy::proxy::{CredentialProxy, CredentialProxyConfig};
use ma_proxy::ssrf::{Dialer, ProductionSsrfDialer};
use ma_workspace::transfer::{
    DEFAULT_HARVEST_DEADLINE, HarvestDirective, HarvestLimits, HarvestOptions, HarvestedArtifact,
    SAFE_CBOR_CHUNK_LEN, host_harvest_stream,
};
use ma_workspace::workspace::WorkspaceLease;
use rustls::ClientConfig;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::AsyncRead;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::mcp_config::build_mcp_runtime_config;
use crate::policy::{AuthorizedTarget, ConsultMode, EffectiveConsultationPolicy};
use crate::router::{CallerContext, ConsultationRouter, WeakRouter};

/// Guest UID the callee CLI runs as: the unprivileged `agent` user baked into agent images.
const AGENT_UID: u32 = 1000;
/// Guest GID of the unprivileged `agent` user, matching [`AGENT_UID`].
const AGENT_GID: u32 = 1000;
/// Most callee stdout bytes kept when no observability service ingests Port `5004`. Large enough
/// for a `stdout_json` result while bounding host memory against a callee that floods stdout.
const MAX_STDOUT_TAIL_BYTES: usize = 4 * 1024 * 1024;
/// Longest wait for any single guest reply or port connection outside the exec phase, after which
/// the callee sandbox is treated as hung.
const GUEST_REPLY_TIMEOUT: Duration = Duration::from_secs(30);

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
    /// Effective nested Consultation policy computed for this callee and enforced on Port `5003`.
    pub nested_policy: EffectiveConsultationPolicy,
    /// Active immutable manifest bundle pinned by the owning Flow Run.
    pub bundle: Arc<ManifestBundle>,
    /// Active Flow manifest pinned by the owning Flow Run.
    pub flow: Arc<FlowManifest>,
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
    router: OnceLock<WeakRouter>,
}

impl Debug for SandboxCalleeExecutor {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxCalleeExecutor")
            .field("backend", &self.backend.name())
            .field("config", &self.config)
            .field("has_egress_runtime", &self.egress_runtime.is_some())
            .field("has_observability", &self.observability.is_some())
            .field("has_router", &self.attached_router().is_some())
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
            router: OnceLock::new(),
        }
    }

    /// Attaches the owning [`ConsultationRouter`] as a non-owning weak handle.
    ///
    /// Callee Sandboxes use this link to serve nested Port `5003` Consultations without creating
    /// an `Arc` reference cycle.
    pub fn attach_router(&self, router: &ConsultationRouter) {
        let _ = self.router.set(router.downgrade());
    }

    fn attached_router(&self) -> Option<ConsultationRouter> {
        self.router.get().and_then(WeakRouter::upgrade)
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

    async fn persist_invocation(&self, inv: InvocationRecord) {
        let id = inv.id.clone();
        if let Err(err) = self.state.upsert_invocation(inv).await {
            warn!(invocation_id = %id, error = %err, "failed persisting callee invocation record");
        }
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
        deadline: tokio::time::Instant,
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

        let (workspace_lease, workspace_block_path) = match req.target.inherit_workspace {
            InheritWorkspace::ReadOnlyBase => (
                req.workspace_lease.clone(),
                req.workspace_lease
                    .as_ref()
                    .map(|lease| lease.image_path().to_path_buf())
                    .or_else(|| req.workspace_block_path.clone()),
            ),
            InheritWorkspace::None => (None, None),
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
        self.persist_invocation(inv.clone()).await;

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
            workspace_block_path: workspace_block_path.clone(),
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
                self.persist_invocation(inv).await;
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
        let proxy_task = proxy_opt
            .as_ref()
            .map(|proxy| spawn_proxy_task(proxy, &handle, &port_stop));
        let consult_task = self.attached_router().map(|router| {
            let caller_ctx = callee_caller_context(
                req,
                attempt,
                deadline,
                workspace_lease,
                workspace_block_path,
            );
            let h = Arc::clone(&handle);
            let stop = port_stop.clone();
            tokio::spawn(async move {
                router.accept_loop(h, caller_ctx, stop).await;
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
                deadline,
                &mut inv,
            )
            .await;

        port_stop.cancel();
        if let Some(task) = proxy_task {
            let _ = task.await;
        }
        if let Some(task) = consult_task {
            let _ = task.await;
        }
        if let Some(proxy) = &proxy_opt
            && proxy.egress_enabled()
            && let Err(err) = proxy.archive_audit_artifact(self.objects.as_ref()).await
        {
            warn!(invocation_id = %req.invocation_id, error = %err, "failed archiving callee egress audit");
        }

        let teardown_start = Instant::now();
        if let Err(err) = handle.stop(self.config.teardown_grace).await {
            warn!(invocation_id = %req.invocation_id, error = %err, "failed stopping callee sandbox");
        }
        if let Err(err) = handle.destroy().await {
            warn!(invocation_id = %req.invocation_id, error = %err, "failed destroying callee sandbox");
        }
        let _ = fs::remove_dir_all(&sandbox_dir);
        inv.phase_timings.teardown_ms = Some(elapsed_ms(teardown_start));
        inv.finished_at = Some(Utc::now());
        self.persist_invocation(inv.clone()).await;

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
        deadline: tokio::time::Instant,
        inv: &mut InvocationRecord,
    ) -> AttemptOutcome {
        let boot_until = (tokio::time::Instant::now() + self.config.boot_timeout).min(deadline);
        let mut ctrl =
            match wait_for_guest(&req.cancel, boot_until, handle.accept_port(PORT_CONTROL)).await {
                GuestWait::Done(Ok(stream)) => stream,
                GuestWait::Done(Err(err)) => {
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
                GuestWait::TimedOut => {
                    return mark_guest_timeout(inv, req, "Port 5001", GuestPhase::Boot, deadline);
                }
                GuestWait::Cancelled => return mark_cancelled(inv),
            };

        // 1. Ready
        match wait_for_guest(
            &req.cancel,
            boot_until,
            read_frame_limited_async::<_, GuestControlMsg>(&mut ctrl, MAX_CONTROL_FRAME_LEN),
        )
        .await
        {
            GuestWait::Done(Ok(GuestControlMsg::Ready {
                protocol_version, ..
            })) if protocol_version == PROTOCOL_VERSION => {}
            GuestWait::Done(Ok(other)) => {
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
            GuestWait::Done(Err(err)) => {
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
            GuestWait::TimedOut => {
                return mark_guest_timeout(inv, req, "Ready", GuestPhase::Boot, deadline);
            }
            GuestWait::Cancelled => return mark_cancelled(inv),
        }

        // 2. Prepare
        let prepare = HostControlMsg::Prepare {
            workspace_mode,
            egress_enabled,
            proxy_ca_pem,
            agent_uid: AGENT_UID,
            agent_gid: AGENT_GID,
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
        match wait_for_guest(
            &req.cancel,
            setup_reply_until(deadline),
            read_frame_limited_async::<_, GuestControlMsg>(&mut ctrl, MAX_CONTROL_FRAME_LEN),
        )
        .await
        {
            GuestWait::Done(Ok(GuestControlMsg::Prepared { .. })) => {}
            GuestWait::Done(Ok(other)) => {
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
            GuestWait::Done(Err(err)) => {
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
            GuestWait::TimedOut => {
                return mark_guest_timeout(inv, req, "Prepared", GuestPhase::Boot, deadline);
            }
            GuestWait::Cancelled => return mark_cancelled(inv),
        }

        // 3. Stage (/run/input.json, /run/prompt.md, /run/inputs/*, /run/runtime/*)
        let staged_files = build_staged_files(req, rendered_prompt, &req.nested_policy);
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
        let stage_transfer = async {
            let mut transfer = handle
                .accept_port(PORT_TRANSFER)
                .await
                .map_err(|err| format!("Port 5005 stage accept failed: {err}"))?;
            stream_stage_files(&mut transfer, &staged_files)
                .await
                .map_err(|err| format!("Port 5005 stage transfer failed: {err}"))
        };
        match wait_for_guest(&req.cancel, setup_reply_until(deadline), stage_transfer).await {
            GuestWait::Done(Ok(())) => {}
            GuestWait::Done(Err(message)) => {
                return mark_failed(
                    inv,
                    FailureClass::Infra,
                    FailureCode::VmmCrashed,
                    "callee_infra_failed",
                    message,
                    true,
                    true,
                );
            }
            GuestWait::TimedOut => {
                return mark_guest_timeout(inv, req, "Port 5005 stage", GuestPhase::Boot, deadline);
            }
            GuestWait::Cancelled => return mark_cancelled(inv),
        }
        match wait_for_guest(
            &req.cancel,
            setup_reply_until(deadline),
            read_frame_limited_async::<_, GuestControlMsg>(&mut ctrl, MAX_CONTROL_FRAME_LEN),
        )
        .await
        {
            GuestWait::Done(Ok(GuestControlMsg::Staged)) => {}
            GuestWait::Done(Ok(other)) => {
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
            GuestWait::Done(Err(err)) => {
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
            GuestWait::TimedOut => {
                return mark_guest_timeout(inv, req, "Staged", GuestPhase::Boot, deadline);
            }
            GuestWait::Cancelled => return mark_cancelled(inv),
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

        let log_task = match wait_for_guest(
            &req.cancel,
            setup_reply_until(deadline),
            handle.accept_port(PORT_LOGS),
        )
        .await
        {
            GuestWait::Done(Ok(log_stream)) => {
                Some(self.spawn_log_capture(req, log_stream, raw_secrets_to_redact))
            }
            GuestWait::Done(Err(_)) => None,
            GuestWait::TimedOut => {
                return mark_guest_timeout(inv, req, "Port 5004", GuestPhase::Boot, deadline);
            }
            GuestWait::Cancelled => return mark_cancelled(inv),
        };

        let cancel_grace_ms =
            u64::try_from(self.config.teardown_grace.as_millis()).unwrap_or(u64::MAX);
        let exit_outcome = loop {
            tokio::select! {
                () = req.cancel.cancelled() => {
                    let _ = write_frame_limited_async(
                        &mut ctrl,
                        &HostControlMsg::Cancel { grace_ms: cancel_grace_ms },
                        MAX_CONTROL_FRAME_LEN,
                    ).await;
                    inv.phase_timings.exec_ms = Some(elapsed_ms(exec_start));
                    finish_log_task(log_task, self.config.teardown_grace).await;
                    return mark_cancelled(inv);
                }
                () = tokio::time::sleep_until(deadline) => {
                    let _ = write_frame_limited_async(
                        &mut ctrl,
                        &HostControlMsg::Cancel { grace_ms: cancel_grace_ms },
                        MAX_CONTROL_FRAME_LEN,
                    ).await;
                    inv.phase_timings.exec_ms = Some(elapsed_ms(exec_start));
                    finish_log_task(log_task, self.config.teardown_grace).await;
                    return mark_timed_out(inv, req);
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
        let raw_stdout = finish_log_task(log_task, self.config.teardown_grace).await;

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
        let output_mode = req.target.callee.cli.output_mode;
        let include_output = output_mode == OutputMode::File;
        if let Err(err) = write_frame_limited_async(
            &mut ctrl,
            &HostControlMsg::Harvest {
                include_output,
                partial: false,
                deadline_ms: u64::try_from(DEFAULT_HARVEST_DEADLINE.as_millis())
                    .unwrap_or(u64::MAX),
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

        let harvest_opts = HarvestOptions {
            flow_run_id: &req.flow_run_id,
            invocation_id: &req.invocation_id,
            directive: HarvestDirective::Full {
                include_output,
                deadline: DEFAULT_HARVEST_DEADLINE,
            },
            output_schema: include_output.then_some(&req.target.callee.output_schema),
            limits: HarvestLimits::default(),
        };
        let harvested = match wait_for_guest(
            &req.cancel,
            tokio::time::Instant::now() + GUEST_REPLY_TIMEOUT,
            handle.accept_port(PORT_TRANSFER),
        )
        .await
        {
            GuestWait::Done(Ok(mut stream)) => {
                host_harvest_stream(&mut stream, self.objects.as_ref(), &harvest_opts).await
            }
            GuestWait::Done(Err(err)) => {
                return mark_failed(
                    inv,
                    FailureClass::Infra,
                    FailureCode::VmmCrashed,
                    "callee_infra_failed",
                    format!("Port 5005 harvest accept failed: {err}"),
                    true,
                    true,
                );
            }
            GuestWait::TimedOut => {
                return mark_guest_timeout(
                    inv,
                    req,
                    "Port 5005 harvest",
                    GuestPhase::Harvest,
                    deadline,
                );
            }
            GuestWait::Cancelled => return mark_cancelled(inv),
        };
        let _ = tokio::time::timeout(
            GUEST_REPLY_TIMEOUT,
            read_frame_limited_async::<_, GuestControlMsg>(&mut ctrl, MAX_CONTROL_FRAME_LEN),
        )
        .await;
        let _ =
            write_frame_limited_async(&mut ctrl, &HostControlMsg::Shutdown, MAX_CONTROL_FRAME_LEN)
                .await;

        let harvest = match harvested {
            Ok(result) => result,
            Err(err) if err.is_invalid_output() => {
                return mark_failed(
                    inv,
                    FailureClass::Agent,
                    FailureCode::InvalidOutput,
                    "callee_invalid_output",
                    format!("callee /run/output.json was rejected: {err}"),
                    false,
                    false,
                );
            }
            Err(err) => {
                return mark_failed(
                    inv,
                    FailureClass::Resource,
                    FailureCode::ArtifactQuotaExceeded,
                    "callee_harvest_failed",
                    format!("callee harvest failed: {err}"),
                    false,
                    false,
                );
            }
        };

        // Extract, scrub, and validate output JSON
        let mut output_json = match output_mode {
            OutputMode::File => {
                let Some(value) = harvest.output_json else {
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
                value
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

        // The harvest already stored a file-mode output.json; stdout_json output is stored here.
        if output_mode == OutputMode::StdoutJson
            && let Err(message) = self.store_stdout_output(req, &output_json).await
        {
            return mark_failed(
                inv,
                FailureClass::Infra,
                FailureCode::InternalError,
                "callee_infra_failed",
                message,
                true,
                true,
            );
        }

        let descriptors = match self.record_artifacts(req, harvest.artifacts).await {
            Ok(descriptors) => descriptors,
            Err(message) => {
                return mark_failed(
                    inv,
                    FailureClass::Infra,
                    FailureCode::InternalError,
                    "callee_infra_failed",
                    message,
                    true,
                    true,
                );
            }
        };

        inv.phase_timings.harvest_ms = Some(elapsed_ms(harvest_start));
        inv.status = InvocationStatus::Succeeded;
        inv.output_json = Some(output_json.clone());

        AttemptOutcome::Succeeded {
            output_json,
            artifacts: descriptors,
        }
    }

    fn spawn_log_capture(
        &self,
        req: &CalleeLaunchRequest,
        log_stream: Box<dyn AsyncStream>,
        raw_secrets_to_redact: Vec<String>,
    ) -> JoinHandle<String> {
        let Some(obs) = self.observability.clone() else {
            return tokio::spawn(collect_stdout_logs(log_stream, MAX_STDOUT_TAIL_BYTES));
        };
        let flow_run_id = req.flow_run_id.clone();
        let inv_id = req.invocation_id.clone();
        let objects = Arc::clone(&self.objects);
        let cli_profile = req.target.callee.cli.profile;
        tokio::spawn(async move {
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
        })
    }

    async fn store_stdout_output(
        &self,
        req: &CalleeLaunchRequest,
        output_json: &Value,
    ) -> Result<(), String> {
        let bytes = serde_json::to_vec(output_json)
            .map_err(|err| format!("failed serializing callee output.json: {err}"))?;
        let key = ObjectKey::parse(format!(
            "runs/{}/{}/output.json",
            req.flow_run_id, req.invocation_id
        ))
        .map_err(|err| format!("invalid callee output.json key: {err}"))?;
        self.objects
            .put(&key, Bytes::from(bytes))
            .await
            .map(|_meta| ())
            .map_err(|err| format!("failed persisting callee output.json: {err}"))
    }

    async fn record_artifacts(
        &self,
        req: &CalleeLaunchRequest,
        artifacts: Vec<HarvestedArtifact>,
    ) -> Result<Vec<ConsultArtifactDescriptor>, String> {
        let mut descriptors = Vec::with_capacity(artifacts.len());
        for artifact in artifacts {
            let name = artifact
                .rel_path
                .strip_prefix("artifacts/")
                .unwrap_or(&artifact.rel_path)
                .to_owned();
            let artifact_id = ArtifactId::new();
            let record = ArtifactRecord {
                id: artifact_id.clone(),
                flow_run_id: req.flow_run_id.clone(),
                invocation_id: req.invocation_id.clone(),
                path: artifact.rel_path,
                object_key: artifact.meta.key,
                content_type: artifact.content_type.clone(),
                size_bytes: artifact.meta.size_bytes,
                sha256: artifact.meta.sha256.clone(),
                created_at: Utc::now(),
            };
            self.state
                .record_artifact(record)
                .await
                .map_err(|err| format!("failed recording callee artifact '{name}': {err}"))?;
            descriptors.push(ConsultArtifactDescriptor {
                artifact_id: artifact_id.as_str().to_owned(),
                name,
                content_type: artifact.content_type,
                size_bytes: artifact.meta.size_bytes,
                sha256: artifact.meta.sha256,
            });
        }
        Ok(descriptors)
    }
}

#[async_trait]
impl CalleeExecutor for SandboxCalleeExecutor {
    async fn execute(&self, req: CalleeLaunchRequest) -> CalleeOutcome {
        let rendered_prompt =
            match render_prompt(&req.target.callee.prompt_template, &req.input_json) {
                Ok(rendered) => rendered,
                Err(err) => {
                    self.persist_invocation(prompt_failure_record(&req, &err))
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

        // One deadline bounds every attempt, so retries never stretch the consultation timeout.
        let deadline = tokio::time::Instant::now() + req.timeout;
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
                .run_single_attempt(&req, attempt, &rendered_prompt, deadline)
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
                    if let Some(router) = self.attached_router() {
                        let _ = router
                            .cancel_async_for_parent_attempt(
                                &req.flow_run_id,
                                &req.invocation_id,
                                attempt,
                            )
                            .await;
                    }
                    let time_left = tokio::time::Instant::now() < deadline;
                    if time_left
                        && infra_fault
                        && infra_retries_used < self.config.max_infra_retries
                    {
                        infra_retries_used += 1;
                        attempt += 1;
                        continue;
                    }
                    if time_left && !infra_fault && binding_retries_used < req.target.retries {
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

fn spawn_proxy_task(
    proxy: &CredentialProxy,
    handle: &Arc<dyn SandboxHandle>,
    port_stop: &CancellationToken,
) -> JoinHandle<()> {
    let p = proxy.clone();
    let h = Arc::clone(handle);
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
}

fn callee_caller_context(
    req: &CalleeLaunchRequest,
    attempt: u32,
    deadline: tokio::time::Instant,
    workspace_lease: Option<WorkspaceLease>,
    workspace_block_path: Option<PathBuf>,
) -> CallerContext {
    // Only callees with authorized nested targets can launch children, so avoid holding an extra
    // WorkspaceLease reference when `nested_policy` is empty.
    let (ctx_lease, ctx_block_path) = if req.nested_policy.is_empty() {
        (None, None)
    } else {
        (workspace_lease, workspace_block_path)
    };
    CallerContext {
        flow_run_id: req.flow_run_id.clone(),
        invocation_id: req.invocation_id.clone(),
        attempt,
        agent_name: req.target.callee.name.clone(),
        call_chain: req.call_chain.clone(),
        depth: req.depth,
        deadline: deadline.into_std(),
        workspace_lease: ctx_lease,
        workspace_block_path: ctx_block_path,
        policy: req.nested_policy.clone(),
        bundle: Arc::clone(&req.bundle),
        flow: Arc::clone(&req.flow),
        parent_cancel: req.cancel.clone(),
    }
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

fn prompt_failure_record(req: &CalleeLaunchRequest, err: &str) -> InvocationRecord {
    let now = Utc::now();
    InvocationRecord {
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
        error_message: Some(err.to_owned()),
        phase_timings: PhaseTimings::default(),
        diagnostic_bundle_key: None,
        llm_usage: None,
        created_at: now,
        started_at: Some(now),
        finished_at: Some(now),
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

fn mark_cancelled(inv: &mut InvocationRecord) -> AttemptOutcome {
    inv.status = InvocationStatus::Cancelled;
    inv.failure_class = Some(FailureClass::Cancelled);
    inv.failure_code = Some(FailureCode::UserCancelled);
    inv.error_message = Some("consultation cancelled".to_owned());
    AttemptOutcome::Cancelled
}

fn mark_timed_out(inv: &mut InvocationRecord, req: &CalleeLaunchRequest) -> AttemptOutcome {
    let message = format!(
        "callee '{}' exceeded timeout {:?}",
        req.target.callee.name, req.timeout
    );
    inv.status = InvocationStatus::TimedOut;
    inv.failure_class = Some(FailureClass::Resource);
    inv.failure_code = Some(FailureCode::ExecutionTimeout);
    inv.error_message = Some(message.clone());
    AttemptOutcome::Failed {
        code: "callee_timed_out".to_owned(),
        message,
        retryable: true,
        infra_fault: false,
        failure_class: FailureClass::Resource,
        failure_code: FailureCode::ExecutionTimeout,
    }
}

/// Lifecycle phase a guest stopped answering in, which decides how the timeout is reported.
#[derive(Debug, Clone, Copy)]
enum GuestPhase {
    /// Boot, prepare, stage and exec start, all bounded by the consultation deadline.
    Boot,
    /// Harvest after a clean exit, bounded only by its own reply timeout.
    Harvest,
}

fn mark_guest_timeout(
    inv: &mut InvocationRecord,
    req: &CalleeLaunchRequest,
    step: &str,
    phase: GuestPhase,
    deadline: tokio::time::Instant,
) -> AttemptOutcome {
    let message = format!("callee sandbox timed out waiting for {step}");
    match phase {
        GuestPhase::Boot if tokio::time::Instant::now() >= deadline => mark_timed_out(inv, req),
        GuestPhase::Boot => mark_failed(
            inv,
            FailureClass::Infra,
            FailureCode::BootTimeout,
            "callee_boot_timeout",
            message,
            true,
            true,
        ),
        GuestPhase::Harvest => mark_failed(
            inv,
            FailureClass::Infra,
            FailureCode::VmmCrashed,
            "callee_infra_failed",
            message,
            true,
            true,
        ),
    }
}

/// Result of waiting on a guest step that can also be cancelled or time out.
enum GuestWait<T> {
    Done(T),
    TimedOut,
    Cancelled,
}

async fn wait_for_guest<T>(
    cancel: &CancellationToken,
    until: tokio::time::Instant,
    step: impl Future<Output = T>,
) -> GuestWait<T> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => GuestWait::Cancelled,
        () = tokio::time::sleep_until(until) => GuestWait::TimedOut,
        value = step => GuestWait::Done(value),
    }
}

/// Deadline for one guest reply before exec, never past the consultation `deadline`.
fn setup_reply_until(deadline: tokio::time::Instant) -> tokio::time::Instant {
    (tokio::time::Instant::now() + GUEST_REPLY_TIMEOUT).min(deadline)
}

/// Waits up to `grace` for the log task's captured stdout, aborting a task that is still running.
async fn finish_log_task(task: Option<JoinHandle<String>>, grace: Duration) -> String {
    let Some(mut task) = task else {
        return String::new();
    };
    match tokio::time::timeout(grace, &mut task).await {
        Ok(joined) => joined.unwrap_or_default(),
        Err(_elapsed) => {
            task.abort();
            String::new()
        }
    }
}

fn build_staged_files(
    req: &CalleeLaunchRequest,
    rendered_prompt: &str,
    callee_policy: &EffectiveConsultationPolicy,
) -> Vec<(String, Vec<u8>)> {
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

    if let Some(mcp_cfg) = build_mcp_runtime_config(req.target.callee.cli.profile, callee_policy) {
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

        for chunk in bytes.chunks(SAFE_CBOR_CHUNK_LEN) {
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

/// Collects the newest `max_bytes` of stdout from a Port `5004` log stream until it closes.
async fn collect_stdout_logs<R: AsyncRead + Unpin>(mut stream: R, max_bytes: usize) -> String {
    let mut stdout = Vec::new();
    while let Ok(frame) =
        read_frame_limited_async::<_, LogFrame>(&mut stream, MAX_LOG_FRAME_LEN).await
    {
        if frame.stream == LogStreamKind::Stdout {
            stdout.extend_from_slice(&frame.data);
            // Trim in batches so a long stream is not shifted on every frame.
            if stdout.len() > max_bytes.saturating_mul(2) {
                stdout.drain(..stdout.len() - max_bytes);
            }
        }
    }
    let excess = stdout.len().saturating_sub(max_bytes);
    stdout.drain(..excess);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stdout_collection_keeps_only_the_newest_bytes() {
        let (mut guest, host) = tokio::io::duplex(64 * 1024);
        let writer = tokio::spawn(async move {
            for (seq, letter) in (b'a'..=b'j').enumerate() {
                let frame = LogFrame {
                    stream: LogStreamKind::Stdout,
                    seq: seq as u64,
                    ts_ms: 0,
                    data: vec![letter; 100],
                };
                write_frame_limited_async(&mut guest, &frame, MAX_LOG_FRAME_LEN)
                    .await
                    .unwrap();
            }
        });

        let stdout = collect_stdout_logs(host, 250).await;
        writer.await.unwrap();

        let expected = format!("{}{}{}", "h".repeat(50), "i".repeat(100), "j".repeat(100));
        assert_eq!(stdout, expected);
    }
}
