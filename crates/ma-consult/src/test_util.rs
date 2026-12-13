//! Shared fixtures for `ma-consult` tests: temporary stores, seeded Flow Runs, manifests, and
//! Port `5003` request helpers.
//!
//! Compiled only for this crate's unit tests or with the `test-util` feature. It is test support,
//! never meant for production builds: its helpers panic on any setup failure.

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ma_core::domain::{
    FlowRunRecord, FlowRunStatus, InvocationRecord, InvocationStatus, PhaseTimings,
};
use ma_core::ids::{BundleDigest, FlowRunId, InvocationId};
use ma_core::manifest::{
    AgentConsultDecl, AgentManifest, CliConfig, CliProfile, ConsultationLimits, EgressPolicy,
    FlowConsultationBinding, FlowManifest, FlowStep, InheritWorkspace, MANIFEST_SCHEMA_VERSION,
    ManifestBundle, OutputMode, ResourceLimits, StepKind,
};
use ma_core::traits::{ObjectStore, SandboxBackend, StateStore};
use ma_proto::{
    ConsultRequest, ConsultResponse, MAX_CONSULT_FRAME_LEN, read_frame_limited_async,
    write_frame_limited_async,
};
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use serde_json::json;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

use crate::executor::{CalleeExecutor, SandboxCalleeExecutor, SandboxCalleeExecutorConfig};
use crate::policy::EffectiveConsultationPolicy;
use crate::router::{CallerContext, ConsultationRouter};

/// Name of the Flow every fixture in this module builds and seeds.
pub const FLOW_NAME: &str = "pr-review";

/// Name of the parent (caller) agent running the Flow's single `review` step.
pub const PARENT_AGENT: &str = "code-reviewer";

/// In-memory duplex buffer used by [`rpc`] and [`exchange`]; large enough for any single frame.
const RPC_DUPLEX_BYTES: usize = 64 * 1024;

/// SQLite state store and local object store rooted in a temporary directory.
pub struct TestStores {
    /// Temporary root; dropping it deletes every file the stores wrote.
    pub dir: TempDir,
    /// SQLite state store at `<dir>/state/runtime.db`.
    pub state: Arc<dyn StateStore>,
    /// Local object store at `<dir>/objects`.
    pub objects: Arc<dyn ObjectStore>,
}

impl Debug for TestStores {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestStores")
            .field("dir", &self.dir.path())
            .finish_non_exhaustive()
    }
}

impl TestStores {
    /// Builds a [`ConsultationRouter`] launching callees on `backend` with the default executor
    /// config, staging Sandboxes under `<dir>/sandboxes`.
    #[must_use]
    pub fn router(&self, backend: Arc<dyn SandboxBackend>) -> ConsultationRouter {
        let config = SandboxCalleeExecutorConfig::new(self.dir.path().join("sandboxes"));
        self.router_with(backend, config)
    }

    /// Builds a [`ConsultationRouter`] launching callees on `backend` with `config`.
    #[must_use]
    pub fn router_with(
        &self,
        backend: Arc<dyn SandboxBackend>,
        config: SandboxCalleeExecutorConfig,
    ) -> ConsultationRouter {
        let executor = Arc::new(SandboxCalleeExecutor::new(
            backend,
            Arc::clone(&self.state),
            Arc::clone(&self.objects),
            config,
        ));
        let router = ConsultationRouter::new(
            Arc::clone(&self.state),
            Arc::clone(&self.objects),
            Arc::clone(&executor) as Arc<dyn CalleeExecutor>,
        );
        executor.attach_router(&router);
        router
    }
}

/// Opens a fresh [`TestStores`] in a new temporary directory.
///
/// # Panics
///
/// Panics if the temporary directory or either store cannot be created.
#[must_use]
pub fn temp_stores() -> TestStores {
    let dir = tempfile::tempdir().expect("create temporary store directory");
    let state: Arc<dyn StateStore> = Arc::new(
        SqliteStateStore::open(dir.path().join("state/runtime.db")).expect("open SQLite store"),
    );
    let objects: Arc<dyn ObjectStore> = Arc::new(
        LocalFsObjectStore::new(dir.path().join("objects")).expect("open local object store"),
    );
    TestStores {
        dir,
        state,
        objects,
    }
}

/// Inserts a `running` [`FLOW_NAME`] Flow Run and returns its id.
///
/// # Panics
///
/// Panics if the state store rejects the insert.
pub async fn seed_flow_run(state: &dyn StateStore) -> FlowRunId {
    let run_id = FlowRunId::new();
    let now = chrono::Utc::now();
    state
        .insert_flow_run(FlowRunRecord {
            id: run_id.clone(),
            flow_name: FLOW_NAME.to_owned(),
            bundle_digest: BundleDigest::from_hex("a".repeat(64)).expect("valid hex digest"),
            trigger_event_id: None,
            status: FlowRunStatus::Running,
            concurrency_key: None,
            input_json: json!({}),
            output_json: None,
            failure_class: None,
            failure_code: None,
            error_message: None,
            trace_id: "0123456789abcdef0123456789abcdef".to_owned(),
            created_at: now,
            started_at: Some(now),
            finished_at: None,
        })
        .await
        .expect("insert seeded Flow Run");
    run_id
}

/// Seeds a `running` Flow Run plus its running [`PARENT_AGENT`] `review` Invocation (attempt 1).
///
/// Returns the Flow Run id and the parent Invocation id.
///
/// # Panics
///
/// Panics if the state store rejects either record.
pub async fn seed_parent_invocation(state: &dyn StateStore) -> (FlowRunId, InvocationId) {
    let run_id = seed_flow_run(state).await;
    let parent_id = InvocationId::new();
    let now = chrono::Utc::now();
    state
        .upsert_invocation(InvocationRecord {
            id: parent_id.clone(),
            flow_run_id: run_id.clone(),
            parent_invocation_id: None,
            step_id: "review".to_owned(),
            agent_name: PARENT_AGENT.to_owned(),
            agent_version: "1.0.0".to_owned(),
            sandbox_id: None,
            attempt: 1,
            status: InvocationStatus::Running,
            input_json: json!({}),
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
        })
        .await
        .expect("insert seeded parent Invocation");
    (run_id, parent_id)
}

/// Base `1.0.0` Claude agent manifest named `name`: 1 vCPU, 512 MiB, 120 s timeout, file output,
/// no consultations, and open object schemas. Override fields with struct update syntax.
#[must_use]
pub fn agent(name: &str) -> AgentManifest {
    AgentManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_owned(),
        name: name.to_owned(),
        version: "1.0.0".to_owned(),
        description: format!("{name} test agent"),
        image: format!("ghcr.io/acme/claude@sha256:{}", "3".repeat(64)),
        resources: ResourceLimits {
            vcpus: 1,
            memory_mib: 512,
            scratch_disk_mib: 512,
        },
        timeout: Duration::from_secs(120),
        cli: CliConfig {
            profile: CliProfile::Claude,
            output_mode: OutputMode::File,
            command: None,
            args: Vec::new(),
            workdir: None,
        },
        secrets: BTreeMap::new(),
        env: BTreeMap::new(),
        egress: EgressPolicy::default(),
        consults: Vec::new(),
        input_schema: json!({ "type": "object" }),
        output_schema: json!({ "type": "object" }),
        prompt_template: "Run".to_owned(),
    }
}

/// [`PARENT_AGENT`] manifest (2 vCPU, 1 GiB, 600 s) declaring `sheriff@^1.0` in `consult_modes`.
#[must_use]
pub fn reviewer_agent(consult_modes: &[&str]) -> AgentManifest {
    AgentManifest {
        description: "PR reviewer".to_owned(),
        resources: ResourceLimits {
            vcpus: 2,
            memory_mib: 1024,
            scratch_disk_mib: 1024,
        },
        timeout: Duration::from_secs(600),
        consults: vec![AgentConsultDecl {
            agent: "sheriff@^1.0".to_owned(),
            modes: owned(consult_modes),
        }],
        prompt_template: "Review".to_owned(),
        ..agent(PARENT_AGENT)
    }
}

/// Flow consultation binding to `agent_ref` in `binding_modes`: no workspace inheritance, 60 s
/// timeout, no retries, secrets, or egress.
#[must_use]
pub fn binding(agent_ref: &str, binding_modes: &[&str]) -> FlowConsultationBinding {
    FlowConsultationBinding {
        agent: agent_ref.to_owned(),
        modes: owned(binding_modes),
        inherit_workspace: InheritWorkspace::None,
        timeout: Some(Duration::from_secs(60)),
        retries: 0,
        secrets: BTreeMap::new(),
        egress: None,
    }
}

/// Consultation limits used by every fixture Flow: depth 2, 10 per invocation, 4 concurrent,
/// 25 per Flow Run.
#[must_use]
pub fn default_limits() -> ConsultationLimits {
    ConsultationLimits {
        max_depth: 2,
        max_per_invocation: 10,
        max_concurrent_per_invocation: 4,
        max_per_flow_run: 25,
    }
}

/// [`FLOW_NAME`] Flow with one `review` Invocation step running `code-reviewer@^1.0`, allowed to
/// consult `allow_consult` through `consultations`, under [`default_limits`].
#[must_use]
pub fn pr_review_flow(
    consultations: BTreeMap<String, FlowConsultationBinding>,
    allow_consult: &[&str],
) -> FlowManifest {
    FlowManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_owned(),
        name: FLOW_NAME.to_owned(),
        triggers: Vec::new(),
        concurrency: None,
        fail_fast: true,
        consultation_limits: Some(default_limits()),
        consultations,
        steps: vec![FlowStep {
            id: "review".to_owned(),
            kind: StepKind::Invocation,
            depends_on: Vec::new(),
            when: None,
            agent: Some(format!("{PARENT_AGENT}@^1.0")),
            retries: None,
            allow_consult: owned(allow_consult),
            secrets: BTreeMap::new(),
            workspace: None,
            inputs: BTreeMap::new(),
            connector: None,
            capability: None,
            credential_by_connector: BTreeMap::new(),
            credential: None,
            approval: None,
            target: BTreeMap::new(),
            params: BTreeMap::new(),
        }],
    }
}

/// Bundle, Flow, and resolved consultation policy for the Flow's first step.
#[derive(Debug, Clone)]
pub struct ResolvedFlow {
    /// Bundle holding the agents and the single Flow.
    pub bundle: Arc<ManifestBundle>,
    /// The Flow under test.
    pub flow: Arc<FlowManifest>,
    /// Effective consultation policy of the Flow's first step.
    pub policy: EffectiveConsultationPolicy,
}

impl ResolvedFlow {
    /// Bundles `agents` with `flow` and resolves the consultation policy of its first step.
    ///
    /// # Panics
    ///
    /// Panics if the policy cannot be resolved for the first step.
    #[must_use]
    pub fn new(agents: Vec<AgentManifest>, flow: FlowManifest) -> Self {
        let flow = Arc::new(flow);
        let bundle = Arc::new(ManifestBundle {
            triggers: Vec::new(),
            agents,
            flows: vec![(*flow).clone()],
        });
        let policy = EffectiveConsultationPolicy::resolve_for_step(&bundle, &flow, &flow.steps[0])
            .expect("resolve consultation policy for the first step");
        Self {
            bundle,
            flow,
            policy,
        }
    }

    /// Top-level [`PARENT_AGENT`] caller (attempt 1, depth 0) of Invocation `invocation_id` in
    /// `flow_run_id`, with a 60 s deadline and no workspace.
    #[must_use]
    pub fn caller(&self, flow_run_id: FlowRunId, invocation_id: InvocationId) -> CallerContext {
        CallerContext {
            flow_run_id,
            invocation_id,
            attempt: 1,
            agent_name: PARENT_AGENT.to_owned(),
            call_chain: vec![PARENT_AGENT.to_owned()],
            depth: 0,
            deadline: Instant::now() + Duration::from_secs(60),
            workspace_lease: None,
            workspace_block_path: None,
            policy: self.policy.clone(),
            bundle: Arc::clone(&self.bundle),
            flow: Arc::clone(&self.flow),
            parent_cancel: CancellationToken::new(),
        }
    }
}

/// Sends `req` on a fresh Port `5003` stream served for `caller` and returns the first reply.
///
/// # Panics
///
/// Panics if a frame cannot be exchanged or the router stream task panics.
pub async fn rpc(
    router: &ConsultationRouter,
    caller: CallerContext,
    req: &ConsultRequest,
) -> ConsultResponse {
    exchange(router, caller, std::slice::from_ref(req)).await
}

/// Sends `frames` on a fresh Port `5003` stream served for `caller`, returns the first reply,
/// and waits for the router to finish the stream.
///
/// # Panics
///
/// Panics if a frame cannot be exchanged or the router stream task panics.
pub async fn exchange(
    router: &ConsultationRouter,
    caller: CallerContext,
    frames: &[ConsultRequest],
) -> ConsultResponse {
    let (mut client, server) = tokio::io::duplex(RPC_DUPLEX_BYTES);
    let router = router.clone();
    let handle = tokio::spawn(async move { router.handle_stream(caller, Box::new(server)).await });
    for frame in frames {
        write_frame_limited_async(&mut client, frame, MAX_CONSULT_FRAME_LEN)
            .await
            .expect("write Port 5003 request frame");
    }
    let resp = read_frame_limited_async(&mut client, MAX_CONSULT_FRAME_LEN)
        .await
        .expect("read Port 5003 response frame");
    handle.await.expect("router stream task must not panic");
    resp
}

fn owned(names: &[&str]) -> Vec<String> {
    names.iter().map(|&name| name.to_owned()).collect()
}
