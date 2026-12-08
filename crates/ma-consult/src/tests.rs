//! Consultation router and callee executor scenarios run against the fake Sandbox backend.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ma_core::domain::{
    FlowRunRecord, FlowRunStatus, InvocationRecord, InvocationStatus, PhaseTimings,
};
use ma_core::ids::{BundleDigest, FlowRunId, InvocationId, ObjectKey};
use ma_core::manifest::{
    AgentConsultDecl, AgentManifest, CliConfig, CliProfile, ConsultationLimits, EgressPolicy,
    FlowConsultationBinding, FlowManifest, FlowStep, InheritWorkspace, MANIFEST_SCHEMA_VERSION,
    ManifestBundle, OutputMode, ResourceLimits, StepKind,
};
use ma_core::traits::{ObjectStore, StateStore};
use ma_proto::{
    ConsultRequest, ConsultResponse, MAX_CHUNK_LEN, MAX_CONSULT_FRAME_LEN,
    read_frame_limited_async, write_frame_limited_async,
};
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::fake::{FakeGuestScenario, FakeSandboxBackend};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::executor::{SandboxCalleeExecutor, SandboxCalleeExecutorConfig};
use crate::policy::EffectiveConsultationPolicy;
use crate::router::{CallerContext, ConsultationRouter};

/// Upper bound on any single scenario round trip so a hung router fails the test instead of CI.
const SCENARIO_TIMEOUT: Duration = Duration::from_secs(20);

struct Options {
    scenario: FakeGuestScenario,
    sheriff_consults_itself: bool,
    binding_retries: u32,
}

impl Options {
    fn new(scenario: FakeGuestScenario) -> Self {
        Self {
            scenario,
            sheriff_consults_itself: false,
            binding_retries: 0,
        }
    }
}

struct Harness {
    _dir: tempfile::TempDir,
    fake: FakeSandboxBackend,
    objects: Arc<dyn ObjectStore>,
    router: ConsultationRouter,
    caller: CallerContext,
}

fn sheriff(consults_itself: bool) -> AgentManifest {
    AgentManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_owned(),
        name: "sheriff".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Security specialist".to_owned(),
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
        consults: if consults_itself {
            vec![AgentConsultDecl {
                agent: "sheriff@^1.0".to_owned(),
                modes: vec!["sync".to_owned()],
            }]
        } else {
            Vec::new()
        },
        input_schema: json!({ "type": "object" }),
        output_schema: json!({
            "type": "object",
            "required": ["severity"],
            "properties": { "severity": { "type": "string" } }
        }),
        prompt_template: "Audit".to_owned(),
    }
}

fn reviewer() -> AgentManifest {
    AgentManifest {
        name: "code-reviewer".to_owned(),
        description: "PR reviewer".to_owned(),
        consults: vec![AgentConsultDecl {
            agent: "sheriff@^1.0".to_owned(),
            modes: vec!["sync".to_owned()],
        }],
        output_schema: json!({ "type": "object" }),
        prompt_template: "Review".to_owned(),
        ..sheriff(false)
    }
}

fn flow(binding_retries: u32) -> FlowManifest {
    let mut consultations = BTreeMap::new();
    consultations.insert(
        "sheriff".to_owned(),
        FlowConsultationBinding {
            agent: "sheriff@^1.0".to_owned(),
            modes: vec!["sync".to_owned()],
            inherit_workspace: InheritWorkspace::None,
            timeout: Some(Duration::from_secs(60)),
            retries: binding_retries,
            secrets: BTreeMap::new(),
            egress: None,
        },
    );
    FlowManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_owned(),
        name: "pr-review".to_owned(),
        triggers: Vec::new(),
        concurrency: None,
        fail_fast: true,
        consultation_limits: Some(ConsultationLimits {
            max_depth: 2,
            max_per_invocation: 10,
            max_concurrent_per_invocation: 4,
            max_per_flow_run: 25,
        }),
        consultations,
        steps: vec![FlowStep {
            id: "review".to_owned(),
            kind: StepKind::Invocation,
            depends_on: Vec::new(),
            when: None,
            agent: Some("code-reviewer@^1.0".to_owned()),
            retries: None,
            allow_consult: vec!["sheriff".to_owned()],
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

async fn seed_parent(state: &dyn StateStore) -> (FlowRunId, InvocationId) {
    let run_id = FlowRunId::new();
    let parent_id = InvocationId::new();
    let now = chrono::Utc::now();
    state
        .insert_flow_run(FlowRunRecord {
            id: run_id.clone(),
            flow_name: "pr-review".to_owned(),
            bundle_digest: BundleDigest::from_hex("a".repeat(64)).unwrap(),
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
        .unwrap();
    state
        .upsert_invocation(InvocationRecord {
            id: parent_id.clone(),
            flow_run_id: run_id.clone(),
            parent_invocation_id: None,
            step_id: "review".to_owned(),
            agent_name: "code-reviewer".to_owned(),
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
        .unwrap();
    (run_id, parent_id)
}

impl Harness {
    async fn new(options: Options) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state: Arc<dyn StateStore> =
            Arc::new(SqliteStateStore::open(dir.path().join("state/runtime.db")).unwrap());
        let objects: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(dir.path().join("objects")).unwrap());
        let (flow_run_id, parent_id) = seed_parent(state.as_ref()).await;

        let fake = FakeSandboxBackend::new(options.scenario);
        let mut config = SandboxCalleeExecutorConfig::new(dir.path().join("sandboxes"));
        config.teardown_grace = Duration::from_millis(200);
        let executor = Arc::new(SandboxCalleeExecutor::new(
            Arc::new(fake.clone()),
            Arc::clone(&state),
            Arc::clone(&objects),
            config,
        ));
        let router = ConsultationRouter::new(Arc::clone(&state), Arc::clone(&objects), executor);

        let flow = Arc::new(flow(options.binding_retries));
        let bundle = Arc::new(ManifestBundle {
            triggers: Vec::new(),
            agents: vec![reviewer(), sheriff(options.sheriff_consults_itself)],
            flows: vec![(*flow).clone()],
        });
        let policy =
            EffectiveConsultationPolicy::resolve_for_step(&bundle, &flow, &flow.steps[0]).unwrap();
        let caller = CallerContext {
            flow_run_id,
            invocation_id: parent_id,
            attempt: 1,
            agent_name: "code-reviewer".to_owned(),
            call_chain: vec!["code-reviewer".to_owned()],
            depth: 0,
            deadline: Instant::now() + Duration::from_secs(60),
            workspace_lease: None,
            workspace_block_path: None,
            policy,
            bundle,
            flow,
            parent_cancel: CancellationToken::new(),
        };

        Self {
            _dir: dir,
            fake,
            objects,
            router,
            caller,
        }
    }

    /// Sends `frames` on a fresh Port `5003` stream and returns the router's first reply.
    async fn exchange(&self, frames: &[ConsultRequest]) -> ConsultResponse {
        let (mut client, server) = tokio::io::duplex(1024 * 1024);
        let router = self.router.clone();
        let caller = self.caller.clone();
        let task =
            tokio::spawn(async move { router.handle_stream(caller, Box::new(server)).await });
        for frame in frames {
            write_frame_limited_async(&mut client, frame, MAX_CONSULT_FRAME_LEN)
                .await
                .unwrap();
        }
        let resp = tokio::time::timeout(
            SCENARIO_TIMEOUT,
            read_frame_limited_async::<_, ConsultResponse>(&mut client, MAX_CONSULT_FRAME_LEN),
        )
        .await
        .expect("router must answer within the scenario timeout")
        .unwrap();
        drop(client);
        tokio::time::timeout(SCENARIO_TIMEOUT, task)
            .await
            .expect("router stream task must finish once the client hangs up")
            .unwrap();
        resp
    }
}

fn invoke(target: &str, attachment_count: u32, timeout_ms: Option<u64>) -> ConsultRequest {
    ConsultRequest::InvokeSync {
        target: target.to_owned(),
        input_json: json!({ "concern": "auth" }).to_string(),
        idempotency_key: None,
        timeout_ms,
        attachment_count,
    }
}

fn attachment(path: &str, bytes: &[u8]) -> Vec<ConsultRequest> {
    let mut frames = vec![ConsultRequest::AttachStart {
        path: path.to_owned(),
        size_bytes: bytes.len() as u64,
    }];
    frames.extend(
        bytes
            .chunks(MAX_CHUNK_LEN)
            .map(|chunk| ConsultRequest::AttachChunk {
                data: chunk.to_vec(),
            }),
    );
    frames.push(ConsultRequest::AttachEnd {
        sha256: hex::encode(Sha256::digest(bytes)),
    });
    frames
}

fn valid_output() -> Vec<u8> {
    json!({ "severity": "low" }).to_string().into_bytes()
}

fn error_code(resp: &ConsultResponse) -> &str {
    match resp {
        ConsultResponse::Error { code, .. } => code,
        other => panic!("expected an Error response, got {other:?}"),
    }
}

#[tokio::test]
async fn harvested_files_outside_output_and_artifacts_are_rejected_and_not_stored() {
    let harness = Harness::new(Options::new(FakeGuestScenario {
        output_json: Some(valid_output()),
        artifacts: vec![("runtime/evil.txt".to_owned(), b"planted".to_vec())],
        ..FakeGuestScenario::default()
    }))
    .await;

    let resp = harness.exchange(&[invoke("sheriff", 0, None)]).await;

    assert_eq!(error_code(&resp), "callee_harvest_failed");
    let ConsultResponse::Error {
        invocation_id: Some(child),
        ..
    } = resp
    else {
        panic!("harvest failures must name the child invocation");
    };
    let key = ObjectKey::parse(format!(
        "runs/{}/{child}/runtime/evil.txt",
        harness.caller.flow_run_id
    ))
    .unwrap();
    harness
        .objects
        .get(&key)
        .await
        .expect_err("a file outside the harvest roots must not be stored");
}

#[tokio::test]
async fn duplicate_harvested_paths_are_rejected() {
    let harness = Harness::new(Options::new(FakeGuestScenario {
        output_json: Some(valid_output()),
        artifacts: vec![
            ("artifacts/report.md".to_owned(), b"first".to_vec()),
            ("artifacts/report.md".to_owned(), b"second".to_vec()),
        ],
        ..FakeGuestScenario::default()
    }))
    .await;

    let resp = harness.exchange(&[invoke("sheriff", 0, None)]).await;

    assert_eq!(error_code(&resp), "callee_harvest_failed");
}

#[tokio::test]
async fn callees_get_no_consult_tooling_because_no_port_5003_listener_serves_them() {
    let harness = Harness::new(Options {
        sheriff_consults_itself: true,
        ..Options::new(FakeGuestScenario {
            output_json: Some(valid_output()),
            ..FakeGuestScenario::default()
        })
    })
    .await;

    let resp = harness.exchange(&[invoke("sheriff", 0, None)]).await;

    assert!(
        matches!(resp, ConsultResponse::SyncResult { .. }),
        "{resp:?}"
    );
    let spec = &harness.fake.recorded_specs()[0];
    let staged = harness.fake.staged_files_for(&spec.sandbox_id).unwrap();
    assert!(!staged.contains_key("runtime/mcp-config.json"));
}

#[tokio::test]
async fn staged_attachments_of_high_bytes_fit_transfer_frames() {
    let harness = Harness::new(Options::new(FakeGuestScenario {
        output_json: Some(valid_output()),
        ..FakeGuestScenario::default()
    }))
    .await;
    // Bytes >= 24 take two bytes each in a CBOR integer array, the worst case for a chunk frame.
    let payload = vec![0xFF_u8; MAX_CHUNK_LEN + 1];

    let mut frames = vec![invoke("sheriff", 1, None)];
    frames.extend(attachment("blob.bin", &payload));
    let resp = harness.exchange(&frames).await;

    assert!(
        matches!(resp, ConsultResponse::SyncResult { .. }),
        "{resp:?}"
    );
    let spec = &harness.fake.recorded_specs()[0];
    let staged = harness.fake.staged_files_for(&spec.sandbox_id).unwrap();
    assert_eq!(staged.get("inputs/blob.bin"), Some(&payload));
}

#[tokio::test]
async fn unauthorized_targets_are_refused_before_any_attachment_is_read() {
    let harness = Harness::new(Options::new(FakeGuestScenario::default())).await;

    let resp = harness.exchange(&[invoke("nobody", 3, None)]).await;

    assert_eq!(error_code(&resp), "unauthorized");
    assert_eq!(harness.fake.spawn_count(), 0);
}

#[tokio::test]
async fn attachments_with_the_same_name_are_rejected() {
    let harness = Harness::new(Options::new(FakeGuestScenario {
        output_json: Some(valid_output()),
        ..FakeGuestScenario::default()
    }))
    .await;

    let mut frames = vec![invoke("sheriff", 2, None)];
    frames.extend(attachment("notes.txt", b"one"));
    frames.extend(attachment("notes.txt", b"two"));
    let resp = harness.exchange(&frames).await;

    assert_eq!(error_code(&resp), "invalid_attachment");
    assert_eq!(harness.fake.spawn_count(), 0);
}

#[tokio::test]
async fn retries_share_the_consultation_deadline() {
    let harness = Harness::new(Options {
        binding_retries: 1,
        ..Options::new(FakeGuestScenario {
            output_json: Some(valid_output()),
            exec_delay: Duration::from_secs(30),
            ..FakeGuestScenario::default()
        })
    })
    .await;

    let started = Instant::now();
    let resp = harness.exchange(&[invoke("sheriff", 0, Some(500))]).await;

    assert_eq!(error_code(&resp), "callee_timed_out");
    assert_eq!(
        harness.fake.spawn_count(),
        1,
        "a retry must not start once the consultation deadline has passed"
    );
    assert!(started.elapsed() < Duration::from_secs(10));
}
