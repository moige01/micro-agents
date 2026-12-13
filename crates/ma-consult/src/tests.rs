//! Consultation router and callee executor scenarios run against the fake Sandbox backend.

use std::sync::Arc;
use std::time::{Duration, Instant};

use ma_core::ids::ObjectKey;
use ma_core::manifest::{AgentConsultDecl, AgentManifest, FlowConsultationBinding};
use ma_core::traits::ObjectStore;
use ma_proto::{
    ConsultRequest, ConsultResponse, MAX_CHUNK_LEN, MAX_CONSULT_FRAME_LEN,
    read_frame_limited_async, write_frame_limited_async,
};
use ma_vmm::fake::{FakeGuestScenario, FakeSandboxBackend};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::executor::SandboxCalleeExecutorConfig;
use crate::router::{CallerContext, ConsultationRouter};
use crate::test_util::{
    ResolvedFlow, TestStores, agent, binding, pr_review_flow, reviewer_agent,
    seed_parent_invocation, temp_stores,
};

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
    _stores: TestStores,
    fake: FakeSandboxBackend,
    objects: Arc<dyn ObjectStore>,
    router: ConsultationRouter,
    caller: CallerContext,
}

fn sheriff(consults_itself: bool) -> AgentManifest {
    AgentManifest {
        description: "Security specialist".to_owned(),
        consults: if consults_itself {
            vec![AgentConsultDecl {
                agent: "sheriff@^1.0".to_owned(),
                modes: vec!["sync".to_owned()],
            }]
        } else {
            Vec::new()
        },
        output_schema: json!({
            "type": "object",
            "required": ["severity"],
            "properties": { "severity": { "type": "string" } }
        }),
        prompt_template: "Audit".to_owned(),
        ..agent("sheriff")
    }
}

impl Harness {
    async fn new(options: Options) -> Self {
        let stores = temp_stores();
        let (flow_run_id, parent_id) = seed_parent_invocation(stores.state.as_ref()).await;

        let fake = FakeSandboxBackend::new(options.scenario);
        let mut config = SandboxCalleeExecutorConfig::new(stores.dir.path().join("sandboxes"));
        config.teardown_grace = Duration::from_millis(200);
        let router = stores.router_with(Arc::new(fake.clone()), config);

        let flow = pr_review_flow(
            [(
                "sheriff".to_owned(),
                FlowConsultationBinding {
                    retries: options.binding_retries,
                    ..binding("sheriff@^1.0", &["sync"])
                },
            )]
            .into(),
            &["sheriff"],
        );
        let resolved = ResolvedFlow::new(
            vec![
                reviewer_agent(&["sync"]),
                sheriff(options.sheriff_consults_itself),
            ],
            flow,
        );
        let caller = resolved.caller(flow_run_id, parent_id);

        Self {
            objects: Arc::clone(&stores.objects),
            _stores: stores,
            fake,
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
async fn callees_with_nested_policy_receive_mcp_config_and_cli_wiring() {
    let harness =
        Harness::new(Options {
            sheriff_consults_itself: true,
            ..Options::new(FakeGuestScenario {
                dynamic_handler: Some(Arc::new(|exec| {
                    assert!(exec.staged_files.contains_key("runtime/mcp-config.json"));
                    assert!(exec.args.iter().any(|a| a == "--mcp-config"));
                    assert!(exec.env.iter().any(|(k, v)| k == "MICRO_AGENTS_MCP_CONFIG"
                        && v == "/run/runtime/mcp-config.json"));
                    FakeGuestScenario {
                        output_json: Some(valid_output()),
                        ..FakeGuestScenario::default()
                    }
                })),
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
    assert!(
        staged.contains_key("runtime/mcp-config.json"),
        "depth-1 callee with authorized nested targets must receive /run/runtime/mcp-config.json"
    );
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

#[tokio::test]
async fn router_and_executor_drop_without_arc_cycle_leak() {
    use crate::executor::{CalleeExecutor, SandboxCalleeExecutor};

    let stores = temp_stores();
    let (flow_run_id, parent_id) = seed_parent_invocation(stores.state.as_ref()).await;
    let fake = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(valid_output()),
        ..FakeGuestScenario::default()
    }));
    let config = SandboxCalleeExecutorConfig::new(stores.dir.path().join("sandboxes"));
    let executor = Arc::new(SandboxCalleeExecutor::new(
        fake,
        Arc::clone(&stores.state),
        Arc::clone(&stores.objects),
        config,
    ));
    let exec_weak = Arc::downgrade(&executor);

    let router = ConsultationRouter::new(
        Arc::clone(&stores.state),
        Arc::clone(&stores.objects),
        Arc::clone(&executor) as Arc<dyn CalleeExecutor>,
    );
    executor.attach_router(&router);
    drop(executor);
    assert_eq!(exec_weak.strong_count(), 1);

    let flow = pr_review_flow(
        [("sheriff".to_owned(), binding("sheriff@^1.0", &["sync"]))].into(),
        &["sheriff"],
    );
    let resolved = ResolvedFlow::new(vec![reviewer_agent(&["sync"]), sheriff(false)], flow);
    let caller = resolved.caller(flow_run_id, parent_id);
    let resp = crate::test_util::rpc(&router, caller, &invoke("sheriff", 0, None)).await;
    assert!(matches!(resp, ConsultResponse::SyncResult { .. }));

    drop(router);
    assert_eq!(
        exec_weak.strong_count(),
        0,
        "dropping ConsultationRouter must also drop SandboxCalleeExecutor with no Arc cycle"
    );
}
