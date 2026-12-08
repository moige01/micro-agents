use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use ma_core::domain::{FailureClass, FailureCode, FlowRunStatus, InvocationStatus};
use ma_core::manifest::{
    AgentManifest, BackoffKind, CliConfig, CliProfile, EgressPolicy, FlowManifest, FlowStep,
    ManifestBundle, OutputMode, ResourceLimits, RetryPolicy, StepKind, compute_bundle_digest,
};
use ma_core::traits::{
    ObjectStore, SandboxBackend, SandboxHandle, SandboxSpec, StateStore, VmmError,
};
use ma_flow::FlowRunner;
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::{FakeExecContext, FakeGuestScenario, FakeSandboxBackend};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::sync::Barrier;

fn make_agent(
    name: &str,
    input_schema: Value,
    output_schema: Value,
    prompt: &str,
) -> AgentManifest {
    let digest = "2".repeat(64);
    AgentManifest {
        schema_version: "v1".to_owned(),
        name: name.to_owned(),
        version: "1.0.0".to_owned(),
        description: format!("Test agent {name}"),
        image: format!("ghcr.io/acme/{name}@sha256:{digest}"),
        resources: ResourceLimits {
            vcpus: 1,
            memory_mib: 256,
            scratch_disk_mib: 256,
        },
        timeout: Duration::from_secs(60),
        cli: CliConfig {
            profile: CliProfile::Custom,
            output_mode: OutputMode::File,
            command: Some("agent".to_owned()),
            args: Vec::new(),
            workdir: None,
        },
        secrets: BTreeMap::new(),
        env: BTreeMap::new(),
        egress: EgressPolicy::default(),
        consults: Vec::new(),
        input_schema,
        output_schema,
        prompt_template: prompt.to_owned(),
    }
}

fn make_invocation_step(
    id: &str,
    agent: &str,
    depends_on: Vec<&str>,
    when: Option<&str>,
    inputs: Vec<(&str, &str)>,
) -> FlowStep {
    FlowStep {
        id: id.to_owned(),
        kind: StepKind::Invocation,
        depends_on: depends_on.into_iter().map(ToOwned::to_owned).collect(),
        when: when.map(ToOwned::to_owned),
        agent: Some(agent.to_owned()),
        retries: None,
        allow_consult: Vec::new(),
        secrets: BTreeMap::new(),
        workspace: None,
        inputs: inputs
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
        connector: None,
        capability: None,
        credential_by_connector: BTreeMap::new(),
        credential: None,
        approval: None,
        target: BTreeMap::new(),
        params: BTreeMap::new(),
    }
}

/// Wrapper [`SandboxBackend`] that synchronizes two concurrent spawns on a [`Barrier`]
/// before delegating to [`FakeSandboxBackend`], proving true concurrent sibling execution.
#[derive(Debug)]
struct BarrierBackend {
    inner: FakeSandboxBackend,
    barrier: Arc<Barrier>,
    entered: Arc<AtomicUsize>,
}

#[async_trait]
impl SandboxBackend for BarrierBackend {
    fn name(&self) -> &'static str {
        "barrier-fake"
    }

    async fn spawn(&self, spec: SandboxSpec) -> Result<Box<dyn SandboxHandle>, VmmError> {
        if spec.agent_name == "branch-a" || spec.agent_name == "branch-b" {
            self.entered.fetch_add(1, Ordering::SeqCst);
            // If siblings executed sequentially, this 2-party barrier would time out!
            tokio::time::timeout(Duration::from_secs(3), self.barrier.wait())
                .await
                .map_err(|_elapsed| {
                    VmmError::backend("sibling branches did not run concurrently")
                })?;
        }
        self.inner.spawn(spec).await
    }

    async fn reap_orphans(&self, runtime_dir: &Path) -> Result<u32, VmmError> {
        self.inner.reap_orphans(runtime_dir).await
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies multi-step depends_on chain, CEL inputs, and Port 5005 upstream artifact staging"
)]
async fn executes_depends_on_chain_with_cel_inputs_and_stages_upstream_artifacts_into_run_inputs() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());

    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario::default()));
    backend.set_agent_scenario(
        "analyzer",
        FakeGuestScenario {
            output_json: Some(br#"{"risk":"high","finding":"sql injection"}"#.to_vec()),
            artifacts: vec![(
                "artifacts/analysis-report.md".to_owned(),
                b"# Analysis\nFound SQLi in query.rs\n".to_vec(),
            )],
            exit_code: Some(0),
            ..FakeGuestScenario::default()
        },
    );
    backend.set_agent_scenario(
        "summarizer",
        FakeGuestScenario {
            dynamic_handler: Some(Arc::new(|ctx: &FakeExecContext| {
                // Verify upstream Artifact was fetched from ObjectStore and staged to /run/inputs/analyze/analysis-report.md
                let staged_report = ctx
                    .staged_files
                    .get("inputs/analyze/analysis-report.md")
                    .expect("upstream artifact must be staged into /run/inputs/<step>/<rel>");
                let report_text = std::str::from_utf8(staged_report).unwrap().to_owned();
                let input_val: Value =
                    serde_json::from_slice(ctx.staged_files.get("input.json").unwrap()).unwrap();
                let out = json!({
                    "headline": format!("{}: {}", input_val["risk"].as_str().unwrap(), input_val["finding"].as_str().unwrap()),
                    "saw_report": report_text.contains("Found SQLi"),
                });
                FakeGuestScenario {
                    output_json: Some(serde_json::to_vec(&out).unwrap()),
                    exit_code: Some(0),
                    ..FakeGuestScenario::default()
                }
            })),
            ..FakeGuestScenario::default()
        },
    );

    let bundle = ManifestBundle {
        triggers: Vec::new(),
        agents: vec![
            make_agent(
                "analyzer",
                json!({"type": "object", "required": ["target"]}),
                json!({"type": "object", "required": ["risk", "finding"]}),
                "Analyze {{ input.target }}",
            ),
            make_agent(
                "summarizer",
                json!({"type": "object", "required": ["risk", "finding"]}),
                json!({"type": "object", "required": ["headline", "saw_report"]}),
                "Summarize {{ input.finding }}",
            ),
        ],
        flows: vec![FlowManifest {
            schema_version: "v1".to_owned(),
            name: "audit-chain".to_owned(),
            triggers: Vec::new(),
            concurrency: None,
            fail_fast: true,
            consultation_limits: None,
            consultations: BTreeMap::new(),
            steps: vec![
                make_invocation_step("analyze", "analyzer@^1.0", vec![], None, vec![]),
                make_invocation_step(
                    "summarize",
                    "summarizer@^1.0",
                    vec!["analyze"],
                    None,
                    vec![
                        ("risk", "steps.analyze.output.risk"),
                        ("finding", "steps.analyze.output.finding"),
                    ],
                ),
            ],
        }],
    };
    let digest = compute_bundle_digest(&bundle).unwrap();

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::clone(&backend) as Arc<dyn SandboxBackend>,
        tmp.path().join("sandboxes"),
    );

    let result = runner
        .execute_flow(
            &bundle,
            digest,
            "audit-chain",
            json!({"target": "src/query.rs"}),
            None,
        )
        .await
        .unwrap();

    assert_eq!(result.flow_run.status, FlowRunStatus::Succeeded);
    assert_eq!(result.invocations.len(), 2);
    assert!(
        result
            .invocations
            .iter()
            .all(|i| i.status == InvocationStatus::Succeeded)
    );
    let final_out = result.flow_run.output_json.unwrap();
    assert_eq!(final_out["headline"], "high: sql injection");
    assert_eq!(final_out["saw_report"], true);
}

#[tokio::test]
async fn executes_independent_sibling_steps_concurrently() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());

    let inner = FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"ok":true}"#.to_vec()),
        exit_code: Some(0),
        ..FakeGuestScenario::default()
    });
    let entered = Arc::new(AtomicUsize::new(0));
    let backend = Arc::new(BarrierBackend {
        inner,
        barrier: Arc::new(Barrier::new(2)),
        entered: Arc::clone(&entered),
    });

    let obj_schema = json!({"type": "object"});
    let out_schema = json!({"type": "object", "required": ["ok"]});
    let bundle = ManifestBundle {
        triggers: Vec::new(),
        agents: vec![
            make_agent("branch-a", obj_schema.clone(), out_schema.clone(), "A"),
            make_agent("branch-b", obj_schema.clone(), out_schema.clone(), "B"),
            make_agent("join", obj_schema, out_schema, "Join"),
        ],
        flows: vec![FlowManifest {
            schema_version: "v1".to_owned(),
            name: "diamond".to_owned(),
            triggers: Vec::new(),
            concurrency: None,
            fail_fast: true,
            consultation_limits: None,
            consultations: BTreeMap::new(),
            steps: vec![
                make_invocation_step("a", "branch-a@^1.0", vec![], None, vec![]),
                make_invocation_step("b", "branch-b@^1.0", vec![], None, vec![]),
                make_invocation_step(
                    "c",
                    "join@^1.0",
                    vec!["a", "b"],
                    None,
                    vec![("a_ok", "steps.a.output.ok"), ("b_ok", "steps.b.output.ok")],
                ),
            ],
        }],
    };
    let digest = compute_bundle_digest(&bundle).unwrap();

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        backend,
        tmp.path().join("sandboxes"),
    );

    let result = runner
        .execute_flow(&bundle, digest, "diamond", json!({}), None)
        .await
        .unwrap();

    assert_eq!(result.flow_run.status, FlowRunStatus::Succeeded);
    assert_eq!(entered.load(Ordering::SeqCst), 2);
    assert_eq!(result.invocations.len(), 3);
}

#[tokio::test]
async fn evaluates_cel_when_guards_and_skips_false_branches_and_dependents() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());

    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario::default()));
    backend.set_agent_scenario(
        "classifier",
        FakeGuestScenario {
            output_json: Some(br#"{"route":"fast"}"#.to_vec()),
            exit_code: Some(0),
            ..FakeGuestScenario::default()
        },
    );
    backend.set_agent_scenario(
        "fast-path",
        FakeGuestScenario {
            output_json: Some(br#"{"handled":"fast"}"#.to_vec()),
            exit_code: Some(0),
            ..FakeGuestScenario::default()
        },
    );
    backend.set_agent_scenario(
        "slow-path",
        FakeGuestScenario {
            output_json: Some(br#"{"handled":"slow"}"#.to_vec()),
            exit_code: Some(0),
            ..FakeGuestScenario::default()
        },
    );

    let obj = json!({"type": "object"});
    let bundle = ManifestBundle {
        triggers: Vec::new(),
        agents: vec![
            make_agent("classifier", obj.clone(), obj.clone(), "classify"),
            make_agent("fast-path", obj.clone(), obj.clone(), "fast"),
            make_agent("slow-path", obj.clone(), obj, "slow"),
        ],
        flows: vec![FlowManifest {
            schema_version: "v1".to_owned(),
            name: "routed".to_owned(),
            triggers: Vec::new(),
            concurrency: None,
            fail_fast: true,
            consultation_limits: None,
            consultations: BTreeMap::new(),
            steps: vec![
                make_invocation_step("classify", "classifier@^1.0", vec![], None, vec![]),
                make_invocation_step(
                    "fast",
                    "fast-path@^1.0",
                    vec!["classify"],
                    Some(r#"steps.classify.output.route == "fast""#),
                    vec![],
                ),
                make_invocation_step(
                    "slow",
                    "slow-path@^1.0",
                    vec!["classify"],
                    Some(r#"steps.classify.output.route == "slow""#),
                    vec![],
                ),
                make_invocation_step("after-slow", "slow-path@^1.0", vec!["slow"], None, vec![]),
            ],
        }],
    };
    let digest = compute_bundle_digest(&bundle).unwrap();

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        backend,
        tmp.path().join("sandboxes"),
    );

    let result = runner
        .execute_flow(&bundle, digest, "routed", json!({}), None)
        .await
        .unwrap();

    assert_eq!(result.flow_run.status, FlowRunStatus::Succeeded);
    let step_ids: Vec<&str> = result
        .invocations
        .iter()
        .map(|i| i.step_id.as_str())
        .collect();
    assert_eq!(step_ids, vec!["classify", "fast"]);
    assert_eq!(result.flow_run.output_json.unwrap()["handled"], "fast");
}

#[tokio::test]
async fn retries_failed_step_with_exponential_backoff_and_records_all_attempts() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());

    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_clone = Arc::clone(&attempts);
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        dynamic_handler: Some(Arc::new(move |_ctx| {
            let n = attempts_clone.fetch_add(1, Ordering::SeqCst) + 1;
            if n < 3 {
                FakeGuestScenario {
                    exit_code: Some(1),
                    stderr_lines: vec![format!("transient failure on attempt {n}")],
                    ..FakeGuestScenario::default()
                }
            } else {
                FakeGuestScenario {
                    output_json: Some(br#"{"ok":true,"attempt":3}"#.to_vec()),
                    exit_code: Some(0),
                    ..FakeGuestScenario::default()
                }
            }
        })),
        ..FakeGuestScenario::default()
    }));

    let mut step = make_invocation_step("flaky", "flaky-agent@^1.0", vec![], None, vec![]);
    step.retries = Some(RetryPolicy {
        max: 2,
        backoff: BackoffKind::Exponential,
    });

    let obj = json!({"type": "object"});
    let bundle = ManifestBundle {
        triggers: Vec::new(),
        agents: vec![make_agent("flaky-agent", obj.clone(), obj, "Run flaky")],
        flows: vec![FlowManifest {
            schema_version: "v1".to_owned(),
            name: "retry-flow".to_owned(),
            triggers: Vec::new(),
            concurrency: None,
            fail_fast: true,
            consultation_limits: None,
            consultations: BTreeMap::new(),
            steps: vec![step],
        }],
    };
    let digest = compute_bundle_digest(&bundle).unwrap();

    // Fast deterministic backoff for tests (1ms -> 2ms).
    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        backend,
        tmp.path().join("sandboxes"),
    )
    .with_retry_backoff(Duration::from_millis(1), Duration::from_millis(10));

    let result = runner
        .execute_flow(&bundle, digest, "retry-flow", json!({}), None)
        .await
        .unwrap();

    assert_eq!(result.flow_run.status, FlowRunStatus::Succeeded);
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    assert_eq!(result.invocations.len(), 3);
    assert_eq!(result.invocations[0].attempt, 1);
    assert_eq!(result.invocations[0].status, InvocationStatus::Failed);
    assert_eq!(result.invocations[1].attempt, 2);
    assert_eq!(result.invocations[1].status, InvocationStatus::Failed);
    assert_eq!(result.invocations[2].attempt, 3);
    assert_eq!(result.invocations[2].status, InvocationStatus::Succeeded);
    assert_eq!(result.flow_run.output_json.unwrap()["attempt"], 3);
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies fail_fast=true sibling cancellation and fail_fast=false sibling completion using a controlled 5-port CBOR SandboxBackend"
)]
async fn fail_fast_cancels_sibling_branch_while_non_fail_fast_allows_sibling_completion() {
    use ma_core::domain::ListFilter;
    use ma_core::ids::SandboxId;
    use ma_core::traits::{AsyncStream, VmmExitStatus};
    use ma_proto::{
        GuestControlMsg, HostControlMsg, MAX_CONTROL_FRAME_LEN, MAX_TRANSFER_FRAME_LEN,
        PORT_CONTROL, PORT_LOGS, PORT_TRANSFER, PROTOCOL_VERSION, TransferMsg,
        read_frame_limited_async, write_frame_limited_async,
    };
    use std::sync::atomic::AtomicBool;
    use tokio::sync::{mpsc, watch};

    /// Waits until `latch` is open; a latch never loses a signal sent before the wait starts.
    async fn wait_open(latch: &watch::Sender<bool>) {
        let mut rx = latch.subscribe();
        let _ = rx.wait_for(|open| *open).await;
    }

    #[derive(Debug, Clone)]
    struct FailFastBackend {
        started: Arc<watch::Sender<bool>>,
        release: Arc<watch::Sender<bool>>,
        cancelled: Arc<AtomicBool>,
        completed: Arc<AtomicBool>,
    }

    struct Handle {
        id: SandboxId,
        ports: BTreeMap<u32, tokio::sync::Mutex<mpsc::UnboundedReceiver<Box<dyn AsyncStream>>>>,
        task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    }
    impl std::fmt::Debug for Handle {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Handle")
                .field("id", &self.id)
                .finish_non_exhaustive()
        }
    }
    #[async_trait]
    impl SandboxHandle for Handle {
        fn id(&self) -> &SandboxId {
            &self.id
        }
        fn pid(&self) -> Option<u32> {
            None
        }
        async fn accept_port(&self, port: u32) -> Result<Box<dyn AsyncStream>, VmmError> {
            self.ports
                .get(&port)
                .ok_or_else(|| VmmError::invalid_input("port"))?
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| VmmError::backend("closed"))
        }
        async fn stop(&self, grace: Duration) -> Result<VmmExitStatus, VmmError> {
            if let Some(t) = self.task.lock().await.take() {
                let _ = tokio::time::timeout(grace, t).await;
            }
            Ok(VmmExitStatus {
                exit_code: Some(0),
                signal: None,
                oom_killed: false,
            })
        }
        async fn destroy(&self) -> Result<(), VmmError> {
            if let Some(t) = self.task.lock().await.take() {
                t.abort();
            }
            Ok(())
        }
    }

    #[async_trait]
    impl SandboxBackend for FailFastBackend {
        fn name(&self) -> &'static str {
            "failfast-fake"
        }
        #[expect(
            clippy::too_many_lines,
            reason = "test sandbox implementing 5-port CBOR handshake for fail_fast verification"
        )]
        async fn spawn(&self, spec: SandboxSpec) -> Result<Box<dyn SandboxHandle>, VmmError> {
            let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel::<Box<dyn AsyncStream>>();
            let (logs_tx, logs_rx) = mpsc::unbounded_channel::<Box<dyn AsyncStream>>();
            let (xfer_tx, xfer_rx) = mpsc::unbounded_channel::<Box<dyn AsyncStream>>();
            let mut ports = BTreeMap::new();
            ports.insert(PORT_CONTROL, tokio::sync::Mutex::new(ctrl_rx));
            ports.insert(PORT_LOGS, tokio::sync::Mutex::new(logs_rx));
            ports.insert(PORT_TRANSFER, tokio::sync::Mutex::new(xfer_rx));

            let is_slow = spec.agent_name == "slow-sibling";
            let me = self.clone();
            let task = tokio::spawn(async move {
                let (h_ctrl, mut g_ctrl) = tokio::io::duplex(64 * 1024);
                let _ = ctrl_tx.send(Box::new(h_ctrl));
                let _ = write_frame_limited_async(
                    &mut g_ctrl,
                    &GuestControlMsg::Ready {
                        protocol_version: PROTOCOL_VERSION,
                        uptime_ms: 1,
                    },
                    MAX_CONTROL_FRAME_LEN,
                )
                .await;
                while let Ok(msg) = read_frame_limited_async::<_, HostControlMsg>(
                    &mut g_ctrl,
                    MAX_CONTROL_FRAME_LEN,
                )
                .await
                {
                    match msg {
                        HostControlMsg::Prepare { .. } => {
                            let _ = write_frame_limited_async(
                                &mut g_ctrl,
                                &GuestControlMsg::Prepared { proxy_port: None },
                                MAX_CONTROL_FRAME_LEN,
                            )
                            .await;
                        }
                        HostControlMsg::Stage { .. } => {
                            let (hx, mut gx) = tokio::io::duplex(64 * 1024);
                            let _ = xfer_tx.send(Box::new(hx));
                            while let Ok(t) = read_frame_limited_async::<_, TransferMsg>(
                                &mut gx,
                                MAX_TRANSFER_FRAME_LEN,
                            )
                            .await
                            {
                                if matches!(t, TransferMsg::TransferDone { .. }) {
                                    break;
                                }
                            }
                            let _ = write_frame_limited_async(
                                &mut g_ctrl,
                                &GuestControlMsg::Staged,
                                MAX_CONTROL_FRAME_LEN,
                            )
                            .await;
                        }
                        HostControlMsg::Exec { .. } => {
                            let (hl, gl) = tokio::io::duplex(64 * 1024);
                            let _ = logs_tx.send(Box::new(hl));
                            if is_slow {
                                me.started.send_replace(true);
                                tokio::select! {
                                    () = wait_open(&me.release) => {
                                        drop(gl);
                                        me.completed.store(true, Ordering::SeqCst);
                                        let _ = write_frame_limited_async(
                                            &mut g_ctrl,
                                            &GuestControlMsg::Exited { exit_code: Some(0), signal: None },
                                            MAX_CONTROL_FRAME_LEN,
                                        ).await;
                                    }
                                    frame = read_frame_limited_async::<_, HostControlMsg>(&mut g_ctrl, MAX_CONTROL_FRAME_LEN) => {
                                        if matches!(frame, Ok(HostControlMsg::Cancel { .. })) {
                                            me.cancelled.store(true, Ordering::SeqCst);
                                        }
                                        drop(gl);
                                        let _ = write_frame_limited_async(
                                            &mut g_ctrl,
                                            &GuestControlMsg::Exited { exit_code: None, signal: Some(15) },
                                            MAX_CONTROL_FRAME_LEN,
                                        ).await;
                                        break;
                                    }
                                }
                            } else {
                                // Wait until slow sibling has started Exec, then fail immediately.
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(3),
                                    wait_open(&me.started),
                                )
                                .await;
                                drop(gl);
                                let _ = write_frame_limited_async(
                                    &mut g_ctrl,
                                    &GuestControlMsg::Exited {
                                        exit_code: Some(1),
                                        signal: None,
                                    },
                                    MAX_CONTROL_FRAME_LEN,
                                )
                                .await;
                            }
                        }
                        HostControlMsg::Harvest { .. } => {
                            let (hx, mut gx) = tokio::io::duplex(64 * 1024);
                            let _ = xfer_tx.send(Box::new(hx));
                            let bytes = br#"{"ok":true}"#;
                            let _ = write_frame_limited_async(
                                &mut gx,
                                &TransferMsg::HarvestFileStart {
                                    path: "output.json".to_owned(),
                                    size_bytes: bytes.len() as u64,
                                },
                                MAX_TRANSFER_FRAME_LEN,
                            )
                            .await;
                            let _ = write_frame_limited_async(
                                &mut gx,
                                &TransferMsg::Chunk {
                                    data: bytes.to_vec(),
                                },
                                MAX_TRANSFER_FRAME_LEN,
                            )
                            .await;
                            let _ = write_frame_limited_async(
                                &mut gx,
                                &TransferMsg::FileEnd {
                                    sha256: hex::encode(Sha256::digest(bytes)),
                                },
                                MAX_TRANSFER_FRAME_LEN,
                            )
                            .await;
                            let _ = write_frame_limited_async(
                                &mut gx,
                                &TransferMsg::TransferDone {
                                    file_count: 1,
                                    total_bytes: bytes.len() as u64,
                                },
                                MAX_TRANSFER_FRAME_LEN,
                            )
                            .await;
                            drop(gx);
                            let _ = write_frame_limited_async(
                                &mut g_ctrl,
                                &GuestControlMsg::Harvested {
                                    partial: false,
                                    file_count: 1,
                                    total_bytes: bytes.len() as u64,
                                },
                                MAX_CONTROL_FRAME_LEN,
                            )
                            .await;
                        }
                        HostControlMsg::Cancel { .. } => {
                            me.cancelled.store(true, Ordering::SeqCst);
                            break;
                        }
                        HostControlMsg::Shutdown => break,
                    }
                }
            });
            Ok(Box::new(Handle {
                id: spec.sandbox_id,
                ports,
                task: tokio::sync::Mutex::new(Some(task)),
            }))
        }
        async fn reap_orphans(&self, _runtime_dir: &Path) -> Result<u32, VmmError> {
            Ok(0)
        }
    }

    // 1. fail_fast = true -> slow sibling receives Cancel and is marked Cancelled.
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let backend = Arc::new(FailFastBackend {
        started: Arc::new(watch::Sender::new(false)),
        release: Arc::new(watch::Sender::new(false)),
        cancelled: Arc::new(AtomicBool::new(false)),
        completed: Arc::new(AtomicBool::new(false)),
    });

    let obj = json!({"type": "object"});
    let make_ff_bundle = |fail_fast: bool| ManifestBundle {
        triggers: Vec::new(),
        agents: vec![
            make_agent("fast-fail", obj.clone(), obj.clone(), "fail"),
            make_agent("slow-sibling", obj.clone(), obj.clone(), "slow"),
        ],
        flows: vec![FlowManifest {
            schema_version: "v1".to_owned(),
            name: "ff-flow".to_owned(),
            triggers: Vec::new(),
            concurrency: None,
            fail_fast,
            consultation_limits: None,
            consultations: BTreeMap::new(),
            steps: vec![
                make_invocation_step("fast", "fast-fail@^1.0", vec![], None, vec![]),
                make_invocation_step("slow", "slow-sibling@^1.0", vec![], None, vec![]),
            ],
        }],
    };

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::clone(&backend) as Arc<dyn SandboxBackend>,
        tmp.path().join("sandboxes"),
    );

    let b_ff = make_ff_bundle(true);
    let d_ff = compute_bundle_digest(&b_ff).unwrap();
    let res_ff = tokio::time::timeout(
        Duration::from_secs(5),
        runner.execute_flow(&b_ff, d_ff, "ff-flow", json!({}), None),
    )
    .await
    .expect("fail_fast run must terminate without releasing slow sibling")
    .unwrap();

    assert_eq!(res_ff.flow_run.status, FlowRunStatus::Failed);
    assert_eq!(res_ff.flow_run.failure_class, Some(FailureClass::Agent));
    assert_eq!(res_ff.flow_run.failure_code, Some(FailureCode::NonZeroExit));
    assert!(backend.cancelled.load(Ordering::SeqCst));
    assert!(!backend.completed.load(Ordering::SeqCst));

    // 2. fail_fast = false -> slow sibling is NOT cancelled and finishes when released.
    let backend2 = Arc::new(FailFastBackend {
        started: Arc::new(watch::Sender::new(false)),
        release: Arc::new(watch::Sender::new(false)),
        cancelled: Arc::new(AtomicBool::new(false)),
        completed: Arc::new(AtomicBool::new(false)),
    });
    let runner2 = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::clone(&backend2) as Arc<dyn SandboxBackend>,
        tmp.path().join("sandboxes2"),
    );
    let b_noff = make_ff_bundle(false);
    let d_noff = compute_bundle_digest(&b_noff).unwrap();
    let release_handle = Arc::clone(&backend2.release);
    let started_handle = Arc::clone(&backend2.started);
    let state_probe = Arc::clone(&state);
    tokio::spawn(async move {
        wait_open(&started_handle).await;
        // Release the slow sibling only after the fast step is stored Failed, so the run proves
        // a sibling failure does not cancel it when fail_fast = false.
        loop {
            let running = state_probe
                .list_flow_runs(ListFilter {
                    flow_name: Some("ff-flow".to_owned()),
                    status: Some(FlowRunStatus::Running),
                    limit: 10,
                    ..ListFilter::default()
                })
                .await
                .unwrap();
            let mut fast_failed = false;
            for run in &running.items {
                let invs = state_probe.list_invocations_for_run(&run.id).await.unwrap();
                fast_failed |= invs
                    .iter()
                    .any(|i| i.step_id == "fast" && i.status == InvocationStatus::Failed);
            }
            if fast_failed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        release_handle.send_replace(true);
    });
    let res_noff = tokio::time::timeout(
        Duration::from_secs(10),
        runner2.execute_flow(&b_noff, d_noff, "ff-flow", json!({}), None),
    )
    .await
    .expect("fail_fast = false run must finish once the slow sibling is released")
    .unwrap();
    assert_eq!(res_noff.flow_run.status, FlowRunStatus::Failed);
    assert!(!backend2.cancelled.load(Ordering::SeqCst));
    assert!(backend2.completed.load(Ordering::SeqCst));
    let slow_inv = res_noff
        .invocations
        .iter()
        .find(|i| i.step_id == "slow")
        .unwrap();
    assert_eq!(slow_inv.status, InvocationStatus::Succeeded);
}

/// Backend whose `spawn` panics for one agent and delegates to [`FakeSandboxBackend`] otherwise.
#[derive(Debug)]
struct PanickingBackend {
    inner: FakeSandboxBackend,
}

#[async_trait]
impl SandboxBackend for PanickingBackend {
    fn name(&self) -> &'static str {
        "panicking-fake"
    }

    async fn spawn(&self, spec: SandboxSpec) -> Result<Box<dyn SandboxHandle>, VmmError> {
        assert!(spec.agent_name != "boom", "injected spawn panic");
        self.inner.spawn(spec).await
    }

    async fn reap_orphans(&self, runtime_dir: &Path) -> Result<u32, VmmError> {
        self.inner.reap_orphans(runtime_dir).await
    }
}

#[tokio::test]
async fn panicking_step_task_fails_the_flow_run_instead_of_leaving_it_running() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let backend = Arc::new(PanickingBackend {
        inner: FakeSandboxBackend::new(FakeGuestScenario::default()),
    });
    let obj = json!({"type": "object"});
    let bundle = ManifestBundle {
        triggers: Vec::new(),
        agents: vec![make_agent("boom", obj.clone(), obj.clone(), "boom")],
        flows: vec![FlowManifest {
            schema_version: "v1".to_owned(),
            name: "panic-flow".to_owned(),
            triggers: Vec::new(),
            concurrency: None,
            fail_fast: true,
            consultation_limits: None,
            consultations: BTreeMap::new(),
            steps: vec![make_invocation_step(
                "explode",
                "boom@^1.0",
                vec![],
                None,
                vec![],
            )],
        }],
    };
    let digest = compute_bundle_digest(&bundle).unwrap();
    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::clone(&backend) as Arc<dyn SandboxBackend>,
        tmp.path().join("sandboxes"),
    );

    let res = tokio::time::timeout(
        Duration::from_secs(10),
        runner.execute_flow(&bundle, digest, "panic-flow", json!({}), None),
    )
    .await
    .expect("flow run must finish")
    .expect("a panicking step is a failed step, not a runner error");

    assert_eq!(res.flow_run.status, FlowRunStatus::Failed);
    assert_eq!(res.flow_run.failure_class, Some(FailureClass::Infra));
    assert_eq!(res.flow_run.failure_code, Some(FailureCode::InternalError));
    let persisted = state.get_flow_run(&res.flow_run.id).await.unwrap().unwrap();
    assert_eq!(persisted.status, FlowRunStatus::Failed);
}

#[tokio::test]
async fn huge_agent_timeout_does_not_overflow_deadline_arithmetic() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"ok":true}"#.to_vec()),
        ..FakeGuestScenario::default()
    }));
    let obj = json!({"type": "object"});
    let mut agent = make_agent("forever", obj.clone(), obj.clone(), "forever");
    agent.timeout = Duration::from_secs(u64::MAX);
    let bundle = ManifestBundle {
        triggers: Vec::new(),
        agents: vec![agent],
        flows: vec![FlowManifest {
            schema_version: "v1".to_owned(),
            name: "forever-flow".to_owned(),
            triggers: Vec::new(),
            concurrency: None,
            fail_fast: true,
            consultation_limits: None,
            consultations: BTreeMap::new(),
            steps: vec![make_invocation_step(
                "only",
                "forever@^1.0",
                vec![],
                None,
                vec![],
            )],
        }],
    };
    let digest = compute_bundle_digest(&bundle).unwrap();
    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::clone(&backend) as Arc<dyn SandboxBackend>,
        tmp.path().join("sandboxes"),
    );

    let res = tokio::time::timeout(
        Duration::from_secs(10),
        runner.execute_flow(&bundle, digest, "forever-flow", json!({}), None),
    )
    .await
    .expect("flow run must finish")
    .expect("an oversized timeout must not abort the run");
    assert_eq!(res.flow_run.status, FlowRunStatus::Succeeded);
}

#[tokio::test]
async fn dropping_the_caller_future_does_not_abandon_the_flow_run() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        exec_delay: Duration::from_millis(300),
        output_json: Some(br#"{"ok":true}"#.to_vec()),
        ..FakeGuestScenario::default()
    }));
    let obj = json!({"type": "object"});
    let bundle = ManifestBundle {
        triggers: Vec::new(),
        agents: vec![make_agent("slow", obj.clone(), obj.clone(), "slow")],
        flows: vec![FlowManifest {
            schema_version: "v1".to_owned(),
            name: "detached-flow".to_owned(),
            triggers: Vec::new(),
            concurrency: None,
            fail_fast: true,
            consultation_limits: None,
            consultations: BTreeMap::new(),
            steps: vec![make_invocation_step(
                "only",
                "slow@^1.0",
                vec![],
                None,
                vec![],
            )],
        }],
    };
    let digest = compute_bundle_digest(&bundle).unwrap();
    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::clone(&backend) as Arc<dyn SandboxBackend>,
        tmp.path().join("sandboxes"),
    );

    // Simulate a client disconnect: the caller's future is dropped mid-run.
    let dropped = tokio::time::timeout(
        Duration::from_millis(100),
        runner.execute_flow(&bundle, digest, "detached-flow", json!({}), None),
    )
    .await;
    assert!(
        dropped.is_err(),
        "flow must still be running when the caller drops it"
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let status = loop {
        let page = state
            .list_flow_runs(ma_core::domain::ListFilter {
                flow_name: Some("detached-flow".to_owned()),
                status: None,
                cursor: None,
                limit: 10,
            })
            .await
            .unwrap();
        let run = page.items.first().expect("flow run was persisted");
        if run.status.is_terminal() {
            break run.status;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "flow run never reached a terminal status after the caller dropped"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(status, FlowRunStatus::Succeeded);
}
