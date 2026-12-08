#![expect(
    clippy::too_many_lines,
    reason = "end-to-end consultation guardrail test scenarios"
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ma_consult::executor::{CalleeExecutor, CalleeLaunchRequest, CalleeOutcome};
use ma_consult::policy::EffectiveConsultationPolicy;
use ma_consult::router::{CallerContext, ConsultationRouter};
use ma_core::domain::{FlowRunRecord, FlowRunStatus};
use ma_core::ids::{BundleDigest, FlowRunId, InvocationId};
use ma_core::manifest::{
    AgentConsultDecl, AgentManifest, CliConfig, CliProfile, ConsultationLimits, EgressPolicy,
    FlowConsultationBinding, FlowManifest, FlowStep, InheritWorkspace, MANIFEST_SCHEMA_VERSION,
    ManifestBundle, OutputMode, ResourceLimits, StepKind,
};
use ma_core::traits::{ObjectStore, StateStore};
use ma_proto::{
    ConsultRequest, ConsultResponse, MAX_CONSULT_FRAME_LEN, read_frame_limited_async,
    write_frame_limited_async,
};
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

struct RecordingExecutor {
    calls: AtomicUsize,
    observed_timeouts: Mutex<Vec<Duration>>,
    hold_gate: Option<Arc<Notify>>,
    started: Option<Arc<Notify>>,
}

impl RecordingExecutor {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            observed_timeouts: Mutex::new(Vec::new()),
            hold_gate: None,
            started: None,
        }
    }

    fn with_gate(hold_gate: Arc<Notify>, started: Arc<Notify>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            observed_timeouts: Mutex::new(Vec::new()),
            hold_gate: Some(hold_gate),
            started: Some(started),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn last_timeout(&self) -> Option<Duration> {
        self.observed_timeouts.lock().last().copied()
    }
}

#[async_trait]
impl CalleeExecutor for RecordingExecutor {
    async fn execute(&self, req: CalleeLaunchRequest) -> CalleeOutcome {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.observed_timeouts.lock().push(req.timeout);
        // Register on the gate before announcing the start, so a release sent right after
        // `started` fires cannot be lost; `notify_one` keeps a permit for a late waiter.
        let gate_wait = self.hold_gate.as_deref().map(Notify::notified);
        tokio::pin!(gate_wait);
        if let Some(waiter) = gate_wait.as_mut().as_pin_mut() {
            waiter.enable();
        }
        if let Some(started) = &self.started {
            started.notify_one();
        }
        if let Some(gate) = gate_wait.as_pin_mut() {
            tokio::select! {
                () = gate => {}
                () = req.cancel.cancelled() => {
                    return CalleeOutcome::Cancelled {
                        invocation_id: req.invocation_id,
                    };
                }
            }
        }
        CalleeOutcome::Succeeded {
            invocation_id: req.invocation_id,
            output_json: json!({
                "echo_target": req.target.binding_name,
                "echo_input": req.input_json
            }),
            artifacts: Vec::new(),
        }
    }
}

fn make_agent(name: &str, consults: Vec<AgentConsultDecl>, input_schema: Value) -> AgentManifest {
    AgentManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_owned(),
        name: name.to_owned(),
        version: "1.0.0".to_owned(),
        description: format!("{name} specialist"),
        image: format!("ghcr.io/acme/claude@sha256:{}", "2".repeat(64)),
        resources: ResourceLimits {
            vcpus: 1,
            memory_mib: 512,
            scratch_disk_mib: 512,
        },
        timeout: Duration::from_secs(120),
        cli: CliConfig {
            profile: CliProfile::Claude,
            output_mode: OutputMode::StdoutJson,
            command: None,
            args: Vec::new(),
            workdir: None,
        },
        secrets: BTreeMap::new(),
        env: BTreeMap::new(),
        egress: EgressPolicy::default(),
        consults,
        input_schema,
        output_schema: json!({ "type": "object" }),
        prompt_template: "Run".to_owned(),
    }
}

fn make_flow(
    limits: ConsultationLimits,
    allow_consult: Vec<String>,
    sheriff_modes: Vec<String>,
) -> FlowManifest {
    let mut consultations = BTreeMap::new();
    consultations.insert(
        "sheriff".to_owned(),
        FlowConsultationBinding {
            agent: "sheriff@^1.0".to_owned(),
            modes: sheriff_modes,
            inherit_workspace: InheritWorkspace::None,
            timeout: Some(Duration::from_secs(90)),
            retries: 0,
            secrets: BTreeMap::new(),
            egress: None,
        },
    );
    consultations.insert(
        "code-reviewer".to_owned(),
        FlowConsultationBinding {
            agent: "code-reviewer@^1.0".to_owned(),
            modes: vec!["sync".to_owned()],
            inherit_workspace: InheritWorkspace::None,
            timeout: Some(Duration::from_secs(90)),
            retries: 0,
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
        consultation_limits: Some(limits),
        consultations,
        steps: vec![FlowStep {
            id: "review".to_owned(),
            kind: StepKind::Invocation,
            depends_on: Vec::new(),
            when: None,
            agent: Some("code-reviewer@^1.0".to_owned()),
            retries: None,
            allow_consult,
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

fn setup_stores() -> (tempfile::TempDir, Arc<dyn StateStore>, Arc<dyn ObjectStore>) {
    let dir = tempfile::tempdir().unwrap();
    let state: Arc<dyn StateStore> =
        Arc::new(SqliteStateStore::open(dir.path().join("state/runtime.db")).unwrap());
    let objects: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(dir.path().join("objects")).unwrap());
    (dir, state, objects)
}

async fn seed_flow_run(state: &dyn StateStore) -> FlowRunId {
    let run_id = FlowRunId::new();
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
    run_id
}

async fn rpc(
    router: &ConsultationRouter,
    caller: CallerContext,
    req: &ConsultRequest,
) -> ConsultResponse {
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let router_clone = router.clone();
    let handle = tokio::spawn(async move {
        router_clone.handle_stream(caller, Box::new(server)).await;
    });
    write_frame_limited_async(&mut client, req, MAX_CONSULT_FRAME_LEN)
        .await
        .unwrap();
    let resp: ConsultResponse = read_frame_limited_async(&mut client, MAX_CONSULT_FRAME_LEN)
        .await
        .unwrap();
    handle.await.unwrap();
    resp
}

#[tokio::test]
async fn immediately_rejects_port_5003_stream_when_zero_targets_authorized() {
    let (_dir, state, objects) = setup_stores();
    let flow_run_id = seed_flow_run(state.as_ref()).await;
    let exec = Arc::new(RecordingExecutor::new());
    let router = ConsultationRouter::new(state, objects, exec);

    let flow = Arc::new(make_flow(
        ConsultationLimits {
            max_depth: 2,
            max_per_invocation: 10,
            max_concurrent_per_invocation: 4,
            max_per_flow_run: 25,
        },
        Vec::new(),
        vec!["sync".to_owned()],
    ));
    let bundle = Arc::new(ManifestBundle {
        triggers: Vec::new(),
        agents: vec![
            make_agent("code-reviewer", Vec::new(), json!({"type": "object"})),
            make_agent("sheriff", Vec::new(), json!({"type": "object"})),
        ],
        flows: vec![(*flow).clone()],
    });

    let caller = CallerContext {
        flow_run_id,
        invocation_id: InvocationId::new(),
        attempt: 1,
        agent_name: "sheriff".to_owned(),
        call_chain: vec!["sheriff".to_owned()],
        depth: 0,
        deadline: Instant::now() + Duration::from_secs(60),
        workspace_lease: None,
        workspace_block_path: None,
        policy: EffectiveConsultationPolicy::empty(),
        bundle,
        flow,
        parent_cancel: CancellationToken::new(),
    };

    let (mut client, server) = tokio::io::duplex(4096);
    router.handle_stream(caller, Box::new(server)).await;

    // Stream must already be closed (EOF on read).
    let err = read_frame_limited_async::<_, ConsultResponse>(&mut client, MAX_CONSULT_FRAME_LEN)
        .await
        .unwrap_err();
    assert!(err.is_eof());
}

#[tokio::test]
async fn enforces_allowlist_mode_schema_cycle_depth_and_timeout_clamping() {
    let (_dir, state, objects) = setup_stores();
    let flow_run_id = seed_flow_run(state.as_ref()).await;
    let exec = Arc::new(RecordingExecutor::new());
    let router =
        ConsultationRouter::new(state, objects, Arc::clone(&exec) as Arc<dyn CalleeExecutor>);

    let reviewer = make_agent(
        "code-reviewer",
        vec![
            AgentConsultDecl {
                agent: "sheriff@^1.0".to_owned(),
                modes: vec!["sync".to_owned(), "async".to_owned()],
            },
            AgentConsultDecl {
                agent: "code-reviewer@^1.0".to_owned(),
                modes: vec!["sync".to_owned()],
            },
        ],
        json!({ "type": "object" }),
    );
    let sheriff = make_agent(
        "sheriff",
        Vec::new(),
        json!({
            "type": "object",
            "required": ["concern"],
            "additionalProperties": false,
            "properties": {
                "concern": { "type": "string", "minLength": 1 }
            }
        }),
    );
    let flow = Arc::new(make_flow(
        ConsultationLimits {
            max_depth: 2,
            max_per_invocation: 10,
            max_concurrent_per_invocation: 4,
            max_per_flow_run: 25,
        },
        vec!["sheriff".to_owned(), "code-reviewer".to_owned()],
        vec!["sync".to_owned()],
    ));
    let bundle = Arc::new(ManifestBundle {
        triggers: Vec::new(),
        agents: vec![reviewer, sheriff],
        flows: vec![(*flow).clone()],
    });
    let policy =
        EffectiveConsultationPolicy::resolve_for_step(&bundle, &flow, &flow.steps[0]).unwrap();

    let base_caller = CallerContext {
        flow_run_id,
        invocation_id: InvocationId::new(),
        attempt: 1,
        agent_name: "code-reviewer".to_owned(),
        call_chain: vec!["code-reviewer".to_owned()],
        depth: 0,
        deadline: Instant::now() + Duration::from_secs(40),
        workspace_lease: None,
        workspace_block_path: None,
        policy,
        bundle,
        flow,
        parent_cancel: CancellationToken::new(),
    };

    // 1. ListTargets returns sheriff & code-reviewer schemas.
    let resp = rpc(&router, base_caller.clone(), &ConsultRequest::ListTargets).await;
    match resp {
        ConsultResponse::Targets { targets } => {
            assert!(targets.iter().any(|t| t.name == "sheriff"));
        }
        other => panic!("expected Targets, got {other:?}"),
    }

    // 2. Unauthorized target rejected.
    let resp = rpc(
        &router,
        base_caller.clone(),
        &ConsultRequest::InvokeSync {
            target: "unknown-agent".to_owned(),
            input_json: "{}".to_owned(),
            idempotency_key: None,
            timeout_ms: None,
            attachment_count: 0,
        },
    )
    .await;
    assert!(matches!(resp, ConsultResponse::Error { ref code, .. } if code == "unauthorized"));

    // 3. Disallowed mode rejected (sheriff only allows sync in Flow).
    let resp = rpc(
        &router,
        base_caller.clone(),
        &ConsultRequest::InvokeAsync {
            target: "sheriff".to_owned(),
            input_json: r#"{"concern":"jwt"}"#.to_owned(),
            idempotency_key: None,
            attachment_count: 0,
        },
    )
    .await;
    assert!(matches!(resp, ConsultResponse::Error { ref code, .. } if code == "mode_not_allowed"));

    // 4. Invalid callee input schema rejected.
    let resp = rpc(
        &router,
        base_caller.clone(),
        &ConsultRequest::InvokeSync {
            target: "sheriff".to_owned(),
            input_json: r#"{"wrong_field":123}"#.to_owned(),
            idempotency_key: None,
            timeout_ms: None,
            attachment_count: 0,
        },
    )
    .await;
    assert!(matches!(resp, ConsultResponse::Error { ref code, .. } if code == "invalid_input"));

    // 5. Runtime self-cycle (A -> A) rejected.
    let resp = rpc(
        &router,
        base_caller.clone(),
        &ConsultRequest::InvokeSync {
            target: "code-reviewer".to_owned(),
            input_json: "{}".to_owned(),
            idempotency_key: None,
            timeout_ms: None,
            attachment_count: 0,
        },
    )
    .await;
    assert!(matches!(resp, ConsultResponse::Error { ref code, .. } if code == "cycle_detected"));

    // 6. Runtime indirect cycle (A -> B -> A) rejected.
    let mut indirect_caller = base_caller.clone();
    indirect_caller.agent_name = "helper".to_owned();
    indirect_caller.call_chain = vec!["code-reviewer".to_owned(), "helper".to_owned()];
    indirect_caller.depth = 1;
    let resp = rpc(
        &router,
        indirect_caller,
        &ConsultRequest::InvokeSync {
            target: "code-reviewer".to_owned(),
            input_json: "{}".to_owned(),
            idempotency_key: None,
            timeout_ms: None,
            attachment_count: 0,
        },
    )
    .await;
    assert!(matches!(resp, ConsultResponse::Error { ref code, .. } if code == "cycle_detected"));

    // 7. Max depth exceeded (depth == 2 >= max_depth 2).
    let mut deep_caller = base_caller.clone();
    deep_caller.depth = 2;
    let resp = rpc(
        &router,
        deep_caller,
        &ConsultRequest::InvokeSync {
            target: "sheriff".to_owned(),
            input_json: r#"{"concern":"jwt"}"#.to_owned(),
            idempotency_key: None,
            timeout_ms: None,
            attachment_count: 0,
        },
    )
    .await;
    assert!(
        matches!(resp, ConsultResponse::Error { ref code, .. } if code == "depth_limit_exceeded")
    );

    // 8. Timeout clamping: parent_remaining (~40s) < binding (90s) < callee (120s), hint=15s -> 15s!
    let resp = rpc(
        &router,
        base_caller.clone(),
        &ConsultRequest::InvokeSync {
            target: "sheriff".to_owned(),
            input_json: r#"{"concern":"jwt"}"#.to_owned(),
            idempotency_key: None,
            timeout_ms: Some(15_000),
            attachment_count: 0,
        },
    )
    .await;
    assert!(matches!(resp, ConsultResponse::SyncResult { .. }));
    assert_eq!(exec.last_timeout(), Some(Duration::from_secs(15)));

    // 9. Expired parent deadline rejected.
    let mut expired_caller = base_caller.clone();
    expired_caller.deadline = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    let resp = rpc(
        &router,
        expired_caller,
        &ConsultRequest::InvokeSync {
            target: "sheriff".to_owned(),
            input_json: r#"{"concern":"jwt"}"#.to_owned(),
            idempotency_key: None,
            timeout_ms: Some(15_000),
            attachment_count: 0,
        },
    )
    .await;
    assert!(matches!(resp, ConsultResponse::Error { ref code, .. } if code == "timeout_exceeded"));
}

#[tokio::test]
async fn enforces_invocation_concurrency_flow_budgets_and_idempotency_dedup() {
    let (_dir, state, objects) = setup_stores();
    let flow_run_id = seed_flow_run(state.as_ref()).await;
    let gate = Arc::new(Notify::new());
    let started = Arc::new(Notify::new());
    let exec = Arc::new(RecordingExecutor::with_gate(
        Arc::clone(&gate),
        Arc::clone(&started),
    ));
    let router =
        ConsultationRouter::new(state, objects, Arc::clone(&exec) as Arc<dyn CalleeExecutor>);

    let reviewer = make_agent(
        "code-reviewer",
        vec![AgentConsultDecl {
            agent: "sheriff@^1.0".to_owned(),
            modes: vec!["sync".to_owned()],
        }],
        json!({ "type": "object" }),
    );
    let sheriff = make_agent("sheriff", Vec::new(), json!({ "type": "object" }));
    let flow = Arc::new(make_flow(
        ConsultationLimits {
            max_depth: 2,
            max_per_invocation: 2,
            max_concurrent_per_invocation: 1,
            max_per_flow_run: 3,
        },
        vec!["sheriff".to_owned()],
        vec!["sync".to_owned()],
    ));
    let bundle = Arc::new(ManifestBundle {
        triggers: Vec::new(),
        agents: vec![reviewer, sheriff],
        flows: vec![(*flow).clone()],
    });
    let policy =
        EffectiveConsultationPolicy::resolve_for_step(&bundle, &flow, &flow.steps[0]).unwrap();

    let caller1 = CallerContext {
        flow_run_id: flow_run_id.clone(),
        invocation_id: InvocationId::new(),
        attempt: 1,
        agent_name: "code-reviewer".to_owned(),
        call_chain: vec!["code-reviewer".to_owned()],
        depth: 0,
        deadline: Instant::now() + Duration::from_secs(60),
        workspace_lease: None,
        workspace_block_path: None,
        policy: policy.clone(),
        bundle: Arc::clone(&bundle),
        flow: Arc::clone(&flow),
        parent_cancel: CancellationToken::new(),
    };

    // Start first call (held on gate) so concurrency == 1.
    let r1 = router.clone();
    let c1 = caller1.clone();
    let task1 = tokio::spawn(async move {
        rpc(
            &r1,
            c1,
            &ConsultRequest::InvokeSync {
                target: "sheriff".to_owned(),
                input_json: r#"{"n":1}"#.to_owned(),
                idempotency_key: Some("k1".to_owned()),
                timeout_ms: None,
                attachment_count: 0,
            },
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), started.notified())
        .await
        .expect("callee never started");

    // Second concurrent call from same parent exceeds max_concurrent_per_invocation = 1.
    let resp_conc = rpc(
        &router,
        caller1.clone(),
        &ConsultRequest::InvokeSync {
            target: "sheriff".to_owned(),
            input_json: r#"{"n":2}"#.to_owned(),
            idempotency_key: Some("k2".to_owned()),
            timeout_ms: None,
            attachment_count: 0,
        },
    )
    .await;
    assert!(matches!(
        resp_conc,
        ConsultResponse::Error {
            ref code,
            retryable: true,
            ..
        } if code == "concurrency_limit_exceeded"
    ));

    // Release gate so call 1 completes.
    gate.notify_waiters();
    let resp1 = task1.await.unwrap();
    let inv1_id = match resp1 {
        ConsultResponse::SyncResult { invocation_id, .. } => invocation_id,
        other => panic!("expected SyncResult, got {other:?}"),
    };
    assert_eq!(exec.call_count(), 1);

    // Retry with the SAME parent + idempotency_key "k1" returns cached result WITHOUT re-executing!
    let resp1_dedup = rpc(
        &router,
        caller1.clone(),
        &ConsultRequest::InvokeSync {
            target: "sheriff".to_owned(),
            input_json: r#"{"n":1}"#.to_owned(),
            idempotency_key: Some("k1".to_owned()),
            timeout_ms: None,
            attachment_count: 0,
        },
    )
    .await;
    match resp1_dedup {
        ConsultResponse::SyncResult { invocation_id, .. } => assert_eq!(invocation_id, inv1_id),
        other => panic!("expected cached SyncResult, got {other:?}"),
    }
    assert_eq!(exec.call_count(), 1);

    // Call 2 from caller1 succeeds (uses second slot of max_per_invocation=2).
    let gate2 = Arc::clone(&gate);
    let started2 = Arc::clone(&started);
    let r2 = router.clone();
    let c2 = caller1.clone();
    let task2 = tokio::spawn(async move {
        rpc(
            &r2,
            c2,
            &ConsultRequest::InvokeSync {
                target: "sheriff".to_owned(),
                input_json: r#"{"n":2}"#.to_owned(),
                idempotency_key: Some("k2".to_owned()),
                timeout_ms: None,
                attachment_count: 0,
            },
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), started2.notified())
        .await
        .expect("callee never started");
    gate2.notify_waiters();
    assert!(matches!(
        task2.await.unwrap(),
        ConsultResponse::SyncResult { .. }
    ));
    assert_eq!(exec.call_count(), 2);

    // Call 3 from caller1 exceeds max_per_invocation=2.
    let resp3 = rpc(
        &router,
        caller1.clone(),
        &ConsultRequest::InvokeSync {
            target: "sheriff".to_owned(),
            input_json: r#"{"n":3}"#.to_owned(),
            idempotency_key: None,
            timeout_ms: None,
            attachment_count: 0,
        },
    )
    .await;
    assert!(matches!(
        resp3,
        ConsultResponse::Error { ref code, .. } if code == "invocation_budget_exceeded"
    ));

    // A DIFFERENT parent invocation in the same Flow Run can reuse idempotency_key "k1"
    // (parent-scoped!) and uses slot 3 of max_per_flow_run=3.
    let caller2 = CallerContext {
        invocation_id: InvocationId::new(),
        ..caller1
    };
    let r3 = router.clone();
    let c3 = caller2.clone();
    let task3 = tokio::spawn(async move {
        rpc(
            &r3,
            c3,
            &ConsultRequest::InvokeSync {
                target: "sheriff".to_owned(),
                input_json: r#"{"n":1}"#.to_owned(),
                idempotency_key: Some("k1".to_owned()),
                timeout_ms: None,
                attachment_count: 0,
            },
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), started.notified())
        .await
        .expect("callee never started");
    gate.notify_waiters();
    let resp_other_parent = task3.await.unwrap();
    match resp_other_parent {
        ConsultResponse::SyncResult { invocation_id, .. } => assert_ne!(invocation_id, inv1_id),
        other => panic!("expected fresh SyncResult for caller2, got {other:?}"),
    }
    assert_eq!(exec.call_count(), 3);

    // 4th total call across Flow Run exceeds max_per_flow_run=3.
    let resp_flow_cap = rpc(
        &router,
        caller2,
        &ConsultRequest::InvokeSync {
            target: "sheriff".to_owned(),
            input_json: r#"{"n":4}"#.to_owned(),
            idempotency_key: None,
            timeout_ms: None,
            attachment_count: 0,
        },
    )
    .await;
    assert!(matches!(
        resp_flow_cap,
        ConsultResponse::Error { ref code, .. } if code == "flow_run_budget_exceeded"
    ));
}
