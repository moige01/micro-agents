#![expect(
    clippy::too_many_lines,
    reason = "end-to-end async consultation test fixtures and multi-step scenarios"
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ma_consult::executor::{SandboxCalleeExecutor, SandboxCalleeExecutorConfig};
use ma_consult::policy::EffectiveConsultationPolicy;
use ma_consult::router::{CallerContext, ConsultationRouter, DrainSummary, build_call_tree};
use ma_core::domain::{
    FlowRunRecord, FlowRunStatus, InvocationRecord, InvocationStatus, PhaseTimings,
};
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
use ma_vmm::fake::{FakeGuestScenario, FakeSandboxBackend};
use serde_json::json;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

fn async_bundle() -> (
    Arc<ManifestBundle>,
    Arc<FlowManifest>,
    EffectiveConsultationPolicy,
) {
    let reviewer = AgentManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_owned(),
        name: "code-reviewer".to_owned(),
        version: "1.0.0".to_owned(),
        description: "PR reviewer".to_owned(),
        image: format!("ghcr.io/acme/claude@sha256:{}", "4".repeat(64)),
        resources: ResourceLimits {
            vcpus: 2,
            memory_mib: 1024,
            scratch_disk_mib: 1024,
        },
        timeout: Duration::from_secs(600),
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
        consults: vec![AgentConsultDecl {
            agent: "sheriff@^1.0".to_owned(),
            modes: vec!["sync".to_owned(), "async".to_owned()],
        }],
        input_schema: json!({ "type": "object" }),
        output_schema: json!({ "type": "object" }),
        prompt_template: "Review".to_owned(),
    };
    let sheriff = AgentManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_owned(),
        name: "sheriff".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Async security auditor".to_owned(),
        image: format!("ghcr.io/acme/claude@sha256:{}", "4".repeat(64)),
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
        prompt_template: "Audit".to_owned(),
    };

    let mut consultations = BTreeMap::new();
    consultations.insert(
        "sheriff".to_owned(),
        FlowConsultationBinding {
            agent: "sheriff@^1.0".to_owned(),
            modes: vec!["sync".to_owned(), "async".to_owned()],
            inherit_workspace: InheritWorkspace::None,
            timeout: Some(Duration::from_secs(60)),
            retries: 0,
            secrets: BTreeMap::new(),
            egress: None,
        },
    );

    let flow = Arc::new(FlowManifest {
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
    });
    let bundle = Arc::new(ManifestBundle {
        triggers: Vec::new(),
        agents: vec![reviewer, sheriff],
        flows: vec![(*flow).clone()],
    });
    let policy =
        EffectiveConsultationPolicy::resolve_for_step(&bundle, &flow, &flow.steps[0]).unwrap();
    (bundle, flow, policy)
}

async fn seed_run(state: &dyn StateStore) -> (FlowRunId, InvocationId) {
    let run_id = FlowRunId::new();
    let parent_id = InvocationId::new();
    let now = chrono::Utc::now();
    state
        .insert_flow_run(FlowRunRecord {
            id: run_id.clone(),
            flow_name: "pr-review".to_owned(),
            bundle_digest: BundleDigest::from_hex("b".repeat(64)).unwrap(),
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

async fn rpc(
    router: &ConsultationRouter,
    caller: CallerContext,
    req: &ConsultRequest,
) -> ConsultResponse {
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let r = router.clone();
    let handle = tokio::spawn(async move { r.handle_stream(caller, Box::new(server)).await });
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
async fn async_consultations_drain_before_flow_run_completion_and_build_call_tree() {
    let dir = tempfile::tempdir().unwrap();
    let state: Arc<dyn StateStore> =
        Arc::new(SqliteStateStore::open(dir.path().join("state/runtime.db")).unwrap());
    let objects: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(dir.path().join("objects")).unwrap());
    let (flow_run_id, parent_id) = seed_run(state.as_ref()).await;

    let started = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let fake = FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(json!({ "ok": true }).to_string().into_bytes()),
        hold_gate: Some(Arc::clone(&gate)),
        on_exec_started: Some(Arc::clone(&started)),
        ..FakeGuestScenario::default()
    });
    let executor = Arc::new(SandboxCalleeExecutor::new(
        Arc::new(fake),
        Arc::clone(&state),
        Arc::clone(&objects),
        SandboxCalleeExecutorConfig::new(dir.path().join("sandboxes")),
    ));
    let router = ConsultationRouter::new(Arc::clone(&state), Arc::clone(&objects), executor);
    let (bundle, flow, policy) = async_bundle();

    let caller = CallerContext {
        flow_run_id: flow_run_id.clone(),
        invocation_id: parent_id.clone(),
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

    let resp = rpc(
        &router,
        caller,
        &ConsultRequest::InvokeAsync {
            target: "sheriff".to_owned(),
            input_json: json!({ "job": "bg" }).to_string(),
            idempotency_key: Some("bg-1".to_owned()),
            attachment_count: 0,
        },
    )
    .await;
    let child_id = match resp {
        ConsultResponse::AsyncAccepted { invocation_id } => invocation_id,
        other => panic!("expected AsyncAccepted, got {other:?}"),
    };

    // Wait for background async child to start, then begin draining before releasing gate.
    tokio::time::timeout(Duration::from_secs(5), started.notified())
        .await
        .expect("async child never reached Exec");
    let r_drain = router.clone();
    let run_id_clone = flow_run_id.clone();
    let drain_task =
        tokio::spawn(async move { r_drain.drain_async_for_flow_run(&run_id_clone).await });

    // Release gate so async child finishes.
    gate.notify_waiters();
    let summary = drain_task.await.unwrap();
    assert_eq!(
        summary,
        DrainSummary {
            completed: 1,
            succeeded: 1,
            failed: 0,
            cancelled: 0,
        }
    );

    // Reconstruct call tree from SQLite for inspect_flow_run.
    let rows = state.list_invocations_for_run(&flow_run_id).await.unwrap();
    let tree = build_call_tree(&rows);
    assert_eq!(tree.len(), 1);
    assert_eq!(tree[0].invocation.id, parent_id);
    assert_eq!(tree[0].call_chain, vec!["code-reviewer".to_owned()]);
    assert_eq!(tree[0].children.len(), 1);
    assert_eq!(tree[0].children[0].invocation.id.as_str(), child_id);
    assert_eq!(
        tree[0].children[0].call_chain,
        vec!["code-reviewer".to_owned(), "sheriff".to_owned()]
    );
    assert_eq!(
        tree[0].children[0].invocation.status,
        InvocationStatus::Succeeded
    );
}

#[tokio::test]
async fn async_failure_is_non_fatal_and_parent_retry_cancels_in_flight_attempt_children() {
    let dir = tempfile::tempdir().unwrap();
    let state: Arc<dyn StateStore> =
        Arc::new(SqliteStateStore::open(dir.path().join("state/runtime.db")).unwrap());
    let objects: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(dir.path().join("objects")).unwrap());
    let (flow_run_id, parent_id) = seed_run(state.as_ref()).await;

    // Part 1: Async failure never fails Flow Run drain.
    let fake_fail = FakeSandboxBackend::new(FakeGuestScenario {
        exit_code: Some(1),
        ..FakeGuestScenario::default()
    });
    let router_fail = ConsultationRouter::new(
        Arc::clone(&state),
        Arc::clone(&objects),
        Arc::new(SandboxCalleeExecutor::new(
            Arc::new(fake_fail),
            Arc::clone(&state),
            Arc::clone(&objects),
            SandboxCalleeExecutorConfig::new(dir.path().join("sandboxes")),
        )),
    );
    let (bundle, flow, policy) = async_bundle();
    let caller_fail = CallerContext {
        flow_run_id: flow_run_id.clone(),
        invocation_id: parent_id.clone(),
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
    let resp = rpc(
        &router_fail,
        caller_fail,
        &ConsultRequest::InvokeAsync {
            target: "sheriff".to_owned(),
            input_json: json!({ "case": "fail" }).to_string(),
            idempotency_key: None,
            attachment_count: 0,
        },
    )
    .await;
    assert!(matches!(resp, ConsultResponse::AsyncAccepted { .. }));
    let summary = router_fail.drain_async_for_flow_run(&flow_run_id).await;
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.completed, 1);

    // Part 2: Parent attempt 1 spawns held async child; parent fails & retries -> cancel attempt 1!
    let started1 = Arc::new(Notify::new());
    let gate1 = Arc::new(Notify::new());
    let fake_held = FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(json!({ "ok": true }).to_string().into_bytes()),
        hold_gate: Some(Arc::clone(&gate1)),
        on_exec_started: Some(Arc::clone(&started1)),
        ..FakeGuestScenario::default()
    });
    let router_retry = ConsultationRouter::new(
        Arc::clone(&state),
        Arc::clone(&objects),
        Arc::new(SandboxCalleeExecutor::new(
            Arc::new(fake_held),
            Arc::clone(&state),
            Arc::clone(&objects),
            SandboxCalleeExecutorConfig::new(dir.path().join("sandboxes")),
        )),
    );
    let caller_attempt1 = CallerContext {
        flow_run_id: flow_run_id.clone(),
        invocation_id: parent_id.clone(),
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

    let resp_a1 = rpc(
        &router_retry,
        caller_attempt1.clone(),
        &ConsultRequest::InvokeAsync {
            target: "sheriff".to_owned(),
            input_json: json!({ "attempt": 1 }).to_string(),
            idempotency_key: None,
            attachment_count: 0,
        },
    )
    .await;
    let a1_child_id = match resp_a1 {
        ConsultResponse::AsyncAccepted { invocation_id } => invocation_id,
        other => panic!("expected AsyncAccepted, got {other:?}"),
    };
    tokio::time::timeout(Duration::from_secs(5), started1.notified())
        .await
        .expect("async child never reached Exec");

    // Cancel in-flight async children of failed attempt 1 before retry.
    let cancelled = router_retry
        .cancel_async_for_parent_attempt(&flow_run_id, &parent_id, 1)
        .await;
    assert_eq!(cancelled, 1);

    let rows = state.list_invocations_for_run(&flow_run_id).await.unwrap();
    let a1_row = rows.iter().find(|r| r.id.as_str() == a1_child_id).unwrap();
    assert_eq!(a1_row.status, InvocationStatus::Cancelled);

    // Explicit Cancel RPC also cancels an in-flight async child.
    let resp_c = rpc(
        &router_retry,
        caller_attempt1.clone(),
        &ConsultRequest::InvokeAsync {
            target: "sheriff".to_owned(),
            input_json: json!({ "explicit_cancel": true }).to_string(),
            idempotency_key: None,
            attachment_count: 0,
        },
    )
    .await;
    let explicit_child_id = match resp_c {
        ConsultResponse::AsyncAccepted { invocation_id } => invocation_id,
        other => panic!("expected AsyncAccepted, got {other:?}"),
    };
    tokio::time::timeout(Duration::from_secs(5), started1.notified())
        .await
        .expect("async child never reached Exec");

    let cancel_resp = rpc(
        &router_retry,
        caller_attempt1,
        &ConsultRequest::Cancel {
            invocation_id: explicit_child_id.clone(),
        },
    )
    .await;
    assert!(matches!(
        cancel_resp,
        ConsultResponse::Cancelled { ref invocation_id } if invocation_id == &explicit_child_id
    ));
    let summary_after = router_retry.drain_async_for_flow_run(&flow_run_id).await;
    assert_eq!(summary_after.cancelled, 1);
}
