use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use ma_consult::router::{DrainSummary, build_call_tree};
use ma_consult::test_util::{
    PARENT_AGENT, ResolvedFlow, agent, binding, default_limits, pr_review_flow, reviewer_agent,
    rpc, seed_parent_invocation, temp_stores,
};
use ma_core::domain::InvocationStatus;
use ma_core::ids::FlowRunId;
use ma_core::manifest::{
    AgentConsultDecl, AgentManifest, ConsultationLimits, FlowConsultationBinding, FlowManifest,
    InheritWorkspace,
};
use ma_core::traits::{SandboxBackend, StateStore};
use ma_proto::{
    ConsultRequest, ConsultResponse, MAX_CONSULT_FRAME_LEN, WorkspaceMode,
    read_frame_limited_async, write_frame_limited_async,
};
use ma_vmm::fake::{FakeAsyncExecContext, FakeGuestScenario, FakeSandboxBackend};
use ma_workspace::block_builder::{ArchiveBlockBuilder, BlockImageBuilder};
use ma_workspace::workspace::{
    GitWorkspaceRequest, SubmodulePolicy, WorkspaceCache, WorkspaceCacheConfig, WorkspaceLease,
    WorkspacePrepRequest,
};
use parking_lot::Mutex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

const TEST_TIMEOUT: Duration = Duration::from_secs(15);

type ObservedWorkspace = (String, WorkspaceMode, Option<PathBuf>);

fn consult_agent(name: &str, consults: Vec<(&str, &[&str])>) -> AgentManifest {
    let decls = consults
        .into_iter()
        .map(|(target, modes)| AgentConsultDecl {
            agent: format!("{target}@^1.0"),
            modes: modes.iter().map(|&m| m.to_owned()).collect(),
        })
        .collect();
    AgentManifest {
        description: format!("{name} specialist"),
        consults: decls,
        output_schema: json!({
            "type": "object",
            "required": ["ok"],
            "properties": {
                "ok": { "type": "boolean" },
                "detail": {}
            }
        }),
        prompt_template: format!("Run {name}"),
        ..agent(name)
    }
}

fn reviewer_for(target: &str) -> AgentManifest {
    AgentManifest {
        consults: vec![AgentConsultDecl {
            agent: format!("{target}@^1.0"),
            modes: vec!["sync".to_owned()],
        }],
        ..reviewer_agent(&["sync"])
    }
}

fn ok_scenario(detail: &Value) -> FakeGuestScenario {
    FakeGuestScenario {
        output_json: Some(
            json!({ "ok": true, "detail": detail })
                .to_string()
                .into_bytes(),
        ),
        ..FakeGuestScenario::default()
    }
}

async fn send_consult(
    ctx: &FakeAsyncExecContext,
    req: &ConsultRequest,
) -> Result<ConsultResponse, String> {
    let mut stream = ctx.open_consult().map_err(str::to_owned)?;
    write_frame_limited_async(&mut stream, req, MAX_CONSULT_FRAME_LEN)
        .await
        .map_err(|err| err.to_string())?;
    read_frame_limited_async::<_, ConsultResponse>(&mut stream, MAX_CONSULT_FRAME_LEN)
        .await
        .map_err(|err| err.to_string())
}

async fn fetch_artifact_bytes(
    ctx: &FakeAsyncExecContext,
    invocation_id: &str,
    artifact_id: &str,
) -> Result<(Vec<u8>, String), String> {
    let mut stream = ctx.open_consult().map_err(str::to_owned)?;
    write_frame_limited_async(
        &mut stream,
        &ConsultRequest::FetchArtifact {
            invocation_id: invocation_id.to_owned(),
            artifact_id: artifact_id.to_owned(),
        },
        MAX_CONSULT_FRAME_LEN,
    )
    .await
    .map_err(|err| err.to_string())?;

    let expected_sha =
        match read_frame_limited_async::<_, ConsultResponse>(&mut stream, MAX_CONSULT_FRAME_LEN)
            .await
            .map_err(|err| err.to_string())?
        {
            ConsultResponse::ArtifactStart { sha256, .. } => sha256,
            other => return Err(format!("expected ArtifactStart, got {other:?}")),
        };

    let mut payload = Vec::new();
    loop {
        match read_frame_limited_async::<_, ConsultResponse>(&mut stream, MAX_CONSULT_FRAME_LEN)
            .await
            .map_err(|err| err.to_string())?
        {
            ConsultResponse::ArtifactChunk { data } => payload.extend_from_slice(&data),
            ConsultResponse::ArtifactEnd { sha256 } => {
                if sha256 != expected_sha {
                    return Err("artifact sha mismatch".to_owned());
                }
                return Ok((payload, sha256));
            }
            other => return Err(format!("unexpected artifact frame: {other:?}")),
        }
    }
}

fn sync_req(target: &str, input: &Value, timeout_ms: Option<u64>) -> ConsultRequest {
    ConsultRequest::InvokeSync {
        target: target.to_owned(),
        input_json: input.to_string(),
        idempotency_key: None,
        timeout_ms,
        attachment_count: 0,
    }
}

fn async_req(target: &str, input: &Value, idempotency_key: Option<&str>) -> ConsultRequest {
    ConsultRequest::InvokeAsync {
        target: target.to_owned(),
        input_json: input.to_string(),
        idempotency_key: idempotency_key.map(str::to_owned),
        attachment_count: 0,
    }
}

fn build_multi_hop_flow(
    consultations: BTreeMap<String, FlowConsultationBinding>,
    allow_consult: &[&str],
    max_depth: u32,
    max_per_invocation: u32,
) -> FlowManifest {
    FlowManifest {
        consultation_limits: Some(ConsultationLimits {
            max_depth,
            max_per_invocation,
            ..default_limits()
        }),
        ..pr_review_flow(consultations, allow_consult)
    }
}

fn max_depth_sheriff_scenario(artifact_bytes: Vec<u8>) -> FakeGuestScenario {
    FakeGuestScenario {
        async_handler: Some(Arc::new(move |ctx| {
            let artifact_bytes = artifact_bytes.clone();
            Box::pin(async move {
                assert!(!ctx.staged_files.contains_key("runtime/mcp-config.json"));
                assert!(ctx.env_var("MICRO_AGENTS_MCP_CONFIG").is_none());
                send_consult(&ctx, &ConsultRequest::ListTargets)
                    .await
                    .unwrap_err();
                FakeGuestScenario {
                    artifacts: vec![("artifacts/finding.txt".to_owned(), artifact_bytes)],
                    ..ok_scenario(&json!({ "from": "sheriff" }))
                }
            })
        })),
        ..FakeGuestScenario::default()
    }
}

fn triage_sync_and_async_scenario(
    expected_bytes: Vec<u8>,
    expected_sha: String,
) -> FakeGuestScenario {
    FakeGuestScenario {
        async_handler: Some(Arc::new(move |ctx| {
            let expected_bytes = expected_bytes.clone();
            let expected_sha = expected_sha.clone();
            Box::pin(async move {
                assert!(ctx.staged_files.contains_key("runtime/mcp-config.json"));
                assert!(ctx.args.iter().any(|a| a == "--mcp-config"));
                assert_eq!(
                    ctx.env_var("MICRO_AGENTS_MCP_CONFIG"),
                    Some("/run/runtime/mcp-config.json")
                );

                let targets_resp = send_consult(&ctx, &ConsultRequest::ListTargets)
                    .await
                    .expect("depth-1 ListTargets must succeed");
                let target_names: Vec<String> = match targets_resp {
                    ConsultResponse::Targets { targets } => {
                        targets.into_iter().map(|t| t.name).collect()
                    }
                    other => panic!("expected Targets, got {other:?}"),
                };
                assert_eq!(target_names, vec!["auditor", "sheriff"]);

                let sheriff_resp =
                    send_consult(&ctx, &sync_req("sheriff", &json!({ "q": 1 }), None))
                        .await
                        .expect("nested sync consultation must succeed");
                let (sheriff_inv_id, sheriff_art_id, sheriff_out) = match sheriff_resp {
                    ConsultResponse::SyncResult {
                        invocation_id,
                        output_json,
                        artifacts,
                    } => {
                        assert_eq!(artifacts.len(), 1);
                        (invocation_id, artifacts[0].artifact_id.clone(), output_json)
                    }
                    other => panic!("expected SyncResult, got {other:?}"),
                };
                let parsed_sheriff: Value = serde_json::from_str(&sheriff_out).unwrap();
                assert_eq!(parsed_sheriff["detail"]["from"], "sheriff");

                let (downloaded, sha) =
                    fetch_artifact_bytes(&ctx, &sheriff_inv_id, &sheriff_art_id)
                        .await
                        .expect("FetchArtifact across nested hop must succeed");
                assert_eq!(downloaded, expected_bytes);
                assert_eq!(sha, expected_sha);

                let async_resp =
                    send_consult(&ctx, &async_req("auditor", &json!({ "bg": true }), None))
                        .await
                        .expect("nested async consultation must succeed");
                let auditor_inv_id = match async_resp {
                    ConsultResponse::AsyncAccepted { invocation_id } => invocation_id,
                    other => panic!("expected AsyncAccepted, got {other:?}"),
                };

                ok_scenario(&json!({
                    "sheriff_id": sheriff_inv_id,
                    "auditor_id": auditor_inv_id
                }))
            })
        })),
        ..FakeGuestScenario::default()
    }
}

#[tokio::test]
async fn nested_sync_and_async_consultations_succeed_and_download_artifacts_across_hops() {
    let stores = temp_stores();
    let state = &stores.state;
    let (flow_run_id, parent_id) = seed_parent_invocation(state.as_ref()).await;

    let artifact_bytes = b"grandchild security finding\n".to_vec();
    let artifact_sha = hex::encode(Sha256::digest(&artifact_bytes));
    let auditor_started = Arc::new(Notify::new());
    let auditor_gate = Arc::new(Notify::new());

    let fake = FakeSandboxBackend::new(FakeGuestScenario::default());
    fake.set_agent_scenario(
        "sheriff",
        max_depth_sheriff_scenario(artifact_bytes.clone()),
    );
    fake.set_agent_scenario(
        "auditor",
        FakeGuestScenario {
            output_json: Some(
                json!({ "ok": true, "detail": { "from": "auditor" } })
                    .to_string()
                    .into_bytes(),
            ),
            on_exec_started: Some(Arc::clone(&auditor_started)),
            hold_gate: Some(Arc::clone(&auditor_gate)),
            ..FakeGuestScenario::default()
        },
    );
    fake.set_agent_scenario(
        "triage",
        triage_sync_and_async_scenario(artifact_bytes, artifact_sha),
    );

    let router = stores.router(Arc::new(fake));
    let flow = build_multi_hop_flow(
        [
            ("triage".to_owned(), binding("triage@^1.0", &["sync"])),
            ("sheriff".to_owned(), binding("sheriff@^1.0", &["sync"])),
            ("auditor".to_owned(), binding("auditor@^1.0", &["async"])),
        ]
        .into(),
        &["triage"],
        2,
        10,
    );
    let resolved = ResolvedFlow::new(
        vec![
            reviewer_for("triage"),
            consult_agent(
                "triage",
                vec![("sheriff", &["sync"]), ("auditor", &["async"])],
            ),
            consult_agent("sheriff", vec![("auditor", &["sync"])]),
            consult_agent("auditor", vec![]),
        ],
        flow,
    );
    let caller = resolved.caller(flow_run_id.clone(), parent_id.clone());

    let resp = tokio::time::timeout(
        TEST_TIMEOUT,
        rpc(&router, caller, &sync_req("triage", &json!({}), None)),
    )
    .await
    .expect("nested sync consultation timed out");
    let triage_id = match resp {
        ConsultResponse::SyncResult { invocation_id, .. } => invocation_id,
        other => panic!("expected SyncResult from triage, got {other:?}"),
    };

    tokio::time::timeout(TEST_TIMEOUT, auditor_started.notified())
        .await
        .expect("async grandchild never reached Exec");
    auditor_gate.notify_waiters();

    let summary = tokio::time::timeout(TEST_TIMEOUT, router.drain_async_for_flow_run(&flow_run_id))
        .await
        .expect("drain timed out");
    assert_eq!(
        summary,
        DrainSummary {
            completed: 1,
            succeeded: 1,
            failed: 0,
            cancelled: 0,
        }
    );

    assert_nested_call_tree(state.as_ref(), &flow_run_id, &parent_id, &triage_id).await;
}

async fn assert_nested_call_tree(
    state: &dyn StateStore,
    flow_run_id: &FlowRunId,
    parent_id: &ma_core::ids::InvocationId,
    triage_id: &str,
) {
    let rows = state.list_invocations_for_run(flow_run_id).await.unwrap();
    let tree = build_call_tree(&rows);
    assert_eq!(tree.len(), 1);
    assert_eq!(&tree[0].invocation.id, parent_id);
    assert_eq!(tree[0].children[0].invocation.id.as_str(), triage_id);
    assert_eq!(tree[0].children[0].call_chain, vec![PARENT_AGENT, "triage"]);
    let child_chains: Vec<Vec<String>> = tree[0].children[0]
        .children
        .iter()
        .map(|n| n.call_chain.clone())
        .collect();
    assert!(child_chains.contains(&vec![
        PARENT_AGENT.to_owned(),
        "triage".to_owned(),
        "sheriff".to_owned(),
    ]));
    assert!(child_chains.contains(&vec![
        PARENT_AGENT.to_owned(),
        "triage".to_owned(),
        "auditor".to_owned(),
    ]));
}

fn cycle_reject_then_forward_scenario(
    forbidden_cycle_target: &'static str,
    forward_target: &'static str,
    expect_mcp_staged: bool,
    depth: u32,
) -> FakeGuestScenario {
    FakeGuestScenario {
        async_handler: Some(Arc::new(move |ctx| {
            Box::pin(async move {
                assert_eq!(
                    ctx.staged_files.contains_key("runtime/mcp-config.json"),
                    expect_mcp_staged
                );
                let cycle_resp =
                    send_consult(&ctx, &sync_req(forbidden_cycle_target, &json!({}), None))
                        .await
                        .expect("cycle probe must receive wire error");
                assert!(
                    matches!(cycle_resp, ConsultResponse::Error { ref code, .. } if code == "cycle_detected"),
                    "expected cycle_detected calling {forbidden_cycle_target}, got {cycle_resp:?}"
                );
                let next_resp = send_consult(&ctx, &sync_req(forward_target, &json!({}), None))
                    .await
                    .expect("valid forward call must succeed");
                assert!(matches!(next_resp, ConsultResponse::SyncResult { .. }));
                ok_scenario(&json!({ "depth": depth }))
            })
        })),
        ..FakeGuestScenario::default()
    }
}

#[tokio::test]
async fn nested_runtime_cycle_detection_and_max_depth_enforcement_across_three_hops() {
    let stores = temp_stores();
    let (flow_run_id, parent_id) = seed_parent_invocation(stores.state.as_ref()).await;

    let fake = FakeSandboxBackend::new(FakeGuestScenario::default());
    fake.set_agent_scenario(
        "auditor",
        FakeGuestScenario {
            async_handler: Some(Arc::new(|ctx| {
                Box::pin(async move {
                    assert!(!ctx.staged_files.contains_key("runtime/mcp-config.json"));
                    send_consult(&ctx, &ConsultRequest::ListTargets)
                        .await
                        .unwrap_err();
                    ok_scenario(&json!({ "depth": 3 }))
                })
            })),
            ..FakeGuestScenario::default()
        },
    );
    fake.set_agent_scenario(
        "sheriff",
        cycle_reject_then_forward_scenario("triage", "auditor", true, 2),
    );
    fake.set_agent_scenario(
        "triage",
        cycle_reject_then_forward_scenario(PARENT_AGENT, "sheriff", true, 1),
    );

    let router = stores.router(Arc::new(fake));
    let flow = build_multi_hop_flow(
        [
            (
                PARENT_AGENT.to_owned(),
                binding(&format!("{PARENT_AGENT}@^1.0"), &["sync"]),
            ),
            ("triage".to_owned(), binding("triage@^1.0", &["sync"])),
            ("sheriff".to_owned(), binding("sheriff@^1.0", &["sync"])),
            ("auditor".to_owned(), binding("auditor@^1.0", &["sync"])),
        ]
        .into(),
        &["triage"],
        3,
        10,
    );
    let resolved = ResolvedFlow::new(
        vec![
            reviewer_for("triage"),
            consult_agent(
                "triage",
                vec![(PARENT_AGENT, &["sync"]), ("sheriff", &["sync"])],
            ),
            consult_agent(
                "sheriff",
                vec![("triage", &["sync"]), ("auditor", &["sync"])],
            ),
            consult_agent("auditor", vec![(PARENT_AGENT, &["sync"])]),
        ],
        flow,
    );
    let caller = resolved.caller(flow_run_id, parent_id);

    let resp = tokio::time::timeout(
        TEST_TIMEOUT,
        rpc(&router, caller, &sync_req("triage", &json!({}), None)),
    )
    .await
    .expect("three-hop consultation timed out");
    assert!(
        matches!(resp, ConsultResponse::SyncResult { .. }),
        "{resp:?}"
    );
}

#[tokio::test]
async fn nested_timeout_clamping_cascades_parent_remaining_across_hops() {
    let stores = temp_stores();
    let (flow_run_id, parent_id) = seed_parent_invocation(stores.state.as_ref()).await;

    let fake = FakeSandboxBackend::new(FakeGuestScenario::default());
    fake.set_agent_scenario(
        "sheriff",
        FakeGuestScenario {
            exec_delay: Duration::from_secs(30),
            output_json: Some(json!({ "ok": true }).to_string().into_bytes()),
            ..FakeGuestScenario::default()
        },
    );
    let nested_err_code = Arc::new(Mutex::new(None));
    fake.set_agent_scenario("triage", {
        let nested_err_code = Arc::clone(&nested_err_code);
        FakeGuestScenario {
            async_handler: Some(Arc::new(move |ctx| {
                let nested_err_code = Arc::clone(&nested_err_code);
                Box::pin(async move {
                    let resp =
                        send_consult(&ctx, &sync_req("sheriff", &json!({}), Some(60_000))).await;
                    if let Ok(ConsultResponse::Error { code, .. }) = resp {
                        *nested_err_code.lock() = Some(code);
                    }
                    ok_scenario(&json!({ "timeout_observed": true }))
                })
            })),
            ..FakeGuestScenario::default()
        }
    });

    let router = stores.router(Arc::new(fake));
    let flow = build_multi_hop_flow(
        [
            ("triage".to_owned(), binding("triage@^1.0", &["sync"])),
            ("sheriff".to_owned(), binding("sheriff@^1.0", &["sync"])),
        ]
        .into(),
        &["triage"],
        2,
        10,
    );
    let resolved = ResolvedFlow::new(
        vec![
            reviewer_for("triage"),
            consult_agent("triage", vec![("sheriff", &["sync"])]),
            consult_agent("sheriff", vec![]),
        ],
        flow,
    );
    let caller = resolved.caller(flow_run_id, parent_id);

    let started = Instant::now();
    let resp = tokio::time::timeout(
        Duration::from_secs(10),
        rpc(
            &router,
            caller,
            &sync_req("triage", &json!({}), Some(1_200)),
        ),
    )
    .await
    .expect("timeout clamping test hung");
    assert!(started.elapsed() < Duration::from_secs(6));
    assert!(
        matches!(
            resp,
            ConsultResponse::SyncResult { .. } | ConsultResponse::Error { .. }
        ),
        "{resp:?}"
    );
    if let Some(code) = nested_err_code.lock().as_deref() {
        assert_eq!(code, "callee_timed_out");
    }
}

fn cancel_test_flow() -> ResolvedFlow {
    let flow = build_multi_hop_flow(
        [
            ("triage".to_owned(), binding("triage@^1.0", &["sync"])),
            (
                "sheriff".to_owned(),
                binding("sheriff@^1.0", &["sync", "async"]),
            ),
        ]
        .into(),
        &["triage"],
        2,
        10,
    );
    ResolvedFlow::new(
        vec![
            reviewer_for("triage"),
            consult_agent("triage", vec![("sheriff", &["sync", "async"])]),
            consult_agent("sheriff", vec![]),
        ],
        flow,
    )
}

#[tokio::test]
async fn nested_root_cancellation_cascades_across_hops() {
    let stores = temp_stores();
    let (flow_run_id, parent_id) = seed_parent_invocation(stores.state.as_ref()).await;
    let resolved = cancel_test_flow();

    let started = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let fake = FakeSandboxBackend::new(FakeGuestScenario::default());
    fake.set_agent_scenario(
        "sheriff",
        FakeGuestScenario {
            on_exec_started: Some(Arc::clone(&started)),
            hold_gate: Some(Arc::clone(&gate)),
            output_json: Some(json!({ "ok": true }).to_string().into_bytes()),
            ..FakeGuestScenario::default()
        },
    );
    fake.set_agent_scenario(
        "triage",
        FakeGuestScenario {
            async_handler: Some(Arc::new(|ctx| {
                Box::pin(async move {
                    let _ = send_consult(&ctx, &sync_req("sheriff", &json!({}), None)).await;
                    ok_scenario(&json!({}))
                })
            })),
            ..FakeGuestScenario::default()
        },
    );

    let router = stores.router(Arc::new(fake));
    let caller = resolved.caller(flow_run_id, parent_id);
    let root_cancel = caller.parent_cancel.clone();
    let r = router.clone();
    let task =
        tokio::spawn(async move { rpc(&r, caller, &sync_req("triage", &json!({}), None)).await });

    tokio::time::timeout(TEST_TIMEOUT, started.notified())
        .await
        .expect("grandchild never started");
    root_cancel.cancel();

    let resp = tokio::time::timeout(TEST_TIMEOUT, task)
        .await
        .expect("root cancel did not stop nested chain")
        .unwrap();
    assert!(
        matches!(resp, ConsultResponse::Error { ref code, .. } if code == "cancelled"),
        "expected cancelled, got {resp:?}"
    );
}

#[tokio::test]
async fn nested_stream_eof_and_explicit_cancel_cascade_to_grandchildren() {
    let stores = temp_stores();
    let state = &stores.state;
    let (flow_run_id, parent_id) = seed_parent_invocation(state.as_ref()).await;
    let resolved = cancel_test_flow();

    let started = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let fake = FakeSandboxBackend::new(FakeGuestScenario::default());
    fake.set_agent_scenario(
        "sheriff",
        FakeGuestScenario {
            on_exec_started: Some(Arc::clone(&started)),
            hold_gate: Some(Arc::clone(&gate)),
            output_json: Some(json!({ "ok": true }).to_string().into_bytes()),
            ..FakeGuestScenario::default()
        },
    );
    let captured_async_id = Arc::new(Mutex::new(None));
    fake.set_agent_scenario("triage", {
        let started = Arc::clone(&started);
        let captured_async_id = Arc::clone(&captured_async_id);
        FakeGuestScenario {
            async_handler: Some(Arc::new(move |ctx| {
                let started = Arc::clone(&started);
                let captured_async_id = Arc::clone(&captured_async_id);
                Box::pin(async move {
                    let mut eof_stream = ctx.open_consult().unwrap();
                    write_frame_limited_async(
                        &mut eof_stream,
                        &sync_req("sheriff", &json!({ "case": "eof" }), None),
                        MAX_CONSULT_FRAME_LEN,
                    )
                    .await
                    .unwrap();
                    started.notified().await;
                    drop(eof_stream);

                    let async_resp = send_consult(
                        &ctx,
                        &async_req("sheriff", &json!({ "case": "explicit_cancel" }), None),
                    )
                    .await
                    .unwrap();
                    let async_id = match async_resp {
                        ConsultResponse::AsyncAccepted { invocation_id } => invocation_id,
                        other => panic!("expected AsyncAccepted, got {other:?}"),
                    };
                    *captured_async_id.lock() = Some(async_id.clone());
                    started.notified().await;

                    let cancel_resp = send_consult(
                        &ctx,
                        &ConsultRequest::Cancel {
                            invocation_id: async_id,
                        },
                    )
                    .await
                    .unwrap();
                    assert!(matches!(cancel_resp, ConsultResponse::Cancelled { .. }));

                    ok_scenario(&json!({ "done": true }))
                })
            })),
            ..FakeGuestScenario::default()
        }
    });

    let router = stores.router(Arc::new(fake));
    let caller = resolved.caller(flow_run_id.clone(), parent_id);
    let resp = tokio::time::timeout(
        TEST_TIMEOUT,
        rpc(&router, caller, &sync_req("triage", &json!({}), None)),
    )
    .await
    .expect("stream EOF / explicit cancel scenario hung");
    assert!(matches!(resp, ConsultResponse::SyncResult { .. }));

    let drain = tokio::time::timeout(TEST_TIMEOUT, router.drain_async_for_flow_run(&flow_run_id))
        .await
        .expect("drain hung");
    assert_eq!(drain.cancelled, 1);

    let async_id = captured_async_id.lock().clone().unwrap();
    let rows = state.list_invocations_for_run(&flow_run_id).await.unwrap();
    let cancelled_async = rows.iter().find(|r| r.id.as_str() == async_id).unwrap();
    assert_eq!(cancelled_async.status, InvocationStatus::Cancelled);
}

fn retry_triage_scenario(
    started: Arc<Notify>,
    attempt_counter: Arc<AtomicU32>,
    a1_child_ids: Arc<Mutex<Vec<String>>>,
    a2_observed_cancelled: Arc<Mutex<bool>>,
    state: Arc<dyn StateStore>,
    flow_run_id: FlowRunId,
) -> FakeGuestScenario {
    FakeGuestScenario {
        async_handler: Some(Arc::new(move |ctx| {
            let started = Arc::clone(&started);
            let attempt_counter = Arc::clone(&attempt_counter);
            let a1_child_ids = Arc::clone(&a1_child_ids);
            let a2_observed_cancelled = Arc::clone(&a2_observed_cancelled);
            let state = Arc::clone(&state);
            let flow_run_id = flow_run_id.clone();
            Box::pin(async move {
                let cur = attempt_counter.fetch_add(1, Ordering::SeqCst) + 1;
                if cur == 1 {
                    let mut spawned = Vec::new();
                    for (n, key) in [(1, "idem-1"), (2, "fresh-a1")] {
                        let r = send_consult(
                            &ctx,
                            &async_req("sheriff", &json!({ "n": n }), Some(key)),
                        )
                        .await
                        .unwrap();
                        let ConsultResponse::AsyncAccepted { invocation_id } = r else {
                            panic!("expected AsyncAccepted, got {r:?}");
                        };
                        started.notified().await;
                        spawned.push(invocation_id);
                    }
                    *a1_child_ids.lock() = spawned;
                    FakeGuestScenario {
                        exit_code: Some(1),
                        ..FakeGuestScenario::default()
                    }
                } else {
                    let ids = a1_child_ids.lock().clone();
                    let rows = state.list_invocations_for_run(&flow_run_id).await.unwrap();
                    let all_cancelled = ids.iter().all(|cid| {
                        rows.iter()
                            .find(|r| r.id.as_str() == cid)
                            .is_some_and(|r| r.status == InvocationStatus::Cancelled)
                    });
                    *a2_observed_cancelled.lock() = all_cancelled;

                    let dedup_resp = send_consult(
                        &ctx,
                        &async_req("sheriff", &json!({ "n": 1 }), Some("idem-1")),
                    )
                    .await
                    .unwrap();
                    let ConsultResponse::AsyncAccepted { invocation_id } = dedup_resp else {
                        panic!("expected cached AsyncAccepted, got {dedup_resp:?}");
                    };
                    assert_eq!(invocation_id, ids[0]);

                    let over_budget =
                        send_consult(&ctx, &sync_req("sheriff", &json!({ "n": 3 }), None))
                            .await
                            .unwrap();
                    assert!(matches!(
                        over_budget,
                        ConsultResponse::Error { ref code, .. }
                            if code == "invocation_budget_exceeded"
                    ));

                    ok_scenario(&json!({ "retried": true }))
                }
            })
        })),
        ..FakeGuestScenario::default()
    }
}

#[tokio::test]
async fn callee_retry_cancels_attempt_one_async_child_and_preserves_budget_and_idempotency() {
    let stores = temp_stores();
    let state = &stores.state;
    let (flow_run_id, parent_id) = seed_parent_invocation(state.as_ref()).await;

    let started = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let attempt_counter = Arc::new(AtomicU32::new(0));
    let a1_child_ids = Arc::new(Mutex::new(Vec::new()));
    let a2_observed_cancelled = Arc::new(Mutex::new(false));

    let fake = FakeSandboxBackend::new(FakeGuestScenario::default());
    fake.set_agent_scenario(
        "sheriff",
        FakeGuestScenario {
            on_exec_started: Some(Arc::clone(&started)),
            hold_gate: Some(Arc::clone(&gate)),
            output_json: Some(json!({ "ok": true }).to_string().into_bytes()),
            ..FakeGuestScenario::default()
        },
    );
    fake.set_agent_scenario(
        "triage",
        retry_triage_scenario(
            started,
            Arc::clone(&attempt_counter),
            a1_child_ids,
            Arc::clone(&a2_observed_cancelled),
            Arc::clone(state),
            flow_run_id.clone(),
        ),
    );

    let router = stores.router(Arc::new(fake));
    let flow = build_multi_hop_flow(
        [
            (
                "triage".to_owned(),
                FlowConsultationBinding {
                    retries: 1,
                    ..binding("triage@^1.0", &["sync"])
                },
            ),
            (
                "sheriff".to_owned(),
                binding("sheriff@^1.0", &["sync", "async"]),
            ),
        ]
        .into(),
        &["triage"],
        2,
        2,
    );
    let resolved = ResolvedFlow::new(
        vec![
            reviewer_for("triage"),
            consult_agent("triage", vec![("sheriff", &["sync", "async"])]),
            consult_agent("sheriff", vec![]),
        ],
        flow,
    );
    let caller = resolved.caller(flow_run_id.clone(), parent_id);

    let resp = tokio::time::timeout(
        TEST_TIMEOUT,
        rpc(&router, caller, &sync_req("triage", &json!({}), None)),
    )
    .await
    .expect("retry scenario timed out");
    assert!(
        matches!(resp, ConsultResponse::SyncResult { .. }),
        "{resp:?}"
    );
    assert_eq!(attempt_counter.load(Ordering::SeqCst), 2);
    assert!(
        *a2_observed_cancelled.lock(),
        "attempt-1 async children must be cancelled before attempt-2 starts"
    );
    assert_eq!(
        router
            .drain_async_for_flow_run(&flow_run_id)
            .await
            .completed,
        0
    );
}

async fn prepare_ro_workspace_lease(dir: &Path) -> WorkspaceLease {
    let git_req = GitWorkspaceRequest {
        repo: "acme/payments".to_owned(),
        clone_url: "https://github.com/acme/payments.git".to_owned(),
        base_sha: "4b227777d4dd1fc61c6f884f48641d02b4d121d3".to_owned(),
        head_sha: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".to_owned(),
        mode: WorkspaceMode::ReadOnly,
        depth: Some(50),
        submodules: SubmodulePolicy::None,
        lfs: false,
        sparse_paths: Vec::new(),
        credential_profile: None,
    };
    let workspaces_dir = dir.join("workspaces");
    let snapshots_dir = workspaces_dir.join("snapshots");
    std::fs::create_dir_all(&snapshots_dir).unwrap();
    let src_dir = dir.join("repo-tree");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(src_dir.join("lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();
    let block_path = snapshots_dir.join(format!("{}.ext4", git_req.snapshot_key()));
    ArchiveBlockBuilder
        .build_ro_image(&src_dir, &block_path, 1024 * 1024)
        .unwrap();

    let ws_cache = WorkspaceCache::with_dependencies(
        WorkspaceCacheConfig {
            workspaces_dir,
            max_concurrent_workspace_preps: 2,
            workspace_prep_timeout: Duration::from_secs(30),
            max_workspace_size_bytes: 64 * 1024 * 1024,
            max_mirror_cache_bytes: 128 * 1024 * 1024,
            max_snapshot_cache_bytes: 128 * 1024 * 1024,
            snapshot_idle_ttl: Duration::from_secs(3600),
            allow_insecure_http_git: false,
        },
        Arc::new(ArchiveBlockBuilder),
        None,
    )
    .unwrap();
    ws_cache
        .prepare(&WorkspacePrepRequest::Git(git_req))
        .await
        .unwrap()
}

fn workspace_observer_scenario(
    observed: Arc<Mutex<Vec<ObservedWorkspace>>>,
    consult_child: bool,
) -> FakeGuestScenario {
    FakeGuestScenario {
        async_handler: Some(Arc::new(move |ctx| {
            let observed = Arc::clone(&observed);
            Box::pin(async move {
                observed.lock().push((
                    ctx.spec.agent_name.clone(),
                    ctx.workspace_mode,
                    ctx.spec.workspace_block_path.clone(),
                ));
                if consult_child {
                    let resp = send_consult(&ctx, &sync_req("sheriff", &json!({}), None))
                        .await
                        .unwrap();
                    assert!(matches!(resp, ConsultResponse::SyncResult { .. }));
                }
                ok_scenario(&json!({}))
            })
        })),
        ..FakeGuestScenario::default()
    }
}

#[tokio::test]
async fn nested_workspace_inheritance_is_monotonic_across_call_chain() {
    let stores = temp_stores();
    let (flow_run_id, parent_id) = seed_parent_invocation(stores.state.as_ref()).await;
    let parent_lease = prepare_ro_workspace_lease(stores.dir.path()).await;
    let expected_ws_path = parent_lease.image_path().to_path_buf();

    let observed_modes: Arc<Mutex<Vec<ObservedWorkspace>>> = Arc::new(Mutex::new(Vec::new()));
    let fake = FakeSandboxBackend::new(FakeGuestScenario::default());
    fake.set_agent_scenario(
        "sheriff",
        workspace_observer_scenario(Arc::clone(&observed_modes), false),
    );
    fake.set_agent_scenario(
        "triage",
        workspace_observer_scenario(Arc::clone(&observed_modes), true),
    );

    let router = stores.router(Arc::new(fake) as Arc<dyn SandboxBackend>);
    let agents = vec![
        reviewer_for("triage"),
        consult_agent("triage", vec![("sheriff", &["sync"])]),
        consult_agent("sheriff", vec![]),
    ];

    for (mid_inherit, expected_mode, expected_path) in [
        (InheritWorkspace::None, WorkspaceMode::None, None),
        (
            InheritWorkspace::ReadOnlyBase,
            WorkspaceMode::ReadOnly,
            Some(expected_ws_path),
        ),
    ] {
        observed_modes.lock().clear();
        let flow = build_multi_hop_flow(
            [
                (
                    "triage".to_owned(),
                    FlowConsultationBinding {
                        inherit_workspace: mid_inherit,
                        ..binding("triage@^1.0", &["sync"])
                    },
                ),
                (
                    "sheriff".to_owned(),
                    FlowConsultationBinding {
                        inherit_workspace: InheritWorkspace::ReadOnlyBase,
                        ..binding("sheriff@^1.0", &["sync"])
                    },
                ),
            ]
            .into(),
            &["triage"],
            2,
            10,
        );
        let resolved = ResolvedFlow::new(agents.clone(), flow);
        let mut caller = resolved.caller(flow_run_id.clone(), parent_id.clone());
        caller.workspace_lease = Some(parent_lease.clone());
        let resp = rpc(&router, caller, &sync_req("triage", &json!({}), None)).await;
        assert!(matches!(resp, ConsultResponse::SyncResult { .. }));

        let obs = observed_modes.lock().clone();
        assert_eq!(
            obs[0],
            ("triage".to_owned(), expected_mode, expected_path.clone())
        );
        assert_eq!(obs[1], ("sheriff".to_owned(), expected_mode, expected_path));
    }

    assert_eq!(
        parent_lease.ref_count(),
        1,
        "all nested CallerContext and CalleeLaunchRequest WorkspaceLease clones must be released"
    );
}
