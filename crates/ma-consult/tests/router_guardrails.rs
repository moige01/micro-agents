#![expect(
    clippy::too_many_lines,
    reason = "end-to-end consultation guardrail test scenarios"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ma_consult::executor::{CalleeExecutor, CalleeLaunchRequest, CalleeOutcome};
use ma_consult::policy::EffectiveConsultationPolicy;
use ma_consult::router::{CallerContext, ConsultationRouter};
use ma_consult::test_util::{
    ResolvedFlow, TestStores, agent, binding, default_limits, pr_review_flow, rpc, seed_flow_run,
    temp_stores,
};
use ma_core::ids::InvocationId;
use ma_core::manifest::{
    AgentConsultDecl, AgentManifest, CliConfig, ConsultationLimits, FlowConsultationBinding,
    FlowManifest, OutputMode,
};
use ma_proto::{ConsultRequest, ConsultResponse, MAX_CONSULT_FRAME_LEN, read_frame_limited_async};
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::sync::Notify;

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
    let base = agent(name);
    AgentManifest {
        description: format!("{name} specialist"),
        cli: CliConfig {
            output_mode: OutputMode::StdoutJson,
            ..base.cli.clone()
        },
        consults,
        input_schema,
        ..base
    }
}

fn make_flow(
    limits: ConsultationLimits,
    allow_consult: &[&str],
    sheriff_modes: &[&str],
) -> FlowManifest {
    let binding_90s = |agent_ref: &str, modes: &[&str]| FlowConsultationBinding {
        timeout: Some(Duration::from_secs(90)),
        ..binding(agent_ref, modes)
    };
    FlowManifest {
        consultation_limits: Some(limits),
        ..pr_review_flow(
            [
                (
                    "sheriff".to_owned(),
                    binding_90s("sheriff@^1.0", sheriff_modes),
                ),
                (
                    "code-reviewer".to_owned(),
                    binding_90s("code-reviewer@^1.0", &["sync"]),
                ),
            ]
            .into(),
            allow_consult,
        )
    }
}

#[tokio::test]
async fn immediately_rejects_port_5003_stream_when_zero_targets_authorized() {
    let TestStores {
        dir: _dir,
        state,
        objects,
    } = temp_stores();
    let flow_run_id = seed_flow_run(state.as_ref()).await;
    let exec = Arc::new(RecordingExecutor::new());
    let router = ConsultationRouter::new(state, objects, exec);

    let resolved = ResolvedFlow::new(
        vec![
            make_agent("code-reviewer", Vec::new(), json!({"type": "object"})),
            make_agent("sheriff", Vec::new(), json!({"type": "object"})),
        ],
        make_flow(default_limits(), &[], &["sync"]),
    );
    let caller = CallerContext {
        agent_name: "sheriff".to_owned(),
        call_chain: vec!["sheriff".to_owned()],
        policy: EffectiveConsultationPolicy::empty(),
        ..resolved.caller(flow_run_id, InvocationId::new())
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
    let TestStores {
        dir: _dir,
        state,
        objects,
    } = temp_stores();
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
    let resolved = ResolvedFlow::new(
        vec![reviewer, sheriff],
        make_flow(default_limits(), &["sheriff", "code-reviewer"], &["sync"]),
    );
    let base_caller = CallerContext {
        deadline: Instant::now() + Duration::from_secs(40),
        ..resolved.caller(flow_run_id, InvocationId::new())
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
    let TestStores {
        dir: _dir,
        state,
        objects,
    } = temp_stores();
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
    let limits = ConsultationLimits {
        max_depth: 2,
        max_per_invocation: 2,
        max_concurrent_per_invocation: 1,
        max_per_flow_run: 3,
    };
    let resolved = ResolvedFlow::new(
        vec![reviewer, sheriff],
        make_flow(limits, &["sheriff"], &["sync"]),
    );
    let caller1 = resolved.caller(flow_run_id.clone(), InvocationId::new());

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
