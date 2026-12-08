use std::sync::Arc;
use std::time::Duration;

use ma_consult::router::{DrainSummary, build_call_tree};
use ma_consult::test_util::{
    ResolvedFlow, agent, binding, pr_review_flow, reviewer_agent, rpc, seed_parent_invocation,
    temp_stores,
};
use ma_core::domain::InvocationStatus;
use ma_core::manifest::AgentManifest;
use ma_proto::{ConsultRequest, ConsultResponse};
use ma_vmm::fake::{FakeGuestScenario, FakeSandboxBackend};
use serde_json::json;
use tokio::sync::Notify;

fn async_bundle() -> ResolvedFlow {
    let sheriff = AgentManifest {
        description: "Async security auditor".to_owned(),
        prompt_template: "Audit".to_owned(),
        ..agent("sheriff")
    };
    let flow = pr_review_flow(
        [(
            "sheriff".to_owned(),
            binding("sheriff@^1.0", &["sync", "async"]),
        )]
        .into(),
        &["sheriff"],
    );
    ResolvedFlow::new(vec![reviewer_agent(&["sync", "async"]), sheriff], flow)
}

#[tokio::test]
async fn async_consultations_drain_before_flow_run_completion_and_build_call_tree() {
    let stores = temp_stores();
    let state = &stores.state;
    let (flow_run_id, parent_id) = seed_parent_invocation(state.as_ref()).await;

    let started = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let fake = FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(json!({ "ok": true }).to_string().into_bytes()),
        hold_gate: Some(Arc::clone(&gate)),
        on_exec_started: Some(Arc::clone(&started)),
        ..FakeGuestScenario::default()
    });
    let router = stores.router(Arc::new(fake));
    let caller = async_bundle().caller(flow_run_id.clone(), parent_id.clone());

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
    let stores = temp_stores();
    let state = &stores.state;
    let (flow_run_id, parent_id) = seed_parent_invocation(state.as_ref()).await;

    // Part 1: Async failure never fails Flow Run drain.
    let fake_fail = FakeSandboxBackend::new(FakeGuestScenario {
        exit_code: Some(1),
        ..FakeGuestScenario::default()
    });
    let router_fail = stores.router(Arc::new(fake_fail));
    let resolved = async_bundle();
    let caller_fail = resolved.caller(flow_run_id.clone(), parent_id.clone());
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
    let router_retry = stores.router(Arc::new(fake_held));
    let caller_attempt1 = resolved.caller(flow_run_id.clone(), parent_id.clone());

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
