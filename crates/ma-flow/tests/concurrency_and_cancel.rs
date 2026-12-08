use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use chrono::Utc;
use ma_core::domain::{
    FailureClass, FailureCode, FlowRunStatus, InvocationStatus, ListFilter, TriggerEvent,
};
use ma_core::ids::TriggerEventId;
use ma_core::manifest::{
    ActionApproval, AgentManifest, CliConfig, CliProfile, ConcurrencyConfig, ConcurrencyConflict,
    EgressPolicy, FlowManifest, FlowStep, ManifestBundle, OutputMode, ResourceLimits, StepKind,
    compute_bundle_digest,
};
use ma_core::traits::{ObjectStore, SandboxBackend, StateStore};
use ma_flow::FlowRunner;
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::{FakeGuestScenario, FakeSandboxBackend};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::{Barrier, Notify};

/// [`FakeSandboxBackend`] whose guests can pause mid-`Exec` until released or cancelled.
struct ControlledSandbox {
    fake: FakeSandboxBackend,
    /// Notified when a paused guest starts `Exec`.
    started_notify: Arc<Notify>,
    /// Releases every paused guest (`notify_waiters`).
    release_notify: Arc<Notify>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlMode {
    /// Pause the first `Exec` until released or cancelled; later sandboxes finish immediately.
    PauseFirstOnly,
    /// Pause every sandbox mid-Exec until released or cancelled.
    PauseAll,
    /// Synchronize two concurrent sandboxes on a barrier to prove parallel execution.
    BarrierTwo,
}

/// Guest that exits `0` and harvests an `output.json` satisfying the worker's output schema.
fn ok_scenario() -> FakeGuestScenario {
    FakeGuestScenario {
        output_json: Some(br#"{"ok":true}"#.to_vec()),
        ..FakeGuestScenario::default()
    }
}

impl ControlledSandbox {
    fn new(mode: ControlMode) -> Self {
        let started_notify = Arc::new(Notify::new());
        let release_notify = Arc::new(Notify::new());
        let paused = FakeGuestScenario {
            hold_gate: Some(Arc::clone(&release_notify)),
            on_exec_started: Some(Arc::clone(&started_notify)),
            ..ok_scenario()
        };
        let scenario = match mode {
            ControlMode::PauseAll => paused,
            ControlMode::PauseFirstOnly => {
                let execs = AtomicUsize::new(0);
                FakeGuestScenario {
                    dynamic_handler: Some(Arc::new(move |_ctx| {
                        if execs.fetch_add(1, Ordering::SeqCst) == 0 {
                            paused.clone()
                        } else {
                            ok_scenario()
                        }
                    })),
                    ..ok_scenario()
                }
            }
            ControlMode::BarrierTwo => {
                let barrier = Arc::new(Barrier::new(2));
                FakeGuestScenario {
                    async_handler: Some(Arc::new(move |_ctx| {
                        let barrier = Arc::clone(&barrier);
                        Box::pin(async move {
                            let _ =
                                tokio::time::timeout(Duration::from_secs(3), barrier.wait()).await;
                            ok_scenario()
                        })
                    })),
                    ..ok_scenario()
                }
            }
        };
        Self {
            fake: FakeSandboxBackend::new(scenario),
            started_notify,
            release_notify,
        }
    }
}

fn make_bundle(conflict: ConcurrencyConflict, with_approval_action: bool) -> ManifestBundle {
    let digest = "3".repeat(64);
    let mut steps = vec![FlowStep {
        id: "work".to_owned(),
        kind: StepKind::Invocation,
        depends_on: Vec::new(),
        when: None,
        agent: Some("worker@^1.0".to_owned()),
        retries: None,
        allow_consult: Vec::new(),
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
    }];
    if with_approval_action {
        steps.push(FlowStep {
            id: "approve-step".to_owned(),
            kind: StepKind::Action,
            depends_on: vec!["work".to_owned()],
            when: None,
            agent: None,
            retries: None,
            allow_consult: Vec::new(),
            secrets: BTreeMap::new(),
            workspace: None,
            inputs: BTreeMap::new(),
            connector: Some("github".to_owned()),
            capability: Some("vcs.pr.create_review".to_owned()),
            credential_by_connector: BTreeMap::new(),
            credential: None,
            approval: Some(ActionApproval::RequireHuman),
            target: BTreeMap::from([("repo".to_owned(), r#""acme/payments""#.to_owned())]),
            params: BTreeMap::from([("verdict".to_owned(), r#""approve""#.to_owned())]),
        });
    }

    ManifestBundle {
        triggers: Vec::new(),
        agents: vec![AgentManifest {
            schema_version: "v1".to_owned(),
            name: "worker".to_owned(),
            version: "1.0.0".to_owned(),
            description: "Worker".to_owned(),
            image: format!("ghcr.io/acme/worker@sha256:{digest}"),
            resources: ResourceLimits {
                vcpus: 1,
                memory_mib: 256,
                scratch_disk_mib: 256,
            },
            timeout: Duration::from_secs(60),
            cli: CliConfig {
                profile: CliProfile::Custom,
                output_mode: OutputMode::File,
                command: Some("worker".to_owned()),
                args: Vec::new(),
                workdir: None,
            },
            secrets: BTreeMap::new(),
            env: BTreeMap::new(),
            egress: EgressPolicy::default(),
            consults: Vec::new(),
            input_schema: json!({"type": "object"}),
            output_schema: json!({"type": "object", "required": ["ok"]}),
            prompt_template: "Run worker".to_owned(),
        }],
        flows: vec![FlowManifest {
            schema_version: "v1".to_owned(),
            name: "concurrent-flow".to_owned(),
            triggers: Vec::new(),
            concurrency: Some(ConcurrencyConfig {
                group: "event.concurrency_key".to_owned(),
                on_conflict: conflict,
            }),
            fail_fast: true,
            consultation_limits: None,
            consultations: BTreeMap::new(),
            steps,
        }],
    }
}

fn make_event(concurrency_key: &str, idem: &str) -> TriggerEvent {
    TriggerEvent {
        id: TriggerEventId::new(),
        trigger: "http-hook".to_owned(),
        connector: "http".to_owned(),
        event_type: "http.push".to_owned(),
        occurred_at: Utc::now(),
        idempotency_key: idem.to_owned(),
        concurrency_key: concurrency_key.to_owned(),
        provider_delivery_id: Some(idem.to_owned()),
        data: Value::Object(serde_json::Map::new()),
        raw: Value::Object(serde_json::Map::new()),
    }
}

#[tokio::test]
async fn cancel_in_progress_cancels_active_sandbox_and_waiting_approval_runs() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let backend = ControlledSandbox::new(ControlMode::PauseFirstOnly);

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::new(backend.fake.clone()) as Arc<dyn SandboxBackend>,
        tmp.path().join("sandboxes"),
    );

    let bundle = make_bundle(ConcurrencyConflict::CancelInProgress, false);
    let digest = compute_bundle_digest(&bundle).unwrap();

    // Start Run 1 (paused mid-Exec inside its Sandbox).
    let r1 = runner.clone();
    let b1 = bundle.clone();
    let d1 = digest.clone();
    let started = backend.started_notify.notified();
    let run1_task = tokio::spawn(async move {
        r1.execute_flow(
            &b1,
            d1,
            "concurrent-flow",
            json!({}),
            Some(make_event("pr:42", "idem-1")),
        )
        .await
        .unwrap()
    });
    tokio::time::timeout(Duration::from_secs(3), started)
        .await
        .expect("run 1 sandbox should reach Exec");

    // Start Run 2 in the SAME concurrency group -> must cancel Run 1 immediately!
    let run2_res = runner
        .execute_flow(
            &bundle,
            digest.clone(),
            "concurrent-flow",
            json!({}),
            Some(make_event("pr:42", "idem-2")),
        )
        .await
        .unwrap();
    let run1_res = tokio::time::timeout(Duration::from_secs(3), run1_task)
        .await
        .expect("run 1 should terminate promptly upon cancellation")
        .unwrap();

    assert!(
        backend.fake.cancel_count() > 0,
        "active Sandbox must receive HostControlMsg::Cancel"
    );
    assert_eq!(run1_res.flow_run.status, FlowRunStatus::Cancelled);
    assert_eq!(
        run1_res.flow_run.failure_class,
        Some(FailureClass::Cancelled)
    );
    assert_eq!(
        run1_res.flow_run.failure_code,
        Some(FailureCode::Superseded)
    );
    assert_eq!(run1_res.invocations[0].status, InvocationStatus::Cancelled);
    assert_eq!(run2_res.flow_run.status, FlowRunStatus::Succeeded);

    // Also verify superseding a run parked in `waiting_approval`!
    let approval_bundle = make_bundle(ConcurrencyConflict::CancelInProgress, true);
    let approval_digest = compute_bundle_digest(&approval_bundle).unwrap();
    let run3_res = runner
        .execute_flow(
            &approval_bundle,
            approval_digest.clone(),
            "concurrent-flow",
            json!({}),
            Some(make_event("pr:99", "idem-3")),
        )
        .await
        .unwrap();
    assert_eq!(run3_res.flow_run.status, FlowRunStatus::WaitingApproval);

    // Run 4 in same group `pr:99` must transition Run 3 from `waiting_approval` to `cancelled` (`superseded`).
    let run4_res = runner
        .execute_flow(
            &approval_bundle,
            approval_digest,
            "concurrent-flow",
            json!({}),
            Some(make_event("pr:99", "idem-4")),
        )
        .await
        .unwrap();
    assert_eq!(run4_res.flow_run.status, FlowRunStatus::WaitingApproval);

    let reloaded_run3 = state
        .get_flow_run(&run3_res.flow_run.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reloaded_run3.status, FlowRunStatus::Cancelled);
    assert_eq!(reloaded_run3.failure_code, Some(FailureCode::Superseded));
}

#[tokio::test]
async fn queue_concurrency_serializes_runs_in_same_group() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let backend = ControlledSandbox::new(ControlMode::PauseFirstOnly);

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::new(backend.fake.clone()) as Arc<dyn SandboxBackend>,
        tmp.path().join("sandboxes"),
    );

    let bundle = make_bundle(ConcurrencyConflict::Queue, false);
    let digest = compute_bundle_digest(&bundle).unwrap();

    let started = backend.started_notify.notified();
    let r1 = runner.clone();
    let b1 = bundle.clone();
    let d1 = digest.clone();
    let t1 = tokio::spawn(async move {
        r1.execute_flow(
            &b1,
            d1,
            "concurrent-flow",
            json!({}),
            Some(make_event("deploy:prod", "q-1")),
        )
        .await
        .unwrap()
    });
    tokio::time::timeout(Duration::from_secs(3), started)
        .await
        .unwrap();

    // Launch Run 2 while Run 1 is still active in the same group.
    let r2 = runner.clone();
    let b2 = bundle.clone();
    let d2 = digest.clone();
    let t2 = tokio::spawn(async move {
        r2.execute_flow(
            &b2,
            d2,
            "concurrent-flow",
            json!({}),
            Some(make_event("deploy:prod", "q-2")),
        )
        .await
        .unwrap()
    });

    // Wait until Run 2 is persisted as Queued behind the group lock; it MUST NOT spawn yet.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let queued = state
            .list_flow_runs(ListFilter {
                status: Some(FlowRunStatus::Queued),
                limit: 10,
                ..ListFilter::default()
            })
            .await
            .unwrap();
        if queued.items.len() == 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "run 2 never queued behind the group lock"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(backend.fake.spawn_count(), 1);

    // Release Run 1 -> Run 1 finishes, then Run 2 acquires the group lock and succeeds.
    backend.release_notify.notify_waiters();
    let (res1, res2) = tokio::join!(t1, t2);
    assert_eq!(res1.unwrap().flow_run.status, FlowRunStatus::Succeeded);
    assert_eq!(res2.unwrap().flow_run.status, FlowRunStatus::Succeeded);
    assert_eq!(backend.fake.peak_live_sandboxes(), 1);
}

#[tokio::test]
async fn allow_concurrency_runs_overlapping_runs_in_parallel() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let backend = ControlledSandbox::new(ControlMode::BarrierTwo);

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::new(backend.fake.clone()) as Arc<dyn SandboxBackend>,
        tmp.path().join("sandboxes"),
    );

    let bundle = make_bundle(ConcurrencyConflict::Allow, false);
    let digest = compute_bundle_digest(&bundle).unwrap();

    let (r1, r2) = tokio::join!(
        runner.execute_flow(
            &bundle,
            digest.clone(),
            "concurrent-flow",
            json!({}),
            Some(make_event("shared-group", "a-1")),
        ),
        runner.execute_flow(
            &bundle,
            digest,
            "concurrent-flow",
            json!({}),
            Some(make_event("shared-group", "a-2")),
        )
    );

    assert_eq!(r1.unwrap().flow_run.status, FlowRunStatus::Succeeded);
    assert_eq!(r2.unwrap().flow_run.status, FlowRunStatus::Succeeded);
    assert_eq!(backend.fake.peak_live_sandboxes(), 2);
}

#[tokio::test]
async fn explicit_cancel_flow_run_cascades_to_active_sandbox_with_user_cancelled() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let backend = ControlledSandbox::new(ControlMode::PauseAll);

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::new(backend.fake.clone()) as Arc<dyn SandboxBackend>,
        tmp.path().join("sandboxes"),
    );

    let bundle = make_bundle(ConcurrencyConflict::Allow, false);
    let digest = compute_bundle_digest(&bundle).unwrap();

    let started = backend.started_notify.notified();
    let r = runner.clone();
    let b = bundle.clone();
    let d = digest.clone();
    let task = tokio::spawn(async move {
        r.execute_flow(
            &b,
            d,
            "concurrent-flow",
            json!({}),
            Some(make_event("grp", "cancel-1")),
        )
        .await
        .unwrap()
    });
    tokio::time::timeout(Duration::from_secs(3), started)
        .await
        .unwrap();

    // Find the active run ID from StateStore and cancel it explicitly.
    let runs = state
        .list_flow_runs(ma_core::domain::ListFilter {
            flow_name: Some("concurrent-flow".to_owned()),
            status: Some(FlowRunStatus::Running),
            cursor: None,
            limit: 10,
        })
        .await
        .unwrap();
    let active_id = runs.items[0].id.clone();

    let cancelled_record = runner.cancel_flow_run(&active_id).await.unwrap();
    assert_eq!(cancelled_record.status, FlowRunStatus::Cancelled);
    assert_eq!(
        cancelled_record.failure_code,
        Some(FailureCode::UserCancelled)
    );

    let res = tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("run should abort promptly on explicit cancel")
        .unwrap();
    assert!(backend.fake.cancel_count() > 0);
    assert_eq!(res.flow_run.status, FlowRunStatus::Cancelled);
    assert_eq!(res.flow_run.failure_code, Some(FailureCode::UserCancelled));
}
