use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use ma_core::domain::{
    FailureClass, FailureCode, FlowRunStatus, InvocationStatus, ListFilter, TriggerEvent,
};
use ma_core::ids::{SandboxId, TriggerEventId};
use ma_core::manifest::{
    ActionApproval, AgentManifest, CliConfig, CliProfile, ConcurrencyConfig, ConcurrencyConflict,
    EgressPolicy, FlowManifest, FlowStep, ManifestBundle, OutputMode, ResourceLimits, StepKind,
    compute_bundle_digest,
};
use ma_core::traits::{
    AsyncStream, ObjectStore, SandboxBackend, SandboxHandle, SandboxSpec, StateStore, VmmError,
    VmmExitStatus,
};
use ma_flow::FlowRunner;
use ma_proto::{
    GuestControlMsg, HostControlMsg, MAX_CHUNK_LEN, MAX_CONTROL_FRAME_LEN, MAX_TRANSFER_FRAME_LEN,
    PORT_CONTROL, PORT_LOGS, PORT_TRANSFER, PROTOCOL_VERSION, TransferMsg,
    read_frame_limited_async, write_frame_limited_async,
};
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::sync::{Barrier, Notify, mpsc};

/// Deterministic in-process [`SandboxBackend`] speaking the exact 5-port CBOR protocol,
/// pausing selected invocations mid-`Exec` until released or cancelled via `HostControlMsg::Cancel`.
#[derive(Debug, Clone)]
struct ControlledSandboxBackend {
    mode: ControlMode,
    started_notify: Arc<Notify>,
    release_notify: Arc<Notify>,
    cancel_received: Arc<AtomicBool>,
    spawn_count: Arc<AtomicUsize>,
    active_count: Arc<AtomicUsize>,
    max_concurrent: Arc<AtomicUsize>,
    barrier: Option<Arc<Barrier>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlMode {
    /// Pause the first spawned sandbox mid-Exec until released or cancelled; subsequent sandboxes finish immediately.
    PauseFirstOnly,
    /// Pause every sandbox mid-Exec until released or cancelled.
    PauseAll,
    /// Synchronize two concurrent sandboxes on a barrier to prove parallel execution.
    BarrierTwo,
}

impl ControlledSandboxBackend {
    fn new(mode: ControlMode) -> Self {
        Self {
            mode,
            started_notify: Arc::new(Notify::new()),
            release_notify: Arc::new(Notify::new()),
            cancel_received: Arc::new(AtomicBool::new(false)),
            spawn_count: Arc::new(AtomicUsize::new(0)),
            active_count: Arc::new(AtomicUsize::new(0)),
            max_concurrent: Arc::new(AtomicUsize::new(0)),
            barrier: (mode == ControlMode::BarrierTwo).then(|| Arc::new(Barrier::new(2))),
        }
    }
}

struct ControlledHandle {
    id: SandboxId,
    ports: BTreeMap<u32, tokio::sync::Mutex<mpsc::UnboundedReceiver<Box<dyn AsyncStream>>>>,
    task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for ControlledHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlledHandle")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl SandboxHandle for ControlledHandle {
    fn id(&self) -> &SandboxId {
        &self.id
    }

    fn pid(&self) -> Option<u32> {
        None
    }

    async fn accept_port(&self, port: u32) -> Result<Box<dyn AsyncStream>, VmmError> {
        let rx_mtx = self
            .ports
            .get(&port)
            .ok_or_else(|| VmmError::invalid_input(format!("unsupported port {port}")))?;
        rx_mtx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| VmmError::backend(format!("port {port} closed")))
    }

    async fn stop(&self, grace: Duration) -> Result<VmmExitStatus, VmmError> {
        if let Some(handle) = self.task.lock().await.take() {
            let _ = tokio::time::timeout(grace, handle).await;
        }
        Ok(VmmExitStatus {
            exit_code: Some(0),
            signal: None,
            oom_killed: false,
        })
    }

    async fn destroy(&self) -> Result<(), VmmError> {
        if let Some(handle) = self.task.lock().await.take() {
            handle.abort();
        }
        Ok(())
    }
}

#[async_trait]
impl SandboxBackend for ControlledSandboxBackend {
    fn name(&self) -> &'static str {
        "controlled-fake"
    }

    #[expect(
        clippy::too_many_lines,
        reason = "deterministic test sandbox speaking the full 5-port CBOR handshake with pause/cancel control"
    )]
    async fn spawn(&self, spec: SandboxSpec) -> Result<Box<dyn SandboxHandle>, VmmError> {
        let idx = self.spawn_count.fetch_add(1, Ordering::SeqCst);
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel::<Box<dyn AsyncStream>>();
        let (logs_tx, logs_rx) = mpsc::unbounded_channel::<Box<dyn AsyncStream>>();
        let (xfer_tx, xfer_rx) = mpsc::unbounded_channel::<Box<dyn AsyncStream>>();

        let mut ports = BTreeMap::new();
        ports.insert(PORT_CONTROL, tokio::sync::Mutex::new(ctrl_rx));
        ports.insert(PORT_LOGS, tokio::sync::Mutex::new(logs_rx));
        ports.insert(PORT_TRANSFER, tokio::sync::Mutex::new(xfer_rx));

        let backend = self.clone();
        let should_pause = match self.mode {
            ControlMode::PauseFirstOnly => idx == 0,
            ControlMode::PauseAll => true,
            ControlMode::BarrierTwo => false,
        };

        let task = tokio::spawn(async move {
            let cur = backend.active_count.fetch_add(1, Ordering::SeqCst) + 1;
            backend.max_concurrent.fetch_max(cur, Ordering::SeqCst);

            let (host_ctrl, mut guest_ctrl) = tokio::io::duplex(64 * 1024);
            if ctrl_tx.send(Box::new(host_ctrl)).is_err() {
                backend.active_count.fetch_sub(1, Ordering::SeqCst);
                return;
            }
            let _ = write_frame_limited_async(
                &mut guest_ctrl,
                &GuestControlMsg::Ready {
                    protocol_version: PROTOCOL_VERSION,
                    uptime_ms: 1,
                },
                MAX_CONTROL_FRAME_LEN,
            )
            .await;

            loop {
                let Ok(msg) = read_frame_limited_async::<_, HostControlMsg>(
                    &mut guest_ctrl,
                    MAX_CONTROL_FRAME_LEN,
                )
                .await
                else {
                    break;
                };
                match msg {
                    HostControlMsg::Prepare { .. } => {
                        let _ = write_frame_limited_async(
                            &mut guest_ctrl,
                            &GuestControlMsg::Prepared { proxy_port: None },
                            MAX_CONTROL_FRAME_LEN,
                        )
                        .await;
                    }
                    HostControlMsg::Stage { .. } => {
                        let (host_tx, mut guest_tx) = tokio::io::duplex(64 * 1024);
                        if xfer_tx.send(Box::new(host_tx)).is_err() {
                            break;
                        }
                        while let Ok(tmsg) = read_frame_limited_async::<_, TransferMsg>(
                            &mut guest_tx,
                            MAX_TRANSFER_FRAME_LEN,
                        )
                        .await
                        {
                            if matches!(tmsg, TransferMsg::TransferDone { .. }) {
                                break;
                            }
                        }
                        let _ = write_frame_limited_async(
                            &mut guest_ctrl,
                            &GuestControlMsg::Staged,
                            MAX_CONTROL_FRAME_LEN,
                        )
                        .await;
                    }
                    HostControlMsg::Exec { .. } => {
                        let (host_logs, guest_logs) = tokio::io::duplex(64 * 1024);
                        if logs_tx.send(Box::new(host_logs)).is_err() {
                            break;
                        }
                        if let Some(barrier) = &backend.barrier {
                            let _ =
                                tokio::time::timeout(Duration::from_secs(3), barrier.wait()).await;
                        }
                        if should_pause {
                            backend.started_notify.notify_waiters();
                            tokio::select! {
                                () = backend.release_notify.notified() => {
                                    drop(guest_logs);
                                    let _ = write_frame_limited_async(
                                        &mut guest_ctrl,
                                        &GuestControlMsg::Exited { exit_code: Some(0), signal: None },
                                        MAX_CONTROL_FRAME_LEN,
                                    ).await;
                                }
                                frame = read_frame_limited_async::<_, HostControlMsg>(&mut guest_ctrl, MAX_CONTROL_FRAME_LEN) => {
                                    if matches!(frame, Ok(HostControlMsg::Cancel { .. })) {
                                        backend.cancel_received.store(true, Ordering::SeqCst);
                                    }
                                    drop(guest_logs);
                                    let _ = write_frame_limited_async(
                                        &mut guest_ctrl,
                                        &GuestControlMsg::Exited { exit_code: None, signal: Some(15) },
                                        MAX_CONTROL_FRAME_LEN,
                                    ).await;
                                    break;
                                }
                            }
                        } else {
                            drop(guest_logs);
                            let _ = write_frame_limited_async(
                                &mut guest_ctrl,
                                &GuestControlMsg::Exited {
                                    exit_code: Some(0),
                                    signal: None,
                                },
                                MAX_CONTROL_FRAME_LEN,
                            )
                            .await;
                        }
                    }
                    HostControlMsg::Harvest { include_output, .. } => {
                        let (host_tx, mut guest_tx) = tokio::io::duplex(64 * 1024);
                        if xfer_tx.send(Box::new(host_tx)).is_err() {
                            break;
                        }
                        let mut file_count = 0;
                        let mut total_bytes = 0;
                        if include_output {
                            let bytes = br#"{"ok":true}"#.to_vec();
                            let sha = hex::encode(Sha256::digest(&bytes));
                            let _ = write_frame_limited_async(
                                &mut guest_tx,
                                &TransferMsg::HarvestFileStart {
                                    path: "output.json".to_owned(),
                                    size_bytes: bytes.len() as u64,
                                },
                                MAX_TRANSFER_FRAME_LEN,
                            )
                            .await;
                            for chunk in bytes.chunks(MAX_CHUNK_LEN) {
                                let _ = write_frame_limited_async(
                                    &mut guest_tx,
                                    &TransferMsg::Chunk {
                                        data: chunk.to_vec(),
                                    },
                                    MAX_TRANSFER_FRAME_LEN,
                                )
                                .await;
                            }
                            let _ = write_frame_limited_async(
                                &mut guest_tx,
                                &TransferMsg::FileEnd { sha256: sha },
                                MAX_TRANSFER_FRAME_LEN,
                            )
                            .await;
                            file_count = 1;
                            total_bytes = bytes.len() as u64;
                        }
                        let _ = write_frame_limited_async(
                            &mut guest_tx,
                            &TransferMsg::TransferDone {
                                file_count,
                                total_bytes,
                            },
                            MAX_TRANSFER_FRAME_LEN,
                        )
                        .await;
                        drop(guest_tx);
                        let _ = write_frame_limited_async(
                            &mut guest_ctrl,
                            &GuestControlMsg::Harvested {
                                partial: false,
                                file_count,
                                total_bytes,
                            },
                            MAX_CONTROL_FRAME_LEN,
                        )
                        .await;
                    }
                    HostControlMsg::Cancel { .. } => {
                        backend.cancel_received.store(true, Ordering::SeqCst);
                        break;
                    }
                    HostControlMsg::Shutdown => break,
                }
            }
            backend.active_count.fetch_sub(1, Ordering::SeqCst);
        });

        Ok(Box::new(ControlledHandle {
            id: spec.sandbox_id,
            ports,
            task: tokio::sync::Mutex::new(Some(task)),
        }))
    }

    async fn reap_orphans(&self, _runtime_dir: &Path) -> Result<u32, VmmError> {
        Ok(0)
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
    let backend = Arc::new(ControlledSandboxBackend::new(ControlMode::PauseFirstOnly));

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::clone(&backend) as Arc<dyn SandboxBackend>,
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
        backend.cancel_received.load(Ordering::SeqCst),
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
    let backend = Arc::new(ControlledSandboxBackend::new(ControlMode::PauseFirstOnly));

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::clone(&backend) as Arc<dyn SandboxBackend>,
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
    assert_eq!(backend.spawn_count.load(Ordering::SeqCst), 1);

    // Release Run 1 -> Run 1 finishes, then Run 2 acquires the group lock and succeeds.
    backend.release_notify.notify_waiters();
    let (res1, res2) = tokio::join!(t1, t2);
    assert_eq!(res1.unwrap().flow_run.status, FlowRunStatus::Succeeded);
    assert_eq!(res2.unwrap().flow_run.status, FlowRunStatus::Succeeded);
    assert_eq!(backend.max_concurrent.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn allow_concurrency_runs_overlapping_runs_in_parallel() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let backend = Arc::new(ControlledSandboxBackend::new(ControlMode::BarrierTwo));

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::clone(&backend) as Arc<dyn SandboxBackend>,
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
    assert_eq!(backend.max_concurrent.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn explicit_cancel_flow_run_cascades_to_active_sandbox_with_user_cancelled() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let backend = Arc::new(ControlledSandboxBackend::new(ControlMode::PauseAll));

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::clone(&backend) as Arc<dyn SandboxBackend>,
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
    assert!(backend.cancel_received.load(Ordering::SeqCst));
    assert_eq!(res.flow_run.status, FlowRunStatus::Cancelled);
    assert_eq!(res.flow_run.failure_code, Some(FailureCode::UserCancelled));
}
