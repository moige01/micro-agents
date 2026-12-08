#[path = "common/registry.rs"]
mod registry;

use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use chrono::Utc;
use ma_core::config::{SchedulerConfig, VmmConfig, WorkspacesConfig};
use ma_core::domain::{FailureClass, FailureCode, FlowRunRecord, FlowRunStatus, InvocationStatus};
use ma_core::ids::{BundleDigest, FlowRunId, InvocationId};
use ma_core::manifest::{ConcurrencyConflict, OutputMode};
use ma_core::traits::StateStore;
use ma_proto::WorkspaceMode;
use ma_scheduler::breaker::BreakerState;
use ma_scheduler::budget::{PriorityTier, ResourceRequest};
use ma_scheduler::lifecycle::ExecutionRequest;
use ma_scheduler::queue_store::{QueueItemStatus, SchedulerQueueStore};
use ma_scheduler::scheduler::{SandboxScheduler, ScheduledInvocationRequest, SchedulerDeps};
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::fake::{FakeGuestScenario, FakeSandboxBackend};
use ma_vmm::probe::FakeResourceProbe;
use ma_workspace::block_builder::ArchiveBlockBuilder;
use ma_workspace::oci::{OciCacheConfig, OciImageCache};
use ma_workspace::preparer::WorkspacePreReservationPreparer;
use ma_workspace::workspace::{WorkspaceCache, WorkspaceCacheConfig};
use registry::{ManifestGate, MockRegistry, build_gzip_layer, make_manifest};
use serde_json::json;
use tempfile::TempDir;

/// Upper bound for any single wait in this test; generous so slow CI hosts do not flake.
const WAIT_LIMIT: Duration = Duration::from_secs(10);

fn make_exec_request(
    flow_run_id: FlowRunId,
    image: String,
    workspace_spec: Option<serde_json::Value>,
) -> ScheduledInvocationRequest {
    ScheduledInvocationRequest {
        execution: ExecutionRequest {
            invocation_id: InvocationId::new(),
            flow_run_id,
            parent_invocation_id: None,
            step_id: "review".to_owned(),
            agent_name: "code-reviewer".to_owned(),
            agent_version: "1.0.0".to_owned(),
            image,
            resources: ResourceRequest {
                vcpus: 1,
                memory_mib: 512,
                scratch_disk_mib: 256,
            },
            output_mode: OutputMode::File,
            output_schema: json!({"type": "object"}),
            input_json: json!({"ok": true}),
            rendered_prompt: "review".to_owned(),
            command: "claude".to_owned(),
            args: Vec::new(),
            env: Vec::new(),
            workdir: "/workspace".to_owned(),
            execution_timeout: Duration::from_secs(10),
            workspace_mode: WorkspaceMode::ReadOnly,
            workspace_block_path: None,
            egress_enabled: false,
            attempt: 1,
            queue_wait_ms: 0,
            image_prep_ms: 0,
            workspace_prep_ms: 0,
        },
        flow_name: "pr-review".to_owned(),
        priority: PriorityTier::Normal,
        concurrency_key: None,
        on_conflict: ConcurrencyConflict::Allow,
        workspace_spec,
    }
}

async fn insert_run(state: &SqliteStateStore, id: &FlowRunId) {
    state
        .insert_flow_run(FlowRunRecord {
            id: id.clone(),
            flow_name: "pr-review".to_owned(),
            bundle_digest: BundleDigest::from_hex("1".repeat(64)).unwrap(),
            trigger_event_id: None,
            status: FlowRunStatus::Running,
            concurrency_key: None,
            input_json: json!({}),
            output_json: None,
            failure_class: None,
            failure_code: None,
            error_message: None,
            trace_id: "0123456789abcdef0123456789abcdef".to_owned(),
            created_at: Utc::now(),
            started_at: Some(Utc::now()),
            finished_at: None,
        })
        .await
        .unwrap();
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end scheduler + OCI registry + workspace prep coalescing and breaker isolation test"
)]
#[tokio::test]
async fn scheduler_coalesces_pre_reservation_prep_without_holding_ram_leases() {
    let (l_digest, l_bytes) = build_gzip_layer(&[(
        "etc/rootfs.txt",
        b"agent rootfs
",
    )]);
    let (m_digest, m_bytes) = make_manifest(&[(&l_digest, l_bytes.len())]);
    let mut manifests = BTreeMap::new();
    manifests.insert(m_digest.clone(), m_bytes);
    let mut blobs = BTreeMap::new();
    blobs.insert(l_digest, l_bytes);

    let gate = ManifestGate::default();
    let mut registry = MockRegistry::new(manifests, blobs);
    registry.gate = Some(gate.clone());
    let manifest_fetches = Arc::clone(&registry.manifest_fetches);
    let addr = registry.serve().await;

    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    fs::create_dir_all(&runtime_dir).unwrap();

    let local_repo = tmp.path().join("local-repo");
    fs::create_dir_all(&local_repo).unwrap();
    fs::write(local_repo.join("lib.rs"), b"pub fn review() {}\n").unwrap();

    let mut oci_cfg = OciCacheConfig::new(runtime_dir.join("images"));
    oci_cfg.allow_insecure_http = true;
    let oci_cache = OciImageCache::with_builder(oci_cfg, Arc::new(ArchiveBlockBuilder)).unwrap();

    let mut ws_cfg = WorkspaceCacheConfig::from_runtime_config(
        runtime_dir.join("workspaces"),
        &WorkspacesConfig::default(),
    );
    ws_cfg.allow_insecure_http_git = true;
    let ws_cache =
        WorkspaceCache::with_dependencies(ws_cfg, Arc::new(ArchiveBlockBuilder), None).unwrap();

    let preparer = Arc::new(WorkspacePreReservationPreparer::new(oci_cache, ws_cache));

    let state_db = runtime_dir.join("state").join("runtime.db");
    let state = Arc::new(SqliteStateStore::open(&state_db).unwrap());
    let queue_db = state_db.clone();
    let state_ref = Arc::clone(&state);
    let objects = Arc::new(LocalFsObjectStore::new(runtime_dir.join("objects")).unwrap());
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"verdict":"approve"}"#.to_vec()),
        ..FakeGuestScenario::default()
    }));
    let probe = Arc::new(FakeResourceProbe::with_capacity(4 * 1024, 4, 20 * 1024));

    let scheduler = SandboxScheduler::start(SchedulerDeps {
        runtime_dir: runtime_dir.clone(),
        state_db_path: state_db,
        scheduler_config: SchedulerConfig {
            max_infra_retries: 0,
            ..SchedulerConfig::default()
        },
        vmm_config: VmmConfig::default(),
        backend,
        probe,
        state,
        objects,
        preparer,
        breaker_cooldown: Duration::from_secs(30),
        dispatch_poll_interval: Duration::from_millis(10),
        max_sandboxes_per_flow: None,
    })
    .unwrap();

    let image_ref = format!("{addr}/acme/claude@{m_digest}");
    let run1 = FlowRunId::new();
    let run2 = FlowRunId::new();
    let bad_run = FlowRunId::new();
    insert_run(&state_ref, &run1).await;
    insert_run(&state_ref, &run2).await;
    insert_run(&state_ref, &bad_run).await;
    let ws1 = json!({
        "source": "local_path",
        "path": local_repo.to_string_lossy(),
        "mode": "read_only",
        "flow_run_id": run1.as_str()
    });
    let ws2 = json!({
        "source": "local_path",
        "path": local_repo.to_string_lossy(),
        "mode": "read_only",
        "flow_run_id": run2.as_str()
    });

    let h1 = scheduler
        .submit(make_exec_request(run1, image_ref.clone(), Some(ws1)))
        .await
        .unwrap();
    let h2 = scheduler
        .submit(make_exec_request(run2, image_ref.clone(), Some(ws2)))
        .await
        .unwrap();

    // Wait until the single-flight OCI pull reaches the mock registry.
    tokio::time::timeout(WAIT_LIMIT, gate.entered.notified())
        .await
        .expect("OCI pull never reached the gated registry");
    // Wait until both invocations are in pre-reservation prep while the registry is still gated.
    let queue = SchedulerQueueStore::open(&queue_db).unwrap();
    let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    while queue
        .list_by_statuses(&[QueueItemStatus::Preparing])
        .unwrap()
        .len()
        < 2
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "both invocations must enter pre-reservation prep"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // INVARIANT: ZERO Sandbox RAM leases are held while pre-reservation prep is running!
    let snap = scheduler.snapshot();
    assert_eq!(snap.active_sandboxes, 0);
    assert_eq!(snap.used_memory_mib, 0);

    // Release the mock registry so both coalesced invocations finish prep & run.
    gate.release.send_replace(true);

    let res1 = tokio::time::timeout(WAIT_LIMIT, h1.wait())
        .await
        .expect("first invocation never finished")
        .unwrap();
    let res2 = tokio::time::timeout(WAIT_LIMIT, h2.wait())
        .await
        .expect("second invocation never finished")
        .unwrap();

    assert_eq!(res1.invocation.status, InvocationStatus::Succeeded);
    assert_eq!(res2.invocation.status, InvocationStatus::Succeeded);
    assert_eq!(
        manifest_fetches.load(Ordering::SeqCst),
        1,
        "concurrent invocations must coalesce OCI pull into a single registry fetch"
    );
    assert!(res1.invocation.phase_timings.image_prep_ms.is_some());
    assert!(res1.invocation.phase_timings.workspace_prep_ms.is_some());
    assert!(res2.invocation.phase_timings.image_prep_ms.is_some());
    assert!(res2.invocation.phase_timings.workspace_prep_ms.is_some());

    // Failing OCI image pull fails with (infra, image_prep_failed) and NEVER trips spawn_breaker!
    // The registry latch is already open, so the missing-image manifest fetch answers 404 at once.
    let bad_img = format!("{addr}/acme/missing@sha256:{}", "a".repeat(64));
    let bad_handle = scheduler
        .submit(make_exec_request(bad_run, bad_img, None))
        .await
        .unwrap();
    let bad_res = tokio::time::timeout(WAIT_LIMIT, bad_handle.wait())
        .await
        .expect("missing-image invocation never finished")
        .unwrap();
    assert_eq!(bad_res.invocation.status, InvocationStatus::Failed);
    assert_eq!(bad_res.invocation.failure_class, Some(FailureClass::Infra));
    assert_eq!(
        bad_res.invocation.failure_code,
        Some(FailureCode::ImagePrepFailed)
    );
    assert_eq!(
        scheduler.snapshot().spawn_breaker_state,
        BreakerState::Closed
    );

    scheduler.shutdown_handle().drain().await.unwrap();
}
