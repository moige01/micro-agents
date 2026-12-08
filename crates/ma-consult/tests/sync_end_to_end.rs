#![expect(
    clippy::too_many_lines,
    reason = "end-to-end sync consultation scenarios against FakeSandboxBackend and WorkspaceCache"
)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use ma_consult::router::CallerContext;
use ma_consult::test_util::{
    ResolvedFlow, agent, binding, exchange, pr_review_flow, reviewer_agent, rpc,
    seed_parent_invocation, temp_stores,
};
use ma_core::domain::{FailureClass, FailureCode, InvocationStatus};
use ma_core::ids::InvocationId;
use ma_core::manifest::{
    AgentManifest, CliConfig, FlowConsultationBinding, InheritWorkspace, OutputMode,
};
use ma_core::traits::{SandboxBackend, SandboxHandle, SandboxSpec, VmmError};
use ma_proto::{
    ConsultRequest, ConsultResponse, MAX_CHUNK_LEN, MAX_CONSULT_FRAME_LEN, WorkspaceMode,
    read_frame_limited_async, write_frame_limited_async,
};
use ma_vmm::fake::{FakeGuestScenario, FakeSandboxBackend};
use ma_workspace::block_builder::{ArchiveBlockBuilder, BlockImageBuilder};
use ma_workspace::workspace::{
    GitWorkspaceRequest, SubmodulePolicy, WorkspaceCache, WorkspaceCacheConfig,
    WorkspacePrepRequest,
};
use parking_lot::Mutex;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

struct SpySandboxBackend {
    inner: FakeSandboxBackend,
    specs: Mutex<Vec<SandboxSpec>>,
    fail_first_n_spawns: AtomicUsize,
}

impl SpySandboxBackend {
    fn new(inner: FakeSandboxBackend) -> Self {
        Self {
            inner,
            specs: Mutex::new(Vec::new()),
            fail_first_n_spawns: AtomicUsize::new(0),
        }
    }

    fn with_transient_spawn_failures(inner: FakeSandboxBackend, fail_first_n: usize) -> Self {
        Self {
            inner,
            specs: Mutex::new(Vec::new()),
            fail_first_n_spawns: AtomicUsize::new(fail_first_n),
        }
    }

    fn recorded_specs(&self) -> Vec<SandboxSpec> {
        self.specs.lock().clone()
    }
}

#[async_trait]
impl SandboxBackend for SpySandboxBackend {
    fn name(&self) -> &'static str {
        "spy-fake"
    }

    async fn spawn(&self, spec: SandboxSpec) -> Result<Box<dyn SandboxHandle>, VmmError> {
        self.specs.lock().push(spec.clone());
        let remaining = self.fail_first_n_spawns.load(Ordering::SeqCst);
        if remaining > 0
            && self
                .fail_first_n_spawns
                .compare_exchange(remaining, remaining - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            return Err(VmmError::backend("transient VMM spawn error"));
        }
        self.inner.spawn(spec).await
    }

    async fn reap_orphans(&self, runtime_dir: &Path) -> Result<u32, VmmError> {
        self.inner.reap_orphans(runtime_dir).await
    }
}

fn sheriff_manifest(output_mode: OutputMode) -> AgentManifest {
    let base = agent("sheriff");
    AgentManifest {
        description: "Security specialist".to_owned(),
        cli: CliConfig {
            output_mode,
            ..base.cli.clone()
        },
        input_schema: json!({
            "type": "object",
            "required": ["suspect_paths", "concern"],
            "properties": {
                "suspect_paths": { "type": "array", "items": { "type": "string" } },
                "concern": { "type": "string" }
            }
        }),
        output_schema: json!({
            "type": "object",
            "required": ["severity", "blocking"],
            "properties": {
                "severity": { "type": "string" },
                "blocking": { "type": "boolean" },
                "note": { "type": "string" }
            }
        }),
        prompt_template: "Audit {{ input.concern }}".to_owned(),
        ..base
    }
}

/// Resolves the reviewer + sheriff bundle whose sync `sheriff` binding uses `inherit_workspace`.
fn resolve(inherit_workspace: InheritWorkspace, sheriff_output: OutputMode) -> ResolvedFlow {
    let sheriff = FlowConsultationBinding {
        inherit_workspace,
        ..binding("sheriff@^1.0", &["sync"])
    };
    ResolvedFlow::new(
        vec![reviewer_agent(&["sync"]), sheriff_manifest(sheriff_output)],
        pr_review_flow([("sheriff".to_owned(), sheriff)].into(), &["sheriff"]),
    )
}

#[tokio::test]
async fn sync_consultation_shares_ro_workspace_zero_copy_and_scrubs_stdout_json() {
    let stores = temp_stores();
    let (dir, state) = (stores.dir.path(), &stores.state);
    let (flow_run_id, parent_id) = seed_parent_invocation(state.as_ref()).await;

    // Seed a deterministic RO Workspace block image in WorkspaceCache so prepare() returns a real
    // ref-counted WorkspaceLease without requiring an external git network server.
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
    std::fs::write(
        src_dir.join("auth.rs"),
        "pub fn verify() -> bool { false }\n",
    )
    .unwrap();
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
    let parent_lease = ws_cache
        .prepare(&WorkspacePrepRequest::Git(git_req))
        .await
        .unwrap();
    assert_eq!(parent_lease.ref_count(), 1);
    let expected_ws_path = parent_lease.image_path().to_path_buf();

    let started = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let fake = FakeSandboxBackend::new(FakeGuestScenario {
        // Sheriff emits Claude stdout_json envelope containing a ma_sec_* Sentinel Token!
        stdout_lines: vec![
            json!({
                "type": "result",
                "structured_output": {
                    "severity": "high",
                    "blocking": true,
                    "note": "leaked ma_sec_secret12345"
                }
            })
            .to_string(),
        ],
        hold_gate: Some(Arc::clone(&gate)),
        on_exec_started: Some(Arc::clone(&started)),
        ..FakeGuestScenario::default()
    });
    let spy = Arc::new(SpySandboxBackend::new(fake.clone()));

    let router = stores.router(Arc::clone(&spy) as Arc<dyn SandboxBackend>);

    let resolved = resolve(InheritWorkspace::ReadOnlyBase, OutputMode::StdoutJson);

    let caller = CallerContext {
        workspace_lease: Some(parent_lease.clone()),
        ..resolved.caller(flow_run_id.clone(), parent_id.clone())
    };

    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let r = router.clone();
    let router_task = tokio::spawn(async move {
        r.handle_stream(caller, Box::new(server)).await;
    });

    write_frame_limited_async(
        &mut client,
        &ConsultRequest::InvokeSync {
            target: "sheriff".to_owned(),
            input_json: json!({
                "suspect_paths": ["auth.rs"],
                "concern": "Always returns false"
            })
            .to_string(),
            idempotency_key: Some("sync-1".to_owned()),
            timeout_ms: Some(30_000),
            attachment_count: 0,
        },
        MAX_CONSULT_FRAME_LEN,
    )
    .await
    .unwrap();

    // Wait until sheriff Sandbox is actively executing: WorkspaceLease ref_count MUST be incremented!
    started.notified().await;
    assert_eq!(
        parent_lease.ref_count(),
        3,
        "parent_lease + caller.workspace_lease + child launch lease must share the same RO block"
    );
    gate.notify_waiters();

    let resp: ConsultResponse = read_frame_limited_async(&mut client, MAX_CONSULT_FRAME_LEN)
        .await
        .unwrap();
    router_task.await.unwrap();

    // After sheriff exits and caller dropped, only parent_lease holds ref_count == 1.
    assert_eq!(parent_lease.ref_count(), 1);

    let (child_inv_id, output_json) = match resp {
        ConsultResponse::SyncResult {
            invocation_id,
            output_json,
            ..
        } => (invocation_id, output_json),
        other => panic!("expected SyncResult, got {other:?}"),
    };
    let parsed: serde_json::Value = serde_json::from_str(&output_json).unwrap();
    assert_eq!(parsed["severity"], "high");
    assert_eq!(parsed["blocking"], true);
    assert_eq!(parsed["note"], "leaked [REDACTED_SENTINEL]");

    // Verify exact same RO workspace block path mounted zero-copy and NO mcp-config.json on sheriff.
    let specs = spy.recorded_specs();
    assert_eq!(specs.len(), 1);
    assert_eq!(
        specs[0].workspace_block_path.as_deref(),
        Some(expected_ws_path.as_path())
    );
    assert_eq!(specs[0].workspace_mode, WorkspaceMode::ReadOnly);

    let staged = fake.staged_files_for(&specs[0].sandbox_id).unwrap();
    assert!(staged.contains_key("input.json"));
    assert!(staged.contains_key("prompt.md"));
    assert!(staged.contains_key("runtime/output-schema.json"));
    assert!(
        !staged.contains_key("runtime/mcp-config.json"),
        "sheriff has 0 consultation targets so mcp-config.json must be omitted"
    );

    // Verify parent->child lineage persisted in SQLite!
    let invocations = state.list_invocations_for_run(&flow_run_id).await.unwrap();
    let child_row = invocations
        .iter()
        .find(|i| i.id.as_str() == child_inv_id)
        .expect("child invocation must be persisted in SQLite");
    assert_eq!(child_row.parent_invocation_id.as_ref(), Some(&parent_id));
    assert_eq!(child_row.status, InvocationStatus::Succeeded);
}

#[tokio::test]
async fn streams_multi_chunk_attachments_and_downloads_callee_artifacts_via_fetch_artifact() {
    let stores = temp_stores();
    let state = &stores.state;
    let (flow_run_id, parent_id) = seed_parent_invocation(state.as_ref()).await;

    // Large > 256 KiB attachment & artifact to exercise multi-chunk CBOR streaming!
    let attach_bytes: Vec<u8> = (0..(MAX_CHUNK_LEN + 40_000))
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let attach_sha = hex::encode(Sha256::digest(&attach_bytes));

    let artifact_bytes: Vec<u8> = (0..(MAX_CHUNK_LEN + 12_345))
        .map(|i| u8::try_from((i * 7) % 251).unwrap())
        .collect();
    let artifact_sha = hex::encode(Sha256::digest(&artifact_bytes));

    let fake = FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(
            json!({ "severity": "low", "blocking": false })
                .to_string()
                .into_bytes(),
        ),
        artifacts: vec![(
            "artifacts/audit-report.bin".to_owned(),
            artifact_bytes.clone(),
        )],
        ..FakeGuestScenario::default()
    });
    let spy = Arc::new(SpySandboxBackend::new(fake.clone()));
    let router = stores.router(Arc::clone(&spy) as Arc<dyn SandboxBackend>);

    let resolved = resolve(InheritWorkspace::None, OutputMode::File);
    let caller = resolved.caller(flow_run_id, parent_id);

    // 1. InvokeSync with multi-chunk attachment.
    let (mut client, server) = tokio::io::duplex(256 * 1024);
    let r = router.clone();
    let c = caller.clone();
    let handle = tokio::spawn(async move {
        r.handle_stream(c, Box::new(server)).await;
    });

    write_frame_limited_async(
        &mut client,
        &ConsultRequest::InvokeSync {
            target: "sheriff".to_owned(),
            input_json: json!({ "suspect_paths": ["a.rs"], "concern": "check" }).to_string(),
            idempotency_key: None,
            timeout_ms: None,
            attachment_count: 1,
        },
        MAX_CONSULT_FRAME_LEN,
    )
    .await
    .unwrap();
    write_frame_limited_async(
        &mut client,
        &ConsultRequest::AttachStart {
            path: "large.patch".to_owned(),
            size_bytes: attach_bytes.len() as u64,
        },
        MAX_CONSULT_FRAME_LEN,
    )
    .await
    .unwrap();
    for chunk in attach_bytes.chunks(MAX_CHUNK_LEN) {
        write_frame_limited_async(
            &mut client,
            &ConsultRequest::AttachChunk {
                data: chunk.to_vec(),
            },
            MAX_CONSULT_FRAME_LEN,
        )
        .await
        .unwrap();
    }
    write_frame_limited_async(
        &mut client,
        &ConsultRequest::AttachEnd { sha256: attach_sha },
        MAX_CONSULT_FRAME_LEN,
    )
    .await
    .unwrap();

    let resp: ConsultResponse = read_frame_limited_async(&mut client, MAX_CONSULT_FRAME_LEN)
        .await
        .unwrap();
    handle.await.unwrap();

    let (child_inv_id, artifacts) = match resp {
        ConsultResponse::SyncResult {
            invocation_id,
            artifacts,
            ..
        } => (invocation_id, artifacts),
        other => panic!("expected SyncResult, got {other:?}"),
    };
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].name, "audit-report.bin");
    assert_eq!(artifacts[0].sha256, artifact_sha);

    // Verify child Sandbox received exact attachment under /run/inputs/large.patch!
    let specs = spy.recorded_specs();
    assert_eq!(specs[0].workspace_mode, WorkspaceMode::None);
    let staged = fake.staged_files_for(&specs[0].sandbox_id).unwrap();
    assert_eq!(staged.get("inputs/large.patch"), Some(&attach_bytes));

    // 2. Download callee Artifact via FetchArtifact over Port 5003.
    let (mut fetch_client, fetch_server) = tokio::io::duplex(256 * 1024);
    let r2 = router.clone();
    let c2 = caller.clone();
    let fetch_handle = tokio::spawn(async move {
        r2.handle_stream(c2, Box::new(fetch_server)).await;
    });
    write_frame_limited_async(
        &mut fetch_client,
        &ConsultRequest::FetchArtifact {
            invocation_id: child_inv_id,
            artifact_id: "audit-report.bin".to_owned(),
        },
        MAX_CONSULT_FRAME_LEN,
    )
    .await
    .unwrap();

    let start: ConsultResponse = read_frame_limited_async(&mut fetch_client, MAX_CONSULT_FRAME_LEN)
        .await
        .unwrap();
    assert!(matches!(
        start,
        ConsultResponse::ArtifactStart { ref name, size_bytes, .. }
            if name == "audit-report.bin" && size_bytes == artifact_bytes.len() as u64
    ));

    let mut downloaded = Vec::new();
    let end_sha = loop {
        match read_frame_limited_async::<_, ConsultResponse>(
            &mut fetch_client,
            MAX_CONSULT_FRAME_LEN,
        )
        .await
        .unwrap()
        {
            ConsultResponse::ArtifactChunk { data } => downloaded.extend_from_slice(&data),
            ConsultResponse::ArtifactEnd { sha256 } => break sha256,
            other => panic!("unexpected frame during FetchArtifact: {other:?}"),
        }
    };
    fetch_handle.await.unwrap();
    assert_eq!(downloaded, artifact_bytes);
    assert_eq!(end_sha, artifact_sha);
}

#[tokio::test]
async fn stream_eof_on_invoke_sync_immediately_cancels_child_invocation() {
    let stores = temp_stores();
    let state = &stores.state;
    let (flow_run_id, parent_id) = seed_parent_invocation(state.as_ref()).await;

    let started = Arc::new(Notify::new());
    let hold_gate = Arc::new(Notify::new());
    let fake = FakeSandboxBackend::new(FakeGuestScenario {
        hold_gate: Some(Arc::clone(&hold_gate)),
        on_exec_started: Some(Arc::clone(&started)),
        ..FakeGuestScenario::default()
    });
    let router = stores.router(Arc::new(fake.clone()));

    let resolved = resolve(InheritWorkspace::None, OutputMode::File);
    let caller = resolved.caller(flow_run_id.clone(), parent_id.clone());

    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let r = router.clone();
    let router_task = tokio::spawn(async move {
        r.handle_stream(caller, Box::new(server)).await;
    });

    write_frame_limited_async(
        &mut client,
        &ConsultRequest::InvokeSync {
            target: "sheriff".to_owned(),
            input_json: json!({ "suspect_paths": ["a.rs"], "concern": "slow" }).to_string(),
            idempotency_key: None,
            timeout_ms: None,
            attachment_count: 0,
        },
        MAX_CONSULT_FRAME_LEN,
    )
    .await
    .unwrap();

    // Wait until callee Sandbox has started executing, then drop caller stream (EOF!).
    started.notified().await;
    drop(client);

    // Router must cancel child immediately and finish without waiting on hold_gate!
    tokio::time::timeout(Duration::from_secs(5), router_task)
        .await
        .expect("stream EOF must cancel child immediately")
        .unwrap();

    assert_eq!(fake.destroy_count(), 1);
    let invocations = state.list_invocations_for_run(&flow_run_id).await.unwrap();
    let child = invocations
        .iter()
        .find(|inv| inv.parent_invocation_id.as_ref() == Some(&parent_id))
        .expect("cancelled child must be persisted");
    assert_eq!(child.status, InvocationStatus::Cancelled);
    assert_eq!(child.failure_class, Some(FailureClass::Cancelled));
}

#[tokio::test]
async fn callee_infra_retry_succeeds_transparently_and_non_zero_exit_returns_non_fatal_error() {
    let stores = temp_stores();
    let state = &stores.state;
    let (flow_run_id, parent_id) = seed_parent_invocation(state.as_ref()).await;

    // 1. First spawn fails with transient infra fault; max_infra_retries=1 retries transparently!
    let fake_ok = FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(
            json!({ "severity": "none", "blocking": false })
                .to_string()
                .into_bytes(),
        ),
        ..FakeGuestScenario::default()
    });
    let spy_retry = Arc::new(SpySandboxBackend::with_transient_spawn_failures(fake_ok, 1));
    let router_retry = stores.router(Arc::clone(&spy_retry) as Arc<dyn SandboxBackend>);

    let resolved = resolve(InheritWorkspace::None, OutputMode::File);
    let caller = resolved.caller(flow_run_id.clone(), parent_id.clone());

    let resp1 = rpc(
        &router_retry,
        caller.clone(),
        &ConsultRequest::InvokeSync {
            target: "sheriff".to_owned(),
            input_json: json!({ "suspect_paths": ["x.rs"], "concern": "retry" }).to_string(),
            idempotency_key: None,
            timeout_ms: None,
            attachment_count: 0,
        },
    )
    .await;
    assert!(matches!(resp1, ConsultResponse::SyncResult { .. }));
    assert_eq!(spy_retry.recorded_specs().len(), 2);

    // 2. Non-zero callee exit returns structured non-fatal Error without crashing caller.
    let fake_fail = FakeSandboxBackend::new(FakeGuestScenario {
        exit_code: Some(2),
        ..FakeGuestScenario::default()
    });
    let router_fail = stores.router(Arc::new(fake_fail));

    let resp2 = rpc(
        &router_fail,
        caller,
        &ConsultRequest::InvokeSync {
            target: "sheriff".to_owned(),
            input_json: json!({ "suspect_paths": ["x.rs"], "concern": "fail" }).to_string(),
            idempotency_key: None,
            timeout_ms: None,
            attachment_count: 0,
        },
    )
    .await;

    let failed_id = match resp2 {
        ConsultResponse::Error {
            code,
            retryable,
            invocation_id,
            ..
        } => {
            assert_eq!(code, "callee_failed");
            assert!(!retryable);
            invocation_id.expect("callee error must include invocation_id")
        }
        other => panic!("expected non-fatal Error, got {other:?}"),
    };

    let invocations = state.list_invocations_for_run(&flow_run_id).await.unwrap();
    let failed_row = invocations
        .iter()
        .find(|i| i.id.as_str() == failed_id)
        .unwrap();
    assert_eq!(failed_row.status, InvocationStatus::Failed);
    assert_eq!(failed_row.failure_class, Some(FailureClass::Agent));
    assert_eq!(failed_row.failure_code, Some(FailureCode::NonZeroExit));
    assert_eq!(failed_row.parent_invocation_id.as_ref(), Some(&parent_id));
}

#[tokio::test]
async fn rejects_malicious_attachments_and_unauthorized_cross_caller_artifact_fetch() {
    let stores = temp_stores();
    let state = &stores.state;
    let (flow_run_id, parent_id) = seed_parent_invocation(state.as_ref()).await;

    let fake = FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(
            json!({ "severity": "low", "blocking": false })
                .to_string()
                .into_bytes(),
        ),
        artifacts: vec![("artifacts/secret.txt".to_owned(), b"classified".to_vec())],
        ..FakeGuestScenario::default()
    });
    let router = stores.router(Arc::new(fake));

    let resolved = resolve(InheritWorkspace::None, OutputMode::File);
    let caller = resolved.caller(flow_run_id, parent_id);

    // 1. Path traversal attachment rejected.
    let resp1 = exchange(
        &router,
        caller.clone(),
        &[
            ConsultRequest::InvokeSync {
                target: "sheriff".to_owned(),
                input_json: json!({ "suspect_paths": ["a.rs"], "concern": "traversal" })
                    .to_string(),
                idempotency_key: None,
                timeout_ms: None,
                attachment_count: 1,
            },
            ConsultRequest::AttachStart {
                path: "../etc/passwd".to_owned(),
                size_bytes: 4,
            },
        ],
    )
    .await;
    assert!(matches!(
        resp1,
        ConsultResponse::Error { ref code, .. } if code == "invalid_attachment"
    ));

    // 2. Successful consultation produces an artifact; a DIFFERENT caller cannot fetch it.
    let resp2 = rpc(
        &router,
        caller.clone(),
        &ConsultRequest::InvokeSync {
            target: "sheriff".to_owned(),
            input_json: json!({ "suspect_paths": ["a.rs"], "concern": "ok" }).to_string(),
            idempotency_key: None,
            timeout_ms: None,
            attachment_count: 0,
        },
    )
    .await;
    let child_id = match resp2 {
        ConsultResponse::SyncResult { invocation_id, .. } => invocation_id,
        other => panic!("expected SyncResult, got {other:?}"),
    };

    let other_caller = CallerContext {
        invocation_id: InvocationId::new(),
        ..caller
    };
    let resp3 = rpc(
        &router,
        other_caller,
        &ConsultRequest::FetchArtifact {
            invocation_id: child_id,
            artifact_id: "secret.txt".to_owned(),
        },
    )
    .await;
    assert!(matches!(
        resp3,
        ConsultResponse::Error { ref code, .. } if code == "unauthorized"
    ));
}
