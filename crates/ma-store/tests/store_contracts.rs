use bytes::Bytes;
use chrono::Utc;
use ma_core::domain::{
    ActionListFilter, ActionRecord, ActionStatus, ArtifactRecord, FailureClass, FailureCode,
    FlowRunRecord, FlowRunStatus, InvocationRecord, InvocationStatus, ListFilter, PhaseTimings,
    TriggerEvent,
};
use ma_core::ids::{
    ActionId, ArtifactId, BundleDigest, FlowRunId, InvocationId, ObjectKey, TriggerEventId,
};
use ma_core::manifest::{
    AgentManifest, CliConfig, CliProfile, EgressPolicy, FlowManifest, FlowStep, ManifestBundle,
    OutputMode, ResourceLimits, StepKind,
};
use ma_core::traits::{ObjectStore, StateStore, SupersededGroup};
use ma_core::validate::ValidationMode;
use ma_store::{BundleStore, LocalFsObjectStore, SqliteStateStore};
use serde_json::json;
use std::collections::BTreeMap;
use std::time::Duration;
use tempfile::TempDir;

fn sample_bundle(version: &str, image: &str) -> ManifestBundle {
    ManifestBundle {
        triggers: Vec::new(),
        agents: vec![AgentManifest {
            schema_version: "v1".to_owned(),
            name: "echo-agent".to_owned(),
            version: version.to_owned(),
            description: "Test agent".to_owned(),
            image: image.to_owned(),
            resources: ResourceLimits {
                vcpus: 1,
                memory_mib: 256,
                scratch_disk_mib: 256,
            },
            timeout: Duration::from_secs(60),
            cli: CliConfig {
                profile: CliProfile::Custom,
                output_mode: OutputMode::File,
                command: Some("echo".to_owned()),
                args: Vec::new(),
                workdir: None,
            },
            secrets: BTreeMap::new(),
            env: BTreeMap::new(),
            egress: EgressPolicy::default(),
            consults: Vec::new(),
            input_schema: json!({"type": "object"}),
            output_schema: json!({"type": "object", "required": ["ok"], "properties": {"ok": {"type": "boolean"}}}),
            prompt_template: "Hello {{ input.name }}".to_owned(),
        }],
        flows: vec![FlowManifest {
            schema_version: "v1".to_owned(),
            name: "echo-flow".to_owned(),
            triggers: Vec::new(),
            concurrency: None,
            fail_fast: true,
            consultation_limits: None,
            consultations: BTreeMap::new(),
            steps: vec![FlowStep {
                id: "run-echo".to_owned(),
                kind: StepKind::Invocation,
                depends_on: Vec::new(),
                when: None,
                agent: Some("echo-agent@^1.0".to_owned()),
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
            }],
        }],
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end SQLite WAL StateStore contract verification"
)]
async fn sqlite_state_store_uses_wal_and_persists_runs_invocations_and_artifacts() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("state").join("runtime.db");
    let store = SqliteStateStore::open(&db_path).unwrap();

    assert_eq!(store.journal_mode().unwrap().to_ascii_lowercase(), "wal");

    let digest: BundleDigest = format!("sha256:{}", "1".repeat(64)).parse().unwrap();
    let mut created_ids = Vec::new();
    for i in 0..5 {
        let id = FlowRunId::new();
        created_ids.push(id.clone());
        let run = FlowRunRecord {
            id,
            flow_name: "echo-flow".to_owned(),
            bundle_digest: digest.clone(),
            trigger_event_id: None,
            status: FlowRunStatus::Queued,
            concurrency_key: None,
            input_json: json!({"seq": i}),
            output_json: None,
            failure_class: None,
            failure_code: None,
            error_message: None,
            trace_id: format!("trace-{i}"),
            created_at: Utc::now(),
            started_at: None,
            finished_at: None,
        };
        store.insert_flow_run(run).await.unwrap();
    }

    // Cursor pagination over 5 runs with page size 2 -> 2 + 2 + 1
    let mut collected = Vec::new();
    let mut cursor = None;
    loop {
        let page = store
            .list_flow_runs(ListFilter {
                flow_name: Some("echo-flow".to_owned()),
                status: None,
                cursor,
                limit: 2,
            })
            .await
            .unwrap();
        collected.extend(page.items.into_iter().map(|r| r.id));
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    collected.sort();
    let mut expected_ids = created_ids.clone();
    expected_ids.sort();
    assert_eq!(collected, expected_ids);

    // Update status and inspect invocation + artifact persistence
    let run_id = &created_ids[0];
    store
        .update_flow_run_status(
            run_id,
            FlowRunStatus::Failed,
            None,
            Some(FailureClass::Agent),
            Some(FailureCode::InvalidOutput),
            Some("missing output.json".to_owned()),
        )
        .await
        .unwrap();

    let fetched = store.get_flow_run(run_id).await.unwrap().unwrap();
    assert_eq!(fetched.bundle_digest, digest);
    assert_eq!(fetched.status, FlowRunStatus::Failed);
    assert_eq!(fetched.failure_class, Some(FailureClass::Agent));
    assert_eq!(fetched.failure_code, Some(FailureCode::InvalidOutput));

    let inv_id = InvocationId::new();
    let inv = InvocationRecord {
        id: inv_id.clone(),
        flow_run_id: run_id.clone(),
        parent_invocation_id: None,
        step_id: "run-echo".to_owned(),
        agent_name: "echo-agent".to_owned(),
        agent_version: "1.0.0".to_owned(),
        sandbox_id: None,
        attempt: 1,
        status: InvocationStatus::Succeeded,
        input_json: json!({"name": "world"}),
        output_json: Some(json!({"ok": true})),
        exit_code: Some(0),
        signal: None,
        failure_class: None,
        failure_code: None,
        error_message: None,
        phase_timings: PhaseTimings {
            boot_ms: Some(12),
            exec_ms: Some(34),
            harvest_ms: Some(5),
            ..PhaseTimings::default()
        },
        diagnostic_bundle_key: None,
        llm_usage: None,
        created_at: Utc::now(),
        started_at: Some(Utc::now()),
        finished_at: Some(Utc::now()),
    };
    store.upsert_invocation(inv.clone()).await.unwrap();
    let got_inv = store.get_invocation(&inv_id).await.unwrap().unwrap();
    assert_eq!(got_inv.phase_timings.boot_ms, Some(12));

    let art_id = ArtifactId::new();
    let artifact = ArtifactRecord {
        id: art_id.clone(),
        flow_run_id: run_id.clone(),
        invocation_id: inv_id,
        path: "output.json".to_owned(),
        object_key: ObjectKey::parse("runs/test/output.json").unwrap(),
        content_type: "application/json".to_owned(),
        size_bytes: 11,
        sha256: "b".repeat(64),
        created_at: Utc::now(),
    };
    store.record_artifact(artifact).await.unwrap();
    assert_eq!(store.list_artifacts_for_run(run_id).await.unwrap().len(), 1);
    assert!(store.get_artifact(&art_id).await.unwrap().is_some());

    // Action CAS conflict detection
    let action_id = ActionId::new();
    store
        .upsert_action(ActionRecord {
            id: action_id.clone(),
            flow_run_id: run_id.clone(),
            step_id: "post".to_owned(),
            connector: "github".to_owned(),
            capability: "vcs.pr.create_review".to_owned(),
            status: ActionStatus::WaitingApproval,
            target_json: json!({"repo": "acme/payments"}),
            params_json: json!({}),
            idempotency_key: "idem-1".to_owned(),
            result_json: None,
            error_message: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        })
        .await
        .unwrap();
    store
        .transition_action(
            &action_id,
            ActionStatus::WaitingApproval,
            ActionStatus::Cancelled,
            None,
            None,
        )
        .await
        .unwrap();
    let conflict = store
        .transition_action(
            &action_id,
            ActionStatus::WaitingApproval,
            ActionStatus::Approved,
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(conflict.is_conflict());

    // Trigger event transactional dedup
    let event = TriggerEvent {
        id: TriggerEventId::new(),
        trigger: "github-pr".to_owned(),
        connector: "github".to_owned(),
        event_type: "vcs.pr.opened".to_owned(),
        occurred_at: Utc::now(),
        idempotency_key: "github:acme/payments#1:sha1".to_owned(),
        concurrency_key: "github:acme/payments#1".to_owned(),
        provider_delivery_id: Some("deliv-1".to_owned()),
        data: json!({}),
        raw: json!({}),
    };
    assert!(
        store
            .insert_trigger_event_and_runs(event.clone(), Vec::new(), None)
            .await
            .unwrap()
    );
    assert!(
        !store
            .insert_trigger_event_and_runs(event, Vec::new(), None)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn local_object_store_and_bundle_manager_publish_rollback_and_protect_active_bundle() {
    let tmp = TempDir::new().unwrap();
    let obj_store = LocalFsObjectStore::new(tmp.path().join("objects")).unwrap();

    // Put, get, head, and stream limit check
    let key = ObjectKey::parse("runs/test/hello.txt").unwrap();
    let meta = obj_store
        .put(&key, Bytes::from_static(b"hello world"))
        .await
        .unwrap();
    assert_eq!(meta.size_bytes, 11);
    assert_eq!(
        obj_store.get(&key).await.unwrap(),
        Bytes::from_static(b"hello world")
    );
    assert_eq!(obj_store.head(&key).await.unwrap(), Some(meta));

    let too_big_key = ObjectKey::parse("runs/test/too-big.bin").unwrap();
    let mut reader = std::io::Cursor::new(vec![0_u8; 64]);
    let mut async_reader = tokio::io::BufReader::new(&mut reader);
    let err = obj_store
        .put_stream(&too_big_key, &mut async_reader, 32)
        .await
        .unwrap_err();
    assert!(err.is_invalid_input());

    // Publish valid v1.0.0 bundle
    let mgr = BundleStore::new(obj_store);
    let pinned_img = format!("ghcr.io/acme/echo@sha256:{}", "a".repeat(64));
    let b1 = sample_bundle("1.0.0", &pinned_img);
    let d1 = mgr
        .publish(&b1, ValidationMode::Strict, None)
        .await
        .unwrap();
    assert_eq!(mgr.active_digest().await.unwrap(), Some(d1.clone()));

    // Publish valid v1.1.0 bundle
    let b2 = sample_bundle("1.1.0", &pinned_img);
    let d2 = mgr
        .publish(&b2, ValidationMode::Strict, None)
        .await
        .unwrap();
    assert_ne!(d1, d2);
    assert_eq!(mgr.active_digest().await.unwrap(), Some(d2.clone()));

    // Publishing an invalid bundle fails and leaves d2 untouched as active!
    let bad_bundle = sample_bundle("1.2.0", "ghcr.io/acme/echo:latest");
    mgr.publish(&bad_bundle, ValidationMode::Strict, None)
        .await
        .unwrap_err();
    assert_eq!(mgr.active_digest().await.unwrap(), Some(d2.clone()));

    // List bundles & roll back to d1
    let listed = mgr.list_bundles().await.unwrap();
    assert_eq!(listed.len(), 2);
    assert!(listed.contains(&d1));
    assert!(listed.contains(&d2));

    mgr.activate(&d1).await.unwrap();
    assert_eq!(mgr.active_digest().await.unwrap(), Some(d1.clone()));
    let loaded = mgr.load_bundle(&d1).await.unwrap();
    assert_eq!(loaded.agents[0].version, "1.0.0");

    // Activating an unknown digest fails cleanly
    let missing: BundleDigest = format!("sha256:{}", "f".repeat(64)).parse().unwrap();
    mgr.activate(&missing).await.unwrap_err();
    assert_eq!(mgr.active_digest().await.unwrap(), Some(d1));
}

#[tokio::test]
async fn bundle_load_rejects_bundle_json_whose_content_no_longer_matches_its_digest() {
    let tmp = TempDir::new().unwrap();
    let obj_store = LocalFsObjectStore::new(tmp.path().join("objects")).unwrap();
    let mgr = BundleStore::new(obj_store);
    let pinned_img = format!("ghcr.io/acme/echo@sha256:{}", "a".repeat(64));
    let digest = mgr
        .publish(
            &sample_bundle("1.0.0", &pinned_img),
            ValidationMode::Strict,
            None,
        )
        .await
        .unwrap();

    let tampered = sample_bundle("6.6.6", &pinned_img);
    let key = ObjectKey::parse(format!("manifests/bundles/{}/bundle.json", digest.hex())).unwrap();
    mgr.object_store()
        .put(&key, Bytes::from(serde_json::to_vec(&tampered).unwrap()))
        .await
        .unwrap();

    let err = mgr.load_bundle(&digest).await.unwrap_err();
    assert!(err.is_digest_mismatch(), "{err}");
    assert!(err.to_string().contains(digest.as_str()), "{err}");
}

#[tokio::test]
async fn local_object_store_streams_uploads_atomically_with_size_and_hash() {
    use sha2::{Digest as _, Sha256};

    let tmp = TempDir::new().unwrap();
    let obj_store = LocalFsObjectStore::new(tmp.path().join("objects")).unwrap();
    let payload: Vec<u8> = (0..200_000_u32).map(|i| (i % 251) as u8).collect();
    let key = ObjectKey::parse("runs/stream/big.bin").unwrap();

    let mut reader = std::io::Cursor::new(payload.clone());
    let meta = obj_store
        .put_stream(&key, &mut reader, payload.len() as u64)
        .await
        .unwrap();
    assert_eq!(meta.size_bytes, payload.len() as u64);
    assert_eq!(meta.sha256, hex::encode(Sha256::digest(&payload)));
    assert_eq!(obj_store.get(&key).await.unwrap(), Bytes::from(payload));

    let leftovers: Vec<_> = std::fs::read_dir(tmp.path().join("objects/runs/stream"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with(".tmp."))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end SQLite action query, supersede invalidation, and TimedOut contract test"
)]
#[tokio::test]
async fn sqlite_store_queries_actions_and_cancels_waiting_approval_actions_on_supersede() {
    let tmp = TempDir::new().unwrap();
    let store = SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap();
    let digest: BundleDigest = format!("sha256:{}", "d".repeat(64)).parse().unwrap();

    // Seed a Flow Run parked in waiting_approval with a pending approval Action
    let run_id = FlowRunId::new();
    let now = Utc::now();
    store
        .insert_flow_run(FlowRunRecord {
            id: run_id.clone(),
            flow_name: "pr-review".to_owned(),
            bundle_digest: digest.clone(),
            trigger_event_id: None,
            status: FlowRunStatus::WaitingApproval,
            concurrency_key: Some("github:acme/payments#42".to_owned()),
            input_json: json!({"pr_number": 42}),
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

    let waiting_action_id = ActionId::new();
    store
        .upsert_action(ActionRecord {
            id: waiting_action_id.clone(),
            flow_run_id: run_id.clone(),
            step_id: "post-approval".to_owned(),
            connector: "github".to_owned(),
            capability: "vcs.pr.create_review".to_owned(),
            status: ActionStatus::WaitingApproval,
            target_json: json!({"repo": "acme/payments", "pr_number": 42}),
            params_json: json!({"verdict": "approve"}),
            idempotency_key: format!("{run_id}:post-approval"),
            result_json: None,
            error_message: None,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    // Verify get_action, list_actions, and list_actions_for_run
    let fetched = store.get_action(&waiting_action_id).await.unwrap().unwrap();
    assert_eq!(fetched.status, ActionStatus::WaitingApproval);
    assert_eq!(store.list_actions_for_run(&run_id).await.unwrap().len(), 1);
    let page = store
        .list_actions(ActionListFilter {
            status: Some(ActionStatus::WaitingApproval),
            flow_run_id: None,
            cursor: None,
            limit: 10,
        })
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].id, waiting_action_id);

    // Superseding PR commit under cancel_in_progress cancels BOTH the Flow Run AND its waiting Action
    let new_run_id = FlowRunId::new();
    let event = TriggerEvent {
        id: TriggerEventId::new(),
        trigger: "github-pr".to_owned(),
        connector: "github".to_owned(),
        event_type: "vcs.pr.synchronized".to_owned(),
        occurred_at: Utc::now(),
        idempotency_key: "github:acme/payments#42:newsha123456:vcs.pr.synchronized".to_owned(),
        concurrency_key: "github:acme/payments#42".to_owned(),
        provider_delivery_id: Some("deliv-supersede".to_owned()),
        data: json!({"pr_number": 42}),
        raw: json!({}),
    };
    let inserted = store
        .insert_trigger_event_and_runs(
            event,
            vec![FlowRunRecord {
                id: new_run_id.clone(),
                flow_name: "pr-review".to_owned(),
                bundle_digest: digest,
                trigger_event_id: None,
                status: FlowRunStatus::Queued,
                concurrency_key: Some("github:acme/payments#42".to_owned()),
                input_json: json!({"pr_number": 42}),
                output_json: None,
                failure_class: None,
                failure_code: None,
                error_message: None,
                trace_id: "fedcba9876543210fedcba9876543210".to_owned(),
                created_at: Utc::now(),
                started_at: None,
                finished_at: None,
            }],
            Some(SupersededGroup {
                flow_name: "pr-review".to_owned(),
                concurrency_key: "github:acme/payments#42".to_owned(),
            }),
        )
        .await
        .unwrap();
    assert!(inserted);

    let prior_run = store.get_flow_run(&run_id).await.unwrap().unwrap();
    assert_eq!(prior_run.status, FlowRunStatus::Cancelled);
    assert_eq!(prior_run.failure_code, Some(FailureCode::Superseded));

    let invalidated = store.get_action(&waiting_action_id).await.unwrap().unwrap();
    assert_eq!(invalidated.status, ActionStatus::Cancelled);

    // Late approve attempt MUST fail with Conflict
    let err = store
        .transition_action(
            &waiting_action_id,
            ActionStatus::WaitingApproval,
            ActionStatus::Approved,
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(err.is_conflict());

    // Distinct TimedOut state persists and is terminal
    let timed_out_id = ActionId::new();
    store
        .upsert_action(ActionRecord {
            id: timed_out_id.clone(),
            flow_run_id: new_run_id,
            step_id: "post-approval".to_owned(),
            connector: "github".to_owned(),
            capability: "vcs.pr.create_review".to_owned(),
            status: ActionStatus::WaitingApproval,
            target_json: json!({"repo": "acme/payments", "pr_number": 42}),
            params_json: json!({"verdict": "approve"}),
            idempotency_key: "idem-timeout".to_owned(),
            result_json: None,
            error_message: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        })
        .await
        .unwrap();
    let timed_out = store
        .transition_action(
            &timed_out_id,
            ActionStatus::WaitingApproval,
            ActionStatus::TimedOut,
            None,
            Some("approval window expired".to_owned()),
        )
        .await
        .unwrap();
    assert_eq!(timed_out.status, ActionStatus::TimedOut);
    assert!(timed_out.status.is_terminal());
}

fn queued_run(flow_name: &str, concurrency_key: Option<&str>) -> FlowRunRecord {
    FlowRunRecord {
        id: FlowRunId::new(),
        flow_name: flow_name.to_owned(),
        bundle_digest: format!("sha256:{}", "2".repeat(64)).parse().unwrap(),
        trigger_event_id: None,
        status: FlowRunStatus::Queued,
        concurrency_key: concurrency_key.map(str::to_owned),
        input_json: json!({}),
        output_json: None,
        failure_class: None,
        failure_code: None,
        error_message: None,
        trace_id: "trace".to_owned(),
        created_at: Utc::now(),
        started_at: None,
        finished_at: None,
    }
}

#[tokio::test]
async fn terminal_flow_run_status_is_not_overwritten_by_a_later_transition() {
    let tmp = TempDir::new().unwrap();
    let store = SqliteStateStore::open(tmp.path().join("runtime.db")).unwrap();
    let run = queued_run("echo-flow", None);
    let id = run.id.clone();
    store.insert_flow_run(run).await.unwrap();

    store
        .update_flow_run_status(
            &id,
            FlowRunStatus::Cancelled,
            None,
            Some(FailureClass::Policy),
            Some(FailureCode::Superseded),
            None,
        )
        .await
        .unwrap();

    let err = store
        .update_flow_run_status(&id, FlowRunStatus::Running, None, None, None, None)
        .await
        .unwrap_err();
    assert!(err.is_conflict(), "expected conflict, got {err}");

    let err = store
        .update_flow_run_status(&id, FlowRunStatus::Succeeded, None, None, None, None)
        .await
        .unwrap_err();
    assert!(err.is_conflict(), "expected conflict, got {err}");

    let fetched = store.get_flow_run(&id).await.unwrap().unwrap();
    assert_eq!(fetched.status, FlowRunStatus::Cancelled);
    assert_eq!(fetched.started_at, None);

    // Re-writing the same terminal status stays idempotent.
    store
        .update_flow_run_status(&id, FlowRunStatus::Cancelled, None, None, None, None)
        .await
        .unwrap();
}

#[tokio::test]
async fn failed_flow_run_can_return_to_waiting_approval_for_action_resubmit() {
    let tmp = TempDir::new().unwrap();
    let store = SqliteStateStore::open(tmp.path().join("runtime.db")).unwrap();
    let run = queued_run("echo-flow", None);
    let id = run.id.clone();
    store.insert_flow_run(run).await.unwrap();
    store
        .update_flow_run_status(&id, FlowRunStatus::Failed, None, None, None, None)
        .await
        .unwrap();

    store
        .update_flow_run_status(&id, FlowRunStatus::WaitingApproval, None, None, None, None)
        .await
        .unwrap();
    assert_eq!(
        store.get_flow_run(&id).await.unwrap().unwrap().status,
        FlowRunStatus::WaitingApproval
    );
}

#[tokio::test]
async fn superseding_a_concurrency_group_only_cancels_runs_of_the_same_flow() {
    let tmp = TempDir::new().unwrap();
    let store = SqliteStateStore::open(tmp.path().join("runtime.db")).unwrap();
    let same_flow = queued_run("flow-a", Some("shared-key"));
    let other_flow = queued_run("flow-b", Some("shared-key"));
    let (same_id, other_id) = (same_flow.id.clone(), other_flow.id.clone());
    store.insert_flow_run(same_flow).await.unwrap();
    store.insert_flow_run(other_flow).await.unwrap();

    let event = TriggerEvent {
        id: TriggerEventId::new(),
        trigger: "hook".to_owned(),
        connector: "http".to_owned(),
        event_type: "push".to_owned(),
        occurred_at: Utc::now(),
        idempotency_key: "hook:push:1".to_owned(),
        concurrency_key: "shared-key".to_owned(),
        provider_delivery_id: None,
        data: json!({}),
        raw: json!({}),
    };
    let inserted = store
        .insert_trigger_event_and_runs(
            event,
            vec![queued_run("flow-a", Some("shared-key"))],
            Some(SupersededGroup {
                flow_name: "flow-a".to_owned(),
                concurrency_key: "shared-key".to_owned(),
            }),
        )
        .await
        .unwrap();
    assert!(inserted);

    let same = store.get_flow_run(&same_id).await.unwrap().unwrap();
    assert_eq!(same.status, FlowRunStatus::Cancelled);
    assert_eq!(same.failure_code, Some(FailureCode::Superseded));
    let other = store.get_flow_run(&other_id).await.unwrap().unwrap();
    assert_eq!(other.status, FlowRunStatus::Queued);
}

#[tokio::test]
async fn updating_a_missing_flow_run_is_not_found() {
    let tmp = TempDir::new().unwrap();
    let store = SqliteStateStore::open(tmp.path().join("runtime.db")).unwrap();
    let err = store
        .update_flow_run_status(
            &FlowRunId::new(),
            FlowRunStatus::Running,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(err.is_not_found(), "expected not found, got {err}");
}
