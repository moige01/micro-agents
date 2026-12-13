use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use ma_consult::router::build_call_tree;
use ma_core::domain::{FlowRunStatus, InvocationStatus};
use ma_core::manifest::{
    AgentConsultDecl, AgentManifest, CliConfig, CliProfile, ConsultationLimits, EgressPolicy,
    FlowConsultationBinding, FlowManifest, FlowStep, InheritWorkspace, ManifestBundle, OutputMode,
    ResourceLimits, StepKind, compute_bundle_digest,
};
use ma_core::traits::{ObjectStore, SandboxBackend, StateStore};
use ma_flow::FlowRunner;
use ma_proto::{
    ConsultRequest, ConsultResponse, MAX_CONSULT_FRAME_LEN, read_frame_limited_async,
    write_frame_limited_async,
};
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::fake::FakeAsyncExecContext;
use ma_vmm::{FakeGuestScenario, FakeSandboxBackend};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Notify;

fn make_agent(name: &str, consults: Vec<(&str, &[&str])>) -> AgentManifest {
    let digest = "1".repeat(64);
    AgentManifest {
        schema_version: "v1".to_owned(),
        name: name.to_owned(),
        version: "1.0.0".to_owned(),
        description: format!("{name} agent"),
        image: format!("ghcr.io/acme/{name}@sha256:{digest}"),
        resources: ResourceLimits {
            vcpus: 1,
            memory_mib: 512,
            scratch_disk_mib: 512,
        },
        timeout: Duration::from_secs(60),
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
        consults: consults
            .into_iter()
            .map(|(target, modes)| AgentConsultDecl {
                agent: format!("{target}@^1.0"),
                modes: modes.iter().map(|&m| m.to_owned()).collect(),
            })
            .collect(),
        input_schema: json!({ "type": "object" }),
        output_schema: json!({ "type": "object" }),
        prompt_template: format!("Run {name}"),
    }
}

fn make_binding(agent_ref: &str, modes: &[&str]) -> FlowConsultationBinding {
    FlowConsultationBinding {
        agent: agent_ref.to_owned(),
        modes: modes.iter().map(|&m| m.to_owned()).collect(),
        inherit_workspace: InheritWorkspace::None,
        timeout: Some(Duration::from_secs(30)),
        retries: 0,
        secrets: BTreeMap::new(),
        egress: None,
    }
}

async fn rpc_call(ctx: &FakeAsyncExecContext, req: &ConsultRequest) -> ConsultResponse {
    let mut stream = ctx.open_consult().expect("open Port 5003");
    write_frame_limited_async(&mut stream, req, MAX_CONSULT_FRAME_LEN)
        .await
        .expect("write Port 5003 frame");
    read_frame_limited_async(&mut stream, MAX_CONSULT_FRAME_LEN)
        .await
        .expect("read Port 5003 reply")
}

fn configure_nested_scenarios(
    backend: &FakeSandboxBackend,
    async_started: &Arc<Notify>,
    async_gate: &Arc<Notify>,
) {
    backend.set_agent_scenario(
        "grandchild-sync",
        FakeGuestScenario {
            output_json: Some(
                json!({ "from": "grandchild-sync" })
                    .to_string()
                    .into_bytes(),
            ),
            ..FakeGuestScenario::default()
        },
    );
    backend.set_agent_scenario(
        "grandchild-async",
        FakeGuestScenario {
            output_json: Some(
                json!({ "from": "grandchild-async" })
                    .to_string()
                    .into_bytes(),
            ),
            on_exec_started: Some(Arc::clone(async_started)),
            hold_gate: Some(Arc::clone(async_gate)),
            ..FakeGuestScenario::default()
        },
    );
    backend.set_agent_scenario(
        "callee",
        FakeGuestScenario {
            async_handler: Some(Arc::new(|ctx| {
                Box::pin(async move {
                    assert!(ctx.staged_files.contains_key("runtime/mcp-config.json"));
                    let sync_resp = rpc_call(
                        &ctx,
                        &ConsultRequest::InvokeSync {
                            target: "grandchild-sync".to_owned(),
                            input_json: "{}".to_owned(),
                            idempotency_key: None,
                            timeout_ms: None,
                            attachment_count: 0,
                        },
                    )
                    .await;
                    let ConsultResponse::SyncResult { output_json, .. } = sync_resp else {
                        panic!("expected SyncResult from grandchild-sync, got {sync_resp:?}");
                    };
                    let sync_out: Value = serde_json::from_str(&output_json).unwrap();
                    let async_resp = rpc_call(
                        &ctx,
                        &ConsultRequest::InvokeAsync {
                            target: "grandchild-async".to_owned(),
                            input_json: "{}".to_owned(),
                            idempotency_key: None,
                            attachment_count: 0,
                        },
                    )
                    .await;
                    assert!(matches!(async_resp, ConsultResponse::AsyncAccepted { .. }));
                    FakeGuestScenario {
                        output_json: Some(
                            json!({ "nested_sync": sync_out }).to_string().into_bytes(),
                        ),
                        ..FakeGuestScenario::default()
                    }
                })
            })),
            ..FakeGuestScenario::default()
        },
    );
    backend.set_agent_scenario(
        "root",
        FakeGuestScenario {
            async_handler: Some(Arc::new(|ctx| {
                Box::pin(async move {
                    let resp = rpc_call(
                        &ctx,
                        &ConsultRequest::InvokeSync {
                            target: "callee".to_owned(),
                            input_json: "{}".to_owned(),
                            idempotency_key: None,
                            timeout_ms: None,
                            attachment_count: 0,
                        },
                    )
                    .await;
                    let ConsultResponse::SyncResult { output_json, .. } = resp else {
                        panic!("expected SyncResult from callee, got {resp:?}");
                    };
                    FakeGuestScenario {
                        output_json: Some(output_json.into_bytes()),
                        ..FakeGuestScenario::default()
                    }
                })
            })),
            ..FakeGuestScenario::default()
        },
    );
}

fn nested_bundle() -> ManifestBundle {
    ManifestBundle {
        triggers: Vec::new(),
        agents: vec![
            make_agent("root", vec![("callee", &["sync"])]),
            make_agent(
                "callee",
                vec![
                    ("grandchild-sync", &["sync"]),
                    ("grandchild-async", &["async"]),
                ],
            ),
            make_agent("grandchild-sync", vec![]),
            make_agent("grandchild-async", vec![]),
        ],
        flows: vec![FlowManifest {
            schema_version: "v1".to_owned(),
            name: "nested-flow".to_owned(),
            triggers: Vec::new(),
            concurrency: None,
            fail_fast: true,
            consultation_limits: Some(ConsultationLimits {
                max_depth: 2,
                max_per_invocation: 10,
                max_concurrent_per_invocation: 4,
                max_per_flow_run: 25,
            }),
            consultations: [
                ("callee".to_owned(), make_binding("callee@^1.0", &["sync"])),
                (
                    "grandchild-sync".to_owned(),
                    make_binding("grandchild-sync@^1.0", &["sync"]),
                ),
                (
                    "grandchild-async".to_owned(),
                    make_binding("grandchild-async@^1.0", &["async"]),
                ),
            ]
            .into(),
            steps: vec![FlowStep {
                id: "review".to_owned(),
                kind: StepKind::Invocation,
                depends_on: Vec::new(),
                when: None,
                agent: Some("root@^1.0".to_owned()),
                retries: None,
                allow_consult: vec!["callee".to_owned()],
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
async fn flow_runner_serves_nested_sync_and_drains_nested_async_consultations() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let async_started = Arc::new(Notify::new());
    let async_gate = Arc::new(Notify::new());
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario::default()));
    configure_nested_scenarios(&backend, &async_started, &async_gate);

    let bundle = nested_bundle();
    let digest = compute_bundle_digest(&bundle).unwrap();
    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::clone(&backend) as Arc<dyn SandboxBackend>,
        tmp.path().join("sandboxes"),
    );

    let flow_task = tokio::spawn(async move {
        runner
            .execute_flow(&bundle, digest, "nested-flow", json!({}), None)
            .await
    });

    tokio::time::timeout(Duration::from_secs(10), async_started.notified())
        .await
        .expect("nested async grandchild never started");
    async_gate.notify_waiters();

    let result = tokio::time::timeout(Duration::from_secs(15), flow_task)
        .await
        .expect("FlowRunner hung")
        .unwrap()
        .expect("FlowRunner execute_flow failed");
    assert_eq!(result.flow_run.status, FlowRunStatus::Succeeded);
    let out = result.flow_run.output_json.as_ref().unwrap();
    assert_eq!(out["nested_sync"]["from"], "grandchild-sync");

    let rows = state
        .list_invocations_for_run(&result.flow_run.id)
        .await
        .unwrap();
    let tree = build_call_tree(&rows);
    assert_eq!(tree.len(), 1);
    assert_eq!(tree[0].call_chain, vec!["root"]);
    assert_eq!(tree[0].children.len(), 1);
    assert_eq!(tree[0].children[0].call_chain, vec!["root", "callee"]);
    assert_eq!(tree[0].children[0].children.len(), 2);
    for grandchild in &tree[0].children[0].children {
        assert_eq!(grandchild.invocation.status, InvocationStatus::Succeeded);
    }
}
