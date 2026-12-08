#![expect(
    clippy::too_many_lines,
    reason = "end-to-end MCP stdio and CLI integration test bridge and scenarios"
)]

use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ma_consult::router::ConsultationRouter;
use ma_consult::test_util::{
    ResolvedFlow, TestStores, agent, binding, pr_review_flow, reviewer_agent,
    seed_parent_invocation, temp_stores,
};
use ma_consult_bin::cli::{Cli, run_cli};
use ma_consult_bin::mcp::run_mcp_server;
use ma_consult_bin::transport::TcpStreamFactory;
use ma_core::ids::FlowRunId;
use ma_core::manifest::AgentManifest;
use ma_core::traits::StateStore;
use ma_vmm::fake::{FakeGuestScenario, FakeSandboxBackend};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

struct TestBridge {
    _stores: TestStores,
    addr: SocketAddr,
    router: ConsultationRouter,
    flow_run_id: FlowRunId,
    state: Arc<dyn StateStore>,
    fake: FakeSandboxBackend,
    stop: CancellationToken,
}

impl Drop for TestBridge {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

async fn start_consult_bridge(scenario: FakeGuestScenario) -> TestBridge {
    let stores = temp_stores();
    let (flow_run_id, parent_id) = seed_parent_invocation(stores.state.as_ref()).await;

    let sheriff = AgentManifest {
        description: "Security auditor".to_owned(),
        input_schema: json!({
            "type": "object",
            "additionalProperties": false,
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
                "blocking": { "type": "boolean" }
            }
        }),
        prompt_template: "Audit {{ input.concern }}".to_owned(),
        ..agent("sheriff")
    };
    let reviewer = AgentManifest {
        description: "Reviews PRs".to_owned(),
        ..reviewer_agent(&["sync", "async"])
    };
    let flow = pr_review_flow(
        [(
            "sheriff".to_owned(),
            binding("sheriff@^1.0", &["sync", "async"]),
        )]
        .into(),
        &["sheriff"],
    );
    let resolved = ResolvedFlow::new(vec![reviewer, sheriff], flow);

    let fake = FakeSandboxBackend::new(scenario);
    let router = stores.router(Arc::new(fake.clone()));
    let caller = resolved.caller(flow_run_id.clone(), parent_id);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let stop_loop = stop.clone();
    let router_loop = router.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = stop_loop.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let r = router_loop.clone();
                    let c = caller.clone();
                    tokio::spawn(async move {
                        r.handle_stream(c, Box::new(stream)).await;
                    });
                }
            }
        }
    });

    TestBridge {
        addr,
        router,
        flow_run_id,
        state: Arc::clone(&stores.state),
        _stores: stores,
        fake,
        stop,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_stdio_server_exposes_dynamic_tools_with_exact_schemas_and_executes_sync_and_async() {
    let bridge = start_consult_bridge(FakeGuestScenario {
        output_json: Some(
            json!({ "severity": "medium", "blocking": false })
                .to_string()
                .into_bytes(),
        ),
        ..FakeGuestScenario::default()
    })
    .await;

    let addr = bridge.addr;
    let requests = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "consult_sheriff",
                "arguments": {
                    "suspect_paths": ["src/payout.rs"],
                    "concern": "Replay attack"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "consult_sheriff",
                "arguments": {
                    "bad_field": 123
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "dispatch_sheriff",
                "arguments": {
                    "suspect_paths": ["src/crypto.rs"],
                    "concern": "Key rotation"
                }
            }
        }),
    ];
    let mut input_text = String::new();
    for req in &requests {
        input_text.push_str(&req.to_string());
        input_text.push('\n');
    }

    let output_bytes = tokio::task::spawn_blocking(move || {
        let factory = TcpStreamFactory::new(addr);
        let mut out = Vec::new();
        run_mcp_server(&factory, Cursor::new(input_text.into_bytes()), &mut out).unwrap();
        out
    })
    .await
    .unwrap();

    let lines: Vec<Value> = String::from_utf8(output_bytes)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    // 5 responses (notifications/initialized produces no response).
    assert_eq!(lines.len(), 5);

    // id 1: initialize
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "ma-consult");

    // id 2: tools/list dynamically exposes consult_sheriff & dispatch_sheriff with exact input_schema!
    assert_eq!(lines[1]["id"], 2);
    let tools = lines[1]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"consult_sheriff"));
    assert!(names.contains(&"dispatch_sheriff"));
    let consult_tool = tools
        .iter()
        .find(|t| t["name"] == "consult_sheriff")
        .unwrap();
    assert_eq!(
        consult_tool["inputSchema"]["required"],
        json!(["suspect_paths", "concern"])
    );

    // id 3: consult_sheriff sync call succeeds!
    assert_eq!(lines[2]["id"], 3);
    assert_eq!(lines[2]["result"]["isError"], false);
    let sync_text = lines[2]["result"]["content"][0]["text"].as_str().unwrap();
    let sync_body: Value = serde_json::from_str(sync_text).unwrap();
    assert_eq!(sync_body["status"], "ok");
    assert_eq!(sync_body["output"]["severity"], "medium");

    // id 4: invalid input returns structured non-fatal error (isError: true, status: "error").
    assert_eq!(lines[3]["id"], 4);
    assert_eq!(lines[3]["result"]["isError"], true);
    let err_text = lines[3]["result"]["content"][0]["text"].as_str().unwrap();
    let err_body: Value = serde_json::from_str(err_text).unwrap();
    assert_eq!(err_body["status"], "error");
    assert_eq!(err_body["code"], "invalid_input");

    // id 5: dispatch_sheriff async call returns AsyncAccepted!
    assert_eq!(lines[4]["id"], 5);
    assert_eq!(lines[4]["result"]["isError"], false);
    let async_text = lines[4]["result"]["content"][0]["text"].as_str().unwrap();
    let async_body: Value = serde_json::from_str(async_text).unwrap();
    assert_eq!(async_body["status"], "accepted");
    assert!(
        async_body["invocation_id"]
            .as_str()
            .unwrap()
            .starts_with("inv_")
    );

    let summary = bridge
        .router
        .drain_async_for_flow_run(&bridge.flow_run_id)
        .await;
    assert_eq!(summary.succeeded, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_subcommands_cover_list_sync_attach_fetch_async_and_cancel() {
    let report_payload = b"# Sheriff Detailed Report\nAll clear.\n".to_vec();
    let bridge = start_consult_bridge(FakeGuestScenario {
        output_json: Some(
            json!({ "severity": "low", "blocking": false })
                .to_string()
                .into_bytes(),
        ),
        artifacts: vec![(
            "artifacts/security-report.md".to_owned(),
            report_payload.clone(),
        )],
        ..FakeGuestScenario::default()
    })
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let attach_file = tmp.path().join("diff.patch");
    std::fs::write(&attach_file, b"--- a/auth.rs\n+++ b/auth.rs\n").unwrap();
    let out_dir = tmp.path().join("fetched");
    let addr = bridge.addr;

    // 1. ma-consult list
    let list_json = run_cli_args(addr, &["ma-consult", "list"]).await;
    assert_eq!(list_json.0, 0);
    let targets: Value = serde_json::from_str(&list_json.1).unwrap();
    assert_eq!(targets.as_array().unwrap().len(), 1);
    assert_eq!(targets[0]["name"], "sheriff");

    // 2. ma-consult sync sheriff --input ... --attach ... --timeout 30s --idempotency-key cli-1
    let attach_arg = attach_file.to_string_lossy().into_owned();
    let sync_res = run_cli_args(
        addr,
        &[
            "ma-consult",
            "sync",
            "sheriff",
            "--input",
            r#"{"suspect_paths":["auth.rs"],"concern":"check"}"#,
            "--attach",
            &attach_arg,
            "--timeout",
            "30s",
            "--idempotency-key",
            "cli-1",
        ],
    )
    .await;
    assert_eq!(sync_res.0, 0);
    let sync_val: Value = serde_json::from_str(&sync_res.1).unwrap();
    assert_eq!(sync_val["status"], "ok");
    assert_eq!(sync_val["output"]["severity"], "low");
    let inv_id = sync_val["invocation_id"].as_str().unwrap().to_owned();
    assert_eq!(sync_val["artifacts"][0]["name"], "security-report.md");

    // 3. ma-consult fetch <inv_id> security-report.md --out-dir <out_dir>
    let out_dir_arg = out_dir.to_string_lossy().into_owned();
    let fetch_res = run_cli_args(
        addr,
        &[
            "ma-consult",
            "fetch",
            &inv_id,
            "security-report.md",
            "--out-dir",
            &out_dir_arg,
        ],
    )
    .await;
    assert_eq!(fetch_res.0, 0);
    let fetch_val: Value = serde_json::from_str(&fetch_res.1).unwrap();
    assert_eq!(fetch_val["status"], "ok");
    let written = std::fs::read(out_dir.join("security-report.md")).unwrap();
    assert_eq!(written, report_payload);

    // 4. ma-consult async + ma-consult cancel (on a held async child).
    let started = Arc::new(tokio::sync::Notify::new());
    let hold_gate = Arc::new(tokio::sync::Notify::new());
    bridge.fake.set_default_scenario(FakeGuestScenario {
        output_json: Some(
            json!({ "severity": "low", "blocking": false })
                .to_string()
                .into_bytes(),
        ),
        hold_gate: Some(hold_gate),
        on_exec_started: Some(Arc::clone(&started)),
        ..FakeGuestScenario::default()
    });
    let async_res = run_cli_args(
        addr,
        &[
            "ma-consult",
            "async",
            "sheriff",
            "--input",
            r#"{"suspect_paths":["auth.rs"],"concern":"bg"}"#,
        ],
    )
    .await;
    assert_eq!(async_res.0, 0);
    let async_val: Value = serde_json::from_str(&async_res.1).unwrap();
    let async_inv_id = async_val["invocation_id"].as_str().unwrap().to_owned();
    tokio::time::timeout(Duration::from_secs(5), started.notified())
        .await
        .expect("async child never reached Exec");

    let cancel_res = run_cli_args(addr, &["ma-consult", "cancel", &async_inv_id]).await;
    assert_eq!(cancel_res.0, 0);
    let cancel_val: Value = serde_json::from_str(&cancel_res.1).unwrap();
    assert_eq!(cancel_val["status"], "cancelled");

    let summary = bridge
        .router
        .drain_async_for_flow_run(&bridge.flow_run_id)
        .await;
    assert_eq!(summary.cancelled, 1);

    let rows = bridge
        .state
        .list_invocations_for_run(&bridge.flow_run_id)
        .await
        .unwrap();
    assert!(rows.iter().any(|r| r.id.as_str() == async_inv_id));

    // 5. CLI --input @file.json and structured non-fatal error exit code 1.
    let input_file = tmp.path().join("bad-input.json");
    std::fs::write(&input_file, r#"{"missing_required":true}"#).unwrap();
    let at_input = format!("@{}", input_file.display());
    let err_res = run_cli_args(
        addr,
        &["ma-consult", "sync", "sheriff", "--input", &at_input],
    )
    .await;
    assert_eq!(err_res.0, 1);
    let err_val: Value = serde_json::from_str(&err_res.1).unwrap();
    assert_eq!(err_val["status"], "error");
    assert_eq!(err_val["code"], "invalid_input");
}

async fn run_cli_args(addr: SocketAddr, args: &[&str]) -> (i32, String) {
    let owned_args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    tokio::task::spawn_blocking(move || {
        use clap::Parser as _;
        let cli = Cli::parse_from(owned_args);
        let factory = TcpStreamFactory::new(addr);
        let mut out = Vec::new();
        let code = run_cli(&cli, &factory, Cursor::new(Vec::<u8>::new()), &mut out).unwrap();
        (code, String::from_utf8(out).unwrap())
    })
    .await
    .unwrap()
}
