use std::path::PathBuf;
use std::time::Duration;

use ma_core::ids::{InvocationId, SandboxId};
use ma_core::traits::{SandboxBackend, SandboxSpec};
use ma_proto::{
    GuestControlMsg, HostControlMsg, LogFrame, LogStreamKind, MAX_CONTROL_FRAME_LEN,
    MAX_LOG_FRAME_LEN, MAX_TRANSFER_FRAME_LEN, PORT_CONTROL, PORT_LOGS, PORT_TRANSFER,
    PROTOCOL_VERSION, StageFileEntry, StageManifest, TransferMsg, WorkspaceMode,
    read_frame_limited_async, write_frame_limited_async,
};
use ma_vmm::{FakeGuestScenario, FakeSandboxBackend};
use sha2::{Digest, Sha256};

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end 6-phase protocol handshake integration test"
)]
async fn fake_sandbox_backend_speaks_exact_five_port_cbor_handshake() {
    let scenario = FakeGuestScenario {
        output_json: Some(br#"{"verdict":"approve","summary":"looks good"}"#.to_vec()),
        artifacts: vec![(
            "artifacts/review-report.md".to_owned(),
            b"# Review\nAll good.\n".to_vec(),
        )],
        stdout_lines: vec!["running review...".to_owned()],
        stderr_lines: vec!["debug info".to_owned()],
        exit_code: Some(0),
        signal: None,
        ..FakeGuestScenario::default()
    };
    let backend = FakeSandboxBackend::new(scenario);

    let spec = SandboxSpec {
        sandbox_id: SandboxId::new(),
        invocation_id: InvocationId::new(),
        agent_name: "code-reviewer".to_owned(),
        agent_version: "1.0.0".to_owned(),
        image: "ghcr.io/acme/claude@sha256:1111".to_owned(),
        vcpus: 2,
        memory_mib: 1024,
        scratch_disk_mib: 1024,
        workspace_block_path: None,
        workspace_mode: WorkspaceMode::None,
        egress_enabled: false,
        sandbox_dir: PathBuf::from("unused-in-fake"),
    };

    let handle = backend.spawn(spec.clone()).await.unwrap();
    let mut ctrl = handle.accept_port(PORT_CONTROL).await.unwrap();

    // 1. Ready
    let ready: GuestControlMsg = read_frame_limited_async(&mut ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();
    assert!(matches!(
        ready,
        GuestControlMsg::Ready {
            protocol_version: PROTOCOL_VERSION,
            ..
        }
    ));

    // 2. Prepare -> Prepared
    write_frame_limited_async(
        &mut ctrl,
        &HostControlMsg::Prepare {
            workspace_mode: WorkspaceMode::None,
            egress_enabled: false,
            proxy_ca_pem: None,
            agent_uid: 1000,
            agent_gid: 1000,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    let prepared: GuestControlMsg = read_frame_limited_async(&mut ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();
    assert_eq!(prepared, GuestControlMsg::Prepared { proxy_port: None });

    // 3. Stage over Port 5005 -> Staged
    let input_bytes = br#"{"pr_number":42}"#;
    let input_sha = hex::encode(Sha256::digest(input_bytes));
    write_frame_limited_async(
        &mut ctrl,
        &HostControlMsg::Stage {
            manifest: StageManifest {
                files: vec![StageFileEntry {
                    path: "input.json".to_owned(),
                    size_bytes: input_bytes.len() as u64,
                    sha256: input_sha.clone(),
                    read_only: true,
                }],
            },
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();

    let mut transfer = handle.accept_port(PORT_TRANSFER).await.unwrap();
    write_frame_limited_async(
        &mut transfer,
        &TransferMsg::StageFileStart {
            path: "input.json".to_owned(),
            size_bytes: input_bytes.len() as u64,
            sha256: input_sha.clone(),
            read_only: true,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await
    .unwrap();
    write_frame_limited_async(
        &mut transfer,
        &TransferMsg::Chunk {
            data: input_bytes.to_vec(),
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await
    .unwrap();
    write_frame_limited_async(
        &mut transfer,
        &TransferMsg::FileEnd { sha256: input_sha },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await
    .unwrap();
    write_frame_limited_async(
        &mut transfer,
        &TransferMsg::TransferDone {
            file_count: 1,
            total_bytes: input_bytes.len() as u64,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await
    .unwrap();
    drop(transfer);

    let staged: GuestControlMsg = read_frame_limited_async(&mut ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();
    assert_eq!(staged, GuestControlMsg::Staged);

    // 4. Exec -> Port 5004 logs + Heartbeat + Exited
    write_frame_limited_async(
        &mut ctrl,
        &HostControlMsg::Exec {
            command: "claude".to_owned(),
            args: vec!["--print".to_owned()],
            env: Vec::new(),
            workdir: "/workspace".to_owned(),
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();

    let mut logs = handle.accept_port(PORT_LOGS).await.unwrap();
    let mut frames = Vec::new();
    loop {
        match read_frame_limited_async::<_, LogFrame>(&mut logs, MAX_LOG_FRAME_LEN).await {
            Ok(frame) => frames.push(frame),
            Err(err) if err.is_eof() => break,
            Err(err) => panic!("unexpected log error: {err}"),
        }
    }
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].stream, LogStreamKind::Stdout);
    assert_eq!(frames[1].stream, LogStreamKind::Stderr);

    let exited = loop {
        let msg: GuestControlMsg = read_frame_limited_async(&mut ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .unwrap();
        match msg {
            GuestControlMsg::Heartbeat { .. } => {}
            GuestControlMsg::Exited { exit_code, signal } => break (exit_code, signal),
            other => panic!("unexpected control message: {other:?}"),
        }
    };
    assert_eq!(exited, (Some(0), None));

    // 5. Harvest over Port 5005 -> Harvested
    write_frame_limited_async(
        &mut ctrl,
        &HostControlMsg::Harvest {
            include_output: true,
            partial: false,
            deadline_ms: 5000,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();

    let mut harvest = handle.accept_port(PORT_TRANSFER).await.unwrap();
    let mut harvested_paths = Vec::new();
    loop {
        let msg: TransferMsg = read_frame_limited_async(&mut harvest, MAX_TRANSFER_FRAME_LEN)
            .await
            .unwrap();
        match msg {
            TransferMsg::HarvestFileStart { path, .. } => harvested_paths.push(path),
            TransferMsg::TransferDone { file_count, .. } => {
                assert_eq!(file_count, 2);
                break;
            }
            TransferMsg::Chunk { .. } | TransferMsg::FileEnd { .. } => {}
            other => panic!("unexpected transfer message: {other:?}"),
        }
    }
    assert_eq!(
        harvested_paths,
        vec![
            "output.json".to_owned(),
            "artifacts/review-report.md".to_owned()
        ]
    );

    let harvested: GuestControlMsg = read_frame_limited_async(&mut ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();
    assert!(matches!(
        harvested,
        GuestControlMsg::Harvested {
            partial: false,
            file_count: 2,
            ..
        }
    ));

    // 6. Shutdown
    write_frame_limited_async(&mut ctrl, &HostControlMsg::Shutdown, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();
    let status = handle.stop(Duration::from_secs(1)).await.unwrap();
    assert_eq!(status.exit_code, Some(0));
    handle.destroy().await.unwrap();

    // Verify staged files were captured by fake guest
    let staged_map = backend.staged_files_for(&spec.sandbox_id).unwrap();
    assert_eq!(staged_map.get("input.json").unwrap(), input_bytes);
}

#[tokio::test]
async fn fake_backend_supports_spawn_error_oom_crash_and_hold_gate() {
    let failing = FakeSandboxBackend::new(FakeGuestScenario {
        spawn_error: Some("kvm unavailable".to_owned()),
        ..FakeGuestScenario::default()
    });
    let spec = SandboxSpec {
        sandbox_id: SandboxId::new(),
        invocation_id: InvocationId::new(),
        agent_name: "code-reviewer".to_owned(),
        agent_version: "1.0.0".to_owned(),
        image: "ghcr.io/acme/claude@sha256:1111".to_owned(),
        vcpus: 1,
        memory_mib: 512,
        scratch_disk_mib: 512,
        workspace_block_path: None,
        workspace_mode: WorkspaceMode::None,
        egress_enabled: false,
        sandbox_dir: PathBuf::from("unused"),
    };
    assert!(failing.spawn(spec.clone()).await.is_err());

    let oom_backend = FakeSandboxBackend::new(FakeGuestScenario {
        oom_during_exec: true,
        ..FakeGuestScenario::default()
    });
    let handle = oom_backend.spawn(spec).await.unwrap();
    let mut ctrl = handle.accept_port(PORT_CONTROL).await.unwrap();
    let _ready: GuestControlMsg = read_frame_limited_async(&mut ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();
    write_frame_limited_async(
        &mut ctrl,
        &HostControlMsg::Exec {
            command: "claude".to_owned(),
            args: Vec::new(),
            env: Vec::new(),
            workdir: "/workspace".to_owned(),
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    let _logs = handle.accept_port(PORT_LOGS).await.unwrap();
    let status = handle.stop(Duration::from_secs(1)).await.unwrap();
    assert!(status.oom_killed);
    assert_eq!(oom_backend.spawn_count(), 1);
}

#[tokio::test]
async fn fake_backend_counts_cancels_and_peak_live_sandboxes() {
    let backend = FakeSandboxBackend::new(FakeGuestScenario {
        hold_gate: Some(std::sync::Arc::new(tokio::sync::Notify::new())),
        ..FakeGuestScenario::default()
    });
    let spec = || SandboxSpec {
        sandbox_id: SandboxId::new(),
        invocation_id: InvocationId::new(),
        agent_name: "code-reviewer".to_owned(),
        agent_version: "1.0.0".to_owned(),
        image: "ghcr.io/acme/claude@sha256:1111".to_owned(),
        vcpus: 1,
        memory_mib: 512,
        scratch_disk_mib: 512,
        workspace_block_path: None,
        workspace_mode: WorkspaceMode::None,
        egress_enabled: false,
        sandbox_dir: PathBuf::from("unused"),
    };

    let first = backend.spawn(spec()).await.unwrap();
    let second = backend.spawn(spec()).await.unwrap();
    assert_eq!(backend.peak_live_sandboxes(), 2);
    assert_eq!(backend.cancel_count(), 0);

    // Cancel the first guest while it is held mid-Exec.
    let mut ctrl = first.accept_port(PORT_CONTROL).await.unwrap();
    let _ready: GuestControlMsg = read_frame_limited_async(&mut ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();
    write_frame_limited_async(
        &mut ctrl,
        &HostControlMsg::Exec {
            command: "claude".to_owned(),
            args: Vec::new(),
            env: Vec::new(),
            workdir: "/workspace".to_owned(),
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    let _logs = first.accept_port(PORT_LOGS).await.unwrap();
    write_frame_limited_async(
        &mut ctrl,
        &HostControlMsg::Cancel { grace_ms: 1_000 },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    let exited: GuestControlMsg = read_frame_limited_async(&mut ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();
    assert!(matches!(
        exited,
        GuestControlMsg::Exited {
            exit_code: None,
            signal: Some(15)
        }
    ));
    assert_eq!(backend.cancel_count(), 1);

    // A guest that shut down no longer counts as live, so a new spawn keeps the peak at 2.
    write_frame_limited_async(&mut ctrl, &HostControlMsg::Shutdown, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();
    first.stop(Duration::from_secs(1)).await.unwrap();
    let third = backend.spawn(spec()).await.unwrap();
    assert_eq!(backend.peak_live_sandboxes(), 2);

    second.destroy().await.unwrap();
    third.destroy().await.unwrap();
}
