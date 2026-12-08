use std::fs;

use ma_core::ids::SandboxId;
use ma_core::traits::ResourceProbe;
use ma_vmm::vz::{MacosResourceProbe, RusageV6Sample, mach_abs_to_ns};

#[test]
fn converts_macos_rusage_v6_and_mach_timebase_and_probes_scratch_disk_cleanly() {
    // Apple Silicon 24 MHz timebase: 125 / 3 ns per tick
    assert_eq!(mach_abs_to_ns(24_000_000, 125, 3), 1_000_000_000);
    // Intel 1 GHz timebase: 1 / 1 ns per tick
    assert_eq!(mach_abs_to_ns(500_000_000, 1, 1), 500_000_000);
    // Guard against zero denominator
    assert_eq!(mach_abs_to_ns(100, 1, 0), 100);

    let sample = RusageV6Sample {
        phys_footprint_bytes: 128 * 1024 * 1024,
        resident_size_bytes: 96 * 1024 * 1024,
        lifetime_max_phys_footprint_bytes: 256 * 1024 * 1024,
        user_time_ns: 1_250_000_000,
        system_time_ns: 350_000_000,
        wired_size_bytes: 4 * 1024 * 1024,
        diskio_bytesread: 1024,
        diskio_byteswritten: 2048,
    };
    let snap = sample.to_sandbox_snapshot(65_536);
    assert_eq!(snap.memory_current_bytes, 128 * 1024 * 1024);
    assert_eq!(snap.memory_peak_bytes, 256 * 1024 * 1024);
    assert_eq!(snap.cpu_time_ms, 1_600);
    assert!(!snap.oom_killed);
    assert_eq!(snap.scratch_bytes, 65_536);

    // Fallback to resident_size when phys_footprint is zero, and peak >= current.
    let fallback_sample = RusageV6Sample {
        phys_footprint_bytes: 0,
        resident_size_bytes: 64 * 1024 * 1024,
        lifetime_max_phys_footprint_bytes: 32 * 1024 * 1024,
        user_time_ns: 50_000_000,
        system_time_ns: 0,
        ..RusageV6Sample::default()
    };
    let fallback_snap = fallback_sample.to_sandbox_snapshot(0);
    assert_eq!(fallback_snap.memory_current_bytes, 64 * 1024 * 1024);
    assert_eq!(fallback_snap.memory_peak_bytes, 64 * 1024 * 1024);
    assert_eq!(fallback_snap.cpu_time_ms, 50);

    // MacosResourceProbe combines injected rusage sample with live scratch.ext4 bytes on disk.
    let tmp = tempfile::tempdir().unwrap();
    let sbx = SandboxId::new();
    let sbx_dir = tmp.path().join("sandboxes").join(sbx.as_str());
    fs::create_dir_all(&sbx_dir).unwrap();
    fs::write(sbx_dir.join("scratch.ext4"), vec![0_u8; 16_384]).unwrap();

    let probe =
        MacosResourceProbe::with_sampler(tmp.path(), move |pid| (pid == 4242).then_some(sample));
    let host = probe.host_snapshot();
    assert!(host.total_memory_bytes > 0);
    assert!(host.cpu_cores >= 1);

    let live = probe.sandbox_snapshot(&sbx, Some(4242)).unwrap();
    assert_eq!(live.memory_current_bytes, 128 * 1024 * 1024);
    assert_eq!(live.memory_peak_bytes, 256 * 1024 * 1024);
    assert_eq!(live.cpu_time_ms, 1_600);
    assert_eq!(live.scratch_bytes, 16_384);
}

#[tokio::test]
async fn vz_config_launch_plan_orphan_reaper_and_non_macos_spawn_guard() {
    use std::path::PathBuf;

    use ma_core::config::RuntimeConfig;
    use ma_core::ids::InvocationId;
    use ma_core::traits::{SandboxBackend, SandboxSpec};
    use ma_proto::WorkspaceMode;
    use ma_vmm::vz::{
        VzBackend, VzConfig, build_default_unix_vsock_endpoints, build_vz_launch_plan,
    };
    use ma_vz_helper::{ALL_VSOCK_PORTS, DiskSlot};

    let tmp = tempfile::tempdir().unwrap();
    let cfg = RuntimeConfig {
        runtime_dir: tmp.path().to_path_buf(),
        ..RuntimeConfig::default()
    };

    let vz_cfg = VzConfig::from_runtime_config(&cfg);
    assert!(vz_cfg.helper_binary.ends_with("micro-agents-vz-helper"));
    assert!(vz_cfg.kernel_image_path.ends_with("vmlinux"));
    assert!(vz_cfg.initramfs_path.ends_with("initramfs.cpio.gz"));
    assert_eq!(vz_cfg.images_dir, tmp.path().join("images"));
    assert!(vz_cfg.verify_entitlements);

    let sbx_dir = tmp.path().join("sandboxes").join("sbx_plan");
    let spec = SandboxSpec {
        sandbox_id: SandboxId::new(),
        invocation_id: InvocationId::new(),
        agent_name: "code-reviewer".to_owned(),
        agent_version: "1.0.0".to_owned(),
        image: format!("ghcr.io/acme/claude@sha256:{}", "b".repeat(64)),
        vcpus: 2,
        memory_mib: 512,
        scratch_disk_mib: 256,
        workspace_block_path: Some(PathBuf::from("/tmp/ws/repo.ext4")),
        workspace_mode: WorkspaceMode::ReadOnly,
        egress_enabled: true,
        sandbox_dir: sbx_dir.clone(),
    };

    let endpoints = build_default_unix_vsock_endpoints(&sbx_dir);
    assert_eq!(endpoints.len(), 5);
    for port in ALL_VSOCK_PORTS {
        assert!(endpoints.contains_key(&port));
    }

    let plan = build_vz_launch_plan(
        &vz_cfg,
        &spec,
        tmp.path().join("images").join("rootfs.ext4"),
        sbx_dir.join("scratch.ext4"),
        endpoints,
    )
    .unwrap();
    assert_eq!(plan.program, vz_cfg.helper_binary);
    assert!(plan.args.contains(&"--parent-death-stdin".to_owned()));
    assert_eq!(plan.helper_spec.virtio_net_count(), 0);

    let disks = plan.helper_spec.disk_attachments();
    assert_eq!(disks.len(), 3);
    assert_eq!(disks[0].slot, DiskSlot::Rootfs);
    assert!(disks[0].read_only);
    assert_eq!(disks[1].slot, DiskSlot::Scratch);
    assert!(!disks[1].read_only);
    assert_eq!(disks[2].slot, DiskSlot::Workspace);
    assert!(disks[2].read_only);

    let backend = VzBackend::new(vz_cfg);
    assert_eq!(backend.name(), "vz");

    // Reap stale sandbox directories cleanly.
    let stale1 = tmp.path().join("sandboxes").join("sbx_stale_vz_1");
    let stale2 = tmp.path().join("sandboxes").join("sbx_stale_vz_2");
    fs::create_dir_all(&stale1).unwrap();
    fs::create_dir_all(&stale2).unwrap();
    fs::write(stale1.join("scratch.ext4"), b"stale").unwrap();
    let reaped = backend.reap_orphans(tmp.path()).await.unwrap();
    assert_eq!(reaped, 2);
    assert!(!stale1.exists());
    assert!(!stale2.exists());

    #[cfg(not(target_os = "macos"))]
    {
        let preflight_err = backend.preflight_check().unwrap_err();
        assert!(preflight_err.to_string().contains("macOS"));

        let Err(spawn_err) = backend.spawn(spec).await else {
            panic!("expected unsupported platform error on non-macOS host");
        };
        assert!(spawn_err.to_string().contains("macOS"));
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies full 8-phase Guest->Host 5-port CBOR protocol parity through VzHelperSpec bridge"
)]
async fn vz_five_port_bridge_parity_executes_ready_through_shutdown_lifecycle() {
    use std::collections::BTreeMap;

    use ma_proto::{
        ConsultRequest, ConsultResponse, GuestControlMsg, HostControlMsg, LogFrame, LogStreamKind,
        MAX_CONSULT_FRAME_LEN, MAX_CONTROL_FRAME_LEN, MAX_LOG_FRAME_LEN, MAX_TRANSFER_FRAME_LEN,
        PORT_CONSULT, PORT_CONTROL, PORT_EGRESS_PROXY, PORT_LOGS, PORT_TRANSFER, PROTOCOL_VERSION,
        StageFileEntry, StageManifest, TransferMsg, WorkspaceMode, read_frame_limited_async,
        write_frame_limited_async,
    };
    use ma_vz_helper::vsock_bridge::VsockBridgeRouter;
    use ma_vz_helper::{ALL_VSOCK_PORTS, VsockEndpoint};
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let mut host_listeners = BTreeMap::new();
    let mut endpoints = BTreeMap::new();
    for port in ALL_VSOCK_PORTS {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        host_listeners.insert(port, listener);
        endpoints.insert(port, VsockEndpoint::TcpLoopback { addr });
    }
    let router = VsockBridgeRouter::new(endpoints).unwrap();

    // 1. Control channel (Port 5001): Ready -> Prepare -> Stage -> Exec -> Harvest -> Shutdown
    let ctrl_listener = host_listeners.remove(&PORT_CONTROL).unwrap();
    let transfer_listener = host_listeners.remove(&PORT_TRANSFER).unwrap();
    let logs_listener = host_listeners.remove(&PORT_LOGS).unwrap();
    let consult_listener = host_listeners.remove(&PORT_CONSULT).unwrap();
    let egress_listener = host_listeners.remove(&PORT_EGRESS_PROXY).unwrap();

    let (mut guest_ctrl, bridge_ctrl) = tokio::io::duplex(8192);
    let r_ctrl = router.clone();
    let ctrl_bridge_task =
        tokio::spawn(async move { r_ctrl.bridge_guest_stream(PORT_CONTROL, bridge_ctrl).await });

    let (mut host_ctrl, _) = ctrl_listener.accept().await.unwrap();

    // Ready
    write_frame_limited_async(
        &mut guest_ctrl,
        &GuestControlMsg::Ready {
            protocol_version: PROTOCOL_VERSION,
            uptime_ms: 15,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    assert_eq!(
        read_frame_limited_async::<_, GuestControlMsg>(&mut host_ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .unwrap(),
        GuestControlMsg::Ready {
            protocol_version: PROTOCOL_VERSION,
            uptime_ms: 15,
        }
    );

    // Prepare
    write_frame_limited_async(
        &mut host_ctrl,
        &HostControlMsg::Prepare {
            workspace_mode: WorkspaceMode::ReadOnly,
            egress_enabled: true,
            proxy_ca_pem: None,
            agent_uid: 1000,
            agent_gid: 1000,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    assert!(matches!(
        read_frame_limited_async::<_, HostControlMsg>(&mut guest_ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .unwrap(),
        HostControlMsg::Prepare {
            egress_enabled: true,
            ..
        }
    ));
    write_frame_limited_async(
        &mut guest_ctrl,
        &GuestControlMsg::Prepared {
            proxy_port: Some(18080),
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    assert_eq!(
        read_frame_limited_async::<_, GuestControlMsg>(&mut host_ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .unwrap(),
        GuestControlMsg::Prepared {
            proxy_port: Some(18080),
        }
    );

    // Stage (Port 5005)
    let input = br#"{"pr":42}"#;
    let input_sha = hex::encode(Sha256::digest(input));
    write_frame_limited_async(
        &mut host_ctrl,
        &HostControlMsg::Stage {
            manifest: StageManifest {
                files: vec![StageFileEntry {
                    path: "input.json".to_owned(),
                    size_bytes: input.len() as u64,
                    sha256: input_sha.clone(),
                    read_only: true,
                }],
            },
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    let _stage_cmd: HostControlMsg =
        read_frame_limited_async(&mut guest_ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .unwrap();

    let (mut guest_stage, bridge_stage) = tokio::io::duplex(4096);
    let r_stage = router.clone();
    let stage_bridge = tokio::spawn(async move {
        r_stage
            .bridge_guest_stream(PORT_TRANSFER, bridge_stage)
            .await
    });
    let (mut host_stage, _) = transfer_listener.accept().await.unwrap();
    write_frame_limited_async(
        &mut host_stage,
        &TransferMsg::TransferDone {
            file_count: 1,
            total_bytes: input.len() as u64,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await
    .unwrap();
    assert_eq!(
        read_frame_limited_async::<_, TransferMsg>(&mut guest_stage, MAX_TRANSFER_FRAME_LEN)
            .await
            .unwrap(),
        TransferMsg::TransferDone {
            file_count: 1,
            total_bytes: input.len() as u64,
        }
    );
    drop(guest_stage);
    drop(host_stage);
    stage_bridge.await.unwrap().unwrap();

    write_frame_limited_async(
        &mut guest_ctrl,
        &GuestControlMsg::Staged,
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    assert_eq!(
        read_frame_limited_async::<_, GuestControlMsg>(&mut host_ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .unwrap(),
        GuestControlMsg::Staged
    );

    // Exec + Port 5004 Logs + Port 5003 Consult + Port 5002 Egress
    write_frame_limited_async(
        &mut host_ctrl,
        &HostControlMsg::Exec {
            command: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), "echo ok".to_owned()],
            env: Vec::new(),
            workdir: "/workspace".to_owned(),
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    let _exec_cmd: HostControlMsg =
        read_frame_limited_async(&mut guest_ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .unwrap();

    // Logs (5004)
    let (mut guest_logs, bridge_logs) = tokio::io::duplex(4096);
    let r_logs = router.clone();
    let logs_bridge =
        tokio::spawn(async move { r_logs.bridge_guest_stream(PORT_LOGS, bridge_logs).await });
    let (mut host_logs, _) = logs_listener.accept().await.unwrap();
    write_frame_limited_async(
        &mut guest_logs,
        &LogFrame {
            stream: LogStreamKind::Stdout,
            seq: 1,
            ts_ms: 100,
            data: b"exec-ok\n".to_vec(),
        },
        MAX_LOG_FRAME_LEN,
    )
    .await
    .unwrap();
    let log_frame: LogFrame = read_frame_limited_async(&mut host_logs, MAX_LOG_FRAME_LEN)
        .await
        .unwrap();
    assert_eq!(log_frame.data, b"exec-ok\n");
    drop(guest_logs);
    drop(host_logs);
    logs_bridge.await.unwrap().unwrap();

    // Consult (5003)
    let (mut guest_consult, bridge_consult) = tokio::io::duplex(4096);
    let r_consult = router.clone();
    let consult_bridge = tokio::spawn(async move {
        r_consult
            .bridge_guest_stream(PORT_CONSULT, bridge_consult)
            .await
    });
    let (mut host_consult, _) = consult_listener.accept().await.unwrap();
    write_frame_limited_async(
        &mut guest_consult,
        &ConsultRequest::ListTargets,
        MAX_CONSULT_FRAME_LEN,
    )
    .await
    .unwrap();
    assert_eq!(
        read_frame_limited_async::<_, ConsultRequest>(&mut host_consult, MAX_CONSULT_FRAME_LEN)
            .await
            .unwrap(),
        ConsultRequest::ListTargets
    );
    write_frame_limited_async(
        &mut host_consult,
        &ConsultResponse::Targets { targets: vec![] },
        MAX_CONSULT_FRAME_LEN,
    )
    .await
    .unwrap();
    assert_eq!(
        read_frame_limited_async::<_, ConsultResponse>(&mut guest_consult, MAX_CONSULT_FRAME_LEN)
            .await
            .unwrap(),
        ConsultResponse::Targets { targets: vec![] }
    );
    drop(guest_consult);
    drop(host_consult);
    consult_bridge.await.unwrap().unwrap();

    // Egress (5002)
    let (mut guest_egress, bridge_egress) = tokio::io::duplex(4096);
    let r_egress = router.clone();
    let egress_bridge = tokio::spawn(async move {
        r_egress
            .bridge_guest_stream(PORT_EGRESS_PROXY, bridge_egress)
            .await
    });
    let (mut host_egress, _) = egress_listener.accept().await.unwrap();
    guest_egress
        .write_all(b"GET / HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut req_buf = [0_u8; 18];
    host_egress.read_exact(&mut req_buf).await.unwrap();
    assert_eq!(&req_buf, b"GET / HTTP/1.1\r\n\r\n");
    drop(guest_egress);
    drop(host_egress);
    egress_bridge.await.unwrap().unwrap();

    // Exited -> Harvest -> Shutdown
    write_frame_limited_async(
        &mut guest_ctrl,
        &GuestControlMsg::Exited {
            exit_code: Some(0),
            signal: None,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    assert_eq!(
        read_frame_limited_async::<_, GuestControlMsg>(&mut host_ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .unwrap(),
        GuestControlMsg::Exited {
            exit_code: Some(0),
            signal: None,
        }
    );

    write_frame_limited_async(
        &mut host_ctrl,
        &HostControlMsg::Harvest {
            include_output: true,
            partial: false,
            deadline_ms: 5_000,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    let _harvest_cmd: HostControlMsg =
        read_frame_limited_async(&mut guest_ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .unwrap();
    write_frame_limited_async(
        &mut guest_ctrl,
        &GuestControlMsg::Harvested {
            partial: false,
            file_count: 1,
            total_bytes: 9,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    assert!(matches!(
        read_frame_limited_async::<_, GuestControlMsg>(&mut host_ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .unwrap(),
        GuestControlMsg::Harvested { file_count: 1, .. }
    ));

    write_frame_limited_async(
        &mut host_ctrl,
        &HostControlMsg::Shutdown,
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    assert_eq!(
        read_frame_limited_async::<_, HostControlMsg>(&mut guest_ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .unwrap(),
        HostControlMsg::Shutdown
    );

    drop(guest_ctrl);
    drop(host_ctrl);
    ctrl_bridge_task.await.unwrap().unwrap();
}

#[tokio::test]
#[ignore = "requires macOS with Virtualization.framework, signed micro-agents-vz-helper, vmlinux, and initramfs (MICRO_AGENTS_VZ_TESTS=1)"]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end 8-phase real macOS Virtualization.framework integration test"
)]
async fn real_macos_vz_executes_ready_prepare_stage_exec_consult_egress_harvest_shutdown() {
    use std::path::PathBuf;
    use std::time::Duration;

    use ma_core::ids::InvocationId;
    use ma_core::traits::{SandboxBackend, SandboxSpec};
    use ma_proto::{
        ConsultRequest, ConsultResponse, GuestControlMsg, HostControlMsg, LogFrame,
        MAX_CONSULT_FRAME_LEN, MAX_CONTROL_FRAME_LEN, MAX_LOG_FRAME_LEN, MAX_TRANSFER_FRAME_LEN,
        PORT_CONSULT, PORT_CONTROL, PORT_EGRESS_PROXY, PORT_LOGS, PORT_TRANSFER, PROTOCOL_VERSION,
        StageFileEntry, StageManifest, TransferMsg, WorkspaceMode, read_frame_limited_async,
        write_frame_limited_async,
    };
    use ma_vmm::vz::{MacosResourceProbe, VzBackend, VzConfig};
    use ma_vz_helper::DEFAULT_VZ_BOOT_ARGS;
    use sha2::{Digest, Sha256};

    if std::env::var("MICRO_AGENTS_VZ_TESTS").as_deref() != Ok("1") {
        return;
    }

    let assets_dir = PathBuf::from(
        std::env::var("MICRO_AGENTS_VZ_ASSETS_DIR")
            .unwrap_or_else(|_| "/var/lib/micro-agents/assets".to_owned()),
    );
    let helper_binary = std::env::var("MICRO_AGENTS_VZ_HELPER_BIN")
        .map_or_else(|_| assets_dir.join("micro-agents-vz-helper"), PathBuf::from);
    let rootfs = std::env::var("MICRO_AGENTS_VZ_ROOTFS").unwrap_or_else(|_| {
        assets_dir
            .join("rootfs.ext4")
            .to_string_lossy()
            .into_owned()
    });
    let workspace = std::env::var("MICRO_AGENTS_VZ_WORKSPACE")
        .ok()
        .map(PathBuf::from);

    let config = VzConfig {
        helper_binary,
        kernel_image_path: assets_dir.join("vmlinux"),
        initramfs_path: assets_dir.join("initramfs.cpio.gz"),
        images_dir: assets_dir,
        boot_args: DEFAULT_VZ_BOOT_ARGS.to_owned(),
        helper_ready_timeout: Duration::from_secs(5),
        verify_entitlements: true,
    };

    let tmp = tempfile::tempdir().unwrap();
    let backend = VzBackend::new(config);
    backend.preflight_check().unwrap();

    let sbx_id = SandboxId::new();
    let spec = SandboxSpec {
        sandbox_id: sbx_id.clone(),
        invocation_id: InvocationId::new(),
        agent_name: "vz-smoke".to_owned(),
        agent_version: "1.0.0".to_owned(),
        image: rootfs,
        vcpus: 1,
        memory_mib: 512,
        scratch_disk_mib: 128,
        workspace_block_path: workspace.clone(),
        workspace_mode: if workspace.is_some() {
            WorkspaceMode::ReadOnly
        } else {
            WorkspaceMode::None
        },
        egress_enabled: true,
        sandbox_dir: tmp.path().join("sandboxes").join(sbx_id.as_str()),
    };

    let handle = backend.spawn(spec.clone()).await.unwrap();
    let probe = MacosResourceProbe::new(tmp.path());
    if let Some(pid) = handle.pid() {
        let snap = probe.sandbox_snapshot(&sbx_id, Some(pid));
        assert!(snap.is_some());
    }

    // 1. Ready
    let mut ctrl = handle.accept_port(PORT_CONTROL).await.unwrap();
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

    // 2. Prepare
    write_frame_limited_async(
        &mut ctrl,
        &HostControlMsg::Prepare {
            workspace_mode: spec.workspace_mode,
            egress_enabled: true,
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
    assert!(matches!(prepared, GuestControlMsg::Prepared { .. }));

    // 3. Stage
    let input_bytes = br#"{"backend":"vz"}"#;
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
    let mut stage = handle.accept_port(PORT_TRANSFER).await.unwrap();
    write_frame_limited_async(
        &mut stage,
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
        &mut stage,
        &TransferMsg::Chunk {
            data: input_bytes.to_vec(),
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await
    .unwrap();
    write_frame_limited_async(
        &mut stage,
        &TransferMsg::FileEnd { sha256: input_sha },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await
    .unwrap();
    write_frame_limited_async(
        &mut stage,
        &TransferMsg::TransferDone {
            file_count: 1,
            total_bytes: input_bytes.len() as u64,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await
    .unwrap();
    drop(stage);
    assert_eq!(
        read_frame_limited_async::<_, GuestControlMsg>(&mut ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .unwrap(),
        GuestControlMsg::Staged
    );

    // 4. Exec + 5. Consult (Port 5003) + 6. Egress (Port 5002)
    write_frame_limited_async(
        &mut ctrl,
        &HostControlMsg::Exec {
            command: "/bin/sh".to_owned(),
            args: vec![
                "-c".to_owned(),
                "test \"$(ls /sys/class/net)\" = \"lo\" && cp /run/input.json /run/output.json"
                    .to_owned(),
            ],
            env: Vec::new(),
            workdir: "/".to_owned(),
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    let mut logs = handle.accept_port(PORT_LOGS).await.unwrap();
    let drain_logs = tokio::spawn(async move {
        while read_frame_limited_async::<_, LogFrame>(&mut logs, MAX_LOG_FRAME_LEN)
            .await
            .is_ok()
        {}
    });
    assert_eq!(PORT_CONSULT, 5003);
    assert_eq!(PORT_EGRESS_PROXY, 5002);
    // Optional Consult (5003) and Egress (5002) handlers are wired when guest opens those ports.
    let consult_probe = handle.accept_port(PORT_CONSULT);
    let egress_probe = handle.accept_port(PORT_EGRESS_PROXY);
    tokio::pin!(consult_probe);
    tokio::pin!(egress_probe);

    let exited = loop {
        tokio::select! {
            msg = read_frame_limited_async::<_, GuestControlMsg>(&mut ctrl, MAX_CONTROL_FRAME_LEN) => {
                match msg.unwrap() {
                    GuestControlMsg::Heartbeat { .. } => {}
                    other => break other,
                }
            }
            Ok(mut consult_stream) = &mut consult_probe => {
                if let Ok(ConsultRequest::ListTargets) =
                    read_frame_limited_async::<_, ConsultRequest>(&mut consult_stream, MAX_CONSULT_FRAME_LEN).await
                {
                    let _ = write_frame_limited_async(
                        &mut consult_stream,
                        &ConsultResponse::Targets { targets: vec![] },
                        MAX_CONSULT_FRAME_LEN,
                    ).await;
                }
            }
            Ok(_egress_stream) = &mut egress_probe => {}
        }
    };
    assert_eq!(
        exited,
        GuestControlMsg::Exited {
            exit_code: Some(0),
            signal: None,
        }
    );
    let _ = drain_logs.await;

    // 7. Harvest
    write_frame_limited_async(
        &mut ctrl,
        &HostControlMsg::Harvest {
            include_output: true,
            partial: false,
            deadline_ms: 5_000,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    let mut harvest = handle.accept_port(PORT_TRANSFER).await.unwrap();
    while let Ok(msg) =
        read_frame_limited_async::<_, TransferMsg>(&mut harvest, MAX_TRANSFER_FRAME_LEN).await
    {
        if matches!(msg, TransferMsg::TransferDone { .. }) {
            break;
        }
    }
    let harvested: GuestControlMsg = read_frame_limited_async(&mut ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();
    assert!(matches!(harvested, GuestControlMsg::Harvested { .. }));

    // 8. Shutdown
    write_frame_limited_async(&mut ctrl, &HostControlMsg::Shutdown, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();
    let exit = handle.stop(Duration::from_secs(5)).await.unwrap();
    assert_eq!(exit.exit_code, Some(0));
    handle.destroy().await.unwrap();
}

#[cfg(feature = "test-util")]
#[tokio::test]
async fn vz_reap_orphans_spares_active_sandboxes() {
    use ma_core::config::RuntimeConfig;
    use ma_core::traits::SandboxBackend;
    use ma_vmm::vz::backend::{VzBackend, VzConfig};

    let tmp = tempfile::tempdir().unwrap();
    let vz_cfg = VzConfig::from_runtime_config(&RuntimeConfig {
        runtime_dir: tmp.path().to_path_buf(),
        ..RuntimeConfig::default()
    });
    let backend = VzBackend::new(vz_cfg);

    let active_id = SandboxId::new();
    let stale_id = SandboxId::new();
    backend.register_active_sandbox_for_test(active_id.clone());

    let active_dir = tmp.path().join("sandboxes").join(active_id.as_str());
    let stale_dir = tmp.path().join("sandboxes").join(stale_id.as_str());
    fs::create_dir_all(&active_dir).unwrap();
    fs::create_dir_all(&stale_dir).unwrap();

    let reaped = backend.reap_orphans(tmp.path()).await.unwrap();
    assert_eq!(reaped, 1);
    assert!(
        active_dir.exists(),
        "active vz sandbox dir must not be reaped"
    );
    assert!(!stale_dir.exists(), "stale vz sandbox dir must be reaped");

    backend.unregister_active_sandbox_for_test(&active_id);
    let reaped_after = backend.reap_orphans(tmp.path()).await.unwrap();
    assert_eq!(reaped_after, 1);
    assert!(!active_dir.exists());
}
