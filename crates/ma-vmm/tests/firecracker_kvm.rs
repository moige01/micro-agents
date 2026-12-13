//! Gated Linux/WSL 2 `/dev/kvm` integration test suite for real Firecracker `MicroVM` Sandboxes.
//!
//! Run on a KVM-capable Linux or WSL 2 host with:
//! `MICRO_AGENTS_KVM_TESTS=1 MICRO_AGENTS_KVM_ASSETS_DIR=/path/to/assets cargo test -p ma-vmm --test firecracker_kvm -- --ignored`

use std::path::PathBuf;
use std::time::Duration;

use ma_core::ids::{InvocationId, SandboxId};
use ma_core::traits::{AsyncStream, SandboxBackend, SandboxHandle, SandboxSpec};
use ma_proto::{
    GuestControlMsg, HostControlMsg, LogFrame, MAX_CONTROL_FRAME_LEN, MAX_LOG_FRAME_LEN,
    MAX_TRANSFER_FRAME_LEN, PORT_CONTROL, PORT_EGRESS_PROXY, PORT_LOGS, PORT_TRANSFER,
    PROTOCOL_VERSION, StageFileEntry, StageManifest, TransferMsg, WorkspaceMode,
    read_frame_limited_async, write_frame_limited_async,
};
use ma_vmm::firecracker::api::{DEFAULT_BOOT_ARGS, DEFAULT_GUEST_VSOCK_CID};
use ma_vmm::firecracker::backend::{FirecrackerBackend, FirecrackerConfig};
use ma_vmm::firecracker::cgroup::{DEFAULT_VMM_MEMORY_OVERHEAD_MIB, detect_delegated_cgroup_root};
use ma_vmm::firecracker::isolation::{DEFAULT_KVM_DEVICE_PATH, IsolationMode};
use sha2::{Digest, Sha256};

/// Builds the backend config from the KVM test environment.
///
/// # Panics
///
/// Panics when `MICRO_AGENTS_KVM_TESTS` is not `1`, so `--ignored` runs on a host without the
/// KVM setup fail loudly instead of passing without exercising anything.
fn kvm_test_config(isolation: IsolationMode) -> (FirecrackerConfig, String, Option<PathBuf>) {
    assert_eq!(
        std::env::var("MICRO_AGENTS_KVM_TESTS").as_deref(),
        Ok("1"),
        "set MICRO_AGENTS_KVM_TESTS=1 (and the asset variables) to run this ignored test"
    );
    let assets_dir = PathBuf::from(
        std::env::var("MICRO_AGENTS_KVM_ASSETS_DIR")
            .unwrap_or_else(|_| "/var/lib/micro-agents/assets".to_owned()),
    );
    let rootfs = std::env::var("MICRO_AGENTS_KVM_ROOTFS").unwrap_or_else(|_| {
        assets_dir
            .join("rootfs.ext4")
            .to_string_lossy()
            .into_owned()
    });
    let workspace = std::env::var("MICRO_AGENTS_KVM_WORKSPACE")
        .ok()
        .map(PathBuf::from);
    let config = FirecrackerConfig {
        firecracker_binary: assets_dir.join("firecracker"),
        kernel_image_path: assets_dir.join("vmlinux"),
        initramfs_path: assets_dir.join("initramfs.cpio.gz"),
        images_dir: assets_dir,
        isolation,
        cgroup_root: detect_delegated_cgroup_root(),
        vmm_memory_overhead_mib: DEFAULT_VMM_MEMORY_OVERHEAD_MIB,
        api_socket_timeout: Duration::from_secs(5),
        boot_args: DEFAULT_BOOT_ARGS.to_owned(),
        guest_cid: DEFAULT_GUEST_VSOCK_CID,
        kvm_device_path: PathBuf::from(DEFAULT_KVM_DEVICE_PATH),
    };
    (config, rootfs, workspace)
}

#[tokio::test]
#[ignore = "requires Linux/WSL 2 with /dev/kvm, vmlinux, initramfs, and firecracker (MICRO_AGENTS_KVM_TESTS=1)"]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end 6-phase real Firecracker KVM integration test"
)]
async fn real_firecracker_boots_five_port_lifecycle_cleanly_with_zero_virtio_net() {
    let (config, rootfs, workspace) = kvm_test_config(IsolationMode::Direct);
    let tmp = tempfile::tempdir().unwrap();
    let backend = FirecrackerBackend::new(config);

    let spec = SandboxSpec {
        sandbox_id: SandboxId::new(),
        invocation_id: InvocationId::new(),
        agent_name: "kvm-smoke".to_owned(),
        agent_version: "1.0.0".to_owned(),
        image: rootfs,
        vcpus: 1,
        memory_mib: 256,
        scratch_disk_mib: 128,
        workspace_block_path: workspace.clone(),
        workspace_mode: if workspace.is_some() {
            WorkspaceMode::ReadOnly
        } else {
            WorkspaceMode::None
        },
        egress_enabled: false,
        sandbox_dir: tmp.path().join("sbx_smoke"),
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

    // 2. Prepare
    write_frame_limited_async(
        &mut ctrl,
        &HostControlMsg::Prepare {
            workspace_mode: spec.workspace_mode,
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

    // 3. Stage
    let input_bytes = br#"{"check":"zero-virtio-net"}"#;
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

    // 4. Exec: verify zero virtio-net (`ls /sys/class/net` has only `lo`) and write output.json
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
    let exited = loop {
        match read_frame_limited_async::<_, GuestControlMsg>(&mut ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .unwrap()
        {
            GuestControlMsg::Heartbeat { .. } => {}
            other => break other,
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

    // 5. Harvest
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

    // 6. Shutdown -> clean exit_code = 0
    write_frame_limited_async(&mut ctrl, &HostControlMsg::Shutdown, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();
    let exit = handle.stop(Duration::from_secs(5)).await.unwrap();
    assert_eq!(exit.exit_code, Some(0));
    handle.destroy().await.unwrap();
}

#[tokio::test]
#[ignore = "requires Linux/WSL 2 with /dev/kvm, vmlinux, initramfs, and firecracker (MICRO_AGENTS_KVM_TESTS=1)"]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end rootless immutability and harvest attack rejection test"
)]
async fn real_firecracker_enforces_rootless_immutability_and_rejects_harvest_symlinks_and_hardlinks()
 {
    let (config, rootfs, workspace) = kvm_test_config(IsolationMode::Direct);
    let tmp = tempfile::tempdir().unwrap();
    let backend = FirecrackerBackend::new(config);
    let spec = SandboxSpec {
        sandbox_id: SandboxId::new(),
        invocation_id: InvocationId::new(),
        agent_name: "kvm-immutability".to_owned(),
        agent_version: "1.0.0".to_owned(),
        image: rootfs,
        vcpus: 1,
        memory_mib: 256,
        scratch_disk_mib: 128,
        workspace_block_path: workspace.clone(),
        workspace_mode: if workspace.is_some() {
            WorkspaceMode::ReadOnly
        } else {
            WorkspaceMode::None
        },
        egress_enabled: true,
        sandbox_dir: tmp.path().join("sbx_immut"),
    };

    let handle = backend.spawn(spec.clone()).await.unwrap();
    let mut ctrl = handle.accept_port(PORT_CONTROL).await.unwrap();
    let _ready: GuestControlMsg = read_frame_limited_async(&mut ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();

    write_frame_limited_async(
        &mut ctrl,
        &HostControlMsg::Prepare {
            workspace_mode: spec.workspace_mode,
            egress_enabled: true,
            proxy_ca_pem: Some(
                b"-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n".to_vec(),
            ),
            agent_uid: 1000,
            agent_gid: 1000,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    let _prepared: GuestControlMsg = read_frame_limited_async(&mut ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();

    // Stage input.json, prompt.md, inputs/a.txt, runtime/cfg.json
    let files = [
        ("input.json", b"{}".as_slice()),
        ("prompt.md", b"hi".as_slice()),
        ("inputs/a.txt", b"a".as_slice()),
        ("runtime/cfg.json", b"{}".as_slice()),
    ];
    let manifest = StageManifest {
        files: files
            .iter()
            .map(|(p, d)| StageFileEntry {
                path: (*p).to_owned(),
                size_bytes: d.len() as u64,
                sha256: hex::encode(Sha256::digest(d)),
                read_only: true,
            })
            .collect(),
    };
    write_frame_limited_async(
        &mut ctrl,
        &HostControlMsg::Stage { manifest },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    let mut stage = handle.accept_port(PORT_TRANSFER).await.unwrap();
    let mut total_bytes = 0_u64;
    for (p, d) in files {
        let sha = hex::encode(Sha256::digest(d));
        write_frame_limited_async(
            &mut stage,
            &TransferMsg::StageFileStart {
                path: p.to_owned(),
                size_bytes: d.len() as u64,
                sha256: sha.clone(),
                read_only: true,
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await
        .unwrap();
        write_frame_limited_async(
            &mut stage,
            &TransferMsg::Chunk { data: d.to_vec() },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await
        .unwrap();
        write_frame_limited_async(
            &mut stage,
            &TransferMsg::FileEnd { sha256: sha },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await
        .unwrap();
        total_bytes += d.len() as u64;
    }
    write_frame_limited_async(
        &mut stage,
        &TransferMsg::TransferDone {
            file_count: 4,
            total_bytes,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await
    .unwrap();
    drop(stage);
    let _staged: GuestControlMsg = read_frame_limited_async(&mut ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();

    // Probe immutability + plant symlink and hardlink attacks under /run/artifacts/
    let script = concat!(
        "(! sh -c 'echo x >> /run/input.json' 2>/dev/null) && ",
        "(! sh -c 'echo x >> /run/prompt.md' 2>/dev/null) && ",
        "(! sh -c 'echo x >> /run/inputs/a.txt' 2>/dev/null) && ",
        "(! sh -c 'echo x >> /run/runtime/cfg.json' 2>/dev/null) && ",
        "(! sh -c 'echo x >> /etc/micro-agents/proxy-ca.pem' 2>/dev/null) && ",
        "ln -s /etc/passwd /run/artifacts/evil-symlink && ",
        "echo real > /run/artifacts/legit.txt && ",
        "ln /run/artifacts/legit.txt /run/artifacts/evil-hardlink"
    );
    write_frame_limited_async(
        &mut ctrl,
        &HostControlMsg::Exec {
            command: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), script.to_owned()],
            env: Vec::new(),
            workdir: "/".to_owned(),
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    let _logs = handle.accept_port(PORT_LOGS).await.unwrap();
    let exited = loop {
        match read_frame_limited_async::<_, GuestControlMsg>(&mut ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .unwrap()
        {
            GuestControlMsg::Heartbeat { .. } => {}
            other => break other,
        }
    };
    assert_eq!(
        exited,
        GuestControlMsg::Exited {
            exit_code: Some(0),
            signal: None,
        }
    );

    // Harvest must reject both symlink and hardlinked files with HarvestError
    write_frame_limited_async(
        &mut ctrl,
        &HostControlMsg::Harvest {
            include_output: false,
            partial: false,
            deadline_ms: 5_000,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    let mut harvest = handle.accept_port(PORT_TRANSFER).await.unwrap();
    let mut errors = 0_u32;
    while let Ok(msg) =
        read_frame_limited_async::<_, TransferMsg>(&mut harvest, MAX_TRANSFER_FRAME_LEN).await
    {
        match msg {
            TransferMsg::HarvestError { .. } => errors += 1,
            TransferMsg::TransferDone { file_count, .. } => {
                assert_eq!(file_count, 0);
                break;
            }
            _ => {}
        }
    }
    assert!(
        errors >= 2,
        "expected HarvestError for symlink and hardlink"
    );

    write_frame_limited_async(&mut ctrl, &HostControlMsg::Shutdown, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();
    handle.destroy().await.unwrap();
}

#[tokio::test]
#[ignore = "requires Linux/WSL 2 with /dev/kvm, vmlinux, initramfs, and firecracker (MICRO_AGENTS_KVM_TESTS=1)"]
async fn real_firecracker_routes_egress_over_loopback_port_5002_and_blocks_airgapped() {
    let (config, rootfs, _) = kvm_test_config(IsolationMode::Direct);
    let tmp = tempfile::tempdir().unwrap();
    let backend = FirecrackerBackend::new(config);
    let spec = |name: &str, egress_enabled: bool| SandboxSpec {
        sandbox_id: SandboxId::new(),
        invocation_id: InvocationId::new(),
        agent_name: name.to_owned(),
        agent_version: "1.0.0".to_owned(),
        image: rootfs.clone(),
        vcpus: 1,
        memory_mib: 256,
        scratch_disk_mib: 128,
        workspace_block_path: None,
        workspace_mode: WorkspaceMode::None,
        egress_enabled,
        sandbox_dir: tmp.path().join(format!("sbx_{name}")),
    };

    // Egress-enabled: the guest exposes a loopback proxy, and a connection to it opens Port 5002.
    let handle = backend.spawn(spec("egress", true)).await.unwrap();
    let mut ctrl = expect_ready(handle.as_ref()).await;
    let proxy_port = prepare(&mut ctrl, WorkspaceMode::None, true).await;
    assert!(
        proxy_port.is_some(),
        "egress-enabled sandbox must expose a loopback proxy port"
    );
    stage_empty(handle.as_ref(), &mut ctrl).await;
    send_exec(
        &mut ctrl,
        "curl -s -m 3 -o /dev/null \"$HTTP_PROXY\" || wget -q -T 3 -O /dev/null \"$HTTP_PROXY\" || true",
    )
    .await;
    let logs = drain_logs(handle.as_ref()).await;
    let egress_stream = tokio::time::timeout(GUEST_WAIT, handle.accept_port(PORT_EGRESS_PROXY))
        .await
        .expect("guest loopback proxy never opened Port 5002")
        .unwrap();
    drop(egress_stream);
    let exited = wait_exited(&mut ctrl).await;
    assert!(matches!(exited, GuestControlMsg::Exited { .. }));
    let _ = logs.await;
    handle.destroy().await.unwrap();

    // Air-gapped: no proxy port and no proxy variables in the agent environment.
    let handle = backend.spawn(spec("airgapped", false)).await.unwrap();
    let mut ctrl = expect_ready(handle.as_ref()).await;
    assert_eq!(prepare(&mut ctrl, WorkspaceMode::None, false).await, None);
    stage_empty(handle.as_ref(), &mut ctrl).await;
    send_exec(
        &mut ctrl,
        "test -z \"$HTTP_PROXY$HTTPS_PROXY\" && test \"$(ls /sys/class/net)\" = \"lo\"",
    )
    .await;
    let logs = drain_logs(handle.as_ref()).await;
    assert_eq!(
        wait_exited(&mut ctrl).await,
        GuestControlMsg::Exited {
            exit_code: Some(0),
            signal: None,
        },
        "air-gapped sandbox must have no proxy variables and no network interface besides lo"
    );
    let _ = logs.await;
    handle.destroy().await.unwrap();
}

#[tokio::test]
#[ignore = "requires Linux/WSL 2 with /dev/kvm, vmlinux, initramfs, firecracker, and MICRO_AGENTS_KVM_WORKSPACE (MICRO_AGENTS_KVM_TESTS=1)"]
async fn real_firecracker_boots_two_sandboxes_sharing_one_ro_workspace() {
    let (config, rootfs, workspace) = kvm_test_config(IsolationMode::Direct);
    let workspace = workspace.expect("set MICRO_AGENTS_KVM_WORKSPACE to a read-only ext4 image");
    let tmp = tempfile::tempdir().unwrap();
    let backend = FirecrackerBackend::new(config);
    let spec = |name: &str| SandboxSpec {
        sandbox_id: SandboxId::new(),
        invocation_id: InvocationId::new(),
        agent_name: name.to_owned(),
        agent_version: "1.0.0".to_owned(),
        image: rootfs.clone(),
        vcpus: 1,
        memory_mib: 256,
        scratch_disk_mib: 128,
        workspace_block_path: Some(workspace.clone()),
        workspace_mode: WorkspaceMode::ReadOnly,
        egress_enabled: false,
        sandbox_dir: tmp.path().join(format!("sbx_{name}")),
    };
    let parent = backend.spawn(spec("code-reviewer")).await.unwrap();
    let child = backend.spawn(spec("sheriff")).await.unwrap();

    // Both sandboxes mount the same image read-only at the same time.
    for handle in [parent.as_ref(), child.as_ref()] {
        let mut ctrl = expect_ready(handle).await;
        assert_eq!(
            prepare(&mut ctrl, WorkspaceMode::ReadOnly, false).await,
            None
        );
        stage_empty(handle, &mut ctrl).await;
        send_exec(
            &mut ctrl,
            "test -d /workspace && ! touch /workspace/.ma-write-probe 2>/dev/null",
        )
        .await;
        let logs = drain_logs(handle).await;
        assert_eq!(
            wait_exited(&mut ctrl).await,
            GuestControlMsg::Exited {
                exit_code: Some(0),
                signal: None,
            },
            "shared workspace must be mounted and read-only in every sandbox"
        );
        let _ = logs.await;
    }
    parent.destroy().await.unwrap();
    child.destroy().await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires Linux/WSL 2 with /dev/kvm, delegated cgroup v2, and the jailer binary (MICRO_AGENTS_KVM_TESTS=1)"]
async fn real_firecracker_jailer_boots_and_leaves_no_orphan_vmm_after_destroy() {
    use std::sync::Arc;

    use ma_vmm::firecracker::isolation::JailerConfig;

    use ma_vmm::firecracker::broker::{
        BrokerConfig, JailBrokerServer, SocketJailBrokerClient, create_unix_socketpair,
        run_broker_loop,
    };

    let (config, rootfs, _) = kvm_test_config(IsolationMode::Jailer(JailerConfig::default()));
    let tmp = tempfile::tempdir().unwrap();
    let mut allowed = vec![config.images_dir.clone(), tmp.path().to_path_buf()];
    if let Some(parent) = PathBuf::from(&rootfs).parent() {
        allowed.push(parent.to_path_buf());
    }
    let assets_dir = config.images_dir.clone();
    let broker_cfg = BrokerConfig {
        firecracker_binary: config.firecracker_binary.clone(),
        jailer_binary: assets_dir.join("jailer"),
        chroot_base_dir: PathBuf::from("/srv/jailer"),
        cgroup_v2_mount: PathBuf::from("/sys/fs/cgroup"),
        parent_cgroup: None,
        cgroup_version: 2,
        numa_node: None,
        uid_range_start: 60_000,
        uid_range_end: 64_999,
        daemon_uid: 999,
        api_socket_timeout: config.api_socket_timeout,
        allowed_source_dirs: allowed,
    };

    let (client_fd, broker_fd) = create_unix_socketpair().unwrap();
    let broker_thread = std::thread::spawn(move || {
        let mut server = JailBrokerServer::new(broker_cfg).expect("broker init");
        run_broker_loop(&mut server, broker_fd);
    });
    let broker_client = Arc::new(SocketJailBrokerClient::from_fd(client_fd));
    let backend = FirecrackerBackend::with_jail_broker(config, broker_client);

    let spec = SandboxSpec {
        sandbox_id: SandboxId::new(),
        invocation_id: InvocationId::new(),
        agent_name: "kvm-jailer".to_owned(),
        agent_version: "1.0.0".to_owned(),
        image: rootfs.clone(),
        vcpus: 1,
        memory_mib: 128,
        scratch_disk_mib: 128,
        workspace_block_path: None,
        workspace_mode: WorkspaceMode::None,
        egress_enabled: false,
        sandbox_dir: tmp.path().join("sbx_jailer"),
    };
    let handle = backend.spawn(spec).await.expect("jailer spawn");
    let pid = handle.pid().expect("jailed VMM pid");
    let _ctrl = expect_ready(handle.as_ref()).await;

    let exit = handle.stop(Duration::from_secs(2)).await.unwrap();
    assert!(
        !exit.oom_killed,
        "an idle 128 MiB sandbox must not be OOM-killed"
    );
    handle.destroy().await.unwrap();
    drop(handle);
    assert!(
        !PathBuf::from(format!("/proc/{pid}")).exists(),
        "jailed VMM process {pid} must not outlive destroy()"
    );

    // Spawn a second jailed VMM and drop the backend/broker client while the guest is still
    // running (keeping `ctrl2` open) to verify socketpair EOF kills the live VMM.
    let spec2 = SandboxSpec {
        sandbox_id: SandboxId::new(),
        invocation_id: InvocationId::new(),
        agent_name: "kvm-jailer-eof".to_owned(),
        agent_version: "1.0.0".to_owned(),
        image: rootfs,
        vcpus: 1,
        memory_mib: 128,
        scratch_disk_mib: 128,
        workspace_block_path: None,
        workspace_mode: WorkspaceMode::None,
        egress_enabled: false,
        sandbox_dir: tmp.path().join("sbx_jailer_eof"),
    };
    let handle2 = backend.spawn(spec2).await.expect("second jailer spawn");
    let pid2 = handle2.pid().expect("second jailed VMM pid");
    let ctrl2 = expect_ready(handle2.as_ref()).await;
    assert!(
        PathBuf::from(format!("/proc/{pid2}")).exists(),
        "second jailed VMM {pid2} should be running before socketpair EOF"
    );

    drop(handle2);
    drop(backend);
    broker_thread.join().unwrap();
    drop(ctrl2);

    assert!(
        !PathBuf::from(format!("/proc/{pid2}")).exists(),
        "jailed VMM process {pid2} must be killed when broker socketpair hits EOF"
    );
}

/// Upper bound for one guest round trip (boot, exec, port open) on a KVM host.
const GUEST_WAIT: Duration = Duration::from_secs(30);

/// Accepts the control port and checks the guest's `Ready` handshake.
async fn expect_ready(handle: &dyn SandboxHandle) -> Box<dyn AsyncStream> {
    let mut ctrl = tokio::time::timeout(GUEST_WAIT, handle.accept_port(PORT_CONTROL))
        .await
        .expect("guest never opened the control port")
        .unwrap();
    let ready: GuestControlMsg = read_frame_limited_async(&mut ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();
    assert!(
        matches!(
            ready,
            GuestControlMsg::Ready {
                protocol_version: PROTOCOL_VERSION,
                ..
            }
        ),
        "unexpected first control frame: {ready:?}"
    );
    ctrl
}

/// Sends `Prepare` and returns the guest's advertised loopback proxy port.
async fn prepare(
    ctrl: &mut Box<dyn AsyncStream>,
    workspace_mode: WorkspaceMode,
    egress_enabled: bool,
) -> Option<u16> {
    write_frame_limited_async(
        &mut *ctrl,
        &HostControlMsg::Prepare {
            workspace_mode,
            egress_enabled,
            proxy_ca_pem: None,
            agent_uid: 1000,
            agent_gid: 1000,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    match read_frame_limited_async::<_, GuestControlMsg>(&mut *ctrl, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap()
    {
        GuestControlMsg::Prepared { proxy_port } => proxy_port,
        other => panic!("expected Prepared, got {other:?}"),
    }
}

/// Stages an empty manifest so the guest moves to `Staged`.
async fn stage_empty(handle: &dyn SandboxHandle, ctrl: &mut Box<dyn AsyncStream>) {
    write_frame_limited_async(
        &mut *ctrl,
        &HostControlMsg::Stage {
            manifest: StageManifest { files: Vec::new() },
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
    let mut stage = tokio::time::timeout(GUEST_WAIT, handle.accept_port(PORT_TRANSFER))
        .await
        .expect("guest never opened the transfer port")
        .unwrap();
    write_frame_limited_async(
        &mut stage,
        &TransferMsg::TransferDone {
            file_count: 0,
            total_bytes: 0,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await
    .unwrap();
    drop(stage);
    assert_eq!(
        read_frame_limited_async::<_, GuestControlMsg>(&mut *ctrl, MAX_CONTROL_FRAME_LEN)
            .await
            .unwrap(),
        GuestControlMsg::Staged
    );
}

/// Starts `script` under `/bin/sh -c` as the agent process.
async fn send_exec(ctrl: &mut Box<dyn AsyncStream>, script: &str) {
    write_frame_limited_async(
        &mut *ctrl,
        &HostControlMsg::Exec {
            command: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), script.to_owned()],
            env: Vec::new(),
            workdir: "/".to_owned(),
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .unwrap();
}

/// Accepts the log port and drains it in the background.
async fn drain_logs(handle: &dyn SandboxHandle) -> tokio::task::JoinHandle<()> {
    let mut logs = tokio::time::timeout(GUEST_WAIT, handle.accept_port(PORT_LOGS))
        .await
        .expect("guest never opened the log port")
        .unwrap();
    tokio::spawn(async move {
        while read_frame_limited_async::<_, LogFrame>(&mut logs, MAX_LOG_FRAME_LEN)
            .await
            .is_ok()
        {}
    })
}

/// Reads control frames, skipping heartbeats, until the agent process exits.
async fn wait_exited(ctrl: &mut Box<dyn AsyncStream>) -> GuestControlMsg {
    tokio::time::timeout(GUEST_WAIT, async {
        loop {
            match read_frame_limited_async::<_, GuestControlMsg>(&mut *ctrl, MAX_CONTROL_FRAME_LEN)
                .await
                .unwrap()
            {
                GuestControlMsg::Heartbeat { .. } => {}
                other => break other,
            }
        }
    })
    .await
    .expect("agent process never exited")
}
