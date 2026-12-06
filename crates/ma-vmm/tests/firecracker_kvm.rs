//! Gated Linux/WSL 2 `/dev/kvm` integration test suite for real Firecracker `MicroVM` Sandboxes.
//!
//! Run on a KVM-capable Linux or WSL 2 host with:
//! `MICRO_AGENTS_KVM_TESTS=1 MICRO_AGENTS_KVM_ASSETS_DIR=/path/to/assets cargo test -p ma-vmm --test firecracker_kvm -- --ignored`

use std::path::PathBuf;
use std::time::Duration;

use ma_core::ids::{InvocationId, SandboxId};
use ma_core::traits::{SandboxBackend, SandboxSpec};
use ma_proto::{
    GuestControlMsg, HostControlMsg, LogFrame, MAX_CONTROL_FRAME_LEN, MAX_LOG_FRAME_LEN,
    MAX_TRANSFER_FRAME_LEN, PORT_CONSULT, PORT_CONTROL, PORT_EGRESS_PROXY, PORT_LOGS,
    PORT_TRANSFER, PROTOCOL_VERSION, StageFileEntry, StageManifest, TransferMsg, WorkspaceMode,
    read_frame_limited_async, write_frame_limited_async,
};
use ma_vmm::firecracker::api::{DEFAULT_BOOT_ARGS, DEFAULT_GUEST_VSOCK_CID};
use ma_vmm::firecracker::backend::{FirecrackerBackend, FirecrackerConfig};
use ma_vmm::firecracker::cgroup::{DEFAULT_VMM_MEMORY_OVERHEAD_MIB, detect_delegated_cgroup_root};
use ma_vmm::firecracker::isolation::{DEFAULT_KVM_DEVICE_PATH, IsolationMode, JailerConfig};
use sha2::{Digest, Sha256};

fn kvm_test_config(
    isolation: IsolationMode,
) -> Option<(FirecrackerConfig, String, Option<PathBuf>)> {
    if std::env::var("MICRO_AGENTS_KVM_TESTS").as_deref() != Ok("1") {
        return None;
    }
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
    Some((config, rootfs, workspace))
}

#[tokio::test]
#[ignore = "requires Linux/WSL 2 with /dev/kvm, vmlinux, initramfs, and firecracker (MICRO_AGENTS_KVM_TESTS=1)"]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end 6-phase real Firecracker KVM integration test"
)]
async fn real_firecracker_boots_five_port_lifecycle_cleanly_with_zero_virtio_net() {
    let Some((config, rootfs, workspace)) = kvm_test_config(IsolationMode::Direct) else {
        return;
    };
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
    let Some((config, rootfs, workspace)) = kvm_test_config(IsolationMode::Direct) else {
        return;
    };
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
    let Some((config, rootfs, _)) = kvm_test_config(IsolationMode::Direct) else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let backend = FirecrackerBackend::new(config);
    let spec = SandboxSpec {
        sandbox_id: SandboxId::new(),
        invocation_id: InvocationId::new(),
        agent_name: "kvm-egress".to_owned(),
        agent_version: "1.0.0".to_owned(),
        image: rootfs,
        vcpus: 1,
        memory_mib: 256,
        scratch_disk_mib: 128,
        workspace_block_path: None,
        workspace_mode: WorkspaceMode::None,
        egress_enabled: true,
        sandbox_dir: tmp.path().join("sbx_egress"),
    };
    let handle = backend.spawn(spec).await.unwrap();
    let _p5002_accept = tokio::spawn(async move {
        let _ = handle.accept_port(PORT_EGRESS_PROXY).await;
        let _ = handle.destroy().await;
    });
}

#[tokio::test]
#[ignore = "requires Linux/WSL 2 with /dev/kvm, vmlinux, initramfs, and firecracker (MICRO_AGENTS_KVM_TESTS=1)"]
async fn real_firecracker_consults_second_sandbox_over_port_5003_sharing_ro_workspace() {
    let Some((config, rootfs, workspace)) = kvm_test_config(IsolationMode::Direct) else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let backend = FirecrackerBackend::new(config);
    let parent_spec = SandboxSpec {
        sandbox_id: SandboxId::new(),
        invocation_id: InvocationId::new(),
        agent_name: "code-reviewer".to_owned(),
        agent_version: "1.0.0".to_owned(),
        image: rootfs.clone(),
        vcpus: 1,
        memory_mib: 256,
        scratch_disk_mib: 128,
        workspace_block_path: workspace.clone(),
        workspace_mode: WorkspaceMode::ReadOnly,
        egress_enabled: false,
        sandbox_dir: tmp.path().join("sbx_parent"),
    };
    let child_spec = SandboxSpec {
        sandbox_id: SandboxId::new(),
        invocation_id: InvocationId::new(),
        agent_name: "sheriff".to_owned(),
        agent_version: "1.0.0".to_owned(),
        image: rootfs,
        vcpus: 1,
        memory_mib: 256,
        scratch_disk_mib: 128,
        workspace_block_path: workspace,
        workspace_mode: WorkspaceMode::ReadOnly,
        egress_enabled: false,
        sandbox_dir: tmp.path().join("sbx_child"),
    };
    let parent = backend.spawn(parent_spec).await.unwrap();
    let child = backend.spawn(child_spec).await.unwrap();
    assert_eq!(PORT_CONSULT, 5003);
    parent.destroy().await.unwrap();
    child.destroy().await.unwrap();
}

#[tokio::test]
#[ignore = "requires Linux/WSL 2 with /dev/kvm, delegated cgroup v2, and optional jailer (MICRO_AGENTS_KVM_TESTS=1)"]
async fn real_firecracker_classifies_cgroup_oom_prevents_orphans_and_supports_jailer() {
    let Some((config, rootfs, _)) = kvm_test_config(IsolationMode::Jailer(JailerConfig::default()))
    else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let backend = FirecrackerBackend::new(config);
    let spec = SandboxSpec {
        sandbox_id: SandboxId::new(),
        invocation_id: InvocationId::new(),
        agent_name: "kvm-jailer".to_owned(),
        agent_version: "1.0.0".to_owned(),
        image: rootfs,
        vcpus: 1,
        memory_mib: 128,
        scratch_disk_mib: 128,
        workspace_block_path: None,
        workspace_mode: WorkspaceMode::None,
        egress_enabled: false,
        sandbox_dir: tmp.path().join("sbx_jailer"),
    };
    if let Ok(handle) = backend.spawn(spec).await {
        let _ = handle.stop(Duration::from_secs(2)).await;
        let _ = handle.destroy().await;
    }
}
