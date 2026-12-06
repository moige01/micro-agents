use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use ma_core::config::RuntimeConfig;
#[cfg(not(target_os = "linux"))]
use ma_core::ids::InvocationId;
use ma_core::ids::SandboxId;
use ma_core::traits::SandboxBackend;
#[cfg(not(target_os = "linux"))]
use ma_core::traits::SandboxSpec;
#[cfg(not(target_os = "linux"))]
use ma_proto::WorkspaceMode;
use ma_vmm::firecracker::backend::{
    ALL_VSOCK_PORTS, FirecrackerBackend, FirecrackerConfig, resolve_rootfs_image_path,
    vsock_port_socket_path,
};
use ma_vmm::firecracker::isolation::{
    IsolationMode, JailerConfig, PINNED_FIRECRACKER_VERSION, build_direct_launch_spec,
    build_jailer_launch_spec, format_kvm_error_message, sanitize_jailer_id,
};

#[test]
fn builds_direct_and_jailer_launch_specs_for_pinned_firecracker_v1_10_1_without_removed_seccomp_level_flag()
 {
    assert_eq!(PINNED_FIRECRACKER_VERSION, "v1.10.1");

    let sbx = SandboxId::new();
    let fc_bin = Path::new("/var/lib/micro-agents/assets/firecracker");
    let api_sock = Path::new("/var/lib/micro-agents/sandboxes/sbx/firecracker.sock");

    let direct = build_direct_launch_spec(fc_bin, &sbx, api_sock);
    assert_eq!(direct.program, fc_bin);
    assert!(
        !direct.args.iter().any(|arg| arg == "--seccomp-level"),
        "Firecracker v1.10.1 rejects removed --seccomp-level flag: {:?}",
        direct.args
    );
    assert!(
        !direct.args.iter().any(|arg| arg == "--no-seccomp"),
        "default strict seccomp must remain enabled: {:?}",
        direct.args
    );
    assert!(
        direct
            .args
            .windows(2)
            .any(|w| w == ["--api-sock", api_sock.to_str().unwrap()])
    );
    assert!(direct.chroot_root.is_none());

    let jailer_id = sanitize_jailer_id(&sbx).unwrap();
    assert!(
        jailer_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    );

    let jailer_cfg = JailerConfig {
        jailer_binary: PathBuf::from("/usr/bin/jailer"),
        chroot_base_dir: PathBuf::from("/srv/jailer"),
        uid: 1001,
        gid: 1001,
        numa_node: Some(0),
        parent_cgroup: Some("micro-agents".to_owned()),
        cgroup_version: 2,
    };
    let jailed = build_jailer_launch_spec(fc_bin, &sbx, &jailer_cfg).unwrap();
    assert_eq!(jailed.program, Path::new("/usr/bin/jailer"));
    assert!(jailed.args.windows(2).any(|w| w == ["--id", &jailer_id]));
    assert!(jailed.args.windows(2).any(|w| w == ["--uid", "1001"]));
    assert!(jailed.args.windows(2).any(|w| w == ["--gid", "1001"]));
    assert!(
        jailed
            .args
            .windows(2)
            .any(|w| w == ["--cgroup-version", "2"])
    );
    assert!(
        jailed
            .args
            .windows(2)
            .any(|w| w == ["--parent-cgroup", "micro-agents"])
    );
    assert!(jailed.args.windows(2).any(|w| w == ["--numa-node", "0"]));
    assert!(
        !jailed
            .args
            .iter()
            .any(|arg| arg == "--seccomp-level" || arg == "--no-seccomp" || arg == "--"),
        "Firecracker v1.10.1 jailer launch must not forward removed --seccomp-level: {:?}",
        jailed.args
    );
    assert!(jailed.chroot_root.is_some());
}

#[test]
fn formats_actionable_kvm_error_messages_for_wsl2_and_linux() {
    let not_found = io::Error::new(io::ErrorKind::NotFound, "No such file or directory");
    let wsl_msg = format_kvm_error_message(Path::new("/dev/kvm"), &not_found, true);
    assert!(wsl_msg.contains("kvm_amd") || wsl_msg.contains("kvm_intel"));
    assert!(wsl_msg.contains("nestedVirtualization"));

    let perm_denied = io::Error::new(io::ErrorKind::PermissionDenied, "Permission denied");
    let linux_msg = format_kvm_error_message(Path::new("/dev/kvm"), &perm_denied, false);
    assert!(linux_msg.contains("kvm"));
}

#[test]
fn computes_all_five_vsock_port_socket_paths_and_resolves_rootfs_images() {
    let base = Path::new("/var/lib/micro-agents/sandboxes/sbx_1/vsock.sock");
    let paths: Vec<String> = ALL_VSOCK_PORTS
        .iter()
        .map(|&p| {
            vsock_port_socket_path(base, p)
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    assert_eq!(
        paths,
        vec![
            "/var/lib/micro-agents/sandboxes/sbx_1/vsock.sock_5001",
            "/var/lib/micro-agents/sandboxes/sbx_1/vsock.sock_5002",
            "/var/lib/micro-agents/sandboxes/sbx_1/vsock.sock_5003",
            "/var/lib/micro-agents/sandboxes/sbx_1/vsock.sock_5004",
            "/var/lib/micro-agents/sandboxes/sbx_1/vsock.sock_5005",
        ]
    );

    let tmp = tempfile::tempdir().unwrap();
    let digest = "1".repeat(64);
    let cached =
        resolve_rootfs_image_path(tmp.path(), &format!("ghcr.io/acme/claude@sha256:{digest}"))
            .unwrap();
    assert_eq!(cached, tmp.path().join(format!("{digest}.ext4")));

    // Existing direct file path also resolves cleanly
    let direct_file = tmp.path().join("custom.ext4");
    fs::write(&direct_file, b"ext4").unwrap();
    assert_eq!(
        resolve_rootfs_image_path(tmp.path(), direct_file.to_str().unwrap()).unwrap(),
        direct_file
    );

    // Unpinned tag without existing local file is rejected
    let err = resolve_rootfs_image_path(tmp.path(), "ghcr.io/acme/claude:latest").unwrap_err();
    assert!(err.is_invalid_input());
}

#[tokio::test]
async fn backend_reaps_stale_sandbox_directories_and_rejects_non_linux_spawn() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = RuntimeConfig {
        runtime_dir: tmp.path().to_path_buf(),
        ..RuntimeConfig::default()
    };
    cfg.vmm.isolation_mode = "direct".to_owned();

    let fc_cfg = FirecrackerConfig::from_runtime_config(&cfg);
    assert_eq!(fc_cfg.isolation, IsolationMode::Direct);

    let backend = FirecrackerBackend::new(fc_cfg);
    assert_eq!(backend.name(), "firecracker");

    // Seed two stale sandbox directories under <runtime_dir>/sandboxes/
    let s1 = tmp.path().join("sandboxes").join("sbx_stale_1");
    let s2 = tmp.path().join("sandboxes").join("sbx_stale_2");
    fs::create_dir_all(&s1).unwrap();
    fs::create_dir_all(&s2).unwrap();
    fs::write(s1.join("scratch.ext4"), b"stale").unwrap();

    let reaped = backend.reap_orphans(tmp.path()).await.unwrap();
    assert_eq!(reaped, 2);
    assert!(!s1.exists());
    assert!(!s2.exists());

    #[cfg(not(target_os = "linux"))]
    {
        let spec = SandboxSpec {
            sandbox_id: SandboxId::new(),
            invocation_id: InvocationId::new(),
            agent_name: "code-reviewer".to_owned(),
            agent_version: "1.0.0".to_owned(),
            image: format!("ghcr.io/acme/claude@sha256:{}", "a".repeat(64)),
            vcpus: 1,
            memory_mib: 512,
            scratch_disk_mib: 256,
            workspace_block_path: None,
            workspace_mode: WorkspaceMode::None,
            egress_enabled: false,
            sandbox_dir: tmp.path().join("sandboxes").join("sbx_win"),
        };
        let Err(err) = backend.spawn(spec).await else {
            panic!("expected unsupported platform error on non-Linux host");
        };
        assert!(err.to_string().contains("Linux") || err.to_string().contains("unsupported"));
    }
}
