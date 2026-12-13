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
    IsolationMode, JailerConfig, build_direct_launch_spec, build_jailer_launch_spec,
    format_kvm_error_message, sanitize_jailer_id,
};

#[test]
fn builds_direct_and_jailer_launch_specs_for_pinned_firecracker_v1_10_1_without_removed_seccomp_level_flag()
 {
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
        uid_range_start: 60_000,
        uid_range_end: 60_999,
        numa_node: Some(0),
        parent_cgroup: Some("micro-agents".to_owned()),
        cgroup_version: 2,
        ..JailerConfig::default()
    };
    let jailed = build_jailer_launch_spec(fc_bin, &sbx, &jailer_cfg, 60_001, 60_001).unwrap();
    assert_eq!(jailed.program, Path::new("/usr/bin/jailer"));
    assert!(jailed.args.windows(2).any(|w| w == ["--id", &jailer_id]));
    assert!(jailed.args.windows(2).any(|w| w == ["--uid", "60001"]));
    assert!(jailed.args.windows(2).any(|w| w == ["--gid", "60001"]));
    build_jailer_launch_spec(fc_bin, &sbx, &jailer_cfg, 0, 60_001).unwrap_err();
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

#[cfg(feature = "test-util")]
#[tokio::test]
async fn firecracker_reap_orphans_spares_active_sandboxes_and_cgroups() {
    let tmp = tempfile::tempdir().unwrap();
    let cgroup_root = tmp.path().join("cgroup");
    fs::create_dir_all(&cgroup_root).unwrap();

    let mut fc_cfg = FirecrackerConfig::from_runtime_config(&RuntimeConfig {
        runtime_dir: tmp.path().to_path_buf(),
        ..RuntimeConfig::default()
    });
    fc_cfg.cgroup_root = Some(cgroup_root.clone());

    let backend = FirecrackerBackend::new(fc_cfg);

    let active_id = SandboxId::new();
    let stale_id = SandboxId::new();
    backend.register_active_sandbox_for_test(active_id.clone());

    let active_dir = tmp.path().join("sandboxes").join(active_id.as_str());
    let stale_dir = tmp.path().join("sandboxes").join(stale_id.as_str());
    fs::create_dir_all(&active_dir).unwrap();
    fs::create_dir_all(&stale_dir).unwrap();

    let active_cg = cgroup_root.join(format!("ma-{active_id}"));
    let stale_cg = cgroup_root.join(format!("ma-{stale_id}"));
    fs::create_dir_all(&active_cg).unwrap();
    fs::write(active_cg.join("cgroup.kill"), "0").unwrap();
    fs::create_dir_all(&stale_cg).unwrap();

    let expected_reaped = if cfg!(target_os = "linux") { 2 } else { 1 };
    let reaped = backend.reap_orphans(tmp.path()).await.unwrap();
    assert!(active_dir.exists(), "active sandbox dir must not be reaped");
    assert!(!stale_dir.exists(), "stale sandbox dir must be reaped");
    assert!(active_cg.exists(), "active cgroup leaf must not be reaped");
    assert_eq!(
        fs::read_to_string(active_cg.join("cgroup.kill")).unwrap(),
        "0",
        "active cgroup must never have cgroup.kill triggered"
    );
    if cfg!(target_os = "linux") {
        assert!(!stale_cg.exists(), "stale cgroup leaf must be reaped");
    }
    assert_eq!(reaped, expected_reaped);

    // Once unregistered, a subsequent sweep triggers cgroup.kill and reaps the sandbox directory.
    backend.unregister_active_sandbox_for_test(&active_id);
    let reaped_after = backend.reap_orphans(tmp.path()).await.unwrap();
    assert!(!active_dir.exists());
    if cfg!(target_os = "linux") {
        assert_eq!(
            fs::read_to_string(active_cg.join("cgroup.kill")).unwrap(),
            "1",
            "unregistered cgroup must be killed on sweep"
        );
    }
    assert_eq!(reaped_after, 1);
}

#[cfg(feature = "test-util")]
#[tokio::test]
async fn firecracker_reap_orphans_reaps_jailer_cgroups_and_skips_v1_or_missing_parent() {
    let tmp = tempfile::tempdir().unwrap();
    let chroot_base = tmp.path().join("jailer");
    let cgroup_mount = tmp.path().join("cgroup");

    let mut fc_cfg = FirecrackerConfig::from_runtime_config(&RuntimeConfig {
        runtime_dir: tmp.path().to_path_buf(),
        ..RuntimeConfig::default()
    });
    fc_cfg.isolation = IsolationMode::Jailer(JailerConfig {
        chroot_base_dir: chroot_base.clone(),
        cgroup_v2_mount: cgroup_mount.clone(),
        ..JailerConfig::default()
    });

    // Missing jailer cgroup parent directory is a clean no-op.
    let backend = FirecrackerBackend::new(fc_cfg.clone());
    assert_eq!(backend.reap_orphans(tmp.path()).await.unwrap(), 0);

    // Seed stale jailer cgroup and matching stale jail dir, plus an orphaned cgroup with no jail dir.
    let stale_with_jail = SandboxId::new();
    let orphan_cg_only = SandboxId::new();
    let stale_with_jail_id = sanitize_jailer_id(&stale_with_jail).unwrap();
    let orphan_cg_only_id = sanitize_jailer_id(&orphan_cg_only).unwrap();

    let cg_parent = cgroup_mount.join("firecracker");
    let cg_1 = cg_parent.join(&stale_with_jail_id);
    let cg_2 = cg_parent.join(&orphan_cg_only_id);
    let jail_1 = chroot_base.join("firecracker").join(&stale_with_jail_id);
    fs::create_dir_all(&cg_1).unwrap();
    fs::create_dir_all(&cg_2).unwrap();
    fs::create_dir_all(jail_1.join("root")).unwrap();

    // cgroup_version != 2 skips jailer cgroup scanning (only reaps the stale jail dir).
    let mut v1_cfg = fc_cfg.clone();
    v1_cfg.isolation = IsolationMode::Jailer(JailerConfig {
        chroot_base_dir: chroot_base.clone(),
        cgroup_v2_mount: cgroup_mount.clone(),
        cgroup_version: 1,
        ..JailerConfig::default()
    });
    let v1_reaped = FirecrackerBackend::new(v1_cfg)
        .reap_orphans(tmp.path())
        .await
        .unwrap();
    assert_eq!(v1_reaped, 1);
    assert!(!jail_1.exists());
    assert!(cg_1.exists(), "cgroup_version != 2 must not scan cgroups");
    assert!(cg_2.exists());

    // Recreate jail_1 and run with cgroup_version == 2: both cgroups and jail_1 are reaped.
    fs::create_dir_all(jail_1.join("root")).unwrap();
    let reaped = backend.reap_orphans(tmp.path()).await.unwrap();
    assert_eq!(reaped, 3);
    assert!(!cg_1.exists());
    assert!(!cg_2.exists());
    assert!(!jail_1.exists());
}

#[cfg(feature = "test-util")]
#[tokio::test]
async fn firecracker_reap_orphans_writes_cgroup_kill_and_spares_active_and_siblings() {
    let tmp = tempfile::tempdir().unwrap();
    let chroot_base = tmp.path().join("jailer");
    let cgroup_mount = tmp.path().join("cgroup");
    let parent_cg = cgroup_mount.join("ma.slice");

    let active_id = SandboxId::new();
    let stale_id = SandboxId::new();
    let active_jailer_id = sanitize_jailer_id(&active_id).unwrap();
    let stale_jailer_id = sanitize_jailer_id(&stale_id).unwrap();

    let active_cg = parent_cg.join(&active_jailer_id);
    let stale_cg = parent_cg.join(&stale_jailer_id);
    let sibling_cg = parent_cg.join("other-service");
    let active_jail = chroot_base.join("firecracker").join(&active_jailer_id);
    let stale_jail = chroot_base.join("firecracker").join(&stale_jailer_id);

    fs::create_dir_all(&active_cg).unwrap();
    fs::create_dir_all(&stale_cg).unwrap();
    fs::create_dir_all(&sibling_cg).unwrap();
    fs::create_dir_all(active_jail.join("root")).unwrap();
    fs::create_dir_all(stale_jail.join("root")).unwrap();
    fs::write(active_cg.join("cgroup.kill"), "0").unwrap();
    fs::write(stale_cg.join("cgroup.kill"), "0").unwrap();
    fs::write(sibling_cg.join("cgroup.kill"), "0").unwrap();

    // Direct mode must never scan or touch jailer cgroups or jails.
    let direct_backend =
        FirecrackerBackend::new(FirecrackerConfig::from_runtime_config(&RuntimeConfig {
            runtime_dir: tmp.path().to_path_buf(),
            ..RuntimeConfig::default()
        }));
    assert_eq!(direct_backend.reap_orphans(tmp.path()).await.unwrap(), 0);
    assert_eq!(
        fs::read_to_string(stale_cg.join("cgroup.kill")).unwrap(),
        "0"
    );
    assert!(stale_jail.exists());

    // Jailer mode kills stale cgroups and removes stale jails while sparing active & siblings.
    let mut fc_cfg = FirecrackerConfig::from_runtime_config(&RuntimeConfig {
        runtime_dir: tmp.path().to_path_buf(),
        ..RuntimeConfig::default()
    });
    fc_cfg.isolation = IsolationMode::Jailer(JailerConfig {
        chroot_base_dir: chroot_base,
        parent_cgroup: Some("ma.slice".to_owned()),
        cgroup_v2_mount: cgroup_mount,
        ..JailerConfig::default()
    });
    let backend = FirecrackerBackend::new(fc_cfg);
    backend.register_active_sandbox_for_test(active_id);

    let reaped = backend.reap_orphans(tmp.path()).await.unwrap();
    assert_eq!(
        reaped, 1,
        "stale jail dir is removed; mock non-empty cg dir remains"
    );
    assert_eq!(
        fs::read_to_string(stale_cg.join("cgroup.kill")).unwrap(),
        "1"
    );
    assert_eq!(
        fs::read_to_string(active_cg.join("cgroup.kill")).unwrap(),
        "0"
    );
    assert_eq!(
        fs::read_to_string(sibling_cg.join("cgroup.kill")).unwrap(),
        "0"
    );
    assert!(active_jail.exists());
    assert!(!stale_jail.exists());
    assert!(sibling_cg.exists());
}

#[cfg(all(target_os = "linux", feature = "test-util"))]
#[tokio::test]
async fn firecracker_reap_orphans_sigkills_pids_in_stale_jailer_cgroup_without_vmm_pid() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;

    let tmp = tempfile::tempdir().unwrap();
    let chroot_base = tmp.path().join("jailer");
    let cgroup_mount = tmp.path().join("cgroup");

    let stale_id = SandboxId::new();
    let stale_jailer_id = sanitize_jailer_id(&stale_id).unwrap();
    let stale_cg = cgroup_mount.join("firecracker").join(&stale_jailer_id);
    let stale_jail = chroot_base.join("firecracker").join(&stale_jailer_id);
    fs::create_dir_all(&stale_cg).unwrap();
    fs::create_dir_all(stale_jail.join("root")).unwrap();

    // Simulate a jailed Firecracker child whose PID was never written to vmm.pid and
    // whose kernel lacks cgroup.kill (so cgroup.kill is absent and cgroup.procs is used).
    let mut orphan_proc = Command::new("sleep").arg("30").spawn().unwrap();
    fs::write(
        stale_cg.join("cgroup.procs"),
        format!("{}\n", orphan_proc.id()),
    )
    .unwrap();

    let mut fc_cfg = FirecrackerConfig::from_runtime_config(&RuntimeConfig {
        runtime_dir: tmp.path().to_path_buf(),
        ..RuntimeConfig::default()
    });
    fc_cfg.isolation = IsolationMode::Jailer(JailerConfig {
        chroot_base_dir: chroot_base,
        cgroup_v2_mount: cgroup_mount,
        ..JailerConfig::default()
    });
    let backend = FirecrackerBackend::new(fc_cfg);

    let reaped = backend.reap_orphans(tmp.path()).await.unwrap();
    assert_eq!(reaped, 1);
    assert!(!stale_jail.exists());
    assert!(
        !stale_cg.join("cgroup.kill").exists(),
        "fallback must not create a synthetic cgroup.kill file"
    );

    let status = orphan_proc.wait().unwrap();
    assert_eq!(status.signal(), Some(libc::SIGKILL));
}
