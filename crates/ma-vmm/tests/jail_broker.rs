use std::path::{Path, PathBuf};
use std::time::Duration;

use ma_core::ids::SandboxId;
use ma_vmm::firecracker::broker::{
    BrokerConfig, BrokerWireRequest, BrokerWireResponse, UidPool, decode_broker_frame,
    encode_broker_frame, validate_broker_sandbox_id,
};

#[test]
fn uid_pool_allocates_distinct_uids_releases_and_rejects_invalid_ranges() {
    UidPool::new(0, 60_010, 999).unwrap_err();
    UidPool::new(60_010, 60_005, 999).unwrap_err();
    UidPool::new(60_000, 60_010, 60_005).unwrap_err();

    let mut pool = UidPool::new(60_000, 60_001, 999).unwrap();
    let s1 = SandboxId::new();
    let s2 = SandboxId::new();
    let s3 = SandboxId::new();

    let u1 = pool.allocate(&s1).unwrap();
    let u2 = pool.allocate(&s2).unwrap();
    assert_ne!(u1, u2);
    assert!((60_000..=60_001).contains(&u1));
    assert!((60_000..=60_001).contains(&u2));
    assert_eq!(pool.allocated_count(), 2);

    // Exhausted when both UIDs are held; duplicate SandboxId also rejected.
    pool.allocate(&s1).unwrap_err();
    pool.allocate(&s3).unwrap_err();

    // Releasing s1 makes its UID available again.
    assert_eq!(pool.release(&s1), Some(u1));
    assert_eq!(pool.allocated_count(), 1);
    let u3 = pool.allocate(&s3).unwrap();
    assert_eq!(u3, u1);
}

#[test]
fn broker_sandbox_id_validation_rejects_traversal_and_non_canonical_inputs() {
    let valid = SandboxId::new();
    let (parsed, jailer_id) = validate_broker_sandbox_id(valid.as_str()).unwrap();
    assert_eq!(parsed, valid);
    assert!(jailer_id.starts_with("sbx-"));
    assert!(!jailer_id.contains('_'));

    for bad in [
        "",
        "../etc/passwd",
        "sbx-123/../../root",
        "sbx_not_a_ulid",
        "sbx-01234567890123456789012345", // hyphen instead of underscore
        &valid.as_str().to_lowercase(),
        "inv_01ARZ3NDEKTSV4RRFFQ69G5FAV",
    ] {
        assert!(
            validate_broker_sandbox_id(bad).is_err(),
            "expected '{bad}' to be rejected"
        );
    }
}

#[test]
fn broker_wire_protocol_round_trips_and_tracks_expected_fd_counts() {
    let sbx = SandboxId::new();
    let req = BrokerWireRequest::Spawn {
        sandbox_id: sbx.as_str().to_owned(),
        kernel_image_path: PathBuf::from("/var/lib/ma/assets/vmlinux"),
        initramfs_path: PathBuf::from("/var/lib/ma/assets/initramfs.cpio.gz"),
        rootfs_path: PathBuf::from("/var/lib/ma/images/abc.ext4"),
        workspace_path: None,
    };
    assert_eq!(req.expected_fd_count(), 2);
    let frame = encode_broker_frame(&req).unwrap();
    let decoded: BrokerWireRequest = decode_broker_frame(&frame[4..]).unwrap();
    assert_eq!(decoded, req);

    let resp = BrokerWireResponse::Spawned {
        pid: 4242,
        uid: 60_000,
        gid: 60_000,
        jailer_cgroup: Some(PathBuf::from("/sys/fs/cgroup/firecracker/sbx-1")),
    };
    assert_eq!(resp.expected_fd_count(), 5);
    let resp_frame = encode_broker_frame(&resp).unwrap();
    let decoded_resp: BrokerWireResponse = decode_broker_frame(&resp_frame[4..]).unwrap();
    assert_eq!(decoded_resp, resp);
}

#[test]
fn broker_config_pins_runtime_source_subdirectories() {
    let cfg = ma_core::config::RuntimeConfig {
        runtime_dir: PathBuf::from("/var/lib/micro-agents"),
        ..Default::default()
    };
    let broker_cfg = BrokerConfig::from_runtime_config(&cfg, 999);
    assert_eq!(broker_cfg.daemon_uid, 999);
    assert_eq!(broker_cfg.uid_range_start, 60_000);
    assert_eq!(broker_cfg.uid_range_end, 64_999);
    assert_eq!(broker_cfg.api_socket_timeout, Duration::from_secs(5));
    for sub in ["assets", "images", "workspaces", "sandboxes"] {
        assert!(
            broker_cfg
                .allowed_source_dirs
                .contains(&Path::new("/var/lib/micro-agents").join(sub)),
            "missing pinned dir '{sub}': {:?}",
            broker_cfg.allowed_source_dirs
        );
    }
}

#[test]
fn broker_config_absolutizes_relative_runtime_dir() {
    let cfg = ma_core::config::RuntimeConfig {
        runtime_dir: PathBuf::from(".micro-agents"),
        ..Default::default()
    };
    let broker_cfg = BrokerConfig::from_runtime_config(&cfg, 999);
    assert!(broker_cfg.firecracker_binary.is_absolute());
    assert!(broker_cfg.jailer_binary.is_absolute());
    assert!(
        broker_cfg
            .allowed_source_dirs
            .iter()
            .all(|d| d.is_absolute())
    );
}

#[cfg(target_os = "linux")]
mod linux_broker_tests {
    use std::fs;
    use std::io::Read;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::time::Duration;

    use ma_core::ids::SandboxId;
    use ma_core::traits::VmmError;
    use ma_vmm::firecracker::backend::ALL_VSOCK_PORTS;
    use ma_vmm::firecracker::broker::{
        JailBroker, JailedSpawnRequest, JailedSpawnResponse, open_pinned_regular_file,
    };
    #[cfg(feature = "test-util")]
    use {
        ma_vmm::firecracker::broker::{
            BrokerConfig, JailBrokerServer, SocketJailBrokerClient, create_unix_socketpair,
            run_broker_loop_with_spawner,
        },
        ma_vmm::firecracker::isolation::LaunchSpec,
        std::os::unix::net::UnixListener as StdUnixListener,
        std::process::{Command, Stdio},
    };

    #[test]
    fn open_pinned_regular_file_rejects_symlinks_traversal_and_outside_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let assets = tmp.path().join("assets");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&assets).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let real_kernel = assets.join("vmlinux");
        let secret = outside.join("master.key");
        fs::write(&real_kernel, b"kernel").unwrap();
        fs::write(&secret, b"secret").unwrap();

        let link_inside = assets.join("evil-link");
        symlink(&secret, &link_inside).unwrap();

        let dir_link = assets.join("dir-link");
        symlink(&outside, &dir_link).unwrap();

        let allowed = vec![assets.clone()];

        // Valid regular file inside pinned directory succeeds.
        let mut f = open_pinned_regular_file(&allowed, &real_kernel).unwrap();
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"kernel");

        // Outside pinned dir rejected.
        open_pinned_regular_file(&allowed, &secret).unwrap_err();
        // Direct symlink rejected via O_NOFOLLOW.
        open_pinned_regular_file(&allowed, &link_inside).unwrap_err();
        // Intermediate directory symlink rejected via O_NOFOLLOW.
        open_pinned_regular_file(&allowed, &dir_link.join("master.key")).unwrap_err();
        // Traversal rejected.
        open_pinned_regular_file(&allowed, &assets.join("../outside/master.key")).unwrap_err();
    }

    #[cfg(feature = "test-util")]
    async fn start_mock_broker_and_spawn(
        keep_api_listener: bool,
    ) -> (
        tempfile::TempDir,
        PathBuf,
        SocketJailBrokerClient,
        std::thread::JoinHandle<()>,
        SandboxId,
        JailedSpawnResponse,
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let rt_dir = tmp.path().join("runtime");
        let chroot_base = tmp.path().join("jailer");
        let cg_mount = tmp.path().join("cgroup");
        for sub in ["assets", "images", "workspaces", "sandboxes"] {
            fs::create_dir_all(rt_dir.join(sub)).unwrap();
        }
        let kernel = rt_dir.join("assets").join("vmlinux");
        let initramfs = rt_dir.join("assets").join("initramfs.cpio.gz");
        let rootfs = rt_dir.join("images").join("img.ext4");
        fs::write(&kernel, b"vmlinux").unwrap();
        fs::write(&initramfs, b"initramfs").unwrap();
        fs::write(&rootfs, b"rootfs").unwrap();

        let broker_cfg = BrokerConfig {
            firecracker_binary: rt_dir.join("assets").join("firecracker"),
            jailer_binary: rt_dir.join("assets").join("jailer"),
            chroot_base_dir: chroot_base.clone(),
            cgroup_v2_mount: cg_mount,
            parent_cgroup: None,
            cgroup_version: 2,
            numa_node: None,
            uid_range_start: 60_000,
            uid_range_end: 60_010,
            daemon_uid: 1000,
            api_socket_timeout: Duration::from_secs(3),
            allowed_source_dirs: vec![
                rt_dir.join("assets"),
                rt_dir.join("images"),
                rt_dir.join("workspaces"),
                rt_dir.join("sandboxes"),
            ],
        };

        let (client_fd, broker_fd) = create_unix_socketpair().unwrap();
        let broker_handle = std::thread::spawn(move || {
            let mut server = JailBrokerServer::new_unprivileged_for_test(broker_cfg);
            let mut kept_listeners = Vec::new();
            run_broker_loop_with_spawner(
                &mut server,
                broker_fd,
                move |launch: &LaunchSpec,
                      console_stdout: std::fs::File,
                      console_stderr: std::fs::File| {
                    let api_listener = StdUnixListener::bind(&launch.effective_api_sock)
                        .map_err(|e| VmmError::backend(format!("mock api bind: {e}")))?;
                    if keep_api_listener {
                        kept_listeners.push(api_listener);
                    }
                    Command::new("sleep")
                        .arg("60")
                        .stdin(Stdio::null())
                        .stdout(console_stdout)
                        .stderr(console_stderr)
                        .spawn()
                        .map_err(|e| VmmError::backend(format!("spawn sleep: {e}")))
                },
            );
        });

        let client = SocketJailBrokerClient::from_fd(client_fd);
        let sbx_id = SandboxId::new();
        let sbx_dir = rt_dir.join("sandboxes").join(sbx_id.as_str());
        fs::create_dir_all(&sbx_dir).unwrap();

        let scratch_path = sbx_dir.join("scratch.ext4");
        fs::write(&scratch_path, vec![0_u8; 4096]).unwrap();
        let scratch_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&scratch_path)
            .unwrap();
        let console_file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(sbx_dir.join("console.log"))
            .unwrap();

        let spawned = client
            .spawn_jailed(JailedSpawnRequest {
                sandbox_id: sbx_id.clone(),
                kernel_image_path: kernel,
                initramfs_path: initramfs,
                rootfs_path: rootfs,
                workspace_path: None,
                scratch_file,
                console_file,
            })
            .await
            .unwrap();

        (tmp, chroot_base, client, broker_handle, sbx_id, spawned)
    }

    #[cfg(feature = "test-util")]
    #[tokio::test]
    async fn socketpair_broker_passes_fds_and_eof_kills_jailed_vmm_and_cleans_jail() {
        let (_tmp, chroot_base, client, broker_handle, sbx_id, spawned) =
            start_mock_broker_and_spawn(false).await;

        assert!((60_000..=60_010).contains(&spawned.uid));
        assert_eq!(spawned.uid, spawned.gid);
        assert_eq!(spawned.listeners.len(), ALL_VSOCK_PORTS.len());

        let child_pid = spawned.pid;
        assert!(PathBuf::from(format!("/proc/{child_pid}")).exists());

        // Drop client (closing runtime end of socketpair -> EOF on broker_fd).
        drop(client);
        broker_handle.join().unwrap();

        // Broker must have killed the jailed child and removed its jail dir!
        assert!(
            !PathBuf::from(format!("/proc/{child_pid}")).exists(),
            "broker must kill live VMM {child_pid} on socketpair EOF"
        );
        let jail_id = ma_vmm::firecracker::isolation::sanitize_jailer_id(&sbx_id).unwrap();
        assert!(
            !chroot_base.join("firecracker").join(&jail_id).exists(),
            "broker must clean up jail dir on socketpair EOF"
        );
    }

    #[cfg(feature = "test-util")]
    #[tokio::test]
    async fn socketpair_broker_connect_api_stop_destroy_and_reap_work() {
        let (_tmp, chroot_base, client, broker_handle, sbx_id, spawned) =
            start_mock_broker_and_spawn(true).await;

        // `connect_api` returns a connected UnixStream via SCM_RIGHTS.
        let _api_stream = client.connect_api(&sbx_id).await.unwrap();

        // `reap_orphans` preserves the live jail and removes any stale sibling `sbx-*` dir.
        let orphan_dir = chroot_base.join("firecracker").join("sbx-ORPHAN");
        fs::create_dir_all(&orphan_dir).unwrap();
        let reaped = client.reap_orphans().await.unwrap();
        assert_eq!(reaped, 1);
        assert!(!orphan_dir.exists());

        // `stop_jailed` terminates the child process; `destroy_jailed` removes its jail dir.
        let _exit = client
            .stop_jailed(&sbx_id, Duration::from_millis(50))
            .await
            .unwrap();
        assert!(!PathBuf::from(format!("/proc/{}", spawned.pid)).exists());

        client.destroy_jailed(&sbx_id).await.unwrap();
        let jail_id = ma_vmm::firecracker::isolation::sanitize_jailer_id(&sbx_id).unwrap();
        assert!(!chroot_base.join("firecracker").join(&jail_id).exists());

        drop(client);
        broker_handle.join().unwrap();
    }

    #[derive(Debug)]
    struct RecordingFakeBroker {
        api_sock: PathBuf,
        state: std::sync::Arc<parking_lot::Mutex<FakeBrokerState>>,
    }

    #[derive(Debug, Default)]
    struct FakeBrokerState {
        spawned: Vec<SandboxId>,
        api_requests: Vec<String>,
        stopped: Vec<SandboxId>,
        destroyed: Vec<SandboxId>,
        reap_calls: u32,
        scratch_len: Option<u64>,
    }

    #[async_trait::async_trait]
    impl JailBroker for RecordingFakeBroker {
        async fn spawn_jailed(
            &self,
            req: JailedSpawnRequest,
        ) -> Result<JailedSpawnResponse, VmmError> {
            let mut state = self.state.lock();
            state.scratch_len = Some(req.scratch_file.metadata().unwrap().len());
            state.spawned.push(req.sandbox_id);

            let mut listeners = std::collections::BTreeMap::new();
            let dir = self.api_sock.parent().unwrap();
            for port in ALL_VSOCK_PORTS {
                let p = dir.join(format!("fake-vsock-{port}.sock"));
                let _ = fs::remove_file(&p);
                let l = tokio::net::UnixListener::bind(&p).unwrap();
                listeners.insert(port, std::sync::Arc::new(l));
            }
            Ok(JailedSpawnResponse {
                pid: 99_999,
                uid: 60_000,
                gid: 60_000,
                jailer_cgroup: None,
                listeners,
            })
        }

        async fn connect_api(
            &self,
            _sandbox_id: &SandboxId,
        ) -> Result<tokio::net::UnixStream, VmmError> {
            tokio::net::UnixStream::connect(&self.api_sock)
                .await
                .map_err(|e| VmmError::backend(e.to_string()))
        }

        async fn stop_jailed(
            &self,
            sandbox_id: &SandboxId,
            _grace: Duration,
        ) -> Result<ma_core::traits::VmmExitStatus, VmmError> {
            self.state.lock().stopped.push(sandbox_id.clone());
            Ok(ma_core::traits::VmmExitStatus {
                exit_code: Some(0),
                signal: None,
                oom_killed: false,
            })
        }

        async fn destroy_jailed(&self, sandbox_id: &SandboxId) -> Result<(), VmmError> {
            self.state.lock().destroyed.push(sandbox_id.clone());
            Ok(())
        }

        async fn reap_orphans(&self) -> Result<u32, VmmError> {
            let mut s = self.state.lock();
            s.reap_calls += 1;
            Ok(2)
        }
    }

    fn spawn_mock_fc_api(
        api_sock: &std::path::Path,
        state: &std::sync::Arc<parking_lot::Mutex<FakeBrokerState>>,
    ) -> tokio::task::JoinHandle<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let api_listener = tokio::net::UnixListener::bind(api_sock).unwrap();
        let api_state = std::sync::Arc::clone(state);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = api_listener.accept().await {
                let st = std::sync::Arc::clone(&api_state);
                tokio::spawn(async move {
                    let mut buf = vec![0_u8; 4096];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
                        if let Some(first_line) = req_text.lines().next() {
                            st.lock().api_requests.push(first_line.to_owned());
                        }
                        let _ = stream
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                });
            }
        })
    }

    #[tokio::test]
    async fn firecracker_backend_jailer_requires_broker_and_routes_lifecycle_through_fake_broker() {
        use ma_core::ids::InvocationId;
        use ma_core::traits::{SandboxBackend, SandboxSpec};
        use ma_proto::WorkspaceMode;
        use ma_vmm::firecracker::{
            FirecrackerBackend, FirecrackerConfig, IsolationMode, JailerConfig,
        };

        let tmp = tempfile::tempdir().unwrap();
        let rt_dir = tmp.path().join("rt");
        let assets = rt_dir.join("assets");
        let images = rt_dir.join("images");
        fs::create_dir_all(&assets).unwrap();
        fs::create_dir_all(&images).unwrap();
        fs::write(assets.join("vmlinux"), b"k").unwrap();
        fs::write(assets.join("initramfs.cpio.gz"), b"i").unwrap();
        let rootfs = images.join("r.ext4");
        fs::write(&rootfs, b"r").unwrap();
        let fake_kvm = tmp.path().join("kvm");
        fs::write(&fake_kvm, b"").unwrap();

        let cfg = FirecrackerConfig {
            firecracker_binary: assets.join("firecracker"),
            kernel_image_path: assets.join("vmlinux"),
            initramfs_path: assets.join("initramfs.cpio.gz"),
            images_dir: images,
            isolation: IsolationMode::Jailer(JailerConfig::default()),
            cgroup_root: None,
            vmm_memory_overhead_mib: 64,
            api_socket_timeout: Duration::from_secs(2),
            boot_args: "console=ttyS0".to_owned(),
            guest_cid: 3,
            kvm_device_path: fake_kvm,
        };

        let make_spec = || SandboxSpec {
            sandbox_id: SandboxId::new(),
            invocation_id: InvocationId::new(),
            agent_name: "test".to_owned(),
            agent_version: "1.0.0".to_owned(),
            image: rootfs.display().to_string(),
            vcpus: 1,
            memory_mib: 128,
            scratch_disk_mib: 16,
            workspace_block_path: None,
            workspace_mode: WorkspaceMode::None,
            egress_enabled: false,
            sandbox_dir: rt_dir.join("sandboxes").join("sbx_test"),
        };

        // 1. Without a broker, jailed spawn fails fast.
        let no_broker = FirecrackerBackend::new(cfg.clone());
        let Err(err) = no_broker.spawn(make_spec()).await else {
            panic!("jailed spawn without broker must fail fast");
        };
        assert!(err.to_string().contains("Jail Broker") || err.to_string().contains("broker"));

        // 2. With a fake broker + mock Firecracker API server, spawn/stop/destroy/reap route through broker.
        let mock_api_sock = tmp.path().join("mock-fc.sock");
        let state = std::sync::Arc::new(parking_lot::Mutex::new(FakeBrokerState::default()));
        let api_task = spawn_mock_fc_api(&mock_api_sock, &state);

        let broker = std::sync::Arc::new(RecordingFakeBroker {
            api_sock: mock_api_sock,
            state: std::sync::Arc::clone(&state),
        });
        let backend = FirecrackerBackend::with_jail_broker(cfg, broker);
        let spec = make_spec();
        let sbx_id = spec.sandbox_id.clone();

        let handle = backend.spawn(spec).await.unwrap();
        assert_eq!(handle.pid(), Some(99_999));

        let exit = handle.stop(Duration::from_millis(200)).await.unwrap();
        assert_eq!(exit.exit_code, Some(0));
        handle.destroy().await.unwrap();
        let reaped = backend.reap_orphans(&rt_dir).await.unwrap();
        assert_eq!(reaped, 2);

        api_task.abort();

        let recorded = state.lock();
        assert_eq!(recorded.spawned, vec![sbx_id.clone()]);
        assert_eq!(recorded.stopped, vec![sbx_id.clone()]);
        assert_eq!(recorded.destroyed, vec![sbx_id]);
        assert_eq!(recorded.reap_calls, 1);
        assert!(recorded.scratch_len.unwrap_or(0) > 0);
        assert!(
            recorded
                .api_requests
                .iter()
                .any(|l| l.starts_with("PUT /machine-config "))
        );
        assert!(
            recorded
                .api_requests
                .iter()
                .any(|l| l.starts_with("PUT /actions "))
        );
    }
}
