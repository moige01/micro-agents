use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ma_guest_supervisor::error::SupervisorError;
use ma_guest_supervisor::harvest::{HarvestReport, harvest_run_root};
use ma_guest_supervisor::runtime::{
    ChildExit, ExecRequest, GuestRuntime, ManagedChild, RootfsContext,
};
use ma_guest_supervisor::supervisor::{GuestSupervisor, SupervisorConfig, SupervisorState};
use ma_guest_supervisor::transport::TcpHostTransport;
use ma_proto::{
    GuestControlMsg, HostControlMsg, LogFrame, LogStreamKind, MAX_CONTROL_FRAME_LEN,
    MAX_LOG_FRAME_LEN, MAX_TRANSFER_FRAME_LEN, PORT_CONTROL, PORT_EGRESS_PROXY, PORT_LOGS,
    PORT_TRANSFER, PROTOCOL_VERSION, StageFileEntry, StageManifest, TransferMsg, WorkspaceMode,
    read_frame_limited, write_frame_limited,
};
use sha2::{Digest, Sha256};

#[derive(Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "test spy tracks independent lifecycle phase assertions"
)]
struct FakeGuestState {
    rootfs_mounted: bool,
    workspace_mode: Option<WorkspaceMode>,
    installed_ca: Option<Vec<u8>>,
    pending_stage: BTreeMap<String, Vec<u8>>,
    staged_files: BTreeMap<String, (Vec<u8>, bool, u32, u32)>,
    writable_dirs_prepared: Option<(u32, u32)>,
    last_exec: Option<ExecRequest>,
    reaped_before_harvest: bool,
    reaped: bool,
    shutdown_called: bool,
    term_sent: bool,
    kill_sent: bool,
    /// Keeps an `ImmediateExit` child running until the test sets `exit_released`, so a test can
    /// observe Exec-time frames (heartbeats) regardless of how slowly the runner schedules threads.
    hold_exit_until_released: bool,
    exit_released: bool,
}

/// Upper bound on a held exit, so a supervisor that never heartbeats fails an assertion instead
/// of hanging the test.
const MAX_HELD_EXIT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct FakeGuestRuntime {
    run_root: PathBuf,
    oci_env: Vec<(String, String)>,
    state: Arc<Mutex<FakeGuestState>>,
    child_behavior: FakeChildBehavior,
}

#[derive(Clone)]
enum FakeChildBehavior {
    ImmediateExit {
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        exit_code: i32,
        write_output: Option<Vec<u8>>,
        write_artifact: Option<(String, Vec<u8>)>,
    },
    HangUntilKilled {
        ignore_term: bool,
    },
}

struct FakeChild {
    stdout: Option<Box<dyn Read + Send>>,
    stderr: Option<Box<dyn Read + Send>>,
    behavior: FakeChildBehavior,
    run_root: PathBuf,
    state: Arc<Mutex<FakeGuestState>>,
    exited: Option<ChildExit>,
    wrote_outputs: bool,
    started: Instant,
    killed: Arc<AtomicBool>,
}

impl ManagedChild for FakeChild {
    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
        self.stdout.take()
    }

    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        self.stderr.take()
    }

    fn try_wait(&mut self) -> Result<Option<ChildExit>, SupervisorError> {
        if let Some(exit) = self.exited {
            return Ok(Some(exit));
        }
        match &self.behavior {
            FakeChildBehavior::ImmediateExit {
                exit_code,
                write_output,
                write_artifact,
                ..
            } => {
                if !self.wrote_outputs {
                    self.wrote_outputs = true;
                    if let Some(bytes) = write_output {
                        fs::write(self.run_root.join("output.json"), bytes).unwrap();
                    }
                    if let Some((rel, bytes)) = write_artifact {
                        let p = self.run_root.join("artifacts").join(rel);
                        if let Some(parent) = p.parent() {
                            fs::create_dir_all(parent).unwrap();
                        }
                        fs::write(p, bytes).unwrap();
                    }
                }
                let released = {
                    let st = self.state.lock().unwrap();
                    !st.hold_exit_until_released
                        || st.exit_released
                        || self.started.elapsed() >= MAX_HELD_EXIT
                };
                if released && self.started.elapsed() >= Duration::from_millis(30) {
                    let exit = ChildExit {
                        exit_code: Some(*exit_code),
                        signal: None,
                    };
                    self.exited = Some(exit);
                    return Ok(Some(exit));
                }
                Ok(None)
            }
            FakeChildBehavior::HangUntilKilled { .. } => {
                if self.killed.load(Ordering::SeqCst) {
                    let exit = ChildExit {
                        exit_code: None,
                        signal: Some(9),
                    };
                    self.exited = Some(exit);
                    Ok(Some(exit))
                } else {
                    Ok(None)
                }
            }
        }
    }

    fn signal_group_term(&mut self) -> Result<(), SupervisorError> {
        self.state.lock().unwrap().term_sent = true;
        if let FakeChildBehavior::HangUntilKilled { ignore_term: false } = self.behavior {
            self.exited = Some(ChildExit {
                exit_code: None,
                signal: Some(15),
            });
        }
        Ok(())
    }

    fn signal_group_kill(&mut self) -> Result<(), SupervisorError> {
        self.state.lock().unwrap().kill_sent = true;
        self.killed.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn reap_process_group(&mut self) -> Result<(), SupervisorError> {
        self.state.lock().unwrap().reaped = true;
        Ok(())
    }
}

struct FakeStagedWriter {
    path: String,
    state: Arc<Mutex<FakeGuestState>>,
}

impl Write for FakeStagedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.state
            .lock()
            .unwrap()
            .pending_stage
            .entry(self.path.clone())
            .or_default()
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl GuestRuntime for FakeGuestRuntime {
    fn create_staged_file(&self, rel_path: &str) -> Result<Box<dyn Write + Send>, SupervisorError> {
        self.state
            .lock()
            .unwrap()
            .pending_stage
            .insert(rel_path.to_owned(), Vec::new());
        Ok(Box::new(FakeStagedWriter {
            path: rel_path.to_owned(),
            state: Arc::clone(&self.state),
        }))
    }

    fn mount_rootfs_and_opt(&self) -> Result<RootfsContext, SupervisorError> {
        self.state.lock().unwrap().rootfs_mounted = true;
        Ok(RootfsContext {
            oci_env: self.oci_env.clone(),
        })
    }

    fn prepare_workspace(&self, mode: WorkspaceMode) -> Result<(), SupervisorError> {
        self.state.lock().unwrap().workspace_mode = Some(mode);
        Ok(())
    }

    fn install_proxy_ca(&self, ca_pem: &[u8]) -> Result<String, SupervisorError> {
        self.state.lock().unwrap().installed_ca = Some(ca_pem.to_vec());
        Ok("/etc/micro-agents/proxy-ca.pem".to_owned())
    }

    #[expect(
        clippy::similar_names,
        reason = "POSIX agent_uid and agent_gid match GuestRuntime signature"
    )]
    fn commit_staged_file(
        &self,
        rel_path: &str,
        read_only: bool,
        agent_uid: u32,
        agent_gid: u32,
    ) -> Result<(), SupervisorError> {
        let mut state = self.state.lock().unwrap();
        let data = state
            .pending_stage
            .remove(rel_path)
            .expect("commit_staged_file called without create_staged_file");
        state
            .staged_files
            .insert(rel_path.to_owned(), (data, read_only, agent_uid, agent_gid));
        Ok(())
    }

    #[expect(
        clippy::similar_names,
        reason = "POSIX agent_uid and agent_gid match GuestRuntime signature"
    )]
    fn prepare_writable_run_dirs(
        &self,
        agent_uid: u32,
        agent_gid: u32,
    ) -> Result<(), SupervisorError> {
        fs::create_dir_all(self.run_root.join("artifacts"))?;
        fs::create_dir_all(self.run_root.join("consultations"))?;
        self.state.lock().unwrap().writable_dirs_prepared = Some((agent_uid, agent_gid));
        Ok(())
    }

    fn spawn_cli(&self, req: ExecRequest) -> Result<Box<dyn ManagedChild>, SupervisorError> {
        self.state.lock().unwrap().last_exec = Some(req);
        let (stdout, stderr) = match &self.child_behavior {
            FakeChildBehavior::ImmediateExit { stdout, stderr, .. } => (
                Some(Box::new(Cursor::new(stdout.clone())) as Box<dyn Read + Send>),
                Some(Box::new(Cursor::new(stderr.clone())) as Box<dyn Read + Send>),
            ),
            FakeChildBehavior::HangUntilKilled { .. } => (None, None),
        };
        Ok(Box::new(FakeChild {
            stdout,
            stderr,
            behavior: self.child_behavior.clone(),
            run_root: self.run_root.clone(),
            state: Arc::clone(&self.state),
            exited: None,
            wrote_outputs: false,
            started: Instant::now(),
            killed: Arc::new(AtomicBool::new(false)),
        }))
    }

    fn harvest_run(
        &self,
        include_output: bool,
        deadline: Duration,
        writer: &mut dyn Write,
    ) -> Result<HarvestReport, SupervisorError> {
        let mut st = self.state.lock().unwrap();
        st.reaped_before_harvest = st.reaped;
        drop(st);
        let mut w = WriterAdapter(writer);
        harvest_run_root(&self.run_root, include_output, deadline, &mut w)
    }

    fn uptime_ms(&self) -> u64 {
        42
    }

    fn shutdown_vm(&self) -> Result<(), SupervisorError> {
        self.state.lock().unwrap().shutdown_called = true;
        Ok(())
    }
}

struct WriterAdapter<'a>(&'a mut dyn Write);

impl Write for WriterAdapter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

fn accept_with_timeout(listener: &TcpListener, timeout: Duration) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                return stream;
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for guest connection on {:?}",
                    listener.local_addr()
                );
                thread::sleep(Duration::from_millis(5));
            }
            Err(err) => panic!("accept failed: {err}"),
        }
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "asserts a wall-clock heartbeat window that Miri's interpreter is too slow to meet"
)]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end 6-phase 5-port Guest Supervisor handshake integration test"
)]
fn full_five_port_supervisor_lifecycle_executes_ready_to_shutdown() {
    let tmp = tempfile::tempdir().unwrap();
    let l_ctrl = TcpListener::bind("127.0.0.1:0").unwrap();
    let l_proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let l_logs = TcpListener::bind("127.0.0.1:0").unwrap();
    let l_transfer = TcpListener::bind("127.0.0.1:0").unwrap();

    let transport = Arc::new(
        TcpHostTransport::new()
            .with_port(PORT_CONTROL, l_ctrl.local_addr().unwrap())
            .with_port(PORT_EGRESS_PROXY, l_proxy.local_addr().unwrap())
            .with_port(PORT_LOGS, l_logs.local_addr().unwrap())
            .with_port(PORT_TRANSFER, l_transfer.local_addr().unwrap()),
    );

    let fake_state = Arc::new(Mutex::new(FakeGuestState {
        hold_exit_until_released: true,
        ..FakeGuestState::default()
    }));
    let runtime = Arc::new(FakeGuestRuntime {
        run_root: tmp.path().to_path_buf(),
        oci_env: vec![
            ("SHARED".to_owned(), "from_oci".to_owned()),
            ("OCI_KEEP".to_owned(), "yes".to_owned()),
        ],
        state: Arc::clone(&fake_state),
        child_behavior: FakeChildBehavior::ImmediateExit {
            stdout: b"hello stdout\n".to_vec(),
            stderr: b"hello stderr\n".to_vec(),
            exit_code: 0,
            write_output: Some(br#"{"verdict":"approve"}"#.to_vec()),
            write_artifact: Some(("review.md".to_owned(), b"# Report\n".to_vec())),
        },
    });

    let sup_handle = thread::spawn(move || {
        let mut sup = GuestSupervisor::with_config(
            runtime,
            transport,
            SupervisorConfig {
                heartbeat_interval: Duration::from_millis(10),
                poll_interval: Duration::from_millis(5),
            },
        );
        sup.run().unwrap();
        sup.state()
    });

    // 1. Accept Port 5001 and read Ready
    let mut ctrl = accept_with_timeout(&l_ctrl, Duration::from_secs(2));
    let ready: GuestControlMsg = read_frame_limited(&mut ctrl, MAX_CONTROL_FRAME_LEN).unwrap();
    assert_eq!(
        ready,
        GuestControlMsg::Ready {
            protocol_version: PROTOCOL_VERSION,
            uptime_ms: 42,
        }
    );

    // 2. Prepare with ReadOnly workspace + egress enabled + proxy CA
    write_frame_limited(
        &mut ctrl,
        &HostControlMsg::Prepare {
            workspace_mode: WorkspaceMode::ReadOnly,
            egress_enabled: true,
            proxy_ca_pem: Some(
                b"-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n".to_vec(),
            ),
            agent_uid: 1000,
            agent_gid: 1000,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .unwrap();
    let prepared: GuestControlMsg = read_frame_limited(&mut ctrl, MAX_CONTROL_FRAME_LEN).unwrap();
    let proxy_port = match prepared {
        GuestControlMsg::Prepared {
            proxy_port: Some(p),
        } => p,
        other => panic!("expected Prepared with proxy_port, got {other:?}"),
    };

    // Verify loopback proxy forwards to Host Port 5002 right now!
    let proxy_thread = thread::spawn(move || {
        let mut p5002 = accept_with_timeout(&l_proxy, Duration::from_secs(2));
        let mut buf = [0_u8; 4];
        p5002.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"PING");
        p5002.write_all(b"PONG").unwrap();
    });
    let mut loopback_client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    loopback_client.write_all(b"PING").unwrap();
    loopback_client.shutdown(Shutdown::Write).unwrap();
    let mut pong = Vec::new();
    loopback_client.read_to_end(&mut pong).unwrap();
    assert_eq!(pong, b"PONG");
    proxy_thread.join().unwrap();

    // 3. Stage over Port 5005
    let input_bytes = br#"{"pr_number":42}"#;
    let input_sha = hex::encode(Sha256::digest(input_bytes));
    write_frame_limited(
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
    .unwrap();
    let mut stage_stream = accept_with_timeout(&l_transfer, Duration::from_secs(2));
    write_frame_limited(
        &mut stage_stream,
        &TransferMsg::StageFileStart {
            path: "input.json".to_owned(),
            size_bytes: input_bytes.len() as u64,
            sha256: input_sha.clone(),
            read_only: true,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .unwrap();
    write_frame_limited(
        &mut stage_stream,
        &TransferMsg::Chunk {
            data: input_bytes.to_vec(),
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .unwrap();
    write_frame_limited(
        &mut stage_stream,
        &TransferMsg::FileEnd { sha256: input_sha },
        MAX_TRANSFER_FRAME_LEN,
    )
    .unwrap();
    write_frame_limited(
        &mut stage_stream,
        &TransferMsg::TransferDone {
            file_count: 1,
            total_bytes: input_bytes.len() as u64,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .unwrap();
    drop(stage_stream);

    let staged: GuestControlMsg = read_frame_limited(&mut ctrl, MAX_CONTROL_FRAME_LEN).unwrap();
    assert_eq!(staged, GuestControlMsg::Staged);

    // 4. Exec + Port 5004 logs + Heartbeat + Exited
    write_frame_limited(
        &mut ctrl,
        &HostControlMsg::Exec {
            command: "/usr/bin/claude".to_owned(),
            args: vec!["--print".to_owned()],
            env: vec![
                ("SHARED".to_owned(), "from_runtime".to_owned()),
                ("ANTHROPIC_API_KEY".to_owned(), "ma_sec_abc".to_owned()),
            ],
            workdir: "/workspace".to_owned(),
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .unwrap();

    let mut logs_stream = accept_with_timeout(&l_logs, Duration::from_secs(2));
    let log_reader = thread::spawn(move || {
        let mut frames = Vec::new();
        while let Ok(frame) = read_frame_limited::<_, LogFrame>(&mut logs_stream, MAX_LOG_FRAME_LEN)
        {
            frames.push(frame);
        }
        frames
    });

    let mut heartbeats = 0_u32;
    let exited = loop {
        match read_frame_limited::<_, GuestControlMsg>(&mut ctrl, MAX_CONTROL_FRAME_LEN).unwrap() {
            GuestControlMsg::Heartbeat { .. } => {
                heartbeats += 1;
                fake_state.lock().unwrap().exit_released = true;
            }
            msg @ GuestControlMsg::Exited { .. } => break msg,
            other => panic!("unexpected msg during Exec: {other:?}"),
        }
    };
    assert!(
        heartbeats >= 1,
        "expected at least one heartbeat during Exec"
    );
    assert_eq!(
        exited,
        GuestControlMsg::Exited {
            exit_code: Some(0),
            signal: None,
        }
    );

    let log_frames = log_reader.join().unwrap();
    assert!(
        log_frames
            .iter()
            .any(|f| f.stream == LogStreamKind::Stdout && f.data == b"hello stdout\n")
    );
    assert!(
        log_frames
            .iter()
            .any(|f| f.stream == LogStreamKind::Stderr && f.data == b"hello stderr\n")
    );

    // 5. Harvest over Port 5005
    write_frame_limited(
        &mut ctrl,
        &HostControlMsg::Harvest {
            include_output: true,
            partial: false,
            deadline_ms: 5_000,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .unwrap();
    let mut harvest_stream = accept_with_timeout(&l_transfer, Duration::from_secs(2));
    let mut harvested_paths = Vec::new();
    loop {
        match read_frame_limited::<_, TransferMsg>(&mut harvest_stream, MAX_TRANSFER_FRAME_LEN)
            .unwrap()
        {
            TransferMsg::HarvestFileStart { path, .. } => harvested_paths.push(path),
            TransferMsg::TransferDone { file_count, .. } => {
                assert_eq!(file_count, 2);
                break;
            }
            _ => {}
        }
    }
    let harvested: GuestControlMsg = read_frame_limited(&mut ctrl, MAX_CONTROL_FRAME_LEN).unwrap();
    assert!(matches!(
        harvested,
        GuestControlMsg::Harvested {
            partial: false,
            file_count: 2,
            ..
        }
    ));
    assert_eq!(
        harvested_paths,
        vec!["output.json".to_owned(), "artifacts/review.md".to_owned()]
    );

    // 6. Shutdown
    write_frame_limited(&mut ctrl, &HostControlMsg::Shutdown, MAX_CONTROL_FRAME_LEN).unwrap();
    let final_state = sup_handle.join().unwrap();
    assert_eq!(final_state, SupervisorState::ShuttingDown);

    let st = fake_state.lock().unwrap();
    assert!(st.rootfs_mounted);
    assert_eq!(st.workspace_mode, Some(WorkspaceMode::ReadOnly));
    assert!(st.installed_ca.is_some());
    assert!(
        st.reaped_before_harvest,
        "CLI group must be reaped BEFORE harvest"
    );
    assert!(st.shutdown_called);
    let exec_req = st.last_exec.as_ref().unwrap();
    let env_map: BTreeMap<_, _> = exec_req.env.iter().cloned().collect();
    assert_eq!(
        env_map.get("SHARED").map(String::as_str),
        Some("from_runtime")
    );
    assert_eq!(env_map.get("OCI_KEEP").map(String::as_str), Some("yes"));
    assert_eq!(
        env_map.get("HTTPS_PROXY").map(String::as_str),
        Some(format!("http://127.0.0.1:{proxy_port}").as_str())
    );
}

#[test]
fn cancel_escalates_from_sigterm_to_sigkill_and_reaps_before_exited() {
    let tmp = tempfile::tempdir().unwrap();
    let l_ctrl = TcpListener::bind("127.0.0.1:0").unwrap();
    let l_logs = TcpListener::bind("127.0.0.1:0").unwrap();
    let l_transfer = TcpListener::bind("127.0.0.1:0").unwrap();

    let transport = Arc::new(
        TcpHostTransport::new()
            .with_port(PORT_CONTROL, l_ctrl.local_addr().unwrap())
            .with_port(PORT_LOGS, l_logs.local_addr().unwrap())
            .with_port(PORT_TRANSFER, l_transfer.local_addr().unwrap()),
    );

    let fake_state = Arc::new(Mutex::new(FakeGuestState::default()));
    let runtime = Arc::new(FakeGuestRuntime {
        run_root: tmp.path().to_path_buf(),
        oci_env: Vec::new(),
        state: Arc::clone(&fake_state),
        child_behavior: FakeChildBehavior::HangUntilKilled { ignore_term: true },
    });

    let sup_handle = thread::spawn(move || {
        let mut sup = GuestSupervisor::with_config(
            runtime,
            transport,
            SupervisorConfig {
                heartbeat_interval: Duration::from_secs(60),
                poll_interval: Duration::from_millis(5),
            },
        );
        sup.run().unwrap();
    });

    let mut ctrl = accept_with_timeout(&l_ctrl, Duration::from_secs(2));
    let _ready: GuestControlMsg = read_frame_limited(&mut ctrl, MAX_CONTROL_FRAME_LEN).unwrap();

    write_frame_limited(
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
    .unwrap();
    let _prepared: GuestControlMsg = read_frame_limited(&mut ctrl, MAX_CONTROL_FRAME_LEN).unwrap();

    write_frame_limited(
        &mut ctrl,
        &HostControlMsg::Stage {
            manifest: StageManifest::default(),
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .unwrap();
    let mut stage_stream = accept_with_timeout(&l_transfer, Duration::from_secs(2));
    write_frame_limited(
        &mut stage_stream,
        &TransferMsg::TransferDone {
            file_count: 0,
            total_bytes: 0,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .unwrap();
    drop(stage_stream);
    let _staged: GuestControlMsg = read_frame_limited(&mut ctrl, MAX_CONTROL_FRAME_LEN).unwrap();

    write_frame_limited(
        &mut ctrl,
        &HostControlMsg::Exec {
            command: "/bin/sleep".to_owned(),
            args: vec!["60".to_owned()],
            env: Vec::new(),
            workdir: "/".to_owned(),
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .unwrap();
    let _logs = accept_with_timeout(&l_logs, Duration::from_secs(2));

    // Send Cancel with short grace period; child ignores SIGTERM so supervisor must escalate to SIGKILL.
    write_frame_limited(
        &mut ctrl,
        &HostControlMsg::Cancel { grace_ms: 25 },
        MAX_CONTROL_FRAME_LEN,
    )
    .unwrap();

    let exited: GuestControlMsg = read_frame_limited(&mut ctrl, MAX_CONTROL_FRAME_LEN).unwrap();
    assert_eq!(
        exited,
        GuestControlMsg::Exited {
            exit_code: None,
            signal: Some(9),
        }
    );

    write_frame_limited(&mut ctrl, &HostControlMsg::Shutdown, MAX_CONTROL_FRAME_LEN).unwrap();
    sup_handle.join().unwrap();

    let st = fake_state.lock().unwrap();
    assert!(st.term_sent, "SIGTERM must be sent first");
    assert!(st.kill_sent, "SIGKILL must follow after grace_ms");
    assert!(st.reaped, "process group must be reaped");
}

#[test]
fn out_of_order_exec_before_stage_emits_invalid_state_error() {
    let tmp = tempfile::tempdir().unwrap();
    let l_ctrl = TcpListener::bind("127.0.0.1:0").unwrap();
    let transport =
        Arc::new(TcpHostTransport::new().with_port(PORT_CONTROL, l_ctrl.local_addr().unwrap()));

    let fake_state = Arc::new(Mutex::new(FakeGuestState::default()));
    let runtime = Arc::new(FakeGuestRuntime {
        run_root: tmp.path().to_path_buf(),
        oci_env: Vec::new(),
        state: Arc::clone(&fake_state),
        child_behavior: FakeChildBehavior::ImmediateExit {
            stdout: Vec::new(),
            stderr: Vec::new(),
            exit_code: 0,
            write_output: None,
            write_artifact: None,
        },
    });

    let sup_handle = thread::spawn(move || {
        let mut sup = GuestSupervisor::new(runtime, transport);
        sup.run().unwrap();
    });

    let mut ctrl = accept_with_timeout(&l_ctrl, Duration::from_secs(2));
    let _ready: GuestControlMsg = read_frame_limited(&mut ctrl, MAX_CONTROL_FRAME_LEN).unwrap();

    // Send Exec directly after Ready (skipping Prepare & Stage)
    write_frame_limited(
        &mut ctrl,
        &HostControlMsg::Exec {
            command: "/bin/true".to_owned(),
            args: Vec::new(),
            env: Vec::new(),
            workdir: "/".to_owned(),
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .unwrap();

    let err_msg: GuestControlMsg = read_frame_limited(&mut ctrl, MAX_CONTROL_FRAME_LEN).unwrap();
    assert!(matches!(
        err_msg,
        GuestControlMsg::Error { ref code, .. } if code == "invalid_state"
    ));

    write_frame_limited(&mut ctrl, &HostControlMsg::Shutdown, MAX_CONTROL_FRAME_LEN).unwrap();
    sup_handle.join().unwrap();
}

struct MinimalSupervisor {
    ctrl: TcpStream,
    l_logs: TcpListener,
    l_transfer: TcpListener,
    handle: thread::JoinHandle<Result<(), SupervisorError>>,
    _run_root: tempfile::TempDir,
}

fn start_minimal_supervisor(child_behavior: FakeChildBehavior) -> MinimalSupervisor {
    let run_root = tempfile::tempdir().unwrap();
    let l_ctrl = TcpListener::bind("127.0.0.1:0").unwrap();
    let l_logs = TcpListener::bind("127.0.0.1:0").unwrap();
    let l_transfer = TcpListener::bind("127.0.0.1:0").unwrap();
    let transport = Arc::new(
        TcpHostTransport::new()
            .with_port(PORT_CONTROL, l_ctrl.local_addr().unwrap())
            .with_port(PORT_LOGS, l_logs.local_addr().unwrap())
            .with_port(PORT_TRANSFER, l_transfer.local_addr().unwrap()),
    );
    let runtime = Arc::new(FakeGuestRuntime {
        run_root: run_root.path().to_path_buf(),
        oci_env: Vec::new(),
        state: Arc::new(Mutex::new(FakeGuestState::default())),
        child_behavior,
    });
    let handle = thread::spawn(move || {
        let mut sup = GuestSupervisor::with_config(
            runtime,
            transport,
            SupervisorConfig {
                heartbeat_interval: Duration::from_secs(60),
                poll_interval: Duration::from_millis(5),
            },
        );
        sup.run()
    });
    let mut ctrl = accept_with_timeout(&l_ctrl, Duration::from_secs(2));
    ctrl.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let _ready: GuestControlMsg = read_frame_limited(&mut ctrl, MAX_CONTROL_FRAME_LEN).unwrap();
    MinimalSupervisor {
        ctrl,
        l_logs,
        l_transfer,
        handle,
        _run_root: run_root,
    }
}

#[expect(
    clippy::similar_names,
    reason = "POSIX agent_uid and agent_gid match the Prepare message fields"
)]
fn send_prepare(ctrl: &mut TcpStream, agent_uid: u32, agent_gid: u32) -> GuestControlMsg {
    write_frame_limited(
        &mut *ctrl,
        &HostControlMsg::Prepare {
            workspace_mode: WorkspaceMode::None,
            egress_enabled: false,
            proxy_ca_pem: None,
            agent_uid,
            agent_gid,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .unwrap();
    read_frame_limited(ctrl, MAX_CONTROL_FRAME_LEN).unwrap()
}

fn send_empty_stage(sup: &mut MinimalSupervisor) {
    write_frame_limited(
        &mut sup.ctrl,
        &HostControlMsg::Stage {
            manifest: StageManifest::default(),
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .unwrap();
    let mut stage_stream = accept_with_timeout(&sup.l_transfer, Duration::from_secs(2));
    write_frame_limited(
        &mut stage_stream,
        &TransferMsg::TransferDone {
            file_count: 0,
            total_bytes: 0,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .unwrap();
    drop(stage_stream);
    let staged: GuestControlMsg = read_frame_limited(&mut sup.ctrl, MAX_CONTROL_FRAME_LEN).unwrap();
    assert_eq!(staged, GuestControlMsg::Staged);
}

fn assert_security_violation(msg: &GuestControlMsg) {
    assert!(
        matches!(msg, GuestControlMsg::Error { code, .. } if code == "security_violation"),
        "expected security_violation error, got {msg:?}"
    );
}

#[test]
fn prepare_rejects_root_agent_uid() {
    let mut sup =
        start_minimal_supervisor(FakeChildBehavior::HangUntilKilled { ignore_term: false });

    assert_security_violation(&send_prepare(&mut sup.ctrl, 0, 1000));

    let err = sup.handle.join().unwrap().unwrap_err();
    assert!(err.is_security_violation());
}

#[test]
fn prepare_rejects_root_agent_gid() {
    let mut sup =
        start_minimal_supervisor(FakeChildBehavior::HangUntilKilled { ignore_term: false });

    assert_security_violation(&send_prepare(&mut sup.ctrl, 1000, 0));

    let err = sup.handle.join().unwrap().unwrap_err();
    assert!(err.is_security_violation());
}

#[test]
fn stage_rejects_file_missing_from_manifest() {
    let mut sup =
        start_minimal_supervisor(FakeChildBehavior::HangUntilKilled { ignore_term: false });
    assert_eq!(
        send_prepare(&mut sup.ctrl, 1000, 1000),
        GuestControlMsg::Prepared { proxy_port: None }
    );

    write_frame_limited(
        &mut sup.ctrl,
        &HostControlMsg::Stage {
            manifest: StageManifest::default(),
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .unwrap();
    let mut stage_stream = accept_with_timeout(&sup.l_transfer, Duration::from_secs(2));
    let body = b"unlisted";
    write_frame_limited(
        &mut stage_stream,
        &TransferMsg::StageFileStart {
            path: "inputs/unlisted.txt".to_owned(),
            size_bytes: body.len() as u64,
            sha256: hex::encode(Sha256::digest(body)),
            read_only: true,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .unwrap();

    let reply: GuestControlMsg = read_frame_limited(&mut sup.ctrl, MAX_CONTROL_FRAME_LEN).unwrap();
    assert_security_violation(&reply);
    let err = sup.handle.join().unwrap().unwrap_err();
    assert!(err.is_security_violation());
}

#[test]
fn stage_rejects_read_only_flag_that_contradicts_manifest() {
    let mut sup =
        start_minimal_supervisor(FakeChildBehavior::HangUntilKilled { ignore_term: false });
    send_prepare(&mut sup.ctrl, 1000, 1000);
    let body = b"prompt";
    let sha = hex::encode(Sha256::digest(body));
    write_frame_limited(
        &mut sup.ctrl,
        &HostControlMsg::Stage {
            manifest: StageManifest {
                files: vec![StageFileEntry {
                    path: "prompt.md".to_owned(),
                    size_bytes: body.len() as u64,
                    sha256: sha.clone(),
                    read_only: true,
                }],
            },
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .unwrap();
    let mut stage_stream = accept_with_timeout(&sup.l_transfer, Duration::from_secs(2));
    write_frame_limited(
        &mut stage_stream,
        &TransferMsg::StageFileStart {
            path: "prompt.md".to_owned(),
            size_bytes: body.len() as u64,
            sha256: sha,
            read_only: false,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .unwrap();

    let reply: GuestControlMsg = read_frame_limited(&mut sup.ctrl, MAX_CONTROL_FRAME_LEN).unwrap();
    assert_security_violation(&reply);
    let err = sup.handle.join().unwrap().unwrap_err();
    assert!(err.is_security_violation());
}

#[test]
fn cancel_with_maximum_grace_does_not_panic() {
    let mut sup =
        start_minimal_supervisor(FakeChildBehavior::HangUntilKilled { ignore_term: true });
    send_prepare(&mut sup.ctrl, 1000, 1000);
    send_empty_stage(&mut sup);
    write_frame_limited(
        &mut sup.ctrl,
        &HostControlMsg::Exec {
            command: "/bin/sleep".to_owned(),
            args: vec!["60".to_owned()],
            env: Vec::new(),
            workdir: "/".to_owned(),
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .unwrap();
    let _logs = accept_with_timeout(&sup.l_logs, Duration::from_secs(2));

    write_frame_limited(
        &mut sup.ctrl,
        &HostControlMsg::Cancel { grace_ms: u64::MAX },
        MAX_CONTROL_FRAME_LEN,
    )
    .unwrap();
    write_frame_limited(
        &mut sup.ctrl,
        &HostControlMsg::Shutdown,
        MAX_CONTROL_FRAME_LEN,
    )
    .unwrap();

    sup.handle
        .join()
        .expect("supervisor thread must not panic on a huge cancel grace")
        .unwrap();
}
