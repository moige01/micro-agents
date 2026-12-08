//! Full 5-port Guest Supervisor PID 1 state machine (`Ready -> Prepare -> Stage -> Exec ->
//! Heartbeat/Cancel/Exited -> Harvest -> Shutdown`).

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ma_proto::{
    GuestControlMsg, HostControlMsg, LogFrame, LogStreamKind, MAX_CONTROL_FRAME_LEN,
    MAX_LOG_FRAME_LEN, MAX_TRANSFER_FRAME_LEN, PORT_CONTROL, PORT_LOGS, PORT_TRANSFER,
    PROTOCOL_VERSION, StageFileEntry, StageManifest, TransferMsg, read_frame_limited,
    validate_relative_wire_path, write_frame_limited,
};
use sha2::{Digest, Sha256};

use crate::config::{DEFAULT_HEARTBEAT_INTERVAL, build_exec_env};
use crate::error::SupervisorError;
use crate::proxy::LoopbackProxyForwarder;
use crate::runtime::{ChildExit, ExecRequest, GuestRuntime};
use crate::transport::{HostStream, HostTransport};

/// Read size for one CLI stdout/stderr chunk; each chunk becomes one Port 5004 `LogFrame`,
/// kept well below `MAX_LOG_FRAME_LEN` after JSON framing overhead.
const LOG_CHUNK_BYTES: usize = 16 * 1024;
/// Default wait between CLI exit checks while servicing `Cancel`/`Shutdown`: short enough that
/// a cancel grace is honoured within a few tens of milliseconds without busy-looping PID 1.
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(20);
/// Unprivileged agent identity used until `Prepare` names one; matches the identity the host
/// sends by default (`ma-flow`, `ma-scheduler`, `ma-consult`).
const DEFAULT_AGENT_UID: u32 = 1000;
/// Unprivileged agent group used until `Prepare` names one; see [`DEFAULT_AGENT_UID`].
const DEFAULT_AGENT_GID: u32 = 1000;

/// Explicit lifecycle phase of the PID 1 Guest Supervisor state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorState {
    /// Initial state before rootfs mount and Port `5001` `Ready` handshake.
    Init,
    /// `Ready` emitted; awaiting `Prepare`.
    Ready,
    /// Workspace mounted and optional egress CA/proxy started; awaiting `Stage`.
    Prepared,
    /// `/run/` files pulled over Port `5005` and mounted RO; awaiting `Exec`.
    Staged,
    /// Unprivileged CLI process group running with Port `5004` streaming and heartbeats active.
    Executing,
    /// CLI process group reaped, Port `5004` closed, and `Exited` emitted; awaiting `Harvest` or `Shutdown`.
    Exited,
    /// Post-reap Port `5005` harvest completed; awaiting `Shutdown`.
    Harvested,
    /// `Shutdown` processed; VM halted/rebooted.
    ShuttingDown,
}

/// Tuning parameters for [`GuestSupervisor`] heartbeats and polling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupervisorConfig {
    /// Interval between periodic `GuestControlMsg::Heartbeat` frames during `Exec`.
    pub heartbeat_interval: Duration,
    /// Poll interval while waiting on CLI exit and checking for `HostControlMsg::Cancel`.
    pub poll_interval: Duration,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            poll_interval: DEFAULT_POLL_INTERVAL,
        }
    }
}

/// PID 1 Guest Supervisor driving the complete 5-port Guest-to-Host protocol.
pub struct GuestSupervisor {
    runtime: Arc<dyn GuestRuntime>,
    transport: Arc<dyn HostTransport>,
    config: SupervisorConfig,
    state: SupervisorState,
    proxy_forwarder: Option<LoopbackProxyForwarder>,
    ca_guest_path: Option<String>,
    oci_env: Vec<(String, String)>,
    agent_uid: u32,
    agent_gid: u32,
}

impl Debug for GuestSupervisor {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestSupervisor")
            .field("config", &self.config)
            .field("state", &self.state)
            .field(
                "proxy_port",
                &self
                    .proxy_forwarder
                    .as_ref()
                    .map(LoopbackProxyForwarder::port),
            )
            .field("agent_uid", &self.agent_uid)
            .field("agent_gid", &self.agent_gid)
            .finish_non_exhaustive()
    }
}

impl GuestSupervisor {
    /// Creates a [`GuestSupervisor`] with default timing configuration.
    #[must_use]
    pub fn new(runtime: Arc<dyn GuestRuntime>, transport: Arc<dyn HostTransport>) -> Self {
        Self::with_config(runtime, transport, SupervisorConfig::default())
    }

    /// Creates a [`GuestSupervisor`] with explicit heartbeat and poll intervals.
    #[must_use]
    pub fn with_config(
        runtime: Arc<dyn GuestRuntime>,
        transport: Arc<dyn HostTransport>,
        config: SupervisorConfig,
    ) -> Self {
        Self {
            runtime,
            transport,
            config,
            state: SupervisorState::Init,
            proxy_forwarder: None,
            ca_guest_path: None,
            oci_env: Vec::new(),
            agent_uid: DEFAULT_AGENT_UID,
            agent_gid: DEFAULT_AGENT_GID,
        }
    }

    /// Returns the current lifecycle state of the supervisor.
    #[must_use]
    pub const fn state(&self) -> SupervisorState {
        self.state
    }

    /// Runs the Guest Supervisor control loop from rootfs assembly through clean `Shutdown`.
    ///
    /// # Errors
    ///
    /// Returns [`SupervisorError`] on fatal mount, transport, or wire protocol failure.
    #[expect(
        clippy::too_many_lines,
        reason = "sequential 6-phase PID 1 state machine dispatch loop"
    )]
    pub fn run(&mut self) -> Result<(), SupervisorError> {
        let rootfs = self.runtime.mount_rootfs_and_opt()?;
        self.oci_env = rootfs.oci_env;

        let mut ctrl_writer = self.transport.connect_port(PORT_CONTROL)?;
        let mut ctrl_reader = ctrl_writer.try_clone_stream()?;

        let (ctrl_tx, ctrl_rx) = mpsc::channel::<Result<HostControlMsg, SupervisorError>>();
        let _reader_thread = thread::Builder::new()
            .name("ma-ctrl-reader".to_owned())
            .spawn(move || {
                loop {
                    let res = read_frame_limited::<_, HostControlMsg>(
                        &mut ctrl_reader,
                        MAX_CONTROL_FRAME_LEN,
                    )
                    .map_err(SupervisorError::from);
                    let done = matches!(&res, Ok(HostControlMsg::Shutdown) | Err(_));
                    if ctrl_tx.send(res).is_err() || done {
                        break;
                    }
                }
            })?;

        send_control(
            &mut ctrl_writer,
            &GuestControlMsg::Ready {
                protocol_version: PROTOCOL_VERSION,
                uptime_ms: self.runtime.uptime_ms(),
            },
        )?;
        self.state = SupervisorState::Ready;

        loop {
            let msg = match ctrl_rx.recv() {
                Ok(Ok(msg)) => msg,
                Ok(Err(err)) if err.is_eof() => break,
                Ok(Err(err)) => return Err(err),
                Err(_) => break,
            };

            match msg {
                HostControlMsg::Prepare {
                    workspace_mode,
                    egress_enabled,
                    proxy_ca_pem,
                    agent_uid,
                    agent_gid,
                } => {
                    if self.state != SupervisorState::Ready {
                        send_error(
                            &mut ctrl_writer,
                            "invalid_state",
                            format!("received Prepare in state {:?}", self.state),
                        )?;
                        continue;
                    }
                    self.handle_prepare(
                        workspace_mode,
                        egress_enabled,
                        proxy_ca_pem.as_deref(),
                        agent_uid,
                        agent_gid,
                        &mut ctrl_writer,
                    )?;
                }
                HostControlMsg::Stage { manifest } => {
                    if self.state != SupervisorState::Prepared {
                        send_error(
                            &mut ctrl_writer,
                            "invalid_state",
                            format!("received Stage in state {:?}", self.state),
                        )?;
                        continue;
                    }
                    self.handle_stage(&manifest, &mut ctrl_writer)?;
                }
                HostControlMsg::Exec {
                    command,
                    args,
                    env,
                    workdir,
                } => {
                    if self.state != SupervisorState::Staged {
                        send_error(
                            &mut ctrl_writer,
                            "invalid_state",
                            format!("received Exec in state {:?}", self.state),
                        )?;
                        continue;
                    }
                    let shutdown_requested =
                        self.handle_exec(command, args, &env, workdir, &ctrl_rx, &mut ctrl_writer)?;
                    if shutdown_requested {
                        break;
                    }
                }
                HostControlMsg::Cancel { .. } => {
                    // Cancel outside Exec is harmless; ignore cleanly so host teardown is idempotent.
                }
                HostControlMsg::Harvest {
                    include_output,
                    partial,
                    deadline_ms,
                } => {
                    if self.state != SupervisorState::Exited {
                        send_error(
                            &mut ctrl_writer,
                            "invalid_state",
                            format!("received Harvest in state {:?}", self.state),
                        )?;
                        continue;
                    }
                    self.handle_harvest(include_output, partial, deadline_ms, &mut ctrl_writer)?;
                }
                HostControlMsg::Shutdown => {
                    break;
                }
            }
        }

        self.state = SupervisorState::ShuttingDown;
        if let Some(mut proxy) = self.proxy_forwarder.take() {
            proxy.stop();
        }
        let _ = ctrl_writer.shutdown_write();
        drop(ctrl_writer);
        self.runtime.shutdown_vm()?;
        Ok(())
    }

    #[expect(
        clippy::similar_names,
        reason = "POSIX agent_uid and agent_gid mirror wire protocol field names"
    )]
    fn handle_prepare(
        &mut self,
        workspace_mode: ma_proto::WorkspaceMode,
        egress_enabled: bool,
        proxy_ca_pem: Option<&[u8]>,
        agent_uid: u32,
        agent_gid: u32,
        ctrl_writer: &mut Box<dyn HostStream>,
    ) -> Result<(), SupervisorError> {
        if agent_uid == 0 || agent_gid == 0 {
            let err = SupervisorError::security_violation(format!(
                "agent must run unprivileged; refusing agent_uid={agent_uid} agent_gid={agent_gid}"
            ));
            send_error(ctrl_writer, err.error_code(), err.to_string())?;
            return Err(err);
        }
        self.agent_uid = agent_uid;
        self.agent_gid = agent_gid;

        if let Err(err) = self.runtime.prepare_workspace(workspace_mode) {
            send_error(ctrl_writer, err.error_code(), err.to_string())?;
            return Err(err);
        }

        let proxy_port = if egress_enabled {
            if let Some(ca_pem) = proxy_ca_pem {
                match self.runtime.install_proxy_ca(ca_pem) {
                    Ok(path) => self.ca_guest_path = Some(path),
                    Err(err) => {
                        send_error(ctrl_writer, err.error_code(), err.to_string())?;
                        return Err(err);
                    }
                }
            }
            match LoopbackProxyForwarder::start(Arc::clone(&self.transport)) {
                Ok(forwarder) => {
                    let port = forwarder.port();
                    self.proxy_forwarder = Some(forwarder);
                    Some(port)
                }
                Err(err) => {
                    send_error(ctrl_writer, err.error_code(), err.to_string())?;
                    return Err(err);
                }
            }
        } else {
            None
        };

        self.state = SupervisorState::Prepared;
        send_control(ctrl_writer, &GuestControlMsg::Prepared { proxy_port })
    }

    fn handle_stage(
        &mut self,
        manifest: &StageManifest,
        ctrl_writer: &mut Box<dyn HostStream>,
    ) -> Result<(), SupervisorError> {
        let mut transfer = self.transport.connect_port(PORT_TRANSFER)?;
        let stage_res = self.receive_and_mount_staged_files(manifest, &mut transfer);
        let _ = transfer.shutdown_write();
        drop(transfer);

        if let Err(err) = stage_res {
            send_error(ctrl_writer, err.error_code(), err.to_string())?;
            return Err(err);
        }

        if let Err(err) = self
            .runtime
            .prepare_writable_run_dirs(self.agent_uid, self.agent_gid)
        {
            send_error(ctrl_writer, err.error_code(), err.to_string())?;
            return Err(err);
        }

        self.state = SupervisorState::Staged;
        send_control(ctrl_writer, &GuestControlMsg::Staged)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "sequential Port 5005 stage frame receiver verifying manifest and SHA-256"
    )]
    fn receive_and_mount_staged_files(
        &self,
        manifest: &StageManifest,
        transfer: &mut Box<dyn HostStream>,
    ) -> Result<(), SupervisorError> {
        let expected_entries: BTreeMap<&str, &StageFileEntry> = manifest
            .files
            .iter()
            .map(|e| (e.path.as_str(), e))
            .collect();

        let mut active: Option<ActiveStageFile> = None;
        let mut staged_count: u32 = 0;

        loop {
            let msg: TransferMsg = read_frame_limited(&mut *transfer, MAX_TRANSFER_FRAME_LEN)?;
            match msg {
                TransferMsg::StageFileStart {
                    path,
                    size_bytes,
                    sha256,
                    read_only,
                } => {
                    if active.is_some() {
                        return Err(SupervisorError::invalid_state(
                            "received StageFileStart before previous FileEnd",
                        ));
                    }
                    validate_relative_wire_path(&path)?;
                    let Some(expected) = expected_entries.get(path.as_str()) else {
                        return Err(SupervisorError::security_violation(format!(
                            "staged file '{path}' is not listed in StageManifest"
                        )));
                    };
                    if expected.size_bytes != size_bytes
                        || expected.sha256 != sha256
                        || expected.read_only != read_only
                    {
                        return Err(SupervisorError::security_violation(format!(
                            "staged file '{path}' metadata does not match StageManifest"
                        )));
                    }
                    let writer = self.runtime.create_staged_file(&path)?;
                    active = Some(ActiveStageFile {
                        path,
                        expected_size: size_bytes,
                        expected_sha256: sha256,
                        read_only,
                        written: 0,
                        writer,
                        hasher: Sha256::new(),
                    });
                }
                TransferMsg::Chunk { data } => {
                    let Some(file) = active.as_mut() else {
                        return Err(SupervisorError::invalid_state(
                            "received Chunk without active StageFileStart",
                        ));
                    };
                    let new_len = file.written.saturating_add(data.len() as u64);
                    if new_len > file.expected_size {
                        return Err(SupervisorError::security_violation(format!(
                            "staged file '{}' exceeded declared size {}",
                            file.path, file.expected_size
                        )));
                    }
                    file.hasher.update(&data);
                    file.writer.write_all(&data)?;
                    file.written = new_len;
                }
                TransferMsg::FileEnd { sha256 } => {
                    let Some(mut file) = active.take() else {
                        return Err(SupervisorError::invalid_state(
                            "received FileEnd without active StageFileStart",
                        ));
                    };
                    if file.written != file.expected_size {
                        return Err(SupervisorError::security_violation(format!(
                            "staged file '{}' truncated: expected {} bytes, got {}",
                            file.path, file.expected_size, file.written
                        )));
                    }
                    file.writer.flush()?;
                    drop(file.writer);
                    let actual_sha = hex::encode(file.hasher.finalize());
                    if actual_sha != file.expected_sha256 || actual_sha != sha256 {
                        return Err(SupervisorError::security_violation(format!(
                            "staged file '{}' SHA-256 mismatch (expected {}, got {actual_sha})",
                            file.path, file.expected_sha256
                        )));
                    }
                    self.runtime.commit_staged_file(
                        &file.path,
                        file.read_only,
                        self.agent_uid,
                        self.agent_gid,
                    )?;
                    staged_count = staged_count.saturating_add(1);
                }
                TransferMsg::TransferDone { file_count, .. } => {
                    if active.is_some() {
                        return Err(SupervisorError::invalid_state(
                            "received TransferDone while a staged file was still open",
                        ));
                    }
                    if file_count != staged_count {
                        return Err(SupervisorError::security_violation(format!(
                            "TransferDone file_count {file_count} != staged count {staged_count}"
                        )));
                    }
                    return Ok(());
                }
                TransferMsg::HarvestFileStart { .. } | TransferMsg::HarvestError { .. } => {
                    return Err(SupervisorError::invalid_state(
                        "unexpected harvest frame during Stage",
                    ));
                }
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "sequential Exec orchestration coordinating Port 5004 logs, heartbeats, cancel grace escalation, and process-group reaping"
    )]
    fn handle_exec(
        &mut self,
        command: String,
        args: Vec<String>,
        env: &[(String, String)],
        workdir: String,
        ctrl_rx: &mpsc::Receiver<Result<HostControlMsg, SupervisorError>>,
        ctrl_writer: &mut Box<dyn HostStream>,
    ) -> Result<bool, SupervisorError> {
        let log_stream = self.transport.connect_port(PORT_LOGS)?;
        let shared_logs = Arc::new(Mutex::new(log_stream));
        let log_seq = Arc::new(AtomicU64::new(1));

        let proxy_port = self
            .proxy_forwarder
            .as_ref()
            .map(LoopbackProxyForwarder::port);
        let final_env = build_exec_env(
            &self.oci_env,
            env,
            proxy_port,
            self.ca_guest_path.as_deref(),
        );

        let mut child = match self.runtime.spawn_cli(ExecRequest {
            command,
            args,
            env: final_env,
            workdir,
            agent_uid: self.agent_uid,
            agent_gid: self.agent_gid,
        }) {
            Ok(c) => c,
            Err(err) => {
                if let Ok(guard) = shared_logs.lock() {
                    let _ = guard.shutdown_write();
                }
                send_error(ctrl_writer, err.error_code(), err.to_string())?;
                return Err(err);
            }
        };

        self.state = SupervisorState::Executing;

        let stdout_pump = child.take_stdout().map(|reader| {
            let logs = Arc::clone(&shared_logs);
            let seq = Arc::clone(&log_seq);
            thread::spawn(move || pump_log_stream(reader, LogStreamKind::Stdout, &logs, &seq))
        });
        let stderr_pump = child.take_stderr().map(|reader| {
            let logs = Arc::clone(&shared_logs);
            let seq = Arc::clone(&log_seq);
            thread::spawn(move || pump_log_stream(reader, LogStreamKind::Stderr, &logs, &seq))
        });

        let mut last_heartbeat = Instant::now();
        let mut cancel_requested = false;
        // `None` after a cancel whose grace lies beyond what `Instant` can represent.
        let mut kill_deadline: Option<Instant> = None;
        let mut kill_sent = false;
        let mut shutdown_requested = false;

        let exit: ChildExit = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }

            if let Some(deadline) = kill_deadline
                && !kill_sent
                && Instant::now() >= deadline
            {
                let _ = child.signal_group_kill();
                kill_sent = true;
            }

            if last_heartbeat.elapsed() >= self.config.heartbeat_interval {
                send_control(
                    ctrl_writer,
                    &GuestControlMsg::Heartbeat {
                        uptime_ms: self.runtime.uptime_ms(),
                    },
                )?;
                last_heartbeat = Instant::now();
            }

            match ctrl_rx.recv_timeout(self.config.poll_interval) {
                Ok(Ok(HostControlMsg::Cancel { grace_ms })) => {
                    if !cancel_requested {
                        cancel_requested = true;
                        let _ = child.signal_group_term();
                        kill_deadline = Instant::now().checked_add(Duration::from_millis(grace_ms));
                    }
                }
                Ok(Ok(HostControlMsg::Shutdown)) | Err(RecvTimeoutError::Disconnected) => {
                    shutdown_requested = true;
                    let _ = child.signal_group_kill();
                    kill_sent = true;
                }
                Ok(Ok(_other)) => {
                    send_error(
                        ctrl_writer,
                        "invalid_state",
                        "only Cancel or Shutdown is permitted while Exec is running",
                    )?;
                }
                Ok(Err(err)) if err.is_eof() => {
                    shutdown_requested = true;
                    let _ = child.signal_group_kill();
                    kill_sent = true;
                }
                Ok(Err(err)) => {
                    let _ = child.signal_group_kill();
                    let _ = child.reap_process_group();
                    return Err(err);
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
        };

        // Reap the entire CLI process group BEFORE closing Port 5004 and BEFORE emitting Exited.
        child.reap_process_group()?;

        if let Some(handle) = stdout_pump {
            let _ = handle.join();
        }
        if let Some(handle) = stderr_pump {
            let _ = handle.join();
        }
        if let Ok(mut guard) = shared_logs.lock() {
            let _ = guard.flush();
            let _ = guard.shutdown_write();
        }
        drop(shared_logs);

        self.state = SupervisorState::Exited;
        if !shutdown_requested {
            send_control(
                ctrl_writer,
                &GuestControlMsg::Exited {
                    exit_code: exit.exit_code,
                    signal: exit.signal,
                },
            )?;
        }
        Ok(shutdown_requested)
    }

    fn handle_harvest(
        &mut self,
        include_output: bool,
        partial: bool,
        deadline_ms: u64,
        ctrl_writer: &mut Box<dyn HostStream>,
    ) -> Result<(), SupervisorError> {
        let mut transfer = self.transport.connect_port(PORT_TRANSFER)?;
        let report_res = {
            let mut writer_adapter = HostStreamWriter(&mut *transfer);
            self.runtime.harvest_run(
                include_output,
                Duration::from_millis(deadline_ms),
                &mut writer_adapter,
            )
        };
        let _ = transfer.flush();
        let _ = transfer.shutdown_write();
        drop(transfer);

        match report_res {
            Ok(report) => {
                self.state = SupervisorState::Harvested;
                send_control(
                    ctrl_writer,
                    &GuestControlMsg::Harvested {
                        partial,
                        file_count: report.file_count,
                        total_bytes: report.total_bytes,
                    },
                )
            }
            Err(err) => {
                send_error(ctrl_writer, err.error_code(), err.to_string())?;
                Err(err)
            }
        }
    }
}

struct ActiveStageFile {
    path: String,
    expected_size: u64,
    expected_sha256: String,
    read_only: bool,
    written: u64,
    writer: Box<dyn Write + Send>,
    hasher: Sha256,
}

struct HostStreamWriter<'a>(&'a mut dyn HostStream);

impl Write for HostStreamWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn pump_log_stream(
    mut reader: Box<dyn Read + Send>,
    stream: LogStreamKind,
    logs: &Mutex<Box<dyn HostStream>>,
    seq: &AtomicU64,
) {
    let mut buf = vec![0_u8; LOG_CHUNK_BYTES];
    loop {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let frame = LogFrame {
                    stream,
                    seq: seq.fetch_add(1, Ordering::Relaxed),
                    ts_ms: epoch_millis(),
                    data: buf[..n].to_vec(),
                };
                let Ok(mut guard) = logs.lock() else {
                    break;
                };
                if write_frame_limited(&mut *guard, &frame, MAX_LOG_FRAME_LEN).is_err() {
                    break;
                }
            }
        }
    }
}

fn send_control(
    writer: &mut Box<dyn HostStream>,
    msg: &GuestControlMsg,
) -> Result<(), SupervisorError> {
    write_frame_limited(&mut *writer, msg, MAX_CONTROL_FRAME_LEN)?;
    Ok(())
}

fn send_error(
    writer: &mut Box<dyn HostStream>,
    code: &str,
    message: impl Into<String>,
) -> Result<(), SupervisorError> {
    send_control(
        writer,
        &GuestControlMsg::Error {
            code: code.to_owned(),
            message: message.into(),
        },
    )
}

fn epoch_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
