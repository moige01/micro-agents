//! Deterministic in-process fake [`SandboxBackend`] speaking the exact 5-port CBOR protocol.

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ma_core::ids::SandboxId;
use ma_core::traits::{
    AsyncStream, SandboxBackend, SandboxHandle, SandboxSpec, VmmError, VmmExitStatus,
};
use ma_proto::{
    GuestControlMsg, HostControlMsg, LogFrame, LogStreamKind, MAX_CHUNK_LEN, MAX_CONTROL_FRAME_LEN,
    MAX_LOG_FRAME_LEN, MAX_TRANSFER_FRAME_LEN, PORT_CONSULT, PORT_CONTROL, PORT_EGRESS_PROXY,
    PORT_LOGS, PORT_TRANSFER, PROTOCOL_VERSION, TransferMsg, read_frame_limited_async,
    write_frame_limited_async,
};
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

const DUPLEX_BUF_BYTES: usize = 64 * 1024;

/// Dynamic guest scenario callback invoked at `Exec` time.
pub type DynamicGuestHandler = Arc<dyn Fn(&FakeExecContext) -> FakeGuestScenario + Send + Sync>;

type StagedFileMap = BTreeMap<String, Vec<u8>>;
type StagedHistory = Arc<Mutex<BTreeMap<SandboxId, StagedFileMap>>>;

/// Context passed to an optional dynamic guest script hook.
#[derive(Debug, Clone)]
pub struct FakeExecContext {
    /// Target Micro Agent name.
    pub agent_name: String,
    /// Staged files received over Port `5005` keyed by relative `/run/` path.
    pub staged_files: BTreeMap<String, Vec<u8>>,
    /// Command passed in `HostControlMsg::Exec`.
    pub command: String,
    /// Arguments passed in `HostControlMsg::Exec`.
    pub args: Vec<String>,
    /// Environment variables passed in `HostControlMsg::Exec`.
    pub env: Vec<(String, String)>,
}

/// Scripted guest behavior executed by [`FakeSandboxBackend`].
#[derive(Clone)]
pub struct FakeGuestScenario {
    /// Raw bytes emitted as `output.json` during Port `5005` harvest (when `include_output == true`).
    pub output_json: Option<Vec<u8>>,
    /// Relative artifact paths and payloads pushed during Port `5005` harvest.
    pub artifacts: Vec<(String, Vec<u8>)>,
    /// Lines emitted on Port `5004` `stdout`.
    pub stdout_lines: Vec<String>,
    /// Lines emitted on Port `5004` `stderr`.
    pub stderr_lines: Vec<String>,
    /// Exit code reported in `GuestControlMsg::Exited`.
    pub exit_code: Option<i32>,
    /// Termination signal reported in `GuestControlMsg::Exited`.
    pub signal: Option<i32>,
    /// Whether to emit a `GuestControlMsg::Heartbeat` during `Exec`.
    pub send_heartbeat: bool,
    /// When `true` and `output_json` is `None`, echoes staged `input.json` back as `output.json`.
    pub echo_input_as_output: bool,
    /// Optional dynamic handler overriding static fields at `Exec` time.
    pub dynamic_handler: Option<DynamicGuestHandler>,
}

impl Debug for FakeGuestScenario {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeGuestScenario")
            .field("has_output_json", &self.output_json.is_some())
            .field("artifact_count", &self.artifacts.len())
            .field("stdout_lines", &self.stdout_lines.len())
            .field("stderr_lines", &self.stderr_lines.len())
            .field("exit_code", &self.exit_code)
            .field("signal", &self.signal)
            .field("send_heartbeat", &self.send_heartbeat)
            .field("echo_input_as_output", &self.echo_input_as_output)
            .field("has_dynamic_handler", &self.dynamic_handler.is_some())
            .finish()
    }
}

impl Default for FakeGuestScenario {
    fn default() -> Self {
        Self {
            output_json: None,
            artifacts: Vec::new(),
            stdout_lines: Vec::new(),
            stderr_lines: Vec::new(),
            exit_code: Some(0),
            signal: None,
            send_heartbeat: true,
            echo_input_as_output: false,
            dynamic_handler: None,
        }
    }
}

/// In-process deterministic [`SandboxBackend`] for fast tests and local walking-skeleton runs.
#[derive(Debug, Clone)]
pub struct FakeSandboxBackend {
    default_scenario: Arc<RwLock<FakeGuestScenario>>,
    by_agent: Arc<RwLock<BTreeMap<String, FakeGuestScenario>>>,
    staged_history: StagedHistory,
}

impl FakeSandboxBackend {
    /// Creates a [`FakeSandboxBackend`] using `default_scenario` for all agents unless overridden.
    #[must_use]
    pub fn new(default_scenario: FakeGuestScenario) -> Self {
        Self {
            default_scenario: Arc::new(RwLock::new(default_scenario)),
            by_agent: Arc::new(RwLock::new(BTreeMap::new())),
            staged_history: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Creates a [`FakeSandboxBackend`] that echoes staged `input.json` back as `output.json`
    /// and prints it to `stdout`, useful for interactive local smoke tests.
    #[must_use]
    pub fn echo_default() -> Self {
        Self::new(FakeGuestScenario {
            echo_input_as_output: true,
            ..FakeGuestScenario::default()
        })
    }

    /// Registers a scenario override for a specific Micro Agent name.
    pub fn set_agent_scenario(&self, agent_name: impl Into<String>, scenario: FakeGuestScenario) {
        self.by_agent.write().insert(agent_name.into(), scenario);
    }

    /// Updates the default scenario used for agents without an explicit override.
    pub fn set_default_scenario(&self, scenario: FakeGuestScenario) {
        *self.default_scenario.write() = scenario;
    }

    /// Returns the staged `/run/` files captured for a previously spawned Sandbox.
    #[must_use]
    pub fn staged_files_for(&self, sandbox_id: &SandboxId) -> Option<BTreeMap<String, Vec<u8>>> {
        self.staged_history.lock().get(sandbox_id).cloned()
    }

    fn scenario_for(&self, agent_name: &str) -> FakeGuestScenario {
        if let Some(found) = self.by_agent.read().get(agent_name) {
            return found.clone();
        }
        self.default_scenario.read().clone()
    }
}

struct PortChannels {
    control: mpsc::UnboundedSender<Box<dyn AsyncStream>>,
    egress: mpsc::UnboundedSender<Box<dyn AsyncStream>>,
    consult: mpsc::UnboundedSender<Box<dyn AsyncStream>>,
    logs: mpsc::UnboundedSender<Box<dyn AsyncStream>>,
    transfer: mpsc::UnboundedSender<Box<dyn AsyncStream>>,
}

/// Live handle to an in-process fake Sandbox speaking the 5-port CBOR wire protocol.
pub struct FakeSandboxHandle {
    sandbox_id: SandboxId,
    ports: BTreeMap<u32, tokio::sync::Mutex<mpsc::UnboundedReceiver<Box<dyn AsyncStream>>>>,
    guest_task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Debug for FakeSandboxHandle {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeSandboxHandle")
            .field("sandbox_id", &self.sandbox_id)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl SandboxBackend for FakeSandboxBackend {
    fn name(&self) -> &'static str {
        "fake"
    }

    async fn spawn(&self, spec: SandboxSpec) -> Result<Box<dyn SandboxHandle>, VmmError> {
        let (control_tx, control_rx) = mpsc::unbounded_channel();
        let (egress_tx, egress_rx) = mpsc::unbounded_channel();
        let (consult_tx, consult_rx) = mpsc::unbounded_channel();
        let (logs_tx, logs_rx) = mpsc::unbounded_channel();
        let (transfer_tx, transfer_rx) = mpsc::unbounded_channel();

        let mut ports = BTreeMap::new();
        ports.insert(PORT_CONTROL, tokio::sync::Mutex::new(control_rx));
        ports.insert(PORT_EGRESS_PROXY, tokio::sync::Mutex::new(egress_rx));
        ports.insert(PORT_CONSULT, tokio::sync::Mutex::new(consult_rx));
        ports.insert(PORT_LOGS, tokio::sync::Mutex::new(logs_rx));
        ports.insert(PORT_TRANSFER, tokio::sync::Mutex::new(transfer_rx));

        let scenario = self.scenario_for(&spec.agent_name);
        let staged_history = Arc::clone(&self.staged_history);
        let sandbox_id = spec.sandbox_id.clone();

        let channels = PortChannels {
            control: control_tx,
            egress: egress_tx,
            consult: consult_tx,
            logs: logs_tx,
            transfer: transfer_tx,
        };

        let guest_task = tokio::spawn(async move {
            run_fake_guest(spec, scenario, channels, staged_history).await;
        });

        Ok(Box::new(FakeSandboxHandle {
            sandbox_id,
            ports,
            guest_task: tokio::sync::Mutex::new(Some(guest_task)),
        }))
    }

    async fn reap_orphans(&self, _runtime_dir: &Path) -> Result<u32, VmmError> {
        Ok(0)
    }
}

#[async_trait]
impl SandboxHandle for FakeSandboxHandle {
    fn id(&self) -> &SandboxId {
        &self.sandbox_id
    }

    fn pid(&self) -> Option<u32> {
        None
    }

    async fn accept_port(&self, port: u32) -> Result<Box<dyn AsyncStream>, VmmError> {
        let rx_mutex = self
            .ports
            .get(&port)
            .ok_or_else(|| VmmError::invalid_input(format!("unsupported vsock port {port}")))?;
        let mut rx = rx_mutex.lock().await;
        rx.recv().await.ok_or_else(|| {
            VmmError::backend(format!(
                "fake sandbox '{}' closed port {port}",
                self.sandbox_id
            ))
        })
    }

    async fn stop(&self, grace: Duration) -> Result<VmmExitStatus, VmmError> {
        let mut guard = self.guest_task.lock().await;
        if let Some(handle) = guard.take()
            && tokio::time::timeout(grace, handle).await.is_err()
        {
            return Ok(VmmExitStatus {
                exit_code: None,
                signal: Some(9),
                oom_killed: false,
            });
        }
        Ok(VmmExitStatus {
            exit_code: Some(0),
            signal: None,
            oom_killed: false,
        })
    }

    async fn destroy(&self) -> Result<(), VmmError> {
        let mut guard = self.guest_task.lock().await;
        if let Some(handle) = guard.take() {
            handle.abort();
        }
        Ok(())
    }
}

async fn run_fake_guest(
    spec: SandboxSpec,
    initial_scenario: FakeGuestScenario,
    channels: PortChannels,
    staged_history: StagedHistory,
) {
    let _egress = channels.egress;
    let _consult = channels.consult;

    let (host_ctrl, mut guest_ctrl) = tokio::io::duplex(DUPLEX_BUF_BYTES);
    if channels.control.send(Box::new(host_ctrl)).is_err() {
        return;
    }

    if write_frame_limited_async(
        &mut guest_ctrl,
        &GuestControlMsg::Ready {
            protocol_version: PROTOCOL_VERSION,
            uptime_ms: 5,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .is_err()
    {
        return;
    }

    let mut staged_files = BTreeMap::new();
    let mut active_scenario = initial_scenario;

    loop {
        let Ok(msg) =
            read_frame_limited_async::<_, HostControlMsg>(&mut guest_ctrl, MAX_CONTROL_FRAME_LEN)
                .await
        else {
            break;
        };

        let ok = match msg {
            HostControlMsg::Prepare { egress_enabled, .. } => {
                let proxy_port = egress_enabled.then_some(18_080);
                write_frame_limited_async(
                    &mut guest_ctrl,
                    &GuestControlMsg::Prepared { proxy_port },
                    MAX_CONTROL_FRAME_LEN,
                )
                .await
                .is_ok()
            }
            HostControlMsg::Stage { .. } => {
                handle_fake_stage(
                    &spec.sandbox_id,
                    &mut staged_files,
                    &staged_history,
                    &channels.transfer,
                    &mut guest_ctrl,
                )
                .await
            }
            HostControlMsg::Exec {
                command, args, env, ..
            } => handle_fake_exec(
                &spec,
                &mut active_scenario,
                &staged_files,
                command,
                args,
                env,
                &channels.logs,
                &mut guest_ctrl,
            )
            .await
            .is_ok(),
            HostControlMsg::Harvest {
                include_output,
                partial,
                ..
            } => {
                handle_fake_harvest(
                    include_output,
                    partial,
                    &active_scenario,
                    &channels.transfer,
                    &mut guest_ctrl,
                )
                .await
            }
            HostControlMsg::Cancel { .. } => write_frame_limited_async(
                &mut guest_ctrl,
                &GuestControlMsg::Exited {
                    exit_code: None,
                    signal: Some(15),
                },
                MAX_CONTROL_FRAME_LEN,
            )
            .await
            .is_ok(),
            HostControlMsg::Shutdown => break,
        };
        if !ok {
            break;
        }
    }
}

async fn handle_fake_stage(
    sandbox_id: &SandboxId,
    staged_files: &mut StagedFileMap,
    staged_history: &StagedHistory,
    transfer_tx: &mpsc::UnboundedSender<Box<dyn AsyncStream>>,
    guest_ctrl: &mut tokio::io::DuplexStream,
) -> bool {
    let (host_tx, mut guest_tx) = tokio::io::duplex(DUPLEX_BUF_BYTES);
    if transfer_tx.send(Box::new(host_tx)).is_err() {
        return false;
    }
    if receive_staged_files(&mut guest_tx, staged_files)
        .await
        .is_err()
    {
        let _ = write_frame_limited_async(
            &mut *guest_ctrl,
            &GuestControlMsg::Error {
                code: "stage_failed".to_owned(),
                message: "failed receiving staged files on Port 5005".to_owned(),
            },
            MAX_CONTROL_FRAME_LEN,
        )
        .await;
        return false;
    }
    drop(guest_tx);
    staged_history
        .lock()
        .insert(sandbox_id.clone(), staged_files.clone());

    write_frame_limited_async(
        &mut *guest_ctrl,
        &GuestControlMsg::Staged,
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .is_ok()
}

async fn handle_fake_harvest(
    include_output: bool,
    partial: bool,
    active_scenario: &FakeGuestScenario,
    transfer_tx: &mpsc::UnboundedSender<Box<dyn AsyncStream>>,
    guest_ctrl: &mut tokio::io::DuplexStream,
) -> bool {
    let (host_tx, mut guest_tx) = tokio::io::duplex(DUPLEX_BUF_BYTES);
    if transfer_tx.send(Box::new(host_tx)).is_err() {
        return false;
    }
    let Ok((file_count, total_bytes)) =
        push_harvest_files(&mut guest_tx, include_output, active_scenario).await
    else {
        return false;
    };
    drop(guest_tx);

    write_frame_limited_async(
        &mut *guest_ctrl,
        &GuestControlMsg::Harvested {
            partial,
            file_count,
            total_bytes,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .is_ok()
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper factoring out fake Exec handshake"
)]
async fn handle_fake_exec(
    spec: &SandboxSpec,
    active_scenario: &mut FakeGuestScenario,
    staged_files: &BTreeMap<String, Vec<u8>>,
    command: String,
    args: Vec<String>,
    env: Vec<(String, String)>,
    logs_tx: &mpsc::UnboundedSender<Box<dyn AsyncStream>>,
    guest_ctrl: &mut tokio::io::DuplexStream,
) -> Result<(), ()> {
    if let Some(handler) = &active_scenario.dynamic_handler {
        let ctx = FakeExecContext {
            agent_name: spec.agent_name.clone(),
            staged_files: staged_files.clone(),
            command,
            args,
            env,
        };
        *active_scenario = handler(&ctx);
    } else if active_scenario.echo_input_as_output
        && active_scenario.output_json.is_none()
        && let Some(input_bytes) = staged_files.get("input.json")
    {
        active_scenario.output_json = Some(input_bytes.clone());
        if active_scenario.stdout_lines.is_empty()
            && let Ok(text) = String::from_utf8(input_bytes.clone())
        {
            active_scenario.stdout_lines.push(text);
        }
    }

    let (host_logs, mut guest_logs) = tokio::io::duplex(DUPLEX_BUF_BYTES);
    logs_tx.send(Box::new(host_logs)).map_err(|_closed| ())?;

    let mut seq: u64 = 1;
    for (kind, lines) in [
        (LogStreamKind::Stdout, &active_scenario.stdout_lines),
        (LogStreamKind::Stderr, &active_scenario.stderr_lines),
    ] {
        for line in lines {
            let mut bytes = line.as_bytes().to_vec();
            if !bytes.ends_with(b"\n") {
                bytes.push(b'\n');
            }
            let frame = LogFrame {
                stream: kind,
                seq,
                ts_ms: 1_700_000_000_000 + seq,
                data: bytes,
            };
            seq += 1;
            write_frame_limited_async(&mut guest_logs, &frame, MAX_LOG_FRAME_LEN)
                .await
                .map_err(|_err| ())?;
        }
    }
    drop(guest_logs);

    if active_scenario.send_heartbeat {
        write_frame_limited_async(
            &mut *guest_ctrl,
            &GuestControlMsg::Heartbeat { uptime_ms: 25 },
            MAX_CONTROL_FRAME_LEN,
        )
        .await
        .map_err(|_err| ())?;
    }

    write_frame_limited_async(
        &mut *guest_ctrl,
        &GuestControlMsg::Exited {
            exit_code: active_scenario.exit_code,
            signal: active_scenario.signal,
        },
        MAX_CONTROL_FRAME_LEN,
    )
    .await
    .map_err(|_err| ())
}

async fn receive_staged_files(
    stream: &mut tokio::io::DuplexStream,
    staged: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), ()> {
    let mut current_path: Option<String> = None;
    let mut current_buf: Vec<u8> = Vec::new();
    loop {
        let msg: TransferMsg = read_frame_limited_async(&mut *stream, MAX_TRANSFER_FRAME_LEN)
            .await
            .map_err(|_err| ())?;
        match msg {
            TransferMsg::StageFileStart { path, .. } => {
                current_path = Some(path);
                current_buf.clear();
            }
            TransferMsg::Chunk { data } => {
                current_buf.extend_from_slice(&data);
            }
            TransferMsg::FileEnd { .. } => {
                if let Some(path) = current_path.take() {
                    staged.insert(path, std::mem::take(&mut current_buf));
                }
            }
            TransferMsg::TransferDone { .. } => return Ok(()),
            TransferMsg::HarvestFileStart { .. } | TransferMsg::HarvestError { .. } => {
                return Err(());
            }
        }
    }
}

async fn push_harvest_files(
    stream: &mut tokio::io::DuplexStream,
    include_output: bool,
    scenario: &FakeGuestScenario,
) -> Result<(u32, u64), ()> {
    let mut files: Vec<(&str, &[u8])> = Vec::new();
    if include_output && let Some(out) = &scenario.output_json {
        files.push(("output.json", out.as_slice()));
    }
    for (path, bytes) in &scenario.artifacts {
        files.push((path.as_str(), bytes.as_slice()));
    }

    let mut total_bytes: u64 = 0;
    let mut file_count: u32 = 0;

    for (path, bytes) in files {
        write_frame_limited_async(
            &mut *stream,
            &TransferMsg::HarvestFileStart {
                path: path.to_owned(),
                size_bytes: bytes.len() as u64,
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await
        .map_err(|_err| ())?;

        for chunk in bytes.chunks(MAX_CHUNK_LEN) {
            write_frame_limited_async(
                &mut *stream,
                &TransferMsg::Chunk {
                    data: chunk.to_vec(),
                },
                MAX_TRANSFER_FRAME_LEN,
            )
            .await
            .map_err(|_err| ())?;
        }

        let sha = hex::encode(Sha256::digest(bytes));
        write_frame_limited_async(
            &mut *stream,
            &TransferMsg::FileEnd { sha256: sha },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await
        .map_err(|_err| ())?;

        file_count += 1;
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
    }

    write_frame_limited_async(
        &mut *stream,
        &TransferMsg::TransferDone {
            file_count,
            total_bytes,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await
    .map_err(|_err| ())?;

    Ok((file_count, total_bytes))
}
