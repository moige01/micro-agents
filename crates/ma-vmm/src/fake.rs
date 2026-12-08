//! Deterministic in-process fake [`SandboxBackend`] speaking the exact 5-port CBOR protocol.

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use ma_core::ids::SandboxId;
use ma_core::traits::{
    AsyncStream, SandboxBackend, SandboxHandle, SandboxSpec, VmmError, VmmExitStatus,
};
use ma_proto::{
    GuestControlMsg, HostControlMsg, LogFrame, LogStreamKind, MAX_CHUNK_LEN, MAX_CONTROL_FRAME_LEN,
    MAX_LOG_FRAME_LEN, MAX_TRANSFER_FRAME_LEN, PORT_CONSULT, PORT_CONTROL, PORT_EGRESS_PROXY,
    PORT_LOGS, PORT_TRANSFER, PROTOCOL_VERSION, TransferMsg, WorkspaceMode,
    read_frame_limited_async, write_frame_limited_async,
};
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, futures::Notified, mpsc};

const DUPLEX_BUF_BYTES: usize = 64 * 1024;

/// Dynamic guest scenario callback invoked at `Exec` time.
pub type DynamicGuestHandler = Arc<dyn Fn(&FakeExecContext) -> FakeGuestScenario + Send + Sync>;

/// Asynchronous guest script callback invoked during `Exec` with live Port `5002`/`5003` handles.
pub type AsyncGuestHandler = Arc<
    dyn Fn(FakeAsyncExecContext) -> Pin<Box<dyn Future<Output = FakeGuestScenario> + Send>>
        + Send
        + Sync,
>;

type StagedFileMap = BTreeMap<String, Vec<u8>>;
type StagedHistory = Arc<Mutex<BTreeMap<SandboxId, StagedFileMap>>>;

/// Context passed to an optional synchronous dynamic guest script hook.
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

/// Live asynchronous execution context passed to [`AsyncGuestHandler`], allowing scripted guests
/// to open real Port `5002` (Credential Proxy) and Port `5003` (Consultation RPC) streams.
#[derive(Clone)]
pub struct FakeAsyncExecContext {
    /// Complete [`SandboxSpec`] passed to [`SandboxBackend::spawn`].
    pub spec: SandboxSpec,
    /// Staged files received over Port `5005` keyed by relative `/run/` path.
    pub staged_files: BTreeMap<String, Vec<u8>>,
    /// Command passed in `HostControlMsg::Exec`.
    pub command: String,
    /// Arguments passed in `HostControlMsg::Exec`.
    pub args: Vec<String>,
    /// Environment variables passed in `HostControlMsg::Exec`.
    pub env: Vec<(String, String)>,
    /// Ephemeral per-Sandbox proxy CA PEM received in `HostControlMsg::Prepare`.
    pub proxy_ca_pem: Option<Vec<u8>>,
    /// Workspace mount mode received in `HostControlMsg::Prepare`.
    pub workspace_mode: WorkspaceMode,
    /// Whether outbound egress was enabled in `HostControlMsg::Prepare`.
    pub egress_enabled: bool,
    egress_tx: mpsc::UnboundedSender<Box<dyn AsyncStream>>,
    consult_tx: mpsc::UnboundedSender<Box<dyn AsyncStream>>,
}

impl Debug for FakeAsyncExecContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeAsyncExecContext")
            .field("agent_name", &self.spec.agent_name)
            .field("workspace_mode", &self.workspace_mode)
            .field("egress_enabled", &self.egress_enabled)
            .field("has_proxy_ca_pem", &self.proxy_ca_pem.is_some())
            .field("staged_file_count", &self.staged_files.len())
            .finish_non_exhaustive()
    }
}

impl FakeAsyncExecContext {
    /// Opens a live Guest-to-Host stream on Port `5002` (Credential Proxy).
    ///
    /// # Errors
    ///
    /// Returns an error message if the host closed Port `5002`.
    pub fn open_egress(&self) -> Result<tokio::io::DuplexStream, &'static str> {
        let (host_io, guest_io) = tokio::io::duplex(DUPLEX_BUF_BYTES);
        self.egress_tx
            .send(Box::new(host_io))
            .map_err(|_closed| "host closed Port 5002 egress listener")?;
        Ok(guest_io)
    }

    /// Opens a live Guest-to-Host stream on Port `5003` (Consultation RPC).
    ///
    /// # Errors
    ///
    /// Returns an error message if the host closed Port `5003`.
    pub fn open_consult(&self) -> Result<tokio::io::DuplexStream, &'static str> {
        let (host_io, guest_io) = tokio::io::duplex(DUPLEX_BUF_BYTES);
        self.consult_tx
            .send(Box::new(host_io))
            .map_err(|_closed| "host closed Port 5003 consultation listener")?;
        Ok(guest_io)
    }

    /// Looks up the last value of environment variable `key` passed in `HostControlMsg::Exec`.
    #[must_use]
    pub fn env_var(&self, key: &str) -> Option<&str> {
        self.env
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// Scripted guest behavior executed by [`FakeSandboxBackend`].
#[derive(Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "declarative test scenario flags for independent orthogonal guest fault modes"
)]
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
    /// Optional asynchronous handler executing real Port `5002`/`5003` interactions during `Exec`.
    pub async_handler: Option<AsyncGuestHandler>,
    /// If set, [`SandboxBackend::spawn`] immediately fails with a VMM backend error.
    pub spawn_error: Option<String>,
    /// If `true`, never emits `GuestControlMsg::Ready` (triggers `boot_timeout`).
    pub hang_before_ready: bool,
    /// Delay inserted before emitting `GuestControlMsg::Ready`.
    pub boot_delay: Duration,
    /// Delay inserted during `Exec` before emitting `GuestControlMsg::Exited`.
    pub exec_delay: Duration,
    /// When set, periodically emits `GuestControlMsg::Heartbeat` while waiting during `Exec`.
    pub heartbeat_interval: Option<Duration>,
    /// If `true`, abruptly closes control stream during `Exec` to simulate a VMM crash.
    pub crash_during_exec: bool,
    /// If `true`, terminates during `Exec` with `VmmExitStatus::oom_killed = true`.
    pub oom_during_exec: bool,
    /// If `true`, ignores `HostControlMsg::Cancel` until killed by `stop()`/`destroy()`.
    pub ignore_cancel_until_kill: bool,
    /// Optional gate held during `Exec` until notified by a test harness.
    ///
    /// The fake registers its waiter before signalling [`Self::on_exec_started`], so a harness
    /// that awaits the start signal and then calls `notify_waiters()` always releases the gate.
    pub hold_gate: Option<Arc<Notify>>,
    /// Optional signal notified (via `notify_one`) as soon as `Exec` starts running.
    ///
    /// `notify_one` stores a permit when nobody is waiting yet, so a harness that subscribes
    /// after the start still observes it.
    pub on_exec_started: Option<Arc<Notify>>,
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
            .field("has_async_handler", &self.async_handler.is_some())
            .field("spawn_error", &self.spawn_error)
            .field("hang_before_ready", &self.hang_before_ready)
            .field("boot_delay", &self.boot_delay)
            .field("exec_delay", &self.exec_delay)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("crash_during_exec", &self.crash_during_exec)
            .field("oom_during_exec", &self.oom_during_exec)
            .field("ignore_cancel_until_kill", &self.ignore_cancel_until_kill)
            .field("has_hold_gate", &self.hold_gate.is_some())
            .field("has_on_exec_started", &self.on_exec_started.is_some())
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
            async_handler: None,
            spawn_error: None,
            hang_before_ready: false,
            boot_delay: Duration::ZERO,
            exec_delay: Duration::ZERO,
            heartbeat_interval: None,
            crash_during_exec: false,
            oom_during_exec: false,
            ignore_cancel_until_kill: false,
            hold_gate: None,
            on_exec_started: None,
        }
    }
}

/// In-process deterministic [`SandboxBackend`] for fast tests and local walking-skeleton runs.
#[derive(Debug, Clone)]
pub struct FakeSandboxBackend {
    default_scenario: Arc<RwLock<FakeGuestScenario>>,
    by_agent: Arc<RwLock<BTreeMap<String, FakeGuestScenario>>>,
    staged_history: StagedHistory,
    recorded_specs: Arc<Mutex<Vec<SandboxSpec>>>,
    spawn_count: Arc<AtomicUsize>,
    destroy_count: Arc<AtomicUsize>,
    reap_orphan_count: Arc<AtomicUsize>,
    cancel_count: Arc<AtomicUsize>,
    live_sandboxes: Arc<AtomicUsize>,
    peak_live_sandboxes: Arc<AtomicUsize>,
}

impl FakeSandboxBackend {
    /// Creates a [`FakeSandboxBackend`] using `default_scenario` for all agents unless overridden.
    #[must_use]
    pub fn new(default_scenario: FakeGuestScenario) -> Self {
        Self {
            default_scenario: Arc::new(RwLock::new(default_scenario)),
            by_agent: Arc::new(RwLock::new(BTreeMap::new())),
            staged_history: Arc::new(Mutex::new(BTreeMap::new())),
            recorded_specs: Arc::new(Mutex::new(Vec::new())),
            spawn_count: Arc::new(AtomicUsize::new(0)),
            destroy_count: Arc::new(AtomicUsize::new(0)),
            reap_orphan_count: Arc::new(AtomicUsize::new(0)),
            cancel_count: Arc::new(AtomicUsize::new(0)),
            live_sandboxes: Arc::new(AtomicUsize::new(0)),
            peak_live_sandboxes: Arc::new(AtomicUsize::new(0)),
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

    /// Returns all [`SandboxSpec`] values recorded across every [`SandboxBackend::spawn`] call.
    #[must_use]
    pub fn recorded_specs(&self) -> Vec<SandboxSpec> {
        self.recorded_specs.lock().clone()
    }

    /// Returns total number of [`SandboxBackend::spawn`] attempts recorded.
    #[must_use]
    pub fn spawn_count(&self) -> usize {
        self.spawn_count.load(Ordering::SeqCst)
    }

    /// Returns total number of [`SandboxHandle::destroy`] calls recorded.
    #[must_use]
    pub fn destroy_count(&self) -> usize {
        self.destroy_count.load(Ordering::SeqCst)
    }

    /// Returns total number of `HostControlMsg::Cancel` frames received across every Sandbox.
    #[must_use]
    pub fn cancel_count(&self) -> usize {
        self.cancel_count.load(Ordering::SeqCst)
    }

    /// Returns the highest number of fake guests that were alive at the same time.
    ///
    /// A guest is alive from a successful [`SandboxBackend::spawn`] until its guest task ends
    /// (after `HostControlMsg::Shutdown`, a closed control stream, or `stop()`/`destroy()`).
    #[must_use]
    pub fn peak_live_sandboxes(&self) -> usize {
        self.peak_live_sandboxes.load(Ordering::SeqCst)
    }

    /// Configures a synthetic orphan count reported by the next [`SandboxBackend::reap_orphans`] call.
    pub fn set_reap_orphan_count(&self, count: usize) {
        self.reap_orphan_count.store(count, Ordering::SeqCst);
    }

    fn scenario_for(&self, agent_name: &str) -> FakeGuestScenario {
        if let Some(found) = self.by_agent.read().get(agent_name) {
            return found.clone();
        }
        self.default_scenario.read().clone()
    }
}

/// Decrements the live-guest counter when a fake guest task ends or is aborted.
struct LiveGuest(Arc<AtomicUsize>);

impl LiveGuest {
    fn enter(live: &Arc<AtomicUsize>, peak: &AtomicUsize) -> Self {
        let now = live.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(now, Ordering::SeqCst);
        Self(Arc::clone(live))
    }
}

impl Drop for LiveGuest {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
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
    oom_killed: Arc<AtomicBool>,
    destroy_count: Arc<AtomicUsize>,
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
        self.spawn_count.fetch_add(1, Ordering::SeqCst);
        self.recorded_specs.lock().push(spec.clone());
        let scenario = self.scenario_for(&spec.agent_name);
        if let Some(err_msg) = &scenario.spawn_error {
            return Err(VmmError::backend(err_msg.clone()));
        }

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

        let staged_history = Arc::clone(&self.staged_history);
        let sandbox_id = spec.sandbox_id.clone();
        let oom_killed = Arc::new(AtomicBool::new(false));
        let oom_flag = Arc::clone(&oom_killed);
        let destroy_count = Arc::clone(&self.destroy_count);
        let cancel_count = Arc::clone(&self.cancel_count);
        let live = LiveGuest::enter(&self.live_sandboxes, &self.peak_live_sandboxes);

        let channels = PortChannels {
            control: control_tx,
            egress: egress_tx,
            consult: consult_tx,
            logs: logs_tx,
            transfer: transfer_tx,
        };

        let guest_task = tokio::spawn(async move {
            let _live = live;
            run_fake_guest(
                spec,
                scenario,
                channels,
                staged_history,
                oom_flag,
                cancel_count,
            )
            .await;
        });

        Ok(Box::new(FakeSandboxHandle {
            sandbox_id,
            ports,
            guest_task: tokio::sync::Mutex::new(Some(guest_task)),
            oom_killed,
            destroy_count,
        }))
    }

    async fn reap_orphans(&self, _runtime_dir: &Path) -> Result<u32, VmmError> {
        let count = self.reap_orphan_count.swap(0, Ordering::SeqCst);
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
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
        if let Some(handle) = guard.take() {
            let abort_handle = handle.abort_handle();
            if tokio::time::timeout(grace, handle).await.is_err() {
                abort_handle.abort();
                return Ok(VmmExitStatus {
                    exit_code: None,
                    signal: Some(9),
                    oom_killed: self.oom_killed.load(Ordering::SeqCst),
                });
            }
        }
        let oom = self.oom_killed.load(Ordering::SeqCst);
        if oom {
            return Ok(VmmExitStatus {
                exit_code: None,
                signal: Some(9),
                oom_killed: true,
            });
        }
        Ok(VmmExitStatus {
            exit_code: Some(0),
            signal: None,
            oom_killed: false,
        })
    }

    async fn destroy(&self) -> Result<(), VmmError> {
        self.destroy_count.fetch_add(1, Ordering::SeqCst);
        let mut guard = self.guest_task.lock().await;
        if let Some(handle) = guard.take() {
            handle.abort();
        }
        Ok(())
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "sequential 6-phase in-process guest control loop mirroring Guest Supervisor PID 1"
)]
async fn run_fake_guest(
    spec: SandboxSpec,
    initial_scenario: FakeGuestScenario,
    channels: PortChannels,
    staged_history: StagedHistory,
    oom_flag: Arc<AtomicBool>,
    cancel_count: Arc<AtomicUsize>,
) {
    let egress_tx = channels.egress;
    let consult_tx = channels.consult;

    let (host_ctrl, mut guest_ctrl) = tokio::io::duplex(DUPLEX_BUF_BYTES);
    if channels.control.send(Box::new(host_ctrl)).is_err() {
        return;
    }

    if initial_scenario.hang_before_ready {
        std::future::pending::<()>().await;
    }

    if !initial_scenario.boot_delay.is_zero() {
        tokio::time::sleep(initial_scenario.boot_delay).await;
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
    let mut prepared_ca_pem: Option<Vec<u8>> = None;
    let mut prepared_workspace_mode = WorkspaceMode::None;
    let mut prepared_egress_enabled = false;

    loop {
        let Ok(msg) =
            read_frame_limited_async::<_, HostControlMsg>(&mut guest_ctrl, MAX_CONTROL_FRAME_LEN)
                .await
        else {
            break;
        };

        let ok = match msg {
            HostControlMsg::Prepare {
                workspace_mode,
                egress_enabled,
                proxy_ca_pem,
                ..
            } => {
                prepared_workspace_mode = workspace_mode;
                prepared_egress_enabled = egress_enabled;
                prepared_ca_pem = proxy_ca_pem;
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
                prepared_ca_pem.clone(),
                prepared_workspace_mode,
                prepared_egress_enabled,
                &egress_tx,
                &consult_tx,
                &channels.logs,
                &mut guest_ctrl,
                &oom_flag,
                &cancel_count,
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
            HostControlMsg::Cancel { .. } => {
                cancel_count.fetch_add(1, Ordering::SeqCst);
                if active_scenario.ignore_cancel_until_kill {
                    std::future::pending::<()>().await;
                }
                write_frame_limited_async(
                    &mut guest_ctrl,
                    &GuestControlMsg::Exited {
                        exit_code: None,
                        signal: Some(15),
                    },
                    MAX_CONTROL_FRAME_LEN,
                )
                .await
                .is_ok()
            }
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
    clippy::too_many_lines,
    reason = "internal helper factoring out fake Exec handshake including async Port 5002/5003 hooks"
)]
async fn handle_fake_exec(
    spec: &SandboxSpec,
    active_scenario: &mut FakeGuestScenario,
    staged_files: &BTreeMap<String, Vec<u8>>,
    command: String,
    args: Vec<String>,
    env: Vec<(String, String)>,
    proxy_ca_pem: Option<Vec<u8>>,
    workspace_mode: WorkspaceMode,
    egress_enabled: bool,
    egress_tx: &mpsc::UnboundedSender<Box<dyn AsyncStream>>,
    consult_tx: &mpsc::UnboundedSender<Box<dyn AsyncStream>>,
    logs_tx: &mpsc::UnboundedSender<Box<dyn AsyncStream>>,
    guest_ctrl: &mut tokio::io::DuplexStream,
    oom_flag: &Arc<AtomicBool>,
    cancel_count: &AtomicUsize,
) -> Result<(), ()> {
    // Open Port 5004 immediately before running async guest logic, mirroring Guest Supervisor PID 1.
    let (host_logs, mut guest_logs) = tokio::io::duplex(DUPLEX_BUF_BYTES);
    logs_tx.send(Box::new(host_logs)).map_err(|_closed| ())?;

    if let Some(async_handler) = active_scenario.async_handler.clone() {
        let ctx = FakeAsyncExecContext {
            spec: spec.clone(),
            staged_files: staged_files.clone(),
            command,
            args,
            env,
            proxy_ca_pem,
            workspace_mode,
            egress_enabled,
            egress_tx: egress_tx.clone(),
            consult_tx: consult_tx.clone(),
        };
        *active_scenario = async_handler(ctx).await;
    } else if let Some(handler) = &active_scenario.dynamic_handler {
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

    // Register the gate waiter before announcing the start, so a release sent right after the
    // harness observes `on_exec_started` can never be lost.
    let gate = active_scenario.hold_gate.clone();
    let gate_wait = gate.as_deref().map(Notify::notified);
    tokio::pin!(gate_wait);
    if let Some(waiter) = gate_wait.as_mut().as_pin_mut() {
        waiter.enable();
    }

    if let Some(started) = &active_scenario.on_exec_started {
        started.notify_one();
    }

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

    if active_scenario.oom_during_exec {
        oom_flag.store(true, Ordering::SeqCst);
        return Err(());
    }

    if active_scenario.crash_during_exec {
        return Err(());
    }

    if !active_scenario.exec_delay.is_zero() || active_scenario.hold_gate.is_some() {
        let cancelled = wait_during_exec(
            active_scenario,
            gate_wait.as_mut(),
            guest_ctrl,
            cancel_count,
        )
        .await?;
        if cancelled {
            return write_frame_limited_async(
                &mut *guest_ctrl,
                &GuestControlMsg::Exited {
                    exit_code: None,
                    signal: Some(15),
                },
                MAX_CONTROL_FRAME_LEN,
            )
            .await
            .map_err(|_err| ());
        }
    } else if active_scenario.send_heartbeat {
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

async fn wait_during_exec(
    scenario: &FakeGuestScenario,
    gate: Pin<&mut Option<Notified<'_>>>,
    guest_ctrl: &mut tokio::io::DuplexStream,
    cancel_count: &AtomicUsize,
) -> Result<bool, ()> {
    let deadline = if scenario.exec_delay.is_zero() {
        None
    } else {
        Some(tokio::time::Instant::now() + scenario.exec_delay)
    };
    let mut uptime_ms: u64 = 25;

    let gate_fut = async move {
        if let Some(waiter) = gate.as_pin_mut() {
            waiter.await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(gate_fut);

    let delay_fut = async move {
        if let Some(until) = deadline {
            tokio::time::sleep_until(until).await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(delay_fut);

    let mut hb_interval = scenario.heartbeat_interval.map(tokio::time::interval);
    let mut gate_done = scenario.hold_gate.is_none();
    let mut delay_done = deadline.is_none();

    while !(gate_done && delay_done) {
        tokio::select! {
            () = &mut gate_fut, if !gate_done => {
                gate_done = true;
            }
            () = &mut delay_fut, if !delay_done => {
                delay_done = true;
            }
            () = async {
                if let Some(ref mut iv) = hb_interval {
                    iv.tick().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                uptime_ms = uptime_ms.saturating_add(10);
                write_frame_limited_async(
                    &mut *guest_ctrl,
                    &GuestControlMsg::Heartbeat { uptime_ms },
                    MAX_CONTROL_FRAME_LEN,
                )
                .await
                .map_err(|_err| ())?;
            }
            ctrl_res = read_frame_limited_async::<_, HostControlMsg>(&mut *guest_ctrl, MAX_CONTROL_FRAME_LEN) => {
                match ctrl_res {
                    Ok(HostControlMsg::Cancel { .. }) => {
                        cancel_count.fetch_add(1, Ordering::SeqCst);
                        if !scenario.ignore_cancel_until_kill {
                            return Ok(true);
                        }
                        // Ignore cancel and wait until forcefully aborted/stopped.
                        std::future::pending::<()>().await;
                    }
                    Ok(HostControlMsg::Shutdown) | Err(_) => return Err(()),
                    Ok(_) => {}
                }
            }
        }
    }
    Ok(false)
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
