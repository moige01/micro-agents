//! Host and per-Sandbox resource utilization probes (`SystemResourceProbe` and `FakeResourceProbe`).

#[cfg(any(test, feature = "test-util"))]
use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ma_core::ids::SandboxId;
use ma_core::traits::{HostResourceSnapshot, ResourceProbe, SandboxResourceSnapshot};
use parking_lot::Mutex;
#[cfg(any(test, feature = "test-util"))]
use parking_lot::RwLock;
use sysinfo::{Disks, Pid, ProcessRefreshKind, ProcessesToUpdate, System};

/// Number of bytes in one mebibyte (MiB).
#[cfg(any(test, feature = "test-util"))]
const BYTES_PER_MIB: u64 = 1024 * 1024;

/// Default minimum available host memory fraction below which the pressure brake engages.
const DEFAULT_MIN_FREE_MEMORY_RATIO: f64 = 0.10;

/// Default Linux PSI `some avg10` percentage threshold that engages the host pressure brake.
#[cfg(target_os = "linux")]
const DEFAULT_PSI_AVG10_THRESHOLD: f64 = 25.0;

/// Parses the `some avg10=<f64>` value from a Linux `/proc/pressure/{memory,cpu}` file.
///
/// Returns `None` when the input does not contain a valid `some ... avg10=<value>` token.
#[must_use]
pub fn parse_psi_some_avg10(content: &str) -> Option<f64> {
    for line in content.lines() {
        let mut tokens = line.split_whitespace();
        if tokens.next() != Some("some") {
            continue;
        }
        for token in tokens {
            if let Some(raw) = token.strip_prefix("avg10=") {
                return raw.parse::<f64>().ok();
            }
        }
    }
    None
}

struct SystemProbeInner {
    system: Mutex<System>,
    disks: Mutex<Disks>,
    runtime_dir: PathBuf,
    min_free_memory_ratio: f64,
}

/// Live OS-backed [`ResourceProbe`] reading host memory, CPU, disk, and pressure metrics via `sysinfo`.
#[derive(Clone)]
pub struct SystemResourceProbe {
    inner: Arc<SystemProbeInner>,
}

impl Debug for SystemResourceProbe {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemResourceProbe")
            .field("runtime_dir", &self.inner.runtime_dir)
            .field("min_free_memory_ratio", &self.inner.min_free_memory_ratio)
            .finish()
    }
}

impl SystemResourceProbe {
    /// Creates a [`SystemResourceProbe`] monitoring the filesystem backing `runtime_dir`.
    #[must_use]
    pub fn new(runtime_dir: impl AsRef<Path>) -> Self {
        Self::with_min_free_memory_ratio(runtime_dir, DEFAULT_MIN_FREE_MEMORY_RATIO)
    }

    /// Creates a [`SystemResourceProbe`] with a custom free-memory pressure brake threshold.
    #[must_use]
    pub fn with_min_free_memory_ratio(
        runtime_dir: impl AsRef<Path>,
        min_free_memory_ratio: f64,
    ) -> Self {
        let mut system = System::new();
        system.refresh_memory();
        system.refresh_cpu_list(sysinfo::CpuRefreshKind::new());
        let disks = Disks::new_with_refreshed_list();
        Self {
            inner: Arc::new(SystemProbeInner {
                system: Mutex::new(system),
                disks: Mutex::new(disks),
                runtime_dir: runtime_dir.as_ref().to_path_buf(),
                min_free_memory_ratio: min_free_memory_ratio.clamp(0.0, 1.0),
            }),
        }
    }

    /// Samples current host memory, CPU core count, `<runtime_dir>` disk free space, and pressure status.
    #[must_use]
    pub fn host_snapshot(&self) -> HostResourceSnapshot {
        let (total_memory_bytes, available_memory_bytes, cpu_cores) = {
            let mut sys = self.inner.system.lock();
            sys.refresh_memory();
            let total = sys.total_memory();
            let available = sys.available_memory();
            let cpus = u32::try_from(sys.cpus().len()).unwrap_or(u32::MAX).max(1);
            (total, available, cpus)
        };

        let disk_free_bytes = {
            let mut disks = self.inner.disks.lock();
            disks.refresh_list();
            find_disk_free_bytes(&disks, &self.inner.runtime_dir)
        };

        let low_memory_pressure = if total_memory_bytes > 0 {
            #[expect(
                clippy::cast_precision_loss,
                reason = "memory ratio threshold only requires approximate floating-point precision"
            )]
            let free_ratio = (available_memory_bytes as f64) / (total_memory_bytes as f64);
            free_ratio < self.inner.min_free_memory_ratio
        } else {
            false
        };

        let pressure_brake_active = low_memory_pressure || check_os_psi_pressure();

        HostResourceSnapshot {
            total_memory_bytes,
            available_memory_bytes,
            cpu_cores,
            disk_free_bytes,
            pressure_brake_active,
        }
    }

    /// Samples current process memory usage for a Sandbox when an OS `pid` is available.
    #[must_use]
    pub fn sandbox_snapshot(
        &self,
        _id: &SandboxId,
        pid: Option<u32>,
    ) -> Option<SandboxResourceSnapshot> {
        let raw_pid = pid?;
        let target = Pid::from_u32(raw_pid);
        let mut sys = self.inner.system.lock();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[target]),
            ProcessRefreshKind::new().with_memory().with_cpu(),
        );
        let proc_info = sys.process(target)?;
        let mem = proc_info.memory();
        Some(SandboxResourceSnapshot {
            memory_current_bytes: mem,
            memory_peak_bytes: mem,
            cpu_time_ms: proc_info.run_time().saturating_mul(1000),
            oom_killed: false,
            scratch_bytes: 0,
        })
    }
}

impl ResourceProbe for SystemResourceProbe {
    fn host_snapshot(&self) -> HostResourceSnapshot {
        Self::host_snapshot(self)
    }

    fn sandbox_snapshot(
        &self,
        id: &SandboxId,
        pid: Option<u32>,
    ) -> Option<SandboxResourceSnapshot> {
        Self::sandbox_snapshot(self, id, pid)
    }
}

fn find_disk_free_bytes(disks: &Disks, target_dir: &Path) -> u64 {
    let canonical = target_dir
        .canonicalize()
        .unwrap_or_else(|_| target_dir.to_path_buf());
    let mut best_match: Option<(usize, u64)> = None;
    let mut max_space: u64 = 0;

    for disk in disks {
        let avail = disk.available_space();
        max_space = max_space.max(avail);
        let mount = disk.mount_point();
        if canonical.starts_with(mount) {
            let depth = mount.as_os_str().len();
            if best_match.is_none_or(|(best_depth, _)| depth >= best_depth) {
                best_match = Some((depth, avail));
            }
        }
    }

    best_match.map_or(max_space, |(_, avail)| avail)
}

#[cfg(target_os = "linux")]
fn check_os_psi_pressure() -> bool {
    for path in ["/proc/pressure/memory", "/proc/pressure/cpu"] {
        if let Ok(content) = std::fs::read_to_string(path)
            && parse_psi_some_avg10(&content)
                .is_some_and(|avg10| avg10 >= DEFAULT_PSI_AVG10_THRESHOLD)
        {
            return true;
        }
    }
    false
}

#[cfg(not(target_os = "linux"))]
const fn check_os_psi_pressure() -> bool {
    false
}

#[cfg(any(test, feature = "test-util"))]
#[derive(Debug)]
struct FakeProbeState {
    host: HostResourceSnapshot,
    sandboxes: BTreeMap<SandboxId, SandboxResourceSnapshot>,
    default_sandbox: Option<SandboxResourceSnapshot>,
}

/// Deterministic controllable [`ResourceProbe`] for scheduler, pressure brake, and OOM tests.
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Clone)]
pub struct FakeResourceProbe {
    state: Arc<RwLock<FakeProbeState>>,
}

#[cfg(any(test, feature = "test-util"))]
impl FakeResourceProbe {
    /// Creates a [`FakeResourceProbe`] initialized with an explicit [`HostResourceSnapshot`].
    #[must_use]
    pub fn new(host: HostResourceSnapshot) -> Self {
        Self {
            state: Arc::new(RwLock::new(FakeProbeState {
                host,
                sandboxes: BTreeMap::new(),
                default_sandbox: None,
            })),
        }
    }

    /// Creates a [`FakeResourceProbe`] from host RAM (MiB), CPU core count, and scratch disk (MiB).
    #[must_use]
    pub fn with_capacity(memory_mib: u64, cpu_cores: u32, disk_mib: u64) -> Self {
        let memory_bytes = memory_mib.saturating_mul(BYTES_PER_MIB);
        let disk_bytes = disk_mib.saturating_mul(BYTES_PER_MIB);
        Self::new(HostResourceSnapshot {
            total_memory_bytes: memory_bytes,
            available_memory_bytes: memory_bytes,
            cpu_cores,
            disk_free_bytes: disk_bytes,
            pressure_brake_active: false,
        })
    }

    /// Replaces the simulated host resource snapshot.
    pub fn set_host_snapshot(&self, host: HostResourceSnapshot) {
        self.state.write().host = host;
    }

    /// Toggles the simulated host pressure brake flag.
    pub fn set_pressure_brake(&self, active: bool) {
        self.state.write().host.pressure_brake_active = active;
    }

    /// Updates simulated available host memory in MiB.
    pub fn set_available_memory_mib(&self, available_mib: u64) {
        self.state.write().host.available_memory_bytes =
            available_mib.saturating_mul(BYTES_PER_MIB);
    }

    /// Updates simulated available disk space in MiB.
    pub fn set_disk_free_mib(&self, disk_mib: u64) {
        self.state.write().host.disk_free_bytes = disk_mib.saturating_mul(BYTES_PER_MIB);
    }

    /// Sets an explicit resource snapshot for a specific Sandbox.
    pub fn set_sandbox_snapshot(&self, id: SandboxId, snapshot: SandboxResourceSnapshot) {
        self.state.write().sandboxes.insert(id, snapshot);
    }

    /// Marks a specific Sandbox as cgroup OOM-killed with the given peak memory usage.
    pub fn set_sandbox_oom(&self, id: SandboxId, memory_peak_bytes: u64) {
        self.set_sandbox_snapshot(
            id,
            SandboxResourceSnapshot {
                memory_current_bytes: memory_peak_bytes,
                memory_peak_bytes,
                cpu_time_ms: 0,
                oom_killed: true,
                scratch_bytes: 0,
            },
        );
    }

    /// Sets a fallback [`SandboxResourceSnapshot`] returned for any Sandbox without a specific entry.
    pub fn set_default_sandbox_snapshot(&self, snapshot: Option<SandboxResourceSnapshot>) {
        self.state.write().default_sandbox = snapshot;
    }

    /// Removes a specific Sandbox's simulated snapshot entry.
    pub fn clear_sandbox_snapshot(&self, id: &SandboxId) {
        self.state.write().sandboxes.remove(id);
    }

    /// Samples the simulated host resource snapshot.
    #[must_use]
    pub fn host_snapshot(&self) -> HostResourceSnapshot {
        self.state.read().host.clone()
    }

    /// Samples the simulated per-Sandbox resource snapshot.
    #[must_use]
    pub fn sandbox_snapshot(
        &self,
        id: &SandboxId,
        _pid: Option<u32>,
    ) -> Option<SandboxResourceSnapshot> {
        let guard = self.state.read();
        guard
            .sandboxes
            .get(id)
            .cloned()
            .or_else(|| guard.default_sandbox.clone())
    }
}

#[cfg(any(test, feature = "test-util"))]
impl ResourceProbe for FakeResourceProbe {
    fn host_snapshot(&self) -> HostResourceSnapshot {
        Self::host_snapshot(self)
    }

    fn sandbox_snapshot(
        &self,
        id: &SandboxId,
        pid: Option<u32>,
    ) -> Option<SandboxResourceSnapshot> {
        Self::sandbox_snapshot(self, id, pid)
    }
}
