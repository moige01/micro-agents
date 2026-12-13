//! Linux `cgroup v2` leaf lifecycle (`memory.max`, `memory.oom.group=1`, `cgroup.kill`),
//! cross-platform metric/OOM parsers, and [`CgroupResourceProbe`].

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ma_core::ids::SandboxId;
use ma_core::traits::{HostResourceSnapshot, ResourceProbe, SandboxResourceSnapshot, VmmError};

use crate::probe::SystemResourceProbe;

/// Bytes per mebibyte (`1 MiB`).
pub const BYTES_PER_MIB: u64 = 1024 * 1024;
/// Default Firecracker VMM process overhead headroom added above guest RAM for `memory.max` (`64 MiB`).
pub const DEFAULT_VMM_MEMORY_OVERHEAD_MIB: u64 = 64;
/// Standard Linux unified `cgroup v2` mount point.
pub const CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";
/// Maximum `rmdir` attempts for a cgroup directory still draining tasks.
///
/// Linux `cgroupfs` `rmdir` returns `EBUSY` briefly while exiting tasks finish kernel teardown
/// after `cgroup.kill` or `SIGKILL`. Retrying ~95 ms avoids leaving empty-soon directories until
/// the next sweep without stalling the periodic reaper on a genuinely stuck cgroup.
const CGROUP_REMOVE_MAX_ATTEMPTS: usize = 20;
/// Delay between `EBUSY` `rmdir` retries when draining kernel cgroup teardown.
///
/// Short enough that single-process teardown finishes within one or two polls instead of waiting
/// a full reaper interval, while yielding to kernel task exit work.
const CGROUP_REMOVE_RETRY_DELAY: Duration = Duration::from_millis(5);

/// Parsed counters from a `cgroup v2` `memory.events` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CgroupMemoryEvents {
    /// Times the cgroup was reclaimed due to `memory.low`.
    pub low: u64,
    /// Times the cgroup exceeded `memory.high`.
    pub high: u64,
    /// Times the cgroup reached `memory.max`.
    pub max: u64,
    /// Times the OOM killer was invoked in the cgroup.
    pub oom: u64,
    /// Number of processes killed by the OOM killer in this cgroup.
    pub oom_kill: u64,
    /// Number of group-level OOM kills (`memory.oom.group=1`).
    pub oom_group_kill: u64,
}

impl CgroupMemoryEvents {
    /// Returns `true` when any process or group OOM kill occurred in this cgroup.
    #[must_use]
    pub const fn is_oom_killed(self) -> bool {
        self.oom_kill > 0 || self.oom_group_kill > 0
    }
}

/// Parsed CPU accounting counters from a `cgroup v2` `cpu.stat` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CgroupCpuStat {
    /// Total CPU time consumed in microseconds (`usage_usec`).
    pub usage_usec: u64,
    /// User-space CPU time in microseconds (`user_usec`).
    pub user_usec: u64,
    /// Kernel-space CPU time in microseconds (`system_usec`).
    pub system_usec: u64,
}

impl CgroupCpuStat {
    /// Returns total CPU time in milliseconds (`usage_usec / 1000`).
    #[must_use]
    pub const fn cpu_time_ms(self) -> u64 {
        self.usage_usec / 1000
    }
}

/// Memory footprint sampled from Linux `/proc/<pid>/status` and `/proc/<pid>/smaps_rollup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcMemorySample {
    /// Resident set size in KiB (`VmRSS`).
    pub vm_rss_kib: u64,
    /// Anonymous resident set size in KiB (`RssAnon`).
    pub rss_anon_kib: u64,
    /// Proportional set size in KiB (`Pss`).
    pub pss_kib: u64,
    /// Private dirty pages in KiB (`Private_Dirty`).
    pub private_dirty_kib: u64,
}

/// Computes the cgroup `memory.max` byte limit for a Firecracker Sandbox (`(guest_mib + overhead_mib) * MiB`).
#[must_use]
pub const fn compute_cgroup_memory_max_bytes(guest_memory_mib: u64, overhead_mib: u64) -> u64 {
    guest_memory_mib
        .saturating_add(overhead_mib)
        .saturating_mul(BYTES_PER_MIB)
}

/// Returns the deterministic cgroup leaf directory name for `sandbox_id`.
#[must_use]
pub fn cgroup_leaf_name(sandbox_id: &SandboxId) -> String {
    format!("ma-{sandbox_id}")
}

/// Parses a `cgroup v2` `memory.events` text payload.
#[must_use]
pub fn parse_memory_events(content: &str) -> CgroupMemoryEvents {
    let mut events = CgroupMemoryEvents::default();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let (Some(key), Some(val_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        let Ok(val) = val_str.parse::<u64>() else {
            continue;
        };
        match key {
            "low" => events.low = val,
            "high" => events.high = val,
            "max" => events.max = val,
            "oom" => events.oom = val,
            "oom_kill" => events.oom_kill = val,
            "oom_group_kill" => events.oom_group_kill = val,
            _ => {}
        }
    }
    events
}

/// Parses a `cgroup v2` `cpu.stat` text payload.
#[must_use]
pub fn parse_cpu_stat(content: &str) -> CgroupCpuStat {
    let mut stat = CgroupCpuStat::default();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let (Some(key), Some(val_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        let Ok(val) = val_str.parse::<u64>() else {
            continue;
        };
        match key {
            "usage_usec" => stat.usage_usec = val,
            "user_usec" => stat.user_usec = val,
            "system_usec" => stat.system_usec = val,
            _ => {}
        }
    }
    stat
}

/// Parses a single byte count from `memory.current` or `memory.peak` (`None` for `"max"` or invalid).
#[must_use]
pub fn parse_memory_bytes(content: &str) -> Option<u64> {
    let trimmed = content.trim();
    if trimmed.is_empty() || trimmed == "max" {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

/// Parses the unified `cgroup v2` relative path from `/proc/self/cgroup` (line `0::<path>`).
#[must_use]
pub fn parse_proc_self_cgroup(content: &str) -> Option<String> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// Parses `VmRSS`/`RssAnon` from `/proc/<pid>/status` and `Pss`/`Private_Dirty` from `smaps_rollup`.
#[must_use]
pub fn parse_proc_memory(status_text: &str, smaps_rollup_text: Option<&str>) -> ProcMemorySample {
    let mut sample = ProcMemorySample::default();
    for line in status_text.lines() {
        if let Some(val) = parse_kib_field(line, "VmRSS:") {
            sample.vm_rss_kib = val;
        } else if let Some(val) = parse_kib_field(line, "RssAnon:") {
            sample.rss_anon_kib = val;
        }
    }
    if let Some(rollup) = smaps_rollup_text {
        for line in rollup.lines() {
            if let Some(val) = parse_kib_field(line, "Pss:") {
                sample.pss_kib = val;
            } else if let Some(val) = parse_kib_field(line, "Private_Dirty:") {
                sample.private_dirty_kib = val;
            }
        }
    }
    sample
}

fn parse_kib_field(line: &str, prefix: &str) -> Option<u64> {
    let rest = line.strip_prefix(prefix)?;
    rest.split_whitespace().next()?.parse::<u64>().ok()
}

/// Managed per-Sandbox `cgroup v2` leaf directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupLeaf {
    path: PathBuf,
    sandbox_id: SandboxId,
}

impl CgroupLeaf {
    /// Creates a new `cgroup v2` leaf under `parent_root` with `memory.max` and `memory.oom.group=1`.
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] if creating the directory or writing control files fails.
    pub fn create(
        parent_root: &Path,
        sandbox_id: &SandboxId,
        memory_max_bytes: u64,
    ) -> Result<Self, VmmError> {
        let path = parent_root.join(cgroup_leaf_name(sandbox_id));
        fs::create_dir_all(&path).map_err(|err| {
            VmmError::backend(format!(
                "failed creating cgroup v2 leaf '{}': {err}",
                path.display()
            ))
        })?;
        fs::write(path.join("memory.max"), memory_max_bytes.to_string()).map_err(|err| {
            VmmError::backend(format!(
                "failed writing memory.max in '{}': {err}",
                path.display()
            ))
        })?;
        fs::write(path.join("memory.oom.group"), "1").map_err(|err| {
            VmmError::backend(format!(
                "failed writing memory.oom.group in '{}': {err}",
                path.display()
            ))
        })?;
        Ok(Self {
            path,
            sandbox_id: sandbox_id.clone(),
        })
    }

    /// Opens an existing leaf path handle without modifying kernel control files.
    #[must_use]
    pub fn from_existing(path: PathBuf, sandbox_id: SandboxId) -> Self {
        Self { path, sandbox_id }
    }

    /// Returns the filesystem path of this cgroup leaf.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the owning Sandbox identifier.
    #[must_use]
    pub const fn sandbox_id(&self) -> &SandboxId {
        &self.sandbox_id
    }

    /// Enrolls OS process `pid` into this cgroup leaf via `cgroup.procs`.
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] if writing `cgroup.procs` fails.
    pub fn add_pid(&self, pid: u32) -> Result<(), VmmError> {
        fs::write(self.path.join("cgroup.procs"), pid.to_string()).map_err(|err| {
            VmmError::backend(format!(
                "failed adding pid {pid} to cgroup '{}': {err}",
                self.path.display()
            ))
        })
    }

    /// Reads current memory, peak memory, CPU time, and `oom_killed` status from the leaf directory.
    #[must_use]
    pub fn read_snapshot(&self, scratch_bytes: u64) -> Option<SandboxResourceSnapshot> {
        if !self.path.is_dir() {
            return None;
        }
        let current = fs::read_to_string(self.path.join("memory.current"))
            .ok()
            .and_then(|s| parse_memory_bytes(&s))
            .unwrap_or(0);
        let peak = fs::read_to_string(self.path.join("memory.peak"))
            .ok()
            .and_then(|s| parse_memory_bytes(&s))
            .unwrap_or(current);
        let events = fs::read_to_string(self.path.join("memory.events"))
            .ok()
            .map(|s| parse_memory_events(&s))
            .unwrap_or_default();
        let cpu = fs::read_to_string(self.path.join("cpu.stat"))
            .ok()
            .map(|s| parse_cpu_stat(&s))
            .unwrap_or_default();

        Some(SandboxResourceSnapshot {
            memory_current_bytes: current,
            memory_peak_bytes: peak.max(current),
            cpu_time_ms: cpu.cpu_time_ms(),
            oom_killed: events.is_oom_killed(),
            scratch_bytes,
        })
    }

    /// Terminates every process in this cgroup via `cgroup.kill = 1` (with `SIGKILL` fallback on Linux).
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] if killing processes fails.
    pub fn kill_all(&self) -> Result<(), VmmError> {
        let kill_file = self.path.join("cgroup.kill");
        match fs::write(&kill_file, "1") {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => {
                #[cfg(target_os = "linux")]
                if send_sigkill_to_cgroup_procs(&self.path).is_ok() {
                    return Ok(());
                }
                Err(VmmError::backend(format!(
                    "failed killing cgroup '{}': {err}",
                    self.path.display()
                )))
            }
        }
    }

    /// Removes the empty cgroup leaf directory.
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] if removing the leaf directory fails for a reason other than `NotFound`.
    pub fn remove(&self) -> Result<(), VmmError> {
        match fs::remove_dir(&self.path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(VmmError::backend(format!(
                "failed removing cgroup leaf '{}': {err}",
                self.path.display()
            ))),
        }
    }
}

/// [`ResourceProbe`] enriching [`SystemResourceProbe`] with per-Sandbox `cgroup v2` accounting
/// (`memory.current`, `memory.peak`, `memory.events` `oom_kill`, `cpu.stat`, and scratch disk usage).
#[derive(Debug, Clone)]
pub struct CgroupResourceProbe {
    system: SystemResourceProbe,
    runtime_dir: PathBuf,
    cgroup_root: Option<PathBuf>,
    jailer_cgroup_parent: Option<PathBuf>,
}

impl CgroupResourceProbe {
    /// Creates a [`CgroupResourceProbe`] using an explicit `cgroup_root` directory.
    #[must_use]
    pub fn new(runtime_dir: impl AsRef<Path>, cgroup_root: Option<PathBuf>) -> Self {
        let runtime_dir = runtime_dir.as_ref().to_path_buf();
        let system = SystemResourceProbe::new(&runtime_dir);
        Self {
            system,
            runtime_dir,
            cgroup_root,
            jailer_cgroup_parent: None,
        }
    }

    /// Attaches a `jailer` `cgroup v2` parent directory for reading jailed Sandbox metrics.
    #[must_use]
    pub fn with_jailer_cgroup_parent(mut self, parent: Option<PathBuf>) -> Self {
        self.jailer_cgroup_parent = parent;
        self
    }

    /// Auto-detects the current process's delegated `cgroup v2` root on Linux (returns `None` elsewhere).
    #[must_use]
    pub fn auto_detect(runtime_dir: impl AsRef<Path>) -> Self {
        Self::new(runtime_dir, detect_delegated_cgroup_root())
    }

    /// Returns the configured `cgroup v2` parent root if available.
    #[must_use]
    pub fn cgroup_root(&self) -> Option<&Path> {
        self.cgroup_root.as_deref()
    }
}

impl ResourceProbe for CgroupResourceProbe {
    fn host_snapshot(&self) -> HostResourceSnapshot {
        self.system.host_snapshot()
    }

    fn sandbox_snapshot(
        &self,
        id: &SandboxId,
        pid: Option<u32>,
    ) -> Option<SandboxResourceSnapshot> {
        let scratch_bytes = fs::metadata(
            self.runtime_dir
                .join("sandboxes")
                .join(id.as_str())
                .join("scratch.ext4"),
        )
        .map_or(0, |m| m.len());

        if let Some(root) = &self.cgroup_root {
            let leaf = CgroupLeaf::from_existing(root.join(cgroup_leaf_name(id)), id.clone());
            if let Some(snap) = leaf.read_snapshot(scratch_bytes) {
                return Some(snap);
            }
        }
        if let Some(jailer_parent) = &self.jailer_cgroup_parent
            && let Ok(jailer_id) = crate::firecracker::isolation::sanitize_jailer_id(id)
        {
            let leaf = CgroupLeaf::from_existing(jailer_parent.join(jailer_id), id.clone());
            if let Some(snap) = leaf.read_snapshot(scratch_bytes) {
                return Some(snap);
            }
        }

        self.system.sandbox_snapshot(id, pid).map(|mut snap| {
            snap.scratch_bytes = scratch_bytes;
            snap
        })
    }
}

/// Resolves the nearest writable delegated `cgroup v2` ancestor for a process at `self_rel_path`
/// under `cgroup_v2_mount` that exposes the `memory` controller to child leaves.
///
/// Walks upward from `self_rel_path` toward `cgroup_v2_mount`, verifying both leaf directory
/// creation and `cgroup.procs` write access (required by the Linux `cgroup v2` common-ancestor
/// migration rule) and enabling `+memory` on empty delegated parents when available.
#[must_use]
pub fn resolve_delegated_cgroup_root(
    cgroup_v2_mount: &Path,
    self_rel_path: &str,
) -> Option<PathBuf> {
    let trimmed = self_rel_path.trim().trim_start_matches('/');
    let start = if trimmed.is_empty() {
        cgroup_v2_mount.to_path_buf()
    } else {
        cgroup_v2_mount.join(trimmed)
    };

    let mut cursor = Some(start.as_path());
    while let Some(candidate) = cursor {
        if !candidate.starts_with(cgroup_v2_mount) {
            break;
        }
        if candidate.is_dir()
            && cgroup_dir_is_delegated_writable(candidate)
            && ensure_memory_subtree_controller(candidate, candidate == cgroup_v2_mount)
        {
            tracing::debug!(
                self_cgroup = %self_rel_path,
                delegated_root = %candidate.display(),
                "resolved writable delegated cgroup v2 root"
            );
            return Some(candidate.to_path_buf());
        }
        if candidate == cgroup_v2_mount {
            break;
        }
        cursor = candidate.parent();
    }
    tracing::debug!(
        self_cgroup = %self_rel_path,
        mount = %cgroup_v2_mount.display(),
        "no writable delegated cgroup v2 ancestor with memory controller detected"
    );
    None
}

/// Discovers the nearest writable delegated `cgroup v2` directory for the current process on Linux
/// by reading `/proc/self/cgroup` and walking up to a writable ancestor with `memory` enabled.
#[must_use]
pub fn detect_delegated_cgroup_root() -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let content = fs::read_to_string("/proc/self/cgroup").ok()?;
        let rel = parse_proc_self_cgroup(&content)?;
        resolve_delegated_cgroup_root(Path::new(CGROUP_V2_ROOT), &rel)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn cgroup_dir_is_delegated_writable(dir: &Path) -> bool {
    static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

    // Common-ancestor rule: unprivileged PID migration requires write permission on `cgroup.procs`.
    if OpenOptions::new()
        .write(true)
        .open(dir.join("cgroup.procs"))
        .is_err()
    {
        return false;
    }

    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let probe_dir = dir.join(format!(".ma-cg-probe-{}-{seq}", std::process::id()));
    if fs::create_dir(&probe_dir).is_err() {
        return false;
    }
    let _ = fs::remove_dir(&probe_dir);
    true
}

fn ensure_memory_subtree_controller(dir: &Path, is_root_cgroup: bool) -> bool {
    let subtree_path = dir.join("cgroup.subtree_control");
    if let Ok(subtree) = fs::read_to_string(&subtree_path)
        && has_controller(&subtree, "memory")
    {
        return true;
    }

    let Ok(controllers) = fs::read_to_string(dir.join("cgroup.controllers")) else {
        return false;
    };
    if !has_controller(&controllers, "memory") {
        return false;
    }

    // Non-root cgroups cannot enable subtree controllers while holding internal processes.
    if !is_root_cgroup {
        let Ok(procs) = fs::read_to_string(dir.join("cgroup.procs")) else {
            return false;
        };
        if !procs.trim().is_empty() {
            return false;
        }
    }

    if fs::write(&subtree_path, "+memory").is_err() {
        return false;
    }
    let enabled =
        fs::read_to_string(&subtree_path).is_ok_and(|subtree| has_controller(&subtree, "memory"));
    if enabled {
        tracing::debug!(
            cgroup_dir = %dir.display(),
            "enabled +memory controller on delegated cgroup v2 parent"
        );
    }
    enabled
}

/// Terminates all processes in `path` via `cgroup.kill = 1` (falling back on Linux to `SIGKILL`
/// on `cgroup.procs` PIDs `> 1`) and removes the cgroup directory, retrying briefly on `EBUSY`.
///
/// Returns `true` when the directory was removed; leaves stubborn directories for a later sweep
/// without failing.
pub(crate) fn kill_and_remove_cgroup_dir(path: &Path) -> bool {
    kill_cgroup_dir_processes(path);
    retry_remove_dir_with(
        || fs::remove_dir(path),
        is_ebusy,
        CGROUP_REMOVE_MAX_ATTEMPTS,
        || std::thread::sleep(CGROUP_REMOVE_RETRY_DELAY),
    )
}

fn kill_cgroup_dir_processes(path: &Path) {
    let kill_path = path.join("cgroup.kill");
    // Open without `create` so kernels without `cgroup.kill` (and mock tempdirs) fall back cleanly.
    let killed_via_control = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&kill_path)
        .and_then(|mut file| file.write_all(b"1"))
        .is_ok();
    if !killed_via_control {
        fallback_sigkill_cgroup_procs(path);
    }
}

fn fallback_sigkill_cgroup_procs(path: &Path) {
    #[cfg(target_os = "linux")]
    let _ = send_sigkill_to_cgroup_procs(path);
    #[cfg(not(target_os = "linux"))]
    let _ = path;
}

#[cfg(target_os = "linux")]
fn send_sigkill_to_cgroup_procs(path: &Path) -> io::Result<()> {
    let procs = fs::read_to_string(path.join("cgroup.procs"))?;
    for line in procs.lines() {
        if let Ok(pid) = line.trim().parse::<libc::pid_t>()
            && pid > 1
        {
            // SAFETY: Sending SIGKILL to an OS PID listed in our sandbox cgroup.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
    Ok(())
}

fn is_ebusy(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::EBUSY)
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

fn retry_remove_dir_with(
    mut remove_fn: impl FnMut() -> io::Result<()>,
    is_busy: impl Fn(&io::Error) -> bool,
    max_attempts: usize,
    mut on_retry: impl FnMut(),
) -> bool {
    for attempt in 0..max_attempts {
        match remove_fn() {
            Ok(()) => return true,
            Err(err) if is_busy(&err) && attempt + 1 < max_attempts => on_retry(),
            Err(_) => return false,
        }
    }
    false
}

fn has_controller(content: &str, name: &str) -> bool {
    content
        .split_whitespace()
        .any(|token| token.trim_start_matches('+') == name)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::io;

    use ma_core::ids::SandboxId;
    use ma_core::traits::ResourceProbe;

    use super::{CgroupResourceProbe, kill_and_remove_cgroup_dir, retry_remove_dir_with};

    #[test]
    fn retry_remove_dir_retries_transient_busy_then_succeeds() {
        let attempts = Cell::new(0_usize);
        let sleeps = Cell::new(0_usize);
        let removed = retry_remove_dir_with(
            || {
                let n = attempts.get();
                attempts.set(n + 1);
                if n < 2 {
                    Err(io::Error::other("busy"))
                } else {
                    Ok(())
                }
            },
            |err| err.kind() == io::ErrorKind::Other,
            5,
            || sleeps.set(sleeps.get() + 1),
        );
        assert!(removed);
        assert_eq!(attempts.get(), 3);
        assert_eq!(sleeps.get(), 2);
    }

    #[test]
    fn retry_remove_dir_stops_immediately_on_non_busy_error() {
        let attempts = Cell::new(0_usize);
        let sleeps = Cell::new(0_usize);
        let removed = retry_remove_dir_with(
            || {
                attempts.set(attempts.get() + 1);
                Err(io::Error::new(io::ErrorKind::NotFound, "gone"))
            },
            |err| err.kind() == io::ErrorKind::Other,
            5,
            || sleeps.set(sleeps.get() + 1),
        );
        assert!(!removed);
        assert_eq!(attempts.get(), 1);
        assert_eq!(sleeps.get(), 0);
    }

    #[test]
    fn retry_remove_dir_returns_false_after_bounded_busy_exhaustion() {
        let attempts = Cell::new(0_usize);
        let sleeps = Cell::new(0_usize);
        let removed = retry_remove_dir_with(
            || {
                attempts.set(attempts.get() + 1);
                Err(io::Error::other("still busy"))
            },
            |err| err.kind() == io::ErrorKind::Other,
            3,
            || sleeps.set(sleeps.get() + 1),
        );
        assert!(!removed);
        assert_eq!(attempts.get(), 3);
        assert_eq!(sleeps.get(), 2);
    }

    #[test]
    fn kill_and_remove_cgroup_dir_writes_existing_cgroup_kill_without_creating_missing_one() {
        let tmp = tempfile::tempdir().unwrap();

        let empty_cg = tmp.path().join("sbx-empty");
        std::fs::create_dir(&empty_cg).unwrap();
        assert!(kill_and_remove_cgroup_dir(&empty_cg));
        assert!(!empty_cg.exists());

        let missing_kill_cg = tmp.path().join("sbx-no-kill");
        std::fs::create_dir(&missing_kill_cg).unwrap();
        std::fs::write(missing_kill_cg.join("cgroup.procs"), "").unwrap();
        assert!(!kill_and_remove_cgroup_dir(&missing_kill_cg));
        assert!(!missing_kill_cg.join("cgroup.kill").exists());

        let with_kill_cg = tmp.path().join("sbx-with-kill");
        std::fs::create_dir(&with_kill_cg).unwrap();
        std::fs::write(with_kill_cg.join("cgroup.kill"), "0\n").unwrap();
        assert!(!kill_and_remove_cgroup_dir(&with_kill_cg));
        assert_eq!(
            std::fs::read_to_string(with_kill_cg.join("cgroup.kill")).unwrap(),
            "1"
        );
    }

    #[test]
    fn cgroup_resource_probe_reads_jailer_cgroup_parent_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let rt_dir = tmp.path().join("rt");
        let jailer_parent = tmp.path().join("jailer-cgroups");
        let sbx_id = SandboxId::new();
        let jailer_id = crate::firecracker::isolation::sanitize_jailer_id(&sbx_id).unwrap();

        let scratch_dir = rt_dir.join("sandboxes").join(sbx_id.as_str());
        std::fs::create_dir_all(&scratch_dir).unwrap();
        std::fs::write(scratch_dir.join("scratch.ext4"), vec![0_u8; 2048]).unwrap();

        let cg_leaf = jailer_parent.join(&jailer_id);
        std::fs::create_dir_all(&cg_leaf).unwrap();
        std::fs::write(cg_leaf.join("memory.current"), "4096\n").unwrap();
        std::fs::write(cg_leaf.join("memory.peak"), "8192\n").unwrap();
        std::fs::write(cg_leaf.join("memory.events"), "oom_kill 0\n").unwrap();
        std::fs::write(cg_leaf.join("cpu.stat"), "usage_usec 12345\n").unwrap();

        let probe =
            CgroupResourceProbe::new(&rt_dir, None).with_jailer_cgroup_parent(Some(jailer_parent));
        let snap = probe
            .sandbox_snapshot(&sbx_id, None)
            .expect("jailer cgroup fallback should return snapshot");
        assert_eq!(snap.memory_current_bytes, 4096);
        assert_eq!(snap.memory_peak_bytes, 8192);
        assert_eq!(snap.cpu_time_ms, 12);
        assert!(!snap.oom_killed);
        assert_eq!(snap.scratch_bytes, 2048);
    }
}
