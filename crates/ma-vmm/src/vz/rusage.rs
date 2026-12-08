//! macOS `proc_pid_rusage(..., RUSAGE_INFO_V6, ...)` telemetry conversion and [`MacosResourceProbe`].

use std::fmt::{self, Debug, Formatter};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ma_core::ids::SandboxId;
use ma_core::traits::{HostResourceSnapshot, ResourceProbe, SandboxResourceSnapshot};

use crate::probe::SystemResourceProbe;

/// Pure platform-agnostic sample extracted from macOS `struct rusage_info_v6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RusageV6Sample {
    /// Physical memory footprint (`ri_phys_footprint`), matching macOS Activity Monitor / Jetsam.
    pub phys_footprint_bytes: u64,
    /// Resident set size (`ri_resident_size`), used as fallback if `phys_footprint_bytes == 0`.
    pub resident_size_bytes: u64,
    /// Peak lifetime physical memory footprint (`ri_lifetime_max_phys_footprint`).
    pub lifetime_max_phys_footprint_bytes: u64,
    /// Cumulative user CPU time in nanoseconds.
    pub user_time_ns: u64,
    /// Cumulative system/kernel CPU time in nanoseconds.
    pub system_time_ns: u64,
    /// Wired memory size in bytes (`ri_wired_size`).
    pub wired_size_bytes: u64,
    /// Cumulative disk bytes read (`ri_diskio_bytesread`).
    pub diskio_bytesread: u64,
    /// Cumulative disk bytes written (`ri_diskio_byteswritten`).
    pub diskio_byteswritten: u64,
}

impl RusageV6Sample {
    /// Converts a macOS `RUSAGE_INFO_V6` sample and measured scratch-disk usage into a
    /// [`SandboxResourceSnapshot`].
    #[must_use]
    pub fn to_sandbox_snapshot(&self, scratch_bytes: u64) -> SandboxResourceSnapshot {
        let memory_current_bytes = if self.phys_footprint_bytes > 0 {
            self.phys_footprint_bytes
        } else {
            self.resident_size_bytes
        };
        let memory_peak_bytes = self
            .lifetime_max_phys_footprint_bytes
            .max(memory_current_bytes);
        let cpu_time_ms = self.user_time_ns.saturating_add(self.system_time_ns) / 1_000_000;

        SandboxResourceSnapshot {
            memory_current_bytes,
            memory_peak_bytes,
            cpu_time_ms,
            oom_killed: false,
            scratch_bytes,
        }
    }
}

/// Converts Mach absolute time ticks to nanoseconds using `(numer, denom)` from `mach_timebase_info`
/// without `u64` overflow.
#[must_use]
pub fn mach_abs_to_ns(ticks: u64, numer: u32, denom: u32) -> u64 {
    let safe_denom = u128::from(denom.max(1));
    let scaled = u128::from(ticks).saturating_mul(u128::from(numer)) / safe_denom;
    u64::try_from(scaled).unwrap_or(u64::MAX)
}

/// Measures the host disk footprint of `<runtime_dir>/sandboxes/<sandbox_id>/scratch.ext4`.
#[must_use]
pub fn measure_scratch_disk_bytes(scratch_path: &Path) -> u64 {
    let Ok(meta) = fs::metadata(scratch_path) else {
        return 0;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let allocated = meta.blocks().saturating_mul(512);
        let logical = meta.len();
        if allocated > 0 && allocated < logical {
            return allocated;
        }
        logical
    }
    #[cfg(not(unix))]
    {
        meta.len()
    }
}

/// Queries live macOS `proc_pid_rusage(pid, RUSAGE_INFO_V6, ...)` for `pid`.
///
/// Returns `None` on non-macOS hosts or if the process has exited / is inaccessible.
#[must_use]
pub fn sample_pid_rusage_v6(pid: u32) -> Option<RusageV6Sample> {
    #[cfg(target_os = "macos")]
    {
        macos_rusage::query_pid_rusage_v6(pid)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
        None
    }
}

type RusageSamplerFn = dyn Fn(u32) -> Option<RusageV6Sample> + Send + Sync;

/// macOS [`ResourceProbe`] enriching [`SystemResourceProbe`] with `proc_pid_rusage(RUSAGE_INFO_V6)`
/// per-Sandbox memory/CPU telemetry and `scratch.ext4` disk usage.
#[derive(Clone)]
pub struct MacosResourceProbe {
    system: SystemResourceProbe,
    runtime_dir: PathBuf,
    sampler: Option<Arc<RusageSamplerFn>>,
}

impl Debug for MacosResourceProbe {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacosResourceProbe")
            .field("system", &self.system)
            .field("runtime_dir", &self.runtime_dir)
            .field("custom_sampler", &self.sampler.is_some())
            .finish()
    }
}

impl MacosResourceProbe {
    /// Creates a [`MacosResourceProbe`] monitoring `runtime_dir` with the native macOS
    /// `proc_pid_rusage` sampler.
    #[must_use]
    pub fn new(runtime_dir: impl AsRef<Path>) -> Self {
        let runtime_dir = runtime_dir.as_ref().to_path_buf();
        let system = SystemResourceProbe::new(&runtime_dir);
        Self {
            system,
            runtime_dir,
            sampler: None,
        }
    }

    /// Creates a [`MacosResourceProbe`] with a deterministic custom `rusage_info_v6` sampler
    /// (useful for cross-platform unit and integration tests).
    #[must_use]
    pub fn with_sampler<F>(runtime_dir: impl AsRef<Path>, sampler: F) -> Self
    where
        F: Fn(u32) -> Option<RusageV6Sample> + Send + Sync + 'static,
    {
        let runtime_dir = runtime_dir.as_ref().to_path_buf();
        let system = SystemResourceProbe::new(&runtime_dir);
        Self {
            system,
            runtime_dir,
            sampler: Some(Arc::new(sampler)),
        }
    }
}

impl ResourceProbe for MacosResourceProbe {
    fn host_snapshot(&self) -> HostResourceSnapshot {
        self.system.host_snapshot()
    }

    fn sandbox_snapshot(
        &self,
        id: &SandboxId,
        pid: Option<u32>,
    ) -> Option<SandboxResourceSnapshot> {
        let scratch_path = self
            .runtime_dir
            .join("sandboxes")
            .join(id.as_str())
            .join("scratch.ext4");
        let scratch_bytes = measure_scratch_disk_bytes(&scratch_path);

        if let Some(raw_pid) = pid {
            let sampled = match &self.sampler {
                Some(custom) => custom(raw_pid),
                None => sample_pid_rusage_v6(raw_pid),
            };
            if let Some(sample) = sampled {
                return Some(sample.to_sandbox_snapshot(scratch_bytes));
            }
        }

        self.system.sandbox_snapshot(id, pid).map(|mut snap| {
            snap.scratch_bytes = scratch_bytes;
            snap
        })
    }
}

#[cfg(target_os = "macos")]
mod macos_rusage {
    use std::mem;
    use std::sync::OnceLock;

    use super::{RusageV6Sample, mach_abs_to_ns};

    /// macOS `RUSAGE_INFO_V6` flavor selector from `<sys/resource.h>`.
    const RUSAGE_INFO_V6: libc::c_int = 6;

    #[repr(C)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }

    /// Exact ABI layout of macOS `struct rusage_info_v6` from `<sys/resource.h>`.
    #[repr(C)]
    #[expect(
        clippy::struct_field_names,
        reason = "matches Apple <sys/resource.h> struct rusage_info_v6 field names"
    )]
    struct RusageInfoV6 {
        ri_uuid: [u8; 16],
        ri_user_time: u64,
        ri_system_time: u64,
        ri_pkg_idle_wkups: u64,
        ri_interrupt_wkups: u64,
        ri_pageins: u64,
        ri_wired_size: u64,
        ri_resident_size: u64,
        ri_phys_footprint: u64,
        ri_proc_start_abstime: u64,
        ri_proc_exit_abstime: u64,
        ri_child_user_time: u64,
        ri_child_system_time: u64,
        ri_child_pkg_idle_wkups: u64,
        ri_child_interrupt_wkups: u64,
        ri_child_pageins: u64,
        ri_child_elapsed_abstime: u64,
        ri_diskio_bytesread: u64,
        ri_diskio_byteswritten: u64,
        ri_cpu_time_qos_default: u64,
        ri_cpu_time_qos_maintenance: u64,
        ri_cpu_time_qos_background: u64,
        ri_cpu_time_qos_utility: u64,
        ri_cpu_time_qos_legacy: u64,
        ri_cpu_time_qos_user_initiated: u64,
        ri_cpu_time_qos_user_interactive: u64,
        ri_billed_system_time: u64,
        ri_serviced_system_time: u64,
        ri_logical_writes: u64,
        ri_lifetime_max_phys_footprint: u64,
        ri_instructions: u64,
        ri_cycles: u64,
        ri_billed_energy: u64,
        ri_serviced_energy: u64,
        ri_interval_max_phys_footprint: u64,
        ri_runnable_time: u64,
        ri_flags: u64,
        ri_user_ptime: u64,
        ri_system_ptime: u64,
        ri_pinstructions: u64,
        ri_pcycles: u64,
        ri_energy_nj: u64,
        ri_penergy_nj: u64,
        ri_secure_time_in_system: u64,
        ri_secure_ptime_in_system: u64,
        ri_neural_footprint: u64,
        ri_lifetime_max_neural_footprint: u64,
        ri_interval_max_neural_footprint: u64,
        ri_reserved: [u64; 9],
    }

    /// Size of `struct rusage_info_v6` in Apple's `<sys/resource.h>`: a 16-byte UUID followed by
    /// 47 `u64` counters and `ri_reserved[9]`. `proc_pid_rusage` writes this many bytes into the
    /// buffer, so a smaller Rust struct would let the kernel overrun the stack.
    const RUSAGE_INFO_V6_SIZE: usize = 464;

    const _: () = assert!(
        mem::size_of::<RusageInfoV6>() == RUSAGE_INFO_V6_SIZE,
        "RusageInfoV6 must match the size of Apple's struct rusage_info_v6"
    );

    unsafe extern "C" {
        fn proc_pid_rusage(
            pid: libc::c_int,
            flavor: libc::c_int,
            buffer: *mut libc::c_void,
        ) -> libc::c_int;
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> libc::c_int;
    }

    fn timebase() -> (u32, u32) {
        static TIMEBASE: OnceLock<(u32, u32)> = OnceLock::new();
        *TIMEBASE.get_or_init(|| {
            let mut info = MachTimebaseInfo { numer: 1, denom: 1 };
            // SAFETY: `mach_timebase_info` populates a stack-allocated POD struct.
            let rc = unsafe { mach_timebase_info(&raw mut info) };
            if rc == 0 && info.denom > 0 {
                (info.numer, info.denom)
            } else {
                (1, 1)
            }
        })
    }

    pub(super) fn query_pid_rusage_v6(pid: u32) -> Option<RusageV6Sample> {
        let raw_pid = libc::c_int::try_from(pid).ok()?;
        let mut info: RusageInfoV6 =
            // SAFETY: `RusageInfoV6` is a plain C POD struct; zero-initialization is valid.
            unsafe { mem::zeroed() };

        // SAFETY: Passing a validly sized `RusageInfoV6` buffer matching `RUSAGE_INFO_V6`.
        let rc = unsafe {
            proc_pid_rusage(
                raw_pid,
                RUSAGE_INFO_V6,
                std::ptr::addr_of_mut!(info).cast::<libc::c_void>(),
            )
        };
        if rc != 0 {
            return None;
        }

        let (numer, denom) = timebase();
        Some(RusageV6Sample {
            phys_footprint_bytes: info.ri_phys_footprint,
            resident_size_bytes: info.ri_resident_size,
            lifetime_max_phys_footprint_bytes: info.ri_lifetime_max_phys_footprint,
            user_time_ns: mach_abs_to_ns(info.ri_user_time, numer, denom),
            system_time_ns: mach_abs_to_ns(info.ri_system_time, numer, denom),
            wired_size_bytes: info.ri_wired_size,
            diskio_bytesread: info.ri_diskio_bytesread,
            diskio_byteswritten: info.ri_diskio_byteswritten,
        })
    }
}
