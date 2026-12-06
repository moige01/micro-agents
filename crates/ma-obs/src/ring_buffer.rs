//! Bounded `~10 MiB` in-memory live telemetry ring buffer sampled from [`ResourceProbe`] and
//! Credential Proxy counters with zero disk I/O (Tier 1 of ADR-0008).

use std::collections::VecDeque;
use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use ma_core::ids::{InvocationId, SandboxId};
use ma_core::traits::{HostResourceSnapshot, ResourceProbe};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

/// Default memory budget (`10 MiB`) for the Tier 1 in-memory live telemetry ring buffer.
pub const DEFAULT_RING_BUFFER_MAX_BYTES: usize = 10 * 1024 * 1024;

/// Point-in-time Credential Proxy egress counters aggregated per Sandbox or host-wide.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyCountersSnapshot {
    /// Currently open outbound proxy connections.
    pub active_connections: u64,
    /// Cumulative allowed outbound requests.
    pub requests_allowed: u64,
    /// Cumulative policy-denied outbound requests.
    pub requests_denied: u64,
    /// Cumulative outbound bytes sent.
    pub bytes_sent: u64,
    /// Cumulative inbound bytes received.
    pub bytes_received: u64,
}

/// Active Sandbox metadata passed into [`LiveRingBuffer::sample_from_probe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSandboxMeta {
    /// Ephemeral Sandbox identifier.
    pub sandbox_id: SandboxId,
    /// Owning Invocation identifier.
    pub invocation_id: InvocationId,
    /// Micro Agent name running inside this Sandbox.
    pub agent_name: String,
    /// Owning Flow name.
    pub flow_name: String,
    /// Optional OS PID of the child VMM process.
    pub pid: Option<u32>,
    /// Live Credential Proxy counters scoped to this Sandbox.
    pub proxy: ProxyCountersSnapshot,
}

/// Point-in-time live telemetry sample for a single active Sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxLiveSample {
    /// Ephemeral Sandbox identifier.
    pub sandbox_id: SandboxId,
    /// Owning Invocation identifier.
    pub invocation_id: InvocationId,
    /// Micro Agent name.
    pub agent_name: String,
    /// Owning Flow name.
    pub flow_name: String,
    /// Current RSS / cgroup memory usage in bytes.
    pub memory_current_bytes: u64,
    /// Peak RSS / cgroup memory usage in bytes.
    pub memory_peak_bytes: u64,
    /// Cumulative CPU time in milliseconds.
    pub cpu_time_ms: u64,
    /// Whether cgroup OOM kill has triggered.
    pub oom_killed: bool,
    /// Scratch disk bytes consumed.
    pub scratch_bytes: u64,
    /// Credential Proxy counters for this Sandbox.
    pub proxy: ProxyCountersSnapshot,
}

impl SandboxLiveSample {
    fn estimated_bytes(&self) -> usize {
        size_of::<Self>()
            + self.sandbox_id.as_str().len()
            + self.invocation_id.as_str().len()
            + self.agent_name.len()
            + self.flow_name.len()
    }
}

/// Serializable host resource snapshot mirrored from [`HostResourceSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLiveMetrics {
    /// Total host RAM in bytes.
    pub total_memory_bytes: u64,
    /// Available host RAM in bytes.
    pub available_memory_bytes: u64,
    /// Logical host CPU core count.
    pub cpu_cores: u32,
    /// Available disk bytes on `<runtime_dir>`.
    pub disk_free_bytes: u64,
    /// Whether the host pressure brake is currently active.
    pub pressure_brake_active: bool,
}

impl From<HostResourceSnapshot> for HostLiveMetrics {
    fn from(snap: HostResourceSnapshot) -> Self {
        Self {
            total_memory_bytes: snap.total_memory_bytes,
            available_memory_bytes: snap.available_memory_bytes,
            cpu_cores: snap.cpu_cores,
            disk_free_bytes: snap.disk_free_bytes,
            pressure_brake_active: snap.pressure_brake_active,
        }
    }
}

/// Single `1s`–`2s` live telemetry tick stored inside [`LiveRingBuffer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSample {
    /// UTC timestamp when the sample was recorded.
    pub timestamp: DateTime<Utc>,
    /// Host resource snapshot.
    pub host: HostLiveMetrics,
    /// Per-Sandbox resource and proxy snapshots for active Sandboxes.
    pub sandboxes: Vec<SandboxLiveSample>,
    /// Host-wide Credential Proxy counter totals.
    pub proxy_totals: ProxyCountersSnapshot,
}

impl LiveSample {
    fn estimated_bytes(&self) -> usize {
        let sandbox_bytes: usize = self
            .sandboxes
            .iter()
            .map(SandboxLiveSample::estimated_bytes)
            .sum();
        size_of::<Self>() + sandbox_bytes
    }
}

/// Current fleet snapshot returned by `ObservabilityService::live_snapshot()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSnapshot {
    /// Timestamp of the latest sample.
    pub sampled_at: DateTime<Utc>,
    /// Latest host resource metrics.
    pub host: HostLiveMetrics,
    /// Active per-Sandbox telemetry samples.
    pub active_sandboxes: Vec<SandboxLiveSample>,
    /// Host-wide Credential Proxy counters.
    pub proxy_totals: ProxyCountersSnapshot,
    /// Number of historical samples currently retained in the in-memory ring buffer.
    pub history_samples: usize,
    /// Approximate memory footprint of the ring buffer in bytes.
    pub ring_buffer_bytes: usize,
}

struct RingInner {
    max_bytes: usize,
    current_bytes: usize,
    evicted_samples: u64,
    samples: VecDeque<(usize, LiveSample)>,
}

/// Bounded in-memory live telemetry ring buffer (zero disk writes).
#[derive(Clone)]
pub struct LiveRingBuffer {
    inner: Arc<RwLock<RingInner>>,
}

impl Debug for LiveRingBuffer {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let guard = self.inner.read();
        f.debug_struct("LiveRingBuffer")
            .field("max_bytes", &guard.max_bytes)
            .field("current_bytes", &guard.current_bytes)
            .field("samples", &guard.samples.len())
            .field("evicted_samples", &guard.evicted_samples)
            .finish()
    }
}

impl Default for LiveRingBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_RING_BUFFER_MAX_BYTES)
    }
}

impl LiveRingBuffer {
    /// Creates a new [`LiveRingBuffer`] bounded to at most `max_bytes` in memory.
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        Self {
            inner: Arc::new(RwLock::new(RingInner {
                max_bytes: max_bytes.max(size_of::<LiveSample>()),
                current_bytes: 0,
                evicted_samples: 0,
                samples: VecDeque::new(),
            })),
        }
    }

    /// Samples `probe` and proxy counters at `now` and appends the resulting [`LiveSample`].
    pub fn sample_from_probe(
        &self,
        probe: &dyn ResourceProbe,
        active_sandboxes: &[ActiveSandboxMeta],
        proxy_totals: ProxyCountersSnapshot,
        now: DateTime<Utc>,
    ) -> LiveSample {
        let host = HostLiveMetrics::from(probe.host_snapshot());
        let mut sandboxes = Vec::with_capacity(active_sandboxes.len());
        for meta in active_sandboxes {
            let res = probe.sandbox_snapshot(&meta.sandbox_id, meta.pid);
            let (mem_cur, mem_peak, cpu_ms, oom, scratch) = match res {
                Some(snap) => (
                    snap.memory_current_bytes,
                    snap.memory_peak_bytes,
                    snap.cpu_time_ms,
                    snap.oom_killed,
                    snap.scratch_bytes,
                ),
                None => (0, 0, 0, false, 0),
            };
            sandboxes.push(SandboxLiveSample {
                sandbox_id: meta.sandbox_id.clone(),
                invocation_id: meta.invocation_id.clone(),
                agent_name: meta.agent_name.clone(),
                flow_name: meta.flow_name.clone(),
                memory_current_bytes: mem_cur,
                memory_peak_bytes: mem_peak,
                cpu_time_ms: cpu_ms,
                oom_killed: oom,
                scratch_bytes: scratch,
                proxy: meta.proxy,
            });
        }

        let sample = LiveSample {
            timestamp: now,
            host,
            sandboxes,
            proxy_totals,
        };
        self.push(sample.clone());
        sample
    }

    /// Pushes an already-constructed [`LiveSample`], evicting oldest entries to honor `max_bytes`.
    pub fn push(&self, sample: LiveSample) {
        let bytes = sample.estimated_bytes();
        let mut guard = self.inner.write();
        while !guard.samples.is_empty()
            && guard.current_bytes.saturating_add(bytes) > guard.max_bytes
        {
            if let Some((evicted_bytes, _)) = guard.samples.pop_front() {
                guard.current_bytes = guard.current_bytes.saturating_sub(evicted_bytes);
                guard.evicted_samples = guard.evicted_samples.saturating_add(1);
            }
        }
        guard.current_bytes = guard.current_bytes.saturating_add(bytes);
        guard.samples.push_back((bytes, sample));
    }

    /// Returns the latest [`LiveSnapshot`], or `None` if no sample has been recorded yet.
    #[must_use]
    pub fn snapshot(&self) -> Option<LiveSnapshot> {
        let guard = self.inner.read();
        let (_, latest) = guard.samples.back()?;
        Some(LiveSnapshot {
            sampled_at: latest.timestamp,
            host: latest.host.clone(),
            active_sandboxes: latest.sandboxes.clone(),
            proxy_totals: latest.proxy_totals,
            history_samples: guard.samples.len(),
            ring_buffer_bytes: guard.current_bytes,
        })
    }

    /// Returns up to `limit` most recent [`LiveSample`] entries in chronological order.
    #[must_use]
    pub fn recent(&self, limit: usize) -> Vec<LiveSample> {
        let guard = self.inner.read();
        let skip = guard.samples.len().saturating_sub(limit);
        guard
            .samples
            .iter()
            .skip(skip)
            .map(|(_, sample)| sample.clone())
            .collect()
    }

    /// Returns the number of samples currently retained.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.read().samples.len()
    }

    /// Returns `true` when no samples are currently retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.read().samples.is_empty()
    }

    /// Returns the approximate memory footprint currently occupied in bytes.
    #[must_use]
    pub fn estimated_bytes(&self) -> usize {
        self.inner.read().current_bytes
    }

    /// Returns the cumulative count of samples evicted due to the byte budget cap.
    #[must_use]
    pub fn evicted_samples(&self) -> u64 {
        self.inner.read().evicted_samples
    }
}
