//! Resource budget admission, reserved consultation headroom, round-robin fairness, and aged backfilling.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use ma_core::config::SchedulerConfig;
use ma_core::ids::InvocationId;
use ma_core::traits::HostResourceSnapshot;
use serde::{Deserialize, Serialize};

/// Bytes per mebibyte (MiB).
const BYTES_PER_MIB: u64 = 1024 * 1024;

/// Admission priority tier for queued Invocations (`Consult` > `Normal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorityTier {
    /// Standard Flow step Invocation.
    Normal = 0,
    /// Inter-agent Consultation Invocation with access to reserved consultation headroom.
    Consult = 1,
}

impl PriorityTier {
    /// Returns the canonical database/log string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Consult => "consult",
        }
    }

    /// Parses a [`PriorityTier`] from its string form.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "normal" => Some(Self::Normal),
            "consult" => Some(Self::Consult),
            _ => None,
        }
    }
}

/// Requested Sandbox compute and scratch-disk footprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceRequest {
    /// Virtual CPU allocation.
    pub vcpus: u32,
    /// Guest RAM allocation in MiB (strict 1:1 budget).
    pub memory_mib: u64,
    /// Ephemeral scratch ext4 disk size in MiB (strict 1:1 budget).
    pub scratch_disk_mib: u64,
}

/// Computed host capacity and consultation headroom floor derived from a [`HostResourceSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostBudget {
    /// Total host RAM in MiB.
    pub total_memory_mib: u64,
    /// Effective host vCPUs after oversubscription multiplier.
    pub total_vcpus: u32,
    /// Available scratch disk budget in MiB.
    pub total_disk_mib: u64,
    /// Host-wide maximum concurrent sandboxes.
    pub max_sandboxes: u32,
    /// Reserved consultation RAM floor in MiB.
    pub consult_reserved_memory_mib: u64,
    /// Reserved consultation vCPU floor.
    pub consult_reserved_vcpus: u32,
    /// Reserved consultation scratch disk floor in MiB.
    pub consult_reserved_disk_mib: u64,
    /// Reserved consultation concurrency slots.
    pub consult_reserved_slots: u32,
}

/// Tracks live leased host RAM, vCPUs, scratch disk, and per-Flow concurrency caps.
#[derive(Debug, Clone)]
pub struct BudgetTracker {
    vcpu_oversubscription: f64,
    reserved_consult_ratio: f64,
    reserved_consult_min_memory_mib: u64,
    reserved_consult_min_vcpus: u32,
    max_sandboxes: u32,
    max_sandboxes_per_flow: Option<u32>,
    used_memory_mib: u64,
    used_vcpus: u32,
    used_disk_mib: u64,
    active_sandboxes: u32,
    active_by_flow: BTreeMap<String, u32>,
}

impl BudgetTracker {
    /// Creates a [`BudgetTracker`] initialized from [`SchedulerConfig`].
    #[must_use]
    pub fn new(config: &SchedulerConfig) -> Self {
        Self::with_per_flow_cap(config, None)
    }

    /// Creates a [`BudgetTracker`] with an optional hierarchical per-Flow concurrency cap.
    #[must_use]
    pub fn with_per_flow_cap(
        config: &SchedulerConfig,
        max_sandboxes_per_flow: Option<u32>,
    ) -> Self {
        Self {
            vcpu_oversubscription: config.vcpu_oversubscription.max(0.1),
            reserved_consult_ratio: config.reserved_consult_ratio.clamp(0.0, 1.0),
            reserved_consult_min_memory_mib: config.reserved_consult_min_memory_mib,
            reserved_consult_min_vcpus: config.reserved_consult_min_vcpus,
            max_sandboxes: config.max_sandboxes,
            max_sandboxes_per_flow,
            used_memory_mib: 0,
            used_vcpus: 0,
            used_disk_mib: 0,
            active_sandboxes: 0,
            active_by_flow: BTreeMap::new(),
        }
    }

    /// Computes total host budgets and the reserved consultation headroom floor for `host`.
    #[must_use]
    pub fn compute_host_budget(&self, host: &HostResourceSnapshot) -> HostBudget {
        let total_memory_mib = host.total_memory_bytes / BYTES_PER_MIB;
        let total_disk_mib = host.disk_free_bytes / BYTES_PER_MIB;

        let raw_vcpus = (f64::from(host.cpu_cores) * self.vcpu_oversubscription).floor();
        let total_vcpus = float_to_u32_clamped(raw_vcpus).max(u32::from(host.cpu_cores > 0));

        let ratio_mem = float_to_u64_clamped(
            (u64_to_f64_approx(total_memory_mib) * self.reserved_consult_ratio).ceil(),
        );
        let consult_reserved_memory_mib = ratio_mem
            .max(self.reserved_consult_min_memory_mib)
            .min(total_memory_mib);

        let ratio_vcpus =
            float_to_u32_clamped((f64::from(total_vcpus) * self.reserved_consult_ratio).ceil());
        let consult_reserved_vcpus = ratio_vcpus
            .max(self.reserved_consult_min_vcpus)
            .min(total_vcpus);

        let consult_reserved_disk_mib = float_to_u64_clamped(
            (u64_to_f64_approx(total_disk_mib) * self.reserved_consult_ratio).ceil(),
        )
        .min(total_disk_mib);

        let consult_reserved_slots = if self.reserved_consult_ratio > 0.0
            || self.reserved_consult_min_memory_mib > 0
            || self.reserved_consult_min_vcpus > 0
        {
            let ratio_slots = float_to_u32_clamped(
                (f64::from(self.max_sandboxes) * self.reserved_consult_ratio).ceil(),
            );
            if self.max_sandboxes > 1 {
                ratio_slots.max(1).min(self.max_sandboxes)
            } else {
                0
            }
        } else {
            0
        };

        HostBudget {
            total_memory_mib,
            total_vcpus,
            total_disk_mib,
            max_sandboxes: self.max_sandboxes,
            consult_reserved_memory_mib,
            consult_reserved_vcpus,
            consult_reserved_disk_mib,
            consult_reserved_slots,
        }
    }

    /// Returns `true` when `flow_name` already runs its `max_sandboxes_per_flow` Normal-tier Sandboxes.
    fn flow_at_cap(&self, flow_name: &str, priority: PriorityTier) -> bool {
        priority == PriorityTier::Normal
            && self
                .max_sandboxes_per_flow
                .is_some_and(|cap| self.active_by_flow.get(flow_name).copied().unwrap_or(0) >= cap)
    }

    /// Returns `true` when `req` can be admitted under strict budgets and consultation headroom.
    #[must_use]
    pub fn can_admit(
        &self,
        host: &HostResourceSnapshot,
        flow_name: &str,
        priority: PriorityTier,
        req: ResourceRequest,
    ) -> bool {
        if host.pressure_brake_active {
            return false;
        }
        let budget = self.compute_host_budget(host);

        if self.flow_at_cap(flow_name, priority) {
            return false;
        }

        let (mem_limit, vcpu_limit, disk_limit, slot_limit) = match priority {
            PriorityTier::Normal => (
                budget
                    .total_memory_mib
                    .saturating_sub(budget.consult_reserved_memory_mib),
                budget
                    .total_vcpus
                    .saturating_sub(budget.consult_reserved_vcpus),
                budget
                    .total_disk_mib
                    .saturating_sub(budget.consult_reserved_disk_mib),
                budget
                    .max_sandboxes
                    .saturating_sub(budget.consult_reserved_slots),
            ),
            PriorityTier::Consult => (
                budget.total_memory_mib,
                budget.total_vcpus,
                budget.total_disk_mib,
                budget.max_sandboxes,
            ),
        };

        self.active_sandboxes.saturating_add(1) <= slot_limit
            && self.used_memory_mib.saturating_add(req.memory_mib) <= mem_limit
            && self.used_vcpus.saturating_add(req.vcpus) <= vcpu_limit
            && self.used_disk_mib.saturating_add(req.scratch_disk_mib) <= disk_limit
    }

    /// Reserves resource budgets for an admitted Sandbox.
    pub fn reserve(&mut self, flow_name: &str, req: ResourceRequest) {
        self.used_memory_mib = self.used_memory_mib.saturating_add(req.memory_mib);
        self.used_vcpus = self.used_vcpus.saturating_add(req.vcpus);
        self.used_disk_mib = self.used_disk_mib.saturating_add(req.scratch_disk_mib);
        self.active_sandboxes = self.active_sandboxes.saturating_add(1);
        *self.active_by_flow.entry(flow_name.to_owned()).or_insert(0) += 1;
    }

    /// Releases resource budgets strictly after a Sandbox is reaped and its scratch directory unlinked.
    pub fn release(&mut self, flow_name: &str, req: ResourceRequest) {
        self.used_memory_mib = self.used_memory_mib.saturating_sub(req.memory_mib);
        self.used_vcpus = self.used_vcpus.saturating_sub(req.vcpus);
        self.used_disk_mib = self.used_disk_mib.saturating_sub(req.scratch_disk_mib);
        self.active_sandboxes = self.active_sandboxes.saturating_sub(1);
        if let Some(count) = self.active_by_flow.get_mut(flow_name) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.active_by_flow.remove(flow_name);
            }
        }
    }

    /// Returns currently leased RAM in MiB.
    #[must_use]
    pub const fn used_memory_mib(&self) -> u64 {
        self.used_memory_mib
    }

    /// Returns currently leased vCPUs.
    #[must_use]
    pub const fn used_vcpus(&self) -> u32 {
        self.used_vcpus
    }

    /// Returns currently leased scratch disk in MiB.
    #[must_use]
    pub const fn used_disk_mib(&self) -> u64 {
        self.used_disk_mib
    }

    /// Returns count of currently active leased Sandboxes.
    #[must_use]
    pub const fn active_sandboxes(&self) -> u32 {
        self.active_sandboxes
    }
}

/// Queued Invocation candidate considered by the scheduler admission selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedCandidate {
    /// Queued Invocation identifier.
    pub invocation_id: InvocationId,
    /// Owning Flow name used for per-Flow round-robin fairness.
    pub flow_name: String,
    /// Admission priority tier (`Consult` > `Normal`).
    pub priority: PriorityTier,
    /// Requested compute and disk resources.
    pub resources: ResourceRequest,
    /// Monotonic timestamp when the Invocation entered the queue.
    pub enqueued_at: Instant,
}

/// Selects the next admissible Invocation respecting priority tiers, per-Flow round-robin fairness,
/// and `starvation_threshold` aged backfilling.
#[must_use]
pub fn select_next_admissible(
    tracker: &BudgetTracker,
    host: &HostResourceSnapshot,
    queued: &[QueuedCandidate],
    last_admitted_flow: Option<&str>,
    now: Instant,
    starvation_threshold: Duration,
) -> Option<InvocationId> {
    if host.pressure_brake_active || queued.is_empty() {
        return None;
    }

    // 1. Always admit Consultation Invocations first (never blocked by starved Normal jobs).
    if let Some(consult_id) = select_within_tier(
        tracker,
        host,
        queued,
        PriorityTier::Consult,
        last_admitted_flow,
        now,
        starvation_threshold,
    ) {
        return Some(consult_id);
    }

    // 2. Admit Normal Invocations with per-Flow round-robin fairness and aged backfilling.
    select_within_tier(
        tracker,
        host,
        queued,
        PriorityTier::Normal,
        last_admitted_flow,
        now,
        starvation_threshold,
    )
}

fn select_within_tier(
    tracker: &BudgetTracker,
    host: &HostResourceSnapshot,
    queued: &[QueuedCandidate],
    tier: PriorityTier,
    last_admitted_flow: Option<&str>,
    now: Instant,
    starvation_threshold: Duration,
) -> Option<InvocationId> {
    let tier_items: Vec<&QueuedCandidate> = queued.iter().filter(|c| c.priority == tier).collect();
    if tier_items.is_empty() {
        return None;
    }

    // Aged backfilling: if any item in this tier has waited >= starvation_threshold,
    // prioritize the oldest starved item and block smaller backfills until it fits.
    // A starved item whose own Flow is at its per-Flow cap waits on that Flow alone, so it must
    // not hold back other Flows.
    let oldest_starved = tier_items
        .iter()
        .copied()
        .filter(|c| now.saturating_duration_since(c.enqueued_at) >= starvation_threshold)
        .filter(|c| !tracker.flow_at_cap(&c.flow_name, c.priority))
        .min_by_key(|c| c.enqueued_at);

    if let Some(starved) = oldest_starved {
        return tracker
            .can_admit(
                host,
                &starved.flow_name,
                starved.priority,
                starved.resources,
            )
            .then(|| starved.invocation_id.clone());
    }

    // Per-Flow round-robin fairness: group FIFO candidates per flow and rotate past last_admitted_flow.
    let flows: Vec<&str> = tier_items
        .iter()
        .map(|c| c.flow_name.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let start_idx =
        last_admitted_flow.map_or(0, |last| flows.iter().position(|f| *f > last).unwrap_or(0));

    for offset in 0..flows.len() {
        let flow = flows[(start_idx + offset) % flows.len()];
        for candidate in tier_items.iter().copied().filter(|c| c.flow_name == flow) {
            if tracker.can_admit(
                host,
                &candidate.flow_name,
                candidate.priority,
                candidate.resources,
            ) {
                return Some(candidate.invocation_id.clone());
            }
        }
    }

    None
}

#[expect(
    clippy::cast_precision_loss,
    reason = "MiB resource quantities are well below 2^53 so f64 conversion is exact in practice"
)]
const fn u64_to_f64_approx(val: u64) -> f64 {
    val as f64
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "clamped to non-negative finite range before integer cast"
)]
fn float_to_u64_clamped(val: f64) -> u64 {
    if !val.is_finite() || val <= 0.0 {
        0
    } else if val >= u64_to_f64_approx(u64::MAX) {
        u64::MAX
    } else {
        val as u64
    }
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "clamped to non-negative u32 range before integer cast"
)]
fn float_to_u32_clamped(val: f64) -> u32 {
    if !val.is_finite() || val <= 0.0 {
        0
    } else if val >= f64::from(u32::MAX) {
        u32::MAX
    } else {
        val as u32
    }
}
