//! VMM `spawn_breaker` circuit breaker isolating host boot outages from the durable queue.

use std::time::{Duration, Instant};

/// Current operational state of the VMM [`SpawnBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BreakerState {
    /// Normal operation: Sandbox spawns are permitted.
    Closed,
    /// Tripped after consecutive VMM boot faults: new Sandbox spawns are paused during cooldown.
    Open,
    /// Cooldown elapsed: a single probe spawn is allowed to verify host recovery.
    HalfOpen,
}

/// Circuit breaker tripped exclusively by consecutive VMM spawn/boot faults (ADR-0005).
///
/// Pre-reservation `image_prep` / `workspace_prep` failures and `cgroup` OOM kills never feed
/// into this breaker.
#[derive(Debug, Clone)]
pub struct SpawnBreaker {
    threshold: u32,
    cooldown: Duration,
    consecutive_failures: u32,
    state: BreakerState,
    opened_at: Option<Instant>,
    half_open_probe_in_flight: bool,
}

impl SpawnBreaker {
    /// Creates a closed [`SpawnBreaker`] tripping after `threshold` consecutive VMM boot faults.
    #[must_use]
    pub fn new(threshold: u32, cooldown: Duration) -> Self {
        Self {
            threshold: threshold.max(1),
            cooldown,
            consecutive_failures: 0,
            state: BreakerState::Closed,
            opened_at: None,
            half_open_probe_in_flight: false,
        }
    }

    /// Returns the current [`BreakerState`].
    #[must_use]
    pub const fn state(&self) -> BreakerState {
        self.state
    }

    /// Returns the count of consecutive VMM boot faults currently accumulated.
    #[must_use]
    pub const fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Returns `true` when the breaker is currently [`BreakerState::Open`] and still within cooldown.
    #[must_use]
    pub fn is_open_at(&self, now: Instant) -> bool {
        self.state == BreakerState::Open
            && self
                .opened_at
                .is_none_or(|opened| now.saturating_duration_since(opened) < self.cooldown)
    }

    /// Returns `true` when the breaker currently allows a Sandbox spawn attempt at `now`.
    pub fn allow_spawn(&mut self, now: Instant) -> bool {
        match self.state {
            BreakerState::Closed => true,
            BreakerState::Open => {
                if self
                    .opened_at
                    .is_some_and(|opened| now.saturating_duration_since(opened) >= self.cooldown)
                {
                    self.state = BreakerState::HalfOpen;
                    self.half_open_probe_in_flight = true;
                    true
                } else {
                    false
                }
            }
            BreakerState::HalfOpen => {
                if self.half_open_probe_in_flight {
                    false
                } else {
                    self.half_open_probe_in_flight = true;
                    true
                }
            }
        }
    }

    /// Records a successful VMM boot (`Ready` + `Prepared` + `Staged`), closing the breaker.
    pub fn record_vmm_boot_success(&mut self) {
        self.consecutive_failures = 0;
        self.state = BreakerState::Closed;
        self.opened_at = None;
        self.half_open_probe_in_flight = false;
    }

    /// Frees the half-open probe slot when the probe attempt ended without a boot verdict.
    ///
    /// A cancelled or pre-boot-aborted probe neither proves nor disproves VMM health, so the
    /// breaker stays half-open and admits the next probe instead of waiting forever.
    pub fn record_probe_inconclusive(&mut self) {
        self.half_open_probe_in_flight = false;
    }

    /// Records a VMM spawn or `boot_timeout` failure.
    ///
    /// Returns `true` when this failure caused the breaker to transition into [`BreakerState::Open`],
    /// signaling the caller to emit a `spawn_breaker_open` Runtime alert.
    pub fn record_vmm_boot_failure(&mut self, now: Instant) -> bool {
        self.half_open_probe_in_flight = false;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);

        let should_open = self.state == BreakerState::HalfOpen
            || (self.state == BreakerState::Closed && self.consecutive_failures >= self.threshold);

        if should_open {
            self.state = BreakerState::Open;
            self.opened_at = Some(now);
            return true;
        }
        false
    }
}
