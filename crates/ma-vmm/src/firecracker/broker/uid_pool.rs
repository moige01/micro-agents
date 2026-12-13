//! Dedicated per-Sandbox numeric UID/GID pool for Firecracker `jailer` isolation.

use std::collections::{BTreeMap, BTreeSet};

use ma_core::ids::SandboxId;
use ma_core::traits::VmmError;

/// Allocates distinct `uid = gid` values from a configured inclusive range while preventing
/// reuse of UID `0` or the unprivileged Runtime `daemon_uid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UidPool {
    start: u32,
    end: u32,
    next_cursor: u32,
    in_use: BTreeSet<u32>,
    by_sandbox: BTreeMap<SandboxId, u32>,
}

impl UidPool {
    /// Creates a [`UidPool`] covering `start..=end` after verifying it excludes `0` and `daemon_uid`.
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] if `start == 0`, `start > end`, or `daemon_uid` falls inside `start..=end`.
    pub fn new(start: u32, end: u32, daemon_uid: u32) -> Result<Self, VmmError> {
        if start == 0 {
            return Err(VmmError::invalid_input(
                "jailer uid_range_start must be >= 1 (UID 0 is forbidden)",
            ));
        }
        if start > end {
            return Err(VmmError::invalid_input(format!(
                "jailer uid_range_start ({start}) must be <= uid_range_end ({end})"
            )));
        }
        if daemon_uid >= start && daemon_uid <= end {
            return Err(VmmError::invalid_input(format!(
                "daemon_user UID {daemon_uid} collides with jailer UID range {start}..={end}"
            )));
        }
        Ok(Self {
            start,
            end,
            next_cursor: start,
            in_use: BTreeSet::new(),
            by_sandbox: BTreeMap::new(),
        })
    }

    /// Allocates a distinct unused UID for `sandbox_id`.
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] if `sandbox_id` already holds a UID or the pool is exhausted.
    pub fn allocate(&mut self, sandbox_id: &SandboxId) -> Result<u32, VmmError> {
        if let Some(existing) = self.by_sandbox.get(sandbox_id) {
            return Err(VmmError::invalid_input(format!(
                "sandbox '{sandbox_id}' already holds allocated jailer UID {existing}"
            )));
        }

        let total = u64::from(self.end - self.start) + 1;
        let mut candidate = self.next_cursor;
        for _ in 0..total {
            if !self.in_use.contains(&candidate) {
                self.in_use.insert(candidate);
                self.by_sandbox.insert(sandbox_id.clone(), candidate);
                self.next_cursor = if candidate == self.end {
                    self.start
                } else {
                    candidate + 1
                };
                return Ok(candidate);
            }
            candidate = if candidate == self.end {
                self.start
            } else {
                candidate + 1
            };
        }

        Err(VmmError::backend(format!(
            "jailer UID pool {}..={} exhausted ({} concurrent jailed sandboxes active)",
            self.start,
            self.end,
            self.in_use.len()
        )))
    }

    /// Releases the UID held by `sandbox_id`, returning it if one was allocated.
    pub fn release(&mut self, sandbox_id: &SandboxId) -> Option<u32> {
        let uid = self.by_sandbox.remove(sandbox_id)?;
        self.in_use.remove(&uid);
        Some(uid)
    }

    /// Looks up the UID currently allocated to `sandbox_id`, if any.
    #[must_use]
    pub fn get(&self, sandbox_id: &SandboxId) -> Option<u32> {
        self.by_sandbox.get(sandbox_id).copied()
    }

    /// Returns the number of currently allocated per-Sandbox UIDs.
    #[must_use]
    pub fn allocated_count(&self) -> usize {
        self.by_sandbox.len()
    }
}
