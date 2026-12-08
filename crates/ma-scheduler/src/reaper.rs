//! Startup and periodic orphan Sandbox reaper sweeping stale directories, leases, and VMM processes.

use std::collections::BTreeSet;
use std::fmt::{self, Debug, Formatter};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use ma_core::domain::{AlertRecord, FailureClass, FailureCode, InvocationStatus};
use ma_core::ids::{AlertId, SandboxId};
use ma_core::traits::{SandboxBackend, StateStore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::error::SchedulerError;
use crate::queue_store::{QueueItemStatus, SchedulerQueueStore};

/// Summary returned by a single [`OrphanReaper::reap_once`] sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReapReport {
    /// Count of orphaned VMM processes/cgroups reported by [`SandboxBackend::reap_orphans`].
    pub backend_orphans: u32,
    /// Count of stale SQLite `sandbox_leases` rows cleared.
    pub stale_leases_cleared: u32,
    /// Count of unowned `<runtime_dir>/sandboxes/*` directories unlinked.
    pub dirs_removed: u32,
    /// Identifiers / directory names of orphaned sandboxes reaped during this pass.
    pub reaped_sandbox_ids: Vec<String>,
}

impl ReapReport {
    /// Returns the total number of orphaned artifacts swept in this pass.
    #[must_use]
    pub const fn total_reaped(&self) -> u32 {
        self.backend_orphans
            .saturating_add(self.stale_leases_cleared)
            .saturating_add(self.dirs_removed)
    }
}

/// Callback returning the set of Sandbox IDs currently owned by live scheduler tasks.
pub type ActiveSandboxProvider = Arc<dyn Fn() -> BTreeSet<SandboxId> + Send + Sync>;

/// Sweeps orphaned VMM processes, stale SQLite leases, and leftover `<runtime_dir>/sandboxes/*` dirs.
#[derive(Clone)]
pub struct OrphanReaper {
    runtime_dir: PathBuf,
    backend: Arc<dyn SandboxBackend>,
    state: Arc<dyn StateStore>,
    queue_store: SchedulerQueueStore,
    active_provider: ActiveSandboxProvider,
}

impl Debug for OrphanReaper {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("OrphanReaper")
            .field("runtime_dir", &self.runtime_dir)
            .field("backend", &self.backend.name())
            .finish_non_exhaustive()
    }
}

impl OrphanReaper {
    /// Creates an [`OrphanReaper`] bound to `runtime_dir` and the live active sandbox set.
    #[must_use]
    pub fn new(
        runtime_dir: PathBuf,
        backend: Arc<dyn SandboxBackend>,
        state: Arc<dyn StateStore>,
        queue_store: SchedulerQueueStore,
        active_provider: ActiveSandboxProvider,
    ) -> Self {
        Self {
            runtime_dir,
            backend,
            state,
            queue_store,
            active_provider,
        }
    }

    /// Runs one idempotent orphan sweep and emits an `orphan_reaped` alert if anything was cleaned.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if querying SQLite or invoking the VMM backend fails.
    pub async fn reap_once(&self) -> Result<ReapReport, SchedulerError> {
        let active = (self.active_provider)();

        // 1. Ask VMM backend to reap orphaned child VMM processes / cgroups.
        let mut report = ReapReport {
            backend_orphans: self.backend.reap_orphans(&self.runtime_dir).await?,
            ..ReapReport::default()
        };

        // 2. Sweep stale SQLite sandbox_leases that have no live owner in memory.
        let leases = self.queue_store.list_leases()?;
        for lease in leases {
            if active.contains(&lease.sandbox_id) {
                continue;
            }
            if lease.sandbox_dir.exists() {
                let _ = fs::remove_dir_all(&lease.sandbox_dir);
            }
            self.queue_store.delete_lease(&lease.sandbox_id)?;
            self.queue_store.update_status(
                &lease.invocation_id,
                QueueItemStatus::Interrupted,
                0,
            )?;

            if let Ok(Some(mut inv)) = self.state.get_invocation(&lease.invocation_id).await
                && matches!(
                    inv.status,
                    InvocationStatus::Running | InvocationStatus::Preparing
                )
            {
                inv.status = InvocationStatus::Interrupted;
                inv.failure_class = Some(FailureClass::Infra);
                inv.failure_code = Some(FailureCode::DaemonInterrupted);
                inv.error_message =
                    Some("orphaned sandbox lease reaped during daemon crash recovery".to_owned());
                inv.finished_at = Some(Utc::now());
                let _ = self.state.upsert_invocation(inv).await;
            }
            report.stale_leases_cleared = report.stale_leases_cleared.saturating_add(1);
            let sbx_name = lease.sandbox_id.as_str().to_owned();
            if !report.reaped_sandbox_ids.contains(&sbx_name) {
                report.reaped_sandbox_ids.push(sbx_name);
            }
        }

        // 3. Sweep any leftover `<runtime_dir>/sandboxes/*` entries not owned by an active sandbox.
        let sandboxes_dir = self.runtime_dir.join("sandboxes");
        if sandboxes_dir.exists() {
            for entry_res in fs::read_dir(&sandboxes_dir)? {
                let entry = entry_res?;
                let name = entry.file_name().to_string_lossy().into_owned();
                let is_active = name
                    .parse::<SandboxId>()
                    .is_ok_and(|id| active.contains(&id));
                if is_active {
                    continue;
                }
                let path = entry.path();
                let remove_res = if path.is_dir() {
                    fs::remove_dir_all(&path)
                } else {
                    fs::remove_file(&path)
                };
                if remove_res.is_ok() {
                    report.dirs_removed = report.dirs_removed.saturating_add(1);
                    if !report.reaped_sandbox_ids.contains(&name) {
                        report.reaped_sandbox_ids.push(name);
                    }
                }
            }
        }

        if report.total_reaped() > 0 {
            let message = if report.reaped_sandbox_ids.is_empty() {
                format!(
                    "reaped orphaned sandbox state (backend={}, stale_leases={}, dirs={})",
                    report.backend_orphans, report.stale_leases_cleared, report.dirs_removed
                )
            } else {
                format!(
                    "reaped orphaned sandbox state (backend={}, stale_leases={}, dirs={}, sandboxes=[{}])",
                    report.backend_orphans,
                    report.stale_leases_cleared,
                    report.dirs_removed,
                    report.reaped_sandbox_ids.join(", ")
                )
            };
            tracing::warn!(
                backend_orphans = report.backend_orphans,
                stale_leases = report.stale_leases_cleared,
                dirs = report.dirs_removed,
                sandboxes = ?report.reaped_sandbox_ids,
                "{message}"
            );
            let alert = AlertRecord {
                id: AlertId::new(),
                code: "orphan_reaped".to_owned(),
                severity: "warning".to_owned(),
                message,
                acknowledged: false,
                created_at: Utc::now(),
            };
            let _ = self.state.insert_alert(alert).await;
        }

        Ok(report)
    }

    /// Spawns a periodic background reaper loop cancelled cleanly via `shutdown`.
    #[must_use]
    pub fn spawn_periodic(
        &self,
        interval: Duration,
        shutdown: CancellationToken,
    ) -> JoinHandle<()> {
        let reaper = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    _ = ticker.tick() => {
                        if let Err(err) = reaper.reap_once().await {
                            tracing::warn!(error = %err, "periodic orphan reaper sweep failed");
                        }
                    }
                }
            }
        })
    }
}
