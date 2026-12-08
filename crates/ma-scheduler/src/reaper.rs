//! Startup and periodic orphan Sandbox reaper sweeping stale directories, leases, and VMM processes.

use std::collections::BTreeSet;
use std::fmt::{self, Debug, Formatter};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use ma_core::domain::{AlertRecord, FailureClass, FailureCode, InvocationStatus};
use ma_core::ids::{AlertId, InvocationId, SandboxId};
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
    /// Durable leases and `<runtime_dir>/sandboxes/*` entries are listed before the live Sandbox
    /// set is snapshotted. A Sandbox registers as live before it writes its lease or directory, so
    /// anything listed that is still live shows up in the later snapshot and is spared. Leases
    /// acquired after the sweep started are also left for the next pass.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if querying SQLite or invoking the VMM backend fails.
    pub async fn reap_once(&self) -> Result<ReapReport, SchedulerError> {
        let sweep_started = Utc::now();

        // 1. Ask VMM backend to reap orphaned child VMM processes / cgroups.
        let mut report = ReapReport {
            backend_orphans: self.backend.reap_orphans(&self.runtime_dir).await?,
            ..ReapReport::default()
        };

        // 2. List candidates first, then snapshot the live set.
        let leases = self
            .queue_store
            .run_blocking(SchedulerQueueStore::list_leases)
            .await?;
        let sandboxes_dir = self.runtime_dir.join("sandboxes");
        let dir_entries = tokio::task::spawn_blocking(move || list_sandbox_entries(&sandboxes_dir))
            .await
            .map_err(|err| {
                SchedulerError::from(std::io::Error::other(format!(
                    "sandbox directory listing task failed: {err}"
                )))
            })??;
        let active = (self.active_provider)();

        // 3. Sweep stale SQLite sandbox_leases that have no live owner in memory.
        for lease in leases {
            if active.contains(&lease.sandbox_id) || lease.acquired_at >= sweep_started {
                continue;
            }
            remove_path(lease.sandbox_dir.clone()).await;
            let (sandbox_id, invocation_id) =
                (lease.sandbox_id.clone(), lease.invocation_id.clone());
            self.queue_store
                .run_blocking(move |q| {
                    q.delete_lease(&sandbox_id)?;
                    q.update_status_keep_retries(&invocation_id, QueueItemStatus::Interrupted)
                })
                .await?;
            self.interrupt_invocation(&lease.invocation_id).await;

            report.stale_leases_cleared = report.stale_leases_cleared.saturating_add(1);
            let sbx_name = lease.sandbox_id.as_str().to_owned();
            if !report.reaped_sandbox_ids.contains(&sbx_name) {
                report.reaped_sandbox_ids.push(sbx_name);
            }
        }

        // 4. Sweep leftover `<runtime_dir>/sandboxes/*` entries not owned by an active sandbox.
        for (name, path) in dir_entries {
            let is_active = name
                .parse::<SandboxId>()
                .is_ok_and(|id| active.contains(&id));
            if is_active {
                continue;
            }
            if remove_path(path).await {
                report.dirs_removed = report.dirs_removed.saturating_add(1);
                if !report.reaped_sandbox_ids.contains(&name) {
                    report.reaped_sandbox_ids.push(name);
                }
            }
        }

        if report.total_reaped() > 0 {
            self.emit_reaped_alert(&report).await;
        }

        Ok(report)
    }

    async fn interrupt_invocation(&self, invocation_id: &InvocationId) {
        let mut inv = match self.state.get_invocation(invocation_id).await {
            Ok(Some(inv)) => inv,
            Ok(None) => return,
            Err(err) => {
                tracing::warn!(
                    name: "reaper.sweep.invocation_load_failed",
                    invocation_id = %invocation_id,
                    error = %err,
                    "failed loading invocation for reaped lease"
                );
                return;
            }
        };
        if !matches!(
            inv.status,
            InvocationStatus::Running | InvocationStatus::Preparing
        ) {
            return;
        }
        inv.status = InvocationStatus::Interrupted;
        inv.failure_class = Some(FailureClass::Infra);
        inv.failure_code = Some(FailureCode::DaemonInterrupted);
        inv.error_message =
            Some("orphaned sandbox lease reaped during daemon crash recovery".to_owned());
        inv.finished_at = Some(Utc::now());
        if let Err(err) = self.state.upsert_invocation(inv).await {
            tracing::warn!(
                name: "reaper.sweep.invocation_update_failed",
                invocation_id = %invocation_id,
                error = %err,
                "failed marking reaped invocation interrupted"
            );
        }
    }

    async fn emit_reaped_alert(&self, report: &ReapReport) {
        tracing::warn!(
            name: "reaper.sweep.reaped",
            backend_orphans = report.backend_orphans,
            stale_leases = report.stale_leases_cleared,
            dirs = report.dirs_removed,
            sandboxes = ?report.reaped_sandbox_ids,
            "reaped orphaned sandbox state"
        );
        let mut message = format!(
            "reaped orphaned sandbox state (backend={}, stale_leases={}, dirs={}",
            report.backend_orphans, report.stale_leases_cleared, report.dirs_removed
        );
        if !report.reaped_sandbox_ids.is_empty() {
            message.push_str(", sandboxes=[");
            message.push_str(&report.reaped_sandbox_ids.join(", "));
            message.push(']');
        }
        message.push(')');
        let alert = AlertRecord {
            id: AlertId::new(),
            code: "orphan_reaped".to_owned(),
            severity: "warning".to_owned(),
            message,
            acknowledged: false,
            created_at: Utc::now(),
        };
        if let Err(err) = self.state.insert_alert(alert).await {
            tracing::warn!(
                name: "reaper.sweep.alert_failed",
                error = %err,
                "failed persisting orphan_reaped alert"
            );
        }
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
                            tracing::warn!(
                                name: "reaper.sweep.failed",
                                error = %err,
                                "periodic orphan reaper sweep failed"
                            );
                        }
                    }
                }
            }
        })
    }
}

/// Lists `(name, path)` for every entry directly under `sandboxes_dir`, or nothing if it is absent.
fn list_sandbox_entries(sandboxes_dir: &Path) -> std::io::Result<Vec<(String, PathBuf)>> {
    if !sandboxes_dir.exists() {
        return Ok(Vec::new());
    }
    fs::read_dir(sandboxes_dir)?
        .map(|entry| {
            let entry = entry?;
            Ok((
                entry.file_name().to_string_lossy().into_owned(),
                entry.path(),
            ))
        })
        .collect()
}

/// Removes a sandbox directory or stray file off the async runtime.
///
/// Returns `true` when something was removed; a path that is already gone returns `false`
/// silently, any other failure is logged.
async fn remove_path(path: PathBuf) -> bool {
    let shown = path.display().to_string();
    let res = tokio::task::spawn_blocking(move || {
        if path.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        }
    })
    .await;
    match res {
        Ok(Ok(())) => true,
        Ok(Err(err)) if err.kind() == std::io::ErrorKind::NotFound => false,
        Ok(Err(err)) => {
            tracing::warn!(
                name: "reaper.sweep.remove_failed",
                path = %shown,
                error = %err,
                "failed removing orphaned sandbox path"
            );
            false
        }
        Err(err) => {
            tracing::warn!(
                name: "reaper.sweep.remove_failed",
                path = %shown,
                error = %err,
                "sandbox path removal task failed"
            );
            false
        }
    }
}
