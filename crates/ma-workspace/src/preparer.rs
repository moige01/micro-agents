//! Pre-reservation OCI image and Workspace preparer implementing [`ma_scheduler::prep::PreReservationPreparer`].

use std::collections::HashMap;
use std::fmt::{self, Debug, Formatter};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use ma_core::ids::FlowRunId;
use ma_proto::WorkspaceMode;
use ma_scheduler::prep::{PreReservationPreparer, PrepFailure, PrepInput, PreparedSandbox};
use parking_lot::Mutex;
use serde_json::Value;

use crate::error::WorkspaceError;
use crate::oci::OciImageCache;
use crate::workspace::{
    GitWorkspaceRequest, LocalWorkspaceRequest, SubmodulePolicy, WorkspaceCache, WorkspaceLease,
    WorkspacePrepRequest,
};

/// Result of pre-reservation preparation carrying both scheduler metadata and the RAII lease guard.
#[derive(Debug)]
pub struct PreparedSandboxWithLease {
    /// Scheduler-facing prepared paths and phase timings (`image_prep_ms`, `workspace_prep_ms`).
    pub prepared: PreparedSandbox,
    /// Cached read-only OCI rootfs block image path.
    pub image_path: PathBuf,
    /// Optional ref-counted Workspace lease guard keeping the snapshot pinned while mounted.
    pub workspace_lease: Option<WorkspaceLease>,
}

/// Combines single-flight [`OciImageCache`] and [`WorkspaceCache`] behind
/// [`ma_scheduler::prep::PreReservationPreparer`] before VM RAM/vCPU lease reservation.
#[derive(Clone)]
pub struct WorkspacePreReservationPreparer {
    oci: OciImageCache,
    workspaces: WorkspaceCache,
    active_leases: Arc<Mutex<HashMap<PathBuf, Vec<WorkspaceLease>>>>,
}

impl Debug for WorkspacePreReservationPreparer {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspacePreReservationPreparer")
            .field("oci", &self.oci)
            .field("workspaces", &self.workspaces)
            .finish_non_exhaustive()
    }
}

impl WorkspacePreReservationPreparer {
    /// Creates a new [`WorkspacePreReservationPreparer`].
    #[must_use]
    pub fn new(oci: OciImageCache, workspaces: WorkspaceCache) -> Self {
        Self {
            oci,
            workspaces,
            active_leases: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Borrows the underlying [`OciImageCache`].
    #[must_use]
    pub const fn oci(&self) -> &OciImageCache {
        &self.oci
    }

    /// Borrows the underlying [`WorkspaceCache`].
    #[must_use]
    pub const fn workspaces(&self) -> &WorkspaceCache {
        &self.workspaces
    }

    /// Prepares the OCI rootfs and optional Workspace single-flight, returning the RAII lease guard.
    ///
    /// # Errors
    ///
    /// Returns [`PrepFailure`] mapped to `(infra, image_prep_failed)` or
    /// `(connector, workspace_prep_failed)` with measured phase durations.
    pub async fn prepare_with_lease(
        &self,
        input: &PrepInput,
    ) -> Result<PreparedSandboxWithLease, PrepFailure> {
        let img_start = Instant::now();
        let image = self
            .oci
            .prepare(&input.image)
            .await
            .map_err(|err| PrepFailure::image_prep(err.to_string(), elapsed_ms(img_start)))?;

        let (workspace_block_path, workspace_prep_ms, workspace_lease) =
            if let Some(spec_val) = &input.workspace_spec {
                let ws_start = Instant::now();
                let ws_req = parse_workspace_prep_spec(spec_val).map_err(|err| {
                    PrepFailure::workspace_prep(
                        err.to_string(),
                        image.image_prep_ms,
                        elapsed_ms(ws_start),
                    )
                })?;
                let lease = self.workspaces.prepare(&ws_req).await.map_err(|err| {
                    PrepFailure::workspace_prep(
                        err.to_string(),
                        image.image_prep_ms,
                        elapsed_ms(ws_start),
                    )
                })?;
                let block_path = lease.image_path().to_path_buf();
                let ws_ms = lease.workspace_prep_ms();
                (Some(block_path), ws_ms, Some(lease))
            } else {
                (None, 0, None)
            };

        Ok(PreparedSandboxWithLease {
            prepared: PreparedSandbox {
                workspace_block_path,
                image_prep_ms: image.image_prep_ms,
                workspace_prep_ms,
            },
            image_path: image.image_path,
            workspace_lease,
        })
    }

    /// Releases one retained [`WorkspaceLease`] acquired via [`PreReservationPreparer::prepare`].
    #[must_use]
    pub fn release_workspace_lease(&self, block_path: &Path) -> bool {
        let mut guard = self.active_leases.lock();
        let Some(list) = guard.get_mut(block_path) else {
            return false;
        };
        let popped = list.pop().is_some();
        if list.is_empty() {
            guard.remove(block_path);
        }
        popped
    }

    /// Returns the number of active leases retained for `block_path`.
    #[must_use]
    pub fn active_lease_count(&self, block_path: &Path) -> usize {
        self.active_leases
            .lock()
            .get(block_path)
            .map_or(0, Vec::len)
    }
}

#[async_trait]
impl PreReservationPreparer for WorkspacePreReservationPreparer {
    async fn prepare(&self, input: &PrepInput) -> Result<PreparedSandbox, PrepFailure> {
        let outcome = self.prepare_with_lease(input).await?;
        if let (Some(path), Some(lease)) = (
            outcome.prepared.workspace_block_path.clone(),
            outcome.workspace_lease,
        ) {
            self.active_leases
                .lock()
                .entry(path)
                .or_default()
                .push(lease);
        }
        Ok(outcome.prepared)
    }
}

/// Parses a serialized `PrepInput::workspace_spec` JSON object into a [`WorkspacePrepRequest`].
///
/// Accepts both directly serialized [`WorkspacePrepRequest`] JSON and manifest-style JSON fields.
///
/// # Errors
///
/// Returns [`WorkspaceError`] if required fields are missing or invalid.
pub fn parse_workspace_prep_spec(value: &Value) -> Result<WorkspacePrepRequest, WorkspaceError> {
    if let Ok(direct) = serde_json::from_value::<WorkspacePrepRequest>(value.clone()) {
        return Ok(direct);
    }

    let obj = value
        .as_object()
        .ok_or_else(|| WorkspaceError::invalid_input("workspace_spec must be a JSON object"))?;
    let source = obj
        .get("source")
        .and_then(Value::as_str)
        .ok_or_else(|| WorkspaceError::invalid_input("workspace_spec missing string 'source'"))?;
    let mode = parse_workspace_mode(obj.get("mode").and_then(Value::as_str))?;

    match source {
        "git" => {
            let repo = required_str(obj, "repo")?;
            let clone_url = required_str(obj, "clone_url")?;
            let base_sha = required_str(obj, "base_sha")?;
            let head_sha = required_str(obj, "head_sha")?;
            let depth = obj
                .get("depth")
                .and_then(Value::as_u64)
                .map(|d| u32::try_from(d).unwrap_or(u32::MAX));
            let submodules = SubmodulePolicy::parse(obj.get("submodules").and_then(Value::as_str))?;
            let lfs = obj.get("lfs").and_then(Value::as_bool).unwrap_or(false);
            let sparse_paths = obj
                .get("sparse_paths")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let credential_profile = obj
                .get("credential_profile")
                .or_else(|| obj.get("credential"))
                .and_then(Value::as_str)
                .map(str::to_owned);

            Ok(WorkspacePrepRequest::Git(GitWorkspaceRequest {
                repo,
                clone_url,
                base_sha,
                head_sha,
                mode,
                depth,
                submodules,
                lfs,
                sparse_paths,
                credential_profile,
            }))
        }
        "local_path" => {
            let path = PathBuf::from(required_str(obj, "path")?);
            // The id keys ephemeral snapshot cleanup, so a missing one would leak the snapshot.
            let raw_run_id = required_str(obj, "flow_run_id")?;
            let flow_run_id = FlowRunId::from_str(&raw_run_id).map_err(|err| {
                WorkspaceError::invalid_input(format!("invalid flow_run_id '{raw_run_id}': {err}"))
            })?;
            Ok(WorkspacePrepRequest::LocalPath(LocalWorkspaceRequest {
                path,
                mode,
                flow_run_id,
            }))
        }
        other => Err(WorkspaceError::invalid_input(format!(
            "unsupported workspace source '{other}'"
        ))),
    }
}

fn required_str(
    obj: &serde_json::Map<String, Value>,
    field: &str,
) -> Result<String, WorkspaceError> {
    obj.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            WorkspaceError::invalid_input(format!(
                "workspace_spec missing required string field '{field}'"
            ))
        })
}

fn parse_workspace_mode(raw: Option<&str>) -> Result<WorkspaceMode, WorkspaceError> {
    match raw.unwrap_or("read_only") {
        "read_only" => Ok(WorkspaceMode::ReadOnly),
        "read_write" => Ok(WorkspaceMode::ReadWrite),
        "none" => Ok(WorkspaceMode::None),
        other => Err(WorkspaceError::invalid_input(format!(
            "unsupported workspace mode '{other}'"
        ))),
    }
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn local_path_specs_require_the_owning_flow_run_id() {
        let err = parse_workspace_prep_spec(&json!({
            "source": "local_path",
            "path": "/srv/repo",
            "mode": "read_only"
        }))
        .unwrap_err();
        assert!(err.is_invalid_input(), "{err}");

        let run = FlowRunId::new();
        let parsed = parse_workspace_prep_spec(&json!({
            "source": "local_path",
            "path": "/srv/repo",
            "flow_run_id": run.as_str()
        }))
        .unwrap();
        let WorkspacePrepRequest::LocalPath(local) = parsed else {
            panic!("expected a local_path request");
        };
        assert_eq!(local.flow_run_id, run);
    }
}
