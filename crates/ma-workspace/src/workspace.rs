//! Host-staged Workspace blocks: persistent bare git mirrors, sanitized checkouts,
//! ref-counted LRU snapshots, and ephemeral `local_path` snapshots.

use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Debug, Formatter, Write as _};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ma_core::config::WorkspacesConfig;
use ma_core::ids::FlowRunId;
use ma_proto::WorkspaceMode;
use ma_secrets::profiles::{CredentialResolver, ResolvedProfile};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::sync::{Semaphore, broadcast};
use ulid::Ulid;
use url::Url;
use walkdir::WalkDir;

use crate::block_builder::{BlockImageBuilder, compute_dir_size_bytes, default_block_builder};
use crate::error::WorkspaceError;

/// Submodule resolution policy for git Workspaces.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubmodulePolicy {
    /// Do not initialize or fetch git submodules (V1 default).
    #[default]
    None,
    /// Opt-in submodule fetch restricted strictly to same-host HTTPS URLs.
    SameHostHttps,
}

impl SubmodulePolicy {
    /// Parses a manifest submodule policy string (`"none"` or `"same_host_https"`).
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError`] on unrecognized policy values.
    pub fn parse(raw: Option<&str>) -> Result<Self, WorkspaceError> {
        match raw.unwrap_or("none") {
            "none" => Ok(Self::None),
            "same_host_https" => Ok(Self::SameHostHttps),
            other => Err(WorkspaceError::invalid_input(format!(
                "unsupported workspace submodules policy '{other}'"
            ))),
        }
    }
}

/// Request to prepare a host-staged git repository Workspace snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitWorkspaceRequest {
    /// Logical repository identifier (for example `acme/payments`).
    pub repo: String,
    /// Repository clone URL (HTTPS in production; local HTTP allowed in tests when enabled).
    pub clone_url: String,
    /// Base commit SHA exposed offline for `git diff $MICRO_AGENTS_BASE_SHA...HEAD`.
    pub base_sha: String,
    /// Head commit SHA checked out as detached `HEAD`.
    pub head_sha: String,
    /// Guest mount mode (`read_only` or `read_write`).
    pub mode: WorkspaceMode,
    /// Optional shallow fetch depth (deepened automatically to merge-base of `base_sha..head_sha`).
    pub depth: Option<u32>,
    /// Submodule policy (`none` or `same_host_https`).
    pub submodules: SubmodulePolicy,
    /// Whether opt-in `git-lfs` smudge is enabled.
    pub lfs: bool,
    /// Optional sparse checkout path list.
    pub sparse_paths: Vec<String>,
    /// Optional host Credential Profile name for authenticating `git fetch`.
    pub credential_profile: Option<String>,
}

impl GitWorkspaceRequest {
    /// Computes the canonical repository mirror hash (`<repo_hash>`).
    #[must_use]
    pub fn repo_hash(&self) -> String {
        let sanitized = strip_url_credentials(&self.clone_url);
        let input = format!("{}\0{}", self.repo.trim(), sanitized);
        hex::encode(Sha256::digest(input.as_bytes()))
    }

    /// Computes the deterministic snapshot cache key from
    /// `(repo_hash, base_sha, head_sha, depth, submodules, lfs, sparse_paths)`.
    #[must_use]
    pub fn snapshot_key(&self) -> String {
        let mut sorted_sparse = self.sparse_paths.clone();
        sorted_sparse.sort();
        let submodules_str = match self.submodules {
            SubmodulePolicy::None => "none",
            SubmodulePolicy::SameHostHttps => "same_host_https",
        };
        let canonical = format!(
            "repo={}\0base={}\0head={}\0depth={:?}\0submodules={submodules_str}\0lfs={}\0sparse={}",
            self.repo_hash(),
            self.base_sha.trim(),
            self.head_sha.trim(),
            self.depth,
            self.lfs,
            sorted_sparse.join("\x1f")
        );
        hex::encode(Sha256::digest(canonical.as_bytes()))
    }
}

/// Request to snapshot a local host directory for ephemeral dev runs (`source: local_path`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalWorkspaceRequest {
    /// Host directory path to snapshot.
    pub path: PathBuf,
    /// Guest mount mode (`read_only` or `read_write`).
    pub mode: WorkspaceMode,
    /// Owning Flow Run identifier whose completion unlinks this ephemeral snapshot.
    pub flow_run_id: FlowRunId,
}

/// Unified Workspace preparation request (`git` or `local_path`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum WorkspacePrepRequest {
    /// Persistent bare git mirror + immutable RO snapshot.
    Git(GitWorkspaceRequest),
    /// Ephemeral local directory snapshot unlinked at Flow Run completion.
    LocalPath(LocalWorkspaceRequest),
}

/// Configuration for [`WorkspaceCache`].
#[derive(Debug, Clone)]
pub struct WorkspaceCacheConfig {
    /// Root workspace cache directory (`<runtime_dir>/workspaces`).
    pub workspaces_dir: PathBuf,
    /// Maximum concurrent host workspace preparations (`max_concurrent_workspace_preps`).
    pub max_concurrent_workspace_preps: u32,
    /// Timeout for a single workspace preparation (`workspace_prep_timeout`).
    pub workspace_prep_timeout: Duration,
    /// Maximum prepared workspace size in bytes (`max_workspace_size_mib`).
    pub max_workspace_size_bytes: u64,
    /// Maximum persistent bare git mirror cache size in bytes (`10 GiB` default).
    pub max_mirror_cache_bytes: u64,
    /// Maximum RO snapshot cache size in bytes (`10 GiB` default).
    pub max_snapshot_cache_bytes: u64,
    /// Idle TTL before unmounted snapshots become eligible for eviction (`24h` default).
    pub snapshot_idle_ttl: Duration,
    /// Whether plaintext `http://` git clone URLs are permitted (local integration tests).
    pub allow_insecure_http_git: bool,
}

impl WorkspaceCacheConfig {
    /// Builds a [`WorkspaceCacheConfig`] from `<runtime_dir>/workspaces` and [`WorkspacesConfig`].
    #[must_use]
    pub fn from_runtime_config(workspaces_dir: impl Into<PathBuf>, cfg: &WorkspacesConfig) -> Self {
        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * 1024 * 1024;
        Self {
            workspaces_dir: workspaces_dir.into(),
            max_concurrent_workspace_preps: cfg.max_concurrent_workspace_preps,
            workspace_prep_timeout: cfg.workspace_prep_timeout,
            max_workspace_size_bytes: cfg.max_workspace_size_mib.saturating_mul(MIB),
            max_mirror_cache_bytes: cfg.max_mirror_cache_gib.saturating_mul(GIB),
            max_snapshot_cache_bytes: cfg.max_snapshot_cache_gib.saturating_mul(GIB),
            snapshot_idle_ttl: cfg.snapshot_idle_ttl,
            allow_insecure_http_git: false,
        }
    }
}

/// Ref-counted RAII lease guarding a prepared Workspace block image against LRU eviction.
///
/// Cloning a [`WorkspaceLease`] increments the snapshot reference count so parallel steps and
/// `read_only_base` Consultations safely share the exact same read-only block image zero-copy.
pub struct WorkspaceLease {
    image_path: PathBuf,
    mode: WorkspaceMode,
    workspace_prep_ms: u64,
    snapshot_key: Option<String>,
    cache_hit: bool,
    coalesced: bool,
    registry: Option<Arc<WorkspaceCacheInner>>,
}

impl Clone for WorkspaceLease {
    fn clone(&self) -> Self {
        if let (Some(key), Some(inner)) = (&self.snapshot_key, &self.registry) {
            let mut snaps = inner.snapshots.lock();
            if let Some(entry) = snaps.get_mut(key) {
                entry.ref_count = entry.ref_count.saturating_add(1);
                entry.last_used_at = Instant::now();
            }
        }
        Self {
            image_path: self.image_path.clone(),
            mode: self.mode,
            workspace_prep_ms: self.workspace_prep_ms,
            snapshot_key: self.snapshot_key.clone(),
            cache_hit: self.cache_hit,
            coalesced: self.coalesced,
            registry: self.registry.clone(),
        }
    }
}

impl Drop for WorkspaceLease {
    fn drop(&mut self) {
        if let (Some(key), Some(inner)) = (&self.snapshot_key, &self.registry) {
            let mut snaps = inner.snapshots.lock();
            if let Some(entry) = snaps.get_mut(key) {
                entry.ref_count = entry.ref_count.saturating_sub(1);
                entry.last_used_at = Instant::now();
            }
        }
    }
}

impl Debug for WorkspaceLease {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceLease")
            .field("image_path", &self.image_path)
            .field("mode", &self.mode)
            .field("workspace_prep_ms", &self.workspace_prep_ms)
            .field("snapshot_key", &self.snapshot_key)
            .field("cache_hit", &self.cache_hit)
            .field("coalesced", &self.coalesced)
            .finish_non_exhaustive()
    }
}

impl WorkspaceLease {
    /// Path to the immutable RO block image on disk.
    #[must_use]
    pub fn image_path(&self) -> &Path {
        &self.image_path
    }

    /// Requested guest mount mode (`read_only` or `read_write`).
    #[must_use]
    pub const fn mode(&self) -> WorkspaceMode {
        self.mode
    }

    /// Measured preparation duration in milliseconds (`workspace_prep_ms`).
    #[must_use]
    pub const fn workspace_prep_ms(&self) -> u64 {
        self.workspace_prep_ms
    }

    /// Snapshot cache key when backed by a cached git snapshot.
    #[must_use]
    pub fn snapshot_key(&self) -> Option<&str> {
        self.snapshot_key.as_deref()
    }

    /// Returns `true` when satisfied directly from an existing cached snapshot.
    #[must_use]
    pub const fn cache_hit(&self) -> bool {
        self.cache_hit
    }

    /// Returns `true` when this caller coalesced onto another in-flight preparation.
    #[must_use]
    pub const fn coalesced(&self) -> bool {
        self.coalesced
    }

    /// Returns the current live reference count for this snapshot (or `1` for ephemeral snapshots).
    #[must_use]
    pub fn ref_count(&self) -> usize {
        if let (Some(key), Some(inner)) = (&self.snapshot_key, &self.registry) {
            inner
                .snapshots
                .lock()
                .get(key)
                .map_or(0, |entry| entry.ref_count)
        } else {
            1
        }
    }
}

#[derive(Debug, Clone)]
struct SnapshotEntry {
    image_path: PathBuf,
    size_bytes: u64,
    ref_count: usize,
    last_used_at: Instant,
}

#[derive(Debug, Clone)]
struct MirrorEntry {
    mirror_dir: PathBuf,
    size_bytes: u64,
    last_used_at: Instant,
    in_use: bool,
}

#[derive(Clone)]
enum FlightOutcome {
    Ready {
        image_path: PathBuf,
        size_bytes: u64,
    },
    Failed {
        kind: FlightErrorKind,
        message: String,
    },
}

#[derive(Clone, Copy)]
enum FlightErrorKind {
    QuotaExceeded,
    InvalidPath,
    PolicyViolation,
    InvalidInput,
    Timeout,
    Git,
}

impl FlightErrorKind {
    fn into_error(self, message: String) -> WorkspaceError {
        match self {
            Self::QuotaExceeded => WorkspaceError::quota_exceeded(message),
            Self::InvalidPath => WorkspaceError::invalid_path(message),
            Self::PolicyViolation => WorkspaceError::policy_violation(message),
            Self::InvalidInput => WorkspaceError::invalid_input(message),
            Self::Timeout => WorkspaceError::timeout(message),
            Self::Git => WorkspaceError::git(message),
        }
    }
}

impl FlightOutcome {
    fn from_error(err: &WorkspaceError) -> Self {
        let kind = if err.is_quota_exceeded() {
            FlightErrorKind::QuotaExceeded
        } else if err.is_invalid_path() {
            FlightErrorKind::InvalidPath
        } else if err.is_policy_violation() {
            FlightErrorKind::PolicyViolation
        } else if err.is_invalid_input() {
            FlightErrorKind::InvalidInput
        } else if err.is_timeout() {
            FlightErrorKind::Timeout
        } else {
            FlightErrorKind::Git
        };
        Self::Failed {
            kind,
            message: err.to_string(),
        }
    }
}

struct WorkspaceCacheInner {
    config: WorkspaceCacheConfig,
    builder: Arc<dyn BlockImageBuilder>,
    credentials: Option<Arc<CredentialResolver>>,
    prep_semaphore: Arc<Semaphore>,
    in_flight: Mutex<HashMap<String, broadcast::Sender<FlightOutcome>>>,
    mirror_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    snapshots: Mutex<BTreeMap<String, SnapshotEntry>>,
    mirrors: Mutex<BTreeMap<String, MirrorEntry>>,
    ephemeral_by_run: Mutex<BTreeMap<FlowRunId, Vec<PathBuf>>>,
}

/// Manages single-flight host Workspace preparation, bare git mirrors, and ref-counted LRU snapshots.
#[derive(Clone)]
pub struct WorkspaceCache {
    inner: Arc<WorkspaceCacheInner>,
}

impl Debug for WorkspaceCache {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceCache")
            .field("workspaces_dir", &self.inner.config.workspaces_dir)
            .field(
                "max_concurrent_workspace_preps",
                &self.inner.config.max_concurrent_workspace_preps,
            )
            .finish_non_exhaustive()
    }
}

impl WorkspaceCache {
    /// Creates a [`WorkspaceCache`] using the default platform [`BlockImageBuilder`].
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError`] if cache subdirectories cannot be created.
    pub fn new(config: WorkspaceCacheConfig) -> Result<Self, WorkspaceError> {
        Self::with_dependencies(config, default_block_builder(), None)
    }

    /// Creates a [`WorkspaceCache`] with explicit [`BlockImageBuilder`] and optional [`CredentialResolver`].
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError`] if cache subdirectories cannot be created.
    pub fn with_dependencies(
        config: WorkspaceCacheConfig,
        builder: Arc<dyn BlockImageBuilder>,
        credentials: Option<Arc<CredentialResolver>>,
    ) -> Result<Self, WorkspaceError> {
        let mirrors_dir = config.workspaces_dir.join("mirrors");
        let snapshots_dir = config.workspaces_dir.join("snapshots");
        let ephemeral_dir = config.workspaces_dir.join("ephemeral");
        fs::create_dir_all(&mirrors_dir)?;
        fs::create_dir_all(&snapshots_dir)?;
        fs::create_dir_all(&ephemeral_dir)?;

        let permits = usize::try_from(config.max_concurrent_workspace_preps)
            .unwrap_or(4)
            .max(1);

        let now = Instant::now();
        let existing_snapshots = scan_existing_snapshots(&snapshots_dir, now);
        let existing_mirrors = scan_existing_mirrors(&mirrors_dir, now);

        Ok(Self {
            inner: Arc::new(WorkspaceCacheInner {
                config,
                builder,
                credentials,
                prep_semaphore: Arc::new(Semaphore::new(permits)),
                in_flight: Mutex::new(HashMap::new()),
                mirror_locks: Mutex::new(HashMap::new()),
                snapshots: Mutex::new(existing_snapshots),
                mirrors: Mutex::new(existing_mirrors),
                ephemeral_by_run: Mutex::new(BTreeMap::new()),
            }),
        })
    }

    /// Returns the expected bare git mirror directory path for `repo_hash`.
    #[must_use]
    pub fn mirror_dir(&self, repo_hash: &str) -> PathBuf {
        self.inner
            .config
            .workspaces_dir
            .join("mirrors")
            .join(format!("{repo_hash}.git"))
    }

    /// Returns the expected immutable RO snapshot path for `snapshot_key`.
    #[must_use]
    pub fn snapshot_path(&self, snapshot_key: &str) -> PathBuf {
        self.inner
            .config
            .workspaces_dir
            .join("snapshots")
            .join(format!("{snapshot_key}.ext4"))
    }

    /// Returns the number of cached snapshots currently tracked.
    #[must_use]
    pub fn snapshot_count(&self) -> usize {
        self.inner.snapshots.lock().len()
    }

    /// Returns the current live reference count for `snapshot_key`, if cached.
    #[must_use]
    pub fn snapshot_ref_count(&self, snapshot_key: &str) -> usize {
        self.inner
            .snapshots
            .lock()
            .get(snapshot_key)
            .map_or(0, |e| e.ref_count)
    }

    /// Prepares a git or ephemeral `local_path` Workspace snapshot single-flight and returns a
    /// ref-counted [`WorkspaceLease`].
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError`] if git fetch, sanitization, policy validation, quota limits,
    /// timeout, or block image building fails.
    pub async fn prepare(
        &self,
        req: &WorkspacePrepRequest,
    ) -> Result<WorkspaceLease, WorkspaceError> {
        let lease = match req {
            WorkspacePrepRequest::Git(git_req) => {
                tracing::debug!(
                    repo = %git_req.repo,
                    head_sha = %git_req.head_sha,
                    mode = ?git_req.mode,
                    "preparing git workspace snapshot"
                );
                self.prepare_git(git_req).await?
            }
            WorkspacePrepRequest::LocalPath(local_req) => {
                tracing::debug!(
                    path = %local_req.path.display(),
                    flow_run_id = %local_req.flow_run_id,
                    mode = ?local_req.mode,
                    "preparing ephemeral local_path workspace snapshot"
                );
                self.prepare_local(local_req).await?
            }
        };
        tracing::debug!(
            image_path = %lease.image_path().display(),
            "workspace snapshot ready"
        );
        Ok(lease)
    }

    /// Evicts unmounted snapshots exceeding `snapshot_idle_ttl` or `max_snapshot_cache_bytes`.
    ///
    /// Snapshots with `ref_count > 0` are NEVER evicted.
    #[must_use]
    pub fn evict_idle_snapshots_at(&self, now: Instant) -> usize {
        let mut snaps = self.inner.snapshots.lock();
        let ttl = self.inner.config.snapshot_idle_ttl;
        let max_bytes = self.inner.config.max_snapshot_cache_bytes;
        let mut evicted = 0_usize;

        // Pass 1: Evict idle unreferenced snapshots past snapshot_idle_ttl.
        let expired_keys: Vec<String> = snaps
            .iter()
            .filter(|(_, e)| {
                e.ref_count == 0 && now.saturating_duration_since(e.last_used_at) >= ttl
            })
            .map(|(k, _)| k.clone())
            .collect();

        for key in expired_keys {
            if let Some(entry) = snaps.remove(&key) {
                let _ = fs::remove_file(&entry.image_path);
                evicted += 1;
            }
        }

        // Pass 2: Enforce max_snapshot_cache_bytes LRU strictly on ref_count == 0 entries.
        loop {
            let total_bytes: u64 = snaps
                .values()
                .fold(0_u64, |acc, e| acc.saturating_add(e.size_bytes));
            if total_bytes <= max_bytes {
                break;
            }
            let victim = snaps
                .iter()
                .filter(|(_, e)| e.ref_count == 0)
                .min_by_key(|(_, e)| e.last_used_at)
                .map(|(k, _)| k.clone());
            let Some(victim_key) = victim else {
                // Remaining snapshots are actively mounted (ref_count > 0); never evict them!
                break;
            };
            if let Some(entry) = snaps.remove(&victim_key) {
                let _ = fs::remove_file(&entry.image_path);
                evicted += 1;
            }
        }

        evicted
    }

    /// Evicts unreferenced bare git mirrors exceeding `max_mirror_cache_bytes` in LRU order.
    #[must_use]
    pub fn evict_idle_mirrors(&self) -> usize {
        let mut mirrors = self.inner.mirrors.lock();
        let max_bytes = self.inner.config.max_mirror_cache_bytes;
        let mut evicted = 0_usize;
        loop {
            let total_bytes: u64 = mirrors
                .values()
                .fold(0_u64, |acc, e| acc.saturating_add(e.size_bytes));
            if total_bytes <= max_bytes {
                break;
            }
            let victim = mirrors
                .iter()
                .filter(|(_, e)| !e.in_use)
                .min_by_key(|(_, e)| e.last_used_at)
                .map(|(k, _)| k.clone());
            let Some(victim_key) = victim else {
                break;
            };
            if let Some(entry) = mirrors.remove(&victim_key) {
                let _ = fs::remove_dir_all(&entry.mirror_dir);
                evicted += 1;
            }
        }
        evicted
    }

    /// Unlinks all ephemeral `local_path` snapshot images associated with `flow_run_id`.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError`] if removing an ephemeral snapshot fails.
    pub fn cleanup_flow_run(&self, flow_run_id: &FlowRunId) -> Result<usize, WorkspaceError> {
        let paths = self
            .inner
            .ephemeral_by_run
            .lock()
            .remove(flow_run_id)
            .unwrap_or_default();
        let mut removed = 0_usize;
        for path in paths {
            match fs::remove_file(&path) {
                Ok(()) => removed += 1,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(WorkspaceError::from(err)),
            }
        }
        let run_dir = self
            .inner
            .config
            .workspaces_dir
            .join("ephemeral")
            .join(flow_run_id.as_str());
        if run_dir.exists() {
            let _ = fs::remove_dir_all(&run_dir);
        }
        Ok(removed)
    }

    async fn prepare_local(
        &self,
        req: &LocalWorkspaceRequest,
    ) -> Result<WorkspaceLease, WorkspaceError> {
        let start = Instant::now();
        let permit = Arc::clone(&self.inner.prep_semaphore)
            .acquire_owned()
            .await
            .map_err(|_closed| WorkspaceError::git("workspace prep semaphore closed"))?;

        let src_path = req.path.clone();
        let run_dir = self
            .inner
            .config
            .workspaces_dir
            .join("ephemeral")
            .join(req.flow_run_id.as_str());
        let output_image = run_dir.join(format!("{}.ext4", Ulid::new()));
        let builder = Arc::clone(&self.inner.builder);
        let max_bytes = self.inner.config.max_workspace_size_bytes;

        // The permit lives as long as the build itself, which a timeout below cannot cancel.
        let fut = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            builder.build_ro_image(&src_path, &output_image, max_bytes)
        });

        let info = tokio::time::timeout(self.inner.config.workspace_prep_timeout, fut)
            .await
            .map_err(|_elapsed| {
                WorkspaceError::timeout(format!(
                    "local_path workspace snapshot exceeded timeout ({:?})",
                    self.inner.config.workspace_prep_timeout
                ))
            })?
            .map_err(|err| {
                WorkspaceError::git(format!("local_path build task panicked: {err}"))
            })??;

        self.inner
            .ephemeral_by_run
            .lock()
            .entry(req.flow_run_id.clone())
            .or_default()
            .push(info.path.clone());

        Ok(WorkspaceLease {
            image_path: info.path,
            mode: req.mode,
            workspace_prep_ms: elapsed_ms(start),
            snapshot_key: None,
            cache_hit: false,
            coalesced: false,
            registry: None,
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single-flight git workspace leader/follower coordination with atomic lease registration"
    )]
    async fn prepare_git(
        &self,
        req: &GitWorkspaceRequest,
    ) -> Result<WorkspaceLease, WorkspaceError> {
        let start = Instant::now();
        validate_git_request(req, self.inner.config.allow_insecure_http_git)?;

        let snapshot_key = req.snapshot_key();
        let target_path = self.snapshot_path(&snapshot_key);

        // Single-flight check + cache hit lease acquisition atomically under locks.
        let flight = {
            let mut in_flight = self.inner.in_flight.lock();
            if let Some(tx) = in_flight.get(&snapshot_key) {
                FlightRole::Follower(tx.subscribe())
            } else {
                let mut snaps = self.inner.snapshots.lock();
                if let Some(entry) = snaps.get_mut(&snapshot_key)
                    && entry.image_path.is_file()
                {
                    entry.ref_count = entry.ref_count.saturating_add(1);
                    entry.last_used_at = Instant::now();
                    let image_path = entry.image_path.clone();
                    return Ok(WorkspaceLease {
                        image_path,
                        mode: req.mode,
                        workspace_prep_ms: elapsed_ms(start),
                        snapshot_key: Some(snapshot_key),
                        cache_hit: true,
                        coalesced: false,
                        registry: Some(Arc::clone(&self.inner)),
                    });
                }
                if let Ok(meta) = fs::metadata(&target_path)
                    && meta.is_file()
                {
                    snaps.insert(
                        snapshot_key.clone(),
                        SnapshotEntry {
                            image_path: target_path.clone(),
                            size_bytes: meta.len(),
                            ref_count: 1,
                            last_used_at: Instant::now(),
                        },
                    );
                    return Ok(WorkspaceLease {
                        image_path: target_path,
                        mode: req.mode,
                        workspace_prep_ms: elapsed_ms(start),
                        snapshot_key: Some(snapshot_key),
                        cache_hit: true,
                        coalesced: false,
                        registry: Some(Arc::clone(&self.inner)),
                    });
                }

                let (tx, _rx) = broadcast::channel(1);
                in_flight.insert(snapshot_key.clone(), tx.clone());
                FlightRole::Leader(tx)
            }
        };

        match flight {
            FlightRole::Follower(mut rx) => match rx.recv().await {
                Ok(FlightOutcome::Ready {
                    image_path,
                    size_bytes,
                }) => {
                    let lease = self.acquire_snapshot_lease(
                        &snapshot_key,
                        image_path,
                        size_bytes,
                        req.mode,
                        elapsed_ms(start),
                        false,
                        true,
                    );
                    Ok(lease)
                }
                Ok(FlightOutcome::Failed { kind, message }) => Err(kind.into_error(message)),
                Err(_) => Err(WorkspaceError::git(format!(
                    "in-flight workspace preparation for '{snapshot_key}' terminated unexpectedly"
                ))),
            },
            FlightRole::Leader(tx) => {
                let guard = InFlightGuard {
                    inner: Arc::clone(&self.inner),
                    key: snapshot_key.clone(),
                    tx: tx.clone(),
                };
                let res = self
                    .execute_git_prep(req, &snapshot_key, &target_path)
                    .await;
                // Unregister before publishing so a caller arriving after the send takes the
                // on-disk cache path instead of joining a channel that never sends again.
                drop(guard);
                match res {
                    Ok(size_bytes) => {
                        let lease = self.acquire_snapshot_lease(
                            &snapshot_key,
                            target_path.clone(),
                            size_bytes,
                            req.mode,
                            elapsed_ms(start),
                            false,
                            false,
                        );
                        let _ = tx.send(FlightOutcome::Ready {
                            image_path: target_path,
                            size_bytes,
                        });
                        // Evict any idle snapshots (never evicting this newly leased snapshot).
                        let _ = self.evict_idle_snapshots_at(Instant::now());
                        Ok(lease)
                    }
                    Err(err) => {
                        let _ = tx.send(FlightOutcome::from_error(&err));
                        Err(err)
                    }
                }
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal helper recording snapshot registry entry and returning RAII WorkspaceLease"
    )]
    fn acquire_snapshot_lease(
        &self,
        snapshot_key: &str,
        image_path: PathBuf,
        size_bytes: u64,
        mode: WorkspaceMode,
        workspace_prep_ms: u64,
        cache_hit: bool,
        coalesced: bool,
    ) -> WorkspaceLease {
        let mut snaps = self.inner.snapshots.lock();
        let entry = snaps
            .entry(snapshot_key.to_owned())
            .or_insert_with(|| SnapshotEntry {
                image_path: image_path.clone(),
                size_bytes,
                ref_count: 0,
                last_used_at: Instant::now(),
            });
        entry.image_path.clone_from(&image_path);
        entry.size_bytes = size_bytes;
        entry.ref_count = entry.ref_count.saturating_add(1);
        entry.last_used_at = Instant::now();
        drop(snaps);

        WorkspaceLease {
            image_path,
            mode,
            workspace_prep_ms,
            snapshot_key: Some(snapshot_key.to_owned()),
            cache_hit,
            coalesced,
            registry: Some(Arc::clone(&self.inner)),
        }
    }

    async fn execute_git_prep(
        &self,
        req: &GitWorkspaceRequest,
        _snapshot_key: &str,
        target_path: &Path,
    ) -> Result<u64, WorkspaceError> {
        let permit = Arc::clone(&self.inner.prep_semaphore)
            .acquire_owned()
            .await
            .map_err(|_closed| WorkspaceError::git("workspace prep semaphore closed"))?;

        let auth_header = self
            .resolve_git_auth_header(req.credential_profile.as_deref())
            .await?;

        let repo_hash = req.repo_hash();
        let mirror_lock = {
            let mut locks = self.inner.mirror_locks.lock();
            Arc::clone(
                locks
                    .entry(repo_hash.clone())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        };

        let prep_timeout = self.inner.config.workspace_prep_timeout;
        let fut = async {
            let mirror_guard = mirror_lock.lock_owned().await;
            let in_use = MirrorInUse::mark(Arc::clone(&self.inner), repo_hash.clone());

            let mirror_dir = self.mirror_dir(&repo_hash);
            let sanitized_url = strip_url_credentials(&req.clone_url);
            let req_owned = req.clone();
            let target_owned = target_path.to_path_buf();
            let snapshots_dir = self.inner.config.workspaces_dir.join("snapshots");
            let builder = Arc::clone(&self.inner.builder);
            let max_bytes = self.inner.config.max_workspace_size_bytes;
            let allow_http = self.inner.config.allow_insecure_http_git;
            let deadline = Instant::now() + prep_timeout;

            // The prep permit, mirror lock and in-use mark move into the blocking task: a prep
            // timeout drops this future, but git and mke2fs keep running until the deadline
            // kills them, and the mirror must stay locked and pinned until they are gone.
            let blocking_res = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let _mirror_guard = mirror_guard;
                let _in_use = in_use;
                let auth = auth_header.map(|header| GitAuth::new(header, &sanitized_url));
                let git = GitRun {
                    auth: auth.as_ref(),
                    deadline,
                };
                fetch_into_bare_mirror(&mirror_dir, &sanitized_url, &req_owned, &git)?;
                let mirror_size = compute_dir_size_bytes(&mirror_dir).unwrap_or(0);
                let info = build_sanitized_checkout_snapshot(
                    &mirror_dir,
                    &sanitized_url,
                    &req_owned,
                    &git,
                    &snapshots_dir,
                    &target_owned,
                    builder.as_ref(),
                    max_bytes,
                    allow_http,
                )?;
                Ok::<(u64, u64), WorkspaceError>((info.size_bytes, mirror_size))
            })
            .await
            .map_err(|err| WorkspaceError::git(format!("git workspace prep panicked: {err}")))?;

            let (snapshot_size, mirror_size) = blocking_res?;
            self.record_mirror_usage(&repo_hash, mirror_size);
            let _ = self.evict_idle_mirrors();
            Ok(snapshot_size)
        };

        tokio::time::timeout(prep_timeout, fut)
            .await
            .map_err(|_elapsed| {
                WorkspaceError::timeout(format!(
                    "workspace preparation for '{}' exceeded workspace_prep_timeout ({prep_timeout:?})",
                    req.repo
                ))
            })?
    }

    fn record_mirror_usage(&self, repo_hash: &str, size_bytes: u64) {
        let mirror_dir = self.mirror_dir(repo_hash);
        let mut mirrors = self.inner.mirrors.lock();
        mirrors.insert(
            repo_hash.to_owned(),
            MirrorEntry {
                mirror_dir,
                size_bytes,
                last_used_at: Instant::now(),
                in_use: false,
            },
        );
    }

    async fn resolve_git_auth_header(
        &self,
        profile_name: Option<&str>,
    ) -> Result<Option<String>, WorkspaceError> {
        let Some(name) = profile_name else {
            return Ok(None);
        };
        let Some(resolver) = &self.inner.credentials else {
            return Err(WorkspaceError::invalid_input(format!(
                "workspace requests credential profile '{name}' but no CredentialResolver is configured"
            )));
        };
        let profile = resolver.resolve(name).await?;
        Ok(profile_to_git_extra_header(&profile))
    }
}

enum FlightRole {
    Leader(broadcast::Sender<FlightOutcome>),
    Follower(broadcast::Receiver<FlightOutcome>),
}

struct InFlightGuard {
    inner: Arc<WorkspaceCacheInner>,
    key: String,
    tx: broadcast::Sender<FlightOutcome>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut map = self.inner.in_flight.lock();
        if map
            .get(&self.key)
            .is_some_and(|current| current.same_channel(&self.tx))
        {
            map.remove(&self.key);
        }
    }
}

/// Pins a bare mirror against eviction for as long as git runs against it.
struct MirrorInUse {
    inner: Arc<WorkspaceCacheInner>,
    repo_hash: String,
}

impl MirrorInUse {
    fn mark(inner: Arc<WorkspaceCacheInner>, repo_hash: String) -> Self {
        set_mirror_in_use(&inner, &repo_hash, true);
        Self { inner, repo_hash }
    }
}

impl Drop for MirrorInUse {
    fn drop(&mut self) {
        set_mirror_in_use(&self.inner, &self.repo_hash, false);
    }
}

fn set_mirror_in_use(inner: &WorkspaceCacheInner, repo_hash: &str, in_use: bool) {
    let mut mirrors = inner.mirrors.lock();
    if let Some(entry) = mirrors.get_mut(repo_hash) {
        entry.in_use = in_use;
        entry.last_used_at = Instant::now();
    }
}

/// Credential header for one repository, scoped so git and git-lfs only send it to that host.
struct GitAuth {
    header: String,
    scope_url: String,
    lfs_url: String,
}

impl GitAuth {
    fn new(header: String, sanitized_url: &str) -> Self {
        let scope_url = Url::parse(sanitized_url).map_or_else(
            |_err| sanitized_url.to_owned(),
            |url| {
                let host = url.host_str().unwrap_or_default();
                match url.port() {
                    Some(port) => format!("{}://{host}:{port}/", url.scheme()),
                    None => format!("{}://{host}/", url.scheme()),
                }
            },
        );
        let lfs_url = format!("{}/info/lfs", sanitized_url.trim_end_matches('/'));
        Self {
            header,
            scope_url,
            lfs_url,
        }
    }

    /// `GIT_CONFIG_*` environment entries carrying the scoped header and the pinned LFS endpoint.
    ///
    /// Environment config outranks a repository's `.lfsconfig`, so a checked-out tree cannot
    /// redirect the credential to another LFS server.
    fn config_env(&self) -> [(String, String); 5] {
        [
            ("GIT_CONFIG_COUNT".to_owned(), "2".to_owned()),
            (
                "GIT_CONFIG_KEY_0".to_owned(),
                format!("http.{}.extraHeader", self.scope_url),
            ),
            ("GIT_CONFIG_VALUE_0".to_owned(), self.header.clone()),
            ("GIT_CONFIG_KEY_1".to_owned(), "lfs.url".to_owned()),
            ("GIT_CONFIG_VALUE_1".to_owned(), self.lfs_url.clone()),
        ]
    }
}

/// Settings shared by every git invocation of one Workspace preparation.
#[derive(Clone, Copy)]
struct GitRun<'a> {
    auth: Option<&'a GitAuth>,
    deadline: Instant,
}

impl GitRun<'_> {
    fn without_auth(self) -> Self {
        Self {
            auth: None,
            deadline: self.deadline,
        }
    }
}

fn profile_to_git_extra_header(profile: &ResolvedProfile) -> Option<String> {
    match profile {
        ResolvedProfile::GithubApp { token, .. } => {
            let raw = String::from_utf8_lossy(token.expose_bytes());
            let encoded = STANDARD.encode(format!("x-access-token:{raw}"));
            Some(format!("Authorization: Basic {encoded}"))
        }
        ResolvedProfile::GitlabToken { token, .. } => {
            let raw = String::from_utf8_lossy(token.expose_bytes());
            let encoded = STANDARD.encode(format!("oauth2:{raw}"));
            Some(format!("Authorization: Basic {encoded}"))
        }
        ResolvedProfile::StaticHeader {
            header,
            prefix,
            secret,
            ..
        } => {
            let raw = String::from_utf8_lossy(secret.expose_bytes());
            let val = match prefix {
                Some(p) => format!("{p}{raw}"),
                None => raw.into_owned(),
            };
            Some(format!("{header}: {val}"))
        }
        ResolvedProfile::StaticToken { secret } => {
            let raw = String::from_utf8_lossy(secret.expose_bytes());
            Some(format!("Authorization: Bearer {raw}"))
        }
        ResolvedProfile::HmacSecret { .. } => None,
    }
}

fn validate_git_request(
    req: &GitWorkspaceRequest,
    allow_insecure_http_git: bool,
) -> Result<(), WorkspaceError> {
    if req.repo.trim().is_empty() {
        return Err(WorkspaceError::invalid_input(
            "git workspace 'repo' must not be empty",
        ));
    }
    validate_commit_sha("base_sha", &req.base_sha)?;
    validate_commit_sha("head_sha", &req.head_sha)?;

    let parsed = Url::parse(&req.clone_url).map_err(|err| {
        WorkspaceError::invalid_input(format!(
            "invalid git clone_url '{}': {err}",
            strip_url_credentials(&req.clone_url)
        ))
    })?;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_insecure_http_git => {}
        other => {
            return Err(WorkspaceError::policy_violation(format!(
                "disallowed git clone_url scheme '{other}' (only https is permitted)"
            )));
        }
    }
    if parsed.host_str().is_none() {
        return Err(WorkspaceError::invalid_input(
            "git clone_url must include a host",
        ));
    }

    for sparse in &req.sparse_paths {
        if sparse.is_empty()
            || sparse.starts_with('/')
            || sparse.starts_with('-')
            || sparse.contains("..")
            || sparse.contains('\\')
            || sparse.contains('\0')
        {
            return Err(WorkspaceError::invalid_path(format!(
                "invalid sparse_paths entry '{sparse}'"
            )));
        }
    }
    Ok(())
}

/// Accepts only full object ids (SHA-1 or SHA-256) in lowercase hex, exactly as git prints them.
///
/// Abbreviated ids cannot be fetched by want, and case or whitespace variants would alias the
/// snapshot cache key while git itself rejects them.
fn validate_commit_sha(field: &str, sha: &str) -> Result<(), WorkspaceError> {
    let full_length = sha.len() == 40 || sha.len() == 64;
    if !full_length || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(WorkspaceError::invalid_input(format!(
            "invalid git {field} '{sha}': expected a full 40 or 64 character lowercase hex object id"
        )));
    }
    Ok(())
}

fn fetch_into_bare_mirror(
    mirror_dir: &Path,
    sanitized_url: &str,
    req: &GitWorkspaceRequest,
    git: &GitRun<'_>,
) -> Result<(), WorkspaceError> {
    if !mirror_dir.join("HEAD").exists() {
        fs::create_dir_all(mirror_dir)?;
        run_hardened_git(
            None,
            &["init", "--bare", mirror_dir.to_string_lossy().as_ref()],
            &git.without_auth(),
            true,
        )?;
    }

    let git_dir_str = mirror_dir.to_string_lossy().into_owned();
    let mut fetch_args: Vec<String> = vec![
        "--git-dir".to_owned(),
        git_dir_str.clone(),
        "fetch".to_owned(),
        "--no-tags".to_owned(),
    ];
    if let Some(depth) = req.depth
        && depth > 0
    {
        fetch_args.push(format!("--depth={depth}"));
    }
    fetch_args.push(sanitized_url.to_owned());
    fetch_args.push(req.head_sha.clone());
    fetch_args.push(req.base_sha.clone());

    let fetch_refs: Vec<&str> = fetch_args.iter().map(String::as_str).collect();
    if run_hardened_git(None, &fetch_refs, git, true).is_err() {
        // Fallback: fetch all heads/tags when server does not allow direct SHA-in-want.
        let mut fallback: Vec<String> = vec![
            "--git-dir".to_owned(),
            git_dir_str.clone(),
            "fetch".to_owned(),
            "--no-tags".to_owned(),
        ];
        if let Some(depth) = req.depth
            && depth > 0
        {
            fallback.push(format!("--depth={depth}"));
        }
        fallback.push(sanitized_url.to_owned());
        fallback.push("+refs/heads/*:refs/heads/*".to_owned());
        let fallback_refs: Vec<&str> = fallback.iter().map(String::as_str).collect();
        run_hardened_git(None, &fallback_refs, git, true)?;
    }

    // Ensure merge-base of base_sha..head_sha is present, deepening shallow mirrors as needed.
    ensure_merge_base_in_mirror(mirror_dir, sanitized_url, req, git)?;
    Ok(())
}

/// Successive `--deepen` steps tried before a full `--unshallow`: most PR merge-bases sit within a
/// few dozen commits, and each step multiplies the history fetched by four.
const MERGE_BASE_DEEPEN_STEPS: [u32; 3] = [32, 128, 512];

fn ensure_merge_base_in_mirror(
    mirror_dir: &Path,
    sanitized_url: &str,
    req: &GitWorkspaceRequest,
    git: &GitRun<'_>,
) -> Result<(), WorkspaceError> {
    let git_dir_str = mirror_dir.to_string_lossy().into_owned();
    if git_merge_base_exists(&git_dir_str, &req.base_sha, &req.head_sha, git) {
        return Ok(());
    }

    // Progressively deepen shallow history until merge-base is reachable.
    for deepen in MERGE_BASE_DEEPEN_STEPS {
        if !mirror_dir.join("shallow").exists() {
            break;
        }
        let deepen_arg = format!("--deepen={deepen}");
        let args = [
            "--git-dir",
            git_dir_str.as_str(),
            "fetch",
            "--no-tags",
            deepen_arg.as_str(),
            sanitized_url,
            req.head_sha.as_str(),
            req.base_sha.as_str(),
        ];
        let _ = run_hardened_git(None, &args, git, true);
        if git_merge_base_exists(&git_dir_str, &req.base_sha, &req.head_sha, git) {
            return Ok(());
        }
    }

    // Final unshallow fallback if merge-base is deeper than incremental deepens.
    if mirror_dir.join("shallow").exists() {
        let args = [
            "--git-dir",
            git_dir_str.as_str(),
            "fetch",
            "--no-tags",
            "--unshallow",
            sanitized_url,
            req.head_sha.as_str(),
            req.base_sha.as_str(),
        ];
        if run_hardened_git(None, &args, git, true).is_err() {
            let fallback = [
                "--git-dir",
                git_dir_str.as_str(),
                "fetch",
                "--no-tags",
                "--unshallow",
                sanitized_url,
                "+refs/heads/*:refs/heads/*",
            ];
            let _ = run_hardened_git(None, &fallback, git, true);
        }
    }

    if !git_merge_base_exists(&git_dir_str, &req.base_sha, &req.head_sha, git) {
        return Err(WorkspaceError::git(format!(
            "unable to locate merge-base between base_sha '{}' and head_sha '{}' in mirror",
            req.base_sha, req.head_sha
        )));
    }
    Ok(())
}

fn git_merge_base_exists(git_dir: &str, base_sha: &str, head_sha: &str, git: &GitRun<'_>) -> bool {
    run_hardened_git(
        None,
        &["--git-dir", git_dir, "merge-base", base_sha, head_sha],
        &git.without_auth(),
        true,
    )
    .is_ok()
}

#[expect(
    clippy::too_many_arguments,
    reason = "self-contained checkout, sanitization, policy validation, and block build pipeline"
)]
fn build_sanitized_checkout_snapshot(
    mirror_dir: &Path,
    sanitized_url: &str,
    req: &GitWorkspaceRequest,
    git: &GitRun<'_>,
    snapshots_dir: &Path,
    target_image: &Path,
    builder: &dyn BlockImageBuilder,
    max_workspace_size_bytes: u64,
    allow_insecure_http_git: bool,
) -> Result<crate::block_builder::BlockImageInfo, WorkspaceError> {
    let checkout_tmp = TempDir::new_in(snapshots_dir)?;
    let checkout_dir = checkout_tmp.path().join("workspace");
    fs::create_dir_all(&checkout_dir)?;
    let local = git.without_auth();

    run_hardened_git(Some(&checkout_dir), &["init", "-b", "main"], &local, true)?;

    // Copy object store and refs from local bare mirror directly into checkout/.git so the
    // snapshot is 100% self-contained (no host alternates) and never spawns a local shell transport.
    copy_mirror_objects_into_checkout(mirror_dir, &checkout_dir.join(".git"))?;

    // Record offline refs for deterministic `git diff $MICRO_AGENTS_BASE_SHA...HEAD`.
    run_hardened_git(
        Some(&checkout_dir),
        &[
            "update-ref",
            "refs/micro-agents/base",
            req.base_sha.as_str(),
        ],
        &local,
        true,
    )?;
    run_hardened_git(
        Some(&checkout_dir),
        &[
            "update-ref",
            "refs/micro-agents/head",
            req.head_sha.as_str(),
        ],
        &local,
        true,
    )?;

    // Optional sparse checkout configuration prior to checkout.
    if !req.sparse_paths.is_empty() {
        run_hardened_git(
            Some(&checkout_dir),
            &["sparse-checkout", "init", "--no-cone"],
            &local,
            true,
        )?;
        let mut args = vec!["sparse-checkout", "set", "--no-cone", "--"];
        for p in &req.sparse_paths {
            args.push(p.as_str());
        }
        run_hardened_git(Some(&checkout_dir), &args, &local, true)?;
    }

    // Checkout detached HEAD at head_sha (skipping LFS smudge unless opt-in).
    run_hardened_git(
        Some(&checkout_dir),
        &["checkout", "--detach", req.head_sha.as_str()],
        &local,
        !req.lfs,
    )?;

    // Opt-in same-host HTTPS submodules.
    if req.submodules == SubmodulePolicy::SameHostHttps
        && checkout_dir.join(".gitmodules").is_file()
    {
        validate_gitmodules_same_host(
            &checkout_dir,
            sanitized_url,
            allow_insecure_http_git,
            &local,
        )?;
        run_hardened_git(
            Some(&checkout_dir),
            &[
                "submodule",
                "update",
                "--init",
                "--recursive",
                "--depth",
                "1",
            ],
            git,
            !req.lfs,
        )?;
    }

    // Opt-in git-lfs smudge pull.
    if req.lfs {
        run_hardened_git(Some(&checkout_dir), &["lfs", "pull"], git, false)?;
    }

    // Sanitize .git metadata: strip hooks, embedded credentials, host paths, and dangerous hooks/config.
    sanitize_checkout_git_metadata(&checkout_dir, sanitized_url)?;

    // Enforce max_workspace_size_bytes before building the block image.
    let tree_bytes = compute_dir_size_bytes(&checkout_dir)?;
    if tree_bytes > max_workspace_size_bytes {
        return Err(WorkspaceError::quota_exceeded(format!(
            "prepared workspace '{}' ({tree_bytes} bytes) exceeds max_workspace_size ({max_workspace_size_bytes} bytes)",
            req.repo
        )));
    }

    builder.build_ro_image(&checkout_dir, target_image, max_workspace_size_bytes)
}

fn validate_gitmodules_same_host(
    checkout_dir: &Path,
    parent_url: &str,
    allow_insecure_http_git: bool,
    git: &GitRun<'_>,
) -> Result<(), WorkspaceError> {
    let parent = Url::parse(parent_url)
        .map_err(|err| WorkspaceError::invalid_input(format!("invalid parent URL: {err}")))?;
    let parent_host = parent
        .host_str()
        .ok_or_else(|| WorkspaceError::invalid_input("parent clone_url missing host"))?;
    let parent_port = parent.port_or_known_default();

    let raw = run_hardened_git(
        Some(checkout_dir),
        &[
            "config",
            "--file",
            ".gitmodules",
            "--get-regexp",
            r"^submodule\..*\.url$",
        ],
        git,
        true,
    )?;

    for line in raw.lines() {
        let Some((_key, url_str)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let url_str = url_str.trim();
        let sub_url = Url::parse(url_str).map_err(|_parse_err| {
            WorkspaceError::policy_violation(format!(
                "submodule URL '{url_str}' must be an absolute same-host HTTPS URL"
            ))
        })?;

        let scheme_ok = sub_url.scheme() == "https"
            || (allow_insecure_http_git && sub_url.scheme() == "http" && parent.scheme() == "http");
        if !scheme_ok {
            return Err(WorkspaceError::policy_violation(format!(
                "submodule URL '{url_str}' uses disallowed scheme '{}' (same-host HTTPS required)",
                sub_url.scheme()
            )));
        }

        let same_host = sub_url
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case(parent_host));
        let same_port = sub_url.port_or_known_default() == parent_port;
        if !same_host || !same_port {
            return Err(WorkspaceError::policy_violation(format!(
                "submodule URL '{url_str}' host does not match parent repository host '{parent_host}'"
            )));
        }
    }
    Ok(())
}

fn copy_mirror_objects_into_checkout(
    mirror_dir: &Path,
    checkout_git_dir: &Path,
) -> Result<(), WorkspaceError> {
    let mirror_objects = mirror_dir.join("objects");
    if mirror_objects.is_dir() {
        copy_dir_recursive(&mirror_objects, &checkout_git_dir.join("objects"))?;
    }
    let shallow_file = mirror_dir.join("shallow");
    if shallow_file.is_file() {
        fs::copy(&shallow_file, checkout_git_dir.join("shallow"))?;
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), WorkspaceError> {
    fs::create_dir_all(dst)?;
    for entry_res in WalkDir::new(src).follow_links(false) {
        let entry = entry_res.map_err(|err| WorkspaceError::from(std::io::Error::other(err)))?;
        let Ok(rel) = entry.path().strip_prefix(src) else {
            continue;
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry.file_type().is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn sanitize_checkout_git_metadata(
    checkout_dir: &Path,
    sanitized_url: &str,
) -> Result<(), WorkspaceError> {
    let git_dir = checkout_dir.join(".git");

    // 1. Strip .git/hooks and any nested submodule hooks completely.
    for entry_res in WalkDir::new(&git_dir).follow_links(false) {
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry.file_type().is_dir() && entry.file_name() == "hooks" {
            fs::remove_dir_all(entry.path())?;
        }
    }

    // 2. Remove FETCH_HEAD (which records the host bare mirror path).
    let fetch_head = git_dir.join("FETCH_HEAD");
    if fetch_head.exists() {
        let _ = fs::remove_file(&fetch_head);
    }

    // 3. Rewrite .git/config cleanly: strip dangerous config keys & credentials, set sanitized origin.
    let config_path = git_dir.join("config");
    let mut clean_config = String::from(
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n\tlogallrefupdates = false\n\tsyms = false\n",
    );
    // Preserve sparse checkout indicator if present so git status works cleanly offline.
    if git_dir.join("info").join("sparse-checkout").exists() {
        clean_config.push_str("\tsparseCheckout = true\n");
    }
    let _ = writeln!(clean_config, "[remote \"origin\"]\n\turl = {sanitized_url}");
    fs::write(&config_path, clean_config)?;

    Ok(())
}

/// Poll interval while waiting for a host git process to exit before its deadline.
const GIT_WAIT_POLL: Duration = Duration::from_millis(50);

fn run_hardened_git(
    cwd: Option<&Path>,
    args: &[&str],
    git: &GitRun<'_>,
    skip_lfs_smudge: bool,
) -> Result<String, WorkspaceError> {
    let mut cmd = Command::new("git");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.args([
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.symlinks=false",
    ]);
    cmd.args(args);
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    if skip_lfs_smudge {
        cmd.env("GIT_LFS_SKIP_SMUDGE", "1");
    }
    if let Some(auth) = git.auth {
        // Inject auth strictly through ephemeral process environment variables so credentials
        // are never written into .git/config or exposed on the command line.
        cmd.envs(auth.config_env());
    }

    let output = wait_with_deadline(cmd, git.deadline, args)?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(WorkspaceError::git(format!(
            "git {:?} failed ({}): {}",
            args.first().copied().unwrap_or(""),
            output.status,
            stderr.trim()
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Runs `cmd` to completion, killing it once `deadline` passes.
fn wait_with_deadline(
    mut cmd: Command,
    deadline: Instant,
    args: &[&str],
) -> Result<std::process::Output, WorkspaceError> {
    use std::io::Read as _;
    use std::process::Stdio;

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| WorkspaceError::git(format!("failed spawning host git: {err}")))?;

    let drain = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        })
    };
    let stdout = drain(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
    );
    let stderr = drain(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
    );

    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(WorkspaceError::timeout(format!(
                "git {:?} killed after exceeding workspace_prep_timeout",
                args.first().copied().unwrap_or("")
            )));
        }
        std::thread::sleep(GIT_WAIT_POLL);
    };

    Ok(std::process::Output {
        status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    })
}

fn scan_existing_snapshots(dir: &Path, now: Instant) -> BTreeMap<String, SnapshotEntry> {
    let mut out = BTreeMap::new();
    let Ok(read_dir) = fs::read_dir(dir) else {
        return out;
    };
    for entry_res in read_dir.flatten() {
        let path = entry_res.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(key) = name.strip_suffix(".ext4")
            && !name.starts_with(".tmp.")
            && let Ok(meta) = fs::metadata(&path)
        {
            out.insert(
                key.to_owned(),
                SnapshotEntry {
                    image_path: path,
                    size_bytes: meta.len(),
                    ref_count: 0,
                    last_used_at: now,
                },
            );
        }
    }
    out
}

fn scan_existing_mirrors(dir: &Path, now: Instant) -> BTreeMap<String, MirrorEntry> {
    let mut out = BTreeMap::new();
    let Ok(read_dir) = fs::read_dir(dir) else {
        return out;
    };
    for entry_res in read_dir.flatten() {
        let path = entry_res.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(hash) = name.strip_suffix(".git") {
            let size_bytes = compute_dir_size_bytes(&path).unwrap_or(0);
            out.insert(
                hash.to_owned(),
                MirrorEntry {
                    mirror_dir: path,
                    size_bytes,
                    last_used_at: now,
                    in_use: false,
                },
            );
        }
    }
    out
}

/// Strips any embedded `user:pass@` authority credentials from a URL string.
#[must_use]
pub fn strip_url_credentials(raw: &str) -> String {
    if let Ok(mut parsed) = Url::parse(raw)
        && (!parsed.username().is_empty() || parsed.password().is_some())
    {
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        return parsed.into();
    }
    raw.to_owned()
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_credentials_are_scoped_to_the_clone_host_and_pin_the_lfs_endpoint() {
        let auth = GitAuth::new(
            "Authorization: Basic abc".to_owned(),
            "https://git.example.com:8443/acme/repo.git",
        );
        let env: BTreeMap<String, String> = auth.config_env().into_iter().collect();

        assert_eq!(env["GIT_CONFIG_COUNT"], "2");
        assert_eq!(
            env["GIT_CONFIG_KEY_0"],
            "http.https://git.example.com:8443/.extraHeader"
        );
        assert_eq!(env["GIT_CONFIG_VALUE_0"], "Authorization: Basic abc");
        assert_eq!(env["GIT_CONFIG_KEY_1"], "lfs.url");
        assert_eq!(
            env["GIT_CONFIG_VALUE_1"],
            "https://git.example.com:8443/acme/repo.git/info/lfs"
        );
    }

    #[test]
    fn commit_shas_must_be_full_lowercase_object_ids() {
        let sha1 = "0123456789abcdef0123456789abcdef01234567";
        let sha256 = "0123456789abcdef".repeat(4);
        validate_commit_sha("head_sha", sha1).unwrap();
        validate_commit_sha("head_sha", &sha256).unwrap();

        for bad in [
            "0123456",
            &sha1.to_uppercase(),
            &format!(" {sha1}"),
            &format!("{sha1}\n"),
            "g123456789abcdef0123456789abcdef01234567",
        ] {
            let err = validate_commit_sha("head_sha", bad).unwrap_err();
            assert!(err.is_invalid_input(), "{bad:?}: {err}");
        }
    }

    #[test]
    fn git_processes_past_their_deadline_are_killed() {
        let mut quick = Command::new("git");
        quick.arg("--version");
        let ok = wait_with_deadline(
            quick,
            Instant::now() + Duration::from_secs(30),
            &["--version"],
        );
        assert!(ok.unwrap().status.success());

        let expired = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        let mut hang = Command::new("git");
        hang.args(["-c", "alias.hang=!sleep 30", "hang"]);
        let err = wait_with_deadline(hang, expired, &["hang"]).unwrap_err();
        assert!(err.is_timeout(), "{err}");
    }
}
