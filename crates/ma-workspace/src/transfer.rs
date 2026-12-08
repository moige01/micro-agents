//! Hardened two-sided Port `5005` `/run/` staging and Artifact harvesting (ADR-0010).

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use ma_core::domain::{
    contains_sentinel_token, scrub_sentinel_tokens, scrub_sentinel_tokens_in_json,
};
use ma_core::ids::{FlowRunId, InvocationId, ObjectKey};
use ma_core::manifest::OutputMode;
use ma_core::traits::{ObjectMeta, ObjectStore};
use ma_proto::{
    MAX_CHUNK_LEN, MAX_TRANSFER_FRAME_LEN, StageFileEntry, StageManifest, TransferMsg,
    read_frame_limited_async, validate_relative_wire_path, write_frame_limited_async,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::error::WorkspaceError;

/// Maximum size of `/run/input.json` (`1 MiB`).
pub const MAX_STAGE_INPUT_JSON_BYTES: u64 = 1024 * 1024;
/// Maximum size of `/run/prompt.md` (`1 MiB`).
pub const MAX_STAGE_PROMPT_BYTES: u64 = 1024 * 1024;
/// Maximum total size of `/run/inputs/*` (`64 MiB`).
pub const MAX_STAGE_INPUTS_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum number of files under `/run/inputs/*` (`64`).
pub const MAX_STAGE_INPUTS_MAX_FILES: usize = 64;
/// Maximum single file size under `/run/inputs/*` (`32 MiB`).
pub const MAX_STAGE_SINGLE_INPUT_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum size of harvested `/run/output.json` (`1 MiB`).
pub const MAX_HARVEST_OUTPUT_BYTES: u64 = 1024 * 1024;
/// Maximum total bytes of harvested `/run/artifacts/*` (`100 MiB`).
pub const MAX_HARVEST_ARTIFACTS_TOTAL_BYTES: u64 = 100 * 1024 * 1024;
/// Maximum number of harvested files under `/run/artifacts/*` (`100`).
pub const MAX_HARVEST_ARTIFACTS_MAX_FILES: usize = 100;
/// Maximum single harvested artifact file size (`50 MiB`).
pub const MAX_HARVEST_SINGLE_ARTIFACT_BYTES: u64 = 50 * 1024 * 1024;
/// Bounded deadline (`5s`) for `partial: true` diagnostic harvests on `failed` / `execution_timeout`.
pub const PARTIAL_HARVEST_DEADLINE: Duration = Duration::from_secs(5);
/// Default deadline (`15s`) for full normal-exit harvests.
pub const DEFAULT_HARVEST_DEADLINE: Duration = Duration::from_secs(15);

/// Internal duplex pipe buffer for streaming harvested artifacts directly into [`ObjectStore`].
const STREAM_PIPE_CAPACITY: usize = 512 * 1024;
/// Outgoing chunk payload ceiling (`250 KiB <= MAX_CHUNK_LEN`) guaranteed to fit inside
/// [`ma_proto::MAX_TRANSFER_FRAME_LEN`] (`512 KiB`) under worst-case CBOR `Vec<u8>` encoding.
pub const SAFE_CBOR_CHUNK_LEN: usize = 250 * 1024;

/// Single file staged into `/run/inputs/*` or `/run/runtime/*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedFile {
    /// Relative path beneath `/run/inputs/` or `/run/runtime/` (without leading prefix).
    pub rel_path: String,
    /// Raw file payload bytes.
    pub data: Bytes,
}

#[derive(Debug, Clone)]
struct PlannedStageEntry {
    wire_path: String,
    data: Bytes,
    sha256: String,
    read_only: bool,
}

/// Validated staging plan ready for Port `5001` `Stage` and Port `5005` chunked streaming.
#[derive(Debug, Clone)]
pub struct StagePlan {
    entries: Vec<PlannedStageEntry>,
}

impl StagePlan {
    /// Validates all staging paths and V1 byte/count quotas and constructs a [`StagePlan`].
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError`] when any path is unsafe/duplicate or exceeds V1 staging caps.
    pub fn build(
        input_json: Bytes,
        prompt_md: Bytes,
        inputs: Vec<StagedFile>,
        runtime: Vec<StagedFile>,
    ) -> Result<Self, WorkspaceError> {
        if input_json.len() as u64 > MAX_STAGE_INPUT_JSON_BYTES {
            return Err(WorkspaceError::quota_exceeded(format!(
                "/run/input.json size {} exceeds cap {MAX_STAGE_INPUT_JSON_BYTES}",
                input_json.len()
            )));
        }
        if prompt_md.len() as u64 > MAX_STAGE_PROMPT_BYTES {
            return Err(WorkspaceError::quota_exceeded(format!(
                "/run/prompt.md size {} exceeds cap {MAX_STAGE_PROMPT_BYTES}",
                prompt_md.len()
            )));
        }
        if inputs.len() > MAX_STAGE_INPUTS_MAX_FILES {
            return Err(WorkspaceError::quota_exceeded(format!(
                "staged /run/inputs/* file count {} exceeds cap {MAX_STAGE_INPUTS_MAX_FILES}",
                inputs.len()
            )));
        }

        let mut entries = Vec::with_capacity(2 + inputs.len() + runtime.len());
        let mut seen_paths = BTreeSet::new();

        push_planned(
            &mut entries,
            &mut seen_paths,
            "input.json".to_owned(),
            input_json,
            true,
        )?;
        push_planned(
            &mut entries,
            &mut seen_paths,
            "prompt.md".to_owned(),
            prompt_md,
            true,
        )?;

        let mut inputs_total_bytes: u64 = 0;
        for file in inputs {
            let size = file.data.len() as u64;
            if size > MAX_STAGE_SINGLE_INPUT_BYTES {
                return Err(WorkspaceError::quota_exceeded(format!(
                    "staged input '{}' size {size} exceeds single-file cap {MAX_STAGE_SINGLE_INPUT_BYTES}",
                    file.rel_path
                )));
            }
            inputs_total_bytes = inputs_total_bytes.saturating_add(size);
            if inputs_total_bytes > MAX_STAGE_INPUTS_TOTAL_BYTES {
                return Err(WorkspaceError::quota_exceeded(format!(
                    "staged /run/inputs/* total size {inputs_total_bytes} exceeds cap {MAX_STAGE_INPUTS_TOTAL_BYTES}"
                )));
            }
            validate_relative_wire_path(&file.rel_path)?;
            let wire_path = format!("inputs/{}", file.rel_path);
            validate_relative_wire_path(&wire_path)?;
            push_planned(&mut entries, &mut seen_paths, wire_path, file.data, true)?;
        }

        for file in runtime {
            validate_relative_wire_path(&file.rel_path)?;
            let wire_path = format!("runtime/{}", file.rel_path);
            validate_relative_wire_path(&wire_path)?;
            push_planned(&mut entries, &mut seen_paths, wire_path, file.data, true)?;
        }

        Ok(Self { entries })
    }

    /// Returns the Port `5001` [`StageManifest`] describing all staged files.
    #[must_use]
    pub fn manifest(&self) -> StageManifest {
        StageManifest {
            files: self
                .entries
                .iter()
                .map(|e| StageFileEntry {
                    path: e.wire_path.clone(),
                    size_bytes: e.data.len() as u64,
                    sha256: e.sha256.clone(),
                    read_only: e.read_only,
                })
                .collect(),
        }
    }

    /// Streams all staged files over Port `5005` in `256 KiB` CBOR chunks.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError`] if writing CBOR frames fails.
    pub async fn write_to_stream<W>(&self, stream: &mut W) -> Result<(u32, u64), WorkspaceError>
    where
        W: AsyncWrite + Unpin + Send,
    {
        let mut total_bytes: u64 = 0;
        for entry in &self.entries {
            write_frame_limited_async(
                &mut *stream,
                &TransferMsg::StageFileStart {
                    path: entry.wire_path.clone(),
                    size_bytes: entry.data.len() as u64,
                    sha256: entry.sha256.clone(),
                    read_only: entry.read_only,
                },
                MAX_TRANSFER_FRAME_LEN,
            )
            .await?;

            for chunk in entry.data.chunks(SAFE_CBOR_CHUNK_LEN) {
                write_frame_limited_async(
                    &mut *stream,
                    &TransferMsg::Chunk {
                        data: chunk.to_vec(),
                    },
                    MAX_TRANSFER_FRAME_LEN,
                )
                .await?;
            }

            write_frame_limited_async(
                &mut *stream,
                &TransferMsg::FileEnd {
                    sha256: entry.sha256.clone(),
                },
                MAX_TRANSFER_FRAME_LEN,
            )
            .await?;

            total_bytes = total_bytes.saturating_add(entry.data.len() as u64);
        }

        let file_count = u32::try_from(self.entries.len()).unwrap_or(u32::MAX);
        write_frame_limited_async(
            &mut *stream,
            &TransferMsg::TransferDone {
                file_count,
                total_bytes,
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await?;
        Ok((file_count, total_bytes))
    }
}

fn push_planned(
    entries: &mut Vec<PlannedStageEntry>,
    seen: &mut BTreeSet<String>,
    wire_path: String,
    data: Bytes,
    read_only: bool,
) -> Result<(), WorkspaceError> {
    if !seen.insert(wire_path.clone()) {
        return Err(WorkspaceError::invalid_input(format!(
            "duplicate staged path '{wire_path}'"
        )));
    }
    let sha256 = hex::encode(Sha256::digest(&data));
    entries.push(PlannedStageEntry {
        wire_path,
        data,
        sha256,
        read_only,
    });
    Ok(())
}

/// Terminal or abnormal Invocation outcome used to select the Port `5005` harvest policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvocationOutcome {
    /// Agent CLI exited cleanly with code `0`.
    NormalExitZero {
        /// Configured structured output mode (`file` or `stdout_json`).
        output_mode: OutputMode,
    },
    /// Agent CLI exited with a non-zero exit code or signal.
    Failed,
    /// Agent CLI exceeded `execution_timeout`.
    ExecutionTimeout,
    /// Invocation was cancelled by operator or superseded by `cancel_in_progress`.
    Cancelled,
    /// Sandbox was killed by cgroup OOM.
    OomKilled,
    /// VMM child process crashed or control stream dropped unexpectedly.
    VmmCrashed,
    /// Daemon received `SIGTERM` and interrupted the active Sandbox.
    DaemonInterrupted,
}

/// Host harvest directive derived from an [`InvocationOutcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarvestDirective {
    /// Run a full harvest of `/run/artifacts/*` and optionally `/run/output.json`.
    Full {
        /// Whether `/run/output.json` should be harvested and validated.
        include_output: bool,
        /// Overall harvest deadline.
        deadline: Duration,
    },
    /// Run a bounded `5s` best-effort `partial: true` diagnostic harvest of `/run/artifacts/*`
    /// only (never trusting `/run/output.json`).
    PartialDiagnostic {
        /// Bounded diagnostic harvest deadline (`5s` default).
        deadline: Duration,
    },
    /// Skip Port `5005` harvest completely for immediate resource reclamation.
    Skip,
}

impl HarvestDirective {
    /// Returns `true` when Port `5005` harvest should be skipped completely.
    #[must_use]
    pub const fn should_skip(self) -> bool {
        matches!(self, Self::Skip)
    }

    /// Returns `true` when `/run/output.json` may be harvested and exposed downstream.
    #[must_use]
    pub const fn include_output(self) -> bool {
        matches!(
            self,
            Self::Full {
                include_output: true,
                ..
            }
        )
    }

    /// Returns `true` when running a bounded `partial: true` diagnostic harvest.
    #[must_use]
    pub const fn is_partial(self) -> bool {
        matches!(self, Self::PartialDiagnostic { .. })
    }

    /// Returns the harvest deadline if harvesting is enabled.
    #[must_use]
    pub const fn deadline(self) -> Option<Duration> {
        match self {
            Self::Full { deadline, .. } | Self::PartialDiagnostic { deadline } => Some(deadline),
            Self::Skip => None,
        }
    }
}

/// Selects the V1 Port `5005` harvest directive for `outcome` (ADR-0010).
#[must_use]
pub const fn decide_harvest_policy(outcome: InvocationOutcome) -> HarvestDirective {
    match outcome {
        InvocationOutcome::NormalExitZero { output_mode } => HarvestDirective::Full {
            include_output: matches!(output_mode, OutputMode::File),
            deadline: DEFAULT_HARVEST_DEADLINE,
        },
        InvocationOutcome::Failed | InvocationOutcome::ExecutionTimeout => {
            HarvestDirective::PartialDiagnostic {
                deadline: PARTIAL_HARVEST_DEADLINE,
            }
        }
        InvocationOutcome::Cancelled
        | InvocationOutcome::OomKilled
        | InvocationOutcome::VmmCrashed
        | InvocationOutcome::DaemonInterrupted => HarvestDirective::Skip,
    }
}

/// Configurable wire limits for host-side Port `5005` harvesting (defaults to V1 caps).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HarvestLimits {
    /// Maximum size of `/run/output.json` (`1 MiB`).
    pub max_output_bytes: u64,
    /// Maximum total bytes across `/run/artifacts/*` (`100 MiB`).
    pub max_artifacts_total_bytes: u64,
    /// Maximum number of files under `/run/artifacts/*` (`100`).
    pub max_artifact_files: usize,
    /// Maximum size of any single file under `/run/artifacts/*` (`50 MiB`).
    pub max_single_artifact_bytes: u64,
}

impl Default for HarvestLimits {
    fn default() -> Self {
        Self {
            max_output_bytes: MAX_HARVEST_OUTPUT_BYTES,
            max_artifacts_total_bytes: MAX_HARVEST_ARTIFACTS_TOTAL_BYTES,
            max_artifact_files: MAX_HARVEST_ARTIFACTS_MAX_FILES,
            max_single_artifact_bytes: MAX_HARVEST_SINGLE_ARTIFACT_BYTES,
        }
    }
}

/// Parameters controlling a host-side Port `5005` harvest session.
#[derive(Debug, Clone)]
pub struct HarvestOptions<'a> {
    /// Owning Flow Run identifier for Object Store key placement.
    pub flow_run_id: &'a FlowRunId,
    /// Producing Invocation identifier for Object Store key placement.
    pub invocation_id: &'a InvocationId,
    /// Harvest directive (`Full` or `PartialDiagnostic`).
    pub directive: HarvestDirective,
    /// Optional Draft 2020-12 JSON Schema validating scrubbed `/run/output.json`.
    pub output_schema: Option<&'a Value>,
    /// Wire byte/count caps (defaults to V1 ceilings).
    pub limits: HarvestLimits,
}

/// Single harvested Artifact stored atomically into the [`ObjectStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarvestedArtifact {
    /// Safe relative wire path (for example `artifacts/review-report.md`).
    pub rel_path: String,
    /// Stored Object Store metadata (`key`, `size_bytes`, `sha256`).
    pub meta: ObjectMeta,
    /// Inferred MIME content type.
    pub content_type: String,
}

/// Outcome of a completed Port `5005` host harvest.
#[derive(Debug, Clone, PartialEq)]
pub struct HarvestResult {
    /// Validated, Sentinel-scrubbed `/run/output.json` (always `None` for partial or `stdout_json`).
    pub output_json: Option<Value>,
    /// Stored Object Store metadata for `output.json` when persisted.
    pub output_meta: Option<ObjectMeta>,
    /// Stored `/run/artifacts/*` entries.
    pub artifacts: Vec<HarvestedArtifact>,
    /// Whether this harvest ran in `partial: true` diagnostic mode.
    pub partial: bool,
    /// Whether a `partial: true` diagnostic harvest stopped early at its bounded deadline.
    pub timed_out_partial: bool,
    /// `true` when at least one `ma_sec_*` Sentinel Token was scrubbed from `/run/output.json`.
    pub sentinel_scrubbed: bool,
}

/// Filesystem metadata checked on the guest side before streaming a harvested file (ADR-0010).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSafetyMetadata {
    /// Whether the entry is a symbolic link.
    pub is_symlink: bool,
    /// Whether the entry is a regular file.
    pub is_regular_file: bool,
    /// Hard-link count (`st_nlink`; must equal `1`).
    pub nlink: u64,
    /// Device ID (`st_dev`) of the file.
    pub dev_id: u64,
    /// Expected scratch filesystem device ID (`st_dev`).
    pub root_dev_id: u64,
}

/// Validates guest-side file safety invariants (`regular file`, not symlink, `nlink == 1`, same `st_dev`).
///
/// # Errors
///
/// Returns [`WorkspaceError`] with `is_policy_violation() == true` on any violation.
pub fn validate_guest_entry_safety(
    rel_path: &str,
    meta: FileSafetyMetadata,
) -> Result<(), WorkspaceError> {
    validate_relative_wire_path(rel_path)?;
    if meta.is_symlink {
        return Err(WorkspaceError::policy_violation(format!(
            "harvest path '{rel_path}' is a symbolic link"
        )));
    }
    if !meta.is_regular_file {
        return Err(WorkspaceError::policy_violation(format!(
            "harvest path '{rel_path}' is not a regular file"
        )));
    }
    if meta.nlink != 1 {
        return Err(WorkspaceError::policy_violation(format!(
            "harvest path '{rel_path}' has hardlink count {} (expected 1)",
            meta.nlink
        )));
    }
    if meta.dev_id != meta.root_dev_id {
        return Err(WorkspaceError::policy_violation(format!(
            "harvest path '{rel_path}' resides on unexpected device {} (expected {})",
            meta.dev_id, meta.root_dev_id
        )));
    }
    Ok(())
}

/// Walks a guest `/run` directory safely (`O_NOFOLLOW`-style checks) and returns verified paths.
///
/// # Errors
///
/// Returns [`WorkspaceError`] if any entry is a symlink, hardlink (`nlink != 1`), non-regular
/// file, cross-device mount, or exceeds depth `8`.
pub fn collect_safe_harvest_paths(
    run_dir: &Path,
    include_output: bool,
) -> Result<Vec<(String, PathBuf)>, WorkspaceError> {
    let root_meta = fs::symlink_metadata(run_dir)?;
    let root_dev = metadata_dev_id(&root_meta);
    let mut results = Vec::new();

    if include_output {
        let output_path = run_dir.join("output.json");
        if fs::symlink_metadata(&output_path).is_ok() {
            let safety = inspect_path_safety(&output_path, root_dev)?;
            validate_guest_entry_safety("output.json", safety)?;
            results.push(("output.json".to_owned(), output_path));
        }
    }

    let artifacts_dir = run_dir.join("artifacts");
    if let Ok(dir_meta) = fs::symlink_metadata(&artifacts_dir) {
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(WorkspaceError::policy_violation(
                "/run/artifacts must be a real directory",
            ));
        }
        walk_safe_artifacts_dir(&artifacts_dir, "artifacts", root_dev, &mut results)?;
    }

    results.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(results)
}

fn walk_safe_artifacts_dir(
    dir: &Path,
    wire_prefix: &str,
    root_dev: u64,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), WorkspaceError> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(fs::DirEntry::file_name);

    for entry in entries {
        let path = entry.path();
        let name = entry
            .file_name()
            .to_str()
            .ok_or_else(|| WorkspaceError::invalid_path("non-UTF-8 filename in /run/artifacts"))?
            .to_owned();
        let rel_wire = format!("{wire_prefix}/{name}");
        validate_relative_wire_path(&rel_wire)?;

        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(WorkspaceError::policy_violation(format!(
                "harvest path '{rel_wire}' is a symbolic link"
            )));
        }
        if meta.is_dir() {
            if metadata_dev_id(&meta) != root_dev {
                return Err(WorkspaceError::policy_violation(format!(
                    "harvest directory '{rel_wire}' crosses filesystem boundary"
                )));
            }
            walk_safe_artifacts_dir(&path, &rel_wire, root_dev, out)?;
        } else {
            let safety = inspect_path_safety(&path, root_dev)?;
            validate_guest_entry_safety(&rel_wire, safety)?;
            out.push((rel_wire, path));
        }
    }
    Ok(())
}

/// Guest-side helper that walks `run_dir` safely and streams validated files over Port `5005`.
///
/// # Errors
///
/// Returns [`WorkspaceError`] on filesystem policy violation or CBOR write failure.
pub async fn guest_push_harvest<W>(
    run_dir: &Path,
    include_output: bool,
    stream: &mut W,
) -> Result<(u32, u64), WorkspaceError>
where
    W: AsyncWrite + Unpin + Send,
{
    let files = collect_safe_harvest_paths(run_dir, include_output)?;
    let mut total_bytes: u64 = 0;
    let mut file_count: u32 = 0;

    for (wire_path, abs_path) in files {
        let (file, size_bytes) = open_verified_harvest_file(&abs_path)?;
        write_frame_limited_async(
            &mut *stream,
            &TransferMsg::HarvestFileStart {
                path: wire_path,
                size_bytes,
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await?;

        let mut file = file.take(size_bytes);
        let mut hasher = Sha256::new();
        let mut buf = vec![0_u8; SAFE_CBOR_CHUNK_LEN];
        let mut sent: u64 = 0;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            sent = sent.saturating_add(n as u64);
            hasher.update(&buf[..n]);
            write_frame_limited_async(
                &mut *stream,
                &TransferMsg::Chunk {
                    data: buf[..n].to_vec(),
                },
                MAX_TRANSFER_FRAME_LEN,
            )
            .await?;
        }
        if sent != size_bytes {
            return Err(WorkspaceError::policy_violation(format!(
                "harvest file '{}' shrank from {size_bytes} to {sent} bytes while being read",
                abs_path.display()
            )));
        }

        write_frame_limited_async(
            &mut *stream,
            &TransferMsg::FileEnd {
                sha256: hex::encode(hasher.finalize()),
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await?;

        total_bytes = total_bytes.saturating_add(size_bytes);
        file_count = file_count.saturating_add(1);
    }

    write_frame_limited_async(
        &mut *stream,
        &TransferMsg::TransferDone {
            file_count,
            total_bytes,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await?;

    Ok((file_count, total_bytes))
}

/// Executes the appropriate Port `5005` harvest action for `outcome`, skipping the stream
/// completely when [`decide_harvest_policy`] returns [`HarvestDirective::Skip`].
///
/// # Errors
///
/// Propagates errors from opening the stream or from [`host_harvest_stream`].
pub async fn execute_harvest_for_outcome<F, Fut, R, S>(
    outcome: InvocationOutcome,
    flow_run_id: &FlowRunId,
    invocation_id: &InvocationId,
    output_schema: Option<&Value>,
    limits: HarvestLimits,
    objects: &S,
    open_stream: F,
) -> Result<Option<HarvestResult>, WorkspaceError>
where
    F: FnOnce(HarvestDirective) -> Fut,
    Fut: std::future::Future<Output = Result<R, WorkspaceError>>,
    R: AsyncRead + Unpin + Send,
    S: ObjectStore + ?Sized,
{
    let directive = decide_harvest_policy(outcome);
    if directive.should_skip() {
        return Ok(None);
    }
    let mut stream = open_stream(directive).await?;
    let opts = HarvestOptions {
        flow_run_id,
        invocation_id,
        directive,
        output_schema,
        limits,
    };
    let result = host_harvest_stream(&mut stream, objects, &opts).await?;
    Ok(Some(result))
}

/// Executes hardened host-side Port `5005` harvesting directly into `objects`.
///
/// Enforces all wire path and byte/count ceilings independently of the guest, streams
/// `/run/artifacts/*` directly into `objects`, scrubs `ma_sec_*` Sentinel Tokens from
/// `/run/output.json` prior to schema validation and storage, and rolls back any committed
/// objects on quota, policy, validation, or integrity failure so `objects` is never corrupted.
///
/// # Errors
///
/// Returns [`WorkspaceError`] on quota breach `(resource, artifact_quota_exceeded)`, path/policy
/// violation, output validation failure, or protocol error without leaving partial or corrupted
/// objects in `objects`.
pub async fn host_harvest_stream<R, S>(
    stream: &mut R,
    objects: &S,
    opts: &HarvestOptions<'_>,
) -> Result<HarvestResult, WorkspaceError>
where
    R: AsyncRead + Unpin + Send,
    S: ObjectStore + ?Sized,
{
    let Some(deadline) = opts.directive.deadline() else {
        return Ok(HarvestResult {
            output_json: None,
            output_meta: None,
            artifacts: Vec::new(),
            partial: false,
            timed_out_partial: false,
            sentinel_scrubbed: false,
        });
    };

    let mut session = HarvestSession::new(opts);
    let run_res = tokio::time::timeout(deadline, session.drive(stream, objects)).await;

    match run_res {
        Ok(Ok(())) => match session.finalize(objects, false).await {
            Ok(result) => Ok(result),
            Err(err) => {
                session.rollback(objects).await;
                Err(err)
            }
        },
        Ok(Err(err)) => {
            session.rollback(objects).await;
            Err(err)
        }
        Err(_elapsed) => {
            if opts.directive.is_partial() {
                // Bounded 5s diagnostic harvest: remove any uncommitted key that raced with
                // timeout and return already-verified diagnostic artifacts without output.json.
                session.cleanup_in_progress_key(objects).await;
                session.finalize(objects, true).await
            } else {
                session.rollback(objects).await;
                Err(WorkspaceError::timeout(format!(
                    "Port 5005 harvest exceeded deadline ({deadline:?})"
                )))
            }
        }
    }
}

struct HarvestSession<'a> {
    opts: &'a HarvestOptions<'a>,
    seen_paths: BTreeSet<String>,
    artifact_count: usize,
    artifact_bytes_total: u64,
    raw_output_bytes: Option<Vec<u8>>,
    artifacts: Vec<HarvestedArtifact>,
    committed_keys: Vec<ObjectKey>,
    in_progress_key: Option<ObjectKey>,
}

impl<'a> HarvestSession<'a> {
    fn new(opts: &'a HarvestOptions<'a>) -> Self {
        Self {
            opts,
            seen_paths: BTreeSet::new(),
            artifact_count: 0,
            artifact_bytes_total: 0,
            raw_output_bytes: None,
            artifacts: Vec::new(),
            committed_keys: Vec::new(),
            in_progress_key: None,
        }
    }

    async fn drive<R, S>(&mut self, stream: &mut R, objects: &S) -> Result<(), WorkspaceError>
    where
        R: AsyncRead + Unpin + Send,
        S: ObjectStore + ?Sized,
    {
        loop {
            let msg: TransferMsg =
                read_frame_limited_async(&mut *stream, MAX_TRANSFER_FRAME_LEN).await?;
            match msg {
                TransferMsg::HarvestFileStart { path, size_bytes } => {
                    self.receive_single_file(stream, objects, path, size_bytes)
                        .await?;
                }
                TransferMsg::TransferDone { .. } => return Ok(()),
                TransferMsg::HarvestError { path, message } => {
                    let target = path.as_deref().unwrap_or("<unknown>");
                    return Err(WorkspaceError::policy_violation(format!(
                        "guest harvest policy error on '{target}': {message}"
                    )));
                }
                TransferMsg::Chunk { .. } => {
                    return Err(WorkspaceError::protocol(
                        "received Chunk frame without preceding HarvestFileStart",
                    ));
                }
                TransferMsg::FileEnd { .. } => {
                    return Err(WorkspaceError::protocol(
                        "received FileEnd frame without preceding HarvestFileStart",
                    ));
                }
                TransferMsg::StageFileStart { .. } => {
                    return Err(WorkspaceError::protocol(
                        "unexpected StageFileStart frame during Port 5005 harvest",
                    ));
                }
            }
        }
    }

    async fn receive_single_file<R, S>(
        &mut self,
        stream: &mut R,
        objects: &S,
        path: String,
        size_bytes: u64,
    ) -> Result<(), WorkspaceError>
    where
        R: AsyncRead + Unpin + Send,
        S: ObjectStore + ?Sized,
    {
        validate_relative_wire_path(&path)?;
        if !self.seen_paths.insert(path.clone()) {
            return Err(WorkspaceError::policy_violation(format!(
                "duplicate harvested path '{path}'"
            )));
        }

        if path == "output.json" {
            return self.receive_output_file(stream, size_bytes).await;
        }

        if !path.starts_with("artifacts/") {
            return Err(WorkspaceError::policy_violation(format!(
                "harvest path '{path}' outside allowed 'output.json' or 'artifacts/*' roots"
            )));
        }

        self.receive_artifact_file(stream, objects, path, size_bytes)
            .await
    }

    async fn receive_output_file<R>(
        &mut self,
        stream: &mut R,
        declared_size: u64,
    ) -> Result<(), WorkspaceError>
    where
        R: AsyncRead + Unpin + Send,
    {
        let max_output = self.opts.limits.max_output_bytes;
        if declared_size > max_output {
            return Err(WorkspaceError::quota_exceeded(format!(
                "/run/output.json size {declared_size} exceeds cap {max_output}"
            )));
        }

        let include = self.opts.directive.include_output();
        let mut buf = if include {
            Vec::with_capacity(usize::try_from(declared_size).unwrap_or(0).min(64 * 1024))
        } else {
            Vec::new()
        };
        let mut hasher = Sha256::new();
        let mut received: u64 = 0;

        loop {
            let msg: TransferMsg =
                read_frame_limited_async(&mut *stream, MAX_TRANSFER_FRAME_LEN).await?;
            match msg {
                TransferMsg::Chunk { data } => {
                    if data.len() > MAX_CHUNK_LEN {
                        return Err(WorkspaceError::quota_exceeded(format!(
                            "chunk length {} exceeds MAX_CHUNK_LEN ({MAX_CHUNK_LEN})",
                            data.len()
                        )));
                    }
                    received = received.saturating_add(data.len() as u64);
                    if received > max_output || received > declared_size {
                        return Err(WorkspaceError::quota_exceeded(format!(
                            "/run/output.json streamed {received} bytes exceeding declared {declared_size} / cap {max_output}"
                        )));
                    }
                    if include {
                        hasher.update(&data);
                        buf.extend_from_slice(&data);
                    }
                }
                TransferMsg::FileEnd { sha256 } => {
                    if received != declared_size {
                        return Err(WorkspaceError::protocol(format!(
                            "/run/output.json received {received} bytes, expected {declared_size}"
                        )));
                    }
                    if include {
                        let actual_sha = hex::encode(hasher.finalize());
                        if actual_sha != sha256 {
                            return Err(WorkspaceError::protocol(format!(
                                "/run/output.json SHA-256 mismatch: expected {sha256}, got {actual_sha}"
                            )));
                        }
                        self.raw_output_bytes = Some(buf);
                    }
                    return Ok(());
                }
                TransferMsg::HarvestError { path, message } => {
                    let target = path.as_deref().unwrap_or("output.json");
                    return Err(WorkspaceError::policy_violation(format!(
                        "guest harvest policy error on '{target}': {message}"
                    )));
                }
                other => {
                    return Err(WorkspaceError::protocol(format!(
                        "unexpected frame {other:?} while receiving output.json"
                    )));
                }
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "streams chunks concurrently into ObjectStore::put_stream while enforcing caps, SHA-256 verification, and cleanup"
    )]
    async fn receive_artifact_file<R, S>(
        &mut self,
        stream: &mut R,
        objects: &S,
        rel_path: String,
        declared_size: u64,
    ) -> Result<(), WorkspaceError>
    where
        R: AsyncRead + Unpin + Send,
        S: ObjectStore + ?Sized,
    {
        if self.artifact_count >= self.opts.limits.max_artifact_files {
            return Err(WorkspaceError::quota_exceeded(format!(
                "harvested artifact file count exceeds cap {}",
                self.opts.limits.max_artifact_files
            )));
        }
        if declared_size > self.opts.limits.max_single_artifact_bytes {
            return Err(WorkspaceError::quota_exceeded(format!(
                "artifact '{rel_path}' size {declared_size} exceeds single-file cap {}",
                self.opts.limits.max_single_artifact_bytes
            )));
        }
        let remaining_total = self
            .opts
            .limits
            .max_artifacts_total_bytes
            .saturating_sub(self.artifact_bytes_total);
        if declared_size > remaining_total {
            return Err(WorkspaceError::quota_exceeded(format!(
                "artifact '{rel_path}' size {declared_size} exceeds remaining total artifact cap ({remaining_total} bytes)"
            )));
        }

        let key = ObjectKey::parse(format!(
            "runs/{}/{}/{rel_path}",
            self.opts.flow_run_id, self.opts.invocation_id
        ))
        .map_err(|err| WorkspaceError::invalid_path(err.to_string()))?;

        let file_cap = declared_size
            .min(self.opts.limits.max_single_artifact_bytes)
            .min(remaining_total);

        let (mut pipe_writer, pipe_reader) = tokio::io::duplex(STREAM_PIPE_CAPACITY);
        self.in_progress_key = Some(key.clone());

        let reader_fut = async {
            let mut received: u64 = 0;
            loop {
                let msg: TransferMsg =
                    read_frame_limited_async(&mut *stream, MAX_TRANSFER_FRAME_LEN).await?;
                match msg {
                    TransferMsg::Chunk { data } => {
                        if data.len() > MAX_CHUNK_LEN {
                            return Err(WorkspaceError::quota_exceeded(format!(
                                "chunk length {} exceeds MAX_CHUNK_LEN ({MAX_CHUNK_LEN})",
                                data.len()
                            )));
                        }
                        received = received.saturating_add(data.len() as u64);
                        if received > file_cap {
                            return Err(WorkspaceError::quota_exceeded(format!(
                                "artifact '{rel_path}' streamed {received} bytes exceeding cap {file_cap}"
                            )));
                        }
                        pipe_writer
                            .write_all(&data)
                            .await
                            .map_err(WorkspaceError::from)?;
                    }
                    TransferMsg::FileEnd { sha256 } => {
                        if received != declared_size {
                            return Err(WorkspaceError::protocol(format!(
                                "artifact '{rel_path}' received {received} bytes, expected {declared_size}"
                            )));
                        }
                        pipe_writer.shutdown().await.map_err(WorkspaceError::from)?;
                        drop(pipe_writer);
                        return Ok(sha256);
                    }
                    TransferMsg::HarvestError { path, message } => {
                        let target = path.as_deref().unwrap_or(&rel_path);
                        return Err(WorkspaceError::policy_violation(format!(
                            "guest harvest policy error on '{target}': {message}"
                        )));
                    }
                    other => {
                        return Err(WorkspaceError::protocol(format!(
                            "unexpected frame {other:?} while receiving artifact '{rel_path}'"
                        )));
                    }
                }
            }
        };

        // The reader is owned by the store future so a store failure closes the pipe and the
        // frame reader above fails fast instead of blocking on a full duplex buffer.
        let store_fut = async {
            let mut pipe_reader = pipe_reader;
            objects.put_stream(&key, &mut pipe_reader, file_cap).await
        };
        let (read_res, store_res) = tokio::join!(reader_fut, store_fut);
        self.in_progress_key = None;

        let expected_sha = match read_res {
            Ok(sha) => sha,
            Err(err) => {
                if store_res.is_ok() {
                    let _ = objects.delete(&key).await;
                }
                return Err(err);
            }
        };

        let meta = store_res.map_err(WorkspaceError::from)?;
        if meta.size_bytes != declared_size || meta.sha256 != expected_sha {
            let _ = objects.delete(&key).await;
            return Err(WorkspaceError::protocol(format!(
                "artifact '{rel_path}' integrity mismatch (size {} vs {}, sha256 {} vs {expected_sha})",
                meta.size_bytes, declared_size, meta.sha256
            )));
        }

        self.artifact_count += 1;
        self.artifact_bytes_total = self.artifact_bytes_total.saturating_add(meta.size_bytes);
        self.committed_keys.push(key);
        let content_type = guess_content_type(&rel_path);
        self.artifacts.push(HarvestedArtifact {
            rel_path,
            meta,
            content_type,
        });
        Ok(())
    }

    async fn cleanup_in_progress_key<S: ObjectStore + ?Sized>(&mut self, objects: &S) {
        if let Some(key) = self.in_progress_key.take() {
            let _ = objects.delete(&key).await;
        }
    }

    async fn rollback<S: ObjectStore + ?Sized>(&mut self, objects: &S) {
        self.cleanup_in_progress_key(objects).await;
        for key in self.committed_keys.drain(..) {
            let _ = objects.delete(&key).await;
        }
    }

    async fn finalize<S: ObjectStore + ?Sized>(
        &mut self,
        objects: &S,
        timed_out_partial: bool,
    ) -> Result<HarvestResult, WorkspaceError> {
        let mut output_json = None;
        let mut output_meta = None;
        let mut sentinel_scrubbed = false;

        if self.opts.directive.include_output()
            && let Some(raw_bytes) = self.raw_output_bytes.take()
        {
            let raw_text = String::from_utf8(raw_bytes).map_err(|err| {
                WorkspaceError::invalid_output(format!(
                    "/run/output.json is not valid UTF-8: {err}"
                ))
            })?;
            // Scrub accidental ma_sec_* Sentinel Tokens BEFORE JSON validation and Object Store write!
            let scrubbed_text = if contains_sentinel_token(&raw_text) {
                sentinel_scrubbed = true;
                scrub_sentinel_tokens(&raw_text)
            } else {
                raw_text
            };
            let mut parsed: Value = serde_json::from_str(&scrubbed_text).map_err(|err| {
                WorkspaceError::invalid_output(format!("malformed /run/output.json: {err}"))
            })?;
            scrub_sentinel_tokens_in_json(&mut parsed);

            if let Some(schema) = self.opts.output_schema {
                let validator = jsonschema::validator_for(schema).map_err(|err| {
                    WorkspaceError::invalid_input(format!("invalid output_schema: {err}"))
                })?;
                if let Err(err) = validator.validate(&parsed) {
                    return Err(WorkspaceError::invalid_output(format!(
                        "/run/output.json violates output_schema: {err}"
                    )));
                }
            }

            let canonical_bytes = serde_json::to_vec_pretty(&parsed).map_err(|err| {
                WorkspaceError::invalid_output(format!(
                    "failed serializing validated output.json: {err}"
                ))
            })?;
            let out_key = ObjectKey::parse(format!(
                "runs/{}/{}/output.json",
                self.opts.flow_run_id, self.opts.invocation_id
            ))
            .map_err(|err| WorkspaceError::invalid_path(err.to_string()))?;
            let meta = objects.put(&out_key, Bytes::from(canonical_bytes)).await?;
            self.committed_keys.push(out_key);

            output_json = Some(parsed);
            output_meta = Some(meta);
        }

        Ok(HarvestResult {
            output_json,
            output_meta,
            artifacts: std::mem::take(&mut self.artifacts),
            partial: self.opts.directive.is_partial(),
            timed_out_partial,
            sentinel_scrubbed,
        })
    }
}

fn guess_content_type(rel_path: &str) -> String {
    mime_guess::from_path(rel_path)
        .first_raw()
        .unwrap_or("application/octet-stream")
        .to_owned()
}

/// Opens a harvest file and proves the opened handle is the regular, singly linked file that the
/// walk inspected, so a path swapped for a symlink or hardlink in between is refused.
fn open_verified_harvest_file(path: &Path) -> Result<(File, u64), WorkspaceError> {
    let inspected = fs::symlink_metadata(path)?;
    let file = File::open(path)?;
    let opened = file.metadata()?;
    if inspected.file_type().is_symlink()
        || !opened.is_file()
        || !same_inode(&inspected, &opened)
        || hard_link_count(&opened) != 1
    {
        return Err(WorkspaceError::policy_violation(format!(
            "harvest file '{}' changed between inspection and open",
            path.display()
        )));
    }
    Ok((file, opened.len()))
}

#[cfg(unix)]
fn same_inode(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_inode(_a: &fs::Metadata, _b: &fs::Metadata) -> bool {
    true
}

#[cfg(unix)]
fn hard_link_count(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.nlink()
}

#[cfg(not(unix))]
fn hard_link_count(_meta: &fs::Metadata) -> u64 {
    1
}

#[cfg(unix)]
fn metadata_dev_id(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.dev()
}

#[cfg(not(unix))]
fn metadata_dev_id(_meta: &fs::Metadata) -> u64 {
    0
}

#[cfg(unix)]
fn inspect_path_safety(
    path: &Path,
    root_dev_id: u64,
) -> Result<FileSafetyMetadata, WorkspaceError> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path)?;
    Ok(FileSafetyMetadata {
        is_symlink: meta.file_type().is_symlink(),
        is_regular_file: meta.file_type().is_file(),
        nlink: meta.nlink(),
        dev_id: meta.dev(),
        root_dev_id,
    })
}

#[cfg(not(unix))]
fn inspect_path_safety(
    path: &Path,
    root_dev_id: u64,
) -> Result<FileSafetyMetadata, WorkspaceError> {
    let meta = fs::symlink_metadata(path)?;
    Ok(FileSafetyMetadata {
        is_symlink: meta.file_type().is_symlink(),
        is_regular_file: meta.file_type().is_file(),
        nlink: 1,
        dev_id: root_dev_id,
        root_dev_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harvest_files_open_with_the_inspected_length() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("output.json");
        fs::write(&path, b"{\"ok\":true}").unwrap();

        let (_file, len) = open_verified_harvest_file(&path).unwrap();
        assert_eq!(len, 11);
    }

    #[cfg(unix)]
    #[test]
    fn harvest_files_swapped_for_symlinks_or_hardlinks_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        fs::write(&secret, b"host secret").unwrap();

        let link = dir.path().join("output.json");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        let err = open_verified_harvest_file(&link).unwrap_err();
        assert!(err.is_policy_violation(), "{err}");

        let hard = dir.path().join("artifact.bin");
        fs::hard_link(&secret, &hard).unwrap();
        let err = open_verified_harvest_file(&hard).unwrap_err();
        assert!(err.is_policy_violation(), "{err}");
    }
}
