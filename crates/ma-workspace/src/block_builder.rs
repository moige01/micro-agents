//! Deterministic read-only block image builders for OCI rootfs and Workspace snapshots.

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ulid::Ulid;
use walkdir::WalkDir;

use crate::error::WorkspaceError;

/// Default percentage of payload bytes added as `ext4` slack space.
///
/// Matches the 25% default previously inline in `ext4_image_bytes` so `WorkspaceCache` and
/// `OciImageCache` sizing stays unchanged unless overridden via [`Mke2fsImageBuilder::with_headroom_percent`].
pub const DEFAULT_EXT4_HEADROOM_PERCENT: u32 = 25;

/// Fixed overhead added when sizing `ext4` images: superblock copies, group descriptors
/// and the root directory of a small filesystem.
const EXT4_MIN_OVERHEAD_BYTES: u64 = 4 * 1024 * 1024;

/// `ext4` block size passed to `mke2fs -b`; every file, directory and symlink body rounds up to
/// at least one block, so it is also the per-entry space reserve.
const EXT4_BLOCK_BYTES: u64 = 4096;

/// Spare inodes beyond the staged entry count (root, `lost+found` and reserved inodes).
const EXT4_SPARE_INODES: u64 = 64;

/// Metadata describing a newly built read-only block image on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockImageInfo {
    /// Final immutable image path on disk.
    pub path: PathBuf,
    /// Image size in bytes.
    pub size_bytes: u64,
    /// Lowercase hex SHA-256 digest of the built image file.
    pub sha256: String,
}

/// Builds immutable read-only block images from a host staging directory.
///
/// [`ArchiveBlockBuilder`] records every entry as owned by `0:0`; [`Mke2fsImageBuilder`] keeps
/// the staged owners and modes and only sets the image root to `0:0`.
pub trait BlockImageBuilder: Send + Sync + std::fmt::Debug {
    /// Short identifier for this builder format (for example `"ext4"` or `"archive"`).
    fn format_name(&self) -> &'static str;

    /// Builds a read-only block image from `source_dir` atomically at `output_image`.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError`] when `source_dir` does not exist, exceeds `max_size_bytes`,
    /// contains unsafe symlinks, or writing the image fails.
    fn build_ro_image(
        &self,
        source_dir: &Path,
        output_image: &Path,
        max_size_bytes: u64,
    ) -> Result<BlockImageInfo, WorkspaceError>;

    /// Builds a read-only block image while optionally streaming verbose diagnostics to `verbose_out`.
    ///
    /// Implementations that do not support verbose streaming forward to [`Self::build_ro_image`].
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError`] under the same conditions as [`Self::build_ro_image`].
    fn build_ro_image_verbose(
        &self,
        source_dir: &Path,
        output_image: &Path,
        max_size_bytes: u64,
        verbose_out: Option<&mut (dyn Write + Send)>,
    ) -> Result<BlockImageInfo, WorkspaceError> {
        let _ = verbose_out;
        self.build_ro_image(source_dir, output_image, max_size_bytes)
    }
}

/// Pure-Rust deterministic UID-normalized tar archive block builder.
///
/// Works across Linux and macOS for `FakeSandboxBackend` and tests.
#[derive(Debug, Clone, Copy, Default)]
pub struct ArchiveBlockBuilder;

impl BlockImageBuilder for ArchiveBlockBuilder {
    fn format_name(&self) -> &'static str {
        "archive"
    }

    fn build_ro_image(
        &self,
        source_dir: &Path,
        output_image: &Path,
        max_size_bytes: u64,
    ) -> Result<BlockImageInfo, WorkspaceError> {
        validate_source_dir(source_dir)?;
        let parent = ensure_parent_dir(output_image)?;

        let mut entries = collect_sorted_entries(source_dir)?;
        let mut total_payload_bytes: u64 = 0;
        for entry in &entries {
            if entry.kind == EntryKind::File {
                total_payload_bytes = total_payload_bytes.saturating_add(entry.size);
                if total_payload_bytes > max_size_bytes {
                    return Err(WorkspaceError::quota_exceeded(format!(
                        "directory '{}' payload ({total_payload_bytes} bytes) exceeds max size ({max_size_bytes} bytes)",
                        source_dir.display()
                    )));
                }
            }
        }

        let tmp_path = parent.join(format!(".tmp.{}", Ulid::new()));
        let write_result = write_deterministic_tar(&tmp_path, &mut entries);
        let (size_bytes, sha256) = match write_result {
            Ok(meta) => meta,
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
        };

        if let Err(err) = atomic_replace(&tmp_path, output_image) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        Ok(BlockImageInfo {
            path: output_image.to_path_buf(),
            size_bytes,
            sha256,
        })
    }
}

/// Outcome of verifying a built `ext4` image with `e2fsck -fn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum E2fsckStatus {
    /// `e2fsck -fn` ran and confirmed the filesystem is clean.
    Verified,
    /// `e2fsck` was not found on the host, so verification was skipped.
    Skipped,
}

/// Cross-platform Unix `mke2fs -d` read-only `ext4` block image builder.
#[derive(Debug, Clone)]
pub struct Mke2fsImageBuilder {
    binary: PathBuf,
    headroom_percent: u32,
}

impl Default for Mke2fsImageBuilder {
    fn default() -> Self {
        Self::new("mke2fs")
    }
}

impl Mke2fsImageBuilder {
    /// Creates a builder targeting the specified `mke2fs` executable path.
    #[must_use]
    pub fn new(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
            headroom_percent: DEFAULT_EXT4_HEADROOM_PERCENT,
        }
    }

    /// Discovers `mke2fs` on `PATH` or platform `e2fsprogs` locations.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError`] with installation guidance when `mke2fs` cannot be found.
    pub fn discover() -> Result<Self, WorkspaceError> {
        find_mke2fs_binary()
            .map(Self::new)
            .ok_or_else(missing_mke2fs_error)
    }

    /// Overrides the extra slack percentage added when sizing the `ext4` image.
    #[must_use]
    pub const fn with_headroom_percent(mut self, headroom_percent: u32) -> Self {
        self.headroom_percent = headroom_percent;
        self
    }

    /// Returns the configured extra headroom percentage.
    #[must_use]
    pub const fn headroom_percent(&self) -> u32 {
        self.headroom_percent
    }

    /// Returns the configured `mke2fs` executable path.
    #[must_use]
    pub fn binary(&self) -> &Path {
        &self.binary
    }
}

impl BlockImageBuilder for Mke2fsImageBuilder {
    fn format_name(&self) -> &'static str {
        "ext4"
    }

    fn build_ro_image(
        &self,
        source_dir: &Path,
        output_image: &Path,
        max_size_bytes: u64,
    ) -> Result<BlockImageInfo, WorkspaceError> {
        self.build_ro_image_verbose(source_dir, output_image, max_size_bytes, None)
    }

    fn build_ro_image_verbose(
        &self,
        source_dir: &Path,
        output_image: &Path,
        max_size_bytes: u64,
        verbose_out: Option<&mut (dyn Write + Send)>,
    ) -> Result<BlockImageInfo, WorkspaceError> {
        validate_source_dir(source_dir)?;
        let tree = scan_tree(source_dir)?;
        if tree.file_bytes > max_size_bytes {
            return Err(WorkspaceError::quota_exceeded(format!(
                "directory '{}' size ({} bytes) exceeds max size ({max_size_bytes} bytes)",
                source_dir.display(),
                tree.file_bytes
            )));
        }

        let resolved_binary = if self.binary == Path::new("mke2fs") {
            find_mke2fs_binary().ok_or_else(missing_mke2fs_error)?
        } else {
            self.binary.clone()
        };

        build_ext4_with_mke2fs(
            &resolved_binary,
            source_dir,
            output_image,
            tree,
            self.headroom_percent,
            verbose_out,
        )
    }
}

/// Locates `mke2fs` on `PATH` or standard `e2fsprogs` directories (including macOS Homebrew).
#[must_use]
pub fn find_mke2fs_binary() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    const EXTRA: &[&str] = &[
        "/opt/homebrew/opt/e2fsprogs/sbin/mke2fs",
        "/usr/local/opt/e2fsprogs/sbin/mke2fs",
    ];
    #[cfg(not(target_os = "macos"))]
    const EXTRA: &[&str] = &["/sbin/mke2fs", "/usr/sbin/mke2fs"];

    find_tool("mke2fs", EXTRA)
}

/// Locates `e2fsck` on `PATH` or standard `e2fsprogs` directories (including macOS Homebrew).
#[must_use]
pub fn find_e2fsck_binary() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    const EXTRA: &[&str] = &[
        "/opt/homebrew/opt/e2fsprogs/sbin/e2fsck",
        "/usr/local/opt/e2fsprogs/sbin/e2fsck",
    ];
    #[cfg(not(target_os = "macos"))]
    const EXTRA: &[&str] = &["/sbin/e2fsck", "/usr/sbin/e2fsck"];

    find_tool("e2fsck", EXTRA)
}

fn find_tool(name: &str, extra_candidates: &[&str]) -> Option<PathBuf> {
    if let Ok(path) = which::which(name) {
        return Some(path);
    }
    extra_candidates
        .iter()
        .map(Path::new)
        .find(|candidate| candidate.is_file())
        .map(Path::to_path_buf)
}

fn missing_mke2fs_error() -> WorkspaceError {
    #[cfg(target_os = "macos")]
    {
        WorkspaceError::not_found(
            "mke2fs not found; install `e2fsprogs` via Homebrew (`brew install e2fsprogs`) so read-only ext4 images can be built",
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        WorkspaceError::not_found(
            "mke2fs not found; install `e2fsprogs` (for example `sudo apt install e2fsprogs`) so read-only ext4 images can be built",
        )
    }
}

/// Verifies an `ext4` block image with `e2fsck -fn` when `e2fsck` is available on the host.
///
/// # Errors
///
/// Returns [`WorkspaceError`] if `e2fsck` fails to execute or reports filesystem errors.
pub fn verify_ext4_image(image_path: impl AsRef<Path>) -> Result<E2fsckStatus, WorkspaceError> {
    verify_ext4_image_with_binary(find_e2fsck_binary().as_deref(), image_path)
}

/// Verifies an `ext4` block image using an explicit `e2fsck` binary path (or skips when `None`).
///
/// # Errors
///
/// Returns [`WorkspaceError`] if `e2fsck` fails to execute or reports filesystem errors.
pub fn verify_ext4_image_with_binary(
    e2fsck_binary: Option<&Path>,
    image_path: impl AsRef<Path>,
) -> Result<E2fsckStatus, WorkspaceError> {
    verify_ext4_image_verbose(e2fsck_binary, image_path, None::<io::Sink>)
}

/// Verifies an `ext4` image with `e2fsck -fn`, optionally streaming output.
///
/// # Errors
///
/// Returns [`WorkspaceError`] if `e2fsck` fails to execute or reports filesystem errors.
pub fn verify_ext4_image_verbose<W: Write + Send>(
    e2fsck_binary: Option<&Path>,
    image_path: impl AsRef<Path>,
    mut verbose_out: Option<W>,
) -> Result<E2fsckStatus, WorkspaceError> {
    let image_path = image_path.as_ref();
    let Some(binary) = e2fsck_binary else {
        return Ok(E2fsckStatus::Skipped);
    };
    let mut cmd = std::process::Command::new(binary);
    cmd.arg("-fn").arg(image_path);
    let sink: Option<&mut (dyn Write + Send)> = match verbose_out.as_mut() {
        Some(w) => Some(w),
        None => None,
    };
    let output = run_command_with_streaming(&mut cmd, sink).map_err(|err| {
        WorkspaceError::oci(format!(
            "failed executing e2fsck '{}': {err}",
            binary.display()
        ))
    })?;
    if !output.status.success() {
        let detail = command_failure_detail(&output);
        return Err(WorkspaceError::oci(format!(
            "e2fsck verification failed for '{}' ({}): {detail}",
            image_path.display(),
            output.status
        )));
    }
    Ok(E2fsckStatus::Verified)
}

/// Selects the default platform [`BlockImageBuilder`].
#[must_use]
pub fn default_block_builder() -> Arc<dyn BlockImageBuilder> {
    if let Some(path) = find_mke2fs_binary() {
        return Arc::new(Mke2fsImageBuilder::new(path));
    }
    Arc::new(ArchiveBlockBuilder)
}

/// Computes total regular-file bytes beneath `dir` without following symlinks.
///
/// # Errors
///
/// Returns [`WorkspaceError`] if `dir` does not exist or walking the directory fails.
pub fn compute_dir_size_bytes(dir: &Path) -> Result<u64, WorkspaceError> {
    validate_source_dir(dir)?;
    Ok(scan_tree(dir)?.file_bytes)
}

/// Regular-file payload and entry count of a staged tree.
#[derive(Debug, Clone, Copy)]
struct TreeStats {
    file_bytes: u64,
    entries: u64,
}

fn scan_tree(dir: &Path) -> Result<TreeStats, WorkspaceError> {
    let mut stats = TreeStats {
        file_bytes: 0,
        entries: 0,
    };
    for entry_res in WalkDir::new(dir).follow_links(false) {
        let entry = entry_res.map_err(|err| WorkspaceError::from(io::Error::other(err)))?;
        stats.entries = stats.entries.saturating_add(1);
        if entry.file_type().is_file() {
            let meta = entry
                .metadata()
                .map_err(|err| WorkspaceError::from(io::Error::other(err)))?;
            stats.file_bytes = stats.file_bytes.saturating_add(meta.len());
        }
    }
    Ok(stats)
}

/// Image size for `tree`: payload plus one block per entry, `headroom_percent` slack and fixed overhead.
fn ext4_image_bytes(tree: TreeStats, headroom_percent: u32) -> u64 {
    let slack = u64::try_from((u128::from(tree.file_bytes) * u128::from(headroom_percent)) / 100)
        .unwrap_or(u64::MAX);
    tree.file_bytes
        .saturating_add(tree.entries.saturating_mul(EXT4_BLOCK_BYTES))
        .saturating_add(slack)
        .saturating_add(EXT4_MIN_OVERHEAD_BYTES)
}

/// Safely extracts an [`ArchiveBlockBuilder`] image into `dest_dir` for inspection or testing.
///
/// # Errors
///
/// Returns [`WorkspaceError`] if the archive contains unsafe paths, devices, or I/O fails.
pub fn extract_archive_image(image_path: &Path, dest_dir: &Path) -> Result<(), WorkspaceError> {
    fs::create_dir_all(dest_dir)?;
    let file = File::open(image_path)?;
    let mut archive = tar::Archive::new(file);
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let rel = entry.path()?.into_owned();
        let normalized = normalize_archive_rel_path(&rel)?;
        let out_path = dest_dir.join(&normalized);
        match entry.header().entry_type() {
            tar::EntryType::Directory => {
                fs::create_dir_all(&out_path)?;
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut out_file = File::create(&out_path)?;
                io::copy(&mut entry, &mut out_file)?;
            }
            tar::EntryType::Symlink => {
                let target = entry.link_name()?.ok_or_else(|| {
                    WorkspaceError::policy_violation("symlink entry missing target")
                })?;
                validate_relative_symlink_within_root(&normalized, &target)?;
                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                create_symlink(&target, &out_path)?;
            }
            other => {
                return Err(WorkspaceError::policy_violation(format!(
                    "disallowed archive entry type {other:?} at '{}'",
                    rel.display()
                )));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    Dir,
    File,
    Symlink,
}

struct CollectedEntry {
    abs_path: PathBuf,
    rel_slash: String,
    kind: EntryKind,
    size: u64,
    mode: u32,
    symlink_target: Option<PathBuf>,
}

fn validate_source_dir(source_dir: &Path) -> Result<(), WorkspaceError> {
    if !source_dir.exists() {
        return Err(WorkspaceError::not_found(format!(
            "source directory '{}' does not exist",
            source_dir.display()
        )));
    }
    if !source_dir.is_dir() {
        return Err(WorkspaceError::invalid_input(format!(
            "source path '{}' is not a directory",
            source_dir.display()
        )));
    }
    Ok(())
}

fn ensure_parent_dir(output_image: &Path) -> Result<&Path, WorkspaceError> {
    let parent = output_image.parent().ok_or_else(|| {
        WorkspaceError::invalid_input(format!(
            "output image path '{}' has no parent directory",
            output_image.display()
        ))
    })?;
    fs::create_dir_all(parent)?;
    Ok(parent)
}

fn collect_sorted_entries(source_dir: &Path) -> Result<Vec<CollectedEntry>, WorkspaceError> {
    let mut entries = Vec::new();
    for entry_res in WalkDir::new(source_dir).follow_links(false) {
        let entry = entry_res.map_err(|err| WorkspaceError::from(io::Error::other(err)))?;
        let abs_path = entry.path().to_path_buf();
        let Ok(rel) = abs_path.strip_prefix(source_dir) else {
            continue;
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        let rel_slash = path_to_forward_slash(rel)?;
        let ft = entry.file_type();
        let meta = fs::symlink_metadata(&abs_path)?;

        if ft.is_dir() {
            entries.push(CollectedEntry {
                abs_path,
                rel_slash,
                kind: EntryKind::Dir,
                size: 0,
                mode: 0o755,
                symlink_target: None,
            });
        } else if ft.is_file() {
            entries.push(CollectedEntry {
                abs_path,
                rel_slash,
                kind: EntryKind::File,
                size: meta.len(),
                mode: normalized_file_mode(&meta),
                symlink_target: None,
            });
        } else if ft.is_symlink() {
            let target = fs::read_link(&abs_path)?;
            validate_relative_symlink_within_root(rel, &target)?;
            entries.push(CollectedEntry {
                abs_path,
                rel_slash,
                kind: EntryKind::Symlink,
                size: 0,
                mode: 0o777,
                symlink_target: Some(target),
            });
        } else {
            return Err(WorkspaceError::policy_violation(format!(
                "unsupported non-regular filesystem entry '{}'",
                abs_path.display()
            )));
        }
    }

    entries.sort_by(|a, b| a.rel_slash.cmp(&b.rel_slash));
    Ok(entries)
}

fn write_deterministic_tar(
    tmp_path: &Path,
    entries: &mut [CollectedEntry],
) -> Result<(u64, String), WorkspaceError> {
    let file = File::create(tmp_path)?;
    let hashing = HashingWriter::new(BufWriter::new(file));
    let mut builder = tar::Builder::new(hashing);
    builder.follow_symlinks(false);

    for entry in entries.iter() {
        let mut header = tar::Header::new_gnu();
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_mode(entry.mode);
        let _ = header.set_username("");
        let _ = header.set_groupname("");

        match entry.kind {
            EntryKind::Dir => {
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                builder.append_data(&mut header, &entry.rel_slash, io::empty())?;
            }
            EntryKind::File => {
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(entry.size);
                let mut src = File::open(&entry.abs_path)?;
                builder.append_data(&mut header, &entry.rel_slash, &mut src)?;
            }
            EntryKind::Symlink => {
                let target = entry
                    .symlink_target
                    .as_ref()
                    .ok_or_else(|| WorkspaceError::policy_violation("missing symlink target"))?;
                let target_slash = target.to_string_lossy().replace('\\', "/");
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                builder.append_link(&mut header, &entry.rel_slash, target_slash)?;
            }
        }
    }

    builder.finish()?;
    let mut hashing = builder.into_inner()?;
    hashing.flush()?;
    let (buf_writer, size_bytes, sha256) = hashing.finalize();
    let file = buf_writer
        .into_inner()
        .map_err(|err| WorkspaceError::from(err.into_error()))?;
    file.sync_all()?;
    Ok((size_bytes, sha256))
}

fn atomic_replace(tmp_path: &Path, dest: &Path) -> Result<(), WorkspaceError> {
    fs::rename(tmp_path, dest)?;
    Ok(())
}

fn path_to_forward_slash(rel: &Path) -> Result<String, WorkspaceError> {
    let mut segments = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str().ok_or_else(|| {
                    WorkspaceError::invalid_path(format!(
                        "non-UTF-8 path segment in '{}'",
                        rel.display()
                    ))
                })?;
                if s.contains('\0') {
                    return Err(WorkspaceError::invalid_path(
                        "NUL byte not permitted in archive path",
                    ));
                }
                segments.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(WorkspaceError::invalid_path(format!(
                    "unsafe path component in '{}'",
                    rel.display()
                )));
            }
        }
    }
    Ok(segments.join("/"))
}

fn normalize_archive_rel_path(rel: &Path) -> Result<PathBuf, WorkspaceError> {
    let mut out = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(s) => out.push(s),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(WorkspaceError::invalid_path(format!(
                    "unsafe archive entry path '{}'",
                    rel.display()
                )));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(WorkspaceError::invalid_path("empty archive path"));
    }
    Ok(out)
}

fn validate_relative_symlink_within_root(
    link_rel: &Path,
    target: &Path,
) -> Result<(), WorkspaceError> {
    if target.is_absolute() {
        return Err(WorkspaceError::policy_violation(format!(
            "absolute symlink '{}' -> '{}' is not permitted",
            link_rel.display(),
            target.display()
        )));
    }
    let mut depth: isize = link_rel
        .parent()
        .map_or(0, |p| p.components().count().cast_signed());
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(WorkspaceError::policy_violation(format!(
                        "symlink '{}' -> '{}' escapes workspace root",
                        link_rel.display(),
                        target.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(WorkspaceError::policy_violation(format!(
                    "symlink '{}' -> '{}' uses absolute prefix",
                    link_rel.display(),
                    target.display()
                )));
            }
        }
    }
    Ok(())
}

fn normalized_file_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    if meta.permissions().mode() & 0o111 != 0 {
        0o755
    } else {
        0o644
    }
}

fn create_symlink(target: &Path, link_path: &Path) -> Result<(), WorkspaceError> {
    std::os::unix::fs::symlink(target, link_path)?;
    Ok(())
}

fn build_ext4_with_mke2fs(
    binary: &Path,
    source_dir: &Path,
    output_image: &Path,
    tree: TreeStats,
    headroom_percent: u32,
    mut verbose_out: Option<&mut (dyn Write + Send)>,
) -> Result<BlockImageInfo, WorkspaceError> {
    use std::process::Command;

    let parent = ensure_parent_dir(output_image)?;
    let tmp_path = parent.join(format!(".tmp.{}.ext4", Ulid::new()));

    let size_kib = ext4_image_bytes(tree, headroom_percent)
        .div_ceil(1024)
        .max(1024);
    let inodes = tree.entries.saturating_add(EXT4_SPARE_INODES);

    let mut cmd = Command::new(binary);
    cmd.arg("-d")
        .arg(source_dir)
        .arg("-t")
        .arg("ext4")
        .arg("-b")
        .arg(EXT4_BLOCK_BYTES.to_string())
        .arg("-N")
        .arg(inodes.to_string())
        .arg("-O")
        .arg("^has_journal")
        .arg("-E")
        .arg("root_owner=0:0");
    if let Some(sink) = verbose_out.as_deref_mut() {
        let _ = writeln!(
            sink,
            "  mke2fs: {} (payload={} B, entries={}, headroom={}%, size={} KiB, inodes={})",
            binary.display(),
            tree.file_bytes,
            tree.entries,
            headroom_percent,
            size_kib,
            inodes,
        );
        let _ = sink.flush();
    } else {
        cmd.arg("-q");
    }
    cmd.arg(&tmp_path).arg(format!("{size_kib}K"));

    let output = run_command_with_streaming(&mut cmd, verbose_out);

    let output = match output {
        Ok(out) => out,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            if err.kind() == io::ErrorKind::NotFound {
                return Err(missing_mke2fs_error());
            }
            return Err(WorkspaceError::from(err));
        }
    };

    if !output.status.success() {
        let _ = fs::remove_file(&tmp_path);
        let detail = command_failure_detail(&output);
        return Err(WorkspaceError::oci(format!(
            "mke2fs failed with {}: {detail}",
            output.status,
        )));
    }

    let (size_bytes, sha256) = match hash_file(&tmp_path) {
        Ok(meta) => meta,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };

    if let Err(err) = atomic_replace(&tmp_path, output_image) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(BlockImageInfo {
        path: output_image.to_path_buf(),
        size_bytes,
        sha256,
    })
}

fn run_command_with_streaming(
    cmd: &mut std::process::Command,
    verbose_out: Option<&mut (dyn Write + Send)>,
) -> io::Result<std::process::Output> {
    use std::process::Stdio;

    let Some(sink) = verbose_out else {
        return cmd.output();
    };
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let sink = parking_lot::Mutex::new(sink);
    let (stdout_res, stderr_res) = std::thread::scope(|scope| {
        let out_handle = scope.spawn(|| read_and_forward_stream(stdout, &sink));
        let err_handle = scope.spawn(|| read_and_forward_stream(stderr, &sink));
        let out_res = out_handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("stdout reader thread panicked")));
        let err_res = err_handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("stderr reader thread panicked")));
        (out_res, err_res)
    });
    let status = child.wait()?;
    Ok(std::process::Output {
        status,
        stdout: stdout_res?,
        stderr: stderr_res?,
    })
}

/// Read buffer size when streaming subprocess stdout/stderr (one page keeps syscalls low and output live).
const STREAM_CHUNK_BYTES: usize = 4096;

fn read_and_forward_stream<R: io::Read>(
    reader: Option<R>,
    sink: &parking_lot::Mutex<&mut (dyn Write + Send)>,
) -> io::Result<Vec<u8>> {
    let Some(mut reader) = reader else {
        return Ok(Vec::new());
    };
    let mut captured = Vec::new();
    let mut buf = [0_u8; STREAM_CHUNK_BYTES];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        captured.extend_from_slice(chunk);
        let mut guard = sink.lock();
        let _ = guard.write_all(chunk);
        let _ = guard.flush();
    }
    Ok(captured)
}

fn command_failure_detail(output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let trimmed_err = stderr.trim();
    if trimmed_err.is_empty() {
        stdout.trim().to_owned()
    } else {
        trimmed_err.to_owned()
    }
}

fn hash_file(path: &Path) -> Result<(u64, String), WorkspaceError> {
    use std::io::Read;
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut total = 0_u64;
    let mut buf = vec![0_u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
        }
    }

    fn finalize(self) -> (W, u64, String) {
        (
            self.inner,
            self.written,
            hex::encode(self.hasher.finalize()),
        )
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mke2fs_images_fit_trees_of_many_small_files() {
        let Some(binary) = find_mke2fs_binary() else {
            return;
        };
        let tmp = tempfile::TempDir::new().unwrap();
        let source = tmp.path().join("src");
        for dir in 0..50 {
            let sub = source.join(format!("d{dir}"));
            fs::create_dir_all(&sub).unwrap();
            for file in 0..100 {
                fs::write(sub.join(format!("f{file}.js")), [b'x'; 2048]).unwrap();
            }
        }

        let info = Mke2fsImageBuilder::new(binary)
            .build_ro_image(&source, &tmp.path().join("out.ext4"), u64::MAX)
            .unwrap();

        assert!(info.size_bytes > 0);
    }
}
