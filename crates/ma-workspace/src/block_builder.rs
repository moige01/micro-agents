//! Deterministic read-only block image builders for OCI rootfs and Workspace snapshots.

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};
use ulid::Ulid;
use walkdir::WalkDir;

use crate::error::WorkspaceError;

/// Fixed overhead added when sizing Linux `ext4` images: superblock copies, group descriptors
/// and the root directory of a small filesystem.
#[cfg(target_os = "linux")]
const EXT4_MIN_OVERHEAD_BYTES: u64 = 4 * 1024 * 1024;

/// `ext4` block size passed to `mke2fs -b`; every file, directory and symlink body rounds up to
/// at least one block, so it is also the per-entry space reserve.
#[cfg(target_os = "linux")]
const EXT4_BLOCK_BYTES: u64 = 4096;

/// Spare inodes beyond the staged entry count (root, `lost+found` and reserved inodes).
#[cfg(target_os = "linux")]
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
}

/// Pure-Rust deterministic UID-normalized tar archive block builder.
///
/// Works natively across Windows, Linux, and macOS for `FakeSandboxBackend` and tests.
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

/// Linux/WSL 2 `mke2fs -d` read-only `ext4` block image builder.
#[derive(Debug, Clone)]
pub struct Mke2fsImageBuilder {
    binary: PathBuf,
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
        }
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
        validate_source_dir(source_dir)?;
        let tree = scan_tree(source_dir)?;
        if tree.file_bytes > max_size_bytes {
            return Err(WorkspaceError::quota_exceeded(format!(
                "directory '{}' size ({} bytes) exceeds max size ({max_size_bytes} bytes)",
                source_dir.display(),
                tree.file_bytes
            )));
        }

        #[cfg(target_os = "linux")]
        {
            build_ext4_with_mke2fs(&self.binary, source_dir, output_image, tree)
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (output_image, &self.binary, tree.entries);
            Err(WorkspaceError::unsupported(
                "mke2fs ext4 image builder is only supported on Linux/WSL 2",
            ))
        }
    }
}

/// Selects the default platform [`BlockImageBuilder`].
#[must_use]
pub fn default_block_builder() -> Arc<dyn BlockImageBuilder> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(path) = which::which("mke2fs") {
            return Arc::new(Mke2fsImageBuilder::new(path));
        }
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

/// Image size for `tree`: payload plus one block per entry, 25% slack and the fixed overhead.
#[cfg(target_os = "linux")]
fn ext4_image_bytes(tree: TreeStats) -> u64 {
    tree.file_bytes
        .saturating_add(tree.entries.saturating_mul(EXT4_BLOCK_BYTES))
        .saturating_add(tree.file_bytes / 4)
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
    #[cfg(windows)]
    if dest.exists() {
        fs::remove_file(dest)?;
    }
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

#[cfg(unix)]
fn normalized_file_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    if meta.permissions().mode() & 0o111 != 0 {
        0o755
    } else {
        0o644
    }
}

#[cfg(not(unix))]
fn normalized_file_mode(_meta: &fs::Metadata) -> u32 {
    0o644
}

#[cfg(unix)]
fn create_symlink(target: &Path, link_path: &Path) -> Result<(), WorkspaceError> {
    std::os::unix::fs::symlink(target, link_path)?;
    Ok(())
}

#[cfg(windows)]
fn create_symlink(target: &Path, link_path: &Path) -> Result<(), WorkspaceError> {
    // On Windows without Developer Mode, symlink creation may fail with ERROR_PRIVILEGE_NOT_HELD;
    // try file symlink first and fall back to copying target content only when unavailable.
    if std::os::windows::fs::symlink_file(target, link_path).is_ok() {
        return Ok(());
    }
    fs::write(link_path, target.to_string_lossy().as_bytes())?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn build_ext4_with_mke2fs(
    binary: &Path,
    source_dir: &Path,
    output_image: &Path,
    tree: TreeStats,
) -> Result<BlockImageInfo, WorkspaceError> {
    use std::process::Command;

    let parent = ensure_parent_dir(output_image)?;
    let tmp_path = parent.join(format!(".tmp.{}.ext4", Ulid::new()));

    let size_kib = ext4_image_bytes(tree).div_ceil(1024).max(1024);
    let inodes = tree.entries.saturating_add(EXT4_SPARE_INODES);

    let output = Command::new(binary)
        .arg("-d")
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
        .arg("root_owner=0:0")
        .arg("-q")
        .arg(&tmp_path)
        .arg(format!("{size_kib}K"))
        .output();

    let output = match output {
        Ok(out) => out,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(WorkspaceError::from(err));
        }
    };

    if !output.status.success() {
        let _ = fs::remove_file(&tmp_path);
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(WorkspaceError::oci(format!(
            "mke2fs failed with {}: {}",
            output.status,
            stderr.trim()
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

#[cfg(target_os = "linux")]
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn mke2fs_images_fit_trees_of_many_small_files() {
        let Ok(binary) = which::which("mke2fs") else {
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
