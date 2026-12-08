//! Zero-trust post-reap `/run/` harvest guards (`openat` + `O_NOFOLLOW | O_CLOEXEC` + `fstat`)
//! and Port `5005` CBOR chunk streaming.

use std::fmt::{self, Display, Formatter};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use ma_proto::{
    MAX_TRANSFER_FRAME_LEN, TransferMsg, validate_relative_wire_path, write_frame_limited,
};
use sha2::{Digest, Sha256};

use crate::error::SupervisorError;

/// Maximum harvested `/run/output.json` payload size (`1 MiB`).
pub const MAX_HARVEST_OUTPUT_BYTES: u64 = 1024 * 1024;
/// Maximum number of files harvested under `/run/artifacts/*` (`100`).
pub const MAX_HARVEST_ARTIFACT_FILES: usize = 100;
/// Maximum total payload bytes harvested under `/run/artifacts/*` (`100 MiB`).
pub const MAX_HARVEST_ARTIFACTS_TOTAL_BYTES: u64 = 100 * 1024 * 1024;
/// Maximum single file size harvested under `/run/artifacts/*` (`50 MiB`).
pub const MAX_HARVEST_SINGLE_ARTIFACT_BYTES: u64 = 50 * 1024 * 1024;
/// Maximum relative wire path depth enforced during harvest (`8` segments).
pub const MAX_HARVEST_DEPTH: usize = ma_proto::MAX_WIRE_PATH_DEPTH;
/// Outgoing CBOR chunk size (`250 KiB <= MAX_CHUNK_LEN`) that always fits in `MAX_TRANSFER_FRAME_LEN`.
pub const HARVEST_CHUNK_LEN: usize = 250 * 1024;

/// File metadata inspected via `fstat` after opening with `O_NOFOLLOW | O_CLOEXEC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HarvestEntryMeta {
    /// `true` only when `S_IFREG` (regular file — never symlink, FIFO, socket, or device).
    pub is_regular_file: bool,
    /// Owning device ID (`st_dev`) verified against the scratch disk's `st_dev`.
    pub dev: u64,
    /// Hard-link count (`st_nlink`), required to equal `1`.
    pub nlink: u64,
    /// Byte length (`st_size`).
    pub size_bytes: u64,
    /// Path depth in segments relative to `/run/`.
    pub depth: usize,
}

/// Reason a candidate harvest file was rejected by PID 1's zero-trust walker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HarvestRejection {
    /// Entry is not a regular file (symlink, FIFO, device, socket, or directory).
    NotRegularFile,
    /// Entry resides on a different filesystem (`st_dev`) than the scratch root.
    CrossDevice {
        /// Expected scratch disk `st_dev`.
        expected_dev: u64,
        /// Observed entry `st_dev`.
        actual_dev: u64,
    },
    /// Entry has hard-link count `nlink != 1`, which could reference a file outside `/run/artifacts/`.
    Hardlink {
        /// Observed hard-link count.
        nlink: u64,
    },
    /// Entry path depth exceeds the configured cap (`8`).
    MaxDepthExceeded {
        /// Observed segment depth.
        depth: usize,
        /// Maximum allowed segment depth.
        max_depth: usize,
    },
    /// Entry wire path failed safety validation (for example `..`, `\`, NUL, or absolute path).
    InvalidPath(String),
    /// Entry exceeds per-file or aggregate harvest byte/count quotas.
    QuotaExceeded(String),
}

impl Display for HarvestRejection {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRegularFile => f.write_str("entry is not a regular file"),
            Self::CrossDevice {
                expected_dev,
                actual_dev,
            } => write!(
                f,
                "cross-device entry rejected (expected st_dev={expected_dev}, actual={actual_dev})"
            ),
            Self::Hardlink { nlink } => {
                write!(
                    f,
                    "hardlinked entry rejected (st_nlink={nlink}, expected 1)"
                )
            }
            Self::MaxDepthExceeded { depth, max_depth } => {
                write!(f, "path depth {depth} exceeds maximum {max_depth}")
            }
            Self::InvalidPath(reason) => write!(f, "invalid harvest path: {reason}"),
            Self::QuotaExceeded(reason) => write!(f, "harvest quota exceeded: {reason}"),
        }
    }
}

/// Summary of a completed Port `5005` harvest stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HarvestReport {
    /// Number of valid files streamed to the host.
    pub file_count: u32,
    /// Total payload bytes streamed across all valid files.
    pub total_bytes: u64,
    /// Number of rejected entries reported via [`ma_proto::TransferMsg::HarvestError`].
    pub rejected_count: u32,
}

/// Validates a candidate harvest entry's relative wire path and `fstat` invariants.
///
/// # Errors
///
/// Returns [`HarvestRejection`] when the path is unsafe, the entry is not a regular file,
/// `dev != expected_dev`, `nlink != 1`, or `depth > max_depth`.
pub fn validate_harvest_entry(
    rel_path: &str,
    meta: HarvestEntryMeta,
    expected_dev: u64,
    max_depth: usize,
) -> Result<(), HarvestRejection> {
    if meta.depth > max_depth {
        return Err(HarvestRejection::MaxDepthExceeded {
            depth: meta.depth,
            max_depth,
        });
    }
    validate_relative_wire_path(rel_path)
        .map_err(|err| HarvestRejection::InvalidPath(err.to_string()))?;
    if !meta.is_regular_file {
        return Err(HarvestRejection::NotRegularFile);
    }
    if meta.dev != expected_dev {
        return Err(HarvestRejection::CrossDevice {
            expected_dev,
            actual_dev: meta.dev,
        });
    }
    if meta.nlink != 1 {
        return Err(HarvestRejection::Hardlink { nlink: meta.nlink });
    }
    Ok(())
}

struct HarvestState<'a, W: Write> {
    writer: &'a mut W,
    /// `None` when the requested deadline lies beyond what [`Instant`] can represent.
    deadline_at: Option<Instant>,
    report: HarvestReport,
    artifact_files: usize,
    artifact_bytes: u64,
}

impl<W: Write> HarvestState<'_, W> {
    fn deadline_exceeded(&self) -> bool {
        self.deadline_at.is_some_and(|at| Instant::now() >= at)
    }

    fn emit_error(
        &mut self,
        path: Option<String>,
        message: impl Into<String>,
    ) -> Result<(), SupervisorError> {
        self.report.rejected_count = self.report.rejected_count.saturating_add(1);
        write_frame_limited(
            &mut *self.writer,
            &TransferMsg::HarvestError {
                path,
                message: message.into(),
            },
            MAX_TRANSFER_FRAME_LEN,
        )?;
        Ok(())
    }

    fn stream_validated_file(
        &mut self,
        wire_path: &str,
        mut file: File,
        size_bytes: u64,
        is_output_json: bool,
    ) -> Result<(), SupervisorError> {
        if is_output_json {
            if size_bytes > MAX_HARVEST_OUTPUT_BYTES {
                return self.emit_error(
                    Some(wire_path.to_owned()),
                    HarvestRejection::QuotaExceeded(format!(
                        "output.json size {size_bytes} exceeds cap {MAX_HARVEST_OUTPUT_BYTES}"
                    ))
                    .to_string(),
                );
            }
        } else {
            if self.artifact_files >= MAX_HARVEST_ARTIFACT_FILES {
                return self.emit_error(
                    Some(wire_path.to_owned()),
                    HarvestRejection::QuotaExceeded(format!(
                        "artifact count exceeds cap {MAX_HARVEST_ARTIFACT_FILES}"
                    ))
                    .to_string(),
                );
            }
            if size_bytes > MAX_HARVEST_SINGLE_ARTIFACT_BYTES {
                return self.emit_error(
                    Some(wire_path.to_owned()),
                    HarvestRejection::QuotaExceeded(format!(
                        "artifact size {size_bytes} exceeds single-file cap {MAX_HARVEST_SINGLE_ARTIFACT_BYTES}"
                    ))
                    .to_string(),
                );
            }
            if self.artifact_bytes.saturating_add(size_bytes) > MAX_HARVEST_ARTIFACTS_TOTAL_BYTES {
                return self.emit_error(
                    Some(wire_path.to_owned()),
                    HarvestRejection::QuotaExceeded(format!(
                        "aggregate artifacts size exceeds cap {MAX_HARVEST_ARTIFACTS_TOTAL_BYTES}"
                    ))
                    .to_string(),
                );
            }
        }

        write_frame_limited(
            &mut *self.writer,
            &TransferMsg::HarvestFileStart {
                path: wire_path.to_owned(),
                size_bytes,
            },
            MAX_TRANSFER_FRAME_LEN,
        )?;

        let mut hasher = Sha256::new();
        let mut buf = vec![0_u8; HARVEST_CHUNK_LEN];
        let mut written_for_file: u64 = 0;

        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let remaining_cap = size_bytes.saturating_sub(written_for_file);
            let take = usize::try_from(remaining_cap).map_or(n, |rem| n.min(rem));
            if take == 0 {
                break;
            }
            let slice = &buf[..take];
            hasher.update(slice);
            write_frame_limited(
                &mut *self.writer,
                &TransferMsg::Chunk {
                    data: slice.to_vec(),
                },
                MAX_TRANSFER_FRAME_LEN,
            )?;
            written_for_file = written_for_file.saturating_add(take as u64);
        }

        let sha256 = hex::encode(hasher.finalize());
        write_frame_limited(
            &mut *self.writer,
            &TransferMsg::FileEnd { sha256 },
            MAX_TRANSFER_FRAME_LEN,
        )?;

        self.report.file_count = self.report.file_count.saturating_add(1);
        self.report.total_bytes = self.report.total_bytes.saturating_add(written_for_file);
        if !is_output_json {
            self.artifact_files += 1;
            self.artifact_bytes = self.artifact_bytes.saturating_add(written_for_file);
        }

        Ok(())
    }
}

/// Walks `<run_root>/output.json` and `<run_root>/artifacts/*` and streams validated files over `writer`.
///
/// Enforces `O_NOFOLLOW`, regular-file, single-device, `nlink == 1`, depth `<= 8`, and V1 quotas,
/// emitting [`ma_proto::TransferMsg::HarvestError`] frames for rejected entries.
///
/// # Errors
///
/// Returns [`SupervisorError`] if writing CBOR frames to `writer` fails.
pub fn harvest_run_root<W: Write>(
    run_root: &Path,
    include_output: bool,
    deadline: Duration,
    writer: &mut W,
) -> Result<HarvestReport, SupervisorError> {
    let mut state = HarvestState {
        writer,
        deadline_at: Instant::now().checked_add(deadline),
        report: HarvestReport::default(),
        artifact_files: 0,
        artifact_bytes: 0,
    };

    #[cfg(target_os = "linux")]
    linux_walker::harvest_linux(run_root, include_output, &mut state)?;

    #[cfg(not(target_os = "linux"))]
    portable_walker::harvest_portable(run_root, include_output, &mut state)?;

    write_frame_limited(
        &mut *state.writer,
        &TransferMsg::TransferDone {
            file_count: state.report.file_count,
            total_bytes: state.report.total_bytes,
        },
        MAX_TRANSFER_FRAME_LEN,
    )?;

    Ok(state.report)
}

#[cfg(target_os = "linux")]
mod linux_walker {
    use std::ffi::CString;
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use super::{HarvestEntryMeta, HarvestState, MAX_HARVEST_DEPTH, validate_harvest_entry};
    use crate::error::SupervisorError;

    pub(super) fn harvest_linux<W: io::Write>(
        run_root: &Path,
        include_output: bool,
        state: &mut HarvestState<'_, W>,
    ) -> Result<(), SupervisorError> {
        let Ok(root_fd) = open_dir_nofollow(libc::AT_FDCWD, run_root) else {
            return Ok(());
        };
        let Ok(root_stat) = fstat_fd(root_fd.as_raw_fd()) else {
            return Ok(());
        };
        let expected_dev = root_stat.st_dev;

        if include_output && !state.deadline_exceeded() {
            harvest_single_file_at(
                root_fd.as_raw_fd(),
                "output.json",
                "output.json",
                1,
                expected_dev,
                true,
                state,
            )?;
        }

        if !state.deadline_exceeded()
            && let Ok(artifacts_fd) = open_dir_nofollow_name(root_fd.as_raw_fd(), "artifacts")
        {
            if let Ok(art_stat) = fstat_fd(artifacts_fd.as_raw_fd())
                && art_stat.st_dev != expected_dev
            {
                state.emit_error(
                    Some("artifacts".to_owned()),
                    format!(
                        "artifacts directory resides on unexpected device (expected {expected_dev}, got {})",
                        art_stat.st_dev
                    ),
                )?;
                return Ok(());
            }
            walk_dir_fd(&artifacts_fd, "artifacts", 1, expected_dev, state)?;
        }

        Ok(())
    }

    fn harvest_single_file_at<W: io::Write>(
        dir_fd: libc::c_int,
        entry_name: &str,
        wire_path: &str,
        depth: usize,
        expected_dev: u64,
        is_output_json: bool,
        state: &mut HarvestState<'_, W>,
    ) -> Result<(), SupervisorError> {
        let Ok(c_name) = CString::new(entry_name) else {
            return state.emit_error(
                Some(wire_path.to_owned()),
                "entry name contains interior NUL byte",
            );
        };
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
        // SAFETY: `dir_fd` is a valid directory fd and `c_name` is a valid NUL-terminated string.
        let raw_fd = unsafe { libc::openat(dir_fd, c_name.as_ptr(), flags) };
        if raw_fd < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            if err.raw_os_error() == Some(libc::ELOOP) {
                return state
                    .emit_error(Some(wire_path.to_owned()), "symlink rejected by O_NOFOLLOW");
            }
            return state.emit_error(Some(wire_path.to_owned()), format!("openat failed: {err}"));
        }
        // SAFETY: `raw_fd` was just returned by `openat`.
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let stat = match fstat_fd(owned.as_raw_fd()) {
            Ok(s) => s,
            Err(err) => {
                return state
                    .emit_error(Some(wire_path.to_owned()), format!("fstat failed: {err}"));
            }
        };

        let meta = HarvestEntryMeta {
            is_regular_file: (stat.st_mode & libc::S_IFMT) == libc::S_IFREG,
            dev: stat.st_dev,
            nlink: stat.st_nlink,
            size_bytes: u64::try_from(stat.st_size).unwrap_or(0),
            depth,
        };
        if let Err(rejection) =
            validate_harvest_entry(wire_path, meta, expected_dev, MAX_HARVEST_DEPTH)
        {
            return state.emit_error(Some(wire_path.to_owned()), rejection.to_string());
        }

        let file = File::from(owned);
        state.stream_validated_file(wire_path, file, meta.size_bytes, is_output_json)
    }

    fn walk_dir_fd<W: io::Write>(
        dir_fd: &OwnedFd,
        rel_prefix: &str,
        dir_depth: usize,
        expected_dev: u64,
        state: &mut HarvestState<'_, W>,
    ) -> Result<(), SupervisorError> {
        let names = read_dir_names(dir_fd.as_raw_fd())?;
        for name in names {
            if state.deadline_exceeded() {
                state.emit_error(None, "harvest deadline exceeded")?;
                return Ok(());
            }
            let wire_path = format!("{rel_prefix}/{name}");
            let entry_depth = dir_depth + 1;

            if entry_depth > MAX_HARVEST_DEPTH {
                state.emit_error(
                    Some(wire_path),
                    format!("path depth {entry_depth} exceeds maximum {MAX_HARVEST_DEPTH}"),
                )?;
                continue;
            }

            let stat = match lstat_at(dir_fd.as_raw_fd(), &name) {
                Ok(s) => s,
                Err(err) => {
                    state.emit_error(Some(wire_path), format!("fstatat failed: {err}"))?;
                    continue;
                }
            };

            let file_type = stat.st_mode & libc::S_IFMT;
            if file_type == libc::S_IFDIR {
                if stat.st_dev != expected_dev {
                    state.emit_error(
                        Some(wire_path),
                        format!(
                            "cross-device directory rejected (expected st_dev={expected_dev}, actual={})",
                            stat.st_dev
                        ),
                    )?;
                    continue;
                }
                match open_dir_nofollow_name(dir_fd.as_raw_fd(), &name) {
                    Ok(sub_fd) => {
                        if let Ok(sub_stat) = fstat_fd(sub_fd.as_raw_fd())
                            && sub_stat.st_dev != expected_dev
                        {
                            state.emit_error(
                                Some(wire_path),
                                "cross-device directory rejected after openat",
                            )?;
                            continue;
                        }
                        walk_dir_fd(&sub_fd, &wire_path, entry_depth, expected_dev, state)?;
                    }
                    Err(err) => {
                        state.emit_error(
                            Some(wire_path),
                            format!("failed opening directory: {err}"),
                        )?;
                    }
                }
            } else {
                harvest_single_file_at(
                    dir_fd.as_raw_fd(),
                    &name,
                    &wire_path,
                    entry_depth,
                    expected_dev,
                    false,
                    state,
                )?;
            }
        }
        Ok(())
    }

    fn open_dir_nofollow(base_fd: libc::c_int, path: &Path) -> io::Result<OwnedFd> {
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("path contains NUL: {err}"),
            )
        })?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `c_path` is a valid NUL-terminated path string.
        let fd = unsafe { libc::openat(base_fd, c_path.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was returned by `openat`.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn open_dir_nofollow_name(base_fd: libc::c_int, name: &str) -> io::Result<OwnedFd> {
        let c_name = CString::new(name).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("name contains NUL: {err}"),
            )
        })?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `base_fd` is a valid directory fd and `c_name` is a valid NUL-terminated name.
        let fd = unsafe { libc::openat(base_fd, c_name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was returned by `openat`.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn fstat_fd(fd: libc::c_int) -> io::Result<libc::stat> {
        // SAFETY: `libc::stat` is POD and valid when zero-initialized.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is open and `&mut st` is a valid writable `libc::stat`.
        if unsafe { libc::fstat(fd, &raw mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(st)
    }

    fn lstat_at(dir_fd: libc::c_int, name: &str) -> io::Result<libc::stat> {
        let c_name = CString::new(name).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("name contains NUL: {err}"),
            )
        })?;
        // SAFETY: `libc::stat` is POD and valid when zero-initialized.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `dir_fd` is open, `c_name` is NUL-terminated, and `&mut st` is valid.
        if unsafe {
            libc::fstatat(
                dir_fd,
                c_name.as_ptr(),
                &raw mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(st)
    }

    fn read_dir_names(dir_fd: libc::c_int) -> Result<Vec<String>, SupervisorError> {
        // Duplicate the directory FD so `fdopendir` / `closedir` does not close the caller's FD.
        // SAFETY: `dir_fd` is an open directory fd.
        let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(SupervisorError::from(io::Error::last_os_error()));
        }
        // SAFETY: `dup_fd` is an owned open directory fd transferred to `fdopendir`.
        let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
        if dir_ptr.is_null() {
            let err = io::Error::last_os_error();
            // SAFETY: `fdopendir` failed so we still own `dup_fd`.
            unsafe { libc::close(dup_fd) };
            return Err(SupervisorError::from(err));
        }

        let mut names = Vec::new();
        loop {
            // SAFETY: `dir_ptr` is a valid open `DIR*`.
            let entry = unsafe { libc::readdir(dir_ptr) };
            if entry.is_null() {
                break;
            }
            // SAFETY: `entry` is non-null and `d_name` is a NUL-terminated C string.
            let c_str = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
            let name = c_str.to_string_lossy();
            if name == "." || name == ".." {
                continue;
            }
            names.push(name.into_owned());
        }

        // SAFETY: `dir_ptr` is closed exactly once.
        unsafe { libc::closedir(dir_ptr) };
        names.sort();
        Ok(names)
    }
}

#[cfg(not(target_os = "linux"))]
mod portable_walker {
    use std::fs::{self, File};
    use std::io;
    use std::path::Path;

    use super::{HarvestEntryMeta, HarvestState, MAX_HARVEST_DEPTH, validate_harvest_entry};
    use crate::error::SupervisorError;

    const PORTABLE_DEV_ID: u64 = 1;

    pub(super) fn harvest_portable<W: io::Write>(
        run_root: &Path,
        include_output: bool,
        state: &mut HarvestState<'_, W>,
    ) -> Result<(), SupervisorError> {
        if include_output && !state.deadline_exceeded() {
            let output_path = run_root.join("output.json");
            if output_path.exists() || output_path.symlink_metadata().is_ok() {
                harvest_path(&output_path, "output.json", 1, true, state)?;
            }
        }

        let artifacts_root = run_root.join("artifacts");
        if !state.deadline_exceeded()
            && let Ok(meta) = fs::symlink_metadata(&artifacts_root)
        {
            if meta.file_type().is_symlink() {
                state.emit_error(
                    Some("artifacts".to_owned()),
                    "symlink rejected by O_NOFOLLOW",
                )?;
                return Ok(());
            }
            if meta.is_dir() {
                walk_dir_portable(&artifacts_root, "artifacts", 1, state)?;
            }
        }
        Ok(())
    }

    fn walk_dir_portable<W: io::Write>(
        dir: &Path,
        rel_prefix: &str,
        dir_depth: usize,
        state: &mut HarvestState<'_, W>,
    ) -> Result<(), SupervisorError> {
        let Ok(read_dir) = fs::read_dir(dir) else {
            return Ok(());
        };
        let mut entries = Vec::new();
        for item in read_dir.flatten() {
            entries.push(item);
        }
        entries.sort_by_key(fs::DirEntry::file_name);

        for entry in entries {
            if state.deadline_exceeded() {
                state.emit_error(None, "harvest deadline exceeded")?;
                return Ok(());
            }
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy();
            let wire_path = format!("{rel_prefix}/{name}");
            let entry_depth = dir_depth + 1;

            if entry_depth > MAX_HARVEST_DEPTH {
                state.emit_error(
                    Some(wire_path),
                    format!("path depth {entry_depth} exceeds maximum {MAX_HARVEST_DEPTH}"),
                )?;
                continue;
            }

            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                state.emit_error(Some(wire_path), "failed reading entry metadata")?;
                continue;
            };
            if meta.file_type().is_symlink() {
                state.emit_error(Some(wire_path), "symlink rejected by O_NOFOLLOW")?;
                continue;
            }
            if meta.is_dir() {
                walk_dir_portable(&path, &wire_path, entry_depth, state)?;
            } else {
                harvest_path(&path, &wire_path, entry_depth, false, state)?;
            }
        }
        Ok(())
    }

    fn harvest_path<W: io::Write>(
        path: &Path,
        wire_path: &str,
        depth: usize,
        is_output_json: bool,
        state: &mut HarvestState<'_, W>,
    ) -> Result<(), SupervisorError> {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) => {
                return state.emit_error(
                    Some(wire_path.to_owned()),
                    format!("metadata failed: {err}"),
                );
            }
        };

        let entry_meta = HarvestEntryMeta {
            is_regular_file: meta.file_type().is_file(),
            dev: PORTABLE_DEV_ID,
            nlink: 1,
            size_bytes: meta.len(),
            depth,
        };
        if let Err(rejection) =
            validate_harvest_entry(wire_path, entry_meta, PORTABLE_DEV_ID, MAX_HARVEST_DEPTH)
        {
            return state.emit_error(Some(wire_path.to_owned()), rejection.to_string());
        }

        let file = match File::open(path) {
            Ok(f) => f,
            Err(err) => {
                return state.emit_error(Some(wire_path.to_owned()), format!("open failed: {err}"));
            }
        };
        state.stream_validated_file(wire_path, file, entry_meta.size_bytes, is_output_json)
    }
}
