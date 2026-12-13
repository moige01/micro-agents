//! Startup-pinned host directory traversal (`O_NOFOLLOW`) and sparse FD staging into jails.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

/// Chunk size for sparse-preserving `scratch.ext4` copies (`64 KiB`).
const SPARSE_COPY_CHUNK_BYTES: usize = 64 * 1024;
/// World-readable bit allowing zero-copy `linkat` for shared read-only assets.
const WORLD_READABLE_MODE: u32 = 0o004;
/// Private read-only mode applied to copied jail inputs.
const JAIL_RO_COPY_MODE: u32 = 0o400;
/// Private read-write mode applied to the jail's `scratch.ext4`.
const JAIL_RW_SCRATCH_MODE: u32 = 0o600;

/// Opens `path` as a regular file only if it lives beneath one of `allowed_dirs` with zero
/// symlink components (`O_NOFOLLOW` at every traversal step).
///
/// # Errors
///
/// Returns an I/O error (`PermissionDenied`, `InvalidInput`, or `ELOOP`) when `path` escapes
/// `allowed_dirs`, traverses a symlink, or is not a regular file.
pub fn open_pinned_regular_file(allowed_dirs: &[PathBuf], path: &Path) -> io::Result<File> {
    let (_parent, _name, file) = open_pinned_with_parent(allowed_dirs, path)?;
    Ok(file)
}

fn open_pinned_with_parent(
    allowed_dirs: &[PathBuf],
    path: &Path,
) -> io::Result<(OwnedFd, CString, File)> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("broker source path '{}' must be absolute", path.display()),
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "broker source path '{}' must not contain '.' or '..'",
                    path.display()
                ),
            ));
        }
    }

    let mut matched: Option<(&PathBuf, &Path)> = None;
    for base in allowed_dirs {
        if let Ok(rel) = path.strip_prefix(base)
            && !rel.as_os_str().is_empty()
        {
            matched = Some((base, rel));
            break;
        }
    }
    let Some((base, rel)) = matched else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "source path '{}' is outside broker startup-pinned directories",
                path.display()
            ),
        ));
    };

    let base_meta = fs::symlink_metadata(base)?;
    if base_meta.file_type().is_symlink() || !base_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("pinned base '{}' must be a real directory", base.display()),
        ));
    }
    let mut dir_fd = open_dir_nofollow(base)?;

    let mut components: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => components.push(seg),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsupported path component in '{}'", path.display()),
                ));
            }
        }
    }
    let Some((file_seg, dir_segs)) = components.split_last() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("missing filename under pinned dir '{}'", path.display()),
        ));
    };

    for seg in dir_segs {
        dir_fd = openat_dir_nofollow(dir_fd.as_raw_fd(), seg)?;
    }

    let c_name = to_cstring(file_seg)?;
    let file = openat_file_nofollow(dir_fd.as_raw_fd(), &c_name)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("broker source '{}' is not a regular file", path.display()),
        ));
    }

    Ok((dir_fd, c_name, file))
}

/// Stages a pinned host read-only input into `<chroot_root>/<dest>` without following symlinks.
///
/// World-readable sources are hard-linked via `linkat` (without `AT_SYMLINK_FOLLOW`) so shared
/// images are not duplicated; private sources or cross-device paths are copied from the already
/// verified file descriptor as `uid:gid` mode `0400`.
///
/// # Errors
///
/// Returns an I/O error if `source` fails pinned validation, linking fails permanently, or
/// copying/ownership fails.
pub fn stage_pinned_input_into_jail(
    allowed_dirs: &[PathBuf],
    source: &Path,
    destination: &Path,
    uid: u32,
    gid: u32,
    use_chown: bool,
) -> io::Result<()> {
    let (src_parent_fd, src_name, mut src_file) = open_pinned_with_parent(allowed_dirs, source)?;
    let src_meta = src_file.metadata()?;

    if let Some(dst_parent) = destination.parent() {
        fs::create_dir_all(dst_parent)?;
    }
    match fs::remove_file(destination) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }

    if src_meta.mode() & WORLD_READABLE_MODE != 0
        && try_linkat_nofollow(src_parent_fd.as_raw_fd(), &src_name, destination).is_ok()
    {
        return Ok(());
    }

    let mut dst_file = create_exclusive_jail_file(destination, JAIL_RO_COPY_MODE)?;
    io::copy(&mut src_file, &mut dst_file)?;
    if use_chown {
        fchown_fd(dst_file.as_raw_fd(), uid, gid)?;
    }
    dst_file.set_permissions(fs::Permissions::from_mode(JAIL_RO_COPY_MODE))?;
    Ok(())
}

/// Copies a Runtime-supplied `scratch.ext4` file descriptor into the jail while preserving sparse
/// holes and setting `uid:gid` mode `0600`.
///
/// # Errors
///
/// Returns an I/O error if `src` is not a regular file or writing/ownership fails.
pub fn copy_sparse_fd_to_jail(
    src: &mut File,
    destination: &Path,
    uid: u32,
    gid: u32,
    use_chown: bool,
) -> io::Result<()> {
    let meta = src.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "scratch descriptor passed to broker is not a regular file",
        ));
    }
    let total_len = meta.len();
    src.seek(SeekFrom::Start(0))?;

    if let Some(dst_parent) = destination.parent() {
        fs::create_dir_all(dst_parent)?;
    }
    match fs::remove_file(destination) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }

    let mut dst = create_exclusive_jail_file(destination, JAIL_RW_SCRATCH_MODE)?;
    let mut buf = vec![0_u8; SPARSE_COPY_CHUNK_BYTES];
    let mut offset = 0_u64;
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if chunk.iter().any(|&b| b != 0) {
            dst.seek(SeekFrom::Start(offset))?;
            dst.write_all(chunk)?;
        }
        offset = offset.saturating_add(u64::try_from(n).unwrap_or(0));
    }
    dst.set_len(total_len)?;
    if use_chown {
        fchown_fd(dst.as_raw_fd(), uid, gid)?;
    }
    dst.set_permissions(fs::Permissions::from_mode(JAIL_RW_SCRATCH_MODE))?;
    Ok(())
}

/// Changes ownership (`chown`) of a path when `use_chown` is enabled.
///
/// # Errors
///
/// Returns an I/O error if `chown` fails.
pub fn maybe_chown(path: &Path, uid: u32, gid: u32, use_chown: bool) -> io::Result<()> {
    if use_chown {
        std::os::unix::fs::chown(path, Some(uid), Some(gid))?;
    }
    Ok(())
}

fn try_linkat_nofollow(src_dir: RawFd, src_name: &CString, destination: &Path) -> io::Result<()> {
    let Some(dst_parent) = destination.parent() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination has no parent directory",
        ));
    };
    let Some(dst_name_os) = destination.file_name() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination has no file name",
        ));
    };
    let dst_dir = open_dir_nofollow(dst_parent)?;
    let dst_name = to_cstring(dst_name_os)?;
    // SAFETY: `src_dir` and `dst_dir` are valid open directory FDs, both names are NUL-terminated,
    // and flags `0` ensures `linkat` never follows a symlink.
    if unsafe {
        libc::linkat(
            src_dir,
            src_name.as_ptr(),
            dst_dir.as_raw_fd(),
            dst_name.as_ptr(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn create_exclusive_jail_file(path: &Path, mode: u32) -> io::Result<File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

fn fchown_fd(fd: RawFd, uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: `fd` is an open file descriptor owned by this function's caller.
    if unsafe { libc::fchown(fd, uid, gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn open_dir_nofollow(path: &Path) -> io::Result<OwnedFd> {
    let c_path = to_cstring(path.as_os_str())?;
    // SAFETY: `c_path` is a valid NUL-terminated path string.
    let raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` was freshly returned by `open(2)`.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn openat_dir_nofollow(dir_fd: RawFd, segment: &std::ffi::OsStr) -> io::Result<OwnedFd> {
    let c_seg = to_cstring(segment)?;
    // SAFETY: `dir_fd` is an open directory FD and `c_seg` is a NUL-terminated relative segment.
    let raw = unsafe {
        libc::openat(
            dir_fd,
            c_seg.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` was freshly returned by `openat(2)`.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn openat_file_nofollow(dir_fd: RawFd, c_name: &CString) -> io::Result<File> {
    // SAFETY: `dir_fd` is an open directory FD and `c_name` is a NUL-terminated filename.
    let raw = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` was freshly returned by `openat(2)` and is owned by nothing else.
    Ok(unsafe { File::from_raw_fd(raw) })
}

fn to_cstring(os: &std::ffi::OsStr) -> io::Result<CString> {
    CString::new(os.as_bytes()).map_err(|_nul| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path component contains interior NUL byte",
        )
    })
}
