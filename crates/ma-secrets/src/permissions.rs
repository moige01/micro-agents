//! Cross-platform file permission helpers for secret material (`0600` on Unix).

use std::fs;
use std::io;
use std::path::Path;

use rand::RngCore;

/// Restricts `path` permissions to owner-read/write (`0600`) on Unix platforms.
///
/// On non-Unix platforms (such as Windows), this logs a debug trace and succeeds so
/// cross-platform tests and local development remain functional.
///
/// # Errors
///
/// Returns an I/O error if setting filesystem permissions fails on Unix.
pub fn set_owner_only_permissions(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    tracing::debug!(
        path = %path.display(),
        "skipping POSIX 0600 chmod on non-Unix host"
    );
    Ok(())
}

/// Atomically writes `bytes` to `path` with owner-only (`0600` on Unix) permissions.
///
/// Writes into a unique temporary file in the same parent directory, applies `0600`
/// permissions, syncs the file to disk, and atomically renames it into place.
///
/// # Errors
///
/// Returns an I/O error if parent creation, temp file write, permission restriction,
/// or rename fails.
pub fn atomic_write_owner_only(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path '{}' has no parent directory", path.display()),
        )
    })?;
    fs::create_dir_all(parent)?;

    let mut suffix = [0_u8; 8];
    rand::rng().fill_bytes(&mut suffix);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", hex::encode(suffix)));

    let write_res = (|| -> io::Result<()> {
        let mut file = open_temp_file(&tmp_path)?;
        std::io::Write::write_all(&mut file, bytes)?;
        file.sync_all()?;
        drop(file);
        set_owner_only_permissions(&tmp_path)?;
        fs::rename(&tmp_path, path)?;
        set_owner_only_permissions(path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn open_temp_file(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}
