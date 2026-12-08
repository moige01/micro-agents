//! Per-Sandbox sparse `ext4` scratch disk (`/dev/vdb`) creation shared by every VMM backend.

use std::path::Path;

use ma_core::traits::VmmError;
use tokio::process::Command;

/// Smallest scratch disk created, in MiB; `mke2fs` needs room for the journal and inode tables.
pub const MIN_SCRATCH_MIB: u64 = 16;

const BYTES_PER_MIB: u64 = 1024 * 1024;

/// Creates a sparse file of `size_mib` MiB (at least [`MIN_SCRATCH_MIB`]) and formats it as `ext4`.
///
/// `mke2fs` runs as a child process awaited on the Tokio reactor, so formatting never blocks a
/// runtime worker thread. Inode tables and the journal are initialised eagerly so the guest never
/// pays for lazy initialisation on first write.
///
/// # Errors
///
/// Returns [`VmmError`] if the file cannot be created or sized, or `mke2fs` cannot run or fails.
pub async fn create_sparse_ext4(
    mke2fs: &Path,
    scratch_path: &Path,
    size_mib: u64,
) -> Result<(), VmmError> {
    let size_bytes = size_mib.max(MIN_SCRATCH_MIB).saturating_mul(BYTES_PER_MIB);
    let file = tokio::fs::File::create(scratch_path).await.map_err(|err| {
        VmmError::backend(format!(
            "failed creating sparse scratch disk '{}': {err}",
            scratch_path.display()
        ))
    })?;
    file.set_len(size_bytes).await.map_err(|err| {
        VmmError::backend(format!(
            "failed sizing sparse scratch disk '{}': {err}",
            scratch_path.display()
        ))
    })?;
    drop(file);

    let output = Command::new(mke2fs)
        .args([
            "-t",
            "ext4",
            "-q",
            "-F",
            "-E",
            "lazy_itable_init=0,lazy_journal_init=0",
        ])
        .arg(scratch_path)
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|err| {
            VmmError::backend(format!(
                "failed running '{}' to format scratch disk '{}': {err} (install e2fsprogs)",
                mke2fs.display(),
                scratch_path.display()
            ))
        })?;
    if !output.status.success() {
        return Err(VmmError::backend(format!(
            "mke2fs failed formatting '{}': {}",
            scratch_path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}
