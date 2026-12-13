//! Firecracker `jailer` chroot layout: which host files are staged into the jail and the
//! in-jail paths the boot plan must use once Firecracker runs `chroot`ed.

use std::path::{Path, PathBuf};

use crate::firecracker::api::VmPlanInput;

/// In-jail path of the `vmlinux` kernel.
pub const JAIL_KERNEL_PATH: &str = "/vmlinux";
/// In-jail path of the Guest Supervisor initramfs.
pub const JAIL_INITRAMFS_PATH: &str = "/initramfs";
/// In-jail path of the read-only OCI rootfs image (`/dev/vda`).
pub const JAIL_ROOTFS_PATH: &str = "/rootfs.ext4";
/// In-jail path of the writable scratch disk (`/dev/vdb`).
pub const JAIL_SCRATCH_PATH: &str = "/scratch.ext4";
/// In-jail path of the optional read-only Workspace image (`/dev/vdc`).
pub const JAIL_WORKSPACE_PATH: &str = "/workspace.ext4";
/// In-jail directory holding the API socket and the `virtio-vsock` sockets.
pub const JAIL_RUN_DIR: &str = "/run";
/// In-jail base path of the `virtio-vsock` socket; per-port listeners append `_<port>`.
pub const JAIL_VSOCK_PATH: &str = "/run/vsock.sock";

/// Staged boot inputs inside the jail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedInput {
    /// Host file outside the jail.
    pub source: PathBuf,
    /// Host path of its copy or hard link inside the chroot.
    pub destination: PathBuf,
}

/// Layout of one Firecracker `jailer` chroot (`<chroot_base>/<exec>/<id>/root`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JailLayout {
    chroot_root: PathBuf,
}

impl JailLayout {
    /// Creates the layout for the chroot rooted at `chroot_root`.
    #[must_use]
    pub fn new(chroot_root: impl Into<PathBuf>) -> Self {
        Self {
            chroot_root: chroot_root.into(),
        }
    }

    /// Rewrites every host path in `plan` to the path Firecracker sees inside the chroot.
    #[must_use]
    pub fn jail_plan(&self, plan: &VmPlanInput) -> VmPlanInput {
        VmPlanInput {
            kernel_image_path: PathBuf::from(JAIL_KERNEL_PATH),
            initramfs_path: PathBuf::from(JAIL_INITRAMFS_PATH),
            rootfs_path: PathBuf::from(JAIL_ROOTFS_PATH),
            scratch_path: PathBuf::from(JAIL_SCRATCH_PATH),
            workspace_path: plan
                .workspace_path
                .as_ref()
                .map(|_| PathBuf::from(JAIL_WORKSPACE_PATH)),
            vsock_uds_path: PathBuf::from(JAIL_VSOCK_PATH),
            ..plan.clone()
        }
    }

    /// Lists the read-only boot inputs (kernel, initramfs, rootfs, optional workspace) to stage.
    #[must_use]
    pub fn read_only_inputs(&self, plan: &VmPlanInput) -> Vec<StagedInput> {
        self.read_only_input_paths(
            &plan.kernel_image_path,
            &plan.initramfs_path,
            &plan.rootfs_path,
            plan.workspace_path.as_deref(),
        )
    }

    /// Lists read-only boot inputs from raw host paths without needing a full [`VmPlanInput`].
    #[must_use]
    pub fn read_only_input_paths(
        &self,
        kernel_image_path: &Path,
        initramfs_path: &Path,
        rootfs_path: &Path,
        workspace_path: Option<&Path>,
    ) -> Vec<StagedInput> {
        [
            Some((kernel_image_path, JAIL_KERNEL_PATH)),
            Some((initramfs_path, JAIL_INITRAMFS_PATH)),
            Some((rootfs_path, JAIL_ROOTFS_PATH)),
            workspace_path.map(|ws| (ws, JAIL_WORKSPACE_PATH)),
        ]
        .into_iter()
        .flatten()
        .map(|(source, jail_path)| StagedInput {
            source: source.to_path_buf(),
            destination: self.host_path(jail_path),
        })
        .collect()
    }

    /// Host path of the writable scratch disk inside the chroot.
    #[must_use]
    pub fn scratch_host_path(&self) -> PathBuf {
        self.host_path(JAIL_SCRATCH_PATH)
    }

    /// Host path of Firecracker's `virtio-vsock` base socket inside the chroot.
    #[must_use]
    pub fn vsock_host_path(&self) -> PathBuf {
        self.host_path(JAIL_VSOCK_PATH)
    }

    /// Host path of the chroot's `run` directory.
    #[must_use]
    pub fn run_dir_host_path(&self) -> PathBuf {
        self.host_path(JAIL_RUN_DIR)
    }

    /// Per-instance jail directory (`<chroot_base>/<exec>/<id>`) removed on teardown.
    #[must_use]
    pub fn instance_dir(&self) -> Option<&Path> {
        self.chroot_root.parent()
    }

    fn host_path(&self, jail_path: &str) -> PathBuf {
        self.chroot_root.join(jail_path.trim_start_matches('/'))
    }
}

/// Places a read-only boot input inside the jail.
///
/// A world-readable `source` is hard-linked, so shared images are not duplicated and their
/// ownership is left alone (changing it would change the shared inode). Otherwise, or when the
/// link fails (for example across filesystems), `source` is copied and the copy is made
/// `uid:gid` mode `0400` so only the jailed Firecracker can read it.
///
/// # Errors
///
/// Returns an I/O error if linking, copying, or changing ownership fails.
#[cfg(unix)]
pub fn stage_read_only_input(
    source: &Path,
    destination: &Path,
    uid: u32,
    gid: u32,
) -> std::io::Result<()> {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};

    /// "Other" read bit: a world-readable image can be shared by hard link without granting the
    /// jailed uid anything it could not already do.
    const WORLD_READABLE: u32 = 0o004;
    /// Mode of a private copy owned by the jailed uid.
    const PRIVATE_COPY_MODE: u32 = 0o400;

    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::remove_file(destination) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    if fs::metadata(source)?.mode() & WORLD_READABLE != 0
        && fs::hard_link(source, destination).is_ok()
    {
        return Ok(());
    }
    fs::copy(source, destination)?;
    chown(destination, Some(uid), Some(gid))?;
    fs::set_permissions(destination, fs::Permissions::from_mode(PRIVATE_COPY_MODE))
}
