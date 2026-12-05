//! `VzHelperSpec` serialization, validation, and block-only disk attachment planning.

use std::collections::BTreeMap;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;

use ma_proto::{PORT_CONSULT, PORT_CONTROL, PORT_EGRESS_PROXY, PORT_LOGS, PORT_TRANSFER};
use serde::{Deserialize, Serialize};

use crate::VzHelperError;

/// Canonical 5 Guest-to-Host `virtio-vsock` ports bridged symmetrically with Linux Firecracker.
pub const ALL_VSOCK_PORTS: [u32; 5] = [
    PORT_CONTROL,
    PORT_EGRESS_PROXY,
    PORT_CONSULT,
    PORT_LOGS,
    PORT_TRANSFER,
];

/// Default Linux kernel command-line arguments for Apple `Virtualization.framework` Linux guests.
pub const DEFAULT_VZ_BOOT_ARGS: &str = "console=hvc0 panic=1 quiet";

/// Logical block device slot attached to the guest Linux kernel via `VZVirtioBlockDeviceConfiguration`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskSlot {
    /// `/dev/vda`: read-only OCI rootfs `ext4` block image.
    Rootfs,
    /// `/dev/vdb`: ephemeral writable scratch `ext4` disk.
    Scratch,
    /// `/dev/vdc`: optional host-staged read-only Workspace `ext4` block image.
    Workspace,
}

/// Ordered `virtio-blk` attachment plan entry passed to `Virtualization.framework`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskAttachment {
    /// Logical disk slot.
    pub slot: DiskSlot,
    /// Guest Linux block device path (`/dev/vda`, `/dev/vdb`, or `/dev/vdc`).
    pub guest_device: &'static str,
    /// Host backing `.ext4` block image path.
    pub host_path: PathBuf,
    /// Enforced at the hypervisor `VZDiskImageStorageDeviceAttachment` boundary.
    pub read_only: bool,
}

/// Host-side listener endpoint bound by `VzBackend` for one Guest-to-Host `virtio-vsock` port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VsockEndpoint {
    /// Unix domain socket path pre-bound by the host daemon (production macOS path).
    UnixSocket {
        /// Filesystem path of the pre-bound Unix socket (for example `<sandbox_dir>/vsock.sock_5001`).
        path: PathBuf,
    },
    /// Loopback TCP address used for cross-platform bridge testing.
    TcpLoopback {
        /// Loopback `SocketAddr` (`127.0.0.1:<port>` or `[::1]:<port>`).
        addr: SocketAddr,
    },
}

/// Complete launch specification passed from `VzBackend` to `micro-agents-vz-helper`.
///
/// Explicitly forbids unknown fields so `virtio-net` interfaces can never be configured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VzHelperSpec {
    /// Unique Sandbox identifier (`sbx_...`).
    pub sandbox_id: String,
    /// Virtual CPU count (`>= 1`).
    pub vcpus: u32,
    /// Guest RAM allocation in MiB (`>= 1`).
    pub memory_mib: u64,
    /// Path to uncompressed Linux kernel (`vmlinux` / `Image`).
    pub kernel_image_path: PathBuf,
    /// Path to `initramfs` carrying the static musl PID 1 Guest Supervisor.
    pub initramfs_path: PathBuf,
    /// Linux kernel command-line arguments.
    pub boot_args: String,
    /// Path to read-only OCI rootfs `ext4` image (`/dev/vda`).
    pub rootfs_path: PathBuf,
    /// Path to writable ephemeral scratch `ext4` image (`/dev/vdb`).
    pub scratch_path: PathBuf,
    /// Optional path to read-only host-staged Workspace `ext4` image (`/dev/vdc`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_path: Option<PathBuf>,
    /// Pre-bound host bridge endpoints for all 5 Guest-to-Host `virtio-vsock` ports (`5001`–`5005`).
    pub vsock_ports: BTreeMap<u32, VsockEndpoint>,
    /// Optional inherited parent-death pipe file descriptor (when not using stdin).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_death_fd: Option<i32>,
    /// Optional host path where guest `virtio-console` serial output is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_log_path: Option<PathBuf>,
}

impl VzHelperSpec {
    /// Always returns `0`: Micro Agents V1 Sandboxes attach zero `virtio-net` interfaces.
    #[must_use]
    pub const fn virtio_net_count(&self) -> usize {
        0
    }

    /// Returns the guest memory size in bytes (`memory_mib * 1024 * 1024`).
    #[must_use]
    pub const fn memory_bytes(&self) -> u64 {
        self.memory_mib.saturating_mul(1024 * 1024)
    }

    /// Validates all invariants (non-empty ID/paths, `vcpus >= 1`, `memory_mib >= 1`, all 5 vsock ports).
    ///
    /// # Errors
    ///
    /// Returns [`VzHelperError`] when any required field is invalid or any canonical port is missing.
    pub fn validate(&self) -> Result<(), VzHelperError> {
        if self.sandbox_id.trim().is_empty() {
            return Err(VzHelperError::invalid_config(
                "sandbox_id must not be empty",
            ));
        }
        if self.vcpus == 0 {
            return Err(VzHelperError::invalid_config("vcpus must be >= 1"));
        }
        if self.memory_mib == 0 {
            return Err(VzHelperError::invalid_config("memory_mib must be >= 1"));
        }
        for (label, path) in [
            ("kernel_image_path", &self.kernel_image_path),
            ("initramfs_path", &self.initramfs_path),
            ("rootfs_path", &self.rootfs_path),
            ("scratch_path", &self.scratch_path),
        ] {
            if path.as_os_str().is_empty() {
                return Err(VzHelperError::invalid_config(format!(
                    "{label} must not be empty"
                )));
            }
        }
        if let Some(ws) = &self.workspace_path
            && ws.as_os_str().is_empty()
        {
            return Err(VzHelperError::invalid_config(
                "workspace_path must not be empty when set",
            ));
        }
        for port in ALL_VSOCK_PORTS {
            let Some(endpoint) = self.vsock_ports.get(&port) else {
                return Err(VzHelperError::invalid_config(format!(
                    "missing required Guest-to-Host vsock port {port}"
                )));
            };
            match endpoint {
                VsockEndpoint::UnixSocket { path } if path.as_os_str().is_empty() => {
                    return Err(VzHelperError::invalid_config(format!(
                        "vsock port {port} Unix socket path must not be empty"
                    )));
                }
                VsockEndpoint::TcpLoopback { addr } if !addr.ip().is_loopback() => {
                    return Err(VzHelperError::invalid_config(format!(
                        "vsock port {port} TCP bridge address '{addr}' must be loopback"
                    )));
                }
                VsockEndpoint::UnixSocket { .. } | VsockEndpoint::TcpLoopback { .. } => {}
            }
        }
        for &port in self.vsock_ports.keys() {
            if !ALL_VSOCK_PORTS.contains(&port) {
                return Err(VzHelperError::invalid_config(format!(
                    "unsupported Guest-to-Host vsock port {port}"
                )));
            }
        }
        Ok(())
    }

    /// Returns the ordered `virtio-blk` disk attachment plan (`/dev/vda` RO, `/dev/vdb` RW, optional `/dev/vdc` RO).
    #[must_use]
    pub fn disk_attachments(&self) -> Vec<DiskAttachment> {
        let mut disks = Vec::with_capacity(if self.workspace_path.is_some() { 3 } else { 2 });
        disks.push(DiskAttachment {
            slot: DiskSlot::Rootfs,
            guest_device: "/dev/vda",
            host_path: self.rootfs_path.clone(),
            read_only: true,
        });
        disks.push(DiskAttachment {
            slot: DiskSlot::Scratch,
            guest_device: "/dev/vdb",
            host_path: self.scratch_path.clone(),
            read_only: false,
        });
        if let Some(workspace_path) = &self.workspace_path {
            disks.push(DiskAttachment {
                slot: DiskSlot::Workspace,
                guest_device: "/dev/vdc",
                host_path: workspace_path.clone(),
                read_only: true,
            });
        }
        disks
    }

    /// Serializes this specification as pretty JSON after validating invariants.
    ///
    /// # Errors
    ///
    /// Returns [`VzHelperError`] if validation or JSON serialization fails.
    pub fn to_json(&self) -> Result<String, VzHelperError> {
        self.validate()?;
        serde_json::to_string_pretty(self).map_err(|err| {
            VzHelperError::invalid_config(format!("failed serializing VzHelperSpec: {err}"))
        })
    }

    /// Parses and validates a [`VzHelperSpec`] from a JSON string.
    ///
    /// # Errors
    ///
    /// Returns [`VzHelperError`] if JSON parsing or validation fails.
    pub fn from_json(raw: &str) -> Result<Self, VzHelperError> {
        let spec: Self = serde_json::from_str(raw).map_err(|err| {
            VzHelperError::invalid_config(format!("failed parsing VzHelperSpec JSON: {err}"))
        })?;
        spec.validate()?;
        Ok(spec)
    }

    /// Parses and validates a [`VzHelperSpec`] from any [`Read`] stream.
    ///
    /// # Errors
    ///
    /// Returns [`VzHelperError`] if reading, JSON parsing, or validation fails.
    pub fn from_reader(mut reader: impl Read) -> Result<Self, VzHelperError> {
        let mut buf = String::new();
        reader.read_to_string(&mut buf)?;
        Self::from_json(&buf)
    }
}
