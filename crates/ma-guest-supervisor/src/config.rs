//! Guest mount plans, security constants, and `Runtime > manifest > OCI` environment merging.

use std::collections::BTreeMap;
use std::time::Duration;

use ma_proto::WorkspaceMode;

/// Mount point for the read-only OCI rootfs block device (`/dev/vda`).
pub const LOWER_DIR: &str = "/mnt/lower";
/// Mount point for the writable ephemeral `ext4` scratch disk (`/dev/vdb`).
pub const SCRATCH_DIR: &str = "/mnt/scratch";
/// Mount point for the merged `overlayfs` rootfs passed to `chroot`.
pub const MERGED_DIR: &str = "/mnt/merged";
/// Lower mount point for `/dev/vdc` when mounting `/workspace` in `read_write` overlay mode.
pub const WORKSPACE_LOWER_DIR: &str = "/mnt/workspace_lower";
/// Block device carrying the read-only OCI rootfs image.
pub const ROOTFS_BLOCK_DEVICE: &str = "/dev/vda";
/// Block device carrying the writable ephemeral `ext4` scratch disk.
pub const SCRATCH_BLOCK_DEVICE: &str = "/dev/vdb";
/// Optional block device carrying the host-staged read-only Workspace image.
pub const WORKSPACE_BLOCK_DEVICE: &str = "/dev/vdc";
/// Source directory inside `initramfs` holding static helper binaries (including `ma-consult`).
pub const OPT_BIN_SRC: &str = "/opt/micro-agents/bin";
/// Target directory inside the merged rootfs bind-mounted read-only (`0555`).
pub const OPT_BIN_GUEST_PATH: &str = "/opt/micro-agents/bin";
/// Guest path where the ephemeral per-Sandbox proxy CA PEM is written (`0444`).
pub const PROXY_CA_GUEST_PATH: &str = "/etc/micro-agents/proxy-ca.pem";
/// Standard system CA bundle appended inside the ephemeral `overlayfs` when egress is enabled.
pub const SYSTEM_CA_BUNDLE_GUEST_PATH: &str = "/etc/ssl/certs/ca-certificates.crt";
/// Default safe `PATH` ensuring `/opt/micro-agents/bin` precedes standard system binary paths.
pub const DEFAULT_SAFE_PATH: &str =
    "/opt/micro-agents/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Default interval between Guest Supervisor `Heartbeat` control frames (`5s`).
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
/// Read-only permission mode (`0440`) for staged `/run/` files owned by `root:<agent_gid>`.
pub const STAGED_FILE_MODE: u32 = 0o440;
/// Read-only permission mode (`0555`) for `/opt/micro-agents/bin` and its static binaries.
pub const OPT_BIN_MODE: u32 = 0o555;
/// Read-only permission mode (`0444`) for `/etc/micro-agents/proxy-ca.pem`.
pub const PROXY_CA_MODE: u32 = 0o444;

const PROXY_ENV_KEYS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "http_proxy",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
];

const CA_ENV_KEYS: &[&str] = &[
    "SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
];

/// Declarative `overlayfs` mount configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayMountSpec {
    /// Read-only lower directory path.
    pub lowerdir: String,
    /// Writable upper directory path on `/dev/vdb`.
    pub upperdir: String,
    /// Overlayfs workdir on the same filesystem as `upperdir`.
    pub workdir: String,
    /// Merged mount target directory.
    pub target: String,
}

impl OverlayMountSpec {
    /// Formats the kernel `mount(2)` data option string (`lowerdir=...,upperdir=...,workdir=...`).
    #[must_use]
    pub fn mount_options(&self) -> String {
        format!(
            "lowerdir={},upperdir={},workdir={}",
            self.lowerdir, self.upperdir, self.workdir
        )
    }
}

/// Resolved mount plan for `/dev/vdc` at `/mnt/merged/workspace`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceMountPlan {
    /// No workspace block device attached (`WorkspaceMode::None`).
    None,
    /// Direct read-only `ext4` mount of `/dev/vdc` at `/mnt/merged/workspace` (`MS_RDONLY`).
    DirectReadOnly {
        /// Block device path (`/dev/vdc`).
        device: String,
        /// Target path (`/mnt/merged/workspace`).
        target: String,
    },
    /// Copy-on-write `overlayfs` over RO `/dev/vdc` with upper/work on `/dev/vdb`.
    OverlayReadWrite {
        /// Block device path (`/dev/vdc`).
        device: String,
        /// Underlying overlay mount specification.
        overlay: OverlayMountSpec,
    },
}

/// Formats the canonical `overlayfs` rootfs mount plan pairing `/dev/vda` (RO) and `/dev/vdb` (RW).
#[must_use]
pub fn plan_rootfs_overlay() -> OverlayMountSpec {
    OverlayMountSpec {
        lowerdir: LOWER_DIR.to_owned(),
        upperdir: format!("{SCRATCH_DIR}/upper"),
        workdir: format!("{SCRATCH_DIR}/work"),
        target: MERGED_DIR.to_owned(),
    }
}

/// Computes the `/workspace` mount plan for `mode`.
#[must_use]
pub fn plan_workspace_mount(mode: WorkspaceMode) -> WorkspaceMountPlan {
    match mode {
        WorkspaceMode::None => WorkspaceMountPlan::None,
        WorkspaceMode::ReadOnly => WorkspaceMountPlan::DirectReadOnly {
            device: WORKSPACE_BLOCK_DEVICE.to_owned(),
            target: format!("{MERGED_DIR}/workspace"),
        },
        WorkspaceMode::ReadWrite => WorkspaceMountPlan::OverlayReadWrite {
            device: WORKSPACE_BLOCK_DEVICE.to_owned(),
            overlay: OverlayMountSpec {
                lowerdir: WORKSPACE_LOWER_DIR.to_owned(),
                upperdir: format!("{SCRATCH_DIR}/workspace_upper"),
                workdir: format!("{SCRATCH_DIR}/workspace_work"),
                target: format!("{MERGED_DIR}/workspace"),
            },
        },
    }
}

/// Merges three environment layers enforcing strict `Runtime > manifest > OCI` precedence.
#[must_use]
pub fn merge_env_layers(
    oci_env: &[(String, String)],
    manifest_env: &[(String, String)],
    runtime_env: &[(String, String)],
) -> Vec<(String, String)> {
    let mut merged = BTreeMap::new();
    for (k, v) in oci_env {
        merged.insert(k.clone(), v.clone());
    }
    for (k, v) in manifest_env {
        merged.insert(k.clone(), v.clone());
    }
    for (k, v) in runtime_env {
        merged.insert(k.clone(), v.clone());
    }
    merged.into_iter().collect()
}

/// Builds the final environment vector for `Exec`, injecting proxy/CA vars when egress is enabled
/// and ensuring `/opt/micro-agents/bin` is present on `PATH`.
///
/// When `proxy_port` is `None` (air-gapped Sandbox), any stale `HTTP_PROXY`/`HTTPS_PROXY`
/// variables inherited from OCI defaults are stripped so agent CLIs cannot accidentally route
/// through an unintended proxy address.
#[must_use]
pub fn build_exec_env(
    oci_env: &[(String, String)],
    host_exec_env: &[(String, String)],
    proxy_port: Option<u16>,
    ca_cert_guest_path: Option<&str>,
) -> Vec<(String, String)> {
    let mut merged: BTreeMap<String, String> = merge_env_layers(oci_env, &[], host_exec_env)
        .into_iter()
        .collect();

    if let Some(port) = proxy_port {
        let proxy_url = format!("http://127.0.0.1:{port}");
        merged.insert("HTTP_PROXY".to_owned(), proxy_url.clone());
        merged.insert("HTTPS_PROXY".to_owned(), proxy_url.clone());
        merged.insert("http_proxy".to_owned(), proxy_url.clone());
        merged.insert("https_proxy".to_owned(), proxy_url);
        merged.insert("NO_PROXY".to_owned(), "127.0.0.1,localhost".to_owned());
        merged.insert("no_proxy".to_owned(), "127.0.0.1,localhost".to_owned());

        if let Some(ca_path) = ca_cert_guest_path {
            for key in CA_ENV_KEYS {
                merged.insert((*key).to_owned(), ca_path.to_owned());
            }
        }
    } else {
        for key in PROXY_ENV_KEYS {
            merged.remove(*key);
        }
        for key in CA_ENV_KEYS {
            if merged.get(*key).is_some_and(|v| v == PROXY_CA_GUEST_PATH) {
                merged.remove(*key);
            }
        }
    }

    match merged.get("PATH").cloned() {
        Some(existing) if existing.split(':').any(|seg| seg == OPT_BIN_GUEST_PATH) => {}
        Some(existing) if !existing.is_empty() => {
            merged.insert(
                "PATH".to_owned(),
                format!("{OPT_BIN_GUEST_PATH}:{existing}"),
            );
        }
        _ => {
            merged.insert("PATH".to_owned(), DEFAULT_SAFE_PATH.to_owned());
        }
    }

    merged
        .entry("HOME".to_owned())
        .or_insert_with(|| "/tmp".to_owned());

    merged.into_iter().collect()
}
