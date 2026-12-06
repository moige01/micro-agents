//! Firecracker Unix-socket HTTP/1.1 (`micro_http`) client, response parser, and JSON config builders.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::PathBuf;

use ma_core::traits::VmmError;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Default Firecracker guest `virtio-vsock` CID (`>= 3`; CID 2 is always the host).
pub const DEFAULT_GUEST_VSOCK_CID: u32 = 3;
/// Default Linux kernel command-line arguments validated in the WSL 2 Firecracker prototype.
pub const DEFAULT_BOOT_ARGS: &str = "console=ttyS0 reboot=k panic=1 pci=off quiet";
/// Maximum HTTP response header block size accepted from Firecracker's local API socket (`16 KiB`).
pub const MAX_API_RESPONSE_HEADER_BYTES: usize = 16 * 1024;
/// Maximum HTTP response body size accepted from Firecracker's local API socket (`4 MiB`).
pub const MAX_API_RESPONSE_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Firecracker `PUT /machine-config` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineConfig {
    /// Number of vCPUs allocated to the `MicroVM`.
    pub vcpu_count: u32,
    /// Guest RAM allocation in MiB.
    pub mem_size_mib: u64,
    /// Simultaneous multithreading toggle (disabled by default for isolation).
    pub smt: bool,
}

/// Firecracker `PUT /boot-source` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootSource {
    /// Host path to uncompressed `vmlinux` kernel image.
    pub kernel_image_path: String,
    /// Host path to compressed or raw `initramfs` carrying PID 1 Guest Supervisor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initrd_path: Option<String>,
    /// Kernel command-line arguments.
    pub boot_args: String,
}

/// Firecracker `PUT /drives/{drive_id}` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveConfig {
    /// Logical drive identifier (`rootfs`, `scratch`, `workspace`).
    pub drive_id: String,
    /// Host path to backing `ext4` block image.
    pub path_on_host: String,
    /// Always `false` in V1 because `initramfs` boots PID 1 and mounts `/dev/vda` via `overlayfs`.
    pub is_root_device: bool,
    /// Read-only enforcement at the hypervisor `virtio-blk` boundary.
    pub is_read_only: bool,
}

/// Firecracker `PUT /vsock` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VsockConfig {
    /// Guest `virtio-vsock` CID (`>= 3`).
    pub guest_cid: u32,
    /// Base UDS path (`<sandbox_dir>/vsock.sock`; Firecracker routes port `P` to `vsock.sock_<P>`).
    pub uds_path: String,
}

/// Firecracker `PUT /actions` payload (`InstanceStart` or `SendCtrlAltDel`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceAction {
    /// Action name (`InstanceStart` or `SendCtrlAltDel`).
    pub action_type: String,
}

impl InstanceAction {
    /// Builds an `InstanceStart` action payload.
    #[must_use]
    pub fn instance_start() -> Self {
        Self {
            action_type: "InstanceStart".to_owned(),
        }
    }

    /// Builds a `SendCtrlAltDel` action payload for graceful guest reboot.
    #[must_use]
    pub fn send_ctrl_alt_del() -> Self {
        Self {
            action_type: "SendCtrlAltDel".to_owned(),
        }
    }
}

/// Inputs required to construct a complete block-only, zero-`virtio-net` Firecracker boot plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmPlanInput {
    /// vCPU count.
    pub vcpus: u32,
    /// Guest RAM in MiB.
    pub memory_mib: u64,
    /// Path to `vmlinux` kernel.
    pub kernel_image_path: PathBuf,
    /// Path to `initramfs` archive.
    pub initramfs_path: PathBuf,
    /// Kernel command-line arguments.
    pub boot_args: String,
    /// Path to read-only OCI rootfs `ext4` image (`/dev/vda`).
    pub rootfs_path: PathBuf,
    /// Path to writable ephemeral scratch `ext4` image (`/dev/vdb`).
    pub scratch_path: PathBuf,
    /// Optional path to read-only host-staged Workspace `ext4` image (`/dev/vdc`).
    pub workspace_path: Option<PathBuf>,
    /// Base path for Firecracker's `virtio-vsock` Unix domain socket (`vsock.sock`).
    pub vsock_uds_path: PathBuf,
    /// Guest `virtio-vsock` CID (`>= 3`).
    pub guest_cid: u32,
}

/// Single ordered Firecracker API `PUT` request `(path, json_value)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiCall {
    /// API endpoint path (for example `/machine-config` or `/drives/rootfs`).
    pub path: String,
    /// Serialized JSON request body.
    pub body_json: String,
}

/// Parsed HTTP/1.1 response from Firecracker's `micro_http` Unix-socket API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code (for example `204` or `400`).
    pub status_code: u16,
    /// Lowercase response header map.
    pub headers: BTreeMap<String, String>,
    /// Response body read strictly according to `Content-Length`.
    pub body: String,
}

impl HttpResponse {
    /// Returns `true` for 2xx responses (`200..=299`).
    #[must_use]
    pub const fn is_success(&self) -> bool {
        self.status_code >= 200 && self.status_code < 300
    }
}

/// Builds the ordered sequence of Firecracker `PUT` requests for a Sandbox with zero `virtio-net`
/// interfaces (`/machine-config`, `/boot-source`, `/drives/*`, `/vsock`, `/actions`).
///
/// # Errors
///
/// Returns [`VmmError`] if `vcpus == 0`, `memory_mib == 0`, `guest_cid < 3`, or serialization fails.
pub fn build_vm_boot_plan(input: &VmPlanInput) -> Result<Vec<ApiCall>, VmmError> {
    if input.vcpus == 0 {
        return Err(VmmError::invalid_input("Firecracker vcpus must be >= 1"));
    }
    if input.memory_mib == 0 {
        return Err(VmmError::invalid_input(
            "Firecracker memory_mib must be >= 1",
        ));
    }
    if input.guest_cid < 3 {
        return Err(VmmError::invalid_input(format!(
            "Firecracker guest_cid must be >= 3 (got {}; CID 0/1/2 are reserved)",
            input.guest_cid
        )));
    }

    let mut calls = Vec::with_capacity(if input.workspace_path.is_some() { 7 } else { 6 });

    calls.push(encode_api_call(
        "/machine-config",
        &MachineConfig {
            vcpu_count: input.vcpus,
            mem_size_mib: input.memory_mib,
            smt: false,
        },
    )?);

    calls.push(encode_api_call(
        "/boot-source",
        &BootSource {
            kernel_image_path: path_to_string(&input.kernel_image_path),
            initrd_path: Some(path_to_string(&input.initramfs_path)),
            boot_args: input.boot_args.clone(),
        },
    )?);

    // `/dev/vda`: immutable OCI rootfs block image
    calls.push(encode_api_call(
        "/drives/rootfs",
        &DriveConfig {
            drive_id: "rootfs".to_owned(),
            path_on_host: path_to_string(&input.rootfs_path),
            is_root_device: false,
            is_read_only: true,
        },
    )?);

    // `/dev/vdb`: ephemeral writable scratch ext4 disk
    calls.push(encode_api_call(
        "/drives/scratch",
        &DriveConfig {
            drive_id: "scratch".to_owned(),
            path_on_host: path_to_string(&input.scratch_path),
            is_root_device: false,
            is_read_only: false,
        },
    )?);

    // Optional `/dev/vdc`: host-staged read-only Workspace block image
    if let Some(workspace_path) = &input.workspace_path {
        calls.push(encode_api_call(
            "/drives/workspace",
            &DriveConfig {
                drive_id: "workspace".to_owned(),
                path_on_host: path_to_string(workspace_path),
                is_root_device: false,
                is_read_only: true,
            },
        )?);
    }

    // Native `virtio-vsock` device; explicitly ZERO `virtio-net` interfaces.
    calls.push(encode_api_call(
        "/vsock",
        &VsockConfig {
            guest_cid: input.guest_cid,
            uds_path: path_to_string(&input.vsock_uds_path),
        },
    )?);

    calls.push(encode_api_call(
        "/actions",
        &InstanceAction::instance_start(),
    )?);

    Ok(calls)
}

fn encode_api_call<T: Serialize>(path: &str, payload: &T) -> Result<ApiCall, VmmError> {
    let body_json = serde_json::to_string(payload).map_err(|err| {
        VmmError::backend(format!("failed serializing Firecracker {path}: {err}"))
    })?;
    Ok(ApiCall {
        path: path.to_owned(),
        body_json,
    })
}

fn path_to_string(path: &std::path::Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Formats an HTTP/1.1 `PUT` request with explicit `Content-Length` framing.
#[must_use]
pub fn format_put_request(path: &str, json_body: &str) -> String {
    format!(
        "PUT {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Accept: application/json\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: keep-alive\r\n\
         \r\n\
         {json_body}",
        json_body.len()
    )
}

/// Reads a single HTTP/1.1 response respecting `Content-Length` without waiting for EOF.
///
/// Firecracker's `micro_http` server keeps Unix domain sockets open even after sending `204 No
/// Content` or `Connection: close`, so callers must never read until EOF.
///
/// # Errors
///
/// Returns [`io::Error`] on malformed status lines, invalid or oversized `Content-Length`, or I/O
/// failure.
pub fn read_http_response<R: Read>(reader: &mut R) -> io::Result<HttpResponse> {
    let header_bytes = read_header_block_sync(reader)?;
    let (status_code, headers, content_length) = parse_header_block(&header_bytes)?;

    let mut body_bytes = vec![0_u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body_bytes)?;
    }
    Ok(HttpResponse {
        status_code,
        headers,
        body: String::from_utf8_lossy(&body_bytes).into_owned(),
    })
}

/// Asynchronously reads a single HTTP/1.1 response respecting `Content-Length` without EOF.
///
/// # Errors
///
/// Returns [`io::Error`] on malformed headers, invalid or oversized `Content-Length`, or I/O error.
pub async fn read_http_response_async<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<HttpResponse> {
    let header_bytes = read_header_block_async(reader).await?;
    let (status_code, headers, content_length) = parse_header_block(&header_bytes)?;

    let mut body_bytes = vec![0_u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body_bytes).await?;
    }
    Ok(HttpResponse {
        status_code,
        headers,
        body: String::from_utf8_lossy(&body_bytes).into_owned(),
    })
}

/// Sends an HTTP/1.1 `PUT` JSON payload over an async stream and parses the `Content-Length`
/// response without closing or waiting for EOF (supports keep-alive reuse).
///
/// # Errors
///
/// Returns [`VmmError`] on I/O failure or non-2xx HTTP status from Firecracker.
pub async fn send_put_json_async<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    path: &str,
    json_body: &str,
) -> Result<HttpResponse, VmmError> {
    let req = format_put_request(path, json_body);
    stream.write_all(req.as_bytes()).await.map_err(|err| {
        VmmError::backend(format!("Firecracker API write failed on {path}: {err}"))
    })?;
    stream.flush().await.map_err(|err| {
        VmmError::backend(format!("Firecracker API flush failed on {path}: {err}"))
    })?;

    let resp = read_http_response_async(stream).await.map_err(|err| {
        VmmError::backend(format!("Firecracker API read failed on {path}: {err}"))
    })?;

    if !resp.is_success() {
        return Err(VmmError::backend(format!(
            "Firecracker API PUT {path} returned HTTP {}: {}",
            resp.status_code, resp.body
        )));
    }
    Ok(resp)
}

fn read_header_block_sync<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0_u8; 1];

    loop {
        let n = reader.read(&mut byte)?;
        if n == 0 {
            if buf.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "empty HTTP response from Firecracker API",
                ));
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HTTP headers from Firecracker API",
            ));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") || buf.ends_with(b"\n\n") {
            return Ok(buf);
        }
        if buf.len() > MAX_API_RESPONSE_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Firecracker HTTP response headers exceeded maximum size",
            ));
        }
    }
}

async fn read_header_block_async<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0_u8; 1];

    loop {
        let n = reader.read(&mut byte).await?;
        if n == 0 {
            if buf.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "empty HTTP response from Firecracker API",
                ));
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HTTP headers from Firecracker API",
            ));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") || buf.ends_with(b"\n\n") {
            return Ok(buf);
        }
        if buf.len() > MAX_API_RESPONSE_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Firecracker HTTP response headers exceeded maximum size",
            ));
        }
    }
}

fn parse_header_block(raw: &[u8]) -> io::Result<(u16, BTreeMap<String, String>, usize)> {
    let text = std::str::from_utf8(raw).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("non-UTF-8 HTTP headers: {err}"),
        )
    })?;
    let mut lines = text.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status line"))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status code"))?
        .parse::<u16>()
        .map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid HTTP status code: {err}"),
            )
        })?;

    let mut headers = BTreeMap::new();
    let mut content_length = 0_usize;

    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let value = val.trim().to_owned();
            if key == "content-length" {
                content_length = value.parse::<usize>().map_err(|err| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid Content-Length header: {err}"),
                    )
                })?;
                if content_length > MAX_API_RESPONSE_BODY_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "Content-Length {content_length} exceeds cap {MAX_API_RESPONSE_BODY_BYTES}"
                        ),
                    ));
                }
            }
            headers.insert(key, value);
        }
    }

    Ok((status_code, headers, content_length))
}

/// Sends a single Firecracker `PUT` request over a Linux Unix domain socket.
///
/// # Errors
///
/// Returns [`VmmError`] if connecting to `api_sock` fails or Firecracker rejects the request.
#[cfg(target_os = "linux")]
pub async fn firecracker_put_uds(
    api_sock: &std::path::Path,
    path: &str,
    json_body: &str,
) -> Result<HttpResponse, VmmError> {
    let mut stream = tokio::net::UnixStream::connect(api_sock)
        .await
        .map_err(|err| {
            VmmError::backend(format!(
                "failed connecting to Firecracker API socket '{}': {err}",
                api_sock.display()
            ))
        })?;
    send_put_json_async(&mut stream, path, json_body).await
}
