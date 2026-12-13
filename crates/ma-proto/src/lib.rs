//! Five-port Guest-to-Host `virtio-vsock` CBOR wire protocol.
//!
//! All five `virtio-vsock` ports are initiated strictly Guest-to-Host. Every CBOR
//! port frames messages as `[u32_be length <= MAX_PORT_FRAME_LEN][CBOR payload]`,
//! validating the declared frame length before allocating a receive buffer.

#[cfg(not(unix))]
compile_error!(
    "micro-agents only supports Unix hosts (Linux and macOS); on Windows, build and run inside WSL 2 (`just linux-wsl`)."
);

use std::backtrace::Backtrace;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::io::{self, Read, Write};

use serde::Serialize;
use serde::de::DeserializeOwned;

/// Current wire protocol version exchanged in [`GuestControlMsg::Ready`].
pub const PROTOCOL_VERSION: u16 = 1;

/// Port `5001`: control handshake, heartbeats, cancellation, harvest, and shutdown.
pub const PORT_CONTROL: u32 = 5001;
/// Port `5002`: raw TCP-equivalent byte stream for the host Credential Proxy.
pub const PORT_EGRESS_PROXY: u32 = 5002;
/// Port `5003`: inter-agent Consultation RPC stream from `ma-consult`.
pub const PORT_CONSULT: u32 = 5003;
/// Port `5004`: structured stdout/stderr log streaming opened prior to `Exec`.
pub const PORT_LOGS: u32 = 5004;
/// Port `5005`: on-demand `/run/` input staging and Artifact harvest transfer.
pub const PORT_TRANSFER: u32 = 5005;

/// Maximum Port `5001` control frame size (`1 MiB`).
pub const MAX_CONTROL_FRAME_LEN: usize = 1024 * 1024;
/// Maximum Port `5003` consultation frame size (`4 MiB`).
pub const MAX_CONSULT_FRAME_LEN: usize = 4 * 1024 * 1024;
/// Maximum Port `5004` log frame size (`256 KiB`).
pub const MAX_LOG_FRAME_LEN: usize = 256 * 1024;
/// Maximum Port `5005` transfer frame size (`512 KiB`).
pub const MAX_TRANSFER_FRAME_LEN: usize = 512 * 1024;
/// Maximum chunk payload size (`256 KiB`) for Port `5005` and Port `5003` transfers.
pub const MAX_CHUNK_LEN: usize = 256 * 1024;
/// Maximum allowed relative path depth on the wire (matches guest `openat` depth cap).
pub const MAX_WIRE_PATH_DEPTH: usize = 8;

/// Error returned by wire framing, CBOR encoding/decoding, or path validation.
#[derive(Debug)]
pub struct ProtoError {
    kind: ErrorKind,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    Eof,
    FrameTooLarge { len: usize, max_len: usize },
    ZeroLengthFrame,
    InvalidPath { path: String, reason: &'static str },
    Encode(String),
    Decode(String),
    Io(io::Error),
}

impl ProtoError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            backtrace: Backtrace::capture(),
        }
    }

    /// Returns `true` when the peer closed the stream cleanly at a frame boundary.
    #[must_use]
    pub fn is_eof(&self) -> bool {
        matches!(self.kind, ErrorKind::Eof)
    }

    /// Returns `true` when a frame exceeded the configured per-port byte ceiling.
    #[must_use]
    pub fn is_frame_too_large(&self) -> bool {
        matches!(self.kind, ErrorKind::FrameTooLarge { .. })
    }

    /// Returns `true` when a relative wire path failed safety validation.
    #[must_use]
    pub fn is_invalid_path(&self) -> bool {
        matches!(self.kind, ErrorKind::InvalidPath { .. })
    }

    /// Returns `true` when CBOR serialization or deserialization failed.
    #[must_use]
    pub fn is_codec(&self) -> bool {
        matches!(self.kind, ErrorKind::Encode(_) | ErrorKind::Decode(_))
    }

    /// Returns `true` when the underlying I/O stream failed.
    #[must_use]
    pub fn is_io(&self) -> bool {
        matches!(self.kind, ErrorKind::Io(_))
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for ProtoError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ErrorKind::Eof => write!(f, "unexpected end of stream while reading frame"),
            ErrorKind::FrameTooLarge { len, max_len } => {
                write!(f, "frame length {len} exceeds maximum {max_len} bytes")
            }
            ErrorKind::ZeroLengthFrame => write!(f, "frame length must be greater than zero"),
            ErrorKind::InvalidPath { path, reason } => {
                write!(f, "invalid wire path '{path}': {reason}")
            }
            ErrorKind::Encode(msg) => write!(f, "failed to encode CBOR frame: {msg}"),
            ErrorKind::Decode(msg) => write!(f, "failed to decode CBOR frame: {msg}"),
            ErrorKind::Io(err) => write!(f, "wire I/O error: {err}"),
        }
    }
}

impl Error for ProtoError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.kind {
            ErrorKind::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for ProtoError {
    fn from(err: io::Error) -> Self {
        Self::new(ErrorKind::Io(err))
    }
}

/// Workspace mount mode requested by the host during `Prepare`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceMode {
    /// No `/workspace` block device attached.
    None,
    /// Mount `/dev/vdc` read-only at `/workspace`.
    ReadOnly,
    /// Mount `/dev/vdc` via ephemeral `overlayfs` onto the scratch disk.
    ReadWrite,
}

/// Metadata for a single file the guest must pull over Port `5005` during `Stage`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StageFileEntry {
    /// Relative path under `/run/` (for example `input.json`, `prompt.md`, `runtime/output-schema.json`).
    pub path: String,
    /// Expected byte length of the staged file.
    pub size_bytes: u64,
    /// Expected lowercase hex SHA-256 digest.
    pub sha256: String,
    /// Whether the guest must bind-mount the file read-only (`0440`).
    pub read_only: bool,
}

/// Manifest describing all `/run/` files to pull over Port `5005` during `Stage`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StageManifest {
    /// Ordered list of files that the host will stream over Port `5005`.
    pub files: Vec<StageFileEntry>,
}

/// Control messages sent by the Guest Supervisor (PID 1) to the Host over Port `5001`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuestControlMsg {
    /// Initial handshake emitted after rootfs overlay assembly.
    Ready {
        /// Wire protocol version spoken by the guest.
        protocol_version: u16,
        /// Guest uptime in milliseconds since PID 1 start.
        uptime_ms: u64,
    },
    /// Confirmation that workspace mounts and optional loopback proxy are ready.
    Prepared {
        /// Ephemeral loopback HTTP proxy port when egress is enabled.
        proxy_port: Option<u16>,
    },
    /// Confirmation that all `/run/` inputs were pulled over Port `5005` and mounted read-only.
    Staged,
    /// Periodic liveness heartbeat emitted during CLI execution.
    Heartbeat {
        /// Guest uptime in milliseconds.
        uptime_ms: u64,
    },
    /// Notification that the agent CLI process group has exited and been reaped.
    Exited {
        /// Process exit code if terminated normally.
        exit_code: Option<i32>,
        /// Signal number if terminated by a signal.
        signal: Option<i32>,
    },
    /// Confirmation that Port `5005` artifact harvest finished.
    Harvested {
        /// Whether this was a bounded partial diagnostic harvest.
        partial: bool,
        /// Number of harvested files streamed over Port `5005`.
        file_count: u32,
        /// Total harvested payload bytes streamed over Port `5005`.
        total_bytes: u64,
    },
    /// Protocol or guest runtime error reported by PID 1.
    Error {
        /// Machine-readable error code.
        code: String,
        /// Human-readable error message.
        message: String,
    },
}

/// Control messages sent by the Host Runtime to the Guest Supervisor over Port `5001`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostControlMsg {
    /// Configure `/workspace`, optional proxy CA, loopback proxy, and unprivileged UID/GID.
    Prepare {
        /// How `/dev/vdc` should be mounted at `/workspace`.
        workspace_mode: WorkspaceMode,
        /// Whether outbound HTTP/HTTPS egress over Port `5002` is enabled.
        egress_enabled: bool,
        /// Ephemeral per-Sandbox PEM CA certificate when egress MITM is enabled.
        proxy_ca_pem: Option<Vec<u8>>,
        /// Unprivileged agent user ID.
        agent_uid: u32,
        /// Unprivileged agent group ID.
        agent_gid: u32,
    },
    /// Instruct PID 1 to open Port `5005` and pull the listed `/run/` files.
    Stage {
        /// Files to stage onto scratch disk before execution.
        manifest: StageManifest,
    },
    /// Launch the configured coding agent CLI as `agent_uid:agent_gid`.
    Exec {
        /// Executable path or name inside the guest rootfs.
        command: String,
        /// CLI argument vector.
        args: Vec<String>,
        /// Resolved environment variables (`Runtime > manifest > OCI`).
        env: Vec<(String, String)>,
        /// Initial working directory inside the sandbox.
        workdir: String,
    },
    /// Request two-stage cancellation (`SIGTERM` -> grace -> `SIGKILL`) of the CLI process group.
    Cancel {
        /// Grace period in milliseconds before `SIGKILL`.
        grace_ms: u64,
    },
    /// Instruct PID 1 to open Port `5005` and push `/run/output.json` and `/run/artifacts/*`.
    Harvest {
        /// Whether to include `/run/output.json` (`true` for `output_mode: file`).
        include_output: bool,
        /// Whether this is a bounded diagnostic harvest after abnormal exit.
        partial: bool,
        /// Deadline in milliseconds for guest-side harvesting.
        deadline_ms: u64,
    },
    /// Instruct PID 1 to sync, unmount, and cleanly halt the microVM.
    Shutdown,
}

/// Stream identifier carried by Port `5004` log frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogStreamKind {
    /// Standard output from the agent CLI.
    Stdout,
    /// Standard error from the agent CLI.
    Stderr,
}

/// Single log chunk sent from Guest to Host over Port `5004`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LogFrame {
    /// Originating stream (`stdout` or `stderr`).
    pub stream: LogStreamKind,
    /// Monotonically increasing sequence number within the invocation.
    pub seq: u64,
    /// Guest timestamp in Unix epoch milliseconds.
    pub ts_ms: u64,
    /// Raw UTF-8 or binary log payload bytes.
    pub data: Vec<u8>,
}

/// File transfer frames exchanged over Port `5005` during `Stage` and `Harvest`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TransferMsg {
    /// Host announces the start of a staged file under `/run/`.
    StageFileStart {
        /// Safe relative path under `/run/`.
        path: String,
        /// Total expected size in bytes.
        size_bytes: u64,
        /// Lowercase hex SHA-256 digest.
        sha256: String,
        /// Whether the file must be bind-mounted read-only.
        read_only: bool,
    },
    /// Guest announces the start of a harvested file (`output.json` or `artifacts/...`).
    HarvestFileStart {
        /// Safe relative path (`output.json` or `artifacts/<rel>`).
        path: String,
        /// Declared file size in bytes.
        size_bytes: u64,
    },
    /// Data chunk belonging to the currently open staged or harvested file (`<= 256 KiB`).
    Chunk {
        /// Raw payload bytes.
        data: Vec<u8>,
    },
    /// Marks the end of the current file's chunk stream.
    FileEnd {
        /// Lowercase hex SHA-256 computed by the sender.
        sha256: String,
    },
    /// Marks the completion of all files in a stage or harvest transfer session.
    TransferDone {
        /// Total number of files transferred.
        file_count: u32,
        /// Total payload bytes transferred.
        total_bytes: u64,
    },
    /// Non-fatal per-file or transfer error reported during harvest.
    HarvestError {
        /// Relative path if associated with a specific file.
        path: Option<String>,
        /// Error description.
        message: String,
    },
}

/// Authorized Consultation target descriptor returned by Port `5003` `ListTargets`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ConsultTarget {
    /// Consultation binding name from the Flow manifest.
    pub name: String,
    /// Resolved Micro Agent name.
    pub agent: String,
    /// Resolved Micro Agent version.
    pub version: String,
    /// Human-readable agent description.
    pub description: String,
    /// Allowed consultation modes (`sync`, `async`).
    pub modes: Vec<String>,
    /// Serialized JSON Schema for the callee's input.
    pub input_schema_json: String,
}

/// Descriptor of an Artifact produced by a Consultation callee, downloadable via `FetchArtifact`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ConsultArtifactDescriptor {
    /// Unique persisted Artifact identifier (`art_...`).
    pub artifact_id: String,
    /// Logical artifact path relative to `/run/artifacts/` (for example `review-report.md`).
    pub name: String,
    /// MIME media type.
    pub content_type: String,
    /// Payload size in bytes.
    pub size_bytes: u64,
    /// Lowercase hex SHA-256 digest of the stored Artifact bytes.
    pub sha256: String,
}

/// Requests sent from `ma-consult` to the Host Runtime over Port `5003`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ConsultRequest {
    /// Discover authorized consultation targets for the calling sandbox.
    ListTargets,
    /// Invoke a consultation target synchronously and await its structured output.
    InvokeSync {
        /// Authorized consultation target name.
        target: String,
        /// JSON-encoded input payload matching the callee `input_schema`.
        input_json: String,
        /// Optional parent-scoped idempotency key.
        idempotency_key: Option<String>,
        /// Optional caller timeout hint in milliseconds.
        timeout_ms: Option<u64>,
        /// Number of `--attach` files streamed immediately after this request.
        #[serde(default)]
        attachment_count: u32,
    },
    /// Dispatch a detached consultation under the current Flow Run.
    InvokeAsync {
        /// Authorized consultation target name.
        target: String,
        /// JSON-encoded input payload matching the callee `input_schema`.
        input_json: String,
        /// Optional parent-scoped idempotency key.
        idempotency_key: Option<String>,
        /// Number of `--attach` files streamed immediately after this request.
        #[serde(default)]
        attachment_count: u32,
    },
    /// Announces the start of one caller `--attach` file staged into the callee's `/run/inputs/*`.
    AttachStart {
        /// Safe relative filename or path under `/run/inputs/`.
        path: String,
        /// Declared file size in bytes.
        size_bytes: u64,
    },
    /// Bounded attachment payload chunk (`<= MAX_CHUNK_LEN`).
    AttachChunk {
        /// Raw payload bytes.
        data: Vec<u8>,
    },
    /// Marks the end of the current attachment file with sender SHA-256 verification.
    AttachEnd {
        /// Lowercase hex SHA-256 digest computed by the sender.
        sha256: String,
    },
    /// Cancel an in-flight consultation invocation by ID.
    Cancel {
        /// Child invocation identifier.
        invocation_id: String,
    },
    /// Fetch a callee artifact into `/run/consultations/<id>/artifacts/*`.
    FetchArtifact {
        /// Child invocation identifier.
        invocation_id: String,
        /// Artifact identifier or relative artifact name.
        artifact_id: String,
    },
}

/// Responses sent from the Host Runtime to `ma-consult` over Port `5003`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ConsultResponse {
    /// Authorized targets for the calling sandbox.
    Targets {
        /// Target metadata list.
        targets: Vec<ConsultTarget>,
    },
    /// Result of a completed synchronous consultation.
    SyncResult {
        /// Callee invocation ID.
        invocation_id: String,
        /// Validated JSON output payload.
        output_json: String,
        /// Callee Artifact descriptors downloadable on demand via `FetchArtifact`.
        #[serde(default)]
        artifacts: Vec<ConsultArtifactDescriptor>,
    },
    /// Acknowledgement of an asynchronous consultation dispatch.
    AsyncAccepted {
        /// Newly created child invocation ID.
        invocation_id: String,
    },
    /// Acknowledgement of a cancellation request.
    Cancelled {
        /// Target invocation ID.
        invocation_id: String,
    },
    /// Announces the start of a streamed Artifact download in response to `FetchArtifact`.
    ArtifactStart {
        /// Persisted Artifact identifier (`art_...`).
        artifact_id: String,
        /// Safe relative artifact name.
        name: String,
        /// MIME media type.
        content_type: String,
        /// Total artifact size in bytes.
        size_bytes: u64,
        /// Expected lowercase hex SHA-256 digest.
        sha256: String,
    },
    /// Bounded Artifact payload chunk (`<= MAX_CHUNK_LEN`).
    ArtifactChunk {
        /// Raw payload bytes.
        data: Vec<u8>,
    },
    /// Marks the end of a streamed Artifact download.
    ArtifactEnd {
        /// Lowercase hex SHA-256 digest of the complete Artifact payload.
        sha256: String,
    },
    /// Structured non-fatal error returned to the caller without crashing it.
    Error {
        /// Machine-readable error code.
        code: String,
        /// Human-readable error message.
        message: String,
        /// Whether the caller may retry the consultation.
        retryable: bool,
        /// Callee invocation ID if one was created.
        invocation_id: Option<String>,
    },
}

/// Validates that a relative wire path uses `/` separators and cannot escape its root.
///
/// # Errors
///
/// Returns [`ProtoError`] when `path` is empty, starts with `/`, contains `\` or NUL bytes,
/// contains empty/`.`/`..` segments, or exceeds [`MAX_WIRE_PATH_DEPTH`] segments.
pub fn validate_relative_wire_path(path: &str) -> Result<(), ProtoError> {
    if path.is_empty() {
        return Err(ProtoError::new(ErrorKind::InvalidPath {
            path: path.to_owned(),
            reason: "path must not be empty",
        }));
    }
    if path.starts_with('/') {
        return Err(ProtoError::new(ErrorKind::InvalidPath {
            path: path.to_owned(),
            reason: "path must be relative",
        }));
    }
    if path.contains('\\') {
        return Err(ProtoError::new(ErrorKind::InvalidPath {
            path: path.to_owned(),
            reason: "backslashes are not permitted on the wire",
        }));
    }
    if path.contains('\0') {
        return Err(ProtoError::new(ErrorKind::InvalidPath {
            path: path.to_owned(),
            reason: "NUL bytes are not permitted",
        }));
    }

    let mut depth = 0_usize;
    for segment in path.split('/') {
        depth += 1;
        if depth > MAX_WIRE_PATH_DEPTH {
            return Err(ProtoError::new(ErrorKind::InvalidPath {
                path: path.to_owned(),
                reason: "path exceeds maximum depth",
            }));
        }
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ProtoError::new(ErrorKind::InvalidPath {
                path: path.to_owned(),
                reason: "path contains forbidden segment",
            }));
        }
    }

    Ok(())
}

/// Encodes `msg` as CBOR and writes a 4-byte big-endian length-prefixed frame synchronously.
///
/// # Errors
///
/// Returns [`ProtoError`] if CBOR encoding fails, the encoded frame exceeds `max_len`, or
/// writing to `writer` fails.
pub fn write_frame_limited<W, T>(mut writer: W, msg: &T, max_len: usize) -> Result<(), ProtoError>
where
    W: Write,
    T: Serialize,
{
    let payload = encode_cbor_limited(msg, max_len)?;
    let len_u32 = u32::try_from(payload.len()).map_err(|_overflow| {
        ProtoError::new(ErrorKind::FrameTooLarge {
            len: payload.len(),
            max_len,
        })
    })?;
    writer.write_all(&len_u32.to_be_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads a 4-byte big-endian length-prefixed CBOR frame synchronously, enforcing `max_len`
/// before allocating the receive buffer.
///
/// # Errors
///
/// Returns [`ProtoError`] on EOF, oversized frame header, I/O error, or CBOR decode failure.
pub fn read_frame_limited<R, T>(mut reader: R, max_len: usize) -> Result<T, ProtoError>
where
    R: Read,
    T: DeserializeOwned,
{
    let mut header = [0_u8; 4];
    read_exact_or_eof(&mut reader, &mut header)?;
    let len = validate_frame_len(u32::from_be_bytes(header), max_len)?;
    let mut buf = vec![0_u8; len];
    reader.read_exact(&mut buf)?;
    decode_cbor(&buf)
}

/// Encodes `msg` as CBOR and writes a 4-byte big-endian length-prefixed frame asynchronously.
///
/// # Errors
///
/// Returns [`ProtoError`] if CBOR encoding fails, the encoded frame exceeds `max_len`, or
/// writing to `writer` fails.
///
/// # Cancel safety
///
/// This function is not cancel safe. If the future is dropped (for example by a timeout or a
/// losing `select!` branch) after part of the frame was written, the peer sees a truncated
/// frame and every later frame on `writer` is misread. Do not write to `writer` again after
/// cancelling this future.
#[cfg(feature = "tokio")]
pub async fn write_frame_limited_async<W, T>(
    mut writer: W,
    msg: &T,
    max_len: usize,
) -> Result<(), ProtoError>
where
    W: tokio::io::AsyncWrite + Unpin,
    T: Serialize,
{
    use tokio::io::AsyncWriteExt;

    let payload = encode_cbor_limited(msg, max_len)?;
    let len_u32 = u32::try_from(payload.len()).map_err(|_overflow| {
        ProtoError::new(ErrorKind::FrameTooLarge {
            len: payload.len(),
            max_len,
        })
    })?;
    writer.write_all(&len_u32.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a 4-byte big-endian length-prefixed CBOR frame asynchronously, enforcing `max_len`
/// before allocating the receive buffer.
///
/// # Errors
///
/// Returns [`ProtoError`] on EOF, oversized frame header, I/O error, or CBOR decode failure.
///
/// # Cancel safety
///
/// This function is not cancel safe. If the future is dropped (for example by a timeout or a
/// losing `select!` branch) after it consumed part of a frame, those bytes are lost and
/// `reader` is left mid-frame: the next read would treat payload bytes as a length header.
/// Do not read from `reader` again after cancelling this future. To bound the wait for the
/// next frame without that risk, wait for its first byte with a cancel-safe
/// [`tokio::io::AsyncReadExt::read`], then read the rest of the frame from that byte chained
/// with `reader`.
#[cfg(feature = "tokio")]
pub async fn read_frame_limited_async<R, T>(mut reader: R, max_len: usize) -> Result<T, ProtoError>
where
    R: tokio::io::AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut header = [0_u8; 4];
    read_exact_or_eof_async(&mut reader, &mut header).await?;
    let len = validate_frame_len(u32::from_be_bytes(header), max_len)?;
    let mut buf = vec![0_u8; len];
    tokio::io::AsyncReadExt::read_exact(&mut reader, &mut buf).await?;
    decode_cbor(&buf)
}

fn encode_cbor_limited<T: Serialize>(msg: &T, max_len: usize) -> Result<Vec<u8>, ProtoError> {
    let mut payload = Vec::new();
    ciborium::into_writer(msg, &mut payload)
        .map_err(|err| ProtoError::new(ErrorKind::Encode(err.to_string())))?;
    if payload.is_empty() {
        return Err(ProtoError::new(ErrorKind::ZeroLengthFrame));
    }
    if payload.len() > max_len {
        return Err(ProtoError::new(ErrorKind::FrameTooLarge {
            len: payload.len(),
            max_len,
        }));
    }
    Ok(payload)
}

fn decode_cbor<T: DeserializeOwned>(buf: &[u8]) -> Result<T, ProtoError> {
    ciborium::from_reader(buf).map_err(|err| ProtoError::new(ErrorKind::Decode(err.to_string())))
}

fn validate_frame_len(len_u32: u32, max_len: usize) -> Result<usize, ProtoError> {
    let len = usize::try_from(len_u32).map_err(|_overflow| {
        ProtoError::new(ErrorKind::FrameTooLarge {
            len: usize::MAX,
            max_len,
        })
    })?;
    if len == 0 {
        return Err(ProtoError::new(ErrorKind::ZeroLengthFrame));
    }
    if len > max_len {
        return Err(ProtoError::new(ErrorKind::FrameTooLarge { len, max_len }));
    }
    Ok(len)
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), ProtoError> {
    let mut read_so_far = 0_usize;
    while read_so_far < buf.len() {
        let n = reader.read(&mut buf[read_so_far..])?;
        if n == 0 {
            if read_so_far == 0 {
                return Err(ProtoError::new(ErrorKind::Eof));
            }
            return Err(ProtoError::from(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated frame header",
            )));
        }
        read_so_far += n;
    }
    Ok(())
}

#[cfg(feature = "tokio")]
async fn read_exact_or_eof_async<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<(), ProtoError> {
    use tokio::io::AsyncReadExt;

    let mut read_so_far = 0_usize;
    while read_so_far < buf.len() {
        let n = reader.read(&mut buf[read_so_far..]).await?;
        if n == 0 {
            if read_so_far == 0 {
                return Err(ProtoError::new(ErrorKind::Eof));
            }
            return Err(ProtoError::from(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated frame header",
            )));
        }
        read_so_far += n;
    }
    Ok(())
}
