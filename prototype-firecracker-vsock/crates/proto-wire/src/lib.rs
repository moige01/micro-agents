//! Length-prefixed CBOR wire protocol shared between the throwaway host harness
//! and the minimal static Rust guest supervisor over `virtio-vsock`.

use std::fmt;
use std::io::{self, Read, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Maximum allowed CBOR payload length in a single frame (1 MiB).
pub const MAX_FRAME_LEN: usize = 1024 * 1024;

/// Default host-side `virtio-vsock` port for guest-initiated control handshakes.
pub const CONTROL_VSOCK_PORT: u32 = 5000;

/// Default guest-side `virtio-vsock` port for host-initiated health probes.
pub const PROBE_VSOCK_PORT: u32 = 5001;

/// Messages sent from the **Guest Supervisor** to the host harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuestMessage {
    /// Sent immediately once PID 1 finishes mounting `overlayfs` and opens the control stream.
    Ready {
        /// Kernel uptime read from `/proc/uptime` when PID 1 reached readiness.
        boot_uptime_ms: u64,
        /// Whether the read-only rootfs + writable scratch `overlayfs` mounted cleanly.
        overlay_mounted: bool,
        /// Effective UID of PID 1 inside the **Sandbox**.
        supervisor_uid: u32,
    },
    /// Result of an executed command inside the unprivileged `overlayfs` root.
    ExecResult {
        exit_code: i32,
        stdout: String,
        stderr: String,
        duration_ms: u64,
    },
    /// Fatal or command-level error reported by the guest.
    Error { message: String },
}

/// Messages sent from the host harness to the **Guest Supervisor**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostMessage {
    /// Execute a command inside the merged `overlayfs` root under the given `uid`/`gid`.
    Exec {
        program: String,
        args: Vec<String>,
        uid: u32,
        gid: u32,
    },
    /// Instruct PID 1 to unmount and power off/reset the **Sandbox** cleanly.
    Shutdown,
}

/// Errors returned while reading or writing a length-prefixed CBOR frame.
#[derive(Debug)]
pub struct WireError {
    kind: WireErrorKind,
}

#[derive(Debug)]
enum WireErrorKind {
    Io(io::Error),
    Encode(String),
    Decode(String),
    FrameTooLarge { len: usize, max: usize },
}

impl WireError {
    /// Returns `true` when the frame exceeded [`MAX_FRAME_LEN`].
    #[must_use]
    pub fn is_frame_too_large(&self) -> bool {
        matches!(self.kind, WireErrorKind::FrameTooLarge { .. })
    }

    /// Returns `true` when the underlying I/O error is `UnexpectedEof`.
    #[must_use]
    pub fn is_eof(&self) -> bool {
        matches!(
            &self.kind,
            WireErrorKind::Io(err) if err.kind() == io::ErrorKind::UnexpectedEof
        )
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            WireErrorKind::Io(err) => write!(f, "wire I/O error: {err}"),
            WireErrorKind::Encode(msg) => write!(f, "CBOR encode error: {msg}"),
            WireErrorKind::Decode(msg) => write!(f, "CBOR decode error: {msg}"),
            WireErrorKind::FrameTooLarge { len, max } => {
                write!(f, "frame length {len} exceeds maximum {max}")
            }
        }
    }
}

impl std::error::Error for WireError {}

impl From<io::Error> for WireError {
    fn from(err: io::Error) -> Self {
        Self {
            kind: WireErrorKind::Io(err),
        }
    }
}

/// Encodes `message` as a 4-byte big-endian length-prefixed CBOR frame and flushes `writer`.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, message: &T) -> Result<(), WireError> {
    let mut payload = Vec::with_capacity(256);
    ciborium::into_writer(message, &mut payload).map_err(|err| WireError {
        kind: WireErrorKind::Encode(err.to_string()),
    })?;

    if payload.len() > MAX_FRAME_LEN {
        return Err(WireError {
            kind: WireErrorKind::FrameTooLarge {
                len: payload.len(),
                max: MAX_FRAME_LEN,
            },
        });
    }

    let len = u32::try_from(payload.len()).map_err(|_| WireError {
        kind: WireErrorKind::FrameTooLarge {
            len: payload.len(),
            max: MAX_FRAME_LEN,
        },
    })?;

    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads and decodes a single 4-byte big-endian length-prefixed CBOR frame from `reader`.
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<T, WireError> {
    let mut len_buf = [0_u8; 4];
    reader.read_exact(&mut len_buf)?;

    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_LEN {
        return Err(WireError {
            kind: WireErrorKind::FrameTooLarge {
                len,
                max: MAX_FRAME_LEN,
            },
        });
    }

    let mut payload = vec![0_u8; len];
    reader.read_exact(&mut payload)?;

    ciborium::from_reader(payload.as_slice()).map_err(|err| WireError {
        kind: WireErrorKind::Decode(err.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_ready_and_exec_frames() {
        let mut buf = Vec::new();
        let ready = GuestMessage::Ready {
            boot_uptime_ms: 142,
            overlay_mounted: true,
            supervisor_uid: 0,
        };
        write_frame(&mut buf, &ready).expect("encode ready");

        let mut cursor = io::Cursor::new(buf);
        let decoded: GuestMessage = read_frame(&mut cursor).expect("decode ready");
        assert_eq!(decoded, ready);
    }

    #[test]
    fn rejects_frame_exceeding_max_len() {
        let oversized = u32::try_from(MAX_FRAME_LEN + 1)
            .expect("fits in u32")
            .to_be_bytes();
        let mut cursor = io::Cursor::new(oversized.as_slice());
        let err = read_frame::<_, HostMessage>(&mut cursor).expect_err("must reject oversized");
        assert!(err.is_frame_too_large());
    }

    #[test]
    fn reports_eof_on_empty_stream() {
        let mut cursor = io::Cursor::new(&[][..]);
        let err = read_frame::<_, HostMessage>(&mut cursor).expect_err("must fail on eof");
        assert!(err.is_eof());
    }
}
