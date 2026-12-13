//! Unix `socketpair` creation and `SCM_RIGHTS` file descriptor passing helpers.

use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

use super::protocol::MAX_BROKER_FRAME_LEN;

/// Maximum file descriptors transferred in a single `SCM_RIGHTS` message (`5` vsock listeners).
pub const MAX_BROKER_SCMRIGHTS_FDS: usize = 8;

/// Creates an unnamed connected `AF_UNIX` `SOCK_STREAM` socketpair with `FD_CLOEXEC` set.
///
/// # Errors
///
/// Returns an I/O error if `socketpair(2)` fails.
pub fn create_unix_socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds: [libc::c_int; 2] = [-1, -1];
    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;

    // SAFETY: `fds` points to a valid two-element `c_int` array written by `socketpair`.
    if unsafe { libc::socketpair(libc::AF_UNIX, sock_type, 0, fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both descriptors were just returned by `socketpair` and are owned by nothing else.
    let left = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: second descriptor from `socketpair`, distinct from `fds[0]`.
    let right = unsafe { OwnedFd::from_raw_fd(fds[1]) };

    #[cfg(not(target_os = "linux"))]
    set_cloexec_pair(fds[0], fds[1])?;

    Ok((left, right))
}

#[cfg(not(target_os = "linux"))]
fn set_cloexec_pair(left: RawFd, right: RawFd) -> io::Result<()> {
    set_cloexec(left)?;
    set_cloexec(right)
}

#[cfg(not(target_os = "linux"))]
fn set_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fcntl(F_GETFD)` / `F_SETFD` take plain integer arguments on an open fd.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is open and `flags | FD_CLOEXEC` is a valid bitmask.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sends a length-prefixed broker frame and optional `SCM_RIGHTS` descriptors over `fd`.
///
/// Because `frame_bytes` is at most 4 + `MAX_BROKER_FRAME_LEN`, callers serialize one request at a
/// time so descriptors attach cleanly to the first byte of the frame.
///
/// # Errors
///
/// Returns an I/O error if `fds` exceeds [`MAX_BROKER_SCMRIGHTS_FDS`] or `sendmsg` fails.
pub fn send_msg_with_fds(fd: RawFd, frame_bytes: &[u8], fds: &[RawFd]) -> io::Result<()> {
    if fds.len() > MAX_BROKER_SCMRIGHTS_FDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("too many SCM_RIGHTS descriptors: {}", fds.len()),
        ));
    }
    if frame_bytes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot send empty broker frame",
        ));
    }

    let mut offset = 0_usize;
    let mut attach_fds = !fds.is_empty();
    while offset < frame_bytes.len() {
        let sent = if attach_fds {
            send_chunk_with_fds(fd, &frame_bytes[offset..], fds)?
        } else {
            send_chunk_plain(fd, &frame_bytes[offset..])?
        };
        if sent == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "zero-byte write on broker socketpair",
            ));
        }
        offset += sent;
        attach_fds = false;
    }
    Ok(())
}

fn send_chunk_plain(fd: RawFd, data: &[u8]) -> io::Result<usize> {
    loop {
        // SAFETY: `data` is a valid readable slice for the duration of `send`.
        let n = unsafe { libc::send(fd, data.as_ptr().cast(), data.len(), send_flags()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return usize::try_from(n)
            .map_err(|_overflow| io::Error::other("negative send return value"));
    }
}

fn send_chunk_with_fds(fd: RawFd, data: &[u8], fds: &[RawFd]) -> io::Result<usize> {
    let payload_bytes = std::mem::size_of_val(fds);
    // SAFETY: `CMSG_SPACE` computes aligned control-buffer size for `payload_bytes`.
    let cmsg_space = unsafe { libc::CMSG_SPACE(u32::try_from(payload_bytes).unwrap_or(0)) };
    let mut cmsg_buf = vec![0_u8; usize::try_from(cmsg_space).unwrap_or(0)];

    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };

    // SAFETY: zeroed `msghdr` is valid before setting aligned control buffer pointers.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_len_cast(cmsg_buf.len())?;

    // SAFETY: `msg_control` is initialized and sized using `CMSG_SPACE` for `fds`.
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    if cmsg.is_null() {
        return Err(io::Error::other("CMSG_FIRSTHDR returned null"));
    }
    // SAFETY: `cmsg` points into `cmsg_buf` with enough space for `fds`.
    unsafe {
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        let payload_u32 = u32::try_from(payload_bytes).unwrap_or(0);
        let cmsg_len = libc::CMSG_LEN(payload_u32);
        (*cmsg).cmsg_len = cmsg_len_from_libc(cmsg_len);
        let data_ptr = libc::CMSG_DATA(cmsg);
        std::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), data_ptr, payload_bytes);
        msg.msg_controllen = (*cmsg).cmsg_len;
    };

    loop {
        // SAFETY: `msg` and its `iov`/`cmsg_buf` remain valid across `sendmsg`.
        let n = unsafe { libc::sendmsg(fd, &raw const msg, send_flags()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return usize::try_from(n)
            .map_err(|_overflow| io::Error::other("negative sendmsg return value"));
    }
}

#[cfg(target_os = "linux")]
const fn send_flags() -> libc::c_int {
    libc::MSG_NOSIGNAL
}

#[cfg(not(target_os = "linux"))]
const fn send_flags() -> libc::c_int {
    0
}

/// Receives a length-prefixed broker payload and any attached `SCM_RIGHTS` file descriptors.
///
/// Returns `Ok(None)` on clean EOF before the 4-byte length header. Any received descriptors are
/// immediately wrapped in [`OwnedFd`] with `FD_CLOEXEC` so errors never leak descriptors.
///
/// # Errors
///
/// Returns an I/O error on truncated frames, oversized frames, `MSG_CTRUNC`, or unexpected FDs.
pub fn recv_msg_with_fds(fd: RawFd, max_fds: usize) -> io::Result<Option<(Vec<u8>, Vec<OwnedFd>)>> {
    if max_fds > MAX_BROKER_SCMRIGHTS_FDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("max_fds {max_fds} exceeds cap {MAX_BROKER_SCMRIGHTS_FDS}"),
        ));
    }

    let mut header = [0_u8; 4];
    let Some((first_n, mut fds)) = recv_first_with_fds(fd, &mut header, max_fds)? else {
        return Ok(None);
    };
    let mut header_pos = first_n;
    while header_pos < 4 {
        let (n, extra_fds) = recv_plain_chunk(fd, &mut header[header_pos..])?;
        let _ = extra_fds;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated broker frame length header",
            ));
        }
        header_pos += n;
    }

    let payload_len = usize::try_from(u32::from_be_bytes(header))
        .map_err(|_overflow| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?;
    if payload_len > MAX_BROKER_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("broker frame length {payload_len} exceeds cap {MAX_BROKER_FRAME_LEN}"),
        ));
    }

    let mut payload = vec![0_u8; payload_len];
    let mut offset = 0_usize;
    while offset < payload_len {
        let (n, extra_fds) = recv_plain_chunk(fd, &mut payload[offset..])?;
        if !extra_fds.is_empty() {
            fds.extend(extra_fds);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated broker frame body",
            ));
        }
        offset += n;
    }

    if fds.len() > max_fds {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "received {} SCM_RIGHTS descriptors, max allowed {max_fds}",
                fds.len()
            ),
        ));
    }

    Ok(Some((payload, fds)))
}

fn recv_first_with_fds(
    fd: RawFd,
    buf: &mut [u8],
    max_fds: usize,
) -> io::Result<Option<(usize, Vec<OwnedFd>)>> {
    let (n, fds) = recvmsg_once(fd, buf, max_fds)?;
    if n == 0 {
        return Ok(None);
    }
    Ok(Some((n, fds)))
}

fn recv_plain_chunk(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
    recvmsg_once(fd, buf, 0)
}

fn recvmsg_once(fd: RawFd, buf: &mut [u8], max_fds: usize) -> io::Result<(usize, Vec<OwnedFd>)> {
    let cap_fds = max_fds.max(1);
    let max_cmsg_bytes = std::mem::size_of::<RawFd>() * cap_fds;
    // SAFETY: `CMSG_SPACE` computes aligned control-buffer capacity for `max_cmsg_bytes`.
    let cmsg_space = unsafe { libc::CMSG_SPACE(u32::try_from(max_cmsg_bytes).unwrap_or(0)) };
    let mut cmsg_buf = vec![0_u8; usize::try_from(cmsg_space).unwrap_or(0)];

    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: zeroed `msghdr` is valid before populating `iov` and `cmsg_buf`.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_len_cast(cmsg_buf.len())?;

    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;

    let n = loop {
        // SAFETY: `msg` and backing buffers stay valid across `recvmsg`.
        let rc = unsafe { libc::recvmsg(fd, &raw mut msg, flags) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if matches!(
                err.raw_os_error(),
                Some(libc::ECONNRESET | libc::EPIPE | libc::ENOTCONN)
            ) {
                return Ok((0, Vec::new()));
            }
            return Err(err);
        }
        break usize::try_from(rc)
            .map_err(|_overflow| io::Error::other("negative recvmsg return value"))?;
    };

    let mut received_fds = Vec::new();
    // SAFETY: iterate control headers inside `msg` as returned by the kernel.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    while !cmsg.is_null() {
        // SAFETY: `cmsg` is within `cmsg_buf` per `CMSG_FIRSTHDR`/`CMSG_NXTHDR`.
        let (level, ty, len) = unsafe { ((*cmsg).cmsg_level, (*cmsg).cmsg_type, (*cmsg).cmsg_len) };
        if level == libc::SOL_SOCKET && ty == libc::SCM_RIGHTS {
            // SAFETY: `CMSG_LEN(0)` returns the header byte offset before descriptor data.
            let hdr_len = cmsg_len_to_usize(cmsg_len_from_libc(unsafe { libc::CMSG_LEN(0) }));
            let total_len = cmsg_len_to_usize(len);
            if total_len >= hdr_len {
                let data_bytes = total_len - hdr_len;
                let fd_count = data_bytes / std::mem::size_of::<RawFd>();
                // SAFETY: `CMSG_DATA` points to `fd_count` unaligned `RawFd` integers.
                let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
                for idx in 0..fd_count {
                    // SAFETY: offset `idx * size_of::<RawFd>()` stays inside `data_bytes`.
                    let raw_fd =
                        unsafe { std::ptr::read_unaligned(data_ptr.cast::<RawFd>().add(idx)) };
                    if raw_fd >= 0 {
                        // SAFETY: `raw_fd` was freshly installed in our process by `SCM_RIGHTS`.
                        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
                        #[cfg(not(target_os = "linux"))]
                        let _ = set_cloexec(raw_fd);
                        received_fds.push(owned);
                    }
                }
            }
        }
        // SAFETY: `msg` and `cmsg` remain valid while advancing to the next header.
        cmsg = unsafe { libc::CMSG_NXTHDR(&raw const msg, cmsg) };
    }

    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SCM_RIGHTS ancillary data truncated (MSG_CTRUNC)",
        ));
    }

    Ok((n, received_fds))
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the non-glibc signature where socklen_t narrowing is fallible"
)]
const fn cmsg_len_cast(len: usize) -> io::Result<usize> {
    Ok(len)
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn cmsg_len_cast(len: usize) -> io::Result<libc::socklen_t> {
    libc::socklen_t::try_from(len)
        .map_err(|_overflow| io::Error::new(io::ErrorKind::InvalidInput, "cmsg buffer too large"))
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
const fn cmsg_len_from_libc(len: libc::c_uint) -> usize {
    len as usize
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
const fn cmsg_len_from_libc(len: libc::c_uint) -> libc::socklen_t {
    len
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
const fn cmsg_len_to_usize(len: usize) -> usize {
    len
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
const fn cmsg_len_to_usize(len: libc::socklen_t) -> usize {
    len as usize
}
