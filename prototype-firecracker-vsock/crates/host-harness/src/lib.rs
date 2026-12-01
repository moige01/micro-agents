//! THROWAWAY PROTOTYPE — Firecracker Unix-socket REST client, vsock UDS
//! handshake helper, and Linux `/proc` memory parser.

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde::Serialize;

/// Parsed HTTP response returned by Firecracker's Unix-socket REST API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status_code: u16,
    pub body: String,
}

/// Memory footprint sampled from Linux `/proc/<pid>/status` and `smaps_rollup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemorySample {
    pub vm_rss_kib: u64,
    pub rss_anon_kib: u64,
    pub pss_kib: u64,
    pub private_dirty_kib: u64,
}

/// Sends an HTTP/1.1 `PUT` JSON request to Firecracker's Unix domain socket.
pub fn firecracker_put<T: Serialize>(
    api_sock: &Path,
    path: &str,
    payload: &T,
) -> io::Result<HttpResponse> {
    let body = serde_json::to_string(payload).map_err(io::Error::other)?;
    let mut stream = UnixStream::connect(api_sock)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;

    let req = format!(
        "PUT {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    read_http_response(&mut stream)
}

/// Reads an HTTP/1.1 response respecting `Content-Length` (Firecracker's
/// `micro_http` keeps Unix sockets open even when `Connection: close` is sent).
pub fn read_http_response<R: Read>(reader: &mut R) -> io::Result<HttpResponse> {
    let mut buf_reader = BufReader::new(reader);
    let mut head = String::new();
    let mut content_length = 0_usize;

    loop {
        let mut line = String::new();
        let n = buf_reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, val)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            content_length = val.trim().parse::<usize>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length header")
            })?;
        }
        head.push_str(&line);
    }

    let status_line = head
        .lines()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty HTTP status line"))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status code"))?
        .parse::<u16>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status code"))?;

    let mut body_bytes = vec![0_u8; content_length];
    if content_length > 0 {
        buf_reader.read_exact(&mut body_bytes)?;
    }
    let body = String::from_utf8_lossy(&body_bytes).into_owned();

    Ok(HttpResponse { status_code, body })
}

/// Parses a complete raw HTTP/1.1 response string into status code and body.
pub fn parse_http_response(raw: &str) -> io::Result<HttpResponse> {
    let mut cursor = io::Cursor::new(raw.as_bytes());
    read_http_response(&mut cursor)
}

/// Connects to a guest-listening `virtio-vsock` port through Firecracker's UDS multiplexer.
pub fn connect_host_to_guest_vsock(vsock_uds: &Path, guest_port: u32) -> io::Result<UnixStream> {
    let mut stream = UnixStream::connect(vsock_uds)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    writeln!(stream, "CONNECT {guest_port}")?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    parse_vsock_ok_line(&line)?;

    Ok(reader.into_inner())
}

/// Validates Firecracker's `OK <local_port>\n` vsock handshake response.
pub fn parse_vsock_ok_line(line: &str) -> io::Result<u32> {
    let trimmed = line.trim();
    let Some(port_str) = trimmed.strip_prefix("OK ") else {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("unexpected firecracker vsock handshake: {trimmed:?}"),
        ));
    };
    port_str.parse::<u32>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid vsock local port in handshake: {trimmed:?}"),
        )
    })
}

/// Parses `VmRSS` / `RssAnon` from `/proc/<pid>/status` and `Pss` / `Private_Dirty`
/// from `/proc/<pid>/smaps_rollup`.
#[must_use]
pub fn parse_proc_memory(status_text: &str, smaps_rollup_text: Option<&str>) -> MemorySample {
    let mut sample = MemorySample::default();
    for line in status_text.lines() {
        if let Some(val) = parse_kib_field(line, "VmRSS:") {
            sample.vm_rss_kib = val;
        } else if let Some(val) = parse_kib_field(line, "RssAnon:") {
            sample.rss_anon_kib = val;
        }
    }
    if let Some(rollup) = smaps_rollup_text {
        for line in rollup.lines() {
            if let Some(val) = parse_kib_field(line, "Pss:") {
                sample.pss_kib = val;
            } else if let Some(val) = parse_kib_field(line, "Private_Dirty:") {
                sample.private_dirty_kib = val;
            }
        }
    }
    sample
}

fn parse_kib_field(line: &str, prefix: &str) -> Option<u64> {
    let rest = line.strip_prefix(prefix)?;
    rest.split_whitespace().next()?.parse::<u64>().ok()
}

/// Copies `src` to `dst` preserving sparse zero holes without relying on GNU `cp`.
pub fn copy_sparse(src: &Path, dst: &Path) -> io::Result<()> {
    let total_len = fs::metadata(src)?.len();
    let mut reader = File::open(src)?;
    let mut writer = File::create(dst)?;
    let mut buf = vec![0_u8; 64 * 1024];
    let mut offset = 0_u64;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if chunk.iter().any(|&b| b != 0) {
            writer.seek(SeekFrom::Start(offset))?;
            writer.write_all(chunk)?;
        }
        offset += n as u64;
    }

    writer.set_len(total_len)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_204_empty_response() {
        let raw = "HTTP/1.1 204 No Content\r\nServer: Firecracker API\r\n\r\n";
        let resp = parse_http_response(raw).expect("parse 204");
        assert_eq!(resp.status_code, 204);
        assert!(resp.body.is_empty());
    }

    #[test]
    fn parses_vsock_ok_handshake_and_rejects_errors() {
        assert_eq!(
            parse_vsock_ok_line("OK 1073741824\n").expect("valid"),
            1_073_741_824
        );
        assert!(parse_vsock_ok_line("ERR\n").is_err());
    }

    #[test]
    fn parses_proc_status_and_smaps_rollup() {
        let status = "Name:\tfirecracker\nVmRSS:\t   28412 kB\nRssAnon:\t   21000 kB\n";
        let smaps = "Rss:               28412 kB\nPss:               24100 kB\nPrivate_Dirty:     20900 kB\n";
        let sample = parse_proc_memory(status, Some(smaps));
        assert_eq!(sample.vm_rss_kib, 28_412);
        assert_eq!(sample.rss_anon_kib, 21_000);
        assert_eq!(sample.pss_kib, 24_100);
        assert_eq!(sample.private_dirty_kib, 20_900);
    }
}
