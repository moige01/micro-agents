//! Zero-unsafe TLS `ClientHello` SNI inspector for SNI-verified blind `CONNECT` tunnels.

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::ProxyError;

/// TLS record header length (`ContentType` + `ProtocolVersion` + `u16` length).
const TLS_RECORD_HEADER_LEN: usize = 5;

/// TLS `ContentType::Handshake` byte (`22`).
const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;

/// TLS `HandshakeType::ClientHello` byte (`1`).
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;

/// TLS `server_name` extension type (`0x0000`).
const TLS_EXT_SERVER_NAME: u16 = 0x0000;

/// RFC 6066 `ServerName` `host_name` entry type (`0`).
const SNI_HOST_NAME_TYPE: u8 = 0x00;

/// Maximum TLS record header + `ClientHello` payload inspected before rejecting.
pub const MAX_CLIENT_HELLO_BYTES: usize = 16 * 1024 + TLS_RECORD_HEADER_LEN;

/// Parses the TLS `server_name` (SNI) hostname from a raw TLS `ClientHello` record buffer.
///
/// # Errors
///
/// Returns [`ProxyError`] when `buf` is not a valid TLS Handshake `ClientHello` record.
pub fn parse_client_hello_sni(buf: &[u8]) -> Result<Option<String>, ProxyError> {
    if buf.len() < TLS_RECORD_HEADER_LEN {
        return Err(ProxyError::tls("truncated TLS record header"));
    }
    if buf[0] != TLS_CONTENT_TYPE_HANDSHAKE {
        return Err(ProxyError::tls(format!(
            "expected TLS handshake record (0x16), got 0x{:02x}",
            buf[0]
        )));
    }
    let record_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    let record = buf
        .get(TLS_RECORD_HEADER_LEN..TLS_RECORD_HEADER_LEN + record_len)
        .ok_or_else(|| ProxyError::tls("truncated TLS handshake record payload"))?;

    if record.len() < 4 {
        return Err(ProxyError::tls("truncated TLS handshake header"));
    }
    if record[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return Err(ProxyError::tls(format!(
            "expected TLS ClientHello (0x01), got 0x{:02x}",
            record[0]
        )));
    }
    let hs_len =
        (usize::from(record[1]) << 16) | (usize::from(record[2]) << 8) | usize::from(record[3]);
    let body = record
        .get(4..4 + hs_len)
        .ok_or_else(|| ProxyError::tls("truncated TLS ClientHello body"))?;

    let mut pos = 0;
    // client_version (2 bytes) + random (32 bytes)
    advance(&mut pos, 34, body.len())?;

    // session_id (1-byte len + bytes)
    let session_id_len = usize::from(*body.get(pos).ok_or_else(truncated)?);
    advance(&mut pos, 1 + session_id_len, body.len())?;

    // cipher_suites (2-byte len + bytes)
    let cipher_suites_len = read_u16(body, &mut pos)?;
    advance(&mut pos, cipher_suites_len, body.len())?;

    // compression_methods (1-byte len + bytes)
    let comp_len = usize::from(*body.get(pos).ok_or_else(truncated)?);
    advance(&mut pos, 1 + comp_len, body.len())?;

    if pos == body.len() {
        return Ok(None);
    }

    // extensions (2-byte total len)
    let ext_total_len = read_u16(body, &mut pos)?;
    let ext_end = pos
        .checked_add(ext_total_len)
        .filter(|&end| end <= body.len())
        .ok_or_else(|| ProxyError::tls("truncated TLS ClientHello extensions"))?;

    while pos < ext_end {
        let ext_type = u16::try_from(read_u16(body, &mut pos)?)
            .map_err(|err| ProxyError::tls(format!("extension type overflow: {err}")))?;
        let ext_len = read_u16(body, &mut pos)?;
        let ext_data = body
            .get(pos..pos + ext_len)
            .ok_or_else(|| ProxyError::tls("truncated TLS extension payload"))?;
        pos += ext_len;

        if ext_type == TLS_EXT_SERVER_NAME {
            return parse_sni_extension(ext_data);
        }
    }

    Ok(None)
}

/// Reads the initial TLS `ClientHello` record from `reader`, returning both the exact raw bytes
/// (to forward unmodified on blind tunnels) and the parsed SNI hostname.
///
/// # Errors
///
/// Returns [`ProxyError`] on I/O error, oversized record, or non-`ClientHello` TLS traffic.
pub async fn read_client_hello_and_sni<R>(
    reader: &mut R,
) -> Result<(Vec<u8>, Option<String>), ProxyError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0_u8; TLS_RECORD_HEADER_LEN];
    reader.read_exact(&mut header).await?;

    if header[0] != TLS_CONTENT_TYPE_HANDSHAKE {
        return Err(ProxyError::tls(format!(
            "expected TLS handshake record (0x16), got 0x{:02x}",
            header[0]
        )));
    }

    let payload_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let total_len = TLS_RECORD_HEADER_LEN + payload_len;
    if total_len > MAX_CLIENT_HELLO_BYTES {
        return Err(ProxyError::tls(format!(
            "TLS ClientHello record ({total_len} bytes) exceeds maximum ({MAX_CLIENT_HELLO_BYTES})"
        )));
    }

    let mut raw = vec![0_u8; total_len];
    raw[..TLS_RECORD_HEADER_LEN].copy_from_slice(&header);
    reader.read_exact(&mut raw[TLS_RECORD_HEADER_LEN..]).await?;

    let sni = parse_client_hello_sni(&raw)?;
    Ok((raw, sni))
}

fn parse_sni_extension(data: &[u8]) -> Result<Option<String>, ProxyError> {
    let mut pos = 0;
    let list_len = read_u16(data, &mut pos)?;
    let list_end = pos
        .checked_add(list_len)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| ProxyError::tls("truncated SNI server_name_list"))?;

    while pos < list_end {
        let name_type = *data.get(pos).ok_or_else(truncated)?;
        pos += 1;
        let name_len = read_u16(data, &mut pos)?;
        let name_bytes = data
            .get(pos..pos + name_len)
            .ok_or_else(|| ProxyError::tls("truncated SNI host_name"))?;
        pos += name_len;

        if name_type == SNI_HOST_NAME_TYPE {
            let host = std::str::from_utf8(name_bytes)
                .map_err(|err| ProxyError::tls(format!("non-UTF-8 SNI host_name: {err}")))?;
            return Ok(Some(host.to_ascii_lowercase()));
        }
    }

    Ok(None)
}

fn advance(pos: &mut usize, delta: usize, limit: usize) -> Result<(), ProxyError> {
    let next = pos
        .checked_add(delta)
        .filter(|&n| n <= limit)
        .ok_or_else(truncated)?;
    *pos = next;
    Ok(())
}

fn read_u16(buf: &[u8], pos: &mut usize) -> Result<usize, ProxyError> {
    let bytes = buf.get(*pos..*pos + 2).ok_or_else(truncated)?;
    *pos += 2;
    Ok(usize::from(u16::from_be_bytes([bytes[0], bytes[1]])))
}

fn truncated() -> ProxyError {
    ProxyError::tls("truncated TLS ClientHello")
}
