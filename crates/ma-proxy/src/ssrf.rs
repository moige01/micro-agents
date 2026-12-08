//! Host-side DNS resolution and dial-time anti-SSRF IP blocklist enforcement.

use std::fmt::{self, Debug, Formatter};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use ipnet::{Ipv4Net, Ipv6Net};
use ma_core::traits::AsyncStream;
use socket2::{SockRef, TcpKeepalive};

use crate::ProxyError;

/// Default TCP connect timeout enforced by [`ProductionSsrfDialer`].
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Idle time before the first TCP keepalive probe on an upstream connection.
///
/// Shorter than common NAT and load-balancer idle expiries (about 60 s and up), so long-poll
/// and streaming upstreams are not silently dropped between quiet stretches.
const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);

/// Hostname-to-socket-address resolver used by [`ProductionSsrfDialer`].
#[async_trait]
pub trait HostResolver: Send + Sync {
    /// Resolves `host:port` into candidate socket addresses.
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, std::io::Error>;
}

/// Outbound TCP dialer abstraction used by the Credential Proxy.
#[async_trait]
pub trait Dialer: Send + Sync {
    /// Resolves and connects to `host:port`, enforcing anti-SSRF rules on production dialers.
    async fn connect(&self, host: &str, port: u16) -> Result<Box<dyn AsyncStream>, ProxyError>;
}

/// Validates that `ip` is a globally routable public address permitted for Sandbox egress.
///
/// Rejects loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`),
/// link-local/metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), IPv6 ULA
/// (`fc00::/7`), deprecated site-local (`fec0::/10`), unspecified/multicast/reserved ranges, and
/// IPv6 forms that embed an IPv4 address: IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible
/// (`::/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`) and Teredo
/// (`2001::/32`).
///
/// # Errors
///
/// Returns an anti-SSRF [`ProxyError`] when `ip` falls inside any blocked range.
pub fn validate_ip_allowed(ip: IpAddr) -> Result<(), ProxyError> {
    match ip {
        IpAddr::V4(v4) => validate_ipv4_allowed(v4),
        IpAddr::V6(v6) => validate_ipv6_allowed(v6),
    }
}

fn validate_ipv4_allowed(ip: Ipv4Addr) -> Result<(), ProxyError> {
    for &(net, label) in blocked_v4_nets() {
        if net.contains(&ip) {
            return Err(ProxyError::ssrf_blocked(
                ip.to_string(),
                format!("blocked IPv4 range {net} ({label})"),
            ));
        }
    }
    Ok(())
}

fn validate_ipv6_allowed(ip: Ipv6Addr) -> Result<(), ProxyError> {
    for &(net, label) in blocked_v6_nets() {
        if net.contains(&ip) {
            return Err(ProxyError::ssrf_blocked(
                ip.to_string(),
                format!("blocked IPv6 range {net} ({label})"),
            ));
        }
    }
    Ok(())
}

fn blocked_v4_nets() -> &'static [(Ipv4Net, &'static str)] {
    static NETS: OnceLock<Vec<(Ipv4Net, &'static str)>> = OnceLock::new();
    NETS.get_or_init(|| {
        [
            ("0.0.0.0/8", "unspecified"),
            ("10.0.0.0/8", "rfc1918_private"),
            ("100.64.0.0/10", "cgnat"),
            ("127.0.0.0/8", "loopback"),
            ("169.254.0.0/16", "link_local_metadata"),
            ("172.16.0.0/12", "rfc1918_private"),
            ("192.0.0.0/24", "ietf_protocol_assignments"),
            ("192.0.2.0/24", "documentation"),
            ("192.168.0.0/16", "rfc1918_private"),
            ("198.18.0.0/15", "benchmarking"),
            ("198.51.100.0/24", "documentation"),
            ("203.0.113.0/24", "documentation"),
            ("224.0.0.0/4", "multicast"),
            ("240.0.0.0/4", "reserved"),
            ("255.255.255.255/32", "broadcast"),
        ]
        .into_iter()
        .map(|(cidr, label)| (cidr.parse().expect("static IPv4 CIDR must parse"), label))
        .collect()
    })
}

fn blocked_v6_nets() -> &'static [(Ipv6Net, &'static str)] {
    static NETS: OnceLock<Vec<(Ipv6Net, &'static str)>> = OnceLock::new();
    NETS.get_or_init(|| {
        [
            ("::/128", "unspecified"),
            ("::1/128", "loopback"),
            ("::/96", "ipv4_compatible_ipv6"),
            ("::ffff:0:0/96", "ipv4_mapped_ipv6"),
            ("64:ff9b::/96", "nat64"),
            ("64:ff9b:1::/48", "local_use_nat64"),
            ("100::/64", "discard"),
            ("2001::/32", "teredo"),
            ("2001:db8::/32", "documentation"),
            ("2002::/16", "6to4"),
            ("fc00::/7", "ula"),
            ("fec0::/10", "site_local"),
            ("fe80::/10", "link_local"),
            ("ff00::/8", "multicast"),
        ]
        .into_iter()
        .map(|(cidr, label)| (cidr.parse().expect("static IPv6 CIDR must parse"), label))
        .collect()
    })
}

/// Validates EVERY resolved [`SocketAddr`] before dialing, rejecting the entire set if any
/// address is blocked or the list is empty.
///
/// # Errors
///
/// Returns an anti-SSRF [`ProxyError`] if `addrs` is empty or contains any blocked IP.
pub fn validate_socket_addrs(host: &str, addrs: &[SocketAddr]) -> Result<(), ProxyError> {
    if addrs.is_empty() {
        return Err(ProxyError::ssrf_blocked(
            host,
            "DNS resolution returned zero addresses",
        ));
    }
    for addr in addrs {
        if let Err(err) = validate_ip_allowed(addr.ip()) {
            return Err(ProxyError::ssrf_blocked(
                host,
                format!("resolved address {} rejected: {err}", addr.ip()),
            ));
        }
    }
    Ok(())
}

/// Default production dialer resolving DNS on the host and enforcing anti-SSRF IP blocklists
/// on every resolved [`SocketAddr`] at dial time.
pub struct ProductionSsrfDialer {
    resolver: Arc<dyn HostResolver>,
    connect_timeout: Duration,
}

impl ProductionSsrfDialer {
    /// Creates a [`ProductionSsrfDialer`] using the host OS resolver.
    #[must_use]
    pub fn new() -> Self {
        Self {
            resolver: Arc::new(SystemHostResolver),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    /// Creates a [`ProductionSsrfDialer`] with a custom [`HostResolver`].
    #[must_use]
    pub fn with_resolver(resolver: Arc<dyn HostResolver>) -> Self {
        Self {
            resolver,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    /// Overrides the TCP connect timeout.
    #[must_use]
    pub const fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }
}

impl Default for ProductionSsrfDialer {
    fn default() -> Self {
        Self::new()
    }
}

impl Debug for ProductionSsrfDialer {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProductionSsrfDialer")
            .field("connect_timeout", &self.connect_timeout)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Dialer for ProductionSsrfDialer {
    async fn connect(&self, host: &str, port: u16) -> Result<Box<dyn AsyncStream>, ProxyError> {
        let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
        let addrs = if let Ok(ip) = trimmed.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else {
            self.resolver.resolve(trimmed, port).await?
        };

        validate_socket_addrs(trimmed, &addrs)?;

        let mut last_err = None;
        for addr in addrs {
            match connect_validated_addr(addr, self.connect_timeout).await {
                Ok(stream) => return Ok(Box::new(stream)),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            ProxyError::ssrf_blocked(trimmed, "no validated socket address succeeded")
        }))
    }
}

async fn connect_validated_addr(
    addr: SocketAddr,
    timeout: Duration,
) -> Result<tokio::net::TcpStream, ProxyError> {
    let stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_elapsed| {
            ProxyError::from(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("TCP connect to {addr} timed out after {timeout:?}"),
            ))
        })??;
    stream.set_nodelay(true)?;
    let keepalive = TcpKeepalive::new().with_time(TCP_KEEPALIVE_IDLE);
    let _ = SockRef::from(&stream).set_tcp_keepalive(&keepalive);
    Ok(stream)
}

struct SystemHostResolver;

#[async_trait]
impl HostResolver for SystemHostResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, std::io::Error> {
        let addrs = tokio::net::lookup_host((host, port)).await?;
        Ok(addrs.collect())
    }
}

/// Test-only dialer redirecting configured hostnames directly to local test server addresses.
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Default, Clone)]
pub struct OverrideDialer {
    routes: std::collections::BTreeMap<String, SocketAddr>,
}

#[cfg(any(test, feature = "test-util"))]
impl OverrideDialer {
    /// Creates an empty [`OverrideDialer`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Maps `host` (case-insensitive) to a local target [`SocketAddr`].
    #[must_use]
    pub fn with_route(mut self, host: impl Into<String>, target: SocketAddr) -> Self {
        self.routes.insert(host.into().to_ascii_lowercase(), target);
        self
    }
}

#[cfg(any(test, feature = "test-util"))]
#[async_trait]
impl Dialer for OverrideDialer {
    async fn connect(&self, host: &str, _port: u16) -> Result<Box<dyn AsyncStream>, ProxyError> {
        let key = host.to_ascii_lowercase();
        let Some(&addr) = self.routes.get(&key) else {
            return Err(ProxyError::ssrf_blocked(
                host,
                "no OverrideDialer route configured for host",
            ));
        };
        let stream = tokio::net::TcpStream::connect(addr).await?;
        Ok(Box::new(stream))
    }
}
