use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use ma_proxy::ssrf::{
    Dialer, HostResolver, ProductionSsrfDialer, validate_ip_allowed, validate_socket_addrs,
};

struct FixedResolver(Vec<SocketAddr>);

#[async_trait]
impl HostResolver for FixedResolver {
    async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<SocketAddr>, std::io::Error> {
        Ok(self.0.clone())
    }
}

#[test]
fn blocks_all_required_ssrf_ip_ranges_and_allows_public_ips() {
    let blocked = [
        "127.0.0.1",
        "127.255.255.254",
        "::1",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "169.254.169.254",
        "fe80::1",
        "100.64.0.1",
        "100.127.255.254",
        "fc00::1",
        "fd12:3456:789a::1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "::ffff:8.8.8.8",
        "64:ff9b:1::a00:1",
        "2002:a00:1::1",
        "2001:0:4136:e378::1",
        "::a00:1",
        "fec0::1",
    ];
    for ip_str in blocked {
        let ip: IpAddr = ip_str.parse().expect("valid IP literal");
        let err = validate_ip_allowed(ip)
            .expect_err(&format!("expected {ip_str} to be blocked by anti-SSRF"));
        assert!(err.is_ssrf_blocked(), "{ip_str} error must be ssrf_blocked");
    }

    let allowed = [
        "1.1.1.1",
        "8.8.8.8",
        "93.184.216.34",
        "140.82.121.4",
        "2606:4700:4700::1111",
    ];
    for ip_str in allowed {
        let ip: IpAddr = ip_str.parse().expect("valid IP literal");
        validate_ip_allowed(ip)
            .unwrap_or_else(|err| panic!("expected public IP {ip_str} to be allowed: {err}"));
    }
}

#[tokio::test]
async fn production_dialer_rejects_any_blocked_resolved_address_at_dial_time() {
    // Mixed public + metadata record must still fail completely to prevent DNS rebinding / fallback bypass.
    let mixed = vec![
        "93.184.216.34:443".parse().expect("addr"),
        "169.254.169.254:443".parse().expect("addr"),
    ];
    let err = validate_socket_addrs("mixed.example", &mixed)
        .expect_err("mixed public + metadata must fail");
    assert!(err.is_ssrf_blocked());

    let dialer = ProductionSsrfDialer::with_resolver(Arc::new(FixedResolver(vec![
        "169.254.169.254:443".parse().expect("metadata addr"),
    ])));
    let Err(dial_err) = dialer.connect("metadata.attacker.test", 443).await else {
        panic!("dialer must reject 169.254.169.254");
    };
    assert!(dial_err.is_ssrf_blocked());

    // Direct loopback literal must also be rejected even without DNS.
    let default_dialer = ProductionSsrfDialer::new();
    let Err(loopback_err) = default_dialer.connect("127.0.0.1", 443).await else {
        panic!("dialer must reject 127.0.0.1");
    };
    assert!(loopback_err.is_ssrf_blocked());
}
