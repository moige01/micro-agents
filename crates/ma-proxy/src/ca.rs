//! Ephemeral in-memory ECDSA P-256 per-Sandbox CA and leaf certificate minter.

use std::fmt::{self, Debug, Formatter};
use std::net::IpAddr;
use std::sync::Arc;

use dashmap::DashMap;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;

use crate::ProxyError;

/// Maximum cached leaf certificates retained per Sandbox CA instance.
const MAX_LEAF_CACHE_ENTRIES: usize = 256;

/// Ephemeral in-memory ECDSA P-256 certificate authority generated per Sandbox.
///
/// Private key material never touches disk and is redacted in [`Debug`] output.
pub struct SandboxCa {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_pem: Vec<u8>,
    ca_der: Vec<u8>,
    leaf_cache: DashMap<String, Arc<CertifiedKey>>,
}

impl SandboxCa {
    /// Generates a fresh in-memory ECDSA P-256 CA keypair and self-signed root certificate.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] if keypair generation or certificate signing fails.
    pub fn generate() -> Result<Self, ProxyError> {
        ensure_rustls_crypto_provider();

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|err| {
            ProxyError::tls(format!("failed generating ECDSA P-256 CA key: {err}"))
        })?;

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params
            .distinguished_name
            .push(DnType::CommonName, "Micro Agents Ephemeral Sandbox CA");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Micro Agents");

        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|err| ProxyError::tls(format!("failed self-signing ephemeral CA: {err}")))?;

        let ca_pem = ca_cert.pem().into_bytes();
        let ca_der = ca_cert.der().to_vec();

        Ok(Self {
            ca_cert,
            ca_key,
            ca_pem,
            ca_der,
            leaf_cache: DashMap::new(),
        })
    }

    /// Returns the PEM-encoded CA certificate bytes injected via `Prepare.proxy_ca_pem`.
    #[must_use]
    pub fn ca_pem(&self) -> &[u8] {
        &self.ca_pem
    }

    /// Returns the DER-encoded CA certificate bytes.
    #[must_use]
    pub fn ca_der(&self) -> &[u8] {
        &self.ca_der
    }

    /// Mints or returns a cached ECDSA P-256 leaf certificate signed by this CA for `host`.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] if `host` is empty or leaf certificate signing fails.
    pub fn cert_for_host(&self, host: &str) -> Result<Arc<CertifiedKey>, ProxyError> {
        let normalized = normalize_host(host)?;
        if let Some(existing) = self.leaf_cache.get(&normalized) {
            return Ok(Arc::clone(existing.value()));
        }

        let certified = self.mint_leaf(&normalized)?;
        let arc = Arc::new(certified);

        if self.leaf_cache.len() >= MAX_LEAF_CACHE_ENTRIES {
            self.leaf_cache.clear();
        }
        let entry = self
            .leaf_cache
            .entry(normalized)
            .or_insert_with(|| Arc::clone(&arc));
        Ok(Arc::clone(entry.value()))
    }

    /// Builds a `rustls::ServerConfig` presenting the leaf certificate for `host`.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] if certificate minting or TLS server configuration fails.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>, ProxyError> {
        ensure_rustls_crypto_provider();
        let certified = self.cert_for_host(host)?;
        let mut config = ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(StaticCertResolver(certified)));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }

    fn mint_leaf(&self, host: &str) -> Result<CertifiedKey, ProxyError> {
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|err| {
            ProxyError::tls(format!("failed generating ECDSA P-256 leaf key: {err}"))
        })?;

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.distinguished_name.push(DnType::CommonName, host);

        let san = if let Ok(ip) = host.parse::<IpAddr>() {
            SanType::IpAddress(ip)
        } else {
            let ia5 = rcgen::Ia5String::try_from(host.to_owned()).map_err(|err| {
                ProxyError::tls(format!("invalid DNS SAN hostname '{host}': {err}"))
            })?;
            SanType::DnsName(ia5)
        };
        params.subject_alt_names = vec![san];

        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|err| {
                ProxyError::tls(format!("failed signing leaf cert for '{host}': {err}"))
            })?;

        let cert_chain = vec![
            CertificateDer::from(leaf_cert.der().to_vec()),
            CertificateDer::from(self.ca_der.clone()),
        ];
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let signing_key =
            rustls::crypto::ring::sign::any_supported_type(&key_der).map_err(|err| {
                ProxyError::tls(format!(
                    "failed building ring signing key for '{host}': {err}"
                ))
            })?;

        Ok(CertifiedKey::new(cert_chain, signing_key))
    }
}

impl Debug for SandboxCa {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxCa")
            .field("cached_leaves", &self.leaf_cache.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct StaticCertResolver(Arc<CertifiedKey>);

impl rustls::server::ResolvesServerCert for StaticCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

fn normalize_host(host: &str) -> Result<String, ProxyError> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.is_empty() {
        return Err(ProxyError::tls(
            "cannot mint leaf certificate for empty host",
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Ensures the `ring` crypto provider is registered as the process-wide `rustls` default.
pub(crate) fn ensure_rustls_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
