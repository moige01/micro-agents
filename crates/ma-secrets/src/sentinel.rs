//! Per-Invocation opaque `ma_sec_*` Sentinel Tokens injected into Sandboxes.

use std::fmt::{self, Debug, Formatter};
use std::hash::{Hash, Hasher};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ma_core::traits::SecretError;
use rand::RngCore;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Canonical prefix identifying every Micro Agents Sentinel Token.
pub const SENTINEL_PREFIX: &str = "ma_sec_";

/// Number of cryptographically random bytes encoded in a freshly generated Sentinel Token.
const SENTINEL_RANDOM_BYTES: usize = 32;

/// Minimum length of the random suffix in a valid Sentinel Token (prevents trivial tokens).
const MIN_SUFFIX_LEN: usize = 16;

/// Opaque per-Invocation Sentinel Token with zeroize-on-drop and redacted [`Debug`].
#[derive(Clone)]
pub struct SentinelToken(Zeroizing<String>);

impl SentinelToken {
    /// Generates a fresh cryptographically random `ma_sec_<random>` Sentinel Token.
    #[must_use]
    pub fn generate() -> Self {
        let mut raw = [0_u8; SENTINEL_RANDOM_BYTES];
        rand::rng().fill_bytes(&mut raw);
        let encoded = URL_SAFE_NO_PAD.encode(raw);
        let mut token = String::with_capacity(SENTINEL_PREFIX.len() + encoded.len());
        token.push_str(SENTINEL_PREFIX);
        token.push_str(&encoded);
        Self(Zeroizing::new(token))
    }

    /// Parses and validates an existing `ma_sec_*` Sentinel Token string.
    ///
    /// # Errors
    ///
    /// Returns [`SecretError`] when `raw` does not start with `ma_sec_`, has a suffix shorter
    /// than 16 characters, or contains characters outside `[A-Za-z0-9_-]`.
    pub fn parse(raw: &str) -> Result<Self, SecretError> {
        let Some(suffix) = raw.strip_prefix(SENTINEL_PREFIX) else {
            return Err(SecretError::invalid_input(
                "sentinel token must start with 'ma_sec_'",
            ));
        };
        if suffix.len() < MIN_SUFFIX_LEN {
            return Err(SecretError::invalid_input(format!(
                "sentinel token suffix must be at least {MIN_SUFFIX_LEN} characters"
            )));
        }
        if !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(SecretError::invalid_input(
                "sentinel token contains invalid characters",
            ));
        }
        Ok(Self(Zeroizing::new(raw.to_owned())))
    }

    /// Exposes the underlying `ma_sec_*` token string for controlled guest injection or proxy lookup.
    #[must_use]
    pub fn expose_str(&self) -> &str {
        &self.0
    }
}

impl PartialEq for SentinelToken {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl Eq for SentinelToken {}

impl Hash for SentinelToken {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_str().hash(state);
    }
}

impl Debug for SentinelToken {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("SentinelToken([REDACTED])")
    }
}
