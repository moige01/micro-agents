//! Zeroizing 256-bit master key for encrypting and rotating `secrets.enc`.

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ma_core::traits::SecretError;
use rand::RngCore;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Environment variable providing an encoded master key directly.
pub const ENV_MASTER_KEY: &str = "MICRO_AGENTS_MASTER_KEY";

/// Environment variable pointing to a file containing the master key.
pub const ENV_MASTER_KEY_FILE: &str = "MICRO_AGENTS_MASTER_KEY_FILE";

/// `systemd` `LoadCredential=` directory containing `master.key`.
pub const ENV_CREDENTIALS_DIRECTORY: &str = "CREDENTIALS_DIRECTORY";

/// Default credential filename read from `CREDENTIALS_DIRECTORY`.
pub const SYSTEMD_MASTER_KEY_CREDENTIAL: &str = "master.key";

/// 256-bit AES-GCM master key with zeroize-on-drop and redacted [`Debug`].
#[derive(Clone)]
pub struct MasterKey(Zeroizing<[u8; 32]>);

impl MasterKey {
    /// Generates a fresh cryptographically random 256-bit master key.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0_u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        Self(Zeroizing::new(bytes))
    }

    /// Constructs a master key from 32 raw key bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Parses a master key from encoded text: 64 hex chars or `base64:<32 bytes>`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretError`] if the input is empty or is neither a 64-character hex key nor a
    /// `base64:` key decoding to exactly 32 bytes. Passphrases are rejected.
    pub fn from_encoded(encoded: &str) -> Result<Self, SecretError> {
        let trimmed = encoded.trim();
        if trimmed.is_empty() {
            return Err(SecretError::invalid_input("master key must not be empty"));
        }
        let decoded = if let Some(b64) = trimmed.strip_prefix("base64:") {
            Zeroizing::new(STANDARD.decode(b64.trim()).map_err(|err| {
                SecretError::invalid_input(format!("invalid base64 master key: {err}"))
            })?)
        } else if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            Zeroizing::new(hex::decode(trimmed).map_err(|err| {
                SecretError::invalid_input(format!("invalid hex master key: {err}"))
            })?)
        } else {
            return Err(SecretError::invalid_input(
                "master key must be 64 hex chars or base64:<32 bytes>",
            ));
        };
        Self::from_slice(&decoded)
    }

    fn from_slice(bytes: &[u8]) -> Result<Self, SecretError> {
        let mut key = Zeroizing::new([0_u8; 32]);
        if bytes.len() != key.len() {
            return Err(SecretError::invalid_input(
                "master key must decode to exactly 32 bytes",
            ));
        }
        key.copy_from_slice(bytes);
        Ok(Self(key))
    }

    /// Reads and decodes a master key from a file on disk.
    ///
    /// The file holds either 32 raw key bytes or the text encodings accepted by
    /// [`MasterKey::from_encoded`].
    ///
    /// # Errors
    ///
    /// Returns [`SecretError`] if the file cannot be read or contains invalid key material.
    pub fn load_from_file(path: &Path) -> Result<Self, SecretError> {
        let raw = Zeroizing::new(fs::read(path).map_err(|err| {
            SecretError::backend(format!(
                "failed reading master key file '{}': {err}",
                path.display()
            ))
        })?);
        if raw.len() == 32 && std::str::from_utf8(&raw).is_err() {
            return Self::from_slice(&raw);
        }
        let text = std::str::from_utf8(&raw).map_err(|err| {
            SecretError::invalid_input(format!(
                "master key file '{}' is neither 32 raw bytes nor valid UTF-8: {err}",
                path.display()
            ))
        })?;
        Self::from_encoded(text)
    }

    /// Loads a master key following host precedence:
    /// 1. Explicit `master_key_file`
    /// 2. `systemd` `CREDENTIALS_DIRECTORY/master.key`
    /// 3. `MICRO_AGENTS_MASTER_KEY_FILE`
    /// 4. `MICRO_AGENTS_MASTER_KEY`
    ///
    /// # Errors
    ///
    /// Returns [`SecretError`] when no key source is configured or reading/parsing fails.
    pub fn load_from_sources(
        master_key_file: Option<&Path>,
        env_vars: &BTreeMap<String, String>,
    ) -> Result<Self, SecretError> {
        if let Some(path) = master_key_file {
            return Self::load_from_file(path);
        }
        if let Some(cred_dir) = env_vars.get(ENV_CREDENTIALS_DIRECTORY) {
            let candidate = PathBuf::from(cred_dir).join(SYSTEMD_MASTER_KEY_CREDENTIAL);
            if candidate.exists() {
                return Self::load_from_file(&candidate);
            }
        }
        if let Some(file_env) = env_vars.get(ENV_MASTER_KEY_FILE)
            && !file_env.trim().is_empty()
        {
            return Self::load_from_file(Path::new(file_env.trim()));
        }
        if let Some(key_env) = env_vars.get(ENV_MASTER_KEY) {
            return Self::from_encoded(key_env);
        }

        Err(SecretError::not_found(
            "no master key configured (set secrets.master_key_file, systemd LoadCredential=master.key, MICRO_AGENTS_MASTER_KEY_FILE, or MICRO_AGENTS_MASTER_KEY)",
        ))
    }

    /// Returns the raw 32-byte key slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes the master key as lowercase hexadecimal wrapped in [`Zeroizing`].
    #[must_use]
    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(*self.0))
    }
}

impl PartialEq for MasterKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&*other.0).into()
    }
}

impl Eq for MasterKey {}

impl Debug for MasterKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}
