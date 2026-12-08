//! Host-side [`SecretProvider`] implementations (`env_file` and live-reloaded `secrets.enc`).

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use ma_core::domain::{SecretBytes, SecretMeta};
use ma_core::traits::{SecretError, SecretProvider};
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::master_key::MasterKey;
use crate::permissions::atomic_write_owner_only;

const ENVELOPE_VERSION: u8 = 1;
const CIPHER_NAME: &str = "aes-256-gcm";
const NONCE_LEN: usize = 12;

/// Upper bound on secret name length; names travel in CLI args, API paths and audit records, so
/// a small fixed cap keeps them readable and bounds per-entry metadata size.
const MAX_SECRET_NAME_LEN: usize = 128;

#[derive(Clone)]
struct StoredSecret {
    value: SecretBytes,
    updated_at: Option<DateTime<Utc>>,
}

/// Read-only `.env` file [`SecretProvider`] supporting live [`SecretProvider::reload`].
pub struct EnvFileSecretProvider {
    path: PathBuf,
    entries: ArcSwap<BTreeMap<String, StoredSecret>>,
}

impl EnvFileSecretProvider {
    /// Opens an `.env` file at `path` and loads its initial secret map.
    ///
    /// # Errors
    ///
    /// Returns [`SecretError`] if the file cannot be read or contains malformed lines.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SecretError> {
        let path = path.as_ref().to_path_buf();
        let map = load_env_file(&path)?;
        Ok(Self {
            path,
            entries: ArcSwap::from_pointee(map),
        })
    }

    /// Returns the backing `.env` file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Debug for EnvFileSecretProvider {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvFileSecretProvider")
            .field("path", &self.path)
            .field("secret_count", &self.entries.load().len())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl SecretProvider for EnvFileSecretProvider {
    async fn get_secret(&self, name: &str) -> Result<Option<SecretBytes>, SecretError> {
        let guard = self.entries.load();
        Ok(guard.get(name).map(|entry| entry.value.clone()))
    }

    async fn list_metadata(&self) -> Result<Vec<SecretMeta>, SecretError> {
        let guard = self.entries.load();
        Ok(guard
            .iter()
            .map(|(name, entry)| SecretMeta {
                name: name.clone(),
                updated_at: entry.updated_at,
            })
            .collect())
    }

    async fn set_secret(&self, _name: &str, _value: SecretBytes) -> Result<(), SecretError> {
        Err(SecretError::unsupported(
            "env_file secret provider is read-only; switch to encrypted_file for secret mutations",
        ))
    }

    async fn delete_secret(&self, _name: &str) -> Result<(), SecretError> {
        Err(SecretError::unsupported(
            "env_file secret provider is read-only; switch to encrypted_file for secret mutations",
        ))
    }

    async fn reload(&self) -> Result<(), SecretError> {
        let updated = load_env_file(&self.path)?;
        self.entries.store(Arc::new(updated));
        Ok(())
    }
}

fn load_env_file(path: &Path) -> Result<BTreeMap<String, StoredSecret>, SecretError> {
    let raw = Zeroizing::new(std::fs::read_to_string(path).map_err(|err| {
        SecretError::backend(format!(
            "failed reading env secret file '{}': {err}",
            path.display()
        ))
    })?);
    let mtime = std::fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .map(DateTime::<Utc>::from);

    let mut map = BTreeMap::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed.strip_prefix("export ").map_or(trimmed, str::trim);
        let Some((raw_key, raw_val)) = body.split_once('=') else {
            return Err(SecretError::invalid_input(format!(
                "invalid env file entry at line {}: expected KEY=VALUE",
                idx + 1
            )));
        };
        let key = raw_key.trim();
        validate_secret_name(key)?;
        let val = unquote_env_value(raw_val.trim());
        map.insert(
            key.to_owned(),
            StoredSecret {
                value: SecretBytes::new(val.into_bytes()),
                updated_at: mtime,
            },
        );
    }
    Ok(map)
}

fn unquote_env_value(val: &str) -> String {
    if val.len() >= 2
        && ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
    {
        return val[1..val.len() - 1].to_owned();
    }
    val.to_owned()
}

/// Callback used on [`SecretProvider::reload`] to optionally re-read a rotated master key.
pub type MasterKeyReloader = Arc<dyn Fn() -> Result<MasterKey, SecretError> + Send + Sync>;

#[derive(Serialize, Deserialize)]
struct EncryptedEnvelope {
    version: u8,
    cipher: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Serialize, Deserialize, Default)]
struct PlaintextStore {
    secrets: BTreeMap<String, PlaintextSecretEntry>,
}

#[derive(Serialize, Deserialize)]
struct PlaintextSecretEntry {
    value_b64: String,
    updated_at: DateTime<Utc>,
}

impl Drop for PlaintextSecretEntry {
    fn drop(&mut self) {
        self.value_b64.zeroize();
    }
}

/// AES-256-GCM encrypted `secrets.enc` [`SecretProvider`] with `0600` permissions,
/// live [`SecretProvider::reload`], and atomic master key rotation.
pub struct EncryptedFileSecretProvider {
    inner: Arc<EncryptedStore>,
}

struct EncryptedStore {
    path: PathBuf,
    key: ArcSwap<MasterKey>,
    key_reloader: Option<MasterKeyReloader>,
    entries: ArcSwap<BTreeMap<String, StoredSecret>>,
    write_lock: Mutex<()>,
}

impl EncryptedFileSecretProvider {
    /// Opens an existing `secrets.enc` store or initializes an empty in-memory store at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretError`] if an existing `secrets.enc` file cannot be read, parsed, or
    /// decrypted with `master_key`.
    pub fn open_or_create(
        path: impl AsRef<Path>,
        master_key: MasterKey,
    ) -> Result<Self, SecretError> {
        let path = path.as_ref().to_path_buf();
        let initial = if path.exists() {
            read_and_decrypt(&path, &master_key)?
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            inner: Arc::new(EncryptedStore {
                path,
                key: ArcSwap::from_pointee(master_key),
                key_reloader: None,
                entries: ArcSwap::from_pointee(initial),
                write_lock: Mutex::new(()),
            }),
        })
    }

    /// Attaches a key reloader invoked during [`SecretProvider::reload`] so key rotations
    /// written to `master_key_file` or `LoadCredential` are picked up live.
    ///
    /// # Panics
    ///
    /// Panics if the provider has already been shared through a clone of its internal handle,
    /// which cannot happen before it is handed out.
    #[must_use]
    pub fn with_key_reloader(mut self, reloader: MasterKeyReloader) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("key reloader is attached before the provider is shared")
            .key_reloader = Some(reloader);
        self
    }

    /// Returns the backing `secrets.enc` file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Re-encrypts all stored secrets under `new_key` with a fresh random nonce and atomically
    /// writes `secrets.enc` (`0600` on Unix).
    ///
    /// # Errors
    ///
    /// Returns [`SecretError`] if encryption or atomic file persistence fails.
    pub fn rotate_key(&self, new_key: MasterKey) -> Result<(), SecretError> {
        self.inner.rotate_key(new_key)
    }

    async fn run_blocking<T: Send + 'static>(
        &self,
        op: impl FnOnce(&EncryptedStore) -> Result<T, SecretError> + Send + 'static,
    ) -> Result<T, SecretError> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || op(&inner))
            .await
            .map_err(|err| SecretError::backend(format!("secrets.enc task failed: {err}")))?
    }
}

impl EncryptedStore {
    fn rotate_key(&self, new_key: MasterKey) -> Result<(), SecretError> {
        let _guard = self.write_lock.lock();
        let current = if self.path.exists() {
            let active_key = self.key.load();
            read_and_decrypt(&self.path, &active_key)?
        } else {
            (**self.entries.load()).clone()
        };
        encrypt_and_write(&self.path, &new_key, &current)?;
        self.key.store(Arc::new(new_key));
        self.entries.store(Arc::new(current));
        Ok(())
    }
}

impl Debug for EncryptedFileSecretProvider {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedFileSecretProvider")
            .field("path", &self.inner.path)
            .field("secret_count", &self.inner.entries.load().len())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl SecretProvider for EncryptedFileSecretProvider {
    async fn get_secret(&self, name: &str) -> Result<Option<SecretBytes>, SecretError> {
        let guard = self.inner.entries.load();
        Ok(guard.get(name).map(|entry| entry.value.clone()))
    }

    async fn list_metadata(&self) -> Result<Vec<SecretMeta>, SecretError> {
        let guard = self.inner.entries.load();
        Ok(guard
            .iter()
            .map(|(name, entry)| SecretMeta {
                name: name.clone(),
                updated_at: entry.updated_at,
            })
            .collect())
    }

    async fn set_secret(&self, name: &str, value: SecretBytes) -> Result<(), SecretError> {
        validate_secret_name(name)?;
        let name = name.to_owned();
        self.run_blocking(move |store| store.set_secret(name, value))
            .await
    }

    async fn delete_secret(&self, name: &str) -> Result<(), SecretError> {
        validate_secret_name(name)?;
        let name = name.to_owned();
        self.run_blocking(move |store| store.delete_secret(&name))
            .await
    }

    async fn reload(&self) -> Result<(), SecretError> {
        self.run_blocking(EncryptedStore::reload).await
    }
}

impl EncryptedStore {
    fn current_entries(
        &self,
        active_key: &MasterKey,
    ) -> Result<BTreeMap<String, StoredSecret>, SecretError> {
        if self.path.exists() {
            read_and_decrypt(&self.path, active_key)
        } else {
            Ok((**self.entries.load()).clone())
        }
    }

    fn set_secret(&self, name: String, value: SecretBytes) -> Result<(), SecretError> {
        let _guard = self.write_lock.lock();
        let active_key = self.key.load();
        let mut next = self.current_entries(&active_key)?;
        next.insert(
            name,
            StoredSecret {
                value,
                updated_at: Some(Utc::now()),
            },
        );
        encrypt_and_write(&self.path, &active_key, &next)?;
        self.entries.store(Arc::new(next));
        Ok(())
    }

    fn delete_secret(&self, name: &str) -> Result<(), SecretError> {
        let _guard = self.write_lock.lock();
        let active_key = self.key.load();
        let mut next = self.current_entries(&active_key)?;
        if next.remove(name).is_none() {
            return Err(SecretError::not_found(format!(
                "secret '{name}' does not exist"
            )));
        }
        encrypt_and_write(&self.path, &active_key, &next)?;
        self.entries.store(Arc::new(next));
        Ok(())
    }

    fn reload(&self) -> Result<(), SecretError> {
        let _guard = self.write_lock.lock();
        let candidate_key = if let Some(reloader) = &self.key_reloader {
            Arc::new(reloader()?)
        } else {
            self.key.load_full()
        };
        let next = if self.path.exists() {
            read_and_decrypt(&self.path, &candidate_key)?
        } else {
            BTreeMap::new()
        };
        self.key.store(candidate_key);
        self.entries.store(Arc::new(next));
        Ok(())
    }
}

fn validate_secret_name(name: &str) -> Result<(), SecretError> {
    if name.is_empty() {
        return Err(SecretError::invalid_input("secret name must not be empty"));
    }
    if name.len() > MAX_SECRET_NAME_LEN {
        return Err(SecretError::invalid_input(format!(
            "secret name exceeds maximum length of {MAX_SECRET_NAME_LEN} characters"
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(SecretError::invalid_input(format!(
            "invalid secret name '{name}': only [A-Za-z0-9_.-] are allowed"
        )));
    }
    Ok(())
}

fn encrypt_and_write(
    path: &Path,
    key: &MasterKey,
    entries: &BTreeMap<String, StoredSecret>,
) -> Result<(), SecretError> {
    let mut store = PlaintextStore::default();
    for (name, entry) in entries {
        store.secrets.insert(
            name.clone(),
            PlaintextSecretEntry {
                value_b64: STANDARD.encode(entry.value.expose_bytes()),
                updated_at: entry.updated_at.unwrap_or_else(Utc::now),
            },
        );
    }

    let plaintext =
        Zeroizing::new(serde_json::to_vec(&store).map_err(|err| {
            SecretError::backend(format!("failed serializing secret store: {err}"))
        })?);

    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|err| SecretError::backend(format!("invalid AES-256-GCM key: {err}")))?;
    let mut nonce_bytes = [0_u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_slice())
        .map_err(|err| SecretError::backend(format!("failed encrypting secrets store: {err}")))?;

    let envelope = EncryptedEnvelope {
        version: ENVELOPE_VERSION,
        cipher: CIPHER_NAME.to_owned(),
        nonce: STANDARD.encode(nonce_bytes),
        ciphertext: STANDARD.encode(ciphertext),
    };
    let encoded = serde_json::to_vec_pretty(&envelope).map_err(|err| {
        SecretError::backend(format!("failed encoding encrypted envelope: {err}"))
    })?;
    atomic_write_owner_only(path, &encoded).map_err(|err| {
        SecretError::backend(format!(
            "failed writing encrypted secrets file '{}': {err}",
            path.display()
        ))
    })
}

fn read_and_decrypt(
    path: &Path,
    key: &MasterKey,
) -> Result<BTreeMap<String, StoredSecret>, SecretError> {
    let raw = std::fs::read(path).map_err(|err| {
        SecretError::backend(format!(
            "failed reading encrypted secrets file '{}': {err}",
            path.display()
        ))
    })?;
    let envelope: EncryptedEnvelope = serde_json::from_slice(&raw).map_err(|err| {
        SecretError::invalid_input(format!(
            "corrupt encrypted secrets file '{}': {err}",
            path.display()
        ))
    })?;
    if envelope.version != ENVELOPE_VERSION || envelope.cipher != CIPHER_NAME {
        return Err(SecretError::unsupported(format!(
            "unsupported secrets.enc envelope version {} / cipher '{}'",
            envelope.version, envelope.cipher
        )));
    }
    let nonce_vec = STANDARD
        .decode(&envelope.nonce)
        .map_err(|err| SecretError::invalid_input(format!("invalid nonce encoding: {err}")))?;
    if nonce_vec.len() != NONCE_LEN {
        return Err(SecretError::invalid_input(
            "invalid AES-256-GCM nonce length",
        ));
    }
    let ciphertext = STANDARD
        .decode(&envelope.ciphertext)
        .map_err(|err| SecretError::invalid_input(format!("invalid ciphertext encoding: {err}")))?;

    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|err| SecretError::backend(format!("invalid AES-256-GCM key: {err}")))?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&nonce_vec), ciphertext.as_slice())
            .map_err(|_aead_err| {
                SecretError::invalid_input(
                    "failed decrypting secrets.enc: wrong master key or tampered ciphertext",
                )
            })?,
    );

    let store: PlaintextStore = serde_json::from_slice(&plaintext).map_err(|err| {
        SecretError::invalid_input(format!("corrupt decrypted secret payload: {err}"))
    })?;

    let mut result = BTreeMap::new();
    for (name, entry) in store.secrets {
        let bytes = STANDARD.decode(&entry.value_b64).map_err(|err| {
            SecretError::invalid_input(format!("corrupt secret entry '{name}': {err}"))
        })?;
        result.insert(
            name,
            StoredSecret {
                value: SecretBytes::new(bytes),
                updated_at: Some(entry.updated_at),
            },
        );
    }
    Ok(result)
}
