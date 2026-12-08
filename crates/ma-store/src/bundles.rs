//! Content-addressed immutable manifest bundle publishing, listing, and atomic activation.

use std::backtrace::Backtrace;
use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use ma_core::config::RuntimeConfig;
use ma_core::ids::{BundleDigest, ObjectKey};
use ma_core::manifest::{ManifestBundle, compute_bundle_digest};
use ma_core::traits::{ObjectStore, ObjectStoreError};
use ma_core::validate::{ValidationError, ValidationMode, validate_bundle};
use serde::{Deserialize, Serialize};

/// Object Store key storing the active bundle pointer JSON.
pub const ACTIVE_BUNDLE_KEY: &str = "manifests/active.json";
/// Object Store prefix containing immutable published manifest bundles.
pub const BUNDLES_PREFIX: &str = "manifests/bundles/";

/// Pointer persisted atomically at `manifests/active.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveBundlePointer {
    /// Currently active immutable bundle digest.
    pub digest: BundleDigest,
    /// UTC timestamp when this bundle became active.
    pub activated_at: DateTime<Utc>,
}

/// Error returned by [`BundleStore`] operations.
#[derive(Debug)]
pub struct BundleError {
    kind: Box<ErrorKind>,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    Validation(ValidationError),
    NotFound(BundleDigest),
    Storage(ObjectStoreError),
    Codec(String),
    DigestMismatch {
        expected: BundleDigest,
        actual: BundleDigest,
    },
}

impl BundleError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind: Box::new(kind),
            backtrace: Backtrace::capture(),
        }
    }

    /// Returns `true` when the bundle failed static validation before publishing.
    #[must_use]
    pub fn is_validation(&self) -> bool {
        matches!(*self.kind, ErrorKind::Validation(_))
    }

    /// Returns `true` when the requested bundle digest does not exist in the Object Store.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(*self.kind, ErrorKind::NotFound(_))
    }

    /// Returns `true` when a stored bundle's content does not hash to the digest it is filed under.
    #[must_use]
    pub fn is_digest_mismatch(&self) -> bool {
        matches!(*self.kind, ErrorKind::DigestMismatch { .. })
    }

    /// Returns the underlying validation error when [`Self::is_validation`] is `true`.
    #[must_use]
    pub fn validation_error(&self) -> Option<&ValidationError> {
        match &*self.kind {
            ErrorKind::Validation(err) => Some(err),
            _ => None,
        }
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for BundleError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &*self.kind {
            ErrorKind::Validation(err) => write!(f, "{err}"),
            ErrorKind::NotFound(digest) => write!(f, "manifest bundle '{digest}' not found"),
            ErrorKind::Storage(err) => write!(f, "bundle object store error: {err}"),
            ErrorKind::Codec(msg) => write!(f, "bundle serialization error: {msg}"),
            ErrorKind::DigestMismatch { expected, actual } => write!(
                f,
                "manifest bundle '{expected}' failed integrity check: content hashes to '{actual}'"
            ),
        }
    }
}

impl Error for BundleError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.kind {
            ErrorKind::Validation(err) => Some(err),
            ErrorKind::Storage(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ObjectStoreError> for BundleError {
    fn from(err: ObjectStoreError) -> Self {
        Self::new(ErrorKind::Storage(err))
    }
}

/// Manages immutable content-addressed manifest bundles inside an [`ObjectStore`].
#[derive(Debug, Clone)]
pub struct BundleStore<S> {
    store: S,
}

impl<S: ObjectStore> BundleStore<S> {
    /// Creates a new [`BundleStore`] backed by `store`.
    #[must_use]
    pub fn new(store: S) -> Self {
        Self { store }
    }

    /// Borrows the underlying [`ObjectStore`].
    #[must_use]
    pub fn object_store(&self) -> &S {
        &self.store
    }

    /// Validates, writes, and atomically activates an immutable manifest bundle.
    ///
    /// If validation fails, no files are written and the previously active bundle remains untouched.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] on validation failure, serialization failure, or storage I/O failure.
    pub async fn publish(
        &self,
        bundle: &ManifestBundle,
        mode: ValidationMode,
        runtime_config: Option<&RuntimeConfig>,
    ) -> Result<BundleDigest, BundleError> {
        let report = validate_bundle(bundle, mode, runtime_config);
        if !report.is_valid() {
            return Err(BundleError::new(ErrorKind::Validation(
                ValidationError::new(report),
            )));
        }

        let digest = compute_bundle_digest(bundle)
            .map_err(|err| BundleError::new(ErrorKind::Codec(err.to_string())))?;

        let bundle_bytes = serde_json::to_vec_pretty(bundle)
            .map_err(|err| BundleError::new(ErrorKind::Codec(err.to_string())))?;

        let bundle_key = bundle_json_key(&digest);
        self.store
            .put(&bundle_key, Bytes::from(bundle_bytes))
            .await?;

        // Also store individual component files under manifests/bundles/<hex>/ for inspection.
        for trigger in &bundle.triggers {
            let key = ObjectKey::parse(format!(
                "{BUNDLES_PREFIX}{}/triggers/{}.json",
                digest.hex(),
                trigger.name
            ))
            .map_err(|err| BundleError::new(ErrorKind::Codec(err.to_string())))?;
            let payload = serde_json::to_vec_pretty(trigger)
                .map_err(|err| BundleError::new(ErrorKind::Codec(err.to_string())))?;
            self.store.put(&key, Bytes::from(payload)).await?;
        }
        for agent in &bundle.agents {
            let key = ObjectKey::parse(format!(
                "{BUNDLES_PREFIX}{}/agents/{}@{}.json",
                digest.hex(),
                agent.name,
                agent.version
            ))
            .map_err(|err| BundleError::new(ErrorKind::Codec(err.to_string())))?;
            let payload = serde_json::to_vec_pretty(agent)
                .map_err(|err| BundleError::new(ErrorKind::Codec(err.to_string())))?;
            self.store.put(&key, Bytes::from(payload)).await?;
        }
        for flow in &bundle.flows {
            let key = ObjectKey::parse(format!(
                "{BUNDLES_PREFIX}{}/flows/{}.json",
                digest.hex(),
                flow.name
            ))
            .map_err(|err| BundleError::new(ErrorKind::Codec(err.to_string())))?;
            let payload = serde_json::to_vec_pretty(flow)
                .map_err(|err| BundleError::new(ErrorKind::Codec(err.to_string())))?;
            self.store.put(&key, Bytes::from(payload)).await?;
        }

        self.write_active_pointer(&digest).await?;
        Ok(digest)
    }

    /// Returns the active [`ActiveBundlePointer`] if a bundle has been activated.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] on storage or JSON decoding errors.
    pub async fn active_pointer(&self) -> Result<Option<ActiveBundlePointer>, BundleError> {
        let key = ObjectKey::parse(ACTIVE_BUNDLE_KEY)
            .map_err(|err| BundleError::new(ErrorKind::Codec(err.to_string())))?;
        match self.store.get(&key).await {
            Ok(bytes) => {
                let ptr: ActiveBundlePointer = serde_json::from_slice(&bytes)
                    .map_err(|err| BundleError::new(ErrorKind::Codec(err.to_string())))?;
                Ok(Some(ptr))
            }
            Err(err) if err.is_not_found() => Ok(None),
            Err(err) => Err(BundleError::from(err)),
        }
    }

    /// Returns the currently active [`BundleDigest`], if any.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] on storage or JSON decoding errors.
    pub async fn active_digest(&self) -> Result<Option<BundleDigest>, BundleError> {
        Ok(self.active_pointer().await?.map(|ptr| ptr.digest))
    }

    /// Lists all published immutable bundle digests stored in the Object Store.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] on storage listing errors.
    pub async fn list_bundles(&self) -> Result<Vec<BundleDigest>, BundleError> {
        let keys = self.store.list_prefix(BUNDLES_PREFIX).await?;
        let mut digests = BTreeSet::new();
        for key in keys {
            let Some(rest) = key.as_str().strip_prefix(BUNDLES_PREFIX) else {
                continue;
            };
            let Some((hex_part, file_part)) = rest.split_once('/') else {
                continue;
            };
            if file_part == "bundle.json"
                && let Ok(digest) = BundleDigest::from_hex(hex_part)
            {
                digests.insert(digest);
            }
        }
        Ok(digests.into_iter().collect())
    }

    /// Loads an immutable [`ManifestBundle`] by its [`BundleDigest`].
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] if the bundle is not found, cannot be deserialized, or its content
    /// no longer hashes to `digest` (see [`BundleError::is_digest_mismatch`]).
    pub async fn load_bundle(&self, digest: &BundleDigest) -> Result<ManifestBundle, BundleError> {
        let key = bundle_json_key(digest);
        let bytes = match self.store.get(&key).await {
            Ok(bytes) => bytes,
            Err(err) if err.is_not_found() => {
                return Err(BundleError::new(ErrorKind::NotFound(digest.clone())));
            }
            Err(err) => return Err(BundleError::from(err)),
        };
        let bundle: ManifestBundle = serde_json::from_slice(&bytes)
            .map_err(|err| BundleError::new(ErrorKind::Codec(err.to_string())))?;
        let actual = compute_bundle_digest(&bundle)
            .map_err(|err| BundleError::new(ErrorKind::Codec(err.to_string())))?;
        if actual != *digest {
            return Err(BundleError::new(ErrorKind::DigestMismatch {
                expected: digest.clone(),
                actual,
            }));
        }
        Ok(bundle)
    }

    /// Atomically switches `manifests/active.json` to an already-published [`BundleDigest`].
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] if `digest` does not exist in the Object Store or writing fails.
    pub async fn activate(&self, digest: &BundleDigest) -> Result<(), BundleError> {
        let key = bundle_json_key(digest);
        if self.store.head(&key).await?.is_none() {
            return Err(BundleError::new(ErrorKind::NotFound(digest.clone())));
        }
        self.write_active_pointer(digest).await
    }

    async fn write_active_pointer(&self, digest: &BundleDigest) -> Result<(), BundleError> {
        let ptr = ActiveBundlePointer {
            digest: digest.clone(),
            activated_at: Utc::now(),
        };
        let bytes = serde_json::to_vec_pretty(&ptr)
            .map_err(|err| BundleError::new(ErrorKind::Codec(err.to_string())))?;
        let key = ObjectKey::parse(ACTIVE_BUNDLE_KEY)
            .expect("ACTIVE_BUNDLE_KEY constant is always valid");
        self.store.put(&key, Bytes::from(bytes)).await?;
        Ok(())
    }
}

fn bundle_json_key(digest: &BundleDigest) -> ObjectKey {
    ObjectKey::parse(format!("{BUNDLES_PREFIX}{}/bundle.json", digest.hex()))
        .expect("BundleDigest hex produces a valid ObjectKey")
}
