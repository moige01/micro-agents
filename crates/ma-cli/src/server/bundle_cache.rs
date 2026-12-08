//! Memoizes the parsed active manifest bundle so hot request paths skip re-reading `bundle.json`.

use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;

use ma_core::ids::BundleDigest;
use ma_core::manifest::ManifestBundle;
use ma_store::{BundleError, BundleStore, LocalFsObjectStore};
use parking_lot::Mutex;

/// Single-entry cache of the most recently loaded [`ManifestBundle`], keyed by its digest.
///
/// Bundles are immutable and content-addressed, so an entry stays valid for its digest
/// forever; activating another bundle simply replaces the entry on the next load.
#[derive(Clone, Default)]
pub struct ActiveBundleCache {
    entry: Arc<Mutex<Option<CachedBundle>>>,
}

type CachedBundle = (BundleDigest, Arc<ManifestBundle>);

impl Debug for ActiveBundleCache {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveBundleCache")
            .field(
                "digest",
                &self.entry.lock().as_ref().map(|(d, _)| d.clone()),
            )
            .finish()
    }
}

impl ActiveBundleCache {
    /// Creates an empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the cached bundle when it was stored under `digest`.
    #[must_use]
    pub fn get(&self, digest: &BundleDigest) -> Option<Arc<ManifestBundle>> {
        self.entry
            .lock()
            .as_ref()
            .filter(|(cached, _)| cached == digest)
            .map(|(_, bundle)| Arc::clone(bundle))
    }

    /// Stores `bundle` under `digest`, replacing any previous entry, and returns it shared.
    #[must_use]
    pub fn insert(&self, digest: BundleDigest, bundle: ManifestBundle) -> Arc<ManifestBundle> {
        let bundle = Arc::new(bundle);
        *self.entry.lock() = Some((digest, Arc::clone(&bundle)));
        bundle
    }

    /// Resolves the active bundle, parsing `bundle.json` only when the active digest changed.
    ///
    /// Returns `None` when no bundle has been activated.
    ///
    /// # Errors
    ///
    /// Returns [`BundleError`] when the active pointer or the bundle cannot be read.
    pub async fn load_active(
        &self,
        bundles: &BundleStore<LocalFsObjectStore>,
    ) -> Result<Option<CachedBundle>, BundleError> {
        let Some(digest) = bundles.active_digest().await? else {
            return Ok(None);
        };
        if let Some(bundle) = self.get(&digest) {
            return Ok(Some((digest, bundle)));
        }
        let bundle = bundles.load_bundle(&digest).await?;
        Ok(Some((digest.clone(), self.insert(digest, bundle))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(fill: char) -> BundleDigest {
        BundleDigest::from_hex(fill.to_string().repeat(64)).unwrap()
    }

    #[test]
    fn returns_the_bundle_only_for_its_own_digest() {
        let cache = ActiveBundleCache::new();
        assert!(cache.get(&digest('a')).is_none());

        let stored = cache.insert(digest('a'), ManifestBundle::default());

        let hit = cache.get(&digest('a')).unwrap();
        assert!(Arc::ptr_eq(&hit, &stored));
        assert!(cache.get(&digest('b')).is_none());
    }

    #[test]
    fn inserting_another_digest_replaces_the_entry() {
        let cache = ActiveBundleCache::new();
        let _first = cache.insert(digest('a'), ManifestBundle::default());
        let _second = cache.insert(digest('b'), ManifestBundle::default());

        assert!(cache.get(&digest('a')).is_none());
        assert!(cache.get(&digest('b')).is_some());
    }
}
