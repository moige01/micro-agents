//! Pre-reservation single-flight OCI image cache converting verified layers into RO block images.

use std::collections::HashMap;
use std::fmt::{self, Debug, Formatter};
use std::fs::{self, File};
use std::io::{self, Cursor, Read};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use ma_core::ids::is_valid_sha256_hex;
use parking_lot::Mutex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::sync::{Semaphore, broadcast};

use crate::block_builder::{BlockImageBuilder, default_block_builder};
use crate::error::WorkspaceError;

/// Default maximum unpacked OCI rootfs size (`4 GiB`).
pub const DEFAULT_MAX_OCI_IMAGE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Default OCI pull timeout (`120s`).
pub const DEFAULT_OCI_PULL_TIMEOUT: Duration = Duration::from_secs(120);

const OCI_ACCEPT_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.v2+json, \
    application/vnd.oci.image.index.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json";

const OCI_WHITEOUT_PREFIX: &str = ".wh.";
const OCI_OPAQUE_WHITEOUT: &str = ".wh..wh..opq";

/// Parsed immutable OCI image reference pinned to a `@sha256:<64hex>` digest.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OciImageRef {
    registry: String,
    repository: String,
    digest_hex: String,
}

impl OciImageRef {
    /// Parses an OCI image reference pinned by `@sha256:<64 lowercase hex>`.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError`] if the reference lacks a valid `@sha256:<64hex>` digest or
    /// contains an empty registry/repository.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, WorkspaceError> {
        let raw = raw.as_ref().trim();
        let Some((name_part, digest_part)) = raw.split_once("@sha256:") else {
            return Err(WorkspaceError::invalid_input(format!(
                "OCI image reference '{raw}' must be pinned with '@sha256:<64 lowercase hex>'"
            )));
        };
        if !is_valid_sha256_hex(digest_part) {
            return Err(WorkspaceError::invalid_input(format!(
                "OCI image reference '{raw}' has invalid sha256 digest '{digest_part}'"
            )));
        }
        let (registry, repo_with_tag) = split_registry_and_repo(name_part)?;
        let repository = repo_with_tag
            .split_once(':')
            .map_or(repo_with_tag, |(repo, _tag)| repo);
        if repository.is_empty() || repository.starts_with('/') || repository.contains("..") {
            return Err(WorkspaceError::invalid_input(format!(
                "OCI image reference '{raw}' has invalid repository '{repository}'"
            )));
        }

        Ok(Self {
            registry: registry.to_owned(),
            repository: repository.to_owned(),
            digest_hex: digest_part.to_owned(),
        })
    }

    /// Registry authority (`host[:port]`, for example `ghcr.io` or `127.0.0.1:5000`).
    #[must_use]
    pub fn registry(&self) -> &str {
        &self.registry
    }

    /// Repository path within the registry (for example `acme/micro-agents-claude`).
    #[must_use]
    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// Canonical digest string (`sha256:<64hex>`).
    #[must_use]
    pub fn digest(&self) -> String {
        format!("sha256:{}", self.digest_hex)
    }

    /// 64-character lowercase hexadecimal digest without the `sha256:` prefix.
    #[must_use]
    pub fn digest_hex(&self) -> &str {
        &self.digest_hex
    }
}

impl FromStr for OciImageRef {
    type Err = WorkspaceError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn split_registry_and_repo(name_part: &str) -> Result<(&str, &str), WorkspaceError> {
    let trimmed = name_part
        .strip_prefix("https://")
        .or_else(|| name_part.strip_prefix("http://"))
        .unwrap_or(name_part);
    let Some((first, rest)) = trimmed.split_once('/') else {
        return Err(WorkspaceError::invalid_input(format!(
            "OCI image reference '{name_part}' must include registry and repository"
        )));
    };
    if first.is_empty() || rest.is_empty() {
        return Err(WorkspaceError::invalid_input(format!(
            "OCI image reference '{name_part}' has empty registry or repository"
        )));
    }
    Ok((first, rest))
}

/// Configuration for [`OciImageCache`].
#[derive(Debug, Clone)]
pub struct OciCacheConfig {
    /// Directory storing digest-cached RO block images (`<runtime_dir>/images`).
    pub images_dir: PathBuf,
    /// Maximum concurrent distinct OCI image pulls (`max_concurrent_image_pulls`).
    pub max_concurrent_image_pulls: u32,
    /// Maximum wall time for a single OCI manifest + layer pull and conversion.
    pub pull_timeout: Duration,
    /// Maximum unpacked rootfs payload size in bytes.
    pub max_image_size_bytes: u64,
    /// Whether to allow plaintext `http://` OCI registry connections (used in local tests).
    pub allow_insecure_http: bool,
}

impl OciCacheConfig {
    /// Creates an [`OciCacheConfig`] rooted at `images_dir` with V1 defaults.
    #[must_use]
    pub fn new(images_dir: impl Into<PathBuf>) -> Self {
        Self {
            images_dir: images_dir.into(),
            max_concurrent_image_pulls: 4,
            pull_timeout: DEFAULT_OCI_PULL_TIMEOUT,
            max_image_size_bytes: DEFAULT_MAX_OCI_IMAGE_BYTES,
            allow_insecure_http: false,
        }
    }
}

/// Result returned when an OCI rootfs image has been prepared in `<runtime_dir>/images/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedImage {
    /// Canonical `sha256:<64hex>` digest.
    pub digest: String,
    /// Path to the cached read-only block image (`<images_dir>/<hex>.ext4`).
    pub image_path: PathBuf,
    /// Size of the built block image in bytes.
    pub size_bytes: u64,
    /// Observed preparation duration in milliseconds (`image_prep_ms`).
    pub image_prep_ms: u64,
    /// `true` when satisfied directly from an existing on-disk cached image.
    pub cache_hit: bool,
    /// `true` when this caller coalesced onto another in-flight single-flight pull.
    pub coalesced: bool,
}

#[derive(Clone)]
enum FlightOutcome {
    Ready {
        image_path: PathBuf,
        size_bytes: u64,
    },
    Failed {
        kind: FlightErrorKind,
        message: String,
    },
}

#[derive(Clone, Copy)]
enum FlightErrorKind {
    QuotaExceeded,
    InvalidPath,
    PolicyViolation,
    DigestMismatch,
    Timeout,
    Oci,
}

impl FlightOutcome {
    fn from_error(err: &WorkspaceError) -> Self {
        let kind = if err.is_quota_exceeded() {
            FlightErrorKind::QuotaExceeded
        } else if err.is_invalid_path() {
            FlightErrorKind::InvalidPath
        } else if err.is_policy_violation() {
            FlightErrorKind::PolicyViolation
        } else if err.is_oci_digest_mismatch() {
            FlightErrorKind::DigestMismatch
        } else if err.is_timeout() {
            FlightErrorKind::Timeout
        } else {
            FlightErrorKind::Oci
        };
        Self::Failed {
            kind,
            message: err.to_string(),
        }
    }

    fn into_error(kind: FlightErrorKind, message: String) -> WorkspaceError {
        match kind {
            FlightErrorKind::QuotaExceeded => WorkspaceError::quota_exceeded(message),
            FlightErrorKind::InvalidPath => WorkspaceError::invalid_path(message),
            FlightErrorKind::PolicyViolation => WorkspaceError::policy_violation(message),
            FlightErrorKind::DigestMismatch => {
                WorkspaceError::oci_digest_mismatch("expected", message)
            }
            FlightErrorKind::Timeout => WorkspaceError::timeout(message),
            FlightErrorKind::Oci => WorkspaceError::oci(message),
        }
    }
}

struct OciCacheInner {
    config: OciCacheConfig,
    builder: Arc<dyn BlockImageBuilder>,
    http: reqwest::Client,
    pull_semaphore: Arc<Semaphore>,
    in_flight: Mutex<HashMap<String, broadcast::Sender<FlightOutcome>>>,
}

/// Single-flight, digest-keyed OCI rootfs image cache.
#[derive(Clone)]
pub struct OciImageCache {
    inner: Arc<OciCacheInner>,
}

impl Debug for OciImageCache {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("OciImageCache")
            .field("images_dir", &self.inner.config.images_dir)
            .field(
                "max_concurrent_image_pulls",
                &self.inner.config.max_concurrent_image_pulls,
            )
            .finish_non_exhaustive()
    }
}

impl OciImageCache {
    /// Creates a new [`OciImageCache`] using the default platform [`BlockImageBuilder`].
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError`] if `images_dir` cannot be created.
    pub fn new(config: OciCacheConfig) -> Result<Self, WorkspaceError> {
        Self::with_builder(config, default_block_builder())
    }

    /// Creates a new [`OciImageCache`] with an explicit [`BlockImageBuilder`].
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError`] if `images_dir` cannot be created.
    pub fn with_builder(
        config: OciCacheConfig,
        builder: Arc<dyn BlockImageBuilder>,
    ) -> Result<Self, WorkspaceError> {
        fs::create_dir_all(&config.images_dir)?;
        let permits = usize::try_from(config.max_concurrent_image_pulls)
            .unwrap_or(4)
            .max(1);
        let http = reqwest::Client::builder()
            .user_agent("micro-agents/0.1")
            .build()
            .map_err(|err| WorkspaceError::oci(format!("failed building HTTP client: {err}")))?;
        Ok(Self {
            inner: Arc::new(OciCacheInner {
                config,
                builder,
                http,
                pull_semaphore: Arc::new(Semaphore::new(permits)),
                in_flight: Mutex::new(HashMap::new()),
            }),
        })
    }

    /// Returns the expected cached block image path for `image_ref`.
    #[must_use]
    pub fn cached_image_path(&self, image_ref: &OciImageRef) -> PathBuf {
        self.inner
            .config
            .images_dir
            .join(format!("{}.ext4", image_ref.digest_hex()))
    }

    /// Returns the directory storing cached OCI rootfs block images.
    #[must_use]
    pub fn images_dir(&self) -> &Path {
        &self.inner.config.images_dir
    }

    /// Prepares the OCI image referenced by `raw_ref` single-flight by `@sha256` digest.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError`] if parsing, registry fetch, SHA-256 verification, safe tar
    /// extraction, or block image building fails.
    pub async fn prepare(&self, raw_ref: &str) -> Result<PreparedImage, WorkspaceError> {
        let start = Instant::now();
        let image_ref = OciImageRef::parse(raw_ref)?;
        let digest = image_ref.digest();
        let target_path = self.cached_image_path(&image_ref);

        // Fast path: check disk cache and claim or join single-flight atomically under lock.
        let flight = {
            let mut map = self.inner.in_flight.lock();
            if let Some(tx) = map.get(&digest) {
                FlightRole::Follower(tx.subscribe())
            } else if let Ok(meta) = fs::metadata(&target_path)
                && meta.is_file()
            {
                return Ok(PreparedImage {
                    digest,
                    image_path: target_path,
                    size_bytes: meta.len(),
                    image_prep_ms: elapsed_ms(start),
                    cache_hit: true,
                    coalesced: false,
                });
            } else {
                let (tx, _rx) = broadcast::channel(1);
                map.insert(digest.clone(), tx.clone());
                FlightRole::Leader(tx)
            }
        };

        match flight {
            FlightRole::Follower(mut rx) => match rx.recv().await {
                Ok(FlightOutcome::Ready {
                    image_path,
                    size_bytes,
                }) => Ok(PreparedImage {
                    digest,
                    image_path,
                    size_bytes,
                    image_prep_ms: elapsed_ms(start),
                    cache_hit: false,
                    coalesced: true,
                }),
                Ok(FlightOutcome::Failed { kind, message }) => {
                    Err(FlightOutcome::into_error(kind, message))
                }
                Err(_) => Err(WorkspaceError::oci(format!(
                    "in-flight OCI image pull for '{digest}' terminated unexpectedly"
                ))),
            },
            FlightRole::Leader(tx) => {
                // Guard guarantees the single-flight key is always removed even on panic or cancel.
                let _guard = InFlightGuard {
                    inner: Arc::clone(&self.inner),
                    digest: digest.clone(),
                };
                let res = self.pull_and_build(&image_ref, &target_path).await;
                match res {
                    Ok(size_bytes) => {
                        let _ = tx.send(FlightOutcome::Ready {
                            image_path: target_path.clone(),
                            size_bytes,
                        });
                        Ok(PreparedImage {
                            digest,
                            image_path: target_path,
                            size_bytes,
                            image_prep_ms: elapsed_ms(start),
                            cache_hit: false,
                            coalesced: false,
                        })
                    }
                    Err(err) => {
                        let _ = tx.send(FlightOutcome::from_error(&err));
                        Err(err)
                    }
                }
            }
        }
    }

    async fn pull_and_build(
        &self,
        image_ref: &OciImageRef,
        target_path: &Path,
    ) -> Result<u64, WorkspaceError> {
        let _permit = self
            .inner
            .pull_semaphore
            .acquire()
            .await
            .map_err(|_closed| WorkspaceError::oci("OCI pull semaphore closed"))?;

        // Re-check disk cache after acquiring semaphore in case a concurrent process wrote it.
        if let Ok(meta) = fs::metadata(target_path)
            && meta.is_file()
        {
            return Ok(meta.len());
        }

        let fut = self.execute_pull_and_build(image_ref, target_path);
        tokio::time::timeout(self.inner.config.pull_timeout, fut)
            .await
            .map_err(|_elapsed| {
                WorkspaceError::timeout(format!(
                    "OCI image pull for '{}' exceeded pull_timeout ({:?})",
                    image_ref.digest(),
                    self.inner.config.pull_timeout
                ))
            })?
    }

    async fn execute_pull_and_build(
        &self,
        image_ref: &OciImageRef,
        target_path: &Path,
    ) -> Result<u64, WorkspaceError> {
        let scheme = if self.inner.config.allow_insecure_http {
            "http"
        } else {
            "https"
        };
        let manifest = self.fetch_resolved_manifest(scheme, image_ref).await?;
        let mut raw_layers: Vec<(String, Vec<u8>)> = Vec::with_capacity(manifest.layers.len());
        for layer in &manifest.layers {
            let blob = self
                .fetch_verified_blob(scheme, image_ref, &layer.digest)
                .await?;
            raw_layers.push((layer.media_type.clone(), blob));
        }

        let builder = Arc::clone(&self.inner.builder);
        let images_dir = self.inner.config.images_dir.clone();
        let target_owned = target_path.to_path_buf();
        let max_bytes = self.inner.config.max_image_size_bytes;

        let info = tokio::task::spawn_blocking(move || {
            let staging_tmp = TempDir::new_in(&images_dir)?;
            let rootfs_dir = staging_tmp.path().join("rootfs");
            fs::create_dir_all(&rootfs_dir)?;

            let mut unpacked_bytes: u64 = 0;
            for (media_type, bytes) in &raw_layers {
                unpack_oci_layer(
                    &rootfs_dir,
                    media_type,
                    bytes,
                    max_bytes,
                    &mut unpacked_bytes,
                )?;
            }

            builder.build_ro_image(&rootfs_dir, &target_owned, max_bytes)
        })
        .await
        .map_err(|err| WorkspaceError::oci(format!("OCI unpack task panicked: {err}")))??;

        Ok(info.size_bytes)
    }

    async fn fetch_resolved_manifest(
        &self,
        scheme: &str,
        image_ref: &OciImageRef,
    ) -> Result<OciImageManifest, WorkspaceError> {
        let digest = image_ref.digest();
        let bytes = self
            .fetch_manifest_bytes(scheme, image_ref, &digest)
            .await?;

        let parsed: ManifestOrIndex = serde_json::from_slice(&bytes)
            .map_err(|err| WorkspaceError::oci(format!("invalid OCI manifest JSON: {err}")))?;

        if let Some(layers) = parsed.layers {
            return Ok(OciImageManifest { layers });
        }

        if let Some(manifests) = parsed.manifests {
            let chosen = manifests
                .iter()
                .find(|m| {
                    m.platform
                        .as_ref()
                        .is_some_and(|p| p.os == "linux" && p.architecture == "amd64")
                })
                .or_else(|| manifests.first())
                .ok_or_else(|| WorkspaceError::oci("OCI manifest index contains no manifests"))?;

            let child_bytes = self
                .fetch_manifest_bytes(scheme, image_ref, &chosen.digest)
                .await?;
            let child: ManifestOrIndex = serde_json::from_slice(&child_bytes).map_err(|err| {
                WorkspaceError::oci(format!("invalid child OCI manifest JSON: {err}"))
            })?;
            let layers = child
                .layers
                .ok_or_else(|| WorkspaceError::oci("child OCI manifest missing layers"))?;
            return Ok(OciImageManifest { layers });
        }

        Err(WorkspaceError::oci(
            "OCI manifest contains neither layers nor manifests index",
        ))
    }

    async fn fetch_manifest_bytes(
        &self,
        scheme: &str,
        image_ref: &OciImageRef,
        expected_digest: &str,
    ) -> Result<Vec<u8>, WorkspaceError> {
        let url = format!(
            "{scheme}://{}/v2/{}/manifests/{expected_digest}",
            image_ref.registry(),
            image_ref.repository()
        );
        let resp = self
            .inner
            .http
            .get(&url)
            .header(reqwest::header::ACCEPT, OCI_ACCEPT_MANIFEST)
            .send()
            .await
            .map_err(|err| {
                WorkspaceError::oci(format!("manifest request '{url}' failed: {err}"))
            })?;

        if !resp.status().is_success() {
            return Err(WorkspaceError::oci(format!(
                "manifest fetch '{url}' returned HTTP {}",
                resp.status()
            )));
        }

        let bytes = resp.bytes().await.map_err(|err| {
            WorkspaceError::oci(format!("reading manifest '{url}' failed: {err}"))
        })?;

        verify_sha256_digest(expected_digest, &bytes)?;
        Ok(bytes.to_vec())
    }

    async fn fetch_verified_blob(
        &self,
        scheme: &str,
        image_ref: &OciImageRef,
        expected_digest: &str,
    ) -> Result<Vec<u8>, WorkspaceError> {
        let url = format!(
            "{scheme}://{}/v2/{}/blobs/{expected_digest}",
            image_ref.registry(),
            image_ref.repository()
        );
        let resp =
            self.inner.http.get(&url).send().await.map_err(|err| {
                WorkspaceError::oci(format!("blob request '{url}' failed: {err}"))
            })?;

        if !resp.status().is_success() {
            return Err(WorkspaceError::oci(format!(
                "blob fetch '{url}' returned HTTP {}",
                resp.status()
            )));
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|err| WorkspaceError::oci(format!("reading blob '{url}' failed: {err}")))?;

        verify_sha256_digest(expected_digest, &bytes)?;
        Ok(bytes.to_vec())
    }
}

enum FlightRole {
    Leader(broadcast::Sender<FlightOutcome>),
    Follower(broadcast::Receiver<FlightOutcome>),
}

struct InFlightGuard {
    inner: Arc<OciCacheInner>,
    digest: String,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.inner.in_flight.lock().remove(&self.digest);
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManifestOrIndex {
    layers: Option<Vec<OciDescriptor>>,
    manifests: Option<Vec<OciIndexDescriptor>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciDescriptor {
    #[serde(default)]
    media_type: String,
    digest: String,
}

#[derive(Debug, Deserialize)]
struct OciIndexDescriptor {
    digest: String,
    platform: Option<OciPlatform>,
}

#[derive(Debug, Deserialize)]
struct OciPlatform {
    os: String,
    architecture: String,
}

struct OciImageManifest {
    layers: Vec<OciDescriptor>,
}

fn verify_sha256_digest(expected: &str, bytes: &[u8]) -> Result<(), WorkspaceError> {
    let Some(expected_hex) = expected.strip_prefix("sha256:") else {
        return Err(WorkspaceError::oci(format!(
            "unsupported digest algorithm in '{expected}'"
        )));
    };
    let actual_hex = hex::encode(Sha256::digest(bytes));
    if actual_hex != expected_hex {
        return Err(WorkspaceError::oci_digest_mismatch(
            expected,
            format!("sha256:{actual_hex}"),
        ));
    }
    Ok(())
}

fn unpack_oci_layer(
    rootfs_dir: &Path,
    media_type: &str,
    blob: &[u8],
    max_bytes: u64,
    unpacked_bytes: &mut u64,
) -> Result<(), WorkspaceError> {
    let is_gzip = media_type.contains("gzip") || blob.starts_with(&[0x1f, 0x8b]);
    if is_gzip {
        let decoder = GzDecoder::new(Cursor::new(blob));
        unpack_tar_reader(rootfs_dir, decoder, max_bytes, unpacked_bytes)
    } else {
        unpack_tar_reader(rootfs_dir, Cursor::new(blob), max_bytes, unpacked_bytes)
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "sequential OCI tar layer unpacker handling device rejection, whiteouts, symlinks, hardlinks, and quota caps"
)]
fn unpack_tar_reader<R: Read>(
    rootfs_dir: &Path,
    reader: R,
    max_bytes: u64,
    unpacked_bytes: &mut u64,
) -> Result<(), WorkspaceError> {
    let mut archive = tar::Archive::new(reader);
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let raw_path = entry.path()?.into_owned();
        let entry_type = entry.header().entry_type();

        // Reject device nodes and FIFOs immediately.
        if matches!(
            entry_type,
            tar::EntryType::Block | tar::EntryType::Char | tar::EntryType::Fifo
        ) {
            return Err(WorkspaceError::policy_violation(format!(
                "disallowed device/FIFO entry '{}' in OCI layer",
                raw_path.display()
            )));
        }

        let Some(rel_path) = sanitize_tar_entry_path(&raw_path)? else {
            // Root "." directory entry.
            continue;
        };

        // Handle OCI layer whiteouts (.wh..wh..opq and .wh.<name>).
        if let Some(file_name) = rel_path.file_name().and_then(|n| n.to_str()) {
            if file_name == OCI_OPAQUE_WHITEOUT {
                let target_dir = rel_path
                    .parent()
                    .map_or_else(|| rootfs_dir.to_path_buf(), |p| rootfs_dir.join(p));
                if target_dir.is_dir() {
                    clear_dir_contents(&target_dir)?;
                }
                continue;
            }
            if let Some(deleted_name) = file_name.strip_prefix(OCI_WHITEOUT_PREFIX) {
                let target = rel_path.parent().map_or_else(
                    || rootfs_dir.join(deleted_name),
                    |p| rootfs_dir.join(p).join(deleted_name),
                );
                remove_if_exists(&target)?;
                continue;
            }
        }

        let dest = rootfs_dir.join(&rel_path);
        match entry_type {
            tar::EntryType::Directory => {
                fs::create_dir_all(&dest)?;
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                let declared_size = entry.header().size()?;
                *unpacked_bytes = unpacked_bytes.saturating_add(declared_size);
                if *unpacked_bytes > max_bytes {
                    return Err(WorkspaceError::quota_exceeded(format!(
                        "unpacked OCI rootfs exceeded max_image_size_bytes ({max_bytes})"
                    )));
                }
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                remove_if_exists(&dest)?;
                let mut out = File::create(&dest)?;
                let mut copied: u64 = 0;
                let mut buf = vec![0_u8; 32 * 1024];
                loop {
                    let n = entry.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    copied = copied.saturating_add(n as u64);
                    if copied > declared_size
                        && unpacked_bytes.saturating_add(copied - declared_size) > max_bytes
                    {
                        return Err(WorkspaceError::quota_exceeded(format!(
                            "unpacked OCI layer entry exceeded max_image_size_bytes ({max_bytes})"
                        )));
                    }
                    io::Write::write_all(&mut out, &buf[..n])?;
                }
            }
            tar::EntryType::Symlink => {
                let target = entry.link_name()?.ok_or_else(|| {
                    WorkspaceError::policy_violation("OCI symlink entry missing target")
                })?;
                validate_layer_link_within_rootfs(&rel_path, &target)?;
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                remove_if_exists(&dest)?;
                #[cfg(unix)]
                std::os::unix::fs::symlink(&target, &dest)?;
                #[cfg(windows)]
                {
                    if std::os::windows::fs::symlink_file(&target, &dest).is_err() {
                        fs::write(&dest, target.to_string_lossy().as_bytes())?;
                    }
                }
            }
            tar::EntryType::Link => {
                let target = entry.link_name()?.ok_or_else(|| {
                    WorkspaceError::policy_violation("OCI hardlink entry missing target")
                })?;
                let Some(safe_target) = sanitize_tar_entry_path(&target)? else {
                    return Err(WorkspaceError::policy_violation(
                        "OCI hardlink target resolves to root directory",
                    ));
                };
                let src = rootfs_dir.join(&safe_target);
                if !src.is_file() {
                    return Err(WorkspaceError::policy_violation(format!(
                        "OCI hardlink '{}' references missing regular file '{}'",
                        rel_path.display(),
                        safe_target.display()
                    )));
                }
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                remove_if_exists(&dest)?;
                fs::copy(&src, &dest)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn sanitize_tar_entry_path(raw: &Path) -> Result<Option<PathBuf>, WorkspaceError> {
    let raw_str = raw.to_string_lossy();
    if raw_str.contains('\0') {
        return Err(WorkspaceError::invalid_path(
            "NUL byte in OCI layer entry path",
        ));
    }
    if raw_str.contains('\\') {
        return Err(WorkspaceError::invalid_path(format!(
            "backslash in OCI layer entry path '{raw_str}'"
        )));
    }
    if raw.is_absolute() || raw_str.starts_with('/') {
        return Err(WorkspaceError::invalid_path(format!(
            "absolute path '{raw_str}' not permitted in OCI layer"
        )));
    }

    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(s) => clean.push(s),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(WorkspaceError::invalid_path(format!(
                    "path traversal '..' in OCI layer entry '{raw_str}'"
                )));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(WorkspaceError::invalid_path(format!(
                    "absolute prefix in OCI layer entry '{raw_str}'"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(clean))
    }
}

fn validate_layer_link_within_rootfs(link_rel: &Path, target: &Path) -> Result<(), WorkspaceError> {
    let target_str = target.to_string_lossy();
    if target_str.contains('\0') || target_str.contains('\\') {
        return Err(WorkspaceError::policy_violation(format!(
            "unsafe symlink target '{target_str}'"
        )));
    }
    if target.is_absolute() || target_str.starts_with('/') {
        return Err(WorkspaceError::policy_violation(format!(
            "absolute symlink '{}' -> '{target_str}' not permitted in OCI layer",
            link_rel.display()
        )));
    }
    let mut depth: isize = link_rel
        .parent()
        .map_or(0, |p| p.components().count().cast_signed());
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(WorkspaceError::policy_violation(format!(
                        "symlink '{}' -> '{target_str}' escapes rootfs",
                        link_rel.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(WorkspaceError::policy_violation(format!(
                    "unsafe symlink prefix in '{target_str}'"
                )));
            }
        }
    }
    Ok(())
}

fn clear_dir_contents(dir: &Path) -> Result<(), WorkspaceError> {
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        remove_if_exists(&entry.path())?;
    }
    Ok(())
}

fn remove_if_exists(path: &Path) -> Result<(), WorkspaceError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.is_dir() {
                fs::remove_dir_all(path)?;
            } else {
                fs::remove_file(path)?;
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(WorkspaceError::from(err)),
    }
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}
