//! Pre-reservation single-flight OCI image cache converting verified layers into RO block images.

use std::collections::HashMap;
use std::fmt::{self, Debug, Formatter};
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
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
use tokio::io::AsyncWriteExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast};

use crate::block_builder::{BlockImageBuilder, default_block_builder};
use crate::error::WorkspaceError;

/// Default maximum unpacked OCI rootfs size (`4 GiB`).
pub const DEFAULT_MAX_OCI_IMAGE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Default OCI pull timeout (`120s`).
pub const DEFAULT_OCI_PULL_TIMEOUT: Duration = Duration::from_secs(120);
/// Default number of distinct images pulled at once.
///
/// Registry bandwidth and unpack disk I/O, not CPU, bound a pull; four keeps a cold start of a
/// multi-agent flow parallel without saturating a typical uplink.
pub const DEFAULT_MAX_CONCURRENT_IMAGE_PULLS: u32 = 4;

/// Upper bound on a manifest or index document; real manifests are a few KiB, so anything
/// larger is a misbehaving registry and is refused before it is buffered.
const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

/// Read buffer used while copying layer entries into the staging rootfs.
const LAYER_COPY_BUF_BYTES: usize = 32 * 1024;

/// `User-Agent` sent to OCI registries, tracking the workspace release version.
const REGISTRY_USER_AGENT: &str = concat!("micro-agents/", env!("CARGO_PKG_VERSION"));

/// OCI `platform.architecture` matching the host the image boots on.
#[cfg(target_arch = "x86_64")]
const OCI_ARCH: &str = "amd64";
/// OCI `platform.architecture` matching the host the image boots on.
#[cfg(target_arch = "aarch64")]
const OCI_ARCH: &str = "arm64";
/// OCI `platform.architecture` matching the host the image boots on.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const OCI_ARCH: &str = std::env::consts::ARCH;

/// OCI `platform.os` of every bootable guest image.
const OCI_OS: &str = "linux";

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
            max_concurrent_image_pulls: DEFAULT_MAX_CONCURRENT_IMAGE_PULLS,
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

#[derive(Clone)]
enum FlightErrorKind {
    QuotaExceeded,
    InvalidPath,
    PolicyViolation,
    DigestMismatch { expected: String, actual: String },
    Timeout,
    Oci,
}

impl FlightErrorKind {
    fn into_error(self, message: String) -> WorkspaceError {
        match self {
            Self::QuotaExceeded => WorkspaceError::quota_exceeded(message),
            Self::InvalidPath => WorkspaceError::invalid_path(message),
            Self::PolicyViolation => WorkspaceError::policy_violation(message),
            Self::DigestMismatch { expected, actual } => {
                WorkspaceError::oci_digest_mismatch(expected, actual)
            }
            Self::Timeout => WorkspaceError::timeout(message),
            Self::Oci => WorkspaceError::oci(message),
        }
    }
}

impl FlightOutcome {
    fn from_error(err: &WorkspaceError) -> Self {
        let kind = if err.is_quota_exceeded() {
            FlightErrorKind::QuotaExceeded
        } else if err.is_invalid_path() {
            FlightErrorKind::InvalidPath
        } else if err.is_policy_violation() {
            FlightErrorKind::PolicyViolation
        } else if let Some((expected, actual)) = err.digest_mismatch_parts() {
            FlightErrorKind::DigestMismatch {
                expected: expected.to_owned(),
                actual: actual.to_owned(),
            }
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
            .unwrap_or(usize::MAX)
            .clamp(1, Semaphore::MAX_PERMITS);
        let http = reqwest::Client::builder()
            .user_agent(REGISTRY_USER_AGENT)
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
                Ok(FlightOutcome::Failed { kind, message }) => Err(kind.into_error(message)),
                Err(_) => match fs::metadata(&target_path) {
                    // The leader can finish between our subscribe and its send; the image on
                    // disk is then the authoritative outcome.
                    Ok(meta) if meta.is_file() => Ok(PreparedImage {
                        digest,
                        image_path: target_path,
                        size_bytes: meta.len(),
                        image_prep_ms: elapsed_ms(start),
                        cache_hit: true,
                        coalesced: true,
                    }),
                    _ => Err(WorkspaceError::oci(format!(
                        "in-flight OCI image pull for '{digest}' terminated unexpectedly"
                    ))),
                },
            },
            FlightRole::Leader(tx) => {
                // Guard guarantees the single-flight key is always removed even on panic or cancel.
                let guard = InFlightGuard {
                    inner: Arc::clone(&self.inner),
                    digest: digest.clone(),
                    tx: tx.clone(),
                };
                let res = self.pull_and_build(&image_ref, &target_path).await;
                // Unregister before publishing so a caller arriving after the send finds the
                // image on disk instead of joining a channel that never sends again.
                drop(guard);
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
        let permit = Arc::clone(&self.inner.pull_semaphore)
            .acquire_owned()
            .await
            .map_err(|_closed| WorkspaceError::oci("OCI pull semaphore closed"))?;

        // Re-check disk cache after acquiring semaphore in case a concurrent process wrote it.
        if let Ok(meta) = fs::metadata(target_path)
            && meta.is_file()
        {
            return Ok(meta.len());
        }

        let fut = self.execute_pull_and_build(image_ref, target_path, permit);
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
        permit: OwnedSemaphorePermit,
    ) -> Result<u64, WorkspaceError> {
        let scheme = if self.inner.config.allow_insecure_http {
            "http"
        } else {
            "https"
        };
        let max_bytes = self.inner.config.max_image_size_bytes;
        let manifest = self.fetch_resolved_manifest(scheme, image_ref).await?;
        let staging_tmp = TempDir::new_in(&self.inner.config.images_dir)?;
        let mut download_budget = max_bytes;
        let mut layer_files: Vec<(String, PathBuf)> = Vec::with_capacity(manifest.layers.len());
        for (index, layer) in manifest.layers.iter().enumerate() {
            let layer_path = staging_tmp.path().join(format!("layer-{index}.blob"));
            self.fetch_verified_blob(
                scheme,
                image_ref,
                &layer.digest,
                &layer_path,
                &mut download_budget,
            )
            .await?;
            layer_files.push((layer.media_type.clone(), layer_path));
        }

        let builder = Arc::clone(&self.inner.builder);
        let target_owned = target_path.to_path_buf();

        // The permit and staging directory move into the blocking task so a pull timeout cannot
        // release the concurrency slot or delete the staging tree while unpacking still runs.
        let info = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let rootfs_dir = staging_tmp.path().join("rootfs");
            fs::create_dir_all(&rootfs_dir)?;

            let mut unpacked_bytes: u64 = 0;
            for (media_type, layer_path) in &layer_files {
                let reader = BufReader::new(File::open(layer_path)?);
                unpack_oci_layer(
                    &rootfs_dir,
                    media_type,
                    reader,
                    max_bytes,
                    &mut unpacked_bytes,
                )?;
                fs::remove_file(layer_path)?;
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
            let chosen = select_platform_manifest(&manifests)?;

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

        let mut resp = resp;
        let mut bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|err| WorkspaceError::oci(format!("reading manifest '{url}' failed: {err}")))?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_MANIFEST_BYTES {
                return Err(WorkspaceError::quota_exceeded(format!(
                    "manifest '{url}' exceeds {MAX_MANIFEST_BYTES} bytes"
                )));
            }
            bytes.extend_from_slice(&chunk);
        }

        verify_sha256_digest(expected_digest, &bytes)?;
        Ok(bytes)
    }

    /// Streams one layer blob to `dest`, hashing it on the way and charging `budget`.
    async fn fetch_verified_blob(
        &self,
        scheme: &str,
        image_ref: &OciImageRef,
        expected_digest: &str,
        dest: &Path,
        budget: &mut u64,
    ) -> Result<(), WorkspaceError> {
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

        let Some(expected_hex) = expected_digest.strip_prefix("sha256:") else {
            return Err(WorkspaceError::oci(format!(
                "unsupported digest algorithm in '{expected_digest}'"
            )));
        };
        let mut resp = resp;
        let mut out = tokio::fs::File::create(dest).await?;
        let mut hasher = Sha256::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|err| WorkspaceError::oci(format!("reading blob '{url}' failed: {err}")))?
        {
            let len = chunk.len() as u64;
            if len > *budget {
                return Err(WorkspaceError::quota_exceeded(format!(
                    "OCI layer downloads exceeded max_image_size_bytes ({})",
                    self.inner.config.max_image_size_bytes
                )));
            }
            *budget -= len;
            hasher.update(&chunk);
            out.write_all(&chunk).await?;
        }
        out.flush().await?;

        let actual_hex = hex::encode(hasher.finalize());
        if actual_hex != expected_hex {
            return Err(WorkspaceError::oci_digest_mismatch(
                expected_digest,
                format!("sha256:{actual_hex}"),
            ));
        }
        Ok(())
    }
}

enum FlightRole {
    Leader(broadcast::Sender<FlightOutcome>),
    Follower(broadcast::Receiver<FlightOutcome>),
}

struct InFlightGuard {
    inner: Arc<OciCacheInner>,
    digest: String,
    tx: broadcast::Sender<FlightOutcome>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut map = self.inner.in_flight.lock();
        if map
            .get(&self.digest)
            .is_some_and(|current| current.same_channel(&self.tx))
        {
            map.remove(&self.digest);
        }
    }
}

fn select_platform_manifest(
    manifests: &[OciIndexDescriptor],
) -> Result<&OciIndexDescriptor, WorkspaceError> {
    manifests
        .iter()
        .find(|m| {
            m.platform
                .as_ref()
                .is_some_and(|p| p.os == OCI_OS && p.architecture == OCI_ARCH)
        })
        .ok_or_else(|| {
            let available: Vec<String> = manifests
                .iter()
                .filter_map(|m| m.platform.as_ref())
                .map(|p| format!("{}/{}", p.os, p.architecture))
                .collect();
            WorkspaceError::oci(format!(
                "OCI image index has no {OCI_OS}/{OCI_ARCH} manifest (available: [{}])",
                available.join(", ")
            ))
        })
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

fn unpack_oci_layer<R: Read + Seek>(
    rootfs_dir: &Path,
    media_type: &str,
    mut reader: R,
    max_bytes: u64,
    unpacked_bytes: &mut u64,
) -> Result<(), WorkspaceError> {
    let mut magic = [0_u8; 2];
    let sniffed = read_up_to(&mut reader, &mut magic)?;
    reader.seek(SeekFrom::Start(0))?;
    let is_gzip = media_type.contains("gzip") || magic[..sniffed] == [0x1f, 0x8b];
    if is_gzip {
        unpack_tar_reader(
            rootfs_dir,
            GzDecoder::new(reader),
            max_bytes,
            unpacked_bytes,
        )
    } else {
        unpack_tar_reader(rootfs_dir, reader, max_bytes, unpacked_bytes)
    }
}

fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}

/// Unpacks one layer into `rootfs_dir` without ever following a symlink the layer created.
///
/// Every write, whiteout and hardlink source is resolved component by component below
/// `rootfs_dir`; an existing symlink on that path rejects the entry, so link targets (absolute or
/// relative) are stored verbatim and only ever resolved inside the guest.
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
                let parent_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
                ensure_no_symlink_below(rootfs_dir, parent_rel, true)?;
                let target_dir = rootfs_dir.join(parent_rel);
                if target_dir.is_dir() {
                    clear_dir_contents(&target_dir)?;
                }
                continue;
            }
            if let Some(deleted_name) = file_name.strip_prefix(OCI_WHITEOUT_PREFIX) {
                if deleted_name.is_empty() || deleted_name == "." || deleted_name == ".." {
                    return Err(WorkspaceError::policy_violation(format!(
                        "invalid OCI whiteout entry '{}'",
                        rel_path.display()
                    )));
                }
                let target_rel = rel_path.with_file_name(deleted_name);
                ensure_no_symlink_below(rootfs_dir, &target_rel, false)?;
                remove_if_exists(&rootfs_dir.join(target_rel))?;
                continue;
            }
        }

        ensure_no_symlink_below(rootfs_dir, &rel_path, false)?;
        let dest = rootfs_dir.join(&rel_path);
        match entry_type {
            tar::EntryType::Directory => {
                if fs::symlink_metadata(&dest).is_ok_and(|meta| !meta.is_dir()) {
                    remove_if_exists(&dest)?;
                }
                fs::create_dir_all(&dest)?;
                apply_entry_mode(&dest, entry.header().mode()?, true)?;
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                let declared_size = entry.header().size()?;
                charge_unpacked(unpacked_bytes, declared_size, max_bytes)?;
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                remove_if_exists(&dest)?;
                let mut out = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&dest)?;
                let mut copied: u64 = 0;
                let mut buf = vec![0_u8; LAYER_COPY_BUF_BYTES];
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
                drop(out);
                apply_entry_mode(&dest, entry.header().mode()?, false)?;
            }
            tar::EntryType::Symlink => {
                let target = entry.link_name()?.ok_or_else(|| {
                    WorkspaceError::policy_violation("OCI symlink entry missing target")
                })?;
                validate_symlink_target(&rel_path, &target)?;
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
                ensure_no_symlink_below(rootfs_dir, &safe_target, true)?;
                let src = rootfs_dir.join(&safe_target);
                let src_meta = fs::symlink_metadata(&src)
                    .ok()
                    .filter(fs::Metadata::is_file);
                let Some(src_meta) = src_meta else {
                    return Err(WorkspaceError::policy_violation(format!(
                        "OCI hardlink '{}' references missing regular file '{}'",
                        rel_path.display(),
                        safe_target.display()
                    )));
                };
                charge_unpacked(unpacked_bytes, src_meta.len(), max_bytes)?;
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

fn charge_unpacked(
    unpacked_bytes: &mut u64,
    size: u64,
    max_bytes: u64,
) -> Result<(), WorkspaceError> {
    *unpacked_bytes = unpacked_bytes.saturating_add(size);
    if *unpacked_bytes > max_bytes {
        return Err(WorkspaceError::quota_exceeded(format!(
            "unpacked OCI rootfs exceeded max_image_size_bytes ({max_bytes})"
        )));
    }
    Ok(())
}

/// Rejects `rel` when an existing component below `root` is a symlink.
///
/// Ancestors are always checked; the final component only when `include_leaf` is set (it is
/// replaced, not followed, when an entry is written).
fn ensure_no_symlink_below(
    root: &Path,
    rel: &Path,
    include_leaf: bool,
) -> Result<(), WorkspaceError> {
    let components: Vec<Component<'_>> = rel.components().collect();
    let checked = if include_leaf {
        components.len()
    } else {
        components.len().saturating_sub(1)
    };
    let mut current = root.to_path_buf();
    for component in &components[..checked] {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(WorkspaceError::policy_violation(format!(
                    "OCI layer entry '{}' traverses symlink '{}'",
                    rel.display(),
                    current.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

/// Applies a layer entry's permission bits, dropping setuid, setgid and sticky bits.
///
/// The owner keeps read access (and traverse/write on directories) so the unpacker and the
/// block image builder, both running as the daemon user, can still read the staged tree.
#[cfg(unix)]
fn apply_entry_mode(path: &Path, mode: u32, is_dir: bool) -> Result<(), WorkspaceError> {
    use std::os::unix::fs::PermissionsExt;
    let owner_floor = if is_dir { 0o700 } else { 0o400 };
    let mode = (mode & 0o777) | owner_floor;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "shares the unix signature, where setting permissions can fail"
)]
fn apply_entry_mode(_path: &Path, _mode: u32, _is_dir: bool) -> Result<(), WorkspaceError> {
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

fn validate_symlink_target(link_rel: &Path, target: &Path) -> Result<(), WorkspaceError> {
    let target_str = target.to_string_lossy();
    if target_str.is_empty() || target_str.contains('\0') || target_str.contains('\\') {
        return Err(WorkspaceError::policy_violation(format!(
            "unsafe symlink target '{target_str}' for '{}'",
            link_rel.display()
        )));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(
        not(unix),
        expect(
            dead_code,
            reason = "directory and symlink fixtures are only exercised by unix-only tests"
        )
    )]
    enum TarItem<'a> {
        Dir(&'a str),
        File(&'a str, &'a [u8], u32),
        Symlink(&'a str, &'a str),
        Hardlink(&'a str, &'a str),
    }

    fn build_tar(items: &[TarItem<'_>]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for item in items {
            let mut header = tar::Header::new_gnu();
            header.set_mtime(0);
            match item {
                TarItem::Dir(path) => {
                    header.set_entry_type(tar::EntryType::Directory);
                    header.set_mode(0o755);
                    header.set_size(0);
                    builder.append_data(&mut header, path, io::empty()).unwrap();
                }
                TarItem::File(path, data, mode) => {
                    header.set_entry_type(tar::EntryType::Regular);
                    header.set_mode(*mode);
                    header.set_size(data.len() as u64);
                    builder.append_data(&mut header, path, *data).unwrap();
                }
                TarItem::Symlink(path, target) => {
                    header.set_entry_type(tar::EntryType::Symlink);
                    header.set_mode(0o777);
                    header.set_size(0);
                    builder.append_link(&mut header, path, target).unwrap();
                }
                TarItem::Hardlink(path, target) => {
                    header.set_entry_type(tar::EntryType::Link);
                    header.set_mode(0o644);
                    header.set_size(0);
                    builder.append_link(&mut header, path, target).unwrap();
                }
            }
        }
        builder.into_inner().unwrap()
    }

    fn unpack(rootfs: &Path, items: &[TarItem<'_>], max_bytes: u64) -> Result<u64, WorkspaceError> {
        let blob = build_tar(items);
        let mut unpacked = 0;
        unpack_oci_layer(
            rootfs,
            "application/vnd.oci.image.layer.v1.tar",
            io::Cursor::new(blob),
            max_bytes,
            &mut unpacked,
        )?;
        Ok(unpacked)
    }

    #[cfg(unix)]
    #[test]
    fn chained_symlinks_cannot_redirect_writes_outside_rootfs() {
        let tmp = TempDir::new().unwrap();
        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();

        let result = unpack(
            &rootfs,
            &[
                TarItem::Dir("a/b/c/d/e/f/g/h"),
                TarItem::Symlink("a/b/c/d/e/f/g/h/l", "../../../../../../../.."),
                TarItem::Symlink("x", "a/b/c/d/e/f/g/h/l/.."),
                TarItem::File("x/escape.txt", b"pwned", 0o644),
            ],
            1024 * 1024,
        );

        assert!(result.unwrap_err().is_policy_violation());
        assert!(!tmp.path().join("escape.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn whiteouts_and_hardlinks_never_traverse_symlinks() {
        let tmp = TempDir::new().unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("victim"), b"keep").unwrap();
        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        let outside_str = outside.to_str().unwrap();

        let opaque = unpack(
            &rootfs,
            &[
                TarItem::Symlink("esc", outside_str),
                TarItem::File("esc/.wh..wh..opq", b"", 0o644),
            ],
            1024,
        );
        assert!(opaque.unwrap_err().is_policy_violation());

        let whiteout = unpack(
            &rootfs,
            &[TarItem::File("esc/.wh.victim", b"", 0o644)],
            1024,
        );
        assert!(whiteout.unwrap_err().is_policy_violation());

        let hardlink = unpack(&rootfs, &[TarItem::Hardlink("copy", "esc/victim")], 1024);
        assert!(hardlink.unwrap_err().is_policy_violation());

        assert_eq!(fs::read(outside.join("victim")).unwrap(), b"keep");
        assert!(!rootfs.join("copy").exists());
    }

    #[test]
    fn whiteout_names_dot_and_dotdot_are_rejected() {
        let tmp = TempDir::new().unwrap();
        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(rootfs.join("keep")).unwrap();

        for name in ["keep/.wh..", "keep/.wh..."] {
            let err = unpack(&rootfs, &[TarItem::File(name, b"", 0o644)], 1024).unwrap_err();
            assert!(err.is_policy_violation(), "{name}: {err}");
        }
        assert!(rootfs.join("keep").is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn absolute_symlinks_are_preserved_as_links() {
        let tmp = TempDir::new().unwrap();
        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();

        unpack(
            &rootfs,
            &[
                TarItem::Dir("etc/alternatives"),
                TarItem::Symlink("etc/alternatives/awk", "/usr/bin/mawk"),
            ],
            1024,
        )
        .unwrap();

        assert_eq!(
            fs::read_link(rootfs.join("etc/alternatives/awk")).unwrap(),
            PathBuf::from("/usr/bin/mawk")
        );
    }

    #[test]
    fn hardlink_copies_count_toward_the_unpacked_quota() {
        let tmp = TempDir::new().unwrap();
        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        let data = [7_u8; 600];

        let err = unpack(
            &rootfs,
            &[
                TarItem::File("big", &data, 0o644),
                TarItem::Hardlink("big2", "big"),
            ],
            1000,
        )
        .unwrap_err();

        assert!(err.is_quota_exceeded(), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn regular_file_modes_are_applied_without_setuid_bits() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();

        unpack(
            &rootfs,
            &[
                TarItem::File("bin/tool", b"#!/bin/sh\n", 0o4755),
                TarItem::File("etc/conf", b"x", 0o640),
            ],
            1024,
        )
        .unwrap();

        let tool = fs::metadata(rootfs.join("bin/tool"))
            .unwrap()
            .permissions()
            .mode();
        let conf = fs::metadata(rootfs.join("etc/conf"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(tool & 0o7777, 0o755);
        assert_eq!(conf & 0o7777, 0o640);
    }

    #[test]
    fn index_selects_the_host_architecture_and_rejects_foreign_only_indexes() {
        let host = OciIndexDescriptor {
            digest: "sha256:host".to_owned(),
            platform: Some(OciPlatform {
                os: "linux".to_owned(),
                architecture: OCI_ARCH.to_owned(),
            }),
        };
        let foreign = OciIndexDescriptor {
            digest: "sha256:foreign".to_owned(),
            platform: Some(OciPlatform {
                os: "linux".to_owned(),
                architecture: "s390x".to_owned(),
            }),
        };

        let index = [foreign, host];
        let chosen = select_platform_manifest(&index).unwrap();
        assert_eq!(chosen.digest, "sha256:host");

        let only_foreign = [OciIndexDescriptor {
            digest: "sha256:foreign".to_owned(),
            platform: Some(OciPlatform {
                os: "linux".to_owned(),
                architecture: "s390x".to_owned(),
            }),
        }];
        assert!(
            select_platform_manifest(&only_foreign)
                .unwrap_err()
                .is_oci()
        );
    }

    #[test]
    fn follower_digest_mismatch_keeps_expected_and_actual_digests() {
        let err = WorkspaceError::oci_digest_mismatch("sha256:aaa", "sha256:bbb");
        let FlightOutcome::Failed { kind, message } = FlightOutcome::from_error(&err) else {
            panic!("expected failed outcome");
        };
        let rebuilt = kind.into_error(message);
        let text = rebuilt.to_string();
        assert!(rebuilt.is_oci_digest_mismatch());
        assert!(
            text.contains("sha256:aaa") && text.contains("sha256:bbb"),
            "{text}"
        );
        assert!(!text.contains("expected expected"), "{text}");
    }
}
