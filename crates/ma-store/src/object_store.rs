//! Atomic local filesystem (`file://`) implementation of [`ma_core::traits::ObjectStore`].

use std::error::Error;
use std::fmt::Display;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use bytes::Bytes;
use ma_core::ids::ObjectKey;
use ma_core::traits::{ObjectMeta, ObjectStore, ObjectStoreError};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use ulid::Ulid;
use walkdir::WalkDir;

/// Local filesystem [`ObjectStore`] storing immutable blobs atomically under a root directory.
#[derive(Debug, Clone)]
pub struct LocalFsObjectStore {
    root: PathBuf,
}

impl LocalFsObjectStore {
    /// Creates or opens a local filesystem object store rooted at `root`.
    ///
    /// # Errors
    ///
    /// Returns [`ObjectStoreError`] if `root` cannot be created.
    pub fn new(root: impl AsRef<Path>) -> Result<Self, ObjectStoreError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root).map_err(|err| {
            backend_err(
                format_args!("failed creating object store root '{}'", root.display()),
                err,
            )
        })?;
        Ok(Self { root })
    }

    /// Returns the filesystem root directory backing this object store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn resolve_path(&self, key: &ObjectKey) -> PathBuf {
        let mut path = self.root.clone();
        for segment in key.as_str().split('/') {
            path.push(segment);
        }
        path
    }
}

#[async_trait]
impl ObjectStore for LocalFsObjectStore {
    async fn put(&self, key: &ObjectKey, data: Bytes) -> Result<ObjectMeta, ObjectStoreError> {
        let dest = self.resolve_path(key);
        let key_clone = key.clone();
        tokio::task::spawn_blocking(move || atomic_write_bytes(&dest, &key_clone, &data))
            .await
            .map_err(|err| backend_err("object write task failed", err))?
    }

    async fn put_stream(
        &self,
        key: &ObjectKey,
        reader: &mut (dyn AsyncRead + Unpin + Send),
        max_bytes: u64,
    ) -> Result<ObjectMeta, ObjectStoreError> {
        let dest = self.resolve_path(key);
        let parent = dest.parent().ok_or_else(|| {
            ObjectStoreError::invalid_input(format!("object key '{key}' has no parent dir"))
        })?;
        tokio::fs::create_dir_all(parent).await.map_err(|err| {
            backend_err(
                format_args!("failed creating parent directory '{}'", parent.display()),
                err,
            )
        })?;

        let tmp_path = parent.join(format!(".tmp.{}", Ulid::new()));
        let file = tokio::fs::File::create(&tmp_path).await.map_err(|err| {
            backend_err(
                format_args!("failed creating temp file '{}'", tmp_path.display()),
                err,
            )
        })?;

        let outcome = copy_hashed(reader, file, key, max_bytes).await;
        let (hasher, total_bytes) = match outcome {
            Ok(done) => done,
            Err(err) => {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return Err(err);
            }
        };

        if let Err(err) = tokio::fs::rename(&tmp_path, &dest).await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(backend_err(
                format_args!("atomic rename failed for '{}'", dest.display()),
                err,
            ));
        }

        Ok(ObjectMeta {
            key: key.clone(),
            size_bytes: total_bytes,
            sha256: hex::encode(hasher.finalize()),
        })
    }

    async fn get(&self, key: &ObjectKey) -> Result<Bytes, ObjectStoreError> {
        let path = self.resolve_path(key);
        let key_str = key.as_str().to_owned();
        tokio::task::spawn_blocking(move || match fs::read(&path) {
            Ok(bytes) => Ok(Bytes::from(bytes)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(
                ObjectStoreError::not_found(format!("object '{key_str}' does not exist")),
            ),
            Err(err) => Err(backend_err(
                format_args!("failed reading object '{key_str}'"),
                err,
            )),
        })
        .await
        .map_err(|err| backend_err("object read task failed", err))?
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectStoreError> {
        let path = self.resolve_path(key);
        let key_clone = key.clone();
        tokio::task::spawn_blocking(move || match fs::read(&path) {
            Ok(bytes) => {
                let sha256 = hex::encode(Sha256::digest(&bytes));
                Ok(Some(ObjectMeta {
                    key: key_clone,
                    size_bytes: bytes.len() as u64,
                    sha256,
                }))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(backend_err(
                format_args!("failed inspecting object '{key_clone}'"),
                err,
            )),
        })
        .await
        .map_err(|err| backend_err("object head task failed", err))?
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectKey>, ObjectStoreError> {
        let root = self.root.clone();
        let prefix_owned = prefix.to_owned();
        tokio::task::spawn_blocking(move || {
            let mut keys = Vec::new();
            for entry_res in WalkDir::new(&root) {
                let entry = entry_res.map_err(|err| backend_err("directory walk failed", err))?;
                if !entry.file_type().is_file() {
                    continue;
                }
                if entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with(".tmp."))
                {
                    continue;
                }
                let Ok(rel) = entry.path().strip_prefix(&root) else {
                    continue;
                };
                let normalized = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                if normalized.starts_with(&prefix_owned)
                    && let Ok(key) = ObjectKey::parse(&normalized)
                {
                    keys.push(key);
                }
            }
            keys.sort();
            Ok(keys)
        })
        .await
        .map_err(|err| backend_err("object list task failed", err))?
    }

    async fn delete(&self, key: &ObjectKey) -> Result<(), ObjectStoreError> {
        let path = self.resolve_path(key);
        let key_str = key.as_str().to_owned();
        tokio::task::spawn_blocking(move || match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(backend_err(
                format_args!("failed deleting object '{key_str}'"),
                err,
            )),
        })
        .await
        .map_err(|err| backend_err("object delete task failed", err))?
    }
}

/// Builds a backend error that names the failed operation and keeps `source` as its cause.
///
/// The cause text is repeated in the message because the canonical error's `Display` shows only
/// the message, and callers commonly log that alone.
fn backend_err(
    context: impl Display,
    source: impl Error + Send + Sync + 'static,
) -> ObjectStoreError {
    ObjectStoreError::backend(format!("{context}: {source}")).with_source(source)
}

/// Read buffer for streamed uploads: large enough to amortize syscalls on multi-MiB artifacts,
/// small enough to keep per-upload memory negligible under concurrent harvests.
const STREAM_COPY_BUFFER_BYTES: usize = 64 * 1024;

async fn copy_hashed(
    reader: &mut (dyn AsyncRead + Unpin + Send),
    mut file: tokio::fs::File,
    key: &ObjectKey,
    max_bytes: u64,
) -> Result<(Sha256, u64), ObjectStoreError> {
    let mut hasher = Sha256::new();
    let mut total_bytes: u64 = 0;
    let mut buf = vec![0_u8; STREAM_COPY_BUFFER_BYTES];
    loop {
        let n = reader
            .read(&mut buf)
            .await
            .map_err(|err| backend_err(format_args!("stream read failed for '{key}'"), err))?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        if total_bytes > max_bytes {
            return Err(ObjectStoreError::invalid_input(format!(
                "stream for '{key}' exceeded max_bytes ceiling of {max_bytes}"
            )));
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n])
            .await
            .map_err(|err| backend_err(format_args!("stream write failed for '{key}'"), err))?;
    }
    file.sync_all()
        .await
        .map_err(|err| backend_err(format_args!("fsync failed for '{key}'"), err))?;
    Ok((hasher, total_bytes))
}

fn atomic_write_bytes(
    dest: &Path,
    key: &ObjectKey,
    data: &[u8],
) -> Result<ObjectMeta, ObjectStoreError> {
    let parent = dest.parent().ok_or_else(|| {
        ObjectStoreError::invalid_input(format!("object key '{key}' has no parent dir"))
    })?;
    fs::create_dir_all(parent).map_err(|err| {
        backend_err(
            format_args!("failed creating parent dir '{}'", parent.display()),
            err,
        )
    })?;

    let tmp_path = parent.join(format!(".tmp.{}", Ulid::new()));
    let mut file = fs::File::create(&tmp_path).map_err(|err| {
        backend_err(
            format_args!("failed creating temp file '{}'", tmp_path.display()),
            err,
        )
    })?;

    if let Err(err) = file.write_all(data) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(backend_err(
            format_args!("failed writing temp file '{}'", tmp_path.display()),
            err,
        ));
    }
    if let Err(err) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(backend_err(
            format_args!("failed fsyncing temp file '{}'", tmp_path.display()),
            err,
        ));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(backend_err(
            format_args!("failed atomic rename to '{}'", dest.display()),
            err,
        ));
    }

    Ok(ObjectMeta {
        key: key.clone(),
        size_bytes: data.len() as u64,
        sha256: hex::encode(Sha256::digest(data)),
    })
}
