//! Backend failures from [`LocalFsObjectStore`] keep the underlying I/O error as their source.

use std::error::Error as _;
use std::io;

use bytes::Bytes;
use ma_core::ids::ObjectKey;
use ma_core::traits::{ObjectStore, ObjectStoreError};
use ma_store::LocalFsObjectStore;
use tempfile::TempDir;

fn io_source(err: &ObjectStoreError) -> &io::Error {
    err.source()
        .unwrap_or_else(|| panic!("expected an io::Error source on '{err}', found none"))
        .downcast_ref::<io::Error>()
        .unwrap_or_else(|| panic!("expected the source of '{err}' to be an io::Error"))
}

/// Builds a store plus a key whose parent directory component is a regular file,
/// so creating the parent directory fails with a real OS error.
fn store_with_blocked_parent(tmp: &TempDir) -> (LocalFsObjectStore, ObjectKey) {
    let store = LocalFsObjectStore::new(tmp.path().join("objects")).unwrap();
    std::fs::write(store.root().join("blocker"), b"not a directory").unwrap();
    let key = ObjectKey::parse("blocker/child/object.bin").unwrap();
    (store, key)
}

#[test]
fn new_keeps_io_source_when_root_cannot_be_created() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("file");
    std::fs::write(&file, b"x").unwrap();

    let err = LocalFsObjectStore::new(file.join("root")).unwrap_err();

    assert!(err.is_backend(), "unexpected error kind: {err}");
    io_source(&err);
}

#[tokio::test]
async fn get_keeps_io_source_when_key_path_is_a_directory() {
    let tmp = TempDir::new().unwrap();
    let store = LocalFsObjectStore::new(tmp.path().join("objects")).unwrap();
    std::fs::create_dir_all(store.root().join("runs").join("dir")).unwrap();
    let key = ObjectKey::parse("runs/dir").unwrap();

    let err = store.get(&key).await.unwrap_err();

    assert!(err.is_backend(), "unexpected error kind: {err}");
    assert!(
        err.to_string().contains("runs/dir"),
        "missing key in '{err}'"
    );
    assert_ne!(io_source(&err).kind(), io::ErrorKind::NotFound);
}

#[tokio::test]
async fn head_keeps_io_source_when_key_path_is_a_directory() {
    let tmp = TempDir::new().unwrap();
    let store = LocalFsObjectStore::new(tmp.path().join("objects")).unwrap();
    std::fs::create_dir_all(store.root().join("runs").join("dir")).unwrap();
    let key = ObjectKey::parse("runs/dir").unwrap();

    let err = store.head(&key).await.unwrap_err();

    assert!(err.is_backend(), "unexpected error kind: {err}");
    io_source(&err);
}

#[tokio::test]
async fn put_keeps_io_source_when_parent_dir_cannot_be_created() {
    let tmp = TempDir::new().unwrap();
    let (store, key) = store_with_blocked_parent(&tmp);

    let err = store
        .put(&key, Bytes::from_static(b"payload"))
        .await
        .unwrap_err();

    assert!(err.is_backend(), "unexpected error kind: {err}");
    io_source(&err);
}

#[tokio::test]
async fn put_stream_keeps_io_source_when_parent_dir_cannot_be_created() {
    let tmp = TempDir::new().unwrap();
    let (store, key) = store_with_blocked_parent(&tmp);
    let mut reader: &[u8] = b"payload";

    let err = store.put_stream(&key, &mut reader, 1024).await.unwrap_err();

    assert!(err.is_backend(), "unexpected error kind: {err}");
    io_source(&err);
}

#[tokio::test]
async fn delete_keeps_io_source_when_key_path_is_a_non_empty_directory() {
    let tmp = TempDir::new().unwrap();
    let store = LocalFsObjectStore::new(tmp.path().join("objects")).unwrap();
    let dir = store.root().join("runs").join("dir");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("inner"), b"x").unwrap();
    let key = ObjectKey::parse("runs/dir").unwrap();

    let err = store.delete(&key).await.unwrap_err();

    assert!(err.is_backend(), "unexpected error kind: {err}");
    io_source(&err);
}
