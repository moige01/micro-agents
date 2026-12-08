use ma_vmm::scratch::create_sparse_ext4;

const BYTES_PER_MIB: u64 = 1024 * 1024;

#[tokio::test]
async fn missing_mke2fs_is_reported_with_its_path() {
    let tmp = tempfile::tempdir().unwrap();
    let scratch = tmp.path().join("scratch.ext4");
    let mke2fs = tmp.path().join("no-such-mke2fs");

    let err = create_sparse_ext4(&mke2fs, &scratch, 32).await.unwrap_err();

    assert!(err.to_string().contains("no-such-mke2fs"), "{err}");
}

#[tokio::test]
async fn scratch_file_is_sized_before_formatting() {
    let tmp = tempfile::tempdir().unwrap();
    let scratch = tmp.path().join("scratch.ext4");
    let mke2fs = tmp.path().join("no-such-mke2fs");

    let _ = create_sparse_ext4(&mke2fs, &scratch, 32).await;

    assert_eq!(
        std::fs::metadata(&scratch).unwrap().len(),
        32 * BYTES_PER_MIB
    );
}

#[cfg(unix)]
#[tokio::test]
async fn scratch_size_is_raised_to_the_minimum() {
    let tmp = tempfile::tempdir().unwrap();
    let scratch = tmp.path().join("scratch.ext4");

    create_sparse_ext4(std::path::Path::new("true"), &scratch, 1)
        .await
        .unwrap();

    assert_eq!(
        std::fs::metadata(&scratch).unwrap().len(),
        ma_vmm::scratch::MIN_SCRATCH_MIB * BYTES_PER_MIB
    );
}

#[cfg(unix)]
#[tokio::test]
async fn failing_mke2fs_is_an_error() {
    let tmp = tempfile::tempdir().unwrap();
    let scratch = tmp.path().join("scratch.ext4");

    let err = create_sparse_ext4(std::path::Path::new("false"), &scratch, 32)
        .await
        .unwrap_err();

    assert!(err.to_string().contains("mke2fs failed"), "{err}");
}
