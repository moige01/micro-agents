#[path = "common/registry.rs"]
mod registry;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use ma_workspace::block_builder::{ArchiveBlockBuilder, extract_archive_image};
use ma_workspace::oci::{OciCacheConfig, OciImageCache, OciImageRef};
use registry::{MockRegistry, build_gzip_layer, compress_layer, make_manifest};
use tempfile::TempDir;

#[test]
fn rejects_unpinned_or_malformed_oci_image_refs() {
    let _ = OciImageRef::parse("ghcr.io/acme/claude:latest").unwrap_err();
    let _ = OciImageRef::parse("ghcr.io/acme/claude@sha256:nothex").unwrap_err();
    let _ = OciImageRef::parse(
        "justrepo@sha256:1111111111111111111111111111111111111111111111111111111111111111",
    )
    .unwrap_err();

    let parsed = OciImageRef::parse(
        "ghcr.io/acme/claude:v1@sha256:1111111111111111111111111111111111111111111111111111111111111111",
    )
    .unwrap();
    assert_eq!(parsed.registry(), "ghcr.io");
    assert_eq!(parsed.repository(), "acme/claude");
}

#[tokio::test]
async fn pulls_verifies_and_caches_oci_image_from_mock_registry() {
    let (l1_digest, l1_bytes) = build_gzip_layer(&[
        ("etc/hello.txt", b"world\n"),
        ("etc/obsolete.txt", b"old\n"),
        ("usr/bin/agent", b"#!/bin/sh\necho ok\n"),
    ]);
    let (l2_digest, l2_bytes) = build_gzip_layer(&[("etc/.wh.obsolete.txt", b"")]);
    let (manifest_digest, manifest_bytes) =
        make_manifest(&[(&l1_digest, l1_bytes.len()), (&l2_digest, l2_bytes.len())]);

    let mut manifests = BTreeMap::new();
    manifests.insert(manifest_digest.clone(), manifest_bytes);
    let mut blobs = BTreeMap::new();
    blobs.insert(l1_digest, l1_bytes);
    blobs.insert(l2_digest, l2_bytes);

    let state = MockRegistry::new(manifests, blobs);
    let addr = state.serve().await;

    let tmp = TempDir::new().unwrap();
    let mut cfg = OciCacheConfig::new(tmp.path().join("images"));
    cfg.allow_insecure_http = true;
    let cache = OciImageCache::with_builder(cfg, Arc::new(ArchiveBlockBuilder)).unwrap();

    let image_ref = format!("{addr}/acme/claude@{manifest_digest}");
    let prepared = cache.prepare(&image_ref).await.unwrap();
    assert_eq!(prepared.digest, manifest_digest);
    assert!(prepared.image_path.exists());
    assert!(!prepared.cache_hit);
    assert!(!prepared.coalesced);
    assert_eq!(state.manifest_fetches.load(Ordering::SeqCst), 1);
    assert_eq!(state.blob_fetches.load(Ordering::SeqCst), 2);

    let extracted = tmp.path().join("rootfs");
    extract_archive_image(&prepared.image_path, &extracted).unwrap();
    assert_eq!(
        std::fs::read_to_string(extracted.join("etc").join("hello.txt")).unwrap(),
        "world\n"
    );
    assert!(
        !extracted.join("etc").join("obsolete.txt").exists(),
        "OCI whiteout must delete lower-layer file"
    );

    let hit = cache.prepare(&image_ref).await.unwrap();
    assert!(hit.cache_hit);
    assert_eq!(hit.image_path, prepared.image_path);
    assert_eq!(state.manifest_fetches.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn coalesces_concurrent_pulls_of_same_digest_and_limits_distinct_concurrency() {
    let (l1_digest, l1_bytes) = build_gzip_layer(&[("app/v1.txt", b"v1")]);
    let (m1_digest, m1_bytes) = make_manifest(&[(&l1_digest, l1_bytes.len())]);

    let (l2_digest, l2_bytes) = build_gzip_layer(&[("app/v2.txt", b"v2")]);
    let (m2_digest, m2_bytes) = make_manifest(&[(&l2_digest, l2_bytes.len())]);

    let (l3_digest, l3_bytes) = build_gzip_layer(&[("app/v3.txt", b"v3")]);
    let (m3_digest, m3_bytes) = make_manifest(&[(&l3_digest, l3_bytes.len())]);

    let (l4_digest, l4_bytes) = build_gzip_layer(&[("app/v4.txt", b"v4")]);
    let (m4_digest, m4_bytes) = make_manifest(&[(&l4_digest, l4_bytes.len())]);

    let mut manifests = BTreeMap::new();
    manifests.insert(m1_digest.clone(), m1_bytes);
    manifests.insert(m2_digest.clone(), m2_bytes);
    manifests.insert(m3_digest.clone(), m3_bytes);
    manifests.insert(m4_digest.clone(), m4_bytes);
    let mut blobs = BTreeMap::new();
    blobs.insert(l1_digest, l1_bytes);
    blobs.insert(l2_digest, l2_bytes);
    blobs.insert(l3_digest, l3_bytes);
    blobs.insert(l4_digest, l4_bytes);

    let mut state = MockRegistry::new(manifests, blobs);
    state.delay = Duration::from_millis(60);
    let addr = state.serve().await;

    let tmp = TempDir::new().unwrap();
    let mut cfg = OciCacheConfig::new(tmp.path().join("images"));
    cfg.allow_insecure_http = true;
    cfg.max_concurrent_image_pulls = 2;
    let cache = OciImageCache::with_builder(cfg, Arc::new(ArchiveBlockBuilder)).unwrap();

    // 5 concurrent callers requesting the exact same digest must coalesce to 1 manifest + 1 blob fetch.
    let ref1 = format!("{addr}/acme/agent@{m1_digest}");
    let futs: Vec<_> = (0..5)
        .map(|_| {
            let c = cache.clone();
            let r = ref1.clone();
            tokio::spawn(async move { c.prepare(&r).await.unwrap() })
        })
        .collect();
    let results: Vec<_> = futures::future::join_all(futs)
        .await
        .into_iter()
        .map(Result::unwrap)
        .collect();

    assert_eq!(state.manifest_fetches.load(Ordering::SeqCst), 1);
    assert_eq!(state.blob_fetches.load(Ordering::SeqCst), 1);
    let leaders = results.iter().filter(|r| !r.coalesced).count();
    let followers = results.iter().filter(|r| r.coalesced).count();
    assert_eq!(leaders, 1);
    assert_eq!(followers, 4);

    // 3 distinct uncached images (m2, m3, m4): each pull issues one registry request at a time,
    // so without the limit 3 requests would overlap; max_concurrent_image_pulls = 2 caps it at 2.
    state.max_observed_concurrency.store(0, Ordering::SeqCst);
    let ref2 = format!("{addr}/acme/agent@{m2_digest}");
    let ref3 = format!("{addr}/acme/agent@{m3_digest}");
    let ref4 = format!("{addr}/acme/agent@{m4_digest}");
    let (r2, r3, r4) = tokio::join!(
        cache.prepare(&ref2),
        cache.prepare(&ref3),
        cache.prepare(&ref4)
    );
    let _ = r2.unwrap();
    let _ = r3.unwrap();
    let _ = r4.unwrap();
    assert_eq!(state.max_observed_concurrency.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn rejects_corrupted_layer_digest_traversal_and_devices_without_corrupting_cache() {
    // Case 1: Tampered layer blob fails SHA-256 verification.
    let (good_digest, good_bytes) = build_gzip_layer(&[("ok.txt", b"ok")]);
    let (manifest_digest, manifest_bytes) = make_manifest(&[(&good_digest, good_bytes.len())]);
    let mut manifests = BTreeMap::new();
    manifests.insert(manifest_digest.clone(), manifest_bytes);
    let mut blobs = BTreeMap::new();
    blobs.insert(good_digest, b"tampered-layer-bytes".to_vec());

    let state = MockRegistry::new(manifests, blobs);
    let addr = state.serve().await;

    let tmp = TempDir::new().unwrap();
    let mut cfg = OciCacheConfig::new(tmp.path().join("images"));
    cfg.allow_insecure_http = true;
    let cache = OciImageCache::with_builder(cfg, Arc::new(ArchiveBlockBuilder)).unwrap();

    let img_ref = format!("{addr}/acme/tampered@{manifest_digest}");
    let err = cache
        .prepare(&img_ref)
        .await
        .expect_err("tampered layer must fail SHA-256 check");
    assert!(err.is_oci_digest_mismatch());
    assert!(
        !cache
            .cached_image_path(&OciImageRef::parse(&img_ref).unwrap())
            .exists()
    );

    // Case 2: Tar layer containing a device node entry is rejected.
    let mut dev_tar = Vec::new();
    let mut dev_builder = tar::Builder::new(&mut dev_tar);
    let mut dev_header = tar::Header::new_gnu();
    dev_header.set_entry_type(tar::EntryType::Char);
    dev_header.set_size(0);
    dev_header.set_mode(0o666);
    dev_header.set_device_major(1).unwrap();
    dev_header.set_device_minor(3).unwrap();
    dev_header.set_cksum();
    dev_builder
        .append_data(&mut dev_header, "dev/null", std::io::empty())
        .unwrap();
    dev_builder.finish().unwrap();
    drop(dev_builder);
    let (dev_layer_digest, dev_layer_bytes) = compress_layer(&dev_tar);
    let (dev_m_digest, dev_m_bytes) = make_manifest(&[(&dev_layer_digest, dev_layer_bytes.len())]);

    let mut manifests2 = BTreeMap::new();
    manifests2.insert(dev_m_digest.clone(), dev_m_bytes);
    let mut blobs2 = BTreeMap::new();
    blobs2.insert(dev_layer_digest, dev_layer_bytes);
    let addr2 = MockRegistry::new(manifests2, blobs2).serve().await;

    let dev_ref = format!("{addr2}/acme/dev@{dev_m_digest}");
    let dev_err = cache
        .prepare(&dev_ref)
        .await
        .expect_err("device node in OCI layer must be rejected");
    assert!(dev_err.is_policy_violation());
    assert!(
        !cache
            .cached_image_path(&OciImageRef::parse(&dev_ref).unwrap())
            .exists()
    );

    // Case 3: Raw tar header with "../escape.txt" traversal path is rejected.
    let mut trav_tar = Vec::new();
    let mut trav_header = tar::Header::new_gnu();
    let name = b"../escape.txt";
    trav_header.as_mut_bytes()[..name.len()].copy_from_slice(name);
    trav_header.set_size(4);
    trav_header.set_mode(0o644);
    trav_header.set_entry_type(tar::EntryType::Regular);
    trav_header.set_cksum();
    trav_tar.extend_from_slice(trav_header.as_bytes());
    let mut payload = [0_u8; 512];
    payload[..4].copy_from_slice(b"evil");
    trav_tar.extend_from_slice(&payload);
    trav_tar.extend_from_slice(&[0_u8; 1024]);
    let (trav_layer_digest, trav_layer_bytes) = compress_layer(&trav_tar);
    let (trav_m_digest, trav_m_bytes) =
        make_manifest(&[(&trav_layer_digest, trav_layer_bytes.len())]);
    let mut manifests3 = BTreeMap::new();
    manifests3.insert(trav_m_digest.clone(), trav_m_bytes);
    let mut blobs3 = BTreeMap::new();
    blobs3.insert(trav_layer_digest, trav_layer_bytes);
    let addr3 = MockRegistry::new(manifests3, blobs3).serve().await;

    let trav_ref = format!("{addr3}/acme/trav@{trav_m_digest}");
    let trav_err = cache
        .prepare(&trav_ref)
        .await
        .expect_err("tar traversal must be rejected");
    assert!(trav_err.is_invalid_path());
}

#[tokio::test]
async fn transient_pull_failure_is_not_cached_and_retry_succeeds() {
    let (l_digest, l_bytes) = build_gzip_layer(&[("ok.txt", b"retry-ok")]);
    let (m_digest, m_bytes) = make_manifest(&[(&l_digest, l_bytes.len())]);
    let mut manifests = BTreeMap::new();
    manifests.insert(m_digest.clone(), m_bytes);
    let mut blobs = BTreeMap::new();
    blobs.insert(l_digest, l_bytes);

    let state = MockRegistry::new(manifests, blobs);
    state.fail_once.store(true, Ordering::SeqCst);
    let addr = state.serve().await;

    let tmp = TempDir::new().unwrap();
    let mut cfg = OciCacheConfig::new(tmp.path().join("images"));
    cfg.allow_insecure_http = true;
    let cache = OciImageCache::with_builder(cfg, Arc::new(ArchiveBlockBuilder)).unwrap();

    let img_ref = format!("{addr}/acme/retry@{m_digest}");
    let _ = cache.prepare(&img_ref).await.unwrap_err();

    let second = cache
        .prepare(&img_ref)
        .await
        .expect("retry after transient error must succeed");
    assert!(second.image_path.exists());
    assert_eq!(state.manifest_fetches.load(Ordering::SeqCst), 2);
}
