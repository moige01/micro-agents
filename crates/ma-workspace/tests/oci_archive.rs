use std::fs;
use std::io::Write as _;
use std::path::Path;

use flate2::Compression;
use flate2::write::GzEncoder;
use ma_workspace::oci::{
    LocalArchiveFormat, OciPlatformSpec, SpecialEntryPolicy, unpack_flattened_rootfs_tar,
    unpack_local_archive, unpack_oci_layer_with_policy, unpack_oci_layout_dir,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn encode_zstd_raw_frame(payload: &[u8]) -> Vec<u8> {
    const MAX_RAW_BLOCK: usize = 128 * 1024;
    let mut out = Vec::with_capacity(payload.len() + 16);
    // Zstandard frame magic (little-endian 0xFD2FB528).
    out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]);
    // Frame_Header_Descriptor: 0x00 (Window_Descriptor present, no FCS/dict/checksum).
    out.push(0x00);
    // Window_Descriptor: exponent=8 (0x40) -> 256 KiB window (>= 128 KiB max raw block).
    out.push(0x40);

    if payload.is_empty() {
        let header: u32 = 1; // last_block=1, block_type=0 (raw), size=0
        out.extend_from_slice(&header.to_le_bytes()[..3]);
        return out;
    }

    let chunks: Vec<&[u8]> = payload.chunks(MAX_RAW_BLOCK).collect();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = u32::from(idx + 1 == chunks.len());
        let block_size = u32::try_from(chunk.len()).unwrap();
        let header = is_last | (block_size << 3);
        out.extend_from_slice(&header.to_le_bytes()[..3]);
        out.extend_from_slice(chunk);
    }
    out
}

fn gzip_bytes(payload: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload).unwrap();
    enc.finish().unwrap()
}

fn sha256_prefixed(data: &[u8]) -> (String, String) {
    let hex_digest = hex::encode(Sha256::digest(data));
    (format!("sha256:{hex_digest}"), hex_digest)
}

enum FixtureEntry<'a> {
    Dir(&'a str),
    File(&'a str, &'a [u8], u32),
    Symlink(&'a str, &'a str),
    CharDev(&'a str),
    Fifo(&'a str),
}

fn build_tar_bytes(entries: &[FixtureEntry<'_>]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for entry in entries {
        let mut header = tar::Header::new_gnu();
        header.set_mtime(0);
        match entry {
            FixtureEntry::Dir(path) => {
                header.set_entry_type(tar::EntryType::Directory);
                header.set_mode(0o755);
                header.set_size(0);
                builder
                    .append_data(&mut header, path, std::io::empty())
                    .unwrap();
            }
            FixtureEntry::File(path, data, mode) => {
                header.set_entry_type(tar::EntryType::Regular);
                header.set_mode(*mode);
                header.set_size(data.len() as u64);
                builder.append_data(&mut header, path, *data).unwrap();
            }
            FixtureEntry::Symlink(path, target) => {
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_mode(0o777);
                header.set_size(0);
                builder.append_link(&mut header, path, target).unwrap();
            }
            FixtureEntry::CharDev(path) => {
                header.set_entry_type(tar::EntryType::Char);
                header.set_mode(0o666);
                header.set_size(0);
                header.set_device_major(1).unwrap();
                header.set_device_minor(3).unwrap();
                builder
                    .append_data(&mut header, path, std::io::empty())
                    .unwrap();
            }
            FixtureEntry::Fifo(path) => {
                header.set_entry_type(tar::EntryType::Fifo);
                header.set_mode(0o644);
                header.set_size(0);
                builder
                    .append_data(&mut header, path, std::io::empty())
                    .unwrap();
            }
        }
    }
    builder.into_inner().unwrap()
}

fn append_tar_file(builder: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8]) {
    let mut header = tar::Header::new_gnu();
    header.set_mtime(0);
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(0o644);
    header.set_size(data.len() as u64);
    builder.append_data(&mut header, path, data).unwrap();
}

#[test]
fn unpacks_zstd_layer_and_respects_special_entry_policy() {
    let tmp = TempDir::new().unwrap();
    let tar_bytes = build_tar_bytes(&[
        FixtureEntry::Dir("dev"),
        FixtureEntry::CharDev("dev/null"),
        FixtureEntry::Fifo("run/pipe"),
        FixtureEntry::File("usr/local/bin/agent", b"#!/bin/sh\n", 0o755),
    ]);
    let zstd_bytes = encode_zstd_raw_frame(&tar_bytes);

    let strict_root = tmp.path().join("strict");
    fs::create_dir_all(&strict_root).unwrap();
    let mut unpacked = 0;
    let err = unpack_oci_layer_with_policy(
        &strict_root,
        "application/vnd.oci.image.layer.v1.tar+zstd",
        std::io::Cursor::new(&zstd_bytes),
        1024 * 1024,
        &mut unpacked,
        SpecialEntryPolicy::Reject,
    )
    .unwrap_err();
    assert!(err.is_policy_violation());

    let local_root = tmp.path().join("local");
    fs::create_dir_all(&local_root).unwrap();
    let mut unpacked = 0;
    unpack_oci_layer_with_policy(
        &local_root,
        "application/vnd.oci.image.layer.v1.tar+zstd",
        std::io::Cursor::new(&zstd_bytes),
        1024 * 1024,
        &mut unpacked,
        SpecialEntryPolicy::Skip,
    )
    .unwrap();
    assert!(local_root.join("usr/local/bin/agent").is_file());
    assert!(!local_root.join("dev/null").exists());
    assert!(!local_root.join("run/pipe").exists());
}

#[test]
fn unpacks_docker_save_archives_with_whiteouts_and_tag_disambiguation() {
    let tmp = TempDir::new().unwrap();

    let base_layer = build_tar_bytes(&[
        FixtureEntry::File("etc/keep.txt", b"keep", 0o644),
        FixtureEntry::File("etc/drop.txt", b"drop", 0o644),
        FixtureEntry::File("opt/old/a.txt", b"old-a", 0o644),
        FixtureEntry::CharDev("dev/console"),
    ]);
    let top_layer = encode_zstd_raw_frame(&build_tar_bytes(&[
        FixtureEntry::File("etc/.wh.drop.txt", b"", 0o644),
        FixtureEntry::File("opt/old/.wh..wh..opq", b"", 0o644),
        FixtureEntry::File("opt/old/b.txt", b"new-b", 0o644),
    ]));

    let (base_digest, base_hex) = sha256_prefixed(&base_layer);
    let (top_digest, top_hex) = sha256_prefixed(&top_layer);
    let _ = (base_digest, top_digest);

    let other_layer = build_tar_bytes(&[FixtureEntry::File("etc/other.txt", b"other", 0o644)]);
    let manifest_json = serde_json::json!([
        {
            "Config": "cfg-1.json",
            "RepoTags": ["local/other:v1"],
            "Layers": ["other/layer.tar"]
        },
        {
            "Config": "cfg-2.json",
            "RepoTags": ["local/agent:dev"],
            "Layers": [
                format!("blobs/sha256/{base_hex}"),
                format!("blobs/sha256/{top_hex}")
            ]
        }
    ]);

    let mut outer = tar::Builder::new(Vec::new());
    append_tar_file(
        &mut outer,
        "manifest.json",
        manifest_json.to_string().as_bytes(),
    );
    append_tar_file(&mut outer, "other/layer.tar", &other_layer);
    append_tar_file(&mut outer, &format!("blobs/sha256/{base_hex}"), &base_layer);
    append_tar_file(&mut outer, &format!("blobs/sha256/{top_hex}"), &top_layer);
    let save_tar = tmp.path().join("docker-save.tar.gz");
    fs::write(&save_tar, gzip_bytes(&outer.into_inner().unwrap())).unwrap();

    let platform = OciPlatformSpec::parse("linux/amd64").unwrap();
    // Multiple RepoTags entries without `--tag` must fail clearly.
    let err = unpack_local_archive(
        &save_tar,
        tmp.path().join("ambiguous-rootfs"),
        &platform,
        None,
        16 * 1024 * 1024,
        SpecialEntryPolicy::Skip,
    )
    .unwrap_err();
    assert!(err.is_invalid_input(), "expected invalid_input, got: {err}");

    let rootfs = tmp.path().join("selected-rootfs");
    let res = unpack_local_archive(
        &save_tar,
        &rootfs,
        &platform,
        Some("local/agent:dev"),
        16 * 1024 * 1024,
        SpecialEntryPolicy::Skip,
    )
    .unwrap();
    assert_eq!(res.format, LocalArchiveFormat::DockerSave);
    assert_eq!(res.repo_tag_hint.as_deref(), Some("local/agent:dev"));
    assert_eq!(fs::read(rootfs.join("etc/keep.txt")).unwrap(), b"keep");
    assert!(!rootfs.join("etc/drop.txt").exists());
    assert!(!rootfs.join("opt/old/a.txt").exists());
    assert_eq!(fs::read(rootfs.join("opt/old/b.txt")).unwrap(), b"new-b");
    assert!(!rootfs.join("etc/other.txt").exists());
}

fn write_oci_layout(dir: &Path) -> (String, String) {
    let amd64_layer = gzip_bytes(&build_tar_bytes(&[FixtureEntry::File(
        "usr/bin/app",
        b"amd64-bin",
        0o755,
    )]));
    let arm64_layer = encode_zstd_raw_frame(&build_tar_bytes(&[
        FixtureEntry::File("usr/bin/app", b"arm64-bin", 0o755),
        FixtureEntry::Symlink("usr/bin/app-link", "/usr/bin/app"),
    ]));

    let (amd64_layer_digest, amd64_layer_hex) = sha256_prefixed(&amd64_layer);
    let (arm64_layer_digest, arm64_layer_hex) = sha256_prefixed(&arm64_layer);

    let amd64_manifest = serde_json::json!({
        "schemaVersion": 2,
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": amd64_layer_digest,
            "size": amd64_layer.len(),
        }]
    })
    .to_string()
    .into_bytes();
    let arm64_manifest = serde_json::json!({
        "schemaVersion": 2,
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+zstd",
            "digest": arm64_layer_digest,
            "size": arm64_layer.len(),
        }]
    })
    .to_string()
    .into_bytes();

    let (amd64_m_digest, amd64_m_hex) = sha256_prefixed(&amd64_manifest);
    let (arm64_m_digest, arm64_m_hex) = sha256_prefixed(&arm64_manifest);

    let index_json = serde_json::json!({
        "schemaVersion": 2,
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": amd64_m_digest,
                "size": amd64_manifest.len(),
                "platform": { "os": "linux", "architecture": "amd64" }
            },
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": arm64_m_digest,
                "size": arm64_manifest.len(),
                "platform": { "os": "linux", "architecture": "arm64" }
            }
        ]
    });

    let blobs_dir = dir.join("blobs").join("sha256");
    fs::create_dir_all(&blobs_dir).unwrap();
    fs::write(dir.join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
    fs::write(dir.join("index.json"), index_json.to_string()).unwrap();
    fs::write(blobs_dir.join(&amd64_layer_hex), amd64_layer).unwrap();
    fs::write(blobs_dir.join(&arm64_layer_hex), arm64_layer).unwrap();
    fs::write(blobs_dir.join(&amd64_m_hex), amd64_manifest).unwrap();
    fs::write(blobs_dir.join(&arm64_m_hex), arm64_manifest).unwrap();

    (amd64_m_digest, arm64_m_digest)
}

#[test]
fn unpacks_oci_image_layout_dir_and_tarball_for_selected_platform() {
    let tmp = TempDir::new().unwrap();
    let layout_dir = tmp.path().join("oci-dir");
    let (_amd64_m, arm64_m) = write_oci_layout(&layout_dir);

    let arm64 = OciPlatformSpec::parse("linux/arm64").unwrap();
    let rootfs_from_dir = tmp.path().join("rootfs-dir");
    let dir_res = unpack_oci_layout_dir(
        &layout_dir,
        &rootfs_from_dir,
        &arm64,
        None,
        16 * 1024 * 1024,
        SpecialEntryPolicy::Skip,
    )
    .unwrap();
    assert_eq!(dir_res.format, LocalArchiveFormat::OciLayout);
    assert_eq!(
        dir_res.source_manifest_digest.as_deref(),
        Some(arm64_m.as_str())
    );
    assert_eq!(
        fs::read(rootfs_from_dir.join("usr/bin/app")).unwrap(),
        b"arm64-bin"
    );
    assert_eq!(
        fs::read_link(rootfs_from_dir.join("usr/bin/app-link")).unwrap(),
        Path::new("/usr/bin/app")
    );

    // Pack the layout directory as a `.tar.zst` archive and unpack via `unpack_local_archive`.
    let mut tar_builder = tar::Builder::new(Vec::new());
    tar_builder.append_dir_all(".", &layout_dir).unwrap();
    let oci_tar = tmp.path().join("oci-layout.tar.zst");
    fs::write(
        &oci_tar,
        encode_zstd_raw_frame(&tar_builder.into_inner().unwrap()),
    )
    .unwrap();

    let amd64 = OciPlatformSpec::parse("linux/amd64").unwrap();
    let rootfs_from_tar = tmp.path().join("rootfs-tar");
    let tar_res = unpack_local_archive(
        &oci_tar,
        &rootfs_from_tar,
        &amd64,
        None,
        16 * 1024 * 1024,
        SpecialEntryPolicy::Skip,
    )
    .unwrap();
    assert_eq!(tar_res.format, LocalArchiveFormat::OciLayout);
    assert_eq!(
        fs::read(rootfs_from_tar.join("usr/bin/app")).unwrap(),
        b"amd64-bin"
    );
}

#[test]
fn unpacks_flattened_rootfs_tar_and_verifies_oci_digest_mismatches() {
    let tmp = TempDir::new().unwrap();
    let raw_tar = build_tar_bytes(&[FixtureEntry::File("etc/hello", b"hi", 0o644)]);
    let zst_tar = tmp.path().join("flat.tar.zst");
    fs::write(&zst_tar, encode_zstd_raw_frame(&raw_tar)).unwrap();

    let rootfs = tmp.path().join("flat-rootfs");
    let res = unpack_flattened_rootfs_tar(
        &zst_tar,
        &rootfs,
        16 * 1024 * 1024,
        SpecialEntryPolicy::Skip,
    )
    .unwrap();
    assert_eq!(res.format, LocalArchiveFormat::FlattenedRootfs);
    assert_eq!(fs::read(rootfs.join("etc/hello")).unwrap(), b"hi");

    // Corrupt a layer blob in an OCI layout and ensure SHA-256 verification fails.
    let layout_dir = tmp.path().join("corrupt-oci");
    write_oci_layout(&layout_dir);
    for entry in fs::read_dir(layout_dir.join("blobs/sha256")).unwrap() {
        let p = entry.unwrap().path();
        if p.file_name().is_some() {
            fs::write(&p, b"tampered").unwrap();
        }
    }
    let err = unpack_oci_layout_dir(
        &layout_dir,
        tmp.path().join("corrupt-out"),
        &OciPlatformSpec::host_linux(),
        None,
        16 * 1024 * 1024,
        SpecialEntryPolicy::Skip,
    )
    .unwrap_err();
    assert!(err.is_oci_digest_mismatch() || err.is_oci(), "{err}");
}

#[test]
fn oci_layout_requires_tag_when_multiple_ref_names_exist() {
    let tmp = TempDir::new().unwrap();
    let l1 = build_tar_bytes(&[FixtureEntry::File("etc/one", b"1", 0o644)]);
    let l2 = build_tar_bytes(&[FixtureEntry::File("etc/two", b"2", 0o644)]);
    let (l1_d, l1_h) = sha256_prefixed(&l1);
    let (l2_d, l2_h) = sha256_prefixed(&l2);

    let m1 = serde_json::json!({"schemaVersion": 2, "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": l1_d, "size": l1.len()}]})
        .to_string()
        .into_bytes();
    let m2 = serde_json::json!({"schemaVersion": 2, "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": l2_d, "size": l2.len()}]})
        .to_string()
        .into_bytes();
    let (m1_d, m1_h) = sha256_prefixed(&m1);
    let (m2_d, m2_h) = sha256_prefixed(&m2);

    let layout = tmp.path().join("multi-tag-layout");
    let blobs = layout.join("blobs/sha256");
    fs::create_dir_all(&blobs).unwrap();
    fs::write(
        layout.join("oci-layout"),
        r#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(blobs.join(l1_h), l1).unwrap();
    fs::write(blobs.join(l2_h), l2).unwrap();
    fs::write(blobs.join(m1_h), m1).unwrap();
    fs::write(blobs.join(m2_h), m2).unwrap();
    fs::write(
        layout.join("index.json"),
        serde_json::json!({
            "schemaVersion": 2,
            "manifests": [
                {
                    "digest": m1_d,
                    "platform": { "os": "linux", "architecture": "amd64" },
                    "annotations": { "org.opencontainers.image.ref.name": "local/one:v1" }
                },
                {
                    "digest": m2_d,
                    "platform": { "os": "linux", "architecture": "amd64" },
                    "annotations": { "org.opencontainers.image.ref.name": "local/two:v1" }
                }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let amd64 = OciPlatformSpec::parse("linux/amd64").unwrap();
    let err = unpack_oci_layout_dir(
        &layout,
        tmp.path().join("ambiguous"),
        &amd64,
        None,
        16 * 1024 * 1024,
        SpecialEntryPolicy::Skip,
    )
    .unwrap_err();
    assert!(err.is_invalid_input(), "expected invalid_input: {err}");

    let out = tmp.path().join("selected");
    let res = unpack_oci_layout_dir(
        &layout,
        &out,
        &amd64,
        Some("local/two:v1"),
        16 * 1024 * 1024,
        SpecialEntryPolicy::Skip,
    )
    .unwrap();
    assert_eq!(res.repo_tag_hint.as_deref(), Some("local/two:v1"));
    assert_eq!(fs::read(out.join("etc/two")).unwrap(), b"2");
}
