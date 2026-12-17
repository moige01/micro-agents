use std::fs;
use std::io::Read as _;

use ma_workspace::block_builder::{
    ArchiveBlockBuilder, BlockImageBuilder, E2fsckStatus, Mke2fsImageBuilder,
    extract_archive_image, find_e2fsck_binary, find_mke2fs_binary, verify_ext4_image_verbose,
    verify_ext4_image_with_binary,
};
use tempfile::TempDir;

#[test]
fn archive_block_builder_normalizes_uid_gid_and_builds_deterministically() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("nested")).unwrap();
    fs::write(src.join("README.md"), b"hello workspace\n").unwrap();
    fs::write(
        src.join("nested").join("lib.rs"),
        b"pub fn x() -> u32 { 42 }\n",
    )
    .unwrap();

    let out1 = tmp.path().join("out").join("snap1.ext4");
    let out2 = tmp.path().join("out").join("snap2.ext4");
    let builder = ArchiveBlockBuilder;

    let info1 = builder
        .build_ro_image(&src, &out1, 1024 * 1024)
        .expect("build 1 succeeds");
    let info2 = builder
        .build_ro_image(&src, &out2, 1024 * 1024)
        .expect("build 2 succeeds");

    assert_eq!(info1.sha256, info2.sha256, "builds must be deterministic");
    assert_eq!(info1.size_bytes, info2.size_bytes);
    assert!(out1.exists());

    let file = fs::File::open(&out1).unwrap();
    let mut archive = tar::Archive::new(file);
    let mut paths = Vec::new();
    for entry_res in archive.entries().unwrap() {
        let mut entry = entry_res.unwrap();
        let header = entry.header();
        assert_eq!(header.uid().unwrap(), 0);
        assert_eq!(header.gid().unwrap(), 0);
        assert_eq!(header.mtime().unwrap(), 0);
        let p = entry.path().unwrap().to_string_lossy().replace('\\', "/");
        if p == "README.md" {
            let mut buf = String::new();
            entry.read_to_string(&mut buf).unwrap();
            assert_eq!(buf, "hello workspace\n");
        }
        paths.push(p);
    }
    assert!(paths.contains(&"README.md".to_owned()));
    assert!(paths.contains(&"nested/lib.rs".to_owned()));

    let extracted = tmp.path().join("extracted");
    extract_archive_image(&out1, &extracted).unwrap();
    assert_eq!(
        fs::read_to_string(extracted.join("nested").join("lib.rs")).unwrap(),
        "pub fn x() -> u32 { 42 }\n"
    );
}

#[test]
fn archive_block_builder_enforces_max_size_without_leaving_temp_files() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("big.bin"), vec![0xAA; 2048]).unwrap();

    let out_dir = tmp.path().join("out");
    let out = out_dir.join("too-big.ext4");
    let err = ArchiveBlockBuilder
        .build_ro_image(&src, &out, 1024)
        .expect_err("must reject oversized source directory");
    assert!(err.is_quota_exceeded());
    assert!(!out.exists());
    let leftovers: Vec<_> = fs::read_dir(&out_dir).unwrap().collect();
    assert!(leftovers.is_empty(), "must leave no temp files behind");
}

#[test]
fn mke2fs_builder_rejects_oversized_and_reports_missing_binary_actionably() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("data.bin"), vec![1_u8; 4096]).unwrap();

    let builder = Mke2fsImageBuilder::default().with_headroom_percent(35);

    let quota_err = builder
        .build_ro_image(&src, &tmp.path().join("out.ext4"), 512)
        .expect_err("must enforce max_size_bytes before invoking mke2fs");
    assert!(quota_err.is_quota_exceeded());

    let missing = Mke2fsImageBuilder::new(tmp.path().join("no-such-mke2fs"));
    let missing_err = missing
        .build_ro_image(&src, &tmp.path().join("out.ext4"), 1024 * 1024)
        .expect_err("missing mke2fs must fail with actionable guidance");
    let msg = missing_err.to_string();
    assert!(
        msg.contains("e2fsprogs"),
        "expected e2fsprogs install guidance in error: {msg}"
    );
}

#[test]
fn mke2fs_builds_verified_ext4_image_with_configurable_headroom() {
    let Some(mke2fs) = find_mke2fs_binary() else {
        return;
    };
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("bin")).unwrap();
    fs::write(src.join("bin/hello"), vec![b'a'; 64 * 1024]).unwrap();

    let out_small = tmp.path().join("small.ext4");
    let out_large = tmp.path().join("large.ext4");
    let info_small = Mke2fsImageBuilder::new(&mke2fs)
        .with_headroom_percent(10)
        .build_ro_image(&src, &out_small, u64::MAX)
        .unwrap();
    let info_large = Mke2fsImageBuilder::new(&mke2fs)
        .with_headroom_percent(80)
        .build_ro_image(&src, &out_large, u64::MAX)
        .unwrap();

    assert!(info_large.size_bytes > info_small.size_bytes);
    assert_eq!(info_small.sha256.len(), 64);

    let status = verify_ext4_image_with_binary(find_e2fsck_binary().as_deref(), &out_small)
        .expect("e2fsck verification should succeed or skip");
    if find_e2fsck_binary().is_some() {
        assert_eq!(status, E2fsckStatus::Verified);
    } else {
        assert_eq!(status, E2fsckStatus::Skipped);
    }

    let skipped = verify_ext4_image_with_binary(None, &out_small).unwrap();
    assert_eq!(skipped, E2fsckStatus::Skipped);
}

#[test]
fn verify_ext4_image_rejects_corrupt_image_when_e2fsck_is_available() {
    let Some(e2fsck) = find_e2fsck_binary() else {
        return;
    };
    let tmp = TempDir::new().unwrap();
    let bogus = tmp.path().join("corrupt.ext4");
    fs::write(&bogus, b"not a valid ext4 filesystem").unwrap();

    let err = verify_ext4_image_with_binary(Some(&e2fsck), &bogus).unwrap_err();
    assert!(err.is_oci(), "expected OCI error for corrupt ext4: {err}");
}

#[test]
fn mke2fs_verbose_omits_quiet_flag_and_streams_output_and_preserves_failure_context() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("hello.txt"), b"hello\n").unwrap();

    let args_log = tmp.path().join("args.log");
    let fake_mke2fs = tmp.path().join("fake-mke2fs.sh");
    fs::write(
        &fake_mke2fs,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\necho \"mke2fs-stdout: creating image\"\necho \"mke2fs-stderr: allocating tables\" >&2\nfor a in \"$@\"; do last=\"$a\"; done\n# create the target tmp file (second-to-last arg)\ntarget=\"\"\nprev=\"\"\nfor a in \"$@\"; do target=\"$prev\"; prev=\"$a\"; done\nprintf 'fake-ext4' > \"$target\"\n",
            args_log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_mke2fs, fs::Permissions::from_mode(0o755)).unwrap();

    let builder = Mke2fsImageBuilder::new(&fake_mke2fs).with_headroom_percent(40);
    let out_quiet = tmp.path().join("quiet.ext4");
    builder
        .build_ro_image(&src, &out_quiet, u64::MAX)
        .expect("default build succeeds");
    let quiet_args = fs::read_to_string(&args_log).unwrap();
    assert!(
        quiet_args.lines().any(|line| line == "-q"),
        "default mode must pass -q: {quiet_args}"
    );

    let out_verbose = tmp.path().join("verbose.ext4");
    let mut buf = Vec::new();
    let info = builder
        .build_ro_image_verbose(&src, &out_verbose, u64::MAX, Some(&mut buf))
        .expect("verbose build succeeds");
    assert_eq!(info.path, out_verbose);
    let verbose_args = fs::read_to_string(&args_log).unwrap();
    assert!(
        !verbose_args.lines().any(|line| line == "-q"),
        "verbose mode must omit -q: {verbose_args}"
    );
    let logged = String::from_utf8(buf).unwrap();
    assert!(logged.contains("mke2fs-stdout: creating image"), "{logged}");
    assert!(
        logged.contains("mke2fs-stderr: allocating tables"),
        "{logged}"
    );
    assert!(logged.contains("headroom=40%"), "{logged}");

    let failing_mke2fs = tmp.path().join("fail-mke2fs.sh");
    fs::write(
        &failing_mke2fs,
        "#!/bin/sh\necho \"mke2fs-out-msg\"\necho \"mke2fs-boom\" >&2\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&failing_mke2fs, fs::Permissions::from_mode(0o755)).unwrap();
    let mut fail_buf = Vec::new();
    let err = Mke2fsImageBuilder::new(&failing_mke2fs)
        .build_ro_image_verbose(
            &src,
            &tmp.path().join("fail.ext4"),
            u64::MAX,
            Some(&mut fail_buf),
        )
        .expect_err("failing mke2fs must return error");
    assert!(err.is_oci(), "{err}");
    assert!(err.to_string().contains("mke2fs-boom"), "{err}");
    let fail_logged = String::from_utf8(fail_buf).unwrap();
    assert!(fail_logged.contains("mke2fs-boom"), "{fail_logged}");
}

#[test]
fn verify_ext4_image_verbose_streams_output_and_preserves_failure_context() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = TempDir::new().unwrap();
    let img = tmp.path().join("dummy.ext4");
    fs::write(&img, b"fake").unwrap();

    let fake_e2fsck = tmp.path().join("fake-e2fsck.sh");
    fs::write(
        &fake_e2fsck,
        "#!/bin/sh\necho \"e2fsck-stdout: Pass 1\"\necho \"e2fsck-stderr: clean\" >&2\n",
    )
    .unwrap();
    fs::set_permissions(&fake_e2fsck, fs::Permissions::from_mode(0o755)).unwrap();

    let mut ok_buf = Vec::new();
    let status = verify_ext4_image_verbose(Some(&fake_e2fsck), &img, Some(&mut ok_buf)).unwrap();
    assert_eq!(status, E2fsckStatus::Verified);
    let logged = String::from_utf8(ok_buf).unwrap();
    assert!(logged.contains("e2fsck-stdout: Pass 1"), "{logged}");
    assert!(logged.contains("e2fsck-stderr: clean"), "{logged}");

    let mut skipped_buf = Vec::new();
    assert_eq!(
        verify_ext4_image_verbose(None, &img, Some(&mut skipped_buf)).unwrap(),
        E2fsckStatus::Skipped
    );
    assert_eq!(skipped_buf, b"");
    assert_eq!(
        verify_ext4_image_verbose(None, &img, None::<std::io::Sink>).unwrap(),
        E2fsckStatus::Skipped
    );

    let fail_e2fsck = tmp.path().join("fail-e2fsck.sh");
    fs::write(
        &fail_e2fsck,
        "#!/bin/sh\necho \"e2fsck-corrupt-inode\" >&2\nexit 4\n",
    )
    .unwrap();
    fs::set_permissions(&fail_e2fsck, fs::Permissions::from_mode(0o755)).unwrap();
    let mut fail_buf = Vec::new();
    let err = verify_ext4_image_verbose(Some(&fail_e2fsck), &img, Some(&mut fail_buf)).unwrap_err();
    assert!(err.is_oci(), "{err}");
    assert!(err.to_string().contains("e2fsck-corrupt-inode"), "{err}");
    assert!(
        String::from_utf8(fail_buf)
            .unwrap()
            .contains("e2fsck-corrupt-inode")
    );
}
