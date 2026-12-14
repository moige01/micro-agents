use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ma_cli::cli::context::{CliError, CliExitCode};
use ma_cli::cli::image::{
    ContainerEngine, ContainerRunner, ImageConvertArgs, ImageConvertReport, ImageSourceKind,
    convert_image_with_deps,
};
use ma_cli::cli::run_cli_with_exit;
use ma_workspace::block_builder::{
    ArchiveBlockBuilder, E2fsckStatus, extract_archive_image, find_mke2fs_binary,
};
use ma_workspace::oci::{OciCacheConfig, OciImageCache, OciPlatformSpec};
use tempfile::TempDir;

#[derive(Debug, Clone, PartialEq, Eq)]
struct BuildCall {
    engine: ContainerEngine,
    engine_bin: PathBuf,
    tag: String,
    platform: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExportCall {
    engine: ContainerEngine,
    engine_bin: PathBuf,
    image_ref: String,
    platform: Option<String>,
}

#[derive(Debug, Default)]
struct FakeContainerRunner {
    engines: BTreeMap<ContainerEngine, PathBuf>,
    env: BTreeMap<String, String>,
    tar_payload: Mutex<Vec<u8>>,
    build_calls: Mutex<Vec<BuildCall>>,
    export_calls: Mutex<Vec<ExportCall>>,
    removed_images: Mutex<Vec<String>>,
}

impl FakeContainerRunner {
    fn with_tar(tar_bytes: Vec<u8>) -> Self {
        let mut engines = BTreeMap::new();
        engines.insert(ContainerEngine::Docker, PathBuf::from("/usr/bin/docker"));
        Self {
            engines,
            env: BTreeMap::new(),
            tar_payload: Mutex::new(tar_bytes),
            build_calls: Mutex::new(Vec::new()),
            export_calls: Mutex::new(Vec::new()),
            removed_images: Mutex::new(Vec::new()),
        }
    }
}

impl ContainerRunner for FakeContainerRunner {
    fn find_engine_binary(&self, engine: ContainerEngine) -> Option<PathBuf> {
        self.engines.get(&engine).cloned()
    }

    fn env_var(&self, name: &str) -> Option<String> {
        self.env.get(name).cloned()
    }

    fn build_image(
        &self,
        engine: ContainerEngine,
        engine_bin: &Path,
        _context_dir: &Path,
        _dockerfile: Option<&Path>,
        tag: &str,
        platform: &OciPlatformSpec,
    ) -> Result<(), CliError> {
        self.build_calls.lock().unwrap().push(BuildCall {
            engine,
            engine_bin: engine_bin.to_path_buf(),
            tag: tag.to_owned(),
            platform: platform.to_string(),
        });
        Ok(())
    }

    fn export_image_tar(
        &self,
        engine: ContainerEngine,
        engine_bin: &Path,
        image_ref: &str,
        platform: Option<&OciPlatformSpec>,
        dest_tar: &Path,
    ) -> Result<(), CliError> {
        self.export_calls.lock().unwrap().push(ExportCall {
            engine,
            engine_bin: engine_bin.to_path_buf(),
            image_ref: image_ref.to_owned(),
            platform: platform.map(ToString::to_string),
        });
        fs::write(dest_tar, &*self.tar_payload.lock().unwrap())
            .map_err(|err| CliError::operational(format!("fake export write failed: {err}")))?;
        Ok(())
    }

    fn remove_image(&self, _engine_bin: &Path, image_ref: &str) {
        self.removed_images
            .lock()
            .unwrap()
            .push(image_ref.to_owned());
    }
}

enum TarEntrySpec<'a> {
    File(&'a str, &'a [u8], u32),
    Symlink(&'a str, &'a str),
    CharDev(&'a str),
}

fn make_rootfs_tar(entries: &[TarEntrySpec<'_>]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for entry in entries {
        let mut header = tar::Header::new_gnu();
        header.set_mtime(0);
        match entry {
            TarEntrySpec::File(path, data, mode) => {
                header.set_entry_type(tar::EntryType::Regular);
                header.set_mode(*mode);
                header.set_size(data.len() as u64);
                builder.append_data(&mut header, path, *data).unwrap();
            }
            TarEntrySpec::Symlink(path, target) => {
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_mode(0o777);
                header.set_size(0);
                builder.append_link(&mut header, path, target).unwrap();
            }
            TarEntrySpec::CharDev(path) => {
                header.set_entry_type(tar::EntryType::Char);
                header.set_mode(0o666);
                header.set_size(0);
                header.set_device_major(1).unwrap();
                header.set_device_minor(3).unwrap();
                builder
                    .append_data(&mut header, path, std::io::empty())
                    .unwrap();
            }
        }
    }
    builder.into_inner().unwrap()
}

fn valid_guest_rootfs_tar() -> Vec<u8> {
    make_rootfs_tar(&[
        TarEntrySpec::File("etc/ssl/certs/ca-certificates.crt", b"PEM\n", 0o644),
        TarEntrySpec::File(
            "etc/passwd",
            b"root:x:0:0:root:/root:/sbin/nologin\nagent:x:65532:65532:agent:/tmp:/sbin/nologin\n",
            0o644,
        ),
        TarEntrySpec::File("usr/local/bin/my-agent", b"#!/bin/sh\necho ok\n", 0o755),
        TarEntrySpec::File(".dockerenv", b"", 0o644),
        TarEntrySpec::File("run/.containerenv", b"", 0o644),
        TarEntrySpec::CharDev("dev/null"),
    ])
}

fn default_convert_args(input: impl Into<String>) -> ImageConvertArgs {
    ImageConvertArgs {
        input: input.into(),
        platform: Some("linux/amd64".to_owned()),
        output: None,
        force: false,
        tag: None,
        engine: None,
        from_tar: false,
        headroom: 35,
        strict: false,
    }
}

#[test]
fn converts_dockerfile_dir_using_runner_seam_and_strips_container_artifacts() {
    let tmp = TempDir::new().unwrap();
    let build_dir = tmp.path().join("my-agent");
    fs::create_dir_all(&build_dir).unwrap();
    fs::write(build_dir.join("Dockerfile"), "FROM scratch\n").unwrap();
    let runtime_dir = tmp.path().join("runtime");

    let runner = FakeContainerRunner::with_tar(valid_guest_rootfs_tar());
    let mut args = default_convert_args(build_dir.to_string_lossy().into_owned());
    args.tag = Some("local/my-agent:dev".to_owned());

    let report =
        convert_image_with_deps(&args, &runtime_dir, &runner, &ArchiveBlockBuilder, None).unwrap();

    assert_eq!(report.source_kind, ImageSourceKind::Dockerfile);
    assert_eq!(report.target_platform, "linux/amd64");
    assert_eq!(report.e2fsck_status, E2fsckStatus::Skipped);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert_eq!(
        report.manifest_image,
        format!("local/my-agent@sha256:{}", report.sha256)
    );
    assert_eq!(
        report.output_path,
        runtime_dir
            .join("images")
            .join(format!("{}.ext4", report.sha256))
    );
    assert!(report.output_path.is_file());

    let build_calls = runner.build_calls.lock().unwrap();
    assert_eq!(build_calls.len(), 1);
    assert_eq!(build_calls[0].tag, "local/my-agent:dev");
    assert_eq!(build_calls[0].platform, "linux/amd64");
    drop(build_calls);

    // Because --tag was explicitly provided, it should not be removed.
    assert!(runner.removed_images.lock().unwrap().is_empty());

    // Inspect the built image to confirm guest mountpoints exist and artifacts were stripped.
    let extracted = tmp.path().join("extracted");
    extract_archive_image(&report.output_path, &extracted).unwrap();
    for dir in [
        "workspace",
        "run",
        "tmp",
        "etc/micro-agents",
        "opt/micro-agents/bin",
    ] {
        assert!(extracted.join(dir).is_dir(), "missing mountpoint {dir}");
    }
    assert!(!extracted.join(".dockerenv").exists());
    assert!(!extracted.join("run/.containerenv").exists());
    assert!(!extracted.join("dev/null").exists());
}

#[test]
fn auto_detects_podman_over_wsl_mnt_docker_interop_and_honors_engine_override() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");

    let mut runner = FakeContainerRunner::with_tar(valid_guest_rootfs_tar());
    runner.engines.insert(
        ContainerEngine::Docker,
        PathBuf::from("/mnt/c/Program Files/Docker/docker.exe"),
    );
    runner
        .engines
        .insert(ContainerEngine::Podman, PathBuf::from("/usr/bin/podman"));

    let args = default_convert_args("local/opencode:dev");
    let report =
        convert_image_with_deps(&args, &runtime_dir, &runner, &ArchiveBlockBuilder, None).unwrap();
    assert_eq!(report.source_kind, ImageSourceKind::ImageRef);

    let exports = runner.export_calls.lock().unwrap();
    assert_eq!(exports.len(), 1);
    assert_eq!(exports[0].engine, ContainerEngine::Podman);
    assert_eq!(exports[0].engine_bin, PathBuf::from("/usr/bin/podman"));
    drop(exports);

    let mut forced = default_convert_args("local/opencode:dev");
    forced.engine = Some(ContainerEngine::Docker);
    convert_image_with_deps(&forced, &runtime_dir, &runner, &ArchiveBlockBuilder, None).unwrap();
    let exports = runner.export_calls.lock().unwrap();
    assert_eq!(exports[1].engine, ContainerEngine::Docker);
}

#[test]
fn output_overwrite_requires_force_and_default_digest_install_is_idempotent() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let tar_path = tmp.path().join("rootfs.tar");
    fs::write(&tar_path, valid_guest_rootfs_tar()).unwrap();

    let runner = FakeContainerRunner::default();
    let default_args = default_convert_args(tar_path.to_string_lossy().into_owned());
    let first = convert_image_with_deps(
        &default_args,
        &runtime_dir,
        &runner,
        &ArchiveBlockBuilder,
        None,
    )
    .unwrap();
    let second = convert_image_with_deps(
        &default_args,
        &runtime_dir,
        &runner,
        &ArchiveBlockBuilder,
        None,
    )
    .unwrap();
    assert_eq!(first.sha256, second.sha256);
    assert_eq!(first.output_path, second.output_path);

    let explicit_out = tmp.path().join("custom.ext4");
    fs::write(&explicit_out, b"existing").unwrap();
    let mut no_force = default_convert_args(tar_path.to_string_lossy().into_owned());
    no_force.output = Some(explicit_out.clone());
    let err = convert_image_with_deps(&no_force, &runtime_dir, &runner, &ArchiveBlockBuilder, None)
        .unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::AuthOrPolicy);
    assert_eq!(fs::read(&explicit_out).unwrap(), b"existing");

    no_force.force = true;
    let forced =
        convert_image_with_deps(&no_force, &runtime_dir, &runner, &ArchiveBlockBuilder, None)
            .unwrap();
    assert_eq!(forced.output_path, explicit_out);
    assert_eq!(forced.sha256, first.sha256);
}

#[test]
fn guest_contract_validation_warns_by_default_and_fails_with_exit_2_under_strict() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let incomplete_tar = tmp.path().join("incomplete.tar");
    fs::write(
        &incomplete_tar,
        make_rootfs_tar(&[TarEntrySpec::File("etc/readme.txt", b"hello", 0o644)]),
    )
    .unwrap();

    let runner = FakeContainerRunner::default();
    let warn_args = default_convert_args(incomplete_tar.to_string_lossy().into_owned());
    let report = convert_image_with_deps(
        &warn_args,
        &runtime_dir,
        &runner,
        &ArchiveBlockBuilder,
        None,
    )
    .unwrap();
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("ca-certificates.crt")),
        "{:?}",
        report.warnings
    );
    assert!(
        report.warnings.iter().any(|w| w.contains("/etc/passwd")),
        "{:?}",
        report.warnings
    );
    assert!(
        report.warnings.iter().any(|w| w.contains("PATH")),
        "{:?}",
        report.warnings
    );

    let mut strict_args = default_convert_args(incomplete_tar.to_string_lossy().into_owned());
    strict_args.strict = true;
    let err = convert_image_with_deps(
        &strict_args,
        &runtime_dir,
        &runner,
        &ArchiveBlockBuilder,
        None,
    )
    .unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
}

#[tokio::test]
async fn cli_rejects_context_and_integrates_with_oci_image_cache_when_mke2fs_available() {
    let tmp = TempDir::new().unwrap();
    let tar_path = tmp.path().join("agent-rootfs.tar");
    fs::write(&tar_path, valid_guest_rootfs_tar()).unwrap();

    let ctx_err = run_cli_with_exit([
        "micro-agents",
        "--context",
        "prod",
        "image",
        "convert",
        tar_path.to_str().unwrap(),
    ])
    .await
    .unwrap_err();
    assert_eq!(ctx_err.exit_code(), CliExitCode::Validation);

    // Existing --output without --force must exit 4 early (regardless of mke2fs availability).
    let existing_out = tmp.path().join("existing.ext4");
    fs::write(&existing_out, b"keep").unwrap();
    let overwrite_err = run_cli_with_exit([
        "micro-agents",
        "image",
        "convert",
        "--output",
        existing_out.to_str().unwrap(),
        tar_path.to_str().unwrap(),
    ])
    .await
    .unwrap_err();
    assert_eq!(overwrite_err.exit_code(), CliExitCode::AuthOrPolicy);

    if find_mke2fs_binary().is_none() {
        return;
    }

    let runtime_dir = tmp.path().join("runtime");
    let json_out = run_cli_with_exit([
        "micro-agents",
        "--json",
        "--runtime-dir",
        runtime_dir.to_str().unwrap(),
        "image",
        "convert",
        "--from-tar",
        "--tag",
        "local/custom-agent:dev",
        "--strict",
        tar_path.to_str().unwrap(),
    ])
    .await
    .unwrap();

    let report: ImageConvertReport = serde_json::from_str(&json_out).unwrap();
    assert_eq!(report.source_kind, ImageSourceKind::RootfsTar);
    assert_eq!(
        report.manifest_image,
        format!("local/custom-agent@sha256:{}", report.sha256)
    );
    assert!(report.output_path.is_file());

    // Pre-seeded <runtime_dir>/images/<sha256>.ext4 must produce a cache hit in OciImageCache::prepare.
    let cache = OciImageCache::new(OciCacheConfig::new(runtime_dir.join("images"))).unwrap();
    let prepared = cache.prepare(&report.manifest_image).await.unwrap();
    assert!(prepared.cache_hit);
    assert_eq!(prepared.image_path, report.output_path);
    assert_eq!(prepared.size_bytes, report.size_bytes);

    // Human-readable output also succeeds idempotently against the same digest-named image.
    let human_out = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        runtime_dir.to_str().unwrap(),
        "image",
        "convert",
        "--from-tar",
        "--tag",
        "local/custom-agent:dev",
        tar_path.to_str().unwrap(),
    ])
    .await
    .unwrap();
    assert!(
        human_out.contains("=== rootfs.ext4 ready ==="),
        "{human_out}"
    );
    assert!(
        human_out.contains("Manifest  : image: \"local/custom-agent@sha256:"),
        "{human_out}"
    );
}

#[test]
fn explicit_dockerfile_path_cleans_temp_tag_and_honors_container_cli_env() {
    let tmp = TempDir::new().unwrap();
    let ctx_dir = tmp.path().join("custom-ctx");
    fs::create_dir_all(&ctx_dir).unwrap();
    let df_path = ctx_dir.join("Dockerfile.agent");
    fs::write(&df_path, "FROM scratch\n").unwrap();
    let runtime_dir = tmp.path().join("runtime");

    let mut runner = FakeContainerRunner::with_tar(valid_guest_rootfs_tar());
    runner
        .engines
        .insert(ContainerEngine::Podman, PathBuf::from("/usr/bin/podman"));
    runner
        .env
        .insert("CONTAINER_CLI".to_owned(), "podman".to_owned());

    let args = default_convert_args(df_path.to_string_lossy().into_owned());
    let report =
        convert_image_with_deps(&args, &runtime_dir, &runner, &ArchiveBlockBuilder, None).unwrap();
    assert_eq!(report.source_kind, ImageSourceKind::Dockerfile);
    assert_eq!(
        report.manifest_image,
        format!("local/custom-ctx@sha256:{}", report.sha256)
    );

    let builds = runner.build_calls.lock().unwrap();
    assert_eq!(builds[0].engine, ContainerEngine::Podman);
    let temp_tag = &builds[0].tag;
    assert!(temp_tag.starts_with("micro-agents-build:"), "{temp_tag}");
    assert_eq!(
        runner.removed_images.lock().unwrap().as_slice(),
        std::slice::from_ref(temp_tag)
    );
}

#[test]
fn converts_oci_layout_dir_and_docker_save_archive() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");

    let layer = valid_guest_rootfs_tar();
    let layer_hex = {
        use sha2::Digest as _;
        hex::encode(sha2::Sha256::digest(&layer))
    };
    let manifest_bytes = serde_json::json!({
        "schemaVersion": 2,
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": format!("sha256:{layer_hex}"),
            "size": layer.len(),
        }]
    })
    .to_string()
    .into_bytes();
    let manifest_hex = {
        use sha2::Digest as _;
        hex::encode(sha2::Sha256::digest(&manifest_bytes))
    };
    let layout_dir = tmp.path().join("oci-layout-dir");
    let blobs_dir = layout_dir.join("blobs/sha256");
    fs::create_dir_all(&blobs_dir).unwrap();
    fs::write(
        layout_dir.join("oci-layout"),
        r#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(blobs_dir.join(&layer_hex), &layer).unwrap();
    fs::write(blobs_dir.join(&manifest_hex), &manifest_bytes).unwrap();
    fs::write(
        layout_dir.join("index.json"),
        serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{manifest_hex}"),
                "size": manifest_bytes.len(),
                "platform": { "os": "linux", "architecture": "amd64" },
                "annotations": { "org.opencontainers.image.ref.name": "local/layout-agent:v1" }
            }]
        })
        .to_string(),
    )
    .unwrap();

    let runner = FakeContainerRunner::default();
    let layout_report = convert_image_with_deps(
        &default_convert_args(layout_dir.to_string_lossy().into_owned()),
        &runtime_dir,
        &runner,
        &ArchiveBlockBuilder,
        None,
    )
    .unwrap();
    assert_eq!(layout_report.source_kind, ImageSourceKind::OciLayout);
    assert_eq!(
        layout_report.manifest_image,
        format!("local/layout-agent@sha256:{}", layout_report.sha256)
    );

    let mut save_builder = tar::Builder::new(Vec::new());
    let save_manifest = serde_json::json!([{
        "Config": "cfg.json",
        "RepoTags": ["ghcr.io/acme/saved:1.0"],
        "Layers": ["l1/layer.tar"]
    }])
    .to_string()
    .into_bytes();
    for (name, data) in [
        ("manifest.json", save_manifest.as_slice()),
        ("l1/layer.tar", layer.as_slice()),
    ] {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_mode(0o644);
        h.set_size(data.len() as u64);
        save_builder.append_data(&mut h, name, data).unwrap();
    }
    let save_tar = tmp.path().join("save.tar");
    fs::write(&save_tar, save_builder.into_inner().unwrap()).unwrap();
    let save_report = convert_image_with_deps(
        &default_convert_args(save_tar.to_string_lossy().into_owned()),
        &runtime_dir,
        &runner,
        &ArchiveBlockBuilder,
        None,
    )
    .unwrap();
    assert_eq!(save_report.source_kind, ImageSourceKind::DockerSave);
    assert_eq!(
        save_report.manifest_image,
        format!("ghcr.io/acme/saved@sha256:{}", save_report.sha256)
    );
}

#[test]
fn maps_validation_and_operational_error_exit_codes() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let tar_path = tmp.path().join("agent.tar");
    fs::write(&tar_path, valid_guest_rootfs_tar()).unwrap();
    let runner = FakeContainerRunner::default();

    let bad_platform = ImageConvertArgs {
        platform: Some("not-a-platform".to_owned()),
        ..default_convert_args(tar_path.to_string_lossy().into_owned())
    };
    assert_eq!(
        convert_image_with_deps(
            &bad_platform,
            &runtime_dir,
            &runner,
            &ArchiveBlockBuilder,
            None
        )
        .unwrap_err()
        .exit_code(),
        CliExitCode::Validation
    );

    let missing_file = default_convert_args("./does-not-exist.tar");
    assert_eq!(
        convert_image_with_deps(
            &missing_file,
            &runtime_dir,
            &runner,
            &ArchiveBlockBuilder,
            None
        )
        .unwrap_err()
        .exit_code(),
        CliExitCode::Validation
    );

    let empty_dir = tmp.path().join("empty");
    fs::create_dir_all(&empty_dir).unwrap();
    let empty_dir_args = default_convert_args(empty_dir.to_string_lossy().into_owned());
    assert_eq!(
        convert_image_with_deps(
            &empty_dir_args,
            &runtime_dir,
            &runner,
            &ArchiveBlockBuilder,
            None
        )
        .unwrap_err()
        .exit_code(),
        CliExitCode::Validation
    );

    let no_engine = default_convert_args("local/no-engine:dev");
    assert_eq!(
        convert_image_with_deps(
            &no_engine,
            &runtime_dir,
            &runner,
            &ArchiveBlockBuilder,
            None
        )
        .unwrap_err()
        .exit_code(),
        CliExitCode::Operational
    );
}

#[test]
fn warns_when_ca_certs_or_path_binary_are_not_world_accessible() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let rootfs_tar = tmp.path().join("perms.tar");
    fs::write(
        &rootfs_tar,
        make_rootfs_tar(&[
            TarEntrySpec::File("etc/ssl/certs/ca-certificates.crt", b"PEM\n", 0o600),
            TarEntrySpec::File(
                "etc/passwd",
                b"root:x:0:0:root:/root:/sbin/nologin\n",
                0o644,
            ),
            TarEntrySpec::File("usr/local/bin/agent", b"#!/bin/sh\n", 0o700),
        ]),
    )
    .unwrap();

    let runner = FakeContainerRunner::default();
    let report = convert_image_with_deps(
        &default_convert_args(rootfs_tar.to_string_lossy().into_owned()),
        &runtime_dir,
        &runner,
        &ArchiveBlockBuilder,
        None,
    )
    .unwrap();
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("not world-readable")),
        "{:?}",
        report.warnings
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("no non-root executable")),
        "{:?}",
        report.warnings
    );

    // A dangling symlink in /usr/local/bin must NOT satisfy the PATH executable check,
    // whereas a valid guest-absolute symlink to a 0o755 target must pass.
    let dangling_tar = tmp.path().join("dangling.tar");
    fs::write(
        &dangling_tar,
        make_rootfs_tar(&[
            TarEntrySpec::File("etc/ssl/certs/ca-certificates.crt", b"PEM\n", 0o644),
            TarEntrySpec::File(
                "etc/passwd",
                b"root:x:0:0:root:/root:/sbin/nologin\n",
                0o644,
            ),
            TarEntrySpec::Symlink("usr/local/bin/agent", "../../../opt/missing/agent"),
        ]),
    )
    .unwrap();
    let dangling_report = convert_image_with_deps(
        &default_convert_args(dangling_tar.to_string_lossy().into_owned()),
        &runtime_dir,
        &runner,
        &ArchiveBlockBuilder,
        None,
    )
    .unwrap();
    assert!(
        dangling_report
            .warnings
            .iter()
            .any(|w| w.contains("no non-root executable")),
        "{:?}",
        dangling_report.warnings
    );

    let linked_tar = tmp.path().join("linked.tar");
    fs::write(
        &linked_tar,
        make_rootfs_tar(&[
            TarEntrySpec::File("etc/ssl/certs/ca-certificates.crt", b"PEM\n", 0o644),
            TarEntrySpec::File(
                "etc/passwd",
                b"root:x:0:0:root:/root:/sbin/nologin\n",
                0o644,
            ),
            TarEntrySpec::File("opt/agent/bin/agent", b"#!/bin/sh\n", 0o755),
            TarEntrySpec::Symlink("usr/local/bin/agent", "../../../opt/agent/bin/agent"),
        ]),
    )
    .unwrap();
    let linked_report = convert_image_with_deps(
        &default_convert_args(linked_tar.to_string_lossy().into_owned()),
        &runtime_dir,
        &runner,
        &ArchiveBlockBuilder,
        None,
    )
    .unwrap();
    assert!(
        linked_report.warnings.is_empty(),
        "{:?}",
        linked_report.warnings
    );
}
