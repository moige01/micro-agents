use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use ma_cli::cli::assets::{
    AssetDiscoveryEnvironment, AssetsInitArgs, AssetsInitReport, UrlMode, generate_assets_manifest,
};
use ma_cli::cli::context::CliExitCode;
use ma_cli::cli::init::{
    ASSET_CHECKSUMS_FILENAME, AssetChecksumsFile, AssetManifest, InitReport, TargetPlatform,
};
use ma_cli::cli::run_cli_with_exit;
use tempfile::TempDir;
use tokio::process::Command;
use url::Url;

const MICRO_AGENTS_BIN: &str = env!("CARGO_BIN_EXE_micro-agents");

#[derive(Debug, Default)]
struct FakeDiscoveryEnv {
    path_bins: BTreeMap<String, PathBuf>,
    exe_dir: Option<PathBuf>,
}

impl AssetDiscoveryEnvironment for FakeDiscoveryEnv {
    fn find_in_path(&self, name: &str) -> Option<PathBuf> {
        self.path_bins.get(name).cloned()
    }

    fn current_exe_dir(&self) -> Option<PathBuf> {
        self.exe_dir.clone()
    }
}

fn default_args(output: PathBuf) -> AssetsInitArgs {
    AssetsInitArgs {
        platform: Some(TargetPlatform::Linux),
        search_dirs: Vec::new(),
        firecracker: None,
        jailer: None,
        vmlinux: None,
        initramfs: None,
        vz_helper: None,
        url_mode: None,
        base_url: None,
        allow_partial: false,
        output,
        force: false,
        manifest_version: None,
    }
}

#[test]
fn linux_discovers_required_assets_in_order_and_silently_omits_missing_jailer() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    // Use NIST FIPS 180-4 SHA-256 test vectors for independent digest assertions.
    fs::write(dir.join("firecracker"), b"abc").unwrap();
    fs::write(dir.join("vmlinux"), b"").unwrap();
    fs::write(
        dir.join("initramfs.cpio.gz"),
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
    )
    .unwrap();

    let output = dir.join("assets.json");
    let mut args = default_args(output.clone());
    args.search_dirs = vec![dir.to_path_buf()];

    let report = generate_assets_manifest(&args, &FakeDiscoveryEnv::default())
        .expect("linux discovery should succeed without optional jailer");

    assert_eq!(report.platform, TargetPlatform::Linux);
    assert_eq!(report.output_path, output);
    assert_eq!(report.missing_assets, Vec::<String>::new());
    assert_eq!(report.manifest.version, env!("CARGO_PKG_VERSION"));

    let names: Vec<&str> = report
        .manifest
        .assets
        .iter()
        .map(|a| a.name.as_str())
        .collect();
    assert_eq!(names, vec!["firecracker", "vmlinux", "initramfs.cpio.gz"]);

    assert_eq!(
        report.manifest.assets[0].sha256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        report.manifest.assets[1].sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        report.manifest.assets[2].sha256,
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert!(report.manifest.assets[0].executable);
    assert!(!report.manifest.assets[1].executable);
    assert!(!report.manifest.assets[2].executable);
    assert_eq!(report.manifest.assets[0].url, "firecracker");
    assert_eq!(report.manifest.assets[1].url, "vmlinux");
    assert_eq!(report.manifest.assets[2].url, "initramfs.cpio.gz");
    for spec in &report.manifest.assets {
        assert_eq!(spec.platform, Some(TargetPlatform::Linux));
    }
    assert_eq!(report.sources["firecracker"], dir.join("firecracker"));
    assert_eq!(report.sources["vmlinux"], dir.join("vmlinux"));
    assert_eq!(
        report.sources["initramfs.cpio.gz"],
        dir.join("initramfs.cpio.gz")
    );

    // Written JSON file must deserialize into the exact same AssetManifest.
    let on_disk: AssetManifest =
        serde_json::from_str(&fs::read_to_string(&output).unwrap()).unwrap();
    assert_eq!(on_disk, report.manifest);
}

#[test]
fn linux_includes_optional_jailer_in_deterministic_order_when_found_on_path() {
    let tmp = TempDir::new().unwrap();
    let assets_dir = tmp.path().join("assets");
    let path_bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&assets_dir).unwrap();
    fs::create_dir_all(&path_bin_dir).unwrap();

    fs::write(assets_dir.join("vmlinux"), b"vmlinux").unwrap();
    fs::write(assets_dir.join("initramfs.cpio.gz"), b"initramfs").unwrap();
    let fc_path = path_bin_dir.join("firecracker");
    let jailer_path = path_bin_dir.join("jailer");
    fs::write(&fc_path, b"fc").unwrap();
    fs::write(&jailer_path, b"jailer").unwrap();

    let mut env = FakeDiscoveryEnv::default();
    env.path_bins
        .insert("firecracker".to_owned(), fc_path.clone());
    env.path_bins
        .insert("jailer".to_owned(), jailer_path.clone());

    let output = tmp.path().join("assets.json");
    let mut args = default_args(output);
    args.search_dirs = vec![assets_dir];

    let report = generate_assets_manifest(&args, &env)
        .expect("linux discovery should pick up firecracker and jailer from PATH");

    let names: Vec<&str> = report
        .manifest
        .assets
        .iter()
        .map(|a| a.name.as_str())
        .collect();
    assert_eq!(
        names,
        vec!["firecracker", "jailer", "vmlinux", "initramfs.cpio.gz"]
    );
    assert!(report.manifest.assets[0].executable);
    assert!(report.manifest.assets[1].executable);
    assert!(!report.manifest.assets[2].executable);
    assert!(!report.manifest.assets[3].executable);
    assert_eq!(report.sources["firecracker"], fc_path);
    assert_eq!(report.sources["jailer"], jailer_path);
}

#[test]
fn macos_discovers_vz_helper_via_exe_sibling_fallback_and_required_guest_assets() {
    let tmp = TempDir::new().unwrap();
    let search_dir = tmp.path().join("guest");
    let exe_dir = tmp.path().join("exe-bin");
    fs::create_dir_all(&search_dir).unwrap();
    fs::create_dir_all(&exe_dir).unwrap();

    let vz_helper = exe_dir.join("micro-agents-vz-helper");
    fs::write(&vz_helper, b"vz-helper-macho").unwrap();
    fs::write(search_dir.join("vmlinux"), b"arm64-vmlinux").unwrap();
    fs::write(search_dir.join("initramfs.cpio.gz"), b"arm64-initramfs").unwrap();

    let env = FakeDiscoveryEnv {
        path_bins: BTreeMap::new(),
        exe_dir: Some(exe_dir),
    };

    let output = tmp.path().join("assets.json");
    let mut args = default_args(output);
    args.platform = Some(TargetPlatform::Macos);
    args.search_dirs = vec![search_dir];

    let report = generate_assets_manifest(&args, &env)
        .expect("macos discovery should find vz-helper in exe sibling dir");

    let names: Vec<&str> = report
        .manifest
        .assets
        .iter()
        .map(|a| a.name.as_str())
        .collect();
    assert_eq!(
        names,
        vec!["micro-agents-vz-helper", "vmlinux", "initramfs.cpio.gz"]
    );
    assert!(report.manifest.assets[0].executable);
    assert!(!report.manifest.assets[1].executable);
    assert!(!report.manifest.assets[2].executable);
    for spec in &report.manifest.assets {
        assert_eq!(spec.platform, Some(TargetPlatform::Macos));
    }
    assert_eq!(report.sources["micro-agents-vz-helper"], vz_helper);
}

#[test]
fn discovery_priority_enforces_override_then_search_dirs_in_order_then_fallback_and_exact_names() {
    let tmp = TempDir::new().unwrap();
    let dir1 = tmp.path().join("dir1");
    let dir2 = tmp.path().join("dir2");
    let override_dir = tmp.path().join("overrides");
    let path_dir = tmp.path().join("path-bin");
    for d in [&dir1, &dir2, &override_dir, &path_dir] {
        fs::create_dir_all(d).unwrap();
    }

    // Override has non-canonical filename for vmlinux -> must win and emit canonical name "vmlinux".
    let override_vmlinux = override_dir.join("vmlinux-6.1.155");
    fs::write(&override_vmlinux, b"override-kernel").unwrap();

    // dir1 has:
    // - firecracker (must beat dir2 and PATH)
    // - a DIRECTORY named initramfs.cpio.gz (must be skipped in favor of dir2 file)
    // - non-canonical vmlinux-6.1.155 (must never match in search-dir)
    fs::write(dir1.join("firecracker"), b"fc-dir1").unwrap();
    fs::create_dir_all(dir1.join("initramfs.cpio.gz")).unwrap();
    fs::write(dir1.join("vmlinux-6.1.155"), b"wrong-kernel").unwrap();

    // dir2 has:
    // - firecracker (must lose to dir1)
    // - initramfs.cpio.gz (must win over dir1's directory and PATH)
    // - vmlinux (must lose to explicit override)
    fs::write(dir2.join("firecracker"), b"fc-dir2").unwrap();
    fs::write(dir2.join("initramfs.cpio.gz"), b"initramfs-dir2").unwrap();
    fs::write(dir2.join("vmlinux"), b"kernel-dir2").unwrap();

    // PATH has firecracker (must lose to dir1) and jailer (must be discovered via fallback).
    let path_fc = path_dir.join("firecracker");
    let path_jailer = path_dir.join("jailer");
    fs::write(&path_fc, b"fc-path").unwrap();
    fs::write(&path_jailer, b"jailer-path").unwrap();

    let mut env = FakeDiscoveryEnv::default();
    env.path_bins.insert("firecracker".to_owned(), path_fc);
    env.path_bins
        .insert("jailer".to_owned(), path_jailer.clone());

    let output = tmp.path().join("assets.json");
    let mut args = default_args(output);
    args.search_dirs = vec![dir1.clone(), dir2.clone()];
    args.vmlinux = Some(override_vmlinux.clone());

    let report = generate_assets_manifest(&args, &env).expect("priority discovery should succeed");

    assert_eq!(report.sources["firecracker"], dir1.join("firecracker"));
    assert_eq!(report.sources["jailer"], path_jailer);
    assert_eq!(report.sources["vmlinux"], override_vmlinux);
    assert_eq!(
        report.sources["initramfs.cpio.gz"],
        dir2.join("initramfs.cpio.gz")
    );

    let vmlinux_spec = report
        .manifest
        .assets
        .iter()
        .find(|s| s.name == "vmlinux")
        .expect("canonical vmlinux spec must exist");
    assert_eq!(vmlinux_spec.name, "vmlinux");
}

#[test]
fn url_modes_handle_auto_relative_file_and_base_url_correctly() {
    let tmp = TempDir::new().unwrap();
    let out_dir = tmp.path().join("bundle");
    let other_dir = tmp.path().join("external");
    fs::create_dir_all(&out_dir).unwrap();
    fs::create_dir_all(&other_dir).unwrap();

    // Co-located non-canonical vmlinux + co-located firecracker + non-co-located initramfs.
    let colocated_fc = out_dir.join("firecracker");
    let colocated_vmlinux = out_dir.join("vmlinux-6.1.155");
    let external_initramfs = other_dir.join("initramfs.cpio.gz");
    fs::write(&colocated_fc, b"fc").unwrap();
    fs::write(&colocated_vmlinux, b"kernel").unwrap();
    fs::write(&external_initramfs, b"initramfs").unwrap();

    // 1. Auto mode (default): co-located uses actual filename, external uses file:// URL.
    let auto_out = out_dir.join("auto.json");
    let mut auto_args = default_args(auto_out);
    auto_args.search_dirs = vec![out_dir.clone(), other_dir.clone()];
    auto_args.vmlinux = Some(colocated_vmlinux.clone());
    let auto_report = generate_assets_manifest(&auto_args, &FakeDiscoveryEnv::default()).unwrap();
    assert_eq!(auto_report.manifest.assets[0].url, "firecracker");
    assert_eq!(auto_report.manifest.assets[1].name, "vmlinux");
    assert_eq!(auto_report.manifest.assets[1].url, "vmlinux-6.1.155");
    assert!(auto_report.manifest.assets[2].url.starts_with("file://"));
    let parsed_initramfs = Url::parse(&auto_report.manifest.assets[2].url)
        .unwrap()
        .to_file_path()
        .unwrap();
    assert_eq!(
        fs::canonicalize(&parsed_initramfs).unwrap(),
        fs::canonicalize(&external_initramfs).unwrap()
    );

    // 2. Relative mode: always emits canonical asset names.
    let rel_out = out_dir.join("relative.json");
    let mut rel_args = default_args(rel_out);
    rel_args.search_dirs = vec![out_dir.clone(), other_dir.clone()];
    rel_args.vmlinux = Some(colocated_vmlinux.clone());
    rel_args.url_mode = Some(UrlMode::Relative);
    let rel_report = generate_assets_manifest(&rel_args, &FakeDiscoveryEnv::default()).unwrap();
    assert_eq!(rel_report.manifest.assets[0].url, "firecracker");
    assert_eq!(rel_report.manifest.assets[1].url, "vmlinux");
    assert_eq!(rel_report.manifest.assets[2].url, "initramfs.cpio.gz");

    // 3. File mode: always emits file:// URLs even when co-located.
    let file_out = out_dir.join("file.json");
    let mut file_args = default_args(file_out);
    file_args.search_dirs = vec![out_dir.clone(), other_dir.clone()];
    file_args.vmlinux = Some(colocated_vmlinux.clone());
    file_args.url_mode = Some(UrlMode::File);
    let file_report = generate_assets_manifest(&file_args, &FakeDiscoveryEnv::default()).unwrap();
    for spec in &file_report.manifest.assets {
        assert!(
            spec.url.starts_with("file://"),
            "expected file:// URL for {}, got {}",
            spec.name,
            spec.url
        );
    }

    // 4. Base URL mode: trims trailing slashes and joins canonical asset names.
    let base_out = out_dir.join("base.json");
    let mut base_args = default_args(base_out);
    base_args.search_dirs = vec![out_dir, other_dir];
    base_args.vmlinux = Some(colocated_vmlinux);
    base_args.base_url = Some("https://releases.example.com/v1///".to_owned());
    let base_report = generate_assets_manifest(&base_args, &FakeDiscoveryEnv::default()).unwrap();
    assert_eq!(
        base_report.manifest.assets[0].url,
        "https://releases.example.com/v1/firecracker"
    );
    assert_eq!(
        base_report.manifest.assets[1].url,
        "https://releases.example.com/v1/vmlinux"
    );
    assert_eq!(
        base_report.manifest.assets[2].url,
        "https://releases.example.com/v1/initramfs.cpio.gz"
    );
}

#[test]
fn missing_required_assets_fail_with_exit_1_writing_nothing_and_allow_partial_behavior() {
    let tmp = TempDir::new().unwrap();
    let search_dir = tmp.path().join("partial");
    fs::create_dir_all(&search_dir).unwrap();
    fs::write(search_dir.join("vmlinux"), b"only-kernel").unwrap();

    let output = tmp.path().join("nested").join("assets.json");
    let mut args = default_args(output.clone());
    args.search_dirs = vec![search_dir.clone()];

    // Default mode: missing required assets fail with Operational (1) and write nothing.
    let err = generate_assets_manifest(&args, &FakeDiscoveryEnv::default())
        .expect_err("missing required assets must fail without --allow-partial");
    assert_eq!(err.exit_code(), CliExitCode::Operational);
    let msg = err.to_string();
    assert!(
        msg.contains("firecracker"),
        "error must list firecracker: {msg}"
    );
    assert!(
        msg.contains("initramfs.cpio.gz"),
        "error must list initramfs.cpio.gz: {msg}"
    );
    assert!(
        msg.contains(&search_dir.display().to_string()),
        "error must include searched dir: {msg}"
    );
    assert!(
        msg.contains("PATH"),
        "error must mention PATH fallback: {msg}"
    );
    assert!(!output.exists(), "must not create output file on failure");
    assert!(
        !output.parent().unwrap().exists(),
        "must not create output parent directories on failure"
    );

    // With --allow-partial: succeeds with discovered asset and records missing required assets.
    args.allow_partial = true;
    let report = generate_assets_manifest(&args, &FakeDiscoveryEnv::default())
        .expect("--allow-partial should succeed when at least one asset is found");
    assert_eq!(report.manifest.assets.len(), 1);
    assert_eq!(report.manifest.assets[0].name, "vmlinux");
    assert_eq!(
        report.missing_assets,
        vec!["firecracker".to_owned(), "initramfs.cpio.gz".to_owned()]
    );
    assert!(output.is_file());

    // Even with --allow-partial, finding zero assets fails with Operational (1) and writes nothing.
    let empty_dir = tmp.path().join("empty");
    fs::create_dir_all(&empty_dir).unwrap();
    let zero_out = tmp.path().join("zero").join("assets.json");
    let mut zero_args = default_args(zero_out.clone());
    zero_args.search_dirs = vec![empty_dir];
    zero_args.allow_partial = true;
    let zero_err = generate_assets_manifest(&zero_args, &FakeDiscoveryEnv::default())
        .expect_err("zero discovered assets must fail even with --allow-partial");
    assert_eq!(zero_err.exit_code(), CliExitCode::Operational);
    assert!(!zero_out.exists());
}

#[test]
fn overwrite_protection_exits_4_without_force_and_replaces_with_force() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("firecracker"), b"fc").unwrap();
    fs::write(dir.join("vmlinux"), b"kernel").unwrap();
    fs::write(dir.join("initramfs.cpio.gz"), b"initramfs").unwrap();

    let output = dir.join("assets.json");
    let original_bytes = b"{\"sentinel\":\"keep-me\"}";
    fs::write(&output, original_bytes).unwrap();

    let mut args = default_args(output.clone());
    args.search_dirs = vec![dir.to_path_buf()];
    args.manifest_version = Some("9.9.9".to_owned());

    let err = generate_assets_manifest(&args, &FakeDiscoveryEnv::default())
        .expect_err("existing output without --force must fail");
    assert_eq!(err.exit_code(), CliExitCode::AuthOrPolicy);
    assert_eq!(fs::read(&output).unwrap(), original_bytes);

    args.force = true;
    let report = generate_assets_manifest(&args, &FakeDiscoveryEnv::default())
        .expect("--force must replace existing output");
    assert_eq!(report.manifest.version, "9.9.9");
    let on_disk: AssetManifest =
        serde_json::from_str(&fs::read_to_string(&output).unwrap()).unwrap();
    assert_eq!(on_disk.version, "9.9.9");
}

#[test]
fn upfront_validation_rejects_invalid_inputs_with_exit_2_and_writes_nothing() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let valid_file = dir.join("vmlinux");
    fs::write(&valid_file, b"kernel").unwrap();
    fs::write(dir.join("firecracker"), b"fc").unwrap();
    fs::write(dir.join("initramfs.cpio.gz"), b"initramfs").unwrap();

    // 1. Platform-mismatched override flags.
    let mut bad_linux = default_args(dir.join("out1.json"));
    bad_linux.platform = Some(TargetPlatform::Linux);
    bad_linux.vz_helper = Some(valid_file.clone());
    assert_eq!(
        generate_assets_manifest(&bad_linux, &FakeDiscoveryEnv::default())
            .unwrap_err()
            .exit_code(),
        CliExitCode::Validation
    );

    let mut bad_macos_fc = default_args(dir.join("out2.json"));
    bad_macos_fc.platform = Some(TargetPlatform::Macos);
    bad_macos_fc.firecracker = Some(valid_file.clone());
    assert_eq!(
        generate_assets_manifest(&bad_macos_fc, &FakeDiscoveryEnv::default())
            .unwrap_err()
            .exit_code(),
        CliExitCode::Validation
    );

    let mut bad_macos_jailer = default_args(dir.join("out3.json"));
    bad_macos_jailer.platform = Some(TargetPlatform::Macos);
    bad_macos_jailer.jailer = Some(valid_file.clone());
    assert_eq!(
        generate_assets_manifest(&bad_macos_jailer, &FakeDiscoveryEnv::default())
            .unwrap_err()
            .exit_code(),
        CliExitCode::Validation
    );

    // 2. Nonexistent explicit override (including optional --jailer) and directory as override.
    let mut missing_jailer = default_args(dir.join("out4.json"));
    missing_jailer.search_dirs = vec![dir.to_path_buf()];
    missing_jailer.jailer = Some(dir.join("does-not-exist"));
    assert_eq!(
        generate_assets_manifest(&missing_jailer, &FakeDiscoveryEnv::default())
            .unwrap_err()
            .exit_code(),
        CliExitCode::Validation
    );

    let mut dir_as_override = default_args(dir.join("out5.json"));
    dir_as_override.vmlinux = Some(dir.to_path_buf());
    assert_eq!(
        generate_assets_manifest(&dir_as_override, &FakeDiscoveryEnv::default())
            .unwrap_err()
            .exit_code(),
        CliExitCode::Validation
    );

    // 3. Nonexistent and non-directory --search-dir.
    let mut bad_search_missing = default_args(dir.join("out6.json"));
    bad_search_missing.search_dirs = vec![dir.join("no-such-dir")];
    assert_eq!(
        generate_assets_manifest(&bad_search_missing, &FakeDiscoveryEnv::default())
            .unwrap_err()
            .exit_code(),
        CliExitCode::Validation
    );

    let mut bad_search_file = default_args(dir.join("out7.json"));
    bad_search_file.search_dirs = vec![valid_file];
    assert_eq!(
        generate_assets_manifest(&bad_search_file, &FakeDiscoveryEnv::default())
            .unwrap_err()
            .exit_code(),
        CliExitCode::Validation
    );

    // 4. Blank --manifest-version and --base-url.
    let mut blank_version = default_args(dir.join("out8.json"));
    blank_version.search_dirs = vec![dir.to_path_buf()];
    blank_version.manifest_version = Some("   ".to_owned());
    assert_eq!(
        generate_assets_manifest(&blank_version, &FakeDiscoveryEnv::default())
            .unwrap_err()
            .exit_code(),
        CliExitCode::Validation
    );

    let mut blank_base_url = default_args(dir.join("out9.json"));
    blank_base_url.search_dirs = vec![dir.to_path_buf()];
    blank_base_url.base_url = Some(" \t ".to_owned());
    assert_eq!(
        generate_assets_manifest(&blank_base_url, &FakeDiscoveryEnv::default())
            .unwrap_err()
            .exit_code(),
        CliExitCode::Validation
    );

    // 5. Mutually exclusive --base-url and --url-mode.
    let mut both_url_flags = default_args(dir.join("out10.json"));
    both_url_flags.search_dirs = vec![dir.to_path_buf()];
    both_url_flags.url_mode = Some(UrlMode::Relative);
    both_url_flags.base_url = Some("https://example.com".to_owned());
    assert_eq!(
        generate_assets_manifest(&both_url_flags, &FakeDiscoveryEnv::default())
            .unwrap_err()
            .exit_code(),
        CliExitCode::Validation
    );

    for i in 1..=10 {
        assert!(!dir.join(format!("out{i}.json")).exists());
    }
}

#[tokio::test]
async fn cli_never_searches_runtime_dir_assets_and_rejects_conflicting_url_flags() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let runtime_assets = runtime_dir.join("assets");
    fs::create_dir_all(&runtime_assets).unwrap();
    fs::write(runtime_assets.join("firecracker"), b"rt-fc").unwrap();
    fs::write(runtime_assets.join("vmlinux"), b"rt-kernel").unwrap();
    fs::write(runtime_assets.join("initramfs.cpio.gz"), b"rt-initramfs").unwrap();

    // Empty search dir + populated <runtime_dir>/assets must NOT find assets from <runtime_dir>/assets.
    let empty_search = tmp.path().join("empty-search");
    fs::create_dir_all(&empty_search).unwrap();
    let denied_out = tmp.path().join("should-not-exist.json");
    let err = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        runtime_dir.to_str().unwrap(),
        "--config",
        tmp.path()
            .join("nonexistent-runtime.toml")
            .to_str()
            .unwrap(),
        "assets",
        "init",
        "--platform",
        "linux",
        "--search-dir",
        empty_search.to_str().unwrap(),
        "--output",
        denied_out.to_str().unwrap(),
    ])
    .await
    .expect_err("<runtime_dir>/assets must never be implicitly searched");
    assert_eq!(err.exit_code(), CliExitCode::Operational);
    assert!(!denied_out.exists());

    // Mutually exclusive --base-url and --url-mode rejected via CLI with exit code 2.
    let conflict_err = run_cli_with_exit([
        "micro-agents",
        "assets",
        "init",
        "--platform",
        "linux",
        "--url-mode",
        "relative",
        "--base-url",
        "https://example.com",
    ])
    .await
    .expect_err("combining --url-mode and --base-url must fail");
    assert_eq!(conflict_err.exit_code(), CliExitCode::Validation);
}

#[tokio::test]
async fn cli_runs_offline_and_formats_human_and_json_output() {
    let tmp = TempDir::new().unwrap();
    let partial_dir = tmp.path().join("partial-src");
    fs::create_dir_all(&partial_dir).unwrap();
    fs::write(partial_dir.join("vmlinux"), b"abc").unwrap();
    let human_out = tmp.path().join("human").join("assets.json");

    let human_text = run_cli_with_exit([
        "micro-agents",
        "--config",
        tmp.path()
            .join("nonexistent-runtime.toml")
            .to_str()
            .unwrap(),
        "assets",
        "init",
        "--platform",
        "linux",
        "--search-dir",
        partial_dir.to_str().unwrap(),
        "--allow-partial",
        "--manifest-version",
        "1.2.3",
        "--output",
        human_out.to_str().unwrap(),
    ])
    .await
    .expect("offline human-formatted assets init should succeed");

    assert!(human_text.contains(&human_out.display().to_string()));
    assert!(human_text.contains("1.2.3"));
    assert!(human_text.contains("linux"));
    assert!(human_text.contains("vmlinux"));
    assert!(
        human_text.contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert!(human_text.contains(&partial_dir.join("vmlinux").display().to_string()));
    assert!(human_text.contains("firecracker"));
    assert!(human_text.contains("initramfs.cpio.gz"));

    // `--json` output emits pretty-printed AssetsInitReport with all required keys.
    let json_out = tmp.path().join("json").join("assets.json");
    let json_text = run_cli_with_exit([
        "micro-agents",
        "--json",
        "assets",
        "init",
        "--platform",
        "linux",
        "--search-dir",
        partial_dir.to_str().unwrap(),
        "--allow-partial",
        "--manifest-version",
        "1.2.3",
        "--output",
        json_out.to_str().unwrap(),
    ])
    .await
    .expect("offline json-formatted assets init should succeed");

    let raw_json: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    for key in [
        "output_path",
        "platform",
        "manifest",
        "sources",
        "missing_assets",
    ] {
        assert!(raw_json.get(key).is_some(), "missing JSON key '{key}'");
    }
    let parsed_report: AssetsInitReport = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed_report.output_path, json_out);
    assert_eq!(parsed_report.platform, TargetPlatform::Linux);
    assert_eq!(parsed_report.manifest.version, "1.2.3");
    assert_eq!(
        parsed_report.sources["vmlinux"],
        partial_dir.join("vmlinux")
    );
    assert_eq!(
        parsed_report.missing_assets,
        vec!["firecracker".to_owned(), "initramfs.cpio.gz".to_owned()]
    );
}

#[tokio::test]
async fn round_trip_linux_auto_manifest_is_installed_and_verified_by_init() {
    let tmp = TempDir::new().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    let external_dir = tmp.path().join("external");
    fs::create_dir_all(&bundle_dir).unwrap();
    fs::create_dir_all(&external_dir).unwrap();

    let fc_bytes = b"#!/bin/sh\necho firecracker\n";
    let jailer_bytes = b"#!/bin/sh\necho jailer\n";
    let kernel_bytes = b"linux-vmlinux-6.1.155-payload";
    let initramfs_bytes = b"initramfs-cpio-gz-payload";

    fs::write(bundle_dir.join("firecracker"), fc_bytes).unwrap();
    fs::write(bundle_dir.join("jailer"), jailer_bytes).unwrap();
    let custom_kernel = bundle_dir.join("vmlinux-6.1.155");
    fs::write(&custom_kernel, kernel_bytes).unwrap();
    fs::write(external_dir.join("initramfs.cpio.gz"), initramfs_bytes).unwrap();

    let manifest_path = bundle_dir.join("assets.json");
    run_cli_with_exit([
        "micro-agents",
        "assets",
        "init",
        "--platform",
        "linux",
        "--search-dir",
        bundle_dir.to_str().unwrap(),
        "--search-dir",
        external_dir.to_str().unwrap(),
        "--vmlinux",
        custom_kernel.to_str().unwrap(),
        "--manifest-version",
        "0.2.1-e2e",
        "--output",
        manifest_path.to_str().unwrap(),
    ])
    .await
    .expect("assets init should succeed");

    let runtime_dir = tmp.path().join("runtime-auto");
    let init_json = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        runtime_dir.to_str().unwrap(),
        "--json",
        "init",
        "--platform",
        "linux",
        "--assets-manifest",
        manifest_path.to_str().unwrap(),
    ])
    .await
    .expect("init --assets-manifest should install and verify generated manifest");

    let init_report: InitReport = serde_json::from_str(&init_json).unwrap();
    assert_eq!(
        init_report.installed_assets,
        vec!["firecracker", "jailer", "vmlinux", "initramfs.cpio.gz"]
    );
    assert_eq!(
        fs::read(runtime_dir.join("assets").join("firecracker")).unwrap(),
        fc_bytes
    );
    assert_eq!(
        fs::read(runtime_dir.join("assets").join("jailer")).unwrap(),
        jailer_bytes
    );
    assert_eq!(
        fs::read(runtime_dir.join("assets").join("vmlinux")).unwrap(),
        kernel_bytes
    );
    assert_eq!(
        fs::read(runtime_dir.join("assets").join("initramfs.cpio.gz")).unwrap(),
        initramfs_bytes
    );
    let checksums: AssetChecksumsFile = serde_json::from_slice(
        &fs::read(runtime_dir.join("assets").join(ASSET_CHECKSUMS_FILENAME)).unwrap(),
    )
    .unwrap();
    assert_eq!(checksums.version, "0.2.1-e2e");
    assert_eq!(checksums.assets.len(), 4);
    assert!(checksums.assets["firecracker"].executable);
    assert!(checksums.assets["jailer"].executable);
    assert!(!checksums.assets["vmlinux"].executable);
    assert!(!checksums.assets["initramfs.cpio.gz"].executable);
}

#[tokio::test]
async fn round_trip_relative_and_macos_manifests_are_installed_and_verified_by_init() {
    let tmp = TempDir::new().unwrap();
    let fc_bytes = b"#!/bin/sh\necho firecracker\n";
    let kernel_bytes = b"linux-vmlinux-6.1.155-payload";
    let initramfs_bytes = b"initramfs-cpio-gz-payload";

    // Relative mode paired with `micro-agents init --assets-base-url`.
    let mirror_dir = tmp.path().join("mirror");
    fs::create_dir_all(&mirror_dir).unwrap();
    fs::write(mirror_dir.join("firecracker"), fc_bytes).unwrap();
    fs::write(mirror_dir.join("vmlinux"), kernel_bytes).unwrap();
    fs::write(mirror_dir.join("initramfs.cpio.gz"), initramfs_bytes).unwrap();

    let rel_manifest = tmp.path().join("relative-assets.json");
    run_cli_with_exit([
        "micro-agents",
        "assets",
        "init",
        "--platform",
        "linux",
        "--search-dir",
        mirror_dir.to_str().unwrap(),
        "--url-mode",
        "relative",
        "--output",
        rel_manifest.to_str().unwrap(),
    ])
    .await
    .expect("relative assets init should succeed");

    let runtime_rel = tmp.path().join("runtime-rel");
    let mirror_url = Url::from_directory_path(&mirror_dir).unwrap().to_string();
    let rel_init_json = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        runtime_rel.to_str().unwrap(),
        "--json",
        "init",
        "--platform",
        "linux",
        "--assets-manifest",
        rel_manifest.to_str().unwrap(),
        "--assets-base-url",
        &mirror_url,
    ])
    .await
    .expect("init --assets-base-url should install relative manifest");

    let rel_init_report: InitReport = serde_json::from_str(&rel_init_json).unwrap();
    assert_eq!(
        rel_init_report.installed_assets,
        vec!["firecracker", "vmlinux", "initramfs.cpio.gz"]
    );

    // macOS round-trip (`assets init --platform macos` -> `init --platform macos`).
    let macos_dir = tmp.path().join("macos-bundle");
    fs::create_dir_all(&macos_dir).unwrap();
    let vz_bytes = b"macho-vz-helper";
    fs::write(macos_dir.join("micro-agents-vz-helper"), vz_bytes).unwrap();
    fs::write(macos_dir.join("vmlinux"), kernel_bytes).unwrap();
    fs::write(macos_dir.join("initramfs.cpio.gz"), initramfs_bytes).unwrap();

    let macos_manifest = macos_dir.join("assets.json");
    run_cli_with_exit([
        "micro-agents",
        "assets",
        "init",
        "--platform",
        "macos",
        "--search-dir",
        macos_dir.to_str().unwrap(),
        "--output",
        macos_manifest.to_str().unwrap(),
    ])
    .await
    .expect("macos assets init should succeed");

    let runtime_macos = tmp.path().join("runtime-macos");
    let macos_init_json = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        runtime_macos.to_str().unwrap(),
        "--json",
        "init",
        "--platform",
        "macos",
        "--assets-manifest",
        macos_manifest.to_str().unwrap(),
    ])
    .await
    .expect("macos init --assets-manifest should install and verify");
    let macos_init_report: InitReport = serde_json::from_str(&macos_init_json).unwrap();
    assert_eq!(
        macos_init_report.installed_assets,
        vec!["micro-agents-vz-helper", "vmlinux", "initramfs.cpio.gz"]
    );
    assert_eq!(
        fs::read(runtime_macos.join("assets").join("micro-agents-vz-helper")).unwrap(),
        vz_bytes
    );
}

#[tokio::test]
async fn binary_assets_init_uses_cwd_defaults_and_returns_semantic_exit_codes() {
    let tmp = TempDir::new().unwrap();
    let work_dir = tmp.path();
    fs::write(work_dir.join("firecracker"), b"fc").unwrap();
    fs::write(work_dir.join("vmlinux"), b"kernel").unwrap();
    fs::write(work_dir.join("initramfs.cpio.gz"), b"initramfs").unwrap();

    // Default `--search-dir .` and default `--output ./assets.json` -> exit 0.
    let ok_out = Command::new(MICRO_AGENTS_BIN)
        .current_dir(work_dir)
        .args(["--json", "assets", "init", "--platform", "linux"])
        .output()
        .await
        .unwrap();
    assert_eq!(ok_out.status.code(), Some(0));
    assert!(work_dir.join("assets.json").is_file());
    let report: AssetsInitReport = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(report.manifest.assets.len(), 3);

    // Second run without `--force` -> exit 4 (AuthOrPolicy).
    let conflict_out = Command::new(MICRO_AGENTS_BIN)
        .current_dir(work_dir)
        .args(["assets", "init", "--platform", "linux"])
        .output()
        .await
        .unwrap();
    assert_eq!(conflict_out.status.code(), Some(4));

    // Platform-mismatched override -> exit 2 (Validation).
    let validation_out = Command::new(MICRO_AGENTS_BIN)
        .current_dir(work_dir)
        .args([
            "assets",
            "init",
            "--platform",
            "linux",
            "--vz-helper",
            work_dir.join("firecracker").to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert_eq!(validation_out.status.code(), Some(2));

    // Missing required assets in an empty dir -> exit 1 (Operational).
    let empty_dir = tmp.path().join("empty");
    fs::create_dir_all(&empty_dir).unwrap();
    let missing_out = Command::new(MICRO_AGENTS_BIN)
        .current_dir(&empty_dir)
        .env("PATH", "")
        .args(["assets", "init", "--platform", "linux"])
        .output()
        .await
        .unwrap();
    assert_eq!(missing_out.status.code(), Some(1));
    assert!(!empty_dir.join("assets.json").exists());
}

#[cfg(unix)]
#[test]
fn auto_url_mode_preserves_colocated_symlink_filename_without_resolving_target_dir() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let out_dir = tmp.path().join("out");
    let real_dir = tmp.path().join("real");
    fs::create_dir_all(&out_dir).unwrap();
    fs::create_dir_all(&real_dir).unwrap();

    fs::write(real_dir.join("vmlinux-real"), b"kernel").unwrap();
    symlink(real_dir.join("vmlinux-real"), out_dir.join("vmlinux")).unwrap();
    fs::write(out_dir.join("firecracker"), b"fc").unwrap();
    fs::write(out_dir.join("initramfs.cpio.gz"), b"initramfs").unwrap();

    let output = out_dir.join("assets.json");
    let mut args = default_args(output);
    args.search_dirs = vec![out_dir];

    let report = generate_assets_manifest(&args, &FakeDiscoveryEnv::default()).unwrap();
    let vmlinux = report
        .manifest
        .assets
        .iter()
        .find(|s| s.name == "vmlinux")
        .unwrap();
    assert_eq!(vmlinux.url, "vmlinux");
}
