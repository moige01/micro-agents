//! `micro-agents assets init` offline discovery of local guest/VMM assets, SHA-256 hashing,
//! and atomic `AssetManifest` (`assets.json`) generation.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ulid::Ulid;
use url::Url;

use crate::cli::context::CliError;
use crate::cli::init::{AssetManifest, AssetSpec, TargetPlatform, atomic_replace_file};

/// Default output filename for `micro-agents assets init`.
pub const DEFAULT_ASSETS_MANIFEST_FILENAME: &str = "./assets.json";

/// Arguments for `micro-agents assets`.
#[derive(Debug, Clone, Args)]
pub struct AssetsArgs {
    /// Asset management operation.
    #[command(subcommand)]
    pub command: AssetsCommand,
}

/// Subcommands under `micro-agents assets`.
#[derive(Debug, Clone, Subcommand)]
pub enum AssetsCommand {
    /// Discover local guest/VMM assets, compute SHA-256 digests, and write `assets.json`.
    Init(AssetsInitArgs),
}

/// Strategy controlling how `AssetSpec.url` values are emitted in the generated manifest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UrlMode {
    /// Emit relative filename when directly co-located with `--output`; otherwise a `file://` URL.
    #[default]
    Auto,
    /// Always emit the canonical asset filename (for pairing with `--assets-base-url`).
    Relative,
    /// Always emit a `file://` URL derived from an absolute path.
    File,
}

/// Arguments for `micro-agents assets init`.
#[derive(Debug, Clone, Args)]
pub struct AssetsInitArgs {
    /// Target platform (`linux` or `macos`; defaults to host platform).
    #[arg(long, value_enum)]
    pub platform: Option<TargetPlatform>,
    /// Repeatable directory to search for exact canonical asset filenames (defaults to `.`).
    #[arg(long = "search-dir")]
    pub search_dirs: Vec<PathBuf>,
    /// Explicit path override for the Linux `firecracker` binary.
    #[arg(long)]
    pub firecracker: Option<PathBuf>,
    /// Explicit path override for the optional Linux `jailer` binary.
    #[arg(long)]
    pub jailer: Option<PathBuf>,
    /// Explicit path override for the guest `vmlinux` kernel image.
    #[arg(long)]
    pub vmlinux: Option<PathBuf>,
    /// Explicit path override for the guest `initramfs.cpio.gz` archive.
    #[arg(long)]
    pub initramfs: Option<PathBuf>,
    /// Explicit path override for the macOS `micro-agents-vz-helper` binary.
    #[arg(long)]
    pub vz_helper: Option<PathBuf>,
    /// URL emission mode (`auto`, `relative`, or `file`; defaults to `auto`).
    #[arg(long, value_enum, conflicts_with = "base_url")]
    pub url_mode: Option<UrlMode>,
    /// Base URL prefix combined with each canonical asset filename (mutually exclusive with `--url-mode`).
    #[arg(long, conflicts_with = "url_mode")]
    pub base_url: Option<String>,
    /// Generate a partial manifest when some required assets are missing (fails if zero assets are found).
    #[arg(long)]
    pub allow_partial: bool,
    /// Destination path for the generated `assets.json` manifest.
    #[arg(long, default_value = DEFAULT_ASSETS_MANIFEST_FILENAME)]
    pub output: PathBuf,
    /// Overwrite an existing `--output` manifest file.
    #[arg(long)]
    pub force: bool,
    /// Release version label recorded in `AssetManifest.version` (defaults to CLI crate version).
    #[arg(long)]
    pub manifest_version: Option<String>,
}

/// Injectable host-environment seam for deterministic cross-platform asset discovery.
pub trait AssetDiscoveryEnvironment: Send + Sync {
    /// Searches `PATH` for an executable binary with the given canonical name.
    fn find_in_path(&self, name: &str) -> Option<PathBuf>;
    /// Returns the directory containing the current `micro-agents` executable, if known.
    fn current_exe_dir(&self) -> Option<PathBuf>;
}

/// Real host [`AssetDiscoveryEnvironment`] backed by `which` and [`std::env::current_exe`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemAssetDiscoveryEnvironment;

impl AssetDiscoveryEnvironment for SystemAssetDiscoveryEnvironment {
    fn find_in_path(&self, name: &str) -> Option<PathBuf> {
        which::which(name).ok()
    }

    fn current_exe_dir(&self) -> Option<PathBuf> {
        std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf))
    }
}

/// Structured summary returned by [`generate_assets_manifest`] and emitted under `--json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetsInitReport {
    /// Path where the generated `AssetManifest` JSON file was written.
    pub output_path: PathBuf,
    /// Target platform for which the manifest was generated.
    pub platform: TargetPlatform,
    /// Generated `AssetManifest` written to `output_path`.
    pub manifest: AssetManifest,
    /// Ordered map of canonical asset name to discovered local source path.
    pub sources: BTreeMap<String, PathBuf>,
    /// Missing required asset names (non-empty when `--allow-partial` is used).
    pub missing_assets: Vec<String>,
}

/// Chunk size used when streaming local asset files into SHA-256.
const HASH_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy)]
enum AssetKind {
    Firecracker,
    Jailer,
    VzHelper,
    Vmlinux,
    Initramfs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FallbackSearch {
    None,
    PathOnly,
    PathAndExeSibling,
}

#[derive(Debug, Clone, Copy)]
struct CatalogEntry {
    kind: AssetKind,
    name: &'static str,
    required: bool,
    executable: bool,
    fallback: FallbackSearch,
}

const LINUX_CATALOG: &[CatalogEntry] = &[
    CatalogEntry {
        kind: AssetKind::Firecracker,
        name: "firecracker",
        required: true,
        executable: true,
        fallback: FallbackSearch::PathOnly,
    },
    CatalogEntry {
        kind: AssetKind::Jailer,
        name: "jailer",
        required: false,
        executable: true,
        fallback: FallbackSearch::PathOnly,
    },
    CatalogEntry {
        kind: AssetKind::Vmlinux,
        name: "vmlinux",
        required: true,
        executable: false,
        fallback: FallbackSearch::None,
    },
    CatalogEntry {
        kind: AssetKind::Initramfs,
        name: "initramfs.cpio.gz",
        required: true,
        executable: false,
        fallback: FallbackSearch::None,
    },
];

const MACOS_CATALOG: &[CatalogEntry] = &[
    CatalogEntry {
        kind: AssetKind::VzHelper,
        name: "micro-agents-vz-helper",
        required: true,
        executable: true,
        fallback: FallbackSearch::PathAndExeSibling,
    },
    CatalogEntry {
        kind: AssetKind::Vmlinux,
        name: "vmlinux",
        required: true,
        executable: false,
        fallback: FallbackSearch::None,
    },
    CatalogEntry {
        kind: AssetKind::Initramfs,
        name: "initramfs.cpio.gz",
        required: true,
        executable: false,
        fallback: FallbackSearch::None,
    },
];

const fn catalog_for_platform(platform: TargetPlatform) -> &'static [CatalogEntry] {
    match platform {
        TargetPlatform::Linux => LINUX_CATALOG,
        TargetPlatform::Macos => MACOS_CATALOG,
    }
}

fn explicit_override(args: &AssetsInitArgs, kind: AssetKind) -> Option<&Path> {
    match kind {
        AssetKind::Firecracker => args.firecracker.as_deref(),
        AssetKind::Jailer => args.jailer.as_deref(),
        AssetKind::VzHelper => args.vz_helper.as_deref(),
        AssetKind::Vmlinux => args.vmlinux.as_deref(),
        AssetKind::Initramfs => args.initramfs.as_deref(),
    }
}

fn discover_asset(
    entry: CatalogEntry,
    args: &AssetsInitArgs,
    search_dirs: &[PathBuf],
    env: &dyn AssetDiscoveryEnvironment,
) -> Option<PathBuf> {
    // Priority 1: explicit per-asset CLI override.
    if let Some(path) = explicit_override(args, entry.kind) {
        return Some(path.to_path_buf());
    }

    // Priority 2: repeatable `--search-dir` in CLI order, exact canonical filename only.
    if let Some(found) = search_dirs
        .iter()
        .map(|dir| dir.join(entry.name))
        .find(|candidate| is_regular_file(candidate))
    {
        return Some(found);
    }

    // Priority 3: executable-only fallback (`PATH`, plus current-executable sibling for vz-helper).
    if matches!(
        entry.fallback,
        FallbackSearch::PathOnly | FallbackSearch::PathAndExeSibling
    ) && let Some(path) = env.find_in_path(entry.name)
        && is_regular_file(&path)
    {
        return Some(path);
    }
    if entry.fallback == FallbackSearch::PathAndExeSibling
        && let Some(exe_dir) = env.current_exe_dir()
    {
        let sibling = exe_dir.join(entry.name);
        if is_regular_file(&sibling) {
            return Some(sibling);
        }
    }

    None
}

fn validate_args(
    args: &AssetsInitArgs,
    platform: TargetPlatform,
) -> std::result::Result<(), CliError> {
    if args.url_mode.is_some() && args.base_url.is_some() {
        return Err(CliError::validation(
            "--url-mode and --base-url are mutually exclusive",
        ));
    }

    if let Some(version) = &args.manifest_version
        && version.trim().is_empty()
    {
        return Err(CliError::validation(
            "--manifest-version must not be empty or whitespace-only",
        ));
    }

    if let Some(base_url) = &args.base_url {
        let trimmed = base_url.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(CliError::validation(
                "--base-url must not be empty or whitespace-only",
            ));
        }
    }

    match platform {
        TargetPlatform::Linux => {
            if args.vz_helper.is_some() {
                return Err(CliError::validation(
                    "--vz-helper is only valid when --platform is macos",
                ));
            }
        }
        TargetPlatform::Macos => {
            if args.firecracker.is_some() {
                return Err(CliError::validation(
                    "--firecracker is only valid when --platform is linux",
                ));
            }
            if args.jailer.is_some() {
                return Err(CliError::validation(
                    "--jailer is only valid when --platform is linux",
                ));
            }
        }
    }

    let overrides: [(&str, Option<&Path>); 5] = [
        ("--firecracker", args.firecracker.as_deref()),
        ("--jailer", args.jailer.as_deref()),
        ("--vmlinux", args.vmlinux.as_deref()),
        ("--initramfs", args.initramfs.as_deref()),
        ("--vz-helper", args.vz_helper.as_deref()),
    ];
    for (flag, path_opt) in overrides {
        if let Some(path) = path_opt {
            match fs::metadata(path) {
                Ok(meta) if meta.is_file() => {}
                Ok(_) => {
                    return Err(CliError::validation(format!(
                        "{flag} path '{}' is not a regular file",
                        path.display()
                    )));
                }
                Err(err) => {
                    return Err(CliError::validation(format!(
                        "{flag} path '{}' is not accessible: {err}",
                        path.display()
                    )));
                }
            }
        }
    }

    for dir in &args.search_dirs {
        match fs::metadata(dir) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(CliError::validation(format!(
                    "--search-dir '{}' is not a directory",
                    dir.display()
                )));
            }
            Err(err) => {
                return Err(CliError::validation(format!(
                    "--search-dir '{}' is not accessible: {err}",
                    dir.display()
                )));
            }
        }
    }

    if fs::metadata(&args.output).is_ok_and(|meta| meta.is_dir()) {
        return Err(CliError::validation(format!(
            "--output path '{}' is a directory",
            args.output.display()
        )));
    }

    Ok(())
}

fn format_searched_locations(
    search_dirs: &[PathBuf],
    missing_entries: &[CatalogEntry],
    env: &dyn AssetDiscoveryEnvironment,
) -> String {
    let mut locations: Vec<String> = search_dirs
        .iter()
        .map(|dir| dir.display().to_string())
        .collect();

    if missing_entries.iter().any(|entry| {
        matches!(
            entry.fallback,
            FallbackSearch::PathOnly | FallbackSearch::PathAndExeSibling
        )
    }) {
        locations.push("PATH".to_owned());
    }
    if missing_entries
        .iter()
        .any(|entry| entry.fallback == FallbackSearch::PathAndExeSibling)
    {
        if let Some(exe_dir) = env.current_exe_dir() {
            locations.push(format!("executable sibling dir '{}'", exe_dir.display()));
        } else {
            locations.push("executable sibling dir".to_owned());
        }
    }

    locations.join(", ")
}

fn encode_asset_url(
    canonical_name: &str,
    discovered: &Path,
    output: &Path,
    url_mode: UrlMode,
    base_url: Option<&str>,
) -> std::result::Result<String, CliError> {
    if let Some(base) = base_url {
        let trimmed = base.trim().trim_end_matches('/');
        return Ok(format!("{trimmed}/{canonical_name}"));
    }

    match url_mode {
        UrlMode::Auto => encode_auto_url(discovered, output),
        UrlMode::Relative => Ok(canonical_name.to_owned()),
        UrlMode::File => path_to_file_url(discovered),
    }
}

/// Discovers local guest/VMM assets, hashes them with SHA-256, and writes `assets.json`.
///
/// # Errors
///
/// Returns [`CliError`] with exit code:
/// - `1` (`Operational`) when required assets are missing (or zero assets found under `--allow-partial`) or I/O fails.
/// - `2` (`Validation`) when CLI inputs are invalid or platform-mismatched.
/// - `4` (`AuthOrPolicy`) when `--output` already exists and `--force` is not set.
pub fn generate_assets_manifest(
    args: &AssetsInitArgs,
    env: &dyn AssetDiscoveryEnvironment,
) -> std::result::Result<AssetsInitReport, CliError> {
    let platform = args.platform.unwrap_or_else(TargetPlatform::host_default);
    validate_args(args, platform)?;

    if !args.force && fs::symlink_metadata(&args.output).is_ok() {
        return Err(CliError::auth_or_policy(format!(
            "output manifest '{}' already exists (pass --force to overwrite)",
            args.output.display()
        )));
    }

    let catalog = catalog_for_platform(platform);

    let default_search_dirs = [PathBuf::from(".")];
    let search_dirs: &[PathBuf] = if args.search_dirs.is_empty() {
        &default_search_dirs
    } else {
        &args.search_dirs
    };
    let effective_url_mode = args.url_mode.unwrap_or_default();

    let mut specs = Vec::with_capacity(catalog.len());
    let mut sources = BTreeMap::new();
    let mut missing_entries = Vec::new();

    for &entry in catalog {
        if let Some(path) = discover_asset(entry, args, search_dirs, env) {
            let sha256 = sha256_file(&path)?;
            let url = encode_asset_url(
                entry.name,
                &path,
                &args.output,
                effective_url_mode,
                args.base_url.as_deref(),
            )?;
            specs.push(AssetSpec {
                name: entry.name.to_owned(),
                sha256,
                url,
                platform: Some(platform),
                executable: entry.executable,
            });
            sources.insert(entry.name.to_owned(), path);
        } else if entry.required {
            missing_entries.push(entry);
        }
    }

    let missing_assets: Vec<String> = missing_entries
        .iter()
        .map(|entry| entry.name.to_owned())
        .collect();

    if !args.allow_partial && !missing_assets.is_empty() {
        let searched = format_searched_locations(search_dirs, &missing_entries, env);
        return Err(CliError::operational(format!(
            "missing required {platform} asset(s): {} (searched: {searched})",
            missing_assets.join(", ")
        )));
    }

    if specs.is_empty() {
        let searched = format_searched_locations(search_dirs, catalog, env);
        return Err(CliError::operational(format!(
            "no {platform} assets found (searched: {searched})"
        )));
    }

    let version = args.manifest_version.as_deref().map_or_else(
        || env!("CARGO_PKG_VERSION").to_owned(),
        |v| v.trim().to_owned(),
    );

    let manifest = AssetManifest {
        version,
        assets: specs,
    };

    write_manifest_atomically(&args.output, &manifest)?;

    Ok(AssetsInitReport {
        output_path: args.output.clone(),
        platform,
        manifest,
        sources,
        missing_assets,
    })
}

fn is_regular_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_file())
}

fn sha256_file(path: &Path) -> std::result::Result<String, CliError> {
    let mut file = File::open(path).map_err(|err| {
        CliError::operational(format!("failed opening asset '{}': {err}", path.display()))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_BUFFER_BYTES];
    loop {
        let read = file.read(&mut buf).map_err(|err| {
            CliError::operational(format!("failed reading asset '{}': {err}", path.display()))
        })?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn effective_parent_dir(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn encode_auto_url(discovered: &Path, output: &Path) -> std::result::Result<String, CliError> {
    let discovered_parent = effective_parent_dir(discovered);
    let output_parent = effective_parent_dir(output);
    let colocated = match (
        fs::canonicalize(&discovered_parent),
        fs::canonicalize(&output_parent),
    ) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    };
    if colocated && let Some(file_name) = discovered.file_name().and_then(|n| n.to_str()) {
        return Ok(file_name.to_owned());
    }
    path_to_file_url(discovered)
}

fn path_to_file_url(path: &Path) -> std::result::Result<String, CliError> {
    let absolute = std::path::absolute(path).map_err(|err| {
        CliError::operational(format!(
            "failed resolving absolute path for '{}': {err}",
            path.display()
        ))
    })?;
    Url::from_file_path(&absolute)
        .map(String::from)
        .map_err(|()| {
            CliError::operational(format!(
                "failed converting path '{}' to file:// URL",
                absolute.display()
            ))
        })
}

fn write_manifest_atomically(
    output: &Path,
    manifest: &AssetManifest,
) -> std::result::Result<(), CliError> {
    let parent = effective_parent_dir(output);
    fs::create_dir_all(&parent).map_err(|err| {
        CliError::operational(format!(
            "failed creating output directory '{}': {err}",
            parent.display()
        ))
    })?;

    let mut encoded = serde_json::to_vec_pretty(manifest).map_err(|err| {
        CliError::operational(format!("failed serializing asset manifest JSON: {err}"))
    })?;
    encoded.push(b'\n');

    let file_name = output
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("assets.json");
    let tmp_path = parent.join(format!(".tmp.{file_name}.{}", Ulid::new()));
    fs::write(&tmp_path, &encoded).map_err(|err| {
        CliError::operational(format!(
            "failed writing temporary manifest '{}': {err}",
            tmp_path.display()
        ))
    })?;

    if let Err(err) = atomic_replace_file(&tmp_path, output) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::operational(err.to_string()));
    }
    Ok(())
}

/// Formats an [`AssetsInitReport`] as a concise human-readable summary.
#[must_use]
pub fn format_assets_init_report(report: &AssetsInitReport) -> String {
    let mut lines = Vec::with_capacity(report.manifest.assets.len() + 3);
    lines.push(format!(
        "Wrote asset manifest to {} (version={}, platform={}, assets={})",
        report.output_path.display(),
        report.manifest.version,
        report.platform,
        report.manifest.assets.len()
    ));

    for spec in &report.manifest.assets {
        let source = report
            .sources
            .get(&spec.name)
            .map_or_else(|| "<unknown>".to_owned(), |path| path.display().to_string());
        lines.push(format!(
            "  - {}: sha256={} url={} source={source}",
            spec.name, spec.sha256, spec.url
        ));
    }

    let catalog = catalog_for_platform(report.platform);
    let omitted_optional: Vec<&str> = catalog
        .iter()
        .filter(|entry| !entry.required && !report.sources.contains_key(entry.name))
        .map(|entry| entry.name)
        .collect();
    if !omitted_optional.is_empty() {
        lines.push(format!(
            "Omitted optional asset(s): {}",
            omitted_optional.join(", ")
        ));
    }

    if !report.missing_assets.is_empty() {
        lines.push(format!(
            "Missing required asset(s) (--allow-partial): {}",
            report.missing_assets.join(", ")
        ));
    }

    lines.join("\n")
}

/// Executes `micro-agents assets ...` offline and formats human or JSON output.
///
/// # Errors
///
/// Propagates [`CliError`] from asset discovery, validation, overwrite checks, or serialization.
pub fn execute(args: &AssetsArgs, json_output: bool) -> std::result::Result<String, CliError> {
    match &args.command {
        AssetsCommand::Init(init_args) => {
            let env = SystemAssetDiscoveryEnvironment;
            let report = generate_assets_manifest(init_args, &env)?;
            if json_output {
                serde_json::to_string_pretty(&report)
                    .map_err(|err| CliError::operational(err.to_string()))
            } else {
                Ok(format_assets_init_report(&report))
            }
        }
    }
}
