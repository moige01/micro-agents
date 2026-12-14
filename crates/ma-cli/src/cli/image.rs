//! Offline `micro-agents image convert` command packaging OCI/Docker/Dockerfile sources into
//! verified Sandbox-ready read-only `ext4` rootfs images.

use std::collections::BTreeMap;
use std::fmt::{self, Display, Formatter};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use clap::{Args, Subcommand, ValueEnum};
use ma_core::config::{ConfigOverrides, load_runtime_config};
use ma_workspace::block_builder::{
    BlockImageBuilder, E2fsckStatus, Mke2fsImageBuilder, find_e2fsck_binary,
    verify_ext4_image_with_binary,
};
use ma_workspace::error::WorkspaceError;
use ma_workspace::oci::{
    DEFAULT_MAX_OCI_IMAGE_BYTES, LocalArchiveFormat, OciImageRef, OciPlatformSpec,
    SpecialEntryPolicy, unpack_flattened_rootfs_tar, unpack_local_archive, unpack_oci_layout_dir,
};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use ulid::Ulid;
use walkdir::WalkDir;

use crate::cli::context::CliError;
use crate::cli::init::atomic_replace_file;

/// Default extra `ext4` headroom percentage when sizing converted rootfs images.
///
/// Matches the `HEADROOM_PERCENT=35` default of `.agents/skills/build-agent-rootfs/scripts/oci-to-ext4.sh`
/// so real coding-agent rootfs trees keep comfortable `ext4` metadata and overlay headroom.
pub const DEFAULT_CONVERT_HEADROOM_PERCENT: u32 = 35;

/// Required guest mountpoints and configuration directories under the rootfs tree.
const GUEST_MOUNTPOINT_DIRS: &[&str] = &[
    "workspace",
    "run",
    "tmp",
    "etc/micro-agents",
    "opt/micro-agents/bin",
];

/// Standard guest `PATH` directories checked for non-root executable binaries.
const GUEST_PATH_DIRS: &[&str] = &[
    "opt/micro-agents/bin",
    "usr/local/sbin",
    "usr/local/bin",
    "usr/sbin",
    "usr/bin",
    "sbin",
    "bin",
];

/// Arguments for `micro-agents image`.
#[derive(Debug, Clone, Args)]
pub struct ImageArgs {
    /// Image management operation.
    #[command(subcommand)]
    pub command: ImageCommand,
}

/// Subcommands under `micro-agents image`.
#[derive(Debug, Clone, Subcommand)]
pub enum ImageCommand {
    /// Convert a Dockerfile, container image, OCI layout, or rootfs tar into a verified `rootfs.ext4`.
    Convert(ImageConvertArgs),
}

/// Container CLI engine used to build `Dockerfile` contexts or export local image refs.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, ValueEnum, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum ContainerEngine {
    /// Docker CLI (`docker`).
    Docker,
    /// Podman CLI (`podman`).
    Podman,
}

impl ContainerEngine {
    /// Canonical executable name for this container CLI engine.
    #[must_use]
    pub const fn binary_name(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
        }
    }
}

impl Display for ContainerEngine {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.binary_name())
    }
}

/// Arguments for `micro-agents image convert`.
#[derive(Debug, Clone, Args)]
pub struct ImageConvertArgs {
    /// Source input: Dockerfile/dir, local image ref, Docker save tar, OCI layout dir/tar, or rootfs tar.
    pub input: String,
    /// Target OCI platform (for example `linux/amd64` or `linux/arm64`; defaults to host Linux arch).
    #[arg(long)]
    pub platform: Option<String>,
    /// Write `ext4` image to an explicit path instead of `<runtime_dir>/images/<sha256>.ext4`.
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Overwrite an existing `--output` file.
    #[arg(long)]
    pub force: bool,
    /// Tag for Dockerfile builds, or `RepoTags` / OCI `ref.name` disambiguation for multi-image archives.
    #[arg(long)]
    pub tag: Option<String>,
    /// Container CLI engine override (`docker` or `podman`; overrides `CONTAINER_CLI` and auto-detection).
    #[arg(long, value_enum)]
    pub engine: Option<ContainerEngine>,
    /// Treat `<INPUT>` directly as a pre-flattened rootfs tarball (skipping `manifest.json`/`index.json` detection).
    #[arg(long)]
    pub from_tar: bool,
    /// Extra `ext4` size headroom percentage (default: 35).
    #[arg(long, default_value_t = DEFAULT_CONVERT_HEADROOM_PERCENT)]
    pub headroom: u32,
    /// Fail with exit code `2` when Guest Supervisor rootfs prerequisites are missing.
    #[arg(long)]
    pub strict: bool,
}

/// Detected `<INPUT>` source category for `micro-agents image convert`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageSourceKind {
    /// Directory containing a `Dockerfile` or explicit `Dockerfile` path.
    Dockerfile,
    /// Local container engine image reference (exported via `create` + `export`).
    ImageRef,
    /// Docker `save` tarball (`manifest.json`).
    DockerSave,
    /// OCI Image Layout directory or tarball (`oci-layout` + `index.json`).
    OciLayout,
    /// Pre-flattened rootfs tarball.
    RootfsTar,
}

impl Display for ImageSourceKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Dockerfile => "dockerfile",
            Self::ImageRef => "image_ref",
            Self::DockerSave => "docker_save",
            Self::OciLayout => "oci_layout",
            Self::RootfsTar => "rootfs_tar",
        };
        f.write_str(label)
    }
}

/// Structured output emitted by `micro-agents image convert` (and serialized under `--json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageConvertReport {
    /// Detected source kind.
    pub source_kind: ImageSourceKind,
    /// Target OCI platform (`os/architecture[/variant]`).
    pub target_platform: String,
    /// Final installed `ext4` image path on disk.
    pub output_path: PathBuf,
    /// Final `ext4` image size in bytes.
    pub size_bytes: u64,
    /// Lowercase 64-character hexadecimal SHA-256 digest of the built image.
    pub sha256: String,
    /// Verification outcome from `e2fsck -fn`.
    pub e2fsck_status: E2fsckStatus,
    /// Non-fatal Guest Supervisor contract warnings (empty when all checks pass).
    pub warnings: Vec<String>,
    /// Pinned manifest image reference (`<repo>@sha256:<64hex>`) consumable by `agents/*.yaml`.
    pub manifest_image: String,
}

/// Injectable container CLI runner seam for deterministic `image convert` tests.
pub trait ContainerRunner: Send + Sync {
    /// Searches `PATH` for `docker` or `podman`.
    fn find_engine_binary(&self, engine: ContainerEngine) -> Option<PathBuf>;

    /// Reads an environment variable (used to honor `CONTAINER_CLI`).
    fn env_var(&self, name: &str) -> Option<String>;

    /// Builds an image from `context_dir` and optional `dockerfile` tagged `tag` for `platform`.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the build command fails to spawn or exits non-zero.
    fn build_image(
        &self,
        engine: ContainerEngine,
        engine_bin: &Path,
        context_dir: &Path,
        dockerfile: Option<&Path>,
        tag: &str,
        platform: &OciPlatformSpec,
    ) -> std::result::Result<(), CliError>;

    /// Exports the flattened filesystem of `image_ref` into `dest_tar`.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if container creation or tar export fails.
    fn export_image_tar(
        &self,
        engine: ContainerEngine,
        engine_bin: &Path,
        image_ref: &str,
        platform: Option<&OciPlatformSpec>,
        dest_tar: &Path,
    ) -> std::result::Result<(), CliError>;

    /// Best-effort cleanup of a temporary image tag created for a `Dockerfile` build.
    fn remove_image(&self, engine_bin: &Path, image_ref: &str) {
        let _ = (engine_bin, image_ref);
    }
}

/// Real host [`ContainerRunner`] shelling out to `docker` or `podman`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemContainerRunner;

impl ContainerRunner for SystemContainerRunner {
    fn find_engine_binary(&self, engine: ContainerEngine) -> Option<PathBuf> {
        which::which(engine.binary_name()).ok()
    }

    fn env_var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn build_image(
        &self,
        engine: ContainerEngine,
        engine_bin: &Path,
        context_dir: &Path,
        dockerfile: Option<&Path>,
        tag: &str,
        platform: &OciPlatformSpec,
    ) -> std::result::Result<(), CliError> {
        let platform_str = platform.to_string();
        let mut cmd = Command::new(engine_bin);
        cmd.arg("build").arg("--platform").arg(&platform_str);
        if let Some(df) = dockerfile {
            cmd.arg("-f").arg(df);
        }
        cmd.arg("-t").arg(tag).arg(context_dir);

        let output = cmd.output().map_err(|err| {
            CliError::operational(format!(
                "failed executing {engine} build '{}': {err}",
                engine_bin.display()
            ))
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let detail = if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            };
            return Err(CliError::operational(format!(
                "{engine} build failed ({}): {detail}",
                output.status
            )));
        }
        Ok(())
    }

    fn export_image_tar(
        &self,
        engine: ContainerEngine,
        engine_bin: &Path,
        image_ref: &str,
        platform: Option<&OciPlatformSpec>,
        dest_tar: &Path,
    ) -> std::result::Result<(), CliError> {
        let cid = create_export_container(engine, engine_bin, image_ref, platform)?;
        let _guard = ContainerCleanupGuard {
            engine_bin: engine_bin.to_path_buf(),
            cid: cid.clone(),
        };

        let out_file = File::create(dest_tar).map_err(|err| {
            CliError::operational(format!(
                "failed creating temporary export tar '{}': {err}",
                dest_tar.display()
            ))
        })?;
        let output = Command::new(engine_bin)
            .arg("export")
            .arg(&cid)
            .stdout(Stdio::from(out_file))
            .output()
            .map_err(|err| {
                CliError::operational(format!(
                    "failed executing {engine} export '{}': {err}",
                    engine_bin.display()
                ))
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(CliError::operational(format!(
                "{engine} export failed ({}): {}",
                output.status,
                stderr.trim()
            )));
        }
        Ok(())
    }

    fn remove_image(&self, engine_bin: &Path, image_ref: &str) {
        let _ = Command::new(engine_bin)
            .args(["rmi", "-f", image_ref])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

struct ContainerCleanupGuard {
    engine_bin: PathBuf,
    cid: String,
}

impl Drop for ContainerCleanupGuard {
    fn drop(&mut self) {
        let _ = Command::new(&self.engine_bin)
            .args(["rm", "-f", &self.cid])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn create_export_container(
    engine: ContainerEngine,
    engine_bin: &Path,
    image_ref: &str,
    platform: Option<&OciPlatformSpec>,
) -> std::result::Result<String, CliError> {
    let platform_str = platform.map(ToString::to_string);
    let run_create =
        |with_fallback_cmd: bool| -> std::result::Result<std::process::Output, CliError> {
            let mut cmd = Command::new(engine_bin);
            cmd.arg("create");
            if let Some(plat) = &platform_str {
                cmd.arg("--platform").arg(plat);
            }
            cmd.arg(image_ref);
            if with_fallback_cmd {
                cmd.arg("/bin/true");
            }
            cmd.output().map_err(|err| {
                CliError::operational(format!(
                    "failed executing {engine} create '{}': {err}",
                    engine_bin.display()
                ))
            })
        };

    let first = run_create(false)?;
    let output = if first.status.success() {
        first
    } else {
        // `FROM scratch` images without CMD/ENTRYPOINT require a dummy command for `create`.
        let fallback = run_create(true)?;
        if !fallback.status.success() {
            let stderr = String::from_utf8_lossy(&fallback.stderr);
            return Err(CliError::operational(format!(
                "{engine} create '{image_ref}' failed ({}): {}",
                fallback.status,
                stderr.trim()
            )));
        }
        fallback
    };

    let cid = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if cid.is_empty() {
        return Err(CliError::operational(format!(
            "{engine} create '{image_ref}' returned an empty container ID"
        )));
    }
    Ok(cid)
}

/// Executes `micro-agents image ...` offline and returns formatted output.
///
/// # Errors
///
/// Propagates [`CliError`] with semantic exit codes `1`, `2`, or `4`.
pub async fn execute(
    args: &ImageArgs,
    config_path: Option<&Path>,
    runtime_dir_override: Option<&Path>,
    json_output: bool,
) -> std::result::Result<String, CliError> {
    match &args.command {
        ImageCommand::Convert(convert_args) => {
            let runtime_dir = resolve_runtime_dir(config_path, runtime_dir_override)?;
            validate_output_destination(convert_args.output.as_deref(), convert_args.force)?;
            if let Some(raw_platform) = &convert_args.platform {
                let _ = OciPlatformSpec::parse(raw_platform)
                    .map_err(|err| map_workspace_error(&err))?;
            }
            let _ = classify_input(convert_args)?;
            let args_cloned = convert_args.clone();
            let report = tokio::task::spawn_blocking(move || {
                let runner = SystemContainerRunner;
                let builder = Mke2fsImageBuilder::discover()
                    .map_err(|err| map_workspace_error(&err))?
                    .with_headroom_percent(args_cloned.headroom);
                let e2fsck_bin = find_e2fsck_binary();
                convert_image_with_deps(
                    &args_cloned,
                    &runtime_dir,
                    &runner,
                    &builder,
                    e2fsck_bin.as_deref(),
                )
            })
            .await
            .map_err(|err| {
                CliError::operational(format!("image convert task panicked: {err}"))
            })??;

            if json_output {
                serde_json::to_string_pretty(&report)
                    .map_err(|err| CliError::operational(err.to_string()))
            } else {
                emit_warnings_to_stderr(&report.warnings);
                Ok(format_convert_report(&report))
            }
        }
    }
}

/// Converts `<INPUT>` using explicit dependencies (used by production execution and tests).
///
/// # Errors
///
/// Returns [`CliError`] with:
/// - `1` (`Operational`) on missing `docker`/`podman`/`mke2fs`, build/export failure, or I/O/digest errors.
/// - `2` (`Validation`) on bad `--platform`, missing local file, invalid `--tag`, or `--strict` failure.
/// - `4` (`AuthOrPolicy`) when `--output` already exists and `--force` is not set.
pub fn convert_image_with_deps(
    args: &ImageConvertArgs,
    runtime_dir: &Path,
    runner: &dyn ContainerRunner,
    block_builder: &dyn BlockImageBuilder,
    e2fsck_binary: Option<&Path>,
) -> std::result::Result<ImageConvertReport, CliError> {
    let platform = match &args.platform {
        Some(raw) => OciPlatformSpec::parse(raw).map_err(|err| map_workspace_error(&err))?,
        None => OciPlatformSpec::host_linux(),
    };
    validate_output_destination(args.output.as_deref(), args.force)?;

    let source = classify_input(args)?;
    let staging = TempDir::new().map_err(|err| {
        CliError::operational(format!("failed creating temporary staging dir: {err}"))
    })?;
    let rootfs_dir = staging.path().join("rootfs");
    fs::create_dir_all(&rootfs_dir).map_err(|err| {
        CliError::operational(format!("failed creating staging rootfs dir: {err}"))
    })?;

    let (source_kind, repo_hint) =
        unpack_classified_source(source, args, &platform, runner, staging.path(), &rootfs_dir)?;

    prepare_guest_rootfs(&rootfs_dir)?;
    let warnings = validate_guest_rootfs(&rootfs_dir)?;
    if args.strict && !warnings.is_empty() {
        return Err(CliError::validation(format!(
            "guest rootfs validation failed (--strict): {}",
            warnings.join("; ")
        )));
    }

    let dest_parent = match &args.output {
        Some(out) => effective_parent_dir(out),
        None => runtime_dir.join("images"),
    };
    fs::create_dir_all(&dest_parent).map_err(|err| {
        CliError::operational(format!(
            "failed creating destination directory '{}': {err}",
            dest_parent.display()
        ))
    })?;

    let tmp_image = dest_parent.join(format!(".tmp.{}.ext4", Ulid::new()));
    let info =
        match block_builder.build_ro_image(&rootfs_dir, &tmp_image, DEFAULT_MAX_OCI_IMAGE_BYTES) {
            Ok(info) => info,
            Err(err) => {
                let _ = fs::remove_file(&tmp_image);
                return Err(map_workspace_error(&err));
            }
        };

    let e2fsck_status = match verify_ext4_image_with_binary(e2fsck_binary, &tmp_image) {
        Ok(status) => status,
        Err(err) => {
            let _ = fs::remove_file(&tmp_image);
            return Err(map_workspace_error(&err));
        }
    };

    let output_path = install_built_image(
        &tmp_image,
        &dest_parent,
        &info.sha256,
        args.output.as_deref(),
        args.force,
    )?;

    let manifest_image = format_manifest_image(
        repo_hint.as_deref(),
        args.tag.as_deref(),
        &args.input,
        &info.sha256,
    );

    Ok(ImageConvertReport {
        source_kind,
        target_platform: platform.to_string(),
        output_path,
        size_bytes: info.size_bytes,
        sha256: info.sha256,
        e2fsck_status,
        warnings,
        manifest_image,
    })
}

enum ClassifiedInput {
    Dockerfile {
        context_dir: PathBuf,
        dockerfile: Option<PathBuf>,
    },
    OciLayoutDir(PathBuf),
    LocalArchive(PathBuf),
    RootfsTar(PathBuf),
    ImageRef(String),
}

fn classify_input(args: &ImageConvertArgs) -> std::result::Result<ClassifiedInput, CliError> {
    let trimmed = args.input.trim();
    if trimmed.is_empty() {
        return Err(CliError::validation("<INPUT> must not be empty"));
    }

    let path = Path::new(trimmed);
    if args.from_tar {
        if !path.exists() {
            return Err(CliError::validation(format!(
                "input tar path '{trimmed}' does not exist"
            )));
        }
        if !path.is_file() {
            return Err(CliError::validation(format!(
                "input path '{trimmed}' with --from-tar must be a regular file"
            )));
        }
        return Ok(ClassifiedInput::RootfsTar(path.to_path_buf()));
    }

    if path.is_dir() {
        if path.join("oci-layout").is_file() && path.join("index.json").is_file() {
            return Ok(ClassifiedInput::OciLayoutDir(path.to_path_buf()));
        }
        if path.join("Dockerfile").is_file() {
            return Ok(ClassifiedInput::Dockerfile {
                context_dir: path.to_path_buf(),
                dockerfile: None,
            });
        }
        return Err(CliError::validation(format!(
            "directory '{trimmed}' contains neither a Dockerfile nor an OCI Image Layout (oci-layout + index.json)"
        )));
    }

    if path.is_file() {
        let is_dockerfile = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name == "Dockerfile" || name.starts_with("Dockerfile."));
        if is_dockerfile {
            let context_dir = effective_parent_dir(path);
            return Ok(ClassifiedInput::Dockerfile {
                context_dir,
                dockerfile: Some(path.to_path_buf()),
            });
        }
        return Ok(ClassifiedInput::LocalArchive(path.to_path_buf()));
    }

    if looks_like_missing_file_path(trimmed) {
        return Err(CliError::validation(format!(
            "input path '{trimmed}' does not exist"
        )));
    }

    Ok(ClassifiedInput::ImageRef(trimmed.to_owned()))
}

fn looks_like_missing_file_path(input: &str) -> bool {
    let lower = input.to_ascii_lowercase();
    let has_single_ext = Path::new(input).extension().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("tar")
            || ext.eq_ignore_ascii_case("tgz")
            || ext.eq_ignore_ascii_case("ext4")
    });
    input.starts_with("./")
        || input.starts_with("../")
        || input.starts_with('/')
        || has_single_ext
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".tar.zst")
        || input.ends_with("Dockerfile")
}

fn unpack_classified_source(
    source: ClassifiedInput,
    args: &ImageConvertArgs,
    platform: &OciPlatformSpec,
    runner: &dyn ContainerRunner,
    staging_dir: &Path,
    rootfs_dir: &Path,
) -> std::result::Result<(ImageSourceKind, Option<String>), CliError> {
    match source {
        ClassifiedInput::Dockerfile {
            context_dir,
            dockerfile,
        } => unpack_dockerfile_source(
            &context_dir,
            dockerfile.as_deref(),
            args,
            platform,
            runner,
            staging_dir,
            rootfs_dir,
        ),
        ClassifiedInput::ImageRef(image_ref) => {
            let (engine, engine_bin) = resolve_container_engine(args.engine, runner)?;
            let export_tar = staging_dir.join("export.tar");
            let explicit_platform = args.platform.as_ref().map(|_| platform);
            runner.export_image_tar(
                engine,
                &engine_bin,
                &image_ref,
                explicit_platform,
                &export_tar,
            )?;
            unpack_flattened_rootfs_tar(
                &export_tar,
                rootfs_dir,
                DEFAULT_MAX_OCI_IMAGE_BYTES,
                SpecialEntryPolicy::Skip,
            )
            .map_err(|err| map_workspace_error(&err))?;
            Ok((ImageSourceKind::ImageRef, Some(image_ref)))
        }
        ClassifiedInput::OciLayoutDir(layout_dir) => {
            let res = unpack_oci_layout_dir(
                &layout_dir,
                rootfs_dir,
                platform,
                args.tag.as_deref(),
                DEFAULT_MAX_OCI_IMAGE_BYTES,
                SpecialEntryPolicy::Skip,
            )
            .map_err(|err| map_workspace_error(&err))?;
            Ok((ImageSourceKind::OciLayout, res.repo_tag_hint))
        }
        ClassifiedInput::LocalArchive(archive_path) => {
            let res = unpack_local_archive(
                &archive_path,
                rootfs_dir,
                platform,
                args.tag.as_deref(),
                DEFAULT_MAX_OCI_IMAGE_BYTES,
                SpecialEntryPolicy::Skip,
            )
            .map_err(|err| map_workspace_error(&err))?;
            let kind = match res.format {
                LocalArchiveFormat::DockerSave => ImageSourceKind::DockerSave,
                LocalArchiveFormat::OciLayout => ImageSourceKind::OciLayout,
                LocalArchiveFormat::FlattenedRootfs => ImageSourceKind::RootfsTar,
            };
            Ok((kind, res.repo_tag_hint))
        }
        ClassifiedInput::RootfsTar(tar_path) => {
            unpack_flattened_rootfs_tar(
                &tar_path,
                rootfs_dir,
                DEFAULT_MAX_OCI_IMAGE_BYTES,
                SpecialEntryPolicy::Skip,
            )
            .map_err(|err| map_workspace_error(&err))?;
            Ok((ImageSourceKind::RootfsTar, None))
        }
    }
}

fn unpack_dockerfile_source(
    context_dir: &Path,
    dockerfile: Option<&Path>,
    args: &ImageConvertArgs,
    platform: &OciPlatformSpec,
    runner: &dyn ContainerRunner,
    staging_dir: &Path,
    rootfs_dir: &Path,
) -> std::result::Result<(ImageSourceKind, Option<String>), CliError> {
    let (engine, engine_bin) = resolve_container_engine(args.engine, runner)?;
    let (effective_tag, temporary_tag) = match &args.tag {
        Some(explicit) => (explicit.clone(), false),
        None => (
            format!(
                "micro-agents-build:{}",
                Ulid::new().to_string().to_lowercase()
            ),
            true,
        ),
    };
    runner.build_image(
        engine,
        &engine_bin,
        context_dir,
        dockerfile,
        &effective_tag,
        platform,
    )?;
    let export_tar = staging_dir.join("export.tar");
    let export_res = runner.export_image_tar(
        engine,
        &engine_bin,
        &effective_tag,
        Some(platform),
        &export_tar,
    );
    if temporary_tag {
        runner.remove_image(&engine_bin, &effective_tag);
    }
    export_res?;

    unpack_flattened_rootfs_tar(
        &export_tar,
        rootfs_dir,
        DEFAULT_MAX_OCI_IMAGE_BYTES,
        SpecialEntryPolicy::Skip,
    )
    .map_err(|err| map_workspace_error(&err))?;
    let hint = if temporary_tag {
        None
    } else {
        Some(effective_tag)
    };
    Ok((ImageSourceKind::Dockerfile, hint))
}

fn resolve_container_engine(
    explicit: Option<ContainerEngine>,
    runner: &dyn ContainerRunner,
) -> std::result::Result<(ContainerEngine, PathBuf), CliError> {
    if let Some(engine) = explicit {
        return runner
            .find_engine_binary(engine)
            .map(|path| (engine, path))
            .ok_or_else(|| {
                CliError::operational(format!("container engine '{engine}' was not found in PATH"))
            });
    }

    if let Some(raw_cli) = runner.env_var("CONTAINER_CLI") {
        let trimmed = raw_cli.trim();
        if !trimmed.is_empty() {
            let engine = if trimmed.contains("podman") {
                ContainerEngine::Podman
            } else {
                ContainerEngine::Docker
            };
            let candidate = Path::new(trimmed);
            if candidate.components().count() > 1 {
                if candidate.is_file() {
                    return Ok((engine, candidate.to_path_buf()));
                }
                return Err(CliError::operational(format!(
                    "CONTAINER_CLI='{trimmed}' does not exist"
                )));
            }
            return runner
                .find_engine_binary(engine)
                .map(|path| (engine, path))
                .ok_or_else(|| {
                    CliError::operational(format!(
                        "CONTAINER_CLI='{trimmed}' was not found in PATH"
                    ))
                });
        }
    }

    let docker = runner.find_engine_binary(ContainerEngine::Docker);
    let podman = runner.find_engine_binary(ContainerEngine::Podman);

    // Prefer native Linux docker over WSL 2 Windows DrvFs interop (`/mnt/*`), then podman.
    if let Some(docker_path) = &docker
        && !docker_path.starts_with("/mnt/")
    {
        return Ok((ContainerEngine::Docker, docker_path.clone()));
    }
    if let Some(podman_path) = podman {
        return Ok((ContainerEngine::Podman, podman_path));
    }
    if let Some(docker_path) = docker {
        return Ok((ContainerEngine::Docker, docker_path));
    }

    Err(CliError::operational(
        "neither `docker` nor `podman` found in PATH (install one or convert an OCI/Docker archive)",
    ))
}

fn prepare_guest_rootfs(rootfs_dir: &Path) -> std::result::Result<(), CliError> {
    for rel in GUEST_MOUNTPOINT_DIRS {
        let dir = rootfs_dir.join(rel);
        if fs::symlink_metadata(&dir).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(CliError::operational(format!(
                "guest mountpoint '/{rel}' is a symlink in rootfs"
            )));
        }
        fs::create_dir_all(&dir).map_err(|err| {
            CliError::operational(format!("failed creating guest mountpoint '/{rel}': {err}"))
        })?;
    }

    let tmp_dir = rootfs_dir.join("tmp");
    fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o1777))
        .map_err(|err| CliError::operational(format!("failed setting mode 1777 on /tmp: {err}")))?;

    for artifact in [".dockerenv", "run/.containerenv"] {
        let path = rootfs_dir.join(artifact);
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.is_dir() {
                let _ = fs::remove_dir_all(&path);
            } else {
                let _ = fs::remove_file(&path);
            }
        }
    }

    for entry_res in WalkDir::new(rootfs_dir).follow_links(false) {
        let entry = entry_res
            .map_err(|err| CliError::operational(format!("failed walking staged rootfs: {err}")))?;
        let ft = entry.file_type();
        if ft.is_block_device() || ft.is_char_device() || ft.is_fifo() {
            fs::remove_file(entry.path()).map_err(|err| {
                CliError::operational(format!(
                    "failed removing special file '{}': {err}",
                    entry.path().display()
                ))
            })?;
        }
    }

    Ok(())
}

fn validate_guest_rootfs(rootfs_dir: &Path) -> std::result::Result<Vec<String>, CliError> {
    let mut warnings = Vec::new();

    let ca_bundle = rootfs_dir.join("etc/ssl/certs/ca-certificates.crt");
    match fs::symlink_metadata(&ca_bundle) {
        Ok(meta) => {
            if meta.is_file() && (meta.permissions().mode() & 0o004 == 0) {
                warnings.push(
                    "/etc/ssl/certs/ca-certificates.crt is not world-readable (non-root agent HTTPS egress may fail)".to_owned(),
                );
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            warnings.push(
                "missing /etc/ssl/certs/ca-certificates.crt (Credential Proxy HTTPS egress requires CA certificates)".to_owned(),
            );
        }
        Err(err) => {
            return Err(CliError::operational(format!(
                "failed inspecting /etc/ssl/certs/ca-certificates.crt: {err}"
            )));
        }
    }

    let passwd = rootfs_dir.join("etc/passwd");
    match fs::symlink_metadata(&passwd) {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            warnings.push(
                "missing /etc/passwd (Guest Supervisor drops privileges to unprivileged agent UID/GID)".to_owned(),
            );
        }
        Err(err) => {
            return Err(CliError::operational(format!(
                "failed inspecting /etc/passwd: {err}"
            )));
        }
    }

    if !has_non_root_path_executable(rootfs_dir)? {
        warnings.push(
            "no non-root executable binaries found on standard guest PATH directories (/opt/micro-agents/bin, /usr/local/sbin, /usr/local/bin, /usr/sbin, /usr/bin, /sbin, /bin)".to_owned(),
        );
    }

    Ok(warnings)
}

/// Maximum symlink resolution hops inside the guest rootfs before giving up.
const MAX_SYMLINK_HOPS: usize = 8;

fn has_non_root_path_executable(rootfs_dir: &Path) -> std::result::Result<bool, CliError> {
    for rel_dir in GUEST_PATH_DIRS {
        let dir = rootfs_dir.join(rel_dir);
        let Ok(dir_meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if !dir_meta.is_dir() || (dir_meta.permissions().mode() & 0o001 == 0) {
            continue;
        }
        let entries = fs::read_dir(&dir).map_err(|err| {
            CliError::operational(format!("failed reading guest PATH dir '/{rel_dir}': {err}"))
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|err| {
                CliError::operational(format!("failed iterating '/{rel_dir}': {err}"))
            })?;
            let Ok(rel_entry) = entry.path().strip_prefix(rootfs_dir).map(Path::to_path_buf) else {
                continue;
            };
            if is_non_root_executable_in_rootfs(rootfs_dir, &rel_entry) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn is_non_root_executable_in_rootfs(rootfs_dir: &Path, initial_rel: &Path) -> bool {
    let mut current_rel = initial_rel.to_path_buf();
    for _ in 0..=MAX_SYMLINK_HOPS {
        let candidate = rootfs_dir.join(&current_rel);
        let Ok(meta) = fs::symlink_metadata(&candidate) else {
            return false;
        };
        if meta.is_file() {
            return meta.permissions().mode() & 0o001 != 0;
        }
        if !meta.file_type().is_symlink() {
            return false;
        }
        let Ok(target) = fs::read_link(&candidate) else {
            return false;
        };
        let Some(next_rel) = resolve_guest_symlink_rel(&current_rel, &target) else {
            return false;
        };
        current_rel = next_rel;
    }
    false
}

fn resolve_guest_symlink_rel(link_rel: &Path, target: &Path) -> Option<PathBuf> {
    let mut stack: Vec<std::ffi::OsString> = if target.is_absolute() {
        Vec::new()
    } else {
        link_rel
            .parent()
            .into_iter()
            .flat_map(Path::components)
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => Some(s.to_os_string()),
                _ => None,
            })
            .collect()
    };

    for comp in target.components() {
        match comp {
            std::path::Component::Normal(s) => stack.push(s.to_os_string()),
            std::path::Component::ParentDir => {
                let _ = stack.pop();
            }
            std::path::Component::CurDir | std::path::Component::RootDir => {}
            std::path::Component::Prefix(_) => return None,
        }
    }

    if stack.is_empty() {
        return None;
    }
    Some(stack.into_iter().collect())
}

fn validate_output_destination(
    output: Option<&Path>,
    force: bool,
) -> std::result::Result<(), CliError> {
    let Some(out) = output else {
        return Ok(());
    };
    if fs::metadata(out).is_ok_and(|meta| meta.is_dir()) {
        return Err(CliError::validation(format!(
            "--output path '{}' is a directory",
            out.display()
        )));
    }
    ensure_output_writable(out, force)
}

fn ensure_output_writable(out: &Path, force: bool) -> std::result::Result<(), CliError> {
    if !force && fs::symlink_metadata(out).is_ok() {
        return Err(CliError::auth_or_policy(format!(
            "output file '{}' already exists (pass --force to overwrite)",
            out.display()
        )));
    }
    Ok(())
}

fn install_built_image(
    tmp_image: &Path,
    dest_parent: &Path,
    sha256: &str,
    explicit_output: Option<&Path>,
    force: bool,
) -> std::result::Result<PathBuf, CliError> {
    if let Some(out) = explicit_output {
        if let Err(err) = ensure_output_writable(out, force) {
            let _ = fs::remove_file(tmp_image);
            return Err(err);
        }
        if let Err(err) = atomic_replace_file(tmp_image, out) {
            let _ = fs::remove_file(tmp_image);
            return Err(CliError::operational(err.to_string()));
        }
        return Ok(out.to_path_buf());
    }

    let final_path = dest_parent.join(format!("{sha256}.ext4"));
    if fs::symlink_metadata(&final_path).is_ok_and(|meta| meta.is_file()) {
        // Digest-addressed image is already installed; keep existing file idempotently.
        let _ = fs::remove_file(tmp_image);
        return Ok(final_path);
    }

    if let Err(err) = atomic_replace_file(tmp_image, &final_path) {
        let _ = fs::remove_file(tmp_image);
        return Err(CliError::operational(err.to_string()));
    }
    Ok(final_path)
}

fn format_manifest_image(
    repo_hint: Option<&str>,
    tag_arg: Option<&str>,
    raw_input: &str,
    sha256: &str,
) -> String {
    let candidate = repo_hint
        .or(tag_arg)
        .map_or_else(|| slug_from_input(raw_input), normalize_repo_slug);
    let full = format!("{candidate}@sha256:{sha256}");
    if OciImageRef::parse(&full).is_ok() {
        full
    } else {
        format!("local/rootfs@sha256:{sha256}")
    }
}

fn normalize_repo_slug(raw: &str) -> String {
    let without_digest = raw.split('@').next().unwrap_or(raw).trim();
    let without_tag = match without_digest.rfind('/') {
        Some(last_slash) => {
            let (prefix, tail) = without_digest.split_at(last_slash + 1);
            let tail_no_tag = tail.split(':').next().unwrap_or(tail);
            format!("{prefix}{tail_no_tag}")
        }
        None => without_digest
            .split(':')
            .next()
            .unwrap_or(without_digest)
            .to_owned(),
    };
    let lower = without_tag.trim_matches('/').to_ascii_lowercase();
    if lower.is_empty() {
        return "local/rootfs".to_owned();
    }
    if lower.contains('/') {
        lower
    } else {
        format!("local/{lower}")
    }
}

fn slug_from_input(raw_input: &str) -> String {
    let path = Path::new(raw_input);
    let raw_name = if path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "Dockerfile" || n.starts_with("Dockerfile."))
    {
        path.parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("rootfs")
    } else {
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(raw_input)
    };
    let stripped = strip_archive_suffixes(raw_name);
    let sanitized: String = stripped
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches(['-', '.']);
    if trimmed.is_empty() {
        "local/rootfs".to_owned()
    } else {
        format!("local/{trimmed}")
    }
}

fn strip_archive_suffixes(name: &str) -> &str {
    for suffix in [".tar.zst", ".tar.gz", ".tgz", ".tar"] {
        if let Some(stem) = name.strip_suffix(suffix) {
            return stem;
        }
    }
    name
}

fn effective_parent_dir(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn resolve_runtime_dir(
    config_path: Option<&Path>,
    runtime_dir_override: Option<&Path>,
) -> std::result::Result<PathBuf, CliError> {
    let toml_content = match config_path {
        Some(path) => Some(fs::read_to_string(path).map_err(|err| {
            CliError::validation(format!("failed reading config '{}': {err}", path.display()))
        })?),
        None => None,
    };
    let env_vars: BTreeMap<String, String> = std::env::vars().collect();
    let overrides = ConfigOverrides {
        runtime_dir: runtime_dir_override.map(Path::to_path_buf),
        ..ConfigOverrides::default()
    };
    let config = load_runtime_config(toml_content.as_deref(), &env_vars, &overrides)
        .map_err(|err| CliError::validation(err.to_string()))?;
    Ok(config.runtime_dir)
}

fn map_workspace_error(err: &WorkspaceError) -> CliError {
    if err.is_invalid_input() {
        CliError::validation(err.to_string())
    } else {
        CliError::operational(err.to_string())
    }
}

fn emit_warnings_to_stderr(warnings: &[String]) {
    let mut stderr = io::stderr();
    for warning in warnings {
        let _ = writeln!(stderr, "warning: {warning}");
    }
}

/// Formats an [`ImageConvertReport`] for human-readable terminal output.
#[must_use]
pub fn format_convert_report(report: &ImageConvertReport) -> String {
    let e2fsck_label = match report.e2fsck_status {
        E2fsckStatus::Verified => "verified",
        E2fsckStatus::Skipped => "skipped (e2fsck not found)",
    };
    format!(
        "=== rootfs.ext4 ready ===\nSource    : {}\nPlatform  : {}\nPath      : {}\nSize      : {} bytes\nSHA-256   : {}\ne2fsck    : {}\nManifest  : image: \"{}\"",
        report.source_kind,
        report.target_platform,
        report.output_path.display(),
        report.size_bytes,
        report.sha256,
        e2fsck_label,
        report.manifest_image
    )
}
