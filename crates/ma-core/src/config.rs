//! Host operational configuration (`runtime.toml`), precedence loading, and startup guards.

use std::backtrace::Backtrace;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::path::{Path, PathBuf};
use std::time::Duration;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[path = "config_meta.rs"]
mod meta;
#[doc(inline)]
pub use meta::{
    ConfigFieldMeta, ConfigSection, ConfigValueKind, CredentialVariantMeta, SubFieldMeta,
    credential_profile_variants, lookup_config_field, lookup_credential_variant,
    operator_token_fields, runtime_config_metadata,
};

/// Canonical schema version supported by `runtime.toml`.
pub const CONFIG_SCHEMA_VERSION: &str = "v1";

/// Error returned while parsing, merging, or validating `runtime.toml`.
#[derive(Debug)]
pub struct ConfigError {
    kind: ErrorKind,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    Parse(String),
    UnsupportedSchemaVersion(String),
    InvalidEnvOverride { key: String, reason: String },
    DrvFsUnsupported(PathBuf),
    InvalidSetting { key: String, reason: String },
}

impl ConfigError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            backtrace: Backtrace::capture(),
        }
    }

    /// Returns `true` when the runtime directory resides on an unsupported WSL 2 `DrvFs` path.
    #[must_use]
    pub fn is_drvfs_unsupported(&self) -> bool {
        matches!(self.kind, ErrorKind::DrvFsUnsupported(_))
    }

    /// Returns `true` when a setting holds a value outside its supported set.
    #[must_use]
    pub fn is_invalid_setting(&self) -> bool {
        matches!(self.kind, ErrorKind::InvalidSetting { .. })
    }

    /// Returns `true` when parsing TOML failed (including unknown fields).
    #[must_use]
    pub fn is_parse(&self) -> bool {
        matches!(self.kind, ErrorKind::Parse(_))
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for ConfigError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ErrorKind::Parse(msg) => write!(f, "invalid runtime.toml: {msg}"),
            ErrorKind::UnsupportedSchemaVersion(ver) => {
                write!(
                    f,
                    "unsupported runtime.toml schema_version '{ver}' (expected '{CONFIG_SCHEMA_VERSION}')"
                )
            }
            ErrorKind::InvalidEnvOverride { key, reason } => {
                write!(f, "invalid environment override '{key}': {reason}")
            }
            ErrorKind::InvalidSetting { key, reason } => {
                write!(f, "invalid runtime.toml setting '{key}': {reason}")
            }
            ErrorKind::DrvFsUnsupported(path) => write!(
                f,
                "runtime_dir '{}' appears to reside on a Windows DrvFs mount under WSL 2; \
                 SQLite WAL and ext4 scratch images require a native Linux filesystem (for example /var/lib/micro-agents or ~/.local/share/micro-agents)",
                path.display()
            ),
        }
    }
}

impl Error for ConfigError {}

/// Top-level host operational configuration (`runtime.toml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    /// Configuration schema version (`"v1"`).
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    /// Root directory for state, telemetry, objects, images, workspaces, sandboxes, and `run/`.
    #[serde(default = "default_runtime_dir")]
    pub runtime_dir: PathBuf,
    /// VMM backend and lifecycle timeout configuration.
    #[serde(default)]
    pub vmm: VmmConfig,
    /// Independent listener configurations (Operator, Webhooks, Observability).
    #[serde(default)]
    pub listeners: ListenersConfig,
    /// Pluggable Object Store configuration.
    #[serde(default)]
    pub object_store: ObjectStoreConfig,
    /// Host Secret provider configuration.
    #[serde(default)]
    pub secrets: SecretsConfig,
    /// Burst Sandbox Scheduler budgets and limits.
    #[serde(default)]
    pub scheduler: SchedulerConfig,
    /// Host-staged Workspace cache and timeout settings.
    #[serde(default)]
    pub workspaces: WorkspacesConfig,
    /// Global egress ceiling policy.
    #[serde(default)]
    pub egress: EgressConfig,
    /// Named host-side Credential Profiles referenced by manifests.
    #[serde(default)]
    pub credentials: BTreeMap<String, CredentialProfile>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        default_config_with_runtime_dir(default_runtime_dir())
    }
}

fn default_config_with_runtime_dir(runtime_dir: PathBuf) -> RuntimeConfig {
    RuntimeConfig {
        schema_version: default_schema_version(),
        runtime_dir,
        vmm: VmmConfig::default(),
        listeners: ListenersConfig::default(),
        object_store: ObjectStoreConfig::default(),
        secrets: SecretsConfig::default(),
        scheduler: SchedulerConfig::default(),
        workspaces: WorkspacesConfig::default(),
        egress: EgressConfig::default(),
        credentials: BTreeMap::new(),
    }
}

impl RuntimeConfig {
    /// Returns the resolved path to the Operator IPC socket (`<runtime_dir>/run/runtime.sock` by default).
    #[must_use]
    pub fn operator_uds_path(&self) -> PathBuf {
        self.listeners
            .operator
            .uds_path
            .clone()
            .unwrap_or_else(|| self.runtime_dir.join("run").join("runtime.sock"))
    }

    /// Returns the resolved path to `state/runtime.db`.
    #[must_use]
    pub fn state_db_path(&self) -> PathBuf {
        self.runtime_dir.join("state").join("runtime.db")
    }

    /// Returns the resolved root directory for the local `file://` Object Store.
    #[must_use]
    pub fn object_store_local_root(&self) -> PathBuf {
        if let Some(url) = &self.object_store.url {
            if let Some(rest) = url.strip_prefix("file://") {
                return PathBuf::from(rest);
            }
            return PathBuf::from(url);
        }
        self.runtime_dir.join("objects")
    }

    /// Returns the resolved path to the backing secrets store (`secrets.enc` or `secrets.env`).
    #[must_use]
    pub fn secrets_file_path(&self) -> PathBuf {
        if let Some(path) = &self.secrets.file {
            return path.clone();
        }
        if self.secrets.provider == "env_file" {
            self.runtime_dir.join("secrets.env")
        } else {
            self.runtime_dir.join("secrets.enc")
        }
    }
}

/// VMM backend selection and sandbox timeout configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VmmConfig {
    /// Backend identifier (`firecracker`, `vz`, or `fake`).
    #[serde(default = "default_vmm_backend")]
    pub backend: String,
    /// Firecracker isolation mode (`direct` or `jailer`).
    #[serde(default = "default_isolation_mode")]
    pub isolation_mode: String,
    /// Maximum wait for Guest Supervisor `Ready`.
    #[serde(default = "default_boot_timeout", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub boot_timeout: Duration,
    /// Interval between guest heartbeats.
    #[serde(default = "default_heartbeat_interval", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub heartbeat_interval: Duration,
    /// Maximum silent interval before classifying `heartbeat_timeout`.
    #[serde(default = "default_heartbeat_timeout", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub heartbeat_timeout: Duration,
    /// Grace window between `SIGTERM` and `SIGKILL` during cancellation.
    #[serde(default = "default_teardown_grace", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub teardown_grace: Duration,
    /// Maximum drain time on daemon `SIGTERM`.
    #[serde(default = "default_shutdown_drain_timeout", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub shutdown_drain_timeout: Duration,
    /// Firecracker `jailer` privilege-separation and per-Sandbox UID/GID configuration.
    #[serde(default)]
    pub jailer: JailerVmmConfig,
}

impl Default for VmmConfig {
    fn default() -> Self {
        Self {
            backend: default_vmm_backend(),
            isolation_mode: default_isolation_mode(),
            boot_timeout: default_boot_timeout(),
            heartbeat_interval: default_heartbeat_interval(),
            heartbeat_timeout: default_heartbeat_timeout(),
            teardown_grace: default_teardown_grace(),
            shutdown_drain_timeout: default_shutdown_drain_timeout(),
            jailer: JailerVmmConfig::default(),
        }
    }
}

/// Firecracker `jailer` privilege-separation and per-Sandbox UID/GID pool configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JailerVmmConfig {
    /// Unprivileged OS user the Runtime daemon drops to after forking the Jail Broker.
    #[serde(default = "default_jailer_daemon_user")]
    pub daemon_user: String,
    /// Unprivileged OS group the Runtime daemon drops to after forking the Jail Broker.
    #[serde(default = "default_jailer_daemon_group")]
    pub daemon_group: String,
    /// Inclusive start of the per-Sandbox numeric UID/GID range (`>= 1`).
    #[serde(default = "default_jailer_uid_range_start")]
    pub uid_range_start: u32,
    /// Inclusive end of the per-Sandbox numeric UID/GID range (`>= uid_range_start`).
    #[serde(default = "default_jailer_uid_range_end")]
    pub uid_range_end: u32,
    /// Base directory where `jailer` constructs per-VM chroot jails (defaults to `/srv/jailer`).
    #[serde(default = "default_jailer_chroot_base_dir")]
    pub chroot_base_dir: PathBuf,
    /// Optional parent `cgroup v2` path passed to `jailer --parent-cgroup`.
    #[serde(default)]
    pub parent_cgroup: Option<String>,
    /// Optional NUMA node pinning passed to `jailer --numa-node`.
    #[serde(default)]
    pub numa_node: Option<u32>,
}

impl Default for JailerVmmConfig {
    fn default() -> Self {
        Self {
            daemon_user: default_jailer_daemon_user(),
            daemon_group: default_jailer_daemon_group(),
            uid_range_start: default_jailer_uid_range_start(),
            uid_range_end: default_jailer_uid_range_end(),
            chroot_base_dir: default_jailer_chroot_base_dir(),
            parent_cgroup: None,
            numa_node: None,
        }
    }
}

/// Three-listener trust-separated network/IPC surface configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListenersConfig {
    /// Operator Control API & Dashboard listener.
    #[serde(default)]
    pub operator: OperatorListenerConfig,
    /// External Webhook Ingress listener (`/webhooks/v1/{trigger}`).
    #[serde(default)]
    pub webhooks: WebhookListenerConfig,
    /// Observability & health listener (`/metrics`, `/healthz`, `/readyz`).
    #[serde(default)]
    pub observability: ObservabilityListenerConfig,
}

/// Scoped RBAC role assigned to an Operator HTTP bearer token or session cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OperatorRole {
    /// Full Operator Control API permissions (excluding raw Secret writes over HTTP).
    Admin,
    /// Manage bundles, start/cancel Flow Runs, approve/reject Actions, replay DLQ, ack alerts.
    Operator,
    /// Read-only inspection plus local trigger event ingestion (`POST /api/v1/triggers/{name}/events`).
    Ingest,
    /// Strictly read-only inspection (`GET`/`HEAD` routes only).
    ReadOnly,
}

impl Display for OperatorRole {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Admin => f.write_str("admin"),
            Self::Operator => f.write_str("operator"),
            Self::Ingest => f.write_str("ingest"),
            Self::ReadOnly => f.write_str("read_only"),
        }
    }
}

/// Configured Operator HTTP authentication token entry (hash-verified in constant time).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OperatorTokenConfig {
    /// Human-readable token identifier recorded in audit logs and session subjects.
    pub name: String,
    /// Authorization role granted to bearers of this token.
    pub role: OperatorRole,
    /// Hex-encoded SHA-256 hash of the raw bearer token.
    #[serde(default)]
    pub token_sha256: Option<String>,
    /// Optional logical secret name in the host [`SecretProvider`] holding the raw token.
    #[serde(default)]
    pub secret: Option<String>,
}

/// Operator Control API listener configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OperatorListenerConfig {
    /// Local Unix domain socket path.
    pub uds_path: Option<PathBuf>,
    /// Optional HTTP bind address (`host:port`).
    pub http_bind: Option<String>,
    /// Explicit acknowledgement that a reverse proxy terminates TLS for non-loopback HTTP binds.
    #[serde(default)]
    pub trust_proxy_tls: bool,
    /// Optional TLS certificate PEM path.
    pub tls_cert_file: Option<PathBuf>,
    /// Optional TLS private key PEM path.
    pub tls_key_file: Option<PathBuf>,
    /// Scoped bearer tokens accepted by the Operator HTTP listener.
    #[serde(default)]
    pub tokens: Vec<OperatorTokenConfig>,
    /// Explicit `Host` / `Origin` allowlist for DNS-rebinding and anti-CSRF protection.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Optional signed session cookie lifetime (defaults to `12h`).
    #[serde(default, with = "humantime_serde")]
    #[schemars(with = "Option<String>")]
    pub session_ttl: Option<Duration>,
}

/// External Webhook Ingress listener configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebhookListenerConfig {
    /// Optional HTTP bind address (`host:port`).
    pub http_bind: Option<String>,
}

/// Observability and health listener configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ObservabilityListenerConfig {
    /// Optional HTTP bind address (`host:port`).
    pub http_bind: Option<String>,
}

/// Pluggable Object Store configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ObjectStoreConfig {
    /// Object store URL (defaults to `file://<runtime_dir>/objects`).
    pub url: Option<String>,
}

/// Host Secret provider configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretsConfig {
    /// Secret provider backend (`env_file` or `encrypted_file`).
    #[serde(default = "default_secrets_provider")]
    pub provider: String,
    /// Path to encrypted secret store (`secrets.enc`) or env file.
    pub file: Option<PathBuf>,
    /// Optional path to master key file (for example `systemd` `LoadCredential=`).
    pub master_key_file: Option<PathBuf>,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        Self {
            provider: default_secrets_provider(),
            file: None,
            master_key_file: None,
        }
    }
}

/// Burst Sandbox Scheduler budget and concurrency configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SchedulerConfig {
    /// vCPU oversubscription multiplier (default `2.0`).
    #[serde(default = "default_vcpu_oversubscription")]
    pub vcpu_oversubscription: f64,
    /// Fraction of capacity reserved for Consultation invocations (default `0.20`).
    #[serde(default = "default_reserved_consult_ratio")]
    pub reserved_consult_ratio: f64,
    /// Minimum memory floor reserved for Consultation invocations in MiB.
    #[serde(default = "default_reserved_consult_min_memory_mib")]
    pub reserved_consult_min_memory_mib: u64,
    /// Minimum vCPUs reserved for Consultation invocations.
    #[serde(default = "default_reserved_consult_min_vcpus")]
    pub reserved_consult_min_vcpus: u32,
    /// Maximum concurrent sandboxes across the host.
    #[serde(default = "default_max_sandboxes")]
    pub max_sandboxes: u32,
    /// Maximum queued invocations before returning `rejected_capacity`.
    #[serde(default = "default_max_queue_depth")]
    pub max_queue_depth: u32,
    /// Maximum time an invocation may wait in the queue.
    #[serde(default = "default_max_queue_wait", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub max_queue_wait: Duration,
    /// Age threshold after which queued large invocations block smaller backfills.
    #[serde(default = "default_starvation_threshold", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub starvation_threshold: Duration,
    /// Maximum concurrent OCI rootfs pulls.
    #[serde(default = "default_max_concurrent_image_pulls")]
    pub max_concurrent_image_pulls: u32,
    /// Maximum automatic infrastructure retries per invocation attempt.
    #[serde(default = "default_max_infra_retries")]
    pub max_infra_retries: u32,
    /// Consecutive VMM boot failures required to open `spawn_breaker`.
    #[serde(default = "default_spawn_breaker_threshold")]
    pub spawn_breaker_threshold: u32,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            vcpu_oversubscription: default_vcpu_oversubscription(),
            reserved_consult_ratio: default_reserved_consult_ratio(),
            reserved_consult_min_memory_mib: default_reserved_consult_min_memory_mib(),
            reserved_consult_min_vcpus: default_reserved_consult_min_vcpus(),
            max_sandboxes: default_max_sandboxes(),
            max_queue_depth: default_max_queue_depth(),
            max_queue_wait: default_max_queue_wait(),
            starvation_threshold: default_starvation_threshold(),
            max_concurrent_image_pulls: default_max_concurrent_image_pulls(),
            max_infra_retries: default_max_infra_retries(),
            spawn_breaker_threshold: default_spawn_breaker_threshold(),
        }
    }
}

/// Host Workspace staging and LRU cache configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkspacesConfig {
    /// Maximum concurrent host git/ext4 workspace preparations.
    #[serde(default = "default_max_concurrent_workspace_preps")]
    pub max_concurrent_workspace_preps: u32,
    /// Maximum time allowed for workspace preparation.
    #[serde(default = "default_workspace_prep_timeout", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub workspace_prep_timeout: Duration,
    /// Maximum prepared workspace size in MiB.
    #[serde(default = "default_max_workspace_size_mib")]
    pub max_workspace_size_mib: u64,
    /// Maximum bare git mirror cache size in GiB.
    #[serde(default = "default_cache_gib")]
    pub max_mirror_cache_gib: u64,
    /// Maximum RO ext4 snapshot cache size in GiB.
    #[serde(default = "default_cache_gib")]
    pub max_snapshot_cache_gib: u64,
    /// Idle TTL before cached workspace snapshots become eligible for eviction.
    #[serde(default = "default_snapshot_idle_ttl", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub snapshot_idle_ttl: Duration,
}

impl Default for WorkspacesConfig {
    fn default() -> Self {
        Self {
            max_concurrent_workspace_preps: default_max_concurrent_workspace_preps(),
            workspace_prep_timeout: default_workspace_prep_timeout(),
            max_workspace_size_mib: default_max_workspace_size_mib(),
            max_mirror_cache_gib: default_cache_gib(),
            max_snapshot_cache_gib: default_cache_gib(),
            snapshot_idle_ttl: default_snapshot_idle_ttl(),
        }
    }
}

/// Global egress configuration section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EgressConfig {
    /// Global egress ceiling rules that individual manifests cannot widen.
    #[serde(default)]
    pub ceiling: EgressCeilingConfig,
}

/// Global egress ceiling rules enforced by the Credential Proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EgressCeilingConfig {
    /// Domain glob patterns always denied regardless of manifest allowlists.
    #[serde(default)]
    pub deny_domains: Vec<String>,
    /// Policy when a Sentinel Token is sent to an unauthorized host (`block_and_flag` or `terminate_sandbox`).
    #[serde(default = "default_exfiltration_mode")]
    pub sentinel_exfiltration_mode: String,
}

impl Default for EgressCeilingConfig {
    fn default() -> Self {
        Self {
            deny_domains: Vec::new(),
            sentinel_exfiltration_mode: default_exfiltration_mode(),
        }
    }
}

/// Typed host-side Credential Profile binding raw Secrets to hosts and auth schemes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CredentialProfile {
    /// Injects a secret into a named HTTP header on allowlisted HTTPS hosts.
    StaticHeader {
        /// Logical secret name in the `SecretProvider`.
        secret: String,
        /// Permitted HTTPS target hosts.
        hosts: Vec<String>,
        /// Target HTTP header name (for example `x-api-key`).
        header: String,
        /// Optional prefix prepended before the secret value (for example `Bearer `).
        #[serde(default)]
        prefix: Option<String>,
    },
    /// Verifies inbound webhook signatures using HMAC.
    HmacSecret {
        /// Digest algorithm (for example `sha256`).
        algorithm: String,
        /// Logical secret name holding the HMAC shared key.
        secret: String,
    },
    /// Verifies inbound webhook headers using a static shared token.
    StaticToken {
        /// Logical secret name holding the shared token.
        secret: String,
    },
    /// Mints short-lived GitHub App installation tokens on the host.
    GithubApp {
        /// Numeric GitHub App ID.
        app_id: u64,
        /// Numeric GitHub App installation ID.
        installation_id: u64,
        /// Logical secret name holding the PEM RSA private key.
        private_key_secret: String,
        /// Requested fine-grained installation permissions.
        #[serde(default)]
        permissions: BTreeMap<String, String>,
    },
    /// Authenticates against GitLab using a host-side personal or project access token.
    GitlabToken {
        /// Logical secret name holding the GitLab token.
        secret: String,
        /// Target GitLab hostname (for example `gitlab.com`).
        host: String,
    },
}

/// Explicit CLI flag overrides applied with highest precedence (`CLI > env > toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigOverrides {
    /// Override for `runtime_dir`.
    pub runtime_dir: Option<PathBuf>,
    /// Override for `vmm.backend`.
    pub vmm_backend: Option<String>,
    /// Override for `listeners.operator.uds_path`.
    pub operator_uds_path: Option<PathBuf>,
}

/// Loads [`RuntimeConfig`] enforcing `CLI flags > MICRO_AGENTS__* env > runtime.toml` precedence.
///
/// # Errors
///
/// Returns [`ConfigError`] when TOML parsing fails (including unknown fields), the
/// `schema_version` is unsupported, an environment override cannot be parsed, or a mode
/// setting (`vmm.backend`, `vmm.isolation_mode`, `secrets.provider`,
/// `egress.ceiling.sentinel_exfiltration_mode`, HMAC `algorithm`, `object_store.url` scheme)
/// holds an unsupported value.
pub fn load_runtime_config(
    toml_content: Option<&str>,
    env_vars: &BTreeMap<String, String>,
    overrides: &ConfigOverrides,
) -> Result<RuntimeConfig, ConfigError> {
    let mut cfg: RuntimeConfig = match toml_content {
        Some(content) => {
            let table: toml::Table = toml::from_str(content)
                .map_err(|err| ConfigError::new(ErrorKind::Parse(err.to_string())))?;
            let has_explicit_runtime_dir = table.contains_key("runtime_dir");
            let mut parsed: RuntimeConfig = table.try_into().map_err(|err: toml::de::Error| {
                ConfigError::new(ErrorKind::Parse(err.to_string()))
            })?;
            if !has_explicit_runtime_dir {
                parsed.runtime_dir = runtime_dir_from_env(env_vars);
            }
            parsed
        }
        None => default_config_with_runtime_dir(runtime_dir_from_env(env_vars)),
    };

    if cfg.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(ConfigError::new(ErrorKind::UnsupportedSchemaVersion(
            cfg.schema_version,
        )));
    }

    apply_env_overrides(&mut cfg, env_vars)?;

    if let Some(dir) = &overrides.runtime_dir {
        cfg.runtime_dir.clone_from(dir);
    }
    if let Some(backend) = &overrides.vmm_backend {
        cfg.vmm.backend.clone_from(backend);
    }
    if let Some(uds_path) = &overrides.operator_uds_path {
        cfg.listeners.operator.uds_path = Some(uds_path.clone());
    }

    validate_settings(&cfg)?;
    Ok(cfg)
}

/// Supported `vmm.backend` identifiers.
const VMM_BACKENDS: &[&str] = &["firecracker", "vz", "fake"];
/// Supported `vmm.isolation_mode` values (matched case-insensitively by the Firecracker backend).
const ISOLATION_MODES: &[&str] = &["direct", "jailer"];
/// Supported `secrets.provider` values.
const SECRET_PROVIDERS: &[&str] = &["env_file", "encrypted_file"];
/// Supported `egress.ceiling.sentinel_exfiltration_mode` values (empty means the default).
const EXFILTRATION_MODES: &[&str] = &["", "block_and_flag", "terminate_sandbox"];
/// Supported `hmac_secret` digest algorithms (matched case-insensitively).
const HMAC_ALGORITHMS: &[&str] = &["sha256", "sha512"];

fn validate_settings(cfg: &RuntimeConfig) -> Result<(), ConfigError> {
    check_one_of("vmm.backend", &cfg.vmm.backend, VMM_BACKENDS, false)?;
    check_one_of(
        "vmm.isolation_mode",
        &cfg.vmm.isolation_mode,
        ISOLATION_MODES,
        true,
    )?;
    check_one_of(
        "secrets.provider",
        &cfg.secrets.provider,
        SECRET_PROVIDERS,
        false,
    )?;
    check_one_of(
        "egress.ceiling.sentinel_exfiltration_mode",
        &cfg.egress.ceiling.sentinel_exfiltration_mode,
        EXFILTRATION_MODES,
        false,
    )?;
    for (name, profile) in &cfg.credentials {
        if let CredentialProfile::HmacSecret { algorithm, .. } = profile {
            check_one_of(
                &format!("credentials.{name}.algorithm"),
                algorithm,
                HMAC_ALGORITHMS,
                true,
            )?;
        }
    }
    if let Some(url) = &cfg.object_store.url
        && url.contains("://")
        && !url.starts_with("file://")
    {
        return Err(ConfigError::new(ErrorKind::InvalidSetting {
            key: "object_store.url".to_owned(),
            reason: format!("unsupported object store URL '{url}' (only file:// is supported)"),
        }));
    }
    validate_jailer_settings(cfg)?;
    Ok(())
}

fn validate_jailer_settings(cfg: &RuntimeConfig) -> Result<(), ConfigError> {
    let jailer = &cfg.vmm.jailer;
    if jailer.daemon_user.trim().is_empty() || jailer.daemon_user == "root" {
        return Err(ConfigError::new(ErrorKind::InvalidSetting {
            key: "vmm.jailer.daemon_user".to_owned(),
            reason: "must name a non-empty unprivileged OS user (never 'root')".to_owned(),
        }));
    }
    if jailer.daemon_group.trim().is_empty() {
        return Err(ConfigError::new(ErrorKind::InvalidSetting {
            key: "vmm.jailer.daemon_group".to_owned(),
            reason: "must name a non-empty OS group".to_owned(),
        }));
    }
    if jailer.chroot_base_dir.as_os_str().is_empty() {
        return Err(ConfigError::new(ErrorKind::InvalidSetting {
            key: "vmm.jailer.chroot_base_dir".to_owned(),
            reason: "must be a non-empty directory path".to_owned(),
        }));
    }
    let pool_required = cfg
        .vmm
        .isolation_mode
        .eq_ignore_ascii_case("jailer")
        .then_some(cfg.scheduler.max_sandboxes);
    validate_jailer_uid_range(jailer, pool_required)?;
    Ok(())
}

/// Validates `[vmm.jailer]` UID pool bounds (`uid_range_start >= 1`, `start <= end`) and
/// optionally checks that the pool capacity covers `required_sandboxes`.
///
/// # Errors
///
/// Returns [`ConfigError`] when the UID range starts at `0`, is inverted, or has fewer UIDs than
/// `required_sandboxes`.
pub fn validate_jailer_uid_range(
    jailer: &JailerVmmConfig,
    required_sandboxes: Option<u32>,
) -> Result<(), ConfigError> {
    if jailer.uid_range_start == 0 {
        return Err(ConfigError::new(ErrorKind::InvalidSetting {
            key: "vmm.jailer.uid_range_start".to_owned(),
            reason: "must be >= 1 (UID 0 is forbidden for jailed VMMs)".to_owned(),
        }));
    }
    if jailer.uid_range_start > jailer.uid_range_end {
        return Err(ConfigError::new(ErrorKind::InvalidSetting {
            key: "vmm.jailer.uid_range_end".to_owned(),
            reason: format!(
                "uid_range_end ({}) must be >= uid_range_start ({})",
                jailer.uid_range_end, jailer.uid_range_start
            ),
        }));
    }
    if let Some(required) = required_sandboxes {
        let pool_size = u64::from(jailer.uid_range_end - jailer.uid_range_start) + 1;
        let required_u64 = u64::from(required);
        if pool_size < required_u64 {
            return Err(ConfigError::new(ErrorKind::InvalidSetting {
                key: "vmm.jailer.uid_range_end".to_owned(),
                reason: format!(
                    "UID range {}..={} provides {pool_size} UID(s), fewer than scheduler.max_sandboxes ({required_u64})",
                    jailer.uid_range_start, jailer.uid_range_end
                ),
            }));
        }
    }
    Ok(())
}

/// Validates that the resolved `daemon_uid` for `daemon_user` is non-zero and does not overlap
/// `[uid_range_start..=uid_range_end]`.
///
/// # Errors
///
/// Returns [`ConfigError`] when `daemon_uid == 0` or falls inside the per-Sandbox UID pool.
pub fn validate_jailer_daemon_uid(
    jailer: &JailerVmmConfig,
    daemon_uid: u32,
) -> Result<(), ConfigError> {
    if daemon_uid == 0 {
        return Err(ConfigError::new(ErrorKind::InvalidSetting {
            key: "vmm.jailer.daemon_user".to_owned(),
            reason: format!(
                "daemon_user '{}' resolved to UID 0 (must be unprivileged)",
                jailer.daemon_user
            ),
        }));
    }
    if daemon_uid >= jailer.uid_range_start && daemon_uid <= jailer.uid_range_end {
        return Err(ConfigError::new(ErrorKind::InvalidSetting {
            key: "vmm.jailer.uid_range_start".to_owned(),
            reason: format!(
                "daemon_user '{}' UID {daemon_uid} collides with per-Sandbox UID range {}..={}",
                jailer.daemon_user, jailer.uid_range_start, jailer.uid_range_end
            ),
        }));
    }
    Ok(())
}

fn check_one_of(
    key: &str,
    value: &str,
    allowed: &[&str],
    ignore_case: bool,
) -> Result<(), ConfigError> {
    let matches = |candidate: &&str| {
        if ignore_case {
            candidate.eq_ignore_ascii_case(value)
        } else {
            *candidate == value
        }
    };
    if allowed.iter().any(matches) {
        return Ok(());
    }
    let listed: Vec<&str> = allowed.iter().copied().filter(|v| !v.is_empty()).collect();
    Err(ConfigError::new(ErrorKind::InvalidSetting {
        key: key.to_owned(),
        reason: format!("'{value}' is not one of {}", listed.join(", ")),
    }))
}

fn apply_env_overrides(
    cfg: &mut RuntimeConfig,
    env_vars: &BTreeMap<String, String>,
) -> Result<(), ConfigError> {
    for (key, value) in env_vars {
        let Some(suffix) = key.strip_prefix("MICRO_AGENTS__") else {
            continue;
        };
        match suffix {
            "RUNTIME_DIR" => cfg.runtime_dir = PathBuf::from(value),
            "VMM__BACKEND" => cfg.vmm.backend.clone_from(value),
            "VMM__ISOLATION_MODE" => cfg.vmm.isolation_mode.clone_from(value),
            "VMM__BOOT_TIMEOUT" => {
                cfg.vmm.boot_timeout = parse_env_duration(key, value)?;
            }
            "VMM__HEARTBEAT_INTERVAL" => {
                cfg.vmm.heartbeat_interval = parse_env_duration(key, value)?;
            }
            "VMM__HEARTBEAT_TIMEOUT" => {
                cfg.vmm.heartbeat_timeout = parse_env_duration(key, value)?;
            }
            "VMM__TEARDOWN_GRACE" => {
                cfg.vmm.teardown_grace = parse_env_duration(key, value)?;
            }
            "VMM__SHUTDOWN_DRAIN_TIMEOUT" => {
                cfg.vmm.shutdown_drain_timeout = parse_env_duration(key, value)?;
            }
            "VMM__JAILER__DAEMON_USER" => cfg.vmm.jailer.daemon_user.clone_from(value),
            "VMM__JAILER__DAEMON_GROUP" => cfg.vmm.jailer.daemon_group.clone_from(value),
            "VMM__JAILER__UID_RANGE_START" => {
                cfg.vmm.jailer.uid_range_start = parse_env_u32(key, value)?;
            }
            "VMM__JAILER__UID_RANGE_END" => {
                cfg.vmm.jailer.uid_range_end = parse_env_u32(key, value)?;
            }
            "VMM__JAILER__CHROOT_BASE_DIR" => {
                cfg.vmm.jailer.chroot_base_dir = PathBuf::from(value);
            }
            "VMM__JAILER__PARENT_CGROUP" => {
                cfg.vmm.jailer.parent_cgroup = Some(value.clone());
            }
            "VMM__JAILER__NUMA_NODE" => {
                cfg.vmm.jailer.numa_node = Some(parse_env_u32(key, value)?);
            }
            "LISTENERS__OPERATOR__UDS_PATH" => {
                cfg.listeners.operator.uds_path = Some(PathBuf::from(value));
            }
            "LISTENERS__OPERATOR__HTTP_BIND" => {
                cfg.listeners.operator.http_bind = Some(value.clone());
            }
            "LISTENERS__OPERATOR__TRUST_PROXY_TLS" => {
                cfg.listeners.operator.trust_proxy_tls = parse_env_bool(key, value)?;
            }
            "LISTENERS__OPERATOR__TLS_CERT_FILE" => {
                cfg.listeners.operator.tls_cert_file = Some(PathBuf::from(value));
            }
            "LISTENERS__OPERATOR__TLS_KEY_FILE" => {
                cfg.listeners.operator.tls_key_file = Some(PathBuf::from(value));
            }
            "LISTENERS__WEBHOOKS__HTTP_BIND" => {
                cfg.listeners.webhooks.http_bind = Some(value.clone());
            }
            "LISTENERS__OBSERVABILITY__HTTP_BIND" => {
                cfg.listeners.observability.http_bind = Some(value.clone());
            }
            "OBJECT_STORE__URL" => {
                cfg.object_store.url = Some(value.clone());
            }
            "SECRETS__PROVIDER" => {
                cfg.secrets.provider.clone_from(value);
            }
            "SECRETS__FILE" => {
                cfg.secrets.file = Some(PathBuf::from(value));
            }
            "SECRETS__MASTER_KEY_FILE" => {
                cfg.secrets.master_key_file = Some(PathBuf::from(value));
            }
            "SCHEDULER__MAX_SANDBOXES" => {
                cfg.scheduler.max_sandboxes = parse_env_u32(key, value)?;
            }
            "SCHEDULER__MAX_QUEUE_DEPTH" => {
                cfg.scheduler.max_queue_depth = parse_env_u32(key, value)?;
            }
            _ => {
                return Err(ConfigError::new(ErrorKind::InvalidEnvOverride {
                    key: key.clone(),
                    reason: "unknown configuration key".to_owned(),
                }));
            }
        }
    }
    Ok(())
}

fn parse_env_duration(key: &str, value: &str) -> Result<Duration, ConfigError> {
    humantime::parse_duration(value).map_err(|err| {
        ConfigError::new(ErrorKind::InvalidEnvOverride {
            key: key.to_owned(),
            reason: err.to_string(),
        })
    })
}

fn parse_env_bool(key: &str, value: &str) -> Result<bool, ConfigError> {
    value.parse::<bool>().map_err(|err| {
        ConfigError::new(ErrorKind::InvalidEnvOverride {
            key: key.to_owned(),
            reason: err.to_string(),
        })
    })
}

fn parse_env_u32(key: &str, value: &str) -> Result<u32, ConfigError> {
    value.parse::<u32>().map_err(|err| {
        ConfigError::new(ErrorKind::InvalidEnvOverride {
            key: key.to_owned(),
            reason: err.to_string(),
        })
    })
}

/// Returns `true` when running inside Windows Subsystem for Linux (WSL 2).
#[must_use]
pub fn detect_wsl() -> bool {
    #[cfg(target_os = "linux")]
    {
        has_wsl_env() || proc_osrelease_indicates_wsl()
    }
    #[cfg(not(target_os = "linux"))]
    {
        has_wsl_env()
    }
}

fn has_wsl_env() -> bool {
    std::env::var_os("WSL_DISTRO_NAME").is_some() || std::env::var_os("WSL_INTEROP").is_some()
}

#[cfg(target_os = "linux")]
fn proc_osrelease_indicates_wsl() -> bool {
    std::fs::read_to_string("/proc/sys/kernel/osrelease").is_ok_and(|release| {
        let lower = release.to_ascii_lowercase();
        lower.contains("microsoft") || lower.contains("wsl")
    })
}

/// Validates that `<runtime_dir>` does not reside on a Windows `DrvFs` mount (`/mnt/<drive>/...`)
/// when running under WSL 2.
///
/// # Errors
///
/// Returns [`ConfigError`] when `is_wsl` is `true` and `path` starts with `/mnt/<letter>`
/// (such as `/mnt/c/...`).
pub fn validate_runtime_dir_not_drvfs(path: &Path, is_wsl: bool) -> Result<(), ConfigError> {
    if !is_wsl {
        return Ok(());
    }
    let normalized = path.to_string_lossy().replace('\\', "/");
    if is_wsl_drvfs_path(&normalized) {
        return Err(ConfigError::new(ErrorKind::DrvFsUnsupported(
            path.to_path_buf(),
        )));
    }
    Ok(())
}

fn is_wsl_drvfs_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/mnt/") else {
        return false;
    };
    let mut chars = rest.chars();
    let Some(drive) = chars.next() else {
        return false;
    };
    if !drive.is_ascii_alphabetic() {
        return false;
    }
    matches!(chars.next(), None | Some('/'))
}

// Default leaf directory under `$HOME` for Runtime state, images, and sockets.
// Changing this value orphans existing initialized runtimes under `~/.micro-agents`.
const DEFAULT_RUNTIME_DIR_NAME: &str = ".micro-agents";

fn default_schema_version() -> String {
    CONFIG_SCHEMA_VERSION.to_owned()
}

fn runtime_dir_for_home(home: Option<&std::ffi::OsStr>) -> PathBuf {
    match home {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir).join(DEFAULT_RUNTIME_DIR_NAME),
        _ => PathBuf::from(DEFAULT_RUNTIME_DIR_NAME),
    }
}

fn default_runtime_dir() -> PathBuf {
    runtime_dir_for_home(std::env::var_os("HOME").as_deref())
}

/// Resolves the default `<runtime_dir>` from `env_vars`.
///
/// Uses `$HOME/.micro-agents` when `HOME` in `env_vars` is non-empty, or falls back to
/// `.micro-agents` when `HOME` is unset or empty.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use std::path::PathBuf;
/// use ma_core::config::runtime_dir_from_env;
///
/// let env = BTreeMap::from([("HOME".to_owned(), "/home/alice".to_owned())]);
/// assert_eq!(runtime_dir_from_env(&env), PathBuf::from("/home/alice/.micro-agents"));
/// ```
#[must_use]
pub fn runtime_dir_from_env(env_vars: &BTreeMap<String, String>) -> PathBuf {
    runtime_dir_for_home(env_vars.get("HOME").map(std::ffi::OsStr::new))
}

/// Resolves `<runtime_dir>` from `runtime_dir_override` or `env_vars`.
///
/// Precedence matches `load_runtime_config`: `runtime_dir_override`, then
/// `MICRO_AGENTS__RUNTIME_DIR` from `env_vars`, then `runtime_dir_from_env(env_vars)`.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use std::path::{Path, PathBuf};
/// use ma_core::config::resolve_runtime_dir;
///
/// let env = BTreeMap::from([("HOME".to_owned(), "/home/alice".to_owned())]);
/// assert_eq!(resolve_runtime_dir(None, &env), PathBuf::from("/home/alice/.micro-agents"));
/// assert_eq!(
///     resolve_runtime_dir(Some(Path::new("/srv/ma")), &env),
///     PathBuf::from("/srv/ma")
/// );
/// ```
#[must_use]
pub fn resolve_runtime_dir(
    runtime_dir_override: Option<&Path>,
    env_vars: &BTreeMap<String, String>,
) -> PathBuf {
    runtime_dir_override
        .map(Path::to_path_buf)
        .or_else(|| env_vars.get("MICRO_AGENTS__RUNTIME_DIR").map(PathBuf::from))
        .unwrap_or_else(|| runtime_dir_from_env(env_vars))
}

fn default_vmm_backend() -> String {
    "firecracker".to_owned()
}

fn default_isolation_mode() -> String {
    "direct".to_owned()
}

fn default_jailer_daemon_user() -> String {
    "micro-agents".to_owned()
}

fn default_jailer_daemon_group() -> String {
    "micro-agents".to_owned()
}

const fn default_jailer_uid_range_start() -> u32 {
    60_000
}

const fn default_jailer_uid_range_end() -> u32 {
    64_999
}

fn default_jailer_chroot_base_dir() -> PathBuf {
    PathBuf::from("/srv/jailer")
}

const fn default_boot_timeout() -> Duration {
    Duration::from_secs(10)
}

const fn default_heartbeat_interval() -> Duration {
    Duration::from_secs(5)
}

const fn default_heartbeat_timeout() -> Duration {
    Duration::from_secs(15)
}

const fn default_teardown_grace() -> Duration {
    Duration::from_secs(5)
}

const fn default_shutdown_drain_timeout() -> Duration {
    Duration::from_secs(30)
}

fn default_secrets_provider() -> String {
    "encrypted_file".to_owned()
}

const fn default_vcpu_oversubscription() -> f64 {
    2.0
}

const fn default_reserved_consult_ratio() -> f64 {
    0.20
}

const fn default_reserved_consult_min_memory_mib() -> u64 {
    512
}

const fn default_reserved_consult_min_vcpus() -> u32 {
    1
}

const fn default_max_sandboxes() -> u32 {
    16
}

const fn default_max_queue_depth() -> u32 {
    200
}

const fn default_max_queue_wait() -> Duration {
    Duration::from_secs(10 * 60)
}

const fn default_starvation_threshold() -> Duration {
    Duration::from_secs(30)
}

const fn default_max_concurrent_image_pulls() -> u32 {
    4
}

const fn default_max_infra_retries() -> u32 {
    1
}

const fn default_spawn_breaker_threshold() -> u32 {
    5
}

const fn default_max_concurrent_workspace_preps() -> u32 {
    4
}

const fn default_workspace_prep_timeout() -> Duration {
    Duration::from_secs(120)
}

const fn default_max_workspace_size_mib() -> u64 {
    2048
}

const fn default_cache_gib() -> u64 {
    10
}

const fn default_snapshot_idle_ttl() -> Duration {
    Duration::from_secs(24 * 60 * 60)
}

fn default_exfiltration_mode() -> String {
    "block_and_flag".to_owned()
}
