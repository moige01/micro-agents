//! Canonical metadata registry for [`super::RuntimeConfig`], [`super::CredentialProfile`],
//! and [`super::OperatorTokenConfig`].

use std::fmt::{self, Display, Formatter};

use serde::{Deserialize, Serialize};

use super::{
    CONFIG_SCHEMA_VERSION, EXFILTRATION_MODES, HMAC_ALGORITHMS, ISOLATION_MODES, SECRET_PROVIDERS,
    VMM_BACKENDS,
};

const SCHEMA_VERSIONS: &[&str] = &[CONFIG_SCHEMA_VERSION];
const OPERATOR_ROLES: &[&str] = &["admin", "operator", "ingest", "read_only"];
const SENTINEL_EXFILTRATION_MODES: &[&str] = &[EXFILTRATION_MODES[1], EXFILTRATION_MODES[2]];

/// Logical section grouping for `runtime.toml` configuration keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigSection {
    /// Top-level fields (`schema_version`, `runtime_dir`).
    General,
    /// `[vmm]` backend and lifecycle timeouts.
    Vmm,
    /// `[vmm.jailer]` privilege separation and UID/GID pool.
    VmmJailer,
    /// `[listeners.operator]` control API and Dashboard listener.
    ListenersOperator,
    /// `[listeners.webhooks]` webhook ingress listener.
    ListenersWebhooks,
    /// `[listeners.observability]` health and metrics listener.
    ListenersObservability,
    /// `[object_store]` blob storage configuration.
    ObjectStore,
    /// `[secrets]` secret provider configuration.
    Secrets,
    /// `[scheduler]` concurrency and budget limits.
    Scheduler,
    /// `[workspaces]` host git/ext4 workspace cache settings.
    Workspaces,
    /// `[egress.ceiling]` global egress policy limits.
    EgressCeiling,
    /// `[credentials.*]` host-side credential profiles.
    Credentials,
}

impl ConfigSection {
    /// Returns the canonical dotted section identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::General => "general",
            Self::Vmm => "vmm",
            Self::VmmJailer => "vmm.jailer",
            Self::ListenersOperator => "listeners.operator",
            Self::ListenersWebhooks => "listeners.webhooks",
            Self::ListenersObservability => "listeners.observability",
            Self::ObjectStore => "object_store",
            Self::Secrets => "secrets",
            Self::Scheduler => "scheduler",
            Self::Workspaces => "workspaces",
            Self::EgressCeiling => "egress.ceiling",
            Self::Credentials => "credentials",
        }
    }

    /// Returns all sections in canonical navigation order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::General,
            Self::Vmm,
            Self::VmmJailer,
            Self::ListenersOperator,
            Self::ListenersWebhooks,
            Self::ListenersObservability,
            Self::ObjectStore,
            Self::Secrets,
            Self::Scheduler,
            Self::Workspaces,
            Self::EgressCeiling,
            Self::Credentials,
        ]
    }
}

impl Display for ConfigSection {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Value type and parsing format expected for a `runtime.toml` configuration key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigValueKind {
    /// Plain string value.
    String,
    /// Enumerated string restricted to `allowed_values`.
    Enum,
    /// Filesystem path (`PathBuf`).
    Path,
    /// Boolean (`true` or `false`).
    Bool,
    /// Unsigned integer (`u32` or `u64`).
    Integer,
    /// Floating-point number (`f64`).
    Float,
    /// `humantime` duration string (for example `10s`, `5m`, `24h`).
    Duration,
    /// Array of strings (`Vec<String>`).
    StringList,
    /// Key-value map of strings (`BTreeMap<String, String>`).
    StringMap,
    /// Array of `OperatorTokenConfig` tables (`[[listeners.operator.tokens]]`).
    TokenList,
    /// Map of named `CredentialProfile` tables (`[credentials.<name>]`).
    CredentialMap,
}

impl ConfigValueKind {
    /// Returns the human-readable type label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Enum => "enum",
            Self::Path => "path",
            Self::Bool => "bool",
            Self::Integer => "integer",
            Self::Float => "float",
            Self::Duration => "duration",
            Self::StringList => "string[]",
            Self::StringMap => "map<string, string>",
            Self::TokenList => "token[]",
            Self::CredentialMap => "map<string, CredentialProfile>",
        }
    }
}

impl Display for ConfigValueKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical metadata describing a single [`super::RuntimeConfig`] field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ConfigFieldMeta {
    /// Dotted TOML key path (for example `"vmm.backend"`).
    pub key: &'static str,
    /// Logical section containing this field.
    pub section: ConfigSection,
    /// Human-readable description of what the field controls.
    pub description: &'static str,
    /// Expected value type / parsing kind.
    pub value_kind: ConfigValueKind,
    /// Optional unit or format hint (for example `"MiB"`, `"GiB"`, `"host:port"`, `"humantime"`).
    pub units: Option<&'static str>,
    /// Allowed discrete string values for enum-constrained keys.
    pub allowed_values: &'static [&'static str],
    /// Default value serialized as a string, or `None` when unset by default.
    pub default_value: Option<&'static str>,
    /// `true` when changing this setting requires restarting `micro-agents daemon`.
    pub restart_required: bool,
    /// `true` when changing or unsetting this setting alters state paths or secret storage.
    pub destructive_on_change: bool,
    /// Backing `MICRO_AGENTS__*` environment variable name, if supported.
    pub env_var: Option<&'static str>,
}

/// Metadata for a subfield inside a structured configuration entry.
///
/// Used by [`super::CredentialProfile`] variants and [`super::OperatorTokenConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SubFieldMeta {
    /// Field name within the table.
    pub key: &'static str,
    /// Human-readable description of the field.
    pub description: &'static str,
    /// Expected value type / parsing kind.
    pub value_kind: ConfigValueKind,
    /// Allowed discrete values when enumerated.
    pub allowed_values: &'static [&'static str],
    /// `true` when this field is required on the entry.
    pub required: bool,
    /// Default value serialized as a string when optional.
    pub default_value: Option<&'static str>,
}

/// Metadata describing one tagged variant of [`super::CredentialProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CredentialVariantMeta {
    /// Discriminator value for `type = "..."` (for example `"static_header"`).
    pub kind: &'static str,
    /// Human-readable description of the credential profile variant.
    pub description: &'static str,
    /// Field definitions excluding the `type` discriminator.
    pub fields: &'static [SubFieldMeta],
}

static RUNTIME_CONFIG_FIELDS: &[ConfigFieldMeta] = &[
    // General
    ConfigFieldMeta {
        key: "schema_version",
        section: ConfigSection::General,
        description: "Configuration schema version (must be \"v1\").",
        value_kind: ConfigValueKind::Enum,
        units: None,
        allowed_values: SCHEMA_VERSIONS,
        default_value: Some(CONFIG_SCHEMA_VERSION),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    ConfigFieldMeta {
        key: "runtime_dir",
        section: ConfigSection::General,
        description: "Root directory for state DB, telemetry, objects, images, workspaces, sandboxes, and run/.",
        value_kind: ConfigValueKind::Path,
        units: Some("directory path"),
        allowed_values: &[],
        default_value: Some("$HOME/.micro-agents"),
        restart_required: true,
        destructive_on_change: true,
        env_var: Some("MICRO_AGENTS__RUNTIME_DIR"),
    },
    // [vmm]
    ConfigFieldMeta {
        key: "vmm.backend",
        section: ConfigSection::Vmm,
        description: "Virtual machine backend used to run Sandboxes.",
        value_kind: ConfigValueKind::Enum,
        units: None,
        allowed_values: VMM_BACKENDS,
        default_value: Some("firecracker"),
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__VMM__BACKEND"),
    },
    ConfigFieldMeta {
        key: "vmm.isolation_mode",
        section: ConfigSection::Vmm,
        description: "Firecracker isolation mode: rootless direct execution or privilege-separated jailer.",
        value_kind: ConfigValueKind::Enum,
        units: None,
        allowed_values: ISOLATION_MODES,
        default_value: Some("direct"),
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__VMM__ISOLATION_MODE"),
    },
    ConfigFieldMeta {
        key: "vmm.boot_timeout",
        section: ConfigSection::Vmm,
        description: "Maximum wait for Guest Supervisor Ready signal after VMM start.",
        value_kind: ConfigValueKind::Duration,
        units: Some("humantime"),
        allowed_values: &[],
        default_value: Some("10s"),
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__VMM__BOOT_TIMEOUT"),
    },
    ConfigFieldMeta {
        key: "vmm.heartbeat_interval",
        section: ConfigSection::Vmm,
        description: "Interval between Guest Supervisor heartbeats.",
        value_kind: ConfigValueKind::Duration,
        units: Some("humantime"),
        allowed_values: &[],
        default_value: Some("5s"),
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__VMM__HEARTBEAT_INTERVAL"),
    },
    ConfigFieldMeta {
        key: "vmm.heartbeat_timeout",
        section: ConfigSection::Vmm,
        description: "Maximum silent interval before classifying a Sandbox as heartbeat_timeout.",
        value_kind: ConfigValueKind::Duration,
        units: Some("humantime"),
        allowed_values: &[],
        default_value: Some("15s"),
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__VMM__HEARTBEAT_TIMEOUT"),
    },
    ConfigFieldMeta {
        key: "vmm.teardown_grace",
        section: ConfigSection::Vmm,
        description: "Grace window between SIGTERM and SIGKILL during Sandbox cancellation.",
        value_kind: ConfigValueKind::Duration,
        units: Some("humantime"),
        allowed_values: &[],
        default_value: Some("5s"),
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__VMM__TEARDOWN_GRACE"),
    },
    ConfigFieldMeta {
        key: "vmm.shutdown_drain_timeout",
        section: ConfigSection::Vmm,
        description: "Maximum drain window for active Sandboxes on daemon SIGTERM.",
        value_kind: ConfigValueKind::Duration,
        units: Some("humantime"),
        allowed_values: &[],
        default_value: Some("30s"),
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__VMM__SHUTDOWN_DRAIN_TIMEOUT"),
    },
    // [vmm.jailer]
    ConfigFieldMeta {
        key: "vmm.jailer.daemon_user",
        section: ConfigSection::VmmJailer,
        description: "Unprivileged OS user the Runtime daemon drops to after forking the Jail Broker.",
        value_kind: ConfigValueKind::String,
        units: Some("OS user"),
        allowed_values: &[],
        default_value: Some("micro-agents"),
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__VMM__JAILER__DAEMON_USER"),
    },
    ConfigFieldMeta {
        key: "vmm.jailer.daemon_group",
        section: ConfigSection::VmmJailer,
        description: "Unprivileged OS group the Runtime daemon drops to after forking the Jail Broker.",
        value_kind: ConfigValueKind::String,
        units: Some("OS group"),
        allowed_values: &[],
        default_value: Some("micro-agents"),
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__VMM__JAILER__DAEMON_GROUP"),
    },
    ConfigFieldMeta {
        key: "vmm.jailer.uid_range_start",
        section: ConfigSection::VmmJailer,
        description: "Inclusive start of the per-Sandbox numeric UID/GID pool (>= 1).",
        value_kind: ConfigValueKind::Integer,
        units: Some("UID"),
        allowed_values: &[],
        default_value: Some("60000"),
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__VMM__JAILER__UID_RANGE_START"),
    },
    ConfigFieldMeta {
        key: "vmm.jailer.uid_range_end",
        section: ConfigSection::VmmJailer,
        description: "Inclusive end of the per-Sandbox numeric UID/GID pool (>= uid_range_start).",
        value_kind: ConfigValueKind::Integer,
        units: Some("UID"),
        allowed_values: &[],
        default_value: Some("64999"),
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__VMM__JAILER__UID_RANGE_END"),
    },
    ConfigFieldMeta {
        key: "vmm.jailer.chroot_base_dir",
        section: ConfigSection::VmmJailer,
        description: "Base directory where Firecracker jailer creates per-Sandbox chroot jails.",
        value_kind: ConfigValueKind::Path,
        units: Some("directory path"),
        allowed_values: &[],
        default_value: Some("/srv/jailer"),
        restart_required: true,
        destructive_on_change: true,
        env_var: Some("MICRO_AGENTS__VMM__JAILER__CHROOT_BASE_DIR"),
    },
    ConfigFieldMeta {
        key: "vmm.jailer.parent_cgroup",
        section: ConfigSection::VmmJailer,
        description: "Optional parent cgroup v2 path passed to jailer --parent-cgroup.",
        value_kind: ConfigValueKind::String,
        units: Some("cgroup path"),
        allowed_values: &[],
        default_value: None,
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__VMM__JAILER__PARENT_CGROUP"),
    },
    ConfigFieldMeta {
        key: "vmm.jailer.numa_node",
        section: ConfigSection::VmmJailer,
        description: "Optional NUMA node index passed to jailer --numa-node.",
        value_kind: ConfigValueKind::Integer,
        units: Some("NUMA node"),
        allowed_values: &[],
        default_value: None,
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__VMM__JAILER__NUMA_NODE"),
    },
    // [listeners.operator]
    ConfigFieldMeta {
        key: "listeners.operator.uds_path",
        section: ConfigSection::ListenersOperator,
        description: "Local Operator Unix domain socket path (defaults to <runtime_dir>/run/runtime.sock).",
        value_kind: ConfigValueKind::Path,
        units: Some("socket path"),
        allowed_values: &[],
        default_value: None,
        restart_required: true,
        destructive_on_change: true,
        env_var: Some("MICRO_AGENTS__LISTENERS__OPERATOR__UDS_PATH"),
    },
    ConfigFieldMeta {
        key: "listeners.operator.http_bind",
        section: ConfigSection::ListenersOperator,
        description: "Optional Operator Control API and Dashboard HTTP bind address (host:port).",
        value_kind: ConfigValueKind::String,
        units: Some("host:port"),
        allowed_values: &[],
        default_value: None,
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__LISTENERS__OPERATOR__HTTP_BIND"),
    },
    ConfigFieldMeta {
        key: "listeners.operator.trust_proxy_tls",
        section: ConfigSection::ListenersOperator,
        description: "Acknowledge an external TLS-terminating reverse proxy for non-loopback HTTP binds.",
        value_kind: ConfigValueKind::Bool,
        units: None,
        allowed_values: &[],
        default_value: Some("false"),
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__LISTENERS__OPERATOR__TRUST_PROXY_TLS"),
    },
    ConfigFieldMeta {
        key: "listeners.operator.tls_cert_file",
        section: ConfigSection::ListenersOperator,
        description: "Optional PEM TLS certificate chain path for the Operator HTTP listener.",
        value_kind: ConfigValueKind::Path,
        units: Some("PEM file path"),
        allowed_values: &[],
        default_value: None,
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__LISTENERS__OPERATOR__TLS_CERT_FILE"),
    },
    ConfigFieldMeta {
        key: "listeners.operator.tls_key_file",
        section: ConfigSection::ListenersOperator,
        description: "Optional PEM TLS private key path for the Operator HTTP listener.",
        value_kind: ConfigValueKind::Path,
        units: Some("PEM file path"),
        allowed_values: &[],
        default_value: None,
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__LISTENERS__OPERATOR__TLS_KEY_FILE"),
    },
    ConfigFieldMeta {
        key: "listeners.operator.tokens",
        section: ConfigSection::ListenersOperator,
        description: "Scoped RBAC bearer tokens accepted by the Operator HTTP listener (store raw secrets in secrets.enc).",
        value_kind: ConfigValueKind::TokenList,
        units: None,
        allowed_values: &[],
        default_value: Some("[]"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    ConfigFieldMeta {
        key: "listeners.operator.allowed_hosts",
        section: ConfigSection::ListenersOperator,
        description: "Explicit Host and Origin allowlist for DNS-rebinding and anti-CSRF protection.",
        value_kind: ConfigValueKind::StringList,
        units: Some("hostnames"),
        allowed_values: &[],
        default_value: Some("[]"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    ConfigFieldMeta {
        key: "listeners.operator.session_ttl",
        section: ConfigSection::ListenersOperator,
        description: "Optional signed Dashboard session cookie lifetime (> 0, <= 365d; defaults to 12h).",
        value_kind: ConfigValueKind::Duration,
        units: Some("humantime"),
        allowed_values: &[],
        default_value: None,
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    // [listeners.webhooks]
    ConfigFieldMeta {
        key: "listeners.webhooks.http_bind",
        section: ConfigSection::ListenersWebhooks,
        description: "Optional HTTP bind address (host:port) for external webhook ingress (/webhooks/v1/{trigger}).",
        value_kind: ConfigValueKind::String,
        units: Some("host:port"),
        allowed_values: &[],
        default_value: None,
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__LISTENERS__WEBHOOKS__HTTP_BIND"),
    },
    // [listeners.observability]
    ConfigFieldMeta {
        key: "listeners.observability.http_bind",
        section: ConfigSection::ListenersObservability,
        description: "Optional HTTP bind address (host:port) for /healthz, /readyz, and /metrics.",
        value_kind: ConfigValueKind::String,
        units: Some("host:port"),
        allowed_values: &[],
        default_value: None,
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__LISTENERS__OBSERVABILITY__HTTP_BIND"),
    },
    // [object_store]
    ConfigFieldMeta {
        key: "object_store.url",
        section: ConfigSection::ObjectStore,
        description: "Object Store URL (file:// or plain local path; defaults to file://<runtime_dir>/objects).",
        value_kind: ConfigValueKind::String,
        units: Some("file:// URL or path"),
        allowed_values: &[],
        default_value: None,
        restart_required: true,
        destructive_on_change: true,
        env_var: Some("MICRO_AGENTS__OBJECT_STORE__URL"),
    },
    // [secrets]
    ConfigFieldMeta {
        key: "secrets.provider",
        section: ConfigSection::Secrets,
        description: "Host secret provider backend (encrypted_file or env_file).",
        value_kind: ConfigValueKind::Enum,
        units: None,
        allowed_values: SECRET_PROVIDERS,
        default_value: Some("encrypted_file"),
        restart_required: true,
        destructive_on_change: true,
        env_var: Some("MICRO_AGENTS__SECRETS__PROVIDER"),
    },
    ConfigFieldMeta {
        key: "secrets.file",
        section: ConfigSection::Secrets,
        description: "Path to encrypted secret store (secrets.enc) or env file (defaults under <runtime_dir>).",
        value_kind: ConfigValueKind::Path,
        units: Some("file path"),
        allowed_values: &[],
        default_value: None,
        restart_required: true,
        destructive_on_change: true,
        env_var: Some("MICRO_AGENTS__SECRETS__FILE"),
    },
    ConfigFieldMeta {
        key: "secrets.master_key_file",
        section: ConfigSection::Secrets,
        description: "Optional path to master encryption key file (for example systemd LoadCredential=).",
        value_kind: ConfigValueKind::Path,
        units: Some("file path"),
        allowed_values: &[],
        default_value: None,
        restart_required: true,
        destructive_on_change: true,
        env_var: Some("MICRO_AGENTS__SECRETS__MASTER_KEY_FILE"),
    },
    // [scheduler]
    ConfigFieldMeta {
        key: "scheduler.vcpu_oversubscription",
        section: ConfigSection::Scheduler,
        description: "Host vCPU oversubscription multiplier for Sandbox admission.",
        value_kind: ConfigValueKind::Float,
        units: Some("multiplier"),
        allowed_values: &[],
        default_value: Some("2.0"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    ConfigFieldMeta {
        key: "scheduler.reserved_consult_ratio",
        section: ConfigSection::Scheduler,
        description: "Fraction of host capacity reserved for priority Consultation invocations.",
        value_kind: ConfigValueKind::Float,
        units: Some("ratio"),
        allowed_values: &[],
        default_value: Some("0.2"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    ConfigFieldMeta {
        key: "scheduler.reserved_consult_min_memory_mib",
        section: ConfigSection::Scheduler,
        description: "Minimum memory floor reserved for Consultation invocations in MiB.",
        value_kind: ConfigValueKind::Integer,
        units: Some("MiB"),
        allowed_values: &[],
        default_value: Some("512"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    ConfigFieldMeta {
        key: "scheduler.reserved_consult_min_vcpus",
        section: ConfigSection::Scheduler,
        description: "Minimum vCPU floor reserved for Consultation invocations.",
        value_kind: ConfigValueKind::Integer,
        units: Some("vCPUs"),
        allowed_values: &[],
        default_value: Some("1"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    ConfigFieldMeta {
        key: "scheduler.max_sandboxes",
        section: ConfigSection::Scheduler,
        description: "Maximum concurrent Sandboxes allowed across the host.",
        value_kind: ConfigValueKind::Integer,
        units: Some("sandboxes"),
        allowed_values: &[],
        default_value: Some("16"),
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__SCHEDULER__MAX_SANDBOXES"),
    },
    ConfigFieldMeta {
        key: "scheduler.max_queue_depth",
        section: ConfigSection::Scheduler,
        description: "Maximum queued invocations before returning rejected_capacity.",
        value_kind: ConfigValueKind::Integer,
        units: Some("invocations"),
        allowed_values: &[],
        default_value: Some("200"),
        restart_required: true,
        destructive_on_change: false,
        env_var: Some("MICRO_AGENTS__SCHEDULER__MAX_QUEUE_DEPTH"),
    },
    ConfigFieldMeta {
        key: "scheduler.max_queue_wait",
        section: ConfigSection::Scheduler,
        description: "Maximum duration an invocation may wait in the scheduler queue.",
        value_kind: ConfigValueKind::Duration,
        units: Some("humantime"),
        allowed_values: &[],
        default_value: Some("10m"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    ConfigFieldMeta {
        key: "scheduler.starvation_threshold",
        section: ConfigSection::Scheduler,
        description: "Wait age after which queued large invocations block smaller backfills.",
        value_kind: ConfigValueKind::Duration,
        units: Some("humantime"),
        allowed_values: &[],
        default_value: Some("30s"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    ConfigFieldMeta {
        key: "scheduler.max_concurrent_image_pulls",
        section: ConfigSection::Scheduler,
        description: "Maximum concurrent OCI rootfs image preparations.",
        value_kind: ConfigValueKind::Integer,
        units: Some("concurrent pulls"),
        allowed_values: &[],
        default_value: Some("4"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    ConfigFieldMeta {
        key: "scheduler.max_infra_retries",
        section: ConfigSection::Scheduler,
        description: "Maximum automatic infrastructure retries per invocation attempt.",
        value_kind: ConfigValueKind::Integer,
        units: Some("retries"),
        allowed_values: &[],
        default_value: Some("1"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    ConfigFieldMeta {
        key: "scheduler.spawn_breaker_threshold",
        section: ConfigSection::Scheduler,
        description: "Consecutive VMM boot failures required to open spawn_breaker.",
        value_kind: ConfigValueKind::Integer,
        units: Some("failures"),
        allowed_values: &[],
        default_value: Some("5"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    // [workspaces]
    ConfigFieldMeta {
        key: "workspaces.max_concurrent_workspace_preps",
        section: ConfigSection::Workspaces,
        description: "Maximum concurrent host git/ext4 workspace preparations.",
        value_kind: ConfigValueKind::Integer,
        units: Some("concurrent preps"),
        allowed_values: &[],
        default_value: Some("4"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    ConfigFieldMeta {
        key: "workspaces.workspace_prep_timeout",
        section: ConfigSection::Workspaces,
        description: "Maximum duration allowed for workspace preparation.",
        value_kind: ConfigValueKind::Duration,
        units: Some("humantime"),
        allowed_values: &[],
        default_value: Some("120s"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    ConfigFieldMeta {
        key: "workspaces.max_workspace_size_mib",
        section: ConfigSection::Workspaces,
        description: "Maximum prepared workspace size in MiB.",
        value_kind: ConfigValueKind::Integer,
        units: Some("MiB"),
        allowed_values: &[],
        default_value: Some("2048"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    ConfigFieldMeta {
        key: "workspaces.max_mirror_cache_gib",
        section: ConfigSection::Workspaces,
        description: "Maximum bare git mirror cache size in GiB.",
        value_kind: ConfigValueKind::Integer,
        units: Some("GiB"),
        allowed_values: &[],
        default_value: Some("10"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    ConfigFieldMeta {
        key: "workspaces.max_snapshot_cache_gib",
        section: ConfigSection::Workspaces,
        description: "Maximum read-only ext4 workspace snapshot cache size in GiB.",
        value_kind: ConfigValueKind::Integer,
        units: Some("GiB"),
        allowed_values: &[],
        default_value: Some("10"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    ConfigFieldMeta {
        key: "workspaces.snapshot_idle_ttl",
        section: ConfigSection::Workspaces,
        description: "Idle TTL before cached workspace snapshots become eligible for eviction.",
        value_kind: ConfigValueKind::Duration,
        units: Some("humantime"),
        allowed_values: &[],
        default_value: Some("24h"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    // [egress.ceiling]
    ConfigFieldMeta {
        key: "egress.ceiling.deny_domains",
        section: ConfigSection::EgressCeiling,
        description: "Domain glob patterns always denied regardless of manifest allowlists.",
        value_kind: ConfigValueKind::StringList,
        units: Some("domain globs"),
        allowed_values: &[],
        default_value: Some("[]"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    ConfigFieldMeta {
        key: "egress.ceiling.sentinel_exfiltration_mode",
        section: ConfigSection::EgressCeiling,
        description: "Policy when a Sentinel Token is sent to an unauthorized host.",
        value_kind: ConfigValueKind::Enum,
        units: None,
        allowed_values: SENTINEL_EXFILTRATION_MODES,
        default_value: Some("block_and_flag"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
    // [credentials.*]
    ConfigFieldMeta {
        key: "credentials",
        section: ConfigSection::Credentials,
        description: "Named host-side Credential Profiles binding logical secret names (stored in secrets.enc) to hosts and auth schemes.",
        value_kind: ConfigValueKind::CredentialMap,
        units: None,
        allowed_values: &[],
        default_value: Some("{}"),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
    },
];

static OPERATOR_TOKEN_FIELDS: &[SubFieldMeta] = &[
    SubFieldMeta {
        key: "name",
        description: "Human-readable token identifier recorded in audit logs and session subjects.",
        value_kind: ConfigValueKind::String,
        allowed_values: &[],
        required: true,
        default_value: None,
    },
    SubFieldMeta {
        key: "role",
        description: "Authorization role granted to bearers of this token.",
        value_kind: ConfigValueKind::Enum,
        allowed_values: OPERATOR_ROLES,
        required: true,
        default_value: None,
    },
    SubFieldMeta {
        key: "token_sha256",
        description: "Hex-encoded SHA-256 hash of the raw bearer token.",
        value_kind: ConfigValueKind::String,
        allowed_values: &[],
        required: false,
        default_value: None,
    },
    SubFieldMeta {
        key: "secret",
        description: "Logical secret name in the host SecretProvider holding the raw bearer token.",
        value_kind: ConfigValueKind::String,
        allowed_values: &[],
        required: false,
        default_value: None,
    },
];

static STATIC_HEADER_FIELDS: &[SubFieldMeta] = &[
    SubFieldMeta {
        key: "secret",
        description: "Logical secret name in SecretProvider (raw secret lives in secrets.enc, never runtime.toml).",
        value_kind: ConfigValueKind::String,
        allowed_values: &[],
        required: true,
        default_value: None,
    },
    SubFieldMeta {
        key: "hosts",
        description: "Permitted HTTPS target hosts.",
        value_kind: ConfigValueKind::StringList,
        allowed_values: &[],
        required: true,
        default_value: None,
    },
    SubFieldMeta {
        key: "header",
        description: "Target HTTP header name (for example x-api-key or authorization).",
        value_kind: ConfigValueKind::String,
        allowed_values: &[],
        required: true,
        default_value: None,
    },
    SubFieldMeta {
        key: "prefix",
        description: "Optional prefix prepended before the secret value (for example \"Bearer \").",
        value_kind: ConfigValueKind::String,
        allowed_values: &[],
        required: false,
        default_value: None,
    },
];

static HMAC_SECRET_FIELDS: &[SubFieldMeta] = &[
    SubFieldMeta {
        key: "algorithm",
        description: "HMAC digest algorithm used to verify inbound webhook signatures.",
        value_kind: ConfigValueKind::Enum,
        allowed_values: HMAC_ALGORITHMS,
        required: true,
        default_value: None,
    },
    SubFieldMeta {
        key: "secret",
        description: "Logical secret name holding the HMAC shared key (stored in secrets.enc).",
        value_kind: ConfigValueKind::String,
        allowed_values: &[],
        required: true,
        default_value: None,
    },
];

static STATIC_TOKEN_FIELDS: &[SubFieldMeta] = &[SubFieldMeta {
    key: "secret",
    description: "Logical secret name holding the shared webhook token (stored in secrets.enc).",
    value_kind: ConfigValueKind::String,
    allowed_values: &[],
    required: true,
    default_value: None,
}];

static GITHUB_APP_FIELDS: &[SubFieldMeta] = &[
    SubFieldMeta {
        key: "app_id",
        description: "Numeric GitHub App ID.",
        value_kind: ConfigValueKind::Integer,
        allowed_values: &[],
        required: true,
        default_value: None,
    },
    SubFieldMeta {
        key: "installation_id",
        description: "Numeric GitHub App installation ID.",
        value_kind: ConfigValueKind::Integer,
        allowed_values: &[],
        required: true,
        default_value: None,
    },
    SubFieldMeta {
        key: "private_key_secret",
        description: "Logical secret name holding the PEM RSA private key (stored in secrets.enc).",
        value_kind: ConfigValueKind::String,
        allowed_values: &[],
        required: true,
        default_value: None,
    },
    SubFieldMeta {
        key: "permissions",
        description: "Requested fine-grained GitHub installation permissions map.",
        value_kind: ConfigValueKind::StringMap,
        allowed_values: &[],
        required: false,
        default_value: Some("{}"),
    },
];

static GITLAB_TOKEN_FIELDS: &[SubFieldMeta] = &[
    SubFieldMeta {
        key: "secret",
        description: "Logical secret name holding the GitLab personal or project token (stored in secrets.enc).",
        value_kind: ConfigValueKind::String,
        allowed_values: &[],
        required: true,
        default_value: None,
    },
    SubFieldMeta {
        key: "host",
        description: "Target GitLab hostname (for example gitlab.com).",
        value_kind: ConfigValueKind::String,
        allowed_values: &[],
        required: true,
        default_value: None,
    },
];

static CREDENTIAL_PROFILE_VARIANTS: &[CredentialVariantMeta] = &[
    CredentialVariantMeta {
        kind: "static_header",
        description: "Injects a secret into a named HTTP header on allowlisted HTTPS hosts.",
        fields: STATIC_HEADER_FIELDS,
    },
    CredentialVariantMeta {
        kind: "hmac_secret",
        description: "Verifies inbound webhook signatures using HMAC.",
        fields: HMAC_SECRET_FIELDS,
    },
    CredentialVariantMeta {
        kind: "static_token",
        description: "Verifies inbound webhook headers using a static shared token.",
        fields: STATIC_TOKEN_FIELDS,
    },
    CredentialVariantMeta {
        kind: "github_app",
        description: "Mints short-lived GitHub App installation tokens on the host.",
        fields: GITHUB_APP_FIELDS,
    },
    CredentialVariantMeta {
        kind: "gitlab_token",
        description: "Authenticates against GitLab using a host-side access token.",
        fields: GITLAB_TOKEN_FIELDS,
    },
];

/// Returns canonical metadata for every [`super::RuntimeConfig`] field.
#[must_use]
pub fn runtime_config_metadata() -> &'static [ConfigFieldMeta] {
    RUNTIME_CONFIG_FIELDS
}

/// Looks up canonical metadata for a dotted [`super::RuntimeConfig`] key.
#[must_use]
pub fn lookup_config_field(key: &str) -> Option<&'static ConfigFieldMeta> {
    RUNTIME_CONFIG_FIELDS.iter().find(|entry| entry.key == key)
}

/// Returns canonical subfield metadata for [`super::OperatorTokenConfig`].
#[must_use]
pub fn operator_token_fields() -> &'static [SubFieldMeta] {
    OPERATOR_TOKEN_FIELDS
}

/// Returns canonical variant and subfield metadata for [`super::CredentialProfile`].
#[must_use]
pub fn credential_profile_variants() -> &'static [CredentialVariantMeta] {
    CREDENTIAL_PROFILE_VARIANTS
}

/// Looks up metadata for a [`super::CredentialProfile`] variant by `type` discriminator.
#[must_use]
pub fn lookup_credential_variant(kind: &str) -> Option<&'static CredentialVariantMeta> {
    CREDENTIAL_PROFILE_VARIANTS
        .iter()
        .find(|variant| variant.kind == kind)
}
