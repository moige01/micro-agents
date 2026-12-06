//! Effective default-deny Egress Policy, built-in L7 profiles (`rest_read_only`,
//! `git_read_only`), host-locked Sentinel Token bindings, and per-Sandbox egress quotas.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use globset::{GlobBuilder, GlobMatcher, GlobSet, GlobSetBuilder};
use http::Method;
use ma_core::config::{CredentialProfile, EgressCeilingConfig};
use ma_core::manifest::SecretBinding;
use ma_secrets::SentinelToken;
use parking_lot::Mutex;

use crate::ProxyError;

/// Default maximum simultaneous egress connections per Sandbox.
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: u32 = 32;
/// Default maximum cumulative egress bytes (sent + received) per Sandbox (256 MiB).
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Default maximum HTTP requests per minute per Sandbox.
pub const DEFAULT_MAX_REQUESTS_PER_MINUTE: u32 = 600;
/// Default idle stream timeout per connection.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

const RATE_WINDOW: Duration = Duration::from_secs(60);

/// Policy action taken when a Sandbox sends a `ma_sec_*` Sentinel Token to an unauthorized host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExfiltrationMode {
    /// Return `403 Forbidden`, emit a high-severity `sentinel_exfiltration` alert, and continue.
    #[default]
    BlockAndFlag,
    /// Return `403 Forbidden`, emit alert, and immediately terminate the Sandbox with
    /// `(FailureClass::Policy, FailureCode::SentinelExfiltration)`.
    TerminateSandbox,
}

impl ExfiltrationMode {
    /// Parses `"block_and_flag"` or `"terminate_sandbox"`.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] on unknown mode values.
    pub fn parse(raw: &str) -> Result<Self, ProxyError> {
        match raw.trim() {
            "block_and_flag" | "" => Ok(Self::BlockAndFlag),
            "terminate_sandbox" => Ok(Self::TerminateSandbox),
            other => Err(ProxyError::config(format!(
                "unsupported sentinel_exfiltration_mode '{other}'; expected 'block_and_flag' or 'terminate_sandbox'"
            ))),
        }
    }
}

/// Built-in L7 read-only guardrail profile enforced over selective TLS MITM.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum L7Profile {
    /// No L7 method/path restriction beyond host allowlisting.
    #[default]
    None,
    /// Permits `GET` and `HEAD` only; rejects `POST`, `PUT`, `PATCH`, `DELETE`, and other methods.
    RestReadOnly,
    /// Permits smart-HTTP `git-upload-pack` only (optionally scoped to trusted Flow repo slugs);
    /// rejects `git-receive-pack` and non-fetch paths.
    GitReadOnly {
        /// Optional trusted repo slugs (for example `["acme/payments"]`). Empty allows any repo.
        allowed_repos: Vec<String>,
    },
}

impl L7Profile {
    /// Evaluates whether an HTTP request `(method, path_and_query)` is permitted by this profile.
    ///
    /// # Errors
    ///
    /// Returns a canonical static denial reason string when the request violates the profile.
    pub fn check_request(&self, method: &Method, path_and_query: &str) -> Result<(), &'static str> {
        match self {
            Self::None => Ok(()),
            Self::RestReadOnly => {
                if *method == Method::GET || *method == Method::HEAD {
                    Ok(())
                } else {
                    Err("l7_rest_read_only_violation")
                }
            }
            Self::GitReadOnly { allowed_repos } => {
                check_git_read_only(method, path_and_query, allowed_repos)
            }
        }
    }
}

fn check_git_read_only(
    method: &Method,
    path_and_query: &str,
    allowed_repos: &[String],
) -> Result<(), &'static str> {
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };

    if path.ends_with("/git-receive-pack")
        || query.is_some_and(|q| q.split('&').any(|pair| pair == "service=git-receive-pack"))
    {
        return Err("l7_git_receive_pack_denied");
    }

    let repo_raw = if *method == Method::GET && path.ends_with("/info/refs") {
        let has_upload_pack =
            query.is_some_and(|q| q.split('&').any(|pair| pair == "service=git-upload-pack"));
        if !has_upload_pack {
            return Err("l7_git_read_only_violation");
        }
        path.strip_suffix("/info/refs").unwrap_or_default()
    } else if *method == Method::POST && path.ends_with("/git-upload-pack") {
        path.strip_suffix("/git-upload-pack").unwrap_or_default()
    } else {
        return Err("l7_git_read_only_violation");
    };

    let repo_slug = normalize_repo_slug(repo_raw);
    if repo_slug.is_empty() {
        return Err("l7_git_read_only_violation");
    }

    if !allowed_repos.is_empty() {
        let matched = allowed_repos
            .iter()
            .any(|allowed| normalize_repo_slug(allowed).eq_ignore_ascii_case(repo_slug));
        if !matched {
            return Err("l7_git_repo_out_of_scope");
        }
    }

    Ok(())
}

fn normalize_repo_slug(raw: &str) -> &str {
    let trimmed = raw.trim().trim_matches('/');
    trimmed.strip_suffix(".git").unwrap_or(trimmed)
}

/// Host-locked Sentinel Token to logical Secret binding for one Invocation.
#[derive(Debug, Clone)]
pub struct CredentialBinding {
    /// Opaque `ma_sec_*` Sentinel Token injected into the guest environment.
    pub sentinel: SentinelToken,
    /// Logical secret name looked up in `SecretProvider` strictly on authorized hosts.
    pub secret_name: String,
    /// Authorized destination hosts (exact or glob patterns).
    pub allowed_hosts: Vec<String>,
    /// Optional target HTTP header name.
    pub header: Option<String>,
    /// Optional header value prefix (for example `"Bearer "`).
    pub prefix: Option<String>,
}

/// Per-Sandbox egress rate, concurrency, bandwidth, and idle-timeout quotas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressQuotas {
    /// Maximum simultaneous Port `5002` tunnels/streams.
    pub max_concurrent_connections: u32,
    /// Maximum cumulative bytes transferred (sent + received).
    pub max_total_bytes: u64,
    /// Maximum requests allowed per 60-second sliding window.
    pub max_requests_per_minute: u32,
    /// Idle read/write timeout per connection.
    pub idle_timeout: Duration,
}

impl Default for EgressQuotas {
    fn default() -> Self {
        Self {
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_requests_per_minute: DEFAULT_MAX_REQUESTS_PER_MINUTE,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        }
    }
}

/// Result of evaluating a destination hostname against [`EffectiveEgressPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostDecision {
    /// Destination denied by default-deny allowlist or global ceiling `deny_domains`.
    Deny {
        /// Canonical denial reason recorded in egress audit.
        reason: &'static str,
    },
    /// Plain allowlisted destination forwarded via SNI-verified blind `CONNECT` tunnel.
    BlindTunnel,
    /// Credential-injected or L7-filtered destination requiring selective TLS MITM.
    SelectiveMitm {
        /// L7 profile enforced inside the decrypted HTTP stream.
        l7_profile: L7Profile,
    },
}

#[derive(Debug, Clone)]
struct CompiledCredential {
    binding: CredentialBinding,
    host_matcher: GlobSet,
}

#[derive(Debug, Clone)]
struct CompiledL7Rule {
    matcher: GlobMatcher,
    profile: L7Profile,
}

/// Effective default-deny Egress Policy compiled for a single Sandbox Invocation.
#[derive(Debug, Clone)]
pub struct EffectiveEgressPolicy {
    deny_set: GlobSet,
    plain_allow_set: GlobSet,
    credentials: Vec<CompiledCredential>,
    l7_rules: Vec<CompiledL7Rule>,
    exfiltration_mode: ExfiltrationMode,
    allow_plaintext_http: bool,
    allow_plaintext_sentinel: bool,
    quotas: EgressQuotas,
    has_any_permitted_target: bool,
}

/// Builder for [`EffectiveEgressPolicy`].
#[derive(Debug, Default)]
pub struct EffectiveEgressPolicyBuilder {
    allow_domains: Vec<String>,
    ceiling: EgressCeilingConfig,
    credentials: Vec<CredentialBinding>,
    l7_profiles: BTreeMap<String, L7Profile>,
    allow_plaintext_http: bool,
    allow_plaintext_sentinel: bool,
    quotas: EgressQuotas,
}

impl EffectiveEgressPolicy {
    /// Creates a new [`EffectiveEgressPolicyBuilder`].
    #[must_use]
    pub fn builder() -> EffectiveEgressPolicyBuilder {
        EffectiveEgressPolicyBuilder::default()
    }

    /// Returns `true` when the effective policy allows zero outbound destinations (air-gapped).
    #[must_use]
    pub const fn is_air_gapped(&self) -> bool {
        !self.has_any_permitted_target
    }

    /// Returns `true` when outbound egress is permitted (`!self.is_air_gapped()`).
    #[must_use]
    pub const fn egress_enabled(&self) -> bool {
        self.has_any_permitted_target
    }

    /// Evaluates `host` against global ceiling denies, MITM rules, and plain allowlist rules.
    #[must_use]
    pub fn evaluate_host(&self, host: &str) -> HostDecision {
        let normalized = host.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return HostDecision::Deny {
                reason: "empty_host",
            };
        }

        if self.deny_set.is_match(&normalized) {
            return HostDecision::Deny {
                reason: "ceiling_deny_domain",
            };
        }

        let matched_l7 = self
            .l7_rules
            .iter()
            .find(|rule| rule.matcher.is_match(&normalized))
            .map(|rule| rule.profile.clone());

        let matched_cred = self
            .credentials
            .iter()
            .any(|cred| cred.host_matcher.is_match(&normalized));

        if matched_cred || matched_l7.is_some() {
            return HostDecision::SelectiveMitm {
                l7_profile: matched_l7.unwrap_or(L7Profile::None),
            };
        }

        if self.plain_allow_set.is_match(&normalized) {
            return HostDecision::BlindTunnel;
        }

        HostDecision::Deny {
            reason: "host_not_allowlisted",
        }
    }

    /// Returns the configured Sentinel Token exfiltration response mode.
    #[must_use]
    pub const fn exfiltration_mode(&self) -> ExfiltrationMode {
        self.exfiltration_mode
    }

    /// Returns whether plaintext HTTP requests are allowed (defaults to `false`).
    #[must_use]
    pub const fn allow_plaintext_http(&self) -> bool {
        self.allow_plaintext_http
    }

    /// Returns whether plaintext Sentinel Token injection is allowed (defaults to `false`).
    #[must_use]
    pub const fn allow_plaintext_sentinel(&self) -> bool {
        self.allow_plaintext_sentinel
    }

    /// Returns the configured per-Sandbox egress quotas.
    #[must_use]
    pub const fn quotas(&self) -> EgressQuotas {
        self.quotas
    }

    /// Finds a [`CredentialBinding`] matching an exact `ma_sec_*` Sentinel Token string.
    #[must_use]
    pub fn find_credential_by_sentinel(&self, token: &str) -> Option<&CredentialBinding> {
        self.credentials
            .iter()
            .find(|cred| cred.binding.sentinel.expose_str() == token)
            .map(|cred| &cred.binding)
    }

    /// Checks whether `host` is authorized to receive the secret bound to `binding`.
    #[must_use]
    pub fn is_host_authorized_for_binding(&self, binding: &CredentialBinding, host: &str) -> bool {
        let normalized = host.trim().to_ascii_lowercase();
        if self.deny_set.is_match(&normalized) {
            return false;
        }
        self.credentials
            .iter()
            .find(|cred| cred.binding.sentinel == binding.sentinel)
            .is_some_and(|cred| cred.host_matcher.is_match(&normalized))
    }

    /// Lists all configured [`CredentialBinding`] entries for secret redaction registration.
    #[must_use]
    pub fn credentials(&self) -> Vec<&CredentialBinding> {
        self.credentials.iter().map(|c| &c.binding).collect()
    }
}

impl EffectiveEgressPolicyBuilder {
    /// Adds manifest-declared allowed domain patterns.
    #[must_use]
    pub fn allow_domains<I, S>(mut self, domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allow_domains
            .extend(domains.into_iter().map(Into::into));
        self
    }

    /// Sets the global `[egress.ceiling]` policy capping all manifest rules.
    #[must_use]
    pub fn ceiling(mut self, ceiling: EgressCeilingConfig) -> Self {
        self.ceiling = ceiling;
        self
    }

    /// Adds a host-locked Sentinel Token [`CredentialBinding`] (auto-including its hosts).
    #[must_use]
    pub fn credential(mut self, binding: CredentialBinding) -> Self {
        self.credentials.push(binding);
        self
    }

    /// Attaches an [`L7Profile`] to `host_pattern` (enabling selective MITM for matching hosts).
    #[must_use]
    pub fn l7_profile(mut self, host_pattern: impl Into<String>, profile: L7Profile) -> Self {
        self.l7_profiles
            .insert(host_pattern.into().to_ascii_lowercase(), profile);
        self
    }

    /// Enables or disables plaintext HTTP egress (explicit local-dev/test flag; default `false`).
    #[must_use]
    pub const fn allow_plaintext_http(mut self, allow: bool) -> Self {
        self.allow_plaintext_http = allow;
        self
    }

    /// Enables or disables plaintext Sentinel Token substitution (explicit local-dev/test flag;
    /// default `false`).
    #[must_use]
    pub const fn allow_plaintext_sentinel(mut self, allow: bool) -> Self {
        self.allow_plaintext_sentinel = allow;
        self
    }

    /// Sets per-Sandbox egress quotas.
    #[must_use]
    pub const fn quotas(mut self, quotas: EgressQuotas) -> Self {
        self.quotas = quotas;
        self
    }

    /// Validates and builds the compiled [`EffectiveEgressPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] if any glob pattern or `sentinel_exfiltration_mode` is invalid.
    pub fn build(self) -> Result<EffectiveEgressPolicy, ProxyError> {
        let exfiltration_mode = ExfiltrationMode::parse(&self.ceiling.sentinel_exfiltration_mode)?;
        let deny_set = build_glob_set(&self.ceiling.deny_domains)?;
        let plain_allow_set = build_glob_set(&self.allow_domains)?;

        let mut credentials = Vec::with_capacity(self.credentials.len());
        let mut any_cred_host = false;
        for binding in self.credentials {
            let host_matcher = build_glob_set(&binding.allowed_hosts)?;
            if binding
                .allowed_hosts
                .iter()
                .any(|h| !h.trim().is_empty() && !deny_set.is_match(h.trim().to_ascii_lowercase()))
            {
                any_cred_host = true;
            }
            credentials.push(CompiledCredential {
                binding,
                host_matcher,
            });
        }

        let mut l7_rules = Vec::with_capacity(self.l7_profiles.len());
        let mut any_l7_host = false;
        for (pattern, profile) in self.l7_profiles {
            let matcher = compile_glob(&pattern)?.compile_matcher();
            if !pattern.trim().is_empty() && !deny_set.is_match(&pattern) {
                any_l7_host = true;
            }
            l7_rules.push(CompiledL7Rule { matcher, profile });
        }

        let any_plain_host = self
            .allow_domains
            .iter()
            .any(|h| !h.trim().is_empty() && !deny_set.is_match(h.trim().to_ascii_lowercase()));

        let has_any_permitted_target = any_plain_host || any_cred_host || any_l7_host;

        Ok(EffectiveEgressPolicy {
            deny_set,
            plain_allow_set,
            credentials,
            l7_rules,
            exfiltration_mode,
            allow_plaintext_http: self.allow_plaintext_http,
            allow_plaintext_sentinel: self.allow_plaintext_sentinel,
            quotas: self.quotas,
            has_any_permitted_target,
        })
    }
}

fn compile_glob(pattern: &str) -> Result<globset::Glob, ProxyError> {
    let trimmed = pattern.trim().to_ascii_lowercase();
    GlobBuilder::new(&trimmed)
        .case_insensitive(true)
        .build()
        .map_err(|err| {
            ProxyError::config(format!("invalid domain glob pattern '{pattern}': {err}"))
        })
}

fn build_glob_set(patterns: &[String]) -> Result<GlobSet, ProxyError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        if !pattern.trim().is_empty() {
            builder.add(compile_glob(pattern)?);
        }
    }
    builder
        .build()
        .map_err(|err| ProxyError::config(format!("failed compiling domain glob set: {err}")))
}

/// Compiled per-Invocation Egress Policy paired with guest Sentinel Token environment bindings.
#[derive(Debug, Clone)]
pub struct InvocationEgressPlan {
    /// Compiled effective default-deny Egress Policy.
    pub policy: EffectiveEgressPolicy,
    /// Guest environment variables (`(ENV_NAME, "ma_sec_...")`) injected into `HostControlMsg::Exec`.
    pub sentinel_env: Vec<(String, String)>,
    /// Logical secret names bound to this Invocation (for host-side log redaction).
    pub bound_secret_names: Vec<String>,
}

/// Compiles an [`InvocationEgressPlan`] from an Agent's declared `secrets` / `egress.allow`,
/// a step/consultation's `secret_profiles` bindings, global `[egress.ceiling]`, and host-side
/// `[credentials.*]` profiles.
///
/// # Errors
///
/// Returns [`ProxyError`] if any domain glob or `sentinel_exfiltration_mode` is invalid.
pub fn build_invocation_egress_plan(
    agent_secrets: &BTreeMap<String, SecretBinding>,
    step_secret_profiles: &BTreeMap<String, String>,
    allow_domains: &[String],
    ceiling: &EgressCeilingConfig,
    profiles: &BTreeMap<String, CredentialProfile>,
) -> Result<InvocationEgressPlan, ProxyError> {
    let mut builder = EffectiveEgressPolicy::builder()
        .allow_domains(allow_domains.iter().cloned())
        .ceiling(ceiling.clone());
    let mut sentinel_env = Vec::with_capacity(agent_secrets.len());
    let mut bound_secret_names = Vec::with_capacity(agent_secrets.len());

    for (slot, binding) in agent_secrets {
        let Some(profile_name) = step_secret_profiles.get(slot) else {
            continue;
        };
        let Some(profile) = profiles.get(profile_name) else {
            continue;
        };
        let sentinel = SentinelToken::generate();
        sentinel_env.push((binding.env.clone(), sentinel.expose_str().to_owned()));

        match profile {
            CredentialProfile::StaticHeader {
                secret,
                hosts,
                header,
                prefix,
            } => {
                bound_secret_names.push(secret.clone());
                builder = builder.credential(CredentialBinding {
                    sentinel,
                    secret_name: secret.clone(),
                    allowed_hosts: hosts.clone(),
                    header: Some(header.clone()),
                    prefix: prefix.clone(),
                });
            }
            CredentialProfile::GitlabToken { secret, host } => {
                bound_secret_names.push(secret.clone());
                builder = builder.credential(CredentialBinding {
                    sentinel,
                    secret_name: secret.clone(),
                    allowed_hosts: vec![host.clone()],
                    header: Some("PRIVATE-TOKEN".to_owned()),
                    prefix: None,
                });
            }
            CredentialProfile::StaticToken { secret }
            | CredentialProfile::HmacSecret { secret, .. } => {
                bound_secret_names.push(secret.clone());
            }
            CredentialProfile::GithubApp {
                private_key_secret, ..
            } => {
                bound_secret_names.push(private_key_secret.clone());
            }
        }
    }

    let policy = builder.build()?;
    Ok(InvocationEgressPlan {
        policy,
        sentinel_env,
        bound_secret_names,
    })
}

/// Live per-Sandbox concurrency, byte, and request-rate quota tracker.
#[derive(Debug)]
pub struct QuotaTracker {
    quotas: EgressQuotas,
    active_connections: AtomicU32,
    total_bytes: AtomicU64,
    request_timestamps: Mutex<VecDeque<Instant>>,
}

/// RAII guard decrementing active connection count on drop.
#[derive(Debug)]
pub struct ConnectionPermit<'a> {
    tracker: &'a QuotaTracker,
}

impl Drop for ConnectionPermit<'_> {
    fn drop(&mut self) {
        self.tracker
            .active_connections
            .fetch_sub(1, Ordering::AcqRel);
    }
}

/// Owned RAII guard decrementing active connection count on drop across spawned tasks.
#[derive(Debug)]
pub struct OwnedConnectionPermit {
    tracker: Arc<QuotaTracker>,
}

impl Drop for OwnedConnectionPermit {
    fn drop(&mut self) {
        self.tracker
            .active_connections
            .fetch_sub(1, Ordering::AcqRel);
    }
}

impl QuotaTracker {
    /// Creates a new [`QuotaTracker`] enforcing `quotas`.
    #[must_use]
    pub fn new(quotas: EgressQuotas) -> Self {
        Self {
            quotas,
            active_connections: AtomicU32::new(0),
            total_bytes: AtomicU64::new(0),
            request_timestamps: Mutex::new(VecDeque::new()),
        }
    }

    /// Returns the number of currently open outbound proxy connections.
    #[must_use]
    pub fn active_connections(&self) -> u64 {
        u64::from(self.active_connections.load(Ordering::Acquire))
    }

    /// Acquires a concurrent connection slot or returns a quota error.
    ///
    /// # Errors
    ///
    /// Returns a quota [`ProxyError`] when `max_concurrent_connections` is reached.
    pub fn try_acquire_connection(&self) -> Result<ConnectionPermit<'_>, ProxyError> {
        let mut current = self.active_connections.load(Ordering::Acquire);
        loop {
            if current >= self.quotas.max_concurrent_connections {
                return Err(ProxyError::quota_exceeded(format!(
                    "max concurrent egress connections ({}) reached",
                    self.quotas.max_concurrent_connections
                )));
            }
            match self.active_connections.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(ConnectionPermit { tracker: self }),
                Err(actual) => current = actual,
            }
        }
    }

    /// Acquires an owned concurrent connection permit suitable for spawned tunnel tasks.
    ///
    /// # Errors
    ///
    /// Returns a quota [`ProxyError`] when `max_concurrent_connections` is reached.
    pub fn try_acquire_owned_connection(
        self: &Arc<Self>,
    ) -> Result<OwnedConnectionPermit, ProxyError> {
        let mut current = self.active_connections.load(Ordering::Acquire);
        loop {
            if current >= self.quotas.max_concurrent_connections {
                return Err(ProxyError::quota_exceeded(format!(
                    "max concurrent egress connections ({}) reached",
                    self.quotas.max_concurrent_connections
                )));
            }
            match self.active_connections.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(OwnedConnectionPermit {
                        tracker: Arc::clone(self),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }

    /// Records a single HTTP request against the per-minute sliding window quota.
    ///
    /// # Errors
    ///
    /// Returns a quota [`ProxyError`] when `max_requests_per_minute` is exceeded.
    pub fn record_request(&self) -> Result<(), ProxyError> {
        let now = Instant::now();
        let mut timestamps = self.request_timestamps.lock();
        while let Some(&front) = timestamps.front() {
            if now.duration_since(front) >= RATE_WINDOW {
                timestamps.pop_front();
            } else {
                break;
            }
        }
        if timestamps.len()
            >= usize::try_from(self.quotas.max_requests_per_minute).unwrap_or(usize::MAX)
        {
            return Err(ProxyError::quota_exceeded(format!(
                "max egress request rate ({}/min) exceeded",
                self.quotas.max_requests_per_minute
            )));
        }
        timestamps.push_back(now);
        Ok(())
    }

    /// Records transferred bytes against `max_total_bytes`.
    ///
    /// # Errors
    ///
    /// Returns a quota [`ProxyError`] when cumulative bytes exceed `max_total_bytes`.
    pub fn record_bytes(&self, bytes: u64) -> Result<(), ProxyError> {
        let prev = self.total_bytes.fetch_add(bytes, Ordering::AcqRel);
        let next = prev.saturating_add(bytes);
        if next > self.quotas.max_total_bytes {
            return Err(ProxyError::quota_exceeded(format!(
                "max egress total bytes ({}) exceeded",
                self.quotas.max_total_bytes
            )));
        }
        Ok(())
    }

    /// Returns total cumulative bytes recorded so far.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes.load(Ordering::Acquire)
    }

    /// Returns the configured idle timeout per stream.
    #[must_use]
    pub const fn idle_timeout(&self) -> Duration {
        self.quotas.idle_timeout
    }
}
