//! Effective default-deny Egress Policy, built-in L7 profiles (`rest_read_only`,
//! `git_read_only`), host-locked Sentinel Token bindings, and per-Sandbox egress quotas.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use globset::{GlobBuilder, GlobMatcher};
use http::Method;
use ma_core::config::{CredentialProfile, EgressCeilingConfig};
use ma_core::manifest::SecretBinding;
use ma_secrets::SentinelToken;
use parking_lot::Mutex;
use subtle::ConstantTimeEq;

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
    /// Authorized destination hosts (exact or glob patterns, optionally `host:port`; port `443`
    /// when none is given).
    pub allowed_hosts: Vec<String>,
    /// Header that carries the token; when set, the token is substituted only when it is that
    /// header's whole value (`prefix + token`).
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

/// Destination port matched by an allow, credential or L7 rule that names no port.
///
/// Egress is HTTPS-first: a rule such as `registry.npmjs.org` permits only TLS on `443`, and any
/// other port (including plaintext `80`) must be spelled out as `host:port`. Ceiling deny rules
/// without a port apply to every port.
pub const DEFAULT_EGRESS_PORT: u16 = 443;

/// Longest DNS name accepted by [`canonical_host`] (RFC 1035 §2.3.4, excluding the root dot).
const MAX_HOST_NAME_LEN: usize = 253;
/// Longest single DNS label accepted by [`canonical_host`] (RFC 1035 §2.3.4).
const MAX_HOST_LABEL_LEN: usize = 63;

/// Returns the canonical form of a destination host, or `None` when it is not a valid host.
///
/// IP literals (optionally bracketed IPv6) are returned in their standard textual form. DNS
/// names are lowercased, lose one trailing root dot, and must consist of 1–63 character
/// letter-digit-hyphen labels that neither start nor end with `-`. Anything else, such as
/// whitespace, wildcards, underscores or empty labels, is rejected so that policy matching,
/// SNI verification and the upstream dial all see the same name.
///
/// # Examples
///
/// ```
/// use ma_proxy::policy::canonical_host;
///
/// assert_eq!(canonical_host("PasteBin.COM.").as_deref(), Some("pastebin.com"));
/// assert_eq!(canonical_host("[::1]").as_deref(), Some("::1"));
/// assert_eq!(canonical_host("a..b"), None);
/// ```
#[must_use]
pub fn canonical_host(raw: &str) -> Option<String> {
    if let Some(inner) = raw.strip_prefix('[') {
        let inner = inner.strip_suffix(']')?;
        return inner
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(|ip| ip.to_string());
    }
    if let Ok(ip) = raw.parse::<std::net::IpAddr>() {
        return Some(ip.to_string());
    }
    let lowered = raw.to_ascii_lowercase();
    let name = lowered.strip_suffix('.').unwrap_or(&lowered);
    if name.is_empty() || name.len() > MAX_HOST_NAME_LEN {
        return None;
    }
    let labels_valid = name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= MAX_HOST_LABEL_LEN
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    labels_valid.then(|| name.to_owned())
}

/// One compiled host rule: a case-insensitive host glob and the port it is limited to.
#[derive(Debug, Clone)]
struct HostRule {
    host: GlobMatcher,
    /// `None` matches every port (ceiling deny rules without an explicit port).
    port: Option<u16>,
}

/// Ordered set of [`HostRule`]s parsed from `host`, `host:port` or `[v6]:port` patterns.
#[derive(Debug, Clone, Default)]
struct HostRules {
    rules: Vec<HostRule>,
}

/// Port applied to a rule pattern that names no port.
#[derive(Debug, Clone, Copy)]
enum UnportedRule {
    /// Deny rules: the pattern applies to every port.
    AnyPort,
    /// Allow rules: the pattern applies to [`DEFAULT_EGRESS_PORT`] only.
    DefaultPort,
}

impl HostRules {
    fn compile(patterns: &[String], unported: UnportedRule) -> Result<Self, ProxyError> {
        let mut rules = Vec::with_capacity(patterns.len());
        for pattern in patterns {
            if let Some(rule) = compile_host_rule(pattern, unported)? {
                rules.push(rule);
            }
        }
        Ok(Self { rules })
    }

    fn matches(&self, host: &str, port: u16) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.port.is_none_or(|p| p == port) && rule.host.is_match(host))
    }

    fn matches_host_any_port(&self, host: &str) -> bool {
        self.rules.iter().any(|rule| rule.host.is_match(host))
    }

    fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

fn compile_host_rule(
    pattern: &str,
    unported: UnportedRule,
) -> Result<Option<HostRule>, ProxyError> {
    let Some((host, port)) = split_rule_pattern(pattern)? else {
        return Ok(None);
    };
    let port = port.or(match unported {
        UnportedRule::AnyPort => None,
        UnportedRule::DefaultPort => Some(DEFAULT_EGRESS_PORT),
    });
    Ok(Some(HostRule {
        host: compile_glob(&host)?.compile_matcher(),
        port,
    }))
}

/// Splits an egress rule into its lowercase host glob and optional port.
///
/// Returns `Ok(None)` for a blank pattern. A bare IPv6 literal (more than one `:`) has no port;
/// an IPv6 literal with a port is written `[addr]:port`.
fn split_rule_pattern(pattern: &str) -> Result<Option<(String, Option<u16>)>, ProxyError> {
    let trimmed = pattern.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parse_port = |raw: &str| {
        raw.parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| ProxyError::config(format!("invalid port in egress rule '{pattern}'")))
    };
    let (host, port) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(|| {
            ProxyError::config(format!(
                "unterminated IPv6 literal in egress rule '{pattern}'"
            ))
        })?;
        let port = match after {
            "" => None,
            other => Some(parse_port(other.strip_prefix(':').ok_or_else(|| {
                ProxyError::config(format!("invalid egress rule '{pattern}'"))
            })?)?),
        };
        (host.to_owned(), port)
    } else if trimmed.matches(':').count() == 1 {
        let (host, raw_port) = trimmed
            .split_once(':')
            .expect("pattern with exactly one ':' must split");
        (host.to_owned(), Some(parse_port(raw_port)?))
    } else {
        (trimmed, None)
    };
    let host = host.strip_suffix('.').map(str::to_owned).unwrap_or(host);
    if host.is_empty() {
        return Err(ProxyError::config(format!(
            "egress rule '{pattern}' names no host"
        )));
    }
    Ok(Some((host, port)))
}

#[derive(Debug, Clone)]
struct CompiledCredential {
    binding: CredentialBinding,
    host_rules: HostRules,
}

#[derive(Debug, Clone)]
struct CompiledL7Rule {
    rules: HostRules,
    profile: L7Profile,
}

/// Effective default-deny Egress Policy compiled for a single Sandbox Invocation.
#[derive(Debug, Clone)]
pub struct EffectiveEgressPolicy {
    deny_set: HostRules,
    plain_allow_set: HostRules,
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

    /// Evaluates `host:port` against global ceiling denies, MITM rules, and plain allowlist rules.
    ///
    /// The host is first passed through [`canonical_host`]; a host that is not canonicalizable
    /// is denied with `invalid_host`. A host matched by some rule only on another port is denied
    /// with `port_not_allowed`.
    #[must_use]
    pub fn evaluate_host(&self, host: &str, port: u16) -> HostDecision {
        let Some(normalized) = canonical_host(host) else {
            return HostDecision::Deny {
                reason: "invalid_host",
            };
        };

        if self.deny_set.matches(&normalized, port) {
            return HostDecision::Deny {
                reason: "ceiling_deny_domain",
            };
        }

        let matched_l7 = self
            .l7_rules
            .iter()
            .find(|rule| rule.rules.matches(&normalized, port))
            .map(|rule| rule.profile.clone());

        let matched_cred = self
            .credentials
            .iter()
            .any(|cred| cred.host_rules.matches(&normalized, port));

        if matched_cred || matched_l7.is_some() {
            return HostDecision::SelectiveMitm {
                l7_profile: matched_l7.unwrap_or(L7Profile::None),
            };
        }

        if self.plain_allow_set.matches(&normalized, port) {
            return HostDecision::BlindTunnel;
        }

        let host_known_on_other_port = self.plain_allow_set.matches_host_any_port(&normalized)
            || self
                .credentials
                .iter()
                .any(|cred| cred.host_rules.matches_host_any_port(&normalized))
            || self
                .l7_rules
                .iter()
                .any(|rule| rule.rules.matches_host_any_port(&normalized));
        if host_known_on_other_port {
            return HostDecision::Deny {
                reason: "port_not_allowed",
            };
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
            .find(|cred| sentinel_eq(&cred.binding.sentinel, token))
            .map(|cred| &cred.binding)
    }

    /// Checks whether `host:port` is authorized to receive the secret bound to `binding`.
    #[must_use]
    pub fn is_host_authorized_for_binding(
        &self,
        binding: &CredentialBinding,
        host: &str,
        port: u16,
    ) -> bool {
        let Some(normalized) = canonical_host(host) else {
            return false;
        };
        if self.deny_set.matches(&normalized, port) {
            return false;
        }
        self.credentials
            .iter()
            .find(|cred| sentinel_eq(&cred.binding.sentinel, binding.sentinel.expose_str()))
            .is_some_and(|cred| cred.host_rules.matches(&normalized, port))
    }

    /// Lists all configured [`CredentialBinding`] entries for secret redaction registration.
    #[must_use]
    pub fn credentials(&self) -> Vec<&CredentialBinding> {
        self.credentials.iter().map(|c| &c.binding).collect()
    }
}

impl EffectiveEgressPolicyBuilder {
    /// Adds manifest-declared allowed domain patterns (`host`, `host:port` or `[v6]:port`).
    ///
    /// A pattern without a port allows [`DEFAULT_EGRESS_PORT`] only.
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
    /// Returns [`ProxyError`] if any glob pattern, rule port or `sentinel_exfiltration_mode` is
    /// invalid.
    pub fn build(self) -> Result<EffectiveEgressPolicy, ProxyError> {
        let exfiltration_mode = ExfiltrationMode::parse(&self.ceiling.sentinel_exfiltration_mode)?;
        let deny_set = HostRules::compile(&self.ceiling.deny_domains, UnportedRule::AnyPort)?;
        let plain_allow_set = HostRules::compile(&self.allow_domains, UnportedRule::DefaultPort)?;

        let mut credentials = Vec::with_capacity(self.credentials.len());
        let mut any_cred_host = false;
        for binding in self.credentials {
            let host_rules = HostRules::compile(&binding.allowed_hosts, UnportedRule::DefaultPort)?;
            any_cred_host |= any_rule_escapes_deny(&binding.allowed_hosts, &deny_set)?;
            credentials.push(CompiledCredential {
                binding,
                host_rules,
            });
        }

        let mut l7_rules = Vec::with_capacity(self.l7_profiles.len());
        let mut any_l7_host = false;
        for (pattern, profile) in self.l7_profiles {
            let patterns = [pattern];
            let rules = HostRules::compile(&patterns, UnportedRule::DefaultPort)?;
            any_l7_host |= any_rule_escapes_deny(&patterns, &deny_set)?;
            if !rules.is_empty() {
                l7_rules.push(CompiledL7Rule { rules, profile });
            }
        }

        let any_plain_host = any_rule_escapes_deny(&self.allow_domains, &deny_set)?;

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

/// Returns `true` when some pattern names a host and port that the ceiling deny set leaves open.
fn any_rule_escapes_deny(patterns: &[String], deny_set: &HostRules) -> Result<bool, ProxyError> {
    for pattern in patterns {
        if let Some((host, port)) = split_rule_pattern(pattern)?
            && !deny_set.matches(&host, port.unwrap_or(DEFAULT_EGRESS_PORT))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Compares a Sentinel Token with a candidate string in constant time for equal lengths.
fn sentinel_eq(sentinel: &SentinelToken, candidate: &str) -> bool {
    sentinel
        .expose_str()
        .as_bytes()
        .ct_eq(candidate.as_bytes())
        .into()
}

/// Compiled per-Invocation Egress Policy paired with guest Sentinel Token environment bindings.
///
/// Its [`Debug`] output lists the guest environment variable names only, never the Sentinel
/// Token values.
#[derive(Clone)]
pub struct InvocationEgressPlan {
    /// Compiled effective default-deny Egress Policy.
    pub policy: EffectiveEgressPolicy,
    /// Guest environment variables (`(ENV_NAME, "ma_sec_...")`) injected into `HostControlMsg::Exec`.
    pub sentinel_env: Vec<(String, String)>,
    /// Logical secret names bound to this Invocation (for host-side log redaction).
    pub bound_secret_names: Vec<String>,
}

impl std::fmt::Debug for InvocationEgressPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sentinel_env_names: Vec<&str> = self
            .sentinel_env
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        f.debug_struct("InvocationEgressPlan")
            .field("policy", &self.policy)
            .field("sentinel_env", &sentinel_env_names)
            .field("bound_secret_names", &self.bound_secret_names)
            .finish()
    }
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
