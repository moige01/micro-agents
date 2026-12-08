//! Typed host-side Credential Profile resolution and GitHub App installation token minting.

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use ma_core::config::CredentialProfile;
use ma_core::domain::SecretBytes;
use ma_core::traits::{ResolvedCredential, SecretError, SecretProvider};
use parking_lot::Mutex;
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Default GitHub REST API base URL used for minting GitHub App installation tokens.
pub const DEFAULT_GITHUB_API_BASE_URL: &str = "https://api.github.com";

/// Clock skew backdating (seconds) for GitHub App JWT `iat` claims.
const JWT_IAT_SKEW_SECS: i64 = 60;

/// Maximum lifetime (seconds) for GitHub App JWTs (GitHub caps at 10 minutes; 9m leaves safety margin).
const JWT_LIFETIME_SECS: i64 = 540;

/// Refresh margin before an installation token expires.
const TOKEN_REFRESH_MARGIN_SECS: i64 = 60;

/// Resolved host-side authentication material for a named `[credentials.<name>]` profile.
#[derive(Debug, Clone)]
pub enum ResolvedProfile {
    /// Static HTTP header credential bound to specific HTTPS hosts.
    StaticHeader {
        /// Permitted HTTPS target hostnames.
        hosts: Vec<String>,
        /// Target HTTP header name (for example `x-api-key`).
        header: String,
        /// Optional value prefix (for example `Bearer `).
        prefix: Option<String>,
        /// Raw secret value (debug-redacted and zeroized on drop).
        secret: SecretBytes,
    },
    /// Inbound webhook HMAC verification secret.
    HmacSecret {
        /// Digest algorithm (for example `sha256`).
        algorithm: String,
        /// Shared HMAC key bytes.
        secret: SecretBytes,
    },
    /// Inbound webhook static shared token.
    StaticToken {
        /// Shared token bytes.
        secret: SecretBytes,
    },
    /// Short-lived GitHub App installation access token minted on the host.
    GithubApp {
        /// Numeric GitHub App ID.
        app_id: u64,
        /// Numeric installation ID.
        installation_id: u64,
        /// Short-lived minted installation access token.
        token: SecretBytes,
        /// UTC expiry timestamp reported by GitHub.
        expires_at: DateTime<Utc>,
    },
    /// Host-side GitLab personal or project access token.
    GitlabToken {
        /// Target GitLab hostname.
        host: String,
        /// Raw GitLab access token.
        token: SecretBytes,
    },
}

impl ResolvedProfile {
    /// Converts this typed resolved profile into the generic [`ResolvedCredential`] carrier
    /// passed to `Connector` implementations.
    #[must_use]
    pub fn into_resolved_credential(self, profile_name: impl Into<String>) -> ResolvedCredential {
        let profile_name = profile_name.into();
        let mut extra = BTreeMap::new();
        match self {
            Self::StaticHeader {
                hosts,
                header,
                prefix,
                secret,
            } => {
                extra.insert("type".to_owned(), "static_header".to_owned());
                extra.insert("header".to_owned(), header);
                extra.insert("hosts".to_owned(), hosts.join(","));
                if let Some(p) = prefix {
                    extra.insert("prefix".to_owned(), p);
                }
                ResolvedCredential {
                    profile_name,
                    secret: Some(secret),
                    extra,
                }
            }
            Self::HmacSecret { algorithm, secret } => {
                extra.insert("type".to_owned(), "hmac_secret".to_owned());
                extra.insert("algorithm".to_owned(), algorithm);
                ResolvedCredential {
                    profile_name,
                    secret: Some(secret),
                    extra,
                }
            }
            Self::StaticToken { secret } => {
                extra.insert("type".to_owned(), "static_token".to_owned());
                ResolvedCredential {
                    profile_name,
                    secret: Some(secret),
                    extra,
                }
            }
            Self::GithubApp {
                app_id,
                installation_id,
                token,
                expires_at,
            } => {
                extra.insert("type".to_owned(), "github_app".to_owned());
                extra.insert("app_id".to_owned(), app_id.to_string());
                extra.insert("installation_id".to_owned(), installation_id.to_string());
                extra.insert("expires_at".to_owned(), expires_at.to_rfc3339());
                ResolvedCredential {
                    profile_name,
                    secret: Some(token),
                    extra,
                }
            }
            Self::GitlabToken { host, token } => {
                extra.insert("type".to_owned(), "gitlab_token".to_owned());
                extra.insert("host".to_owned(), host);
                ResolvedCredential {
                    profile_name,
                    secret: Some(token),
                    extra,
                }
            }
        }
    }
}

#[derive(Clone)]
struct CachedGithubToken {
    token: SecretBytes,
    expires_at: DateTime<Utc>,
}

/// Total timeout for one GitHub App installation-token exchange. Long enough for a slow GitHub
/// Enterprise Server, short enough that a hung endpoint cannot stall every Action and Workspace
/// preparation that resolves a `github_app` profile.
const GITHUB_TOKEN_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

fn github_http_client(timeout: std::time::Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(timeout)
        .build()
        .expect("reqwest client with a rustls backend and a timeout always builds")
}

/// Resolves named `[credentials.<name>]` Credential Profiles against a host [`SecretProvider`].
pub struct CredentialResolver {
    profiles: BTreeMap<String, CredentialProfile>,
    provider: Arc<dyn SecretProvider>,
    http: reqwest::Client,
    github_api_base_url: String,
    github_cache: Mutex<BTreeMap<String, CachedGithubToken>>,
}

impl CredentialResolver {
    /// Creates a new [`CredentialResolver`] backed by `profiles` and `provider`.
    ///
    /// # Panics
    ///
    /// Panics if the TLS backend of the HTTP client cannot initialize, as
    /// [`reqwest::Client::new`] does.
    #[must_use]
    pub fn new(
        profiles: BTreeMap<String, CredentialProfile>,
        provider: Arc<dyn SecretProvider>,
    ) -> Self {
        Self {
            profiles,
            provider,
            http: github_http_client(GITHUB_TOKEN_REQUEST_TIMEOUT),
            github_api_base_url: DEFAULT_GITHUB_API_BASE_URL.to_owned(),
            github_cache: Mutex::new(BTreeMap::new()),
        }
    }

    /// Overrides the GitHub API base URL (used for GitHub Enterprise Server or mock server tests).
    #[must_use]
    pub fn with_github_api_base_url(mut self, base_url: impl AsRef<str>) -> Self {
        base_url
            .as_ref()
            .trim_end_matches('/')
            .clone_into(&mut self.github_api_base_url);
        self
    }

    /// Overrides the total timeout of each GitHub App installation-token exchange.
    ///
    /// # Panics
    ///
    /// Panics if the TLS backend of the HTTP client cannot initialize.
    #[must_use]
    pub fn with_github_request_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.http = github_http_client(timeout);
        self
    }

    /// Resolves `profile_name` into typed host-side authentication material.
    ///
    /// # Errors
    ///
    /// Returns [`SecretError`] when the profile does not exist, an underlying raw secret is
    /// missing, PEM RSA key parsing fails, or GitHub App token exchange fails.
    pub async fn resolve(&self, profile_name: &str) -> Result<ResolvedProfile, SecretError> {
        let Some(profile) = self.profiles.get(profile_name) else {
            return Err(SecretError::not_found(format!(
                "credential profile '{profile_name}' is not defined in runtime.toml"
            )));
        };

        match profile {
            CredentialProfile::StaticHeader {
                secret,
                hosts,
                header,
                prefix,
            } => {
                let raw = self.require_secret(secret, profile_name).await?;
                Ok(ResolvedProfile::StaticHeader {
                    hosts: hosts.clone(),
                    header: header.clone(),
                    prefix: prefix.clone(),
                    secret: raw,
                })
            }
            CredentialProfile::HmacSecret { algorithm, secret } => {
                let normalized = algorithm.to_ascii_lowercase();
                if normalized != "sha256" && normalized != "sha512" {
                    return Err(SecretError::invalid_input(format!(
                        "unsupported HMAC algorithm '{algorithm}' in credential profile '{profile_name}'"
                    )));
                }
                let raw = self.require_secret(secret, profile_name).await?;
                Ok(ResolvedProfile::HmacSecret {
                    algorithm: normalized,
                    secret: raw,
                })
            }
            CredentialProfile::StaticToken { secret } => {
                let raw = self.require_secret(secret, profile_name).await?;
                Ok(ResolvedProfile::StaticToken { secret: raw })
            }
            CredentialProfile::GithubApp {
                app_id,
                installation_id,
                private_key_secret,
                permissions,
            } => {
                self.resolve_github_app(
                    profile_name,
                    *app_id,
                    *installation_id,
                    private_key_secret,
                    permissions,
                )
                .await
            }
            CredentialProfile::GitlabToken { secret, host } => {
                let raw = self.require_secret(secret, profile_name).await?;
                Ok(ResolvedProfile::GitlabToken {
                    host: host.clone(),
                    token: raw,
                })
            }
        }
    }

    /// Resolves `profile_name` into a generic [`ResolvedCredential`] for [`ma_core::traits::Connector`].
    ///
    /// # Errors
    ///
    /// Propagates any error from [`Self::resolve`].
    pub async fn resolve_credential(
        &self,
        profile_name: &str,
    ) -> Result<ResolvedCredential, SecretError> {
        let resolved = self.resolve(profile_name).await?;
        Ok(resolved.into_resolved_credential(profile_name))
    }

    async fn require_secret(
        &self,
        secret_name: &str,
        profile_name: &str,
    ) -> Result<SecretBytes, SecretError> {
        self.provider
            .get_secret(secret_name)
            .await?
            .ok_or_else(|| {
                SecretError::not_found(format!(
                    "secret '{secret_name}' referenced by credential profile '{profile_name}' was not found"
                ))
            })
    }

    async fn resolve_github_app(
        &self,
        profile_name: &str,
        app_id: u64,
        installation_id: u64,
        private_key_secret: &str,
        permissions: &BTreeMap<String, String>,
    ) -> Result<ResolvedProfile, SecretError> {
        let now = Utc::now();
        {
            let cache = self.github_cache.lock();
            if let Some(cached) = cache.get(profile_name)
                && cached.expires_at > now + Duration::seconds(TOKEN_REFRESH_MARGIN_SECS)
            {
                return Ok(ResolvedProfile::GithubApp {
                    app_id,
                    installation_id,
                    token: cached.token.clone(),
                    expires_at: cached.expires_at,
                });
            }
        }

        let pem_bytes = self
            .require_secret(private_key_secret, profile_name)
            .await?;
        let pem_str = std::str::from_utf8(pem_bytes.expose_bytes()).map_err(|err| {
            SecretError::invalid_input(format!(
                "GitHub App private key secret '{private_key_secret}' is not valid UTF-8 PEM: {err}"
            ))
        })?;
        let jwt = mint_github_app_jwt(app_id, pem_str, now)?;

        let url = format!(
            "{}/app/installations/{installation_id}/access_tokens",
            self.github_api_base_url
        );

        let mut req = self
            .http
            .post(&url)
            .bearer_auth(&jwt)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "micro-agents")
            .header("X-GitHub-Api-Version", "2022-11-28");

        if !permissions.is_empty() {
            req = req.json(&serde_json::json!({ "permissions": permissions }));
        }

        let resp = req.send().await.map_err(|err| {
            SecretError::backend(format!(
                "failed calling GitHub installation token endpoint '{url}': {err}"
            ))
        })?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(SecretError::backend(format!(
                "GitHub installation token minting failed with HTTP {status}: {body}"
            )));
        }

        let payload: GithubInstallationTokenResponse = resp.json().await.map_err(|err| {
            SecretError::backend(format!(
                "failed decoding GitHub installation token response: {err}"
            ))
        })?;

        let token = SecretBytes::new(payload.token.into_bytes());
        let expires_at = payload.expires_at;

        self.github_cache.lock().insert(
            profile_name.to_owned(),
            CachedGithubToken {
                token: token.clone(),
                expires_at,
            },
        );

        Ok(ResolvedProfile::GithubApp {
            app_id,
            installation_id,
            token,
            expires_at,
        })
    }
}

impl Debug for CredentialResolver {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialResolver")
            .field("profile_count", &self.profiles.len())
            .field("github_api_base_url", &self.github_api_base_url)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct GithubInstallationTokenResponse {
    token: String,
    expires_at: DateTime<Utc>,
}

#[derive(Serialize)]
struct JwtHeader {
    alg: &'static str,
    typ: &'static str,
}

#[derive(Serialize)]
struct JwtClaims {
    iat: i64,
    exp: i64,
    iss: String,
}

/// Mints a short-lived RS256 JWT for a GitHub App using `ring::signature::RsaKeyPair`.
///
/// Accepts both PKCS#8 (`-----BEGIN PRIVATE KEY-----`) and PKCS#1 (`-----BEGIN RSA PRIVATE KEY-----`)
/// PEM encodings.
///
/// # Errors
///
/// Returns [`SecretError`] when PEM decoding, RSA key loading, or signing fails.
pub fn mint_github_app_jwt(
    app_id: u64,
    private_key_pem: &str,
    now: DateTime<Utc>,
) -> Result<String, SecretError> {
    let key_pair = parse_rsa_pem(private_key_pem)?;

    let header_json = serde_json::to_vec(&JwtHeader {
        alg: "RS256",
        typ: "JWT",
    })
    .map_err(|err| SecretError::backend(format!("failed serializing JWT header: {err}")))?;
    let claims_json = serde_json::to_vec(&JwtClaims {
        iat: now.timestamp() - JWT_IAT_SKEW_SECS,
        exp: now.timestamp() + JWT_LIFETIME_SECS,
        iss: app_id.to_string(),
    })
    .map_err(|err| SecretError::backend(format!("failed serializing JWT claims: {err}")))?;

    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(&header_json),
        URL_SAFE_NO_PAD.encode(&claims_json)
    );

    let rng = SystemRandom::new();
    let mut signature = vec![0_u8; key_pair.public().modulus_len()];
    key_pair
        .sign(
            &RSA_PKCS1_SHA256,
            &rng,
            signing_input.as_bytes(),
            &mut signature,
        )
        .map_err(|err| {
            SecretError::backend(format!("failed signing GitHub App JWT with RS256: {err}"))
        })?;

    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(&signature)
    ))
}

fn parse_rsa_pem(pem: &str) -> Result<RsaKeyPair, SecretError> {
    if let Some(der) = extract_pem_block(pem, "PRIVATE KEY") {
        return RsaKeyPair::from_pkcs8(&der).map_err(|err| {
            SecretError::invalid_input(format!(
                "invalid PKCS#8 RSA private key for GitHub App: {err}"
            ))
        });
    }
    if let Some(der) = extract_pem_block(pem, "RSA PRIVATE KEY") {
        return RsaKeyPair::from_der(&der).map_err(|err| {
            SecretError::invalid_input(format!(
                "invalid PKCS#1 RSA private key for GitHub App: {err}"
            ))
        });
    }
    Err(SecretError::invalid_input(
        "expected PEM block 'BEGIN PRIVATE KEY' or 'BEGIN RSA PRIVATE KEY'",
    ))
}

fn extract_pem_block(pem: &str, label: &str) -> Option<Zeroizing<Vec<u8>>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start_idx = pem.find(&begin)? + begin.len();
    let rest = &pem[start_idx..];
    let end_idx = rest.find(&end)?;
    let b64: Zeroizing<String> = Zeroizing::new(
        rest[..end_idx]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect(),
    );
    STANDARD.decode(b64.as_bytes()).ok().map(Zeroizing::new)
}
