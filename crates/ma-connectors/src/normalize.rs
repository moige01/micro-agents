//! Shared VCS event normalization, repository allowlist matching, signature verification,
//! `ETag` poll cursor state, and PR review idempotency / `422` fallback helpers.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use chrono::{DateTime, Duration, Utc};
use globset::{GlobBuilder, GlobSetBuilder};
use hmac::{Hmac, Mac};
use ma_core::domain::TriggerEvent;
use ma_core::ids::{FlowRunId, TriggerEventId};
use ma_core::traits::ConnectorError;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Length of the short commit SHA prefix used in canonical `vcs.pr.*` idempotency keys.
const HEAD_SHA_SHORT_LEN: usize = 12;

/// Default rate-limit backoff duration (seconds) when `429`/`403` lacks `Retry-After`.
const DEFAULT_RATE_LIMIT_BACKOFF_SECS: i64 = 60;

/// Canonical normalized fields for a VCS pull/merge request event.
#[derive(Debug, Clone, PartialEq)]
pub struct CanonicalPrEvent {
    /// Trigger manifest name.
    pub trigger: String,
    /// Connector name (`"github"` or `"gitlab"`).
    pub connector: String,
    /// Canonical event type (`vcs.pr.opened`, `vcs.pr.synchronized`, `vcs.pr.reopened`).
    pub event_type: String,
    /// Timestamp when the event occurred.
    pub occurred_at: DateTime<Utc>,
    /// Optional provider delivery identifier (present on push webhooks, `None` on polls).
    pub provider_delivery_id: Option<String>,
    /// Repository slug (`owner/repo` or `group/subgroup/repo`).
    pub repo: String,
    /// HTTPS clone URL for host-staged Workspace mirroring.
    pub clone_url: String,
    /// Pull request / merge request number.
    pub pr_number: u64,
    /// Pull request / merge request title.
    pub title: String,
    /// Head commit SHA.
    pub head_sha: String,
    /// Base commit SHA.
    pub base_sha: String,
    /// Head / source branch name.
    pub head_ref: String,
    /// Base / target branch name.
    pub base_ref: String,
    /// Whether the PR/MR is marked as a draft.
    pub is_draft: bool,
    /// Labels attached to the PR/MR.
    pub labels: Vec<String>,
    /// Unmodified raw provider JSON payload.
    pub raw: Value,
}

impl CanonicalPrEvent {
    /// Converts this normalized PR/MR structure into the canonical [`TriggerEvent`] envelope.
    #[must_use]
    pub fn into_trigger_event(self) -> TriggerEvent {
        let short_len = self.head_sha.len().min(HEAD_SHA_SHORT_LEN);
        let head_sha_short = &self.head_sha[..short_len];
        let idempotency_key = format!(
            "{}:{}#{}:{}:{}",
            self.connector, self.repo, self.pr_number, head_sha_short, self.event_type
        );
        let concurrency_key = format!("{}:{}#{}", self.connector, self.repo, self.pr_number);

        TriggerEvent {
            id: TriggerEventId::new(),
            trigger: self.trigger,
            connector: self.connector,
            event_type: self.event_type,
            occurred_at: self.occurred_at,
            idempotency_key,
            concurrency_key,
            provider_delivery_id: self.provider_delivery_id,
            data: json!({
                "repo": self.repo,
                "clone_url": self.clone_url,
                "pr_number": self.pr_number,
                "title": self.title,
                "head_sha": self.head_sha,
                "base_sha": self.base_sha,
                "head_ref": self.head_ref,
                "base_ref": self.base_ref,
                "is_draft": self.is_draft,
                "labels": self.labels,
            }),
            raw: self.raw,
        }
    }
}

/// Checks whether `repo` is permitted by `allowlist` (supporting exact slugs and `globset` globs).
///
/// An empty `allowlist` permits all repositories.
///
/// # Errors
///
/// Returns [`ConnectorError`] when a pattern in `allowlist` is an invalid glob expression.
pub fn is_repo_allowed(allowlist: &[String], repo: &str) -> Result<bool, ConnectorError> {
    if allowlist.is_empty() {
        return Ok(true);
    }
    let mut builder = GlobSetBuilder::new();
    for pattern in allowlist {
        let glob = GlobBuilder::new(pattern)
            .case_insensitive(true)
            .build()
            .map_err(|err| {
                ConnectorError::invalid_input(format!(
                    "invalid repository allowlist glob '{pattern}': {err}"
                ))
            })?;
        builder.add(glob);
    }
    let set = builder.build().map_err(|err| {
        ConnectorError::invalid_input(format!("failed compiling repository allowlist: {err}"))
    })?;
    Ok(set.is_match(repo))
}

/// Returns `true` when a `repos` entry contains glob wildcard characters.
#[must_use]
pub fn is_glob_pattern(pattern: &str) -> bool {
    pattern.contains('*') || pattern.contains('?') || pattern.contains('[')
}

/// Verifies a `sha256=<hex>` HMAC-SHA256 signature in constant time.
///
/// # Errors
///
/// Returns an unauthorized [`ConnectorError`] if the header format is invalid or does not match.
pub fn verify_hmac_sha256(
    secret: &[u8],
    header_value: &str,
    body: &[u8],
) -> Result<(), ConnectorError> {
    let trimmed = header_value.trim();
    let Some(hex_sig) = trimmed.strip_prefix("sha256=") else {
        return Err(ConnectorError::unauthorized(
            "expected 'sha256=' prefix on HMAC signature header",
        ));
    };
    let provided = hex::decode(hex_sig).map_err(|err| {
        ConnectorError::unauthorized(format!("malformed hex in HMAC signature header: {err}"))
    })?;

    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|err| ConnectorError::unauthorized(format!("HMAC key error: {err}")))?;
    mac.update(body);
    let expected = mac.finalize().into_bytes();

    if provided.len() == expected.len()
        && bool::from(provided.as_slice().ct_eq(expected.as_slice()))
    {
        Ok(())
    } else {
        Err(ConnectorError::unauthorized(
            "webhook HMAC-SHA256 signature verification failed",
        ))
    }
}

/// Verifies a static shared token (such as `X-Gitlab-Token`) in constant time without leaking length.
///
/// # Errors
///
/// Returns an unauthorized [`ConnectorError`] when the tokens do not match.
pub fn verify_static_token(secret: &[u8], provided: &str) -> Result<(), ConnectorError> {
    let expected_hash: [u8; 32] = Sha256::digest(secret).into();
    let provided_hash: [u8; 32] = Sha256::digest(provided.as_bytes()).into();
    if bool::from(expected_hash.ct_eq(&provided_hash)) {
        Ok(())
    } else {
        Err(ConnectorError::unauthorized(
            "webhook static token verification failed",
        ))
    }
}

/// Case-insensitive header lookup over a header map.
#[must_use]
pub fn get_header<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    if let Some(val) = headers.get(name) {
        return Some(val.as_str());
    }
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Per-repository conditional `ETag` polling watermark and rate-limit backoff state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoPollState {
    /// Most recent `ETag` returned by the provider for `If-None-Match`.
    pub etag: Option<String>,
    /// High-water timestamp; events at or before this watermark are not backfilled.
    pub watermark: DateTime<Utc>,
    /// Last observed `head_sha` per PR/MR number to distinguish commit updates from comment noise.
    #[serde(default)]
    pub seen_shas: BTreeMap<u64, String>,
    /// Optional backoff expiry timestamp honored after `429`/`Retry-After`.
    #[serde(default)]
    pub backoff_until: Option<DateTime<Utc>>,
}

/// Persisted multi-repo cursor JSON stored in `StateStore` (`cursors` table).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollCursor {
    /// Per-repository conditional polling state keyed by repo slug.
    #[serde(default)]
    pub repos: BTreeMap<String, RepoPollState>,
}

impl PollCursor {
    /// Parses a persisted cursor JSON string, falling back to an empty cursor when `None`.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError`] if an existing non-empty cursor string is corrupt JSON.
    pub fn parse(raw: Option<&str>) -> Result<Self, ConnectorError> {
        let Some(text) = raw else {
            return Ok(Self::default());
        };
        if text.trim().is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_str(text).map_err(|err| {
            ConnectorError::invalid_input(format!("corrupt persisted poll cursor JSON: {err}"))
        })
    }

    /// Serializes this cursor to JSON for `StateStore::set_cursor`.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError`] if serialization fails.
    pub fn to_json_string(&self) -> Result<String, ConnectorError> {
        serde_json::to_string(self).map_err(|err| {
            ConnectorError::backend(format!("failed serializing poll cursor JSON: {err}"))
        })
    }
}

/// Computes the backoff expiry timestamp from provider rate-limit headers (`Retry-After` or
/// `X-RateLimit-Reset` / `RateLimit-Reset`).
#[must_use]
pub fn parse_rate_limit_backoff(
    retry_after: Option<&str>,
    rate_limit_reset: Option<&str>,
    now: DateTime<Utc>,
) -> DateTime<Utc> {
    if let Some(raw) = retry_after {
        let trimmed = raw.trim();
        if let Ok(secs) = trimmed.parse::<i64>() {
            return now + Duration::seconds(secs.max(1));
        }
        if let Ok(dt) = DateTime::parse_from_rfc2822(trimmed) {
            let utc = dt.with_timezone(&Utc);
            if utc > now {
                return utc;
            }
        }
    }
    if let Some(raw) = rate_limit_reset
        && let Ok(epoch) = raw.trim().parse::<i64>()
        && let Some(reset_at) = DateTime::from_timestamp(epoch, 0)
        && reset_at > now
    {
        return reset_at;
    }
    now + Duration::seconds(DEFAULT_RATE_LIMIT_BACKOFF_SECS)
}

/// Inline review comment extracted from `vcs.pr.create_review` Action parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewComment {
    /// Repository-relative file path.
    pub path: String,
    /// 1-based line number.
    pub line: u64,
    /// Diff side (`LEFT` or `RIGHT`, defaulting to `RIGHT`).
    #[serde(default = "default_comment_side")]
    pub side: String,
    /// Markdown comment body.
    pub body: String,
}

fn default_comment_side() -> String {
    "RIGHT".to_owned()
}

/// Parsed trusted target fields for `vcs.pr.create_review`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewTarget {
    /// Repository slug (`owner/repo`).
    pub repo: String,
    /// Pull request / merge request number.
    pub pr_number: u64,
    /// Optional head commit SHA bound from the Trigger Event.
    pub commit_sha: Option<String>,
}

/// Parsed review parameters for `vcs.pr.create_review`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewParams {
    /// Review verdict (`approve`, `request_changes`, or `comment`).
    pub verdict: String,
    /// Top-level review summary Markdown.
    pub summary: String,
    /// Optional inline line comments.
    pub comments: Vec<ReviewComment>,
    /// Optional non-fatal warnings (for example `consultation_warnings`).
    pub warnings: Vec<String>,
}

/// Parses trusted [`ReviewTarget`] fields from an `ActionRequest::target` JSON object.
///
/// # Errors
///
/// Returns [`ConnectorError`] when `repo` or `pr_number` is missing or malformed.
pub fn parse_review_target(target: &Value) -> Result<ReviewTarget, ConnectorError> {
    let repo = target
        .get("repo")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ConnectorError::invalid_input("action target missing non-empty 'repo'"))?
        .to_owned();
    let pr_number = target
        .get("pr_number")
        .and_then(Value::as_u64)
        .filter(|n| *n > 0)
        .ok_or_else(|| {
            ConnectorError::invalid_input("action target missing positive integer 'pr_number'")
        })?;
    let commit_sha = target
        .get("commit_sha")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned);
    Ok(ReviewTarget {
        repo,
        pr_number,
        commit_sha,
    })
}

/// Parses [`ReviewParams`] from an `ActionRequest::params` JSON object.
///
/// # Errors
///
/// Returns [`ConnectorError`] when `verdict` or `summary` is invalid or `comments` cannot decode.
pub fn parse_review_params(params: &Value) -> Result<ReviewParams, ConnectorError> {
    let verdict = params
        .get("verdict")
        .and_then(Value::as_str)
        .ok_or_else(|| ConnectorError::invalid_input("action params missing 'verdict'"))?
        .to_ascii_lowercase();
    if !matches!(verdict.as_str(), "approve" | "request_changes" | "comment") {
        return Err(ConnectorError::invalid_input(format!(
            "unsupported review verdict '{verdict}'; expected approve, request_changes, or comment"
        )));
    }
    let summary = params
        .get("summary")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ConnectorError::invalid_input("action params missing non-empty 'summary'"))?
        .to_owned();

    let comments: Vec<ReviewComment> = match params.get("comments") {
        None | Some(Value::Null) => Vec::new(),
        Some(val) => serde_json::from_value(val.clone()).map_err(|err| {
            ConnectorError::invalid_input(format!(
                "invalid 'comments' array in action params: {err}"
            ))
        })?,
    };

    let warnings: Vec<String> = match params.get("warnings") {
        None | Some(Value::Null) => Vec::new(),
        Some(val) => serde_json::from_value(val.clone()).map_err(|err| {
            ConnectorError::invalid_input(format!(
                "invalid 'warnings' array in action params: {err}"
            ))
        })?,
    };

    Ok(ReviewParams {
        verdict,
        summary,
        comments,
        warnings,
    })
}

/// Formats the canonical hidden HTML idempotency marker embedded in every review body.
#[must_use]
pub fn format_review_marker(flow_run_id: &FlowRunId, step_id: &str) -> String {
    format!("<!-- micro-agents:flow_run={flow_run_id}:step={step_id} -->")
}

/// Renders the final review body containing `summary`, optional `warnings`, optional folded
/// inline comments (after HTTP `422`), and the trailing hidden idempotency marker.
#[must_use]
pub fn build_review_body(
    summary: &str,
    warnings: &[String],
    folded_comments: &[ReviewComment],
    marker: &str,
) -> String {
    let mut out = summary.trim_end().to_owned();

    if !warnings.is_empty() {
        out.push_str("\n\n### Warnings\n");
        for w in warnings {
            let _ = write!(out, "\n- {w}");
        }
    }

    if !folded_comments.is_empty() {
        out.push_str("\n\n### Inline Comments (folded from out-of-diff lines)\n");
        for c in folded_comments {
            let _ = write!(
                out,
                "\n- **`{}:{}`** (`{}`): {}",
                c.path, c.line, c.side, c.body
            );
        }
    }

    if !out.contains(marker) {
        out.push_str("\n\n");
        out.push_str(marker);
    }
    out
}
