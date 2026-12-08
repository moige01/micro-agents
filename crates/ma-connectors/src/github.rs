//! Compiled-in GitHub Connector supporting push webhooks (`X-Hub-Signature-256`),
//! conditional `ETag` polling, and host-only `vcs.pr.create_review` Actions.

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use http::StatusCode;
use ma_core::domain::TriggerEvent;
use ma_core::manifest::TriggerManifest;
use ma_core::traits::{
    ActionOutcome, ActionRequest, Connector, ConnectorError, PollBatch, ResolvedCredential,
    WebhookRequest,
};
use serde_json::{Value, json};

use crate::http::{
    GITHUB_API_VERSION, LIST_PAGE_SIZE, MAX_LIST_PAGES, MAX_POLL_PAGES, POLL_PAGE_SIZE, USER_AGENT,
    http_client, next_page_url,
};
use crate::normalize::{
    CanonicalPrEvent, PollCursor, RepoErrors, RepoPollState, ReviewParams, ReviewTarget,
    build_review_body, format_review_marker, get_header, is_glob_pattern, is_repo_allowed,
    parse_rate_limit_backoff, parse_review_params, parse_review_target, prune_seen_shas,
    verify_hmac_sha256,
};

/// One page of a GitHub JSON array listing and the same-origin `rel="next"` URL, if any.
type JsonPage = (Vec<Value>, Option<String>);

/// Default GitHub REST API base URL.
pub const DEFAULT_GITHUB_API_BASE_URL: &str = "https://api.github.com";

/// Clock function injected for deterministic polling timestamps in tests.
pub type ClockFn = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Compiled-in GitHub Connector supporting push webhooks, conditional `ETag` polling, and
/// host-only PR review Actions.
#[derive(Clone)]
pub struct GithubConnector {
    api_base_url: String,
    http: reqwest::Client,
    clock: ClockFn,
}

impl Debug for GithubConnector {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("GithubConnector")
            .field("api_base_url", &self.api_base_url)
            .finish_non_exhaustive()
    }
}

impl Default for GithubConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl GithubConnector {
    /// Creates a new [`GithubConnector`] targeting `https://api.github.com`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            api_base_url: DEFAULT_GITHUB_API_BASE_URL.to_owned(),
            http: http_client(),
            clock: Arc::new(Utc::now),
        }
    }

    /// Overrides the GitHub REST API base URL (for GitHub Enterprise Server or local mock servers).
    #[must_use]
    pub fn with_api_base_url(mut self, url: impl AsRef<str>) -> Self {
        url.as_ref()
            .trim_end_matches('/')
            .clone_into(&mut self.api_base_url);
        self
    }

    /// Injects a deterministic clock used when initializing fresh poll cursors and backoff timers.
    #[must_use]
    pub fn with_clock(mut self, clock: ClockFn) -> Self {
        self.clock = clock;
        self
    }

    /// Returns the configured GitHub API base URL.
    #[must_use]
    pub fn api_base_url(&self) -> &str {
        &self.api_base_url
    }

    fn normalize_webhook_pr(
        &self,
        req: &WebhookRequest,
        trigger: &TriggerManifest,
        payload: Value,
        event_type: &str,
        repo: String,
    ) -> Result<TriggerEvent, ConnectorError> {
        let pr = payload.get("pull_request").ok_or_else(|| {
            ConnectorError::invalid_input("GitHub pull_request webhook missing 'pull_request'")
        })?;
        let pr_number = pr
            .get("number")
            .and_then(Value::as_u64)
            .or_else(|| payload.get("number").and_then(Value::as_u64))
            .ok_or_else(|| {
                ConnectorError::invalid_input("GitHub pull_request webhook missing 'number'")
            })?;
        let head_sha = pr
            .get("head")
            .and_then(|h| h.get("sha"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ConnectorError::invalid_input("GitHub pull_request webhook missing 'head.sha'")
            })?
            .to_owned();
        let clone_url = payload
            .get("repository")
            .and_then(|r| r.get("clone_url"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map_or_else(
                || format!("https://github.com/{repo}.git"),
                ToOwned::to_owned,
            );
        let occurred_at = parse_rfc3339_field(pr, "updated_at")
            .or_else(|| parse_rfc3339_field(pr, "created_at"))
            .unwrap_or_else(|| (self.clock)());
        let provider_delivery_id = get_header(&req.headers, "x-github-delivery")
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned);

        Ok(CanonicalPrEvent {
            trigger: trigger.name.clone(),
            connector: "github".to_owned(),
            event_type: event_type.to_owned(),
            occurred_at,
            provider_delivery_id,
            repo,
            clone_url,
            pr_number,
            title: str_field(pr, "title"),
            head_sha,
            base_sha: nested_str_field(pr, "base", "sha"),
            head_ref: nested_str_field(pr, "head", "ref"),
            base_ref: nested_str_field(pr, "base", "ref"),
            is_draft: pr.get("draft").and_then(Value::as_bool).unwrap_or(false),
            labels: extract_github_labels(pr),
            raw: payload,
        }
        .into_trigger_event())
    }

    async fn poll_single_repo(
        &self,
        trigger: &TriggerManifest,
        repo: &str,
        existing: Option<RepoPollState>,
        token: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(Option<RepoPollState>, Vec<TriggerEvent>), ConnectorError> {
        if let Some(state) = &existing
            && let Some(until) = state.backoff_until
            && now < until
        {
            return Ok((existing, Vec::new()));
        }

        let url = format!(
            "{}/repos/{repo}/pulls?state=open&sort=updated&direction=desc&per_page={POLL_PAGE_SIZE}",
            self.api_base_url
        );
        let mut req = self
            .http
            .get(&url)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", USER_AGENT)
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION);
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        if let Some(etag) = existing.as_ref().and_then(|s| s.etag.as_deref()) {
            req = req.header("If-None-Match", etag);
        }

        let resp = req.send().await.map_err(|err| {
            ConnectorError::backend(format!("GitHub poll request '{url}' failed: {err}"))
        })?;
        let status = resp.status();

        if status == StatusCode::NOT_MODIFIED {
            let updated = existing.map(|mut state| {
                if let Some(etag) = header_str(resp.headers(), "etag") {
                    state.etag = Some(etag);
                }
                state.backoff_until = None;
                state
            });
            return Ok((updated, Vec::new()));
        }

        if is_github_rate_limited(status, resp.headers()) {
            let retry_after = header_str(resp.headers(), "retry-after");
            let reset = header_str(resp.headers(), "x-ratelimit-reset");
            let backoff_until =
                parse_rate_limit_backoff(retry_after.as_deref(), reset.as_deref(), now);
            let mut state = existing.unwrap_or(RepoPollState {
                etag: None,
                watermark: now,
                seen_shas: BTreeMap::new(),
                backoff_until: None,
            });
            state.backoff_until = Some(backoff_until);
            return Ok((Some(state), Vec::new()));
        }

        if status == StatusCode::UNAUTHORIZED {
            return Err(ConnectorError::unauthorized(format!(
                "GitHub poll authentication failed (HTTP 401) for '{repo}'"
            )));
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ConnectorError::backend(format!(
                "GitHub poll '{url}' returned HTTP {status}: {body}"
            )));
        }

        let new_etag = header_str(resp.headers(), "etag");
        let next = next_page_url(resp.headers(), &self.api_base_url);
        let mut prs: Vec<Value> = resp.json().await.map_err(|err| {
            ConnectorError::backend(format!(
                "failed decoding GitHub pulls JSON for '{repo}': {err}"
            ))
        })?;
        let listing_complete = self
            .fetch_remaining_pages(&mut prs, next, token, "pulls")
            .await?;

        let Some(state) = existing else {
            // Fresh cursor initializes at "now" with ZERO historical backfill.
            let seen_shas = collect_github_shas(&prs);
            return Ok((
                Some(RepoPollState {
                    etag: new_etag,
                    watermark: now,
                    seen_shas,
                    backoff_until: None,
                }),
                Vec::new(),
            ));
        };

        let listed = prs
            .iter()
            .filter_map(|pr| pr.get("number").and_then(Value::as_u64))
            .collect();
        let (mut next_state, events) = diff_github_polled_prs(trigger, repo, state, new_etag, prs);
        prune_seen_shas(&mut next_state.seen_shas, &listed, listing_complete);
        Ok((Some(next_state), events))
    }

    /// Appends the pages after the first to `items`, following `next` links.
    ///
    /// Returns `false` when [`MAX_POLL_PAGES`] cut the listing short.
    async fn fetch_remaining_pages(
        &self,
        items: &mut Vec<Value>,
        mut next: Option<String>,
        token: Option<&str>,
        what: &str,
    ) -> Result<bool, ConnectorError> {
        let mut pages = 1;
        while let Some(page_url) = next {
            if pages == MAX_POLL_PAGES {
                return Ok(false);
            }
            let (page, page_next) = self.get_json_page(&page_url, token, what).await?;
            items.extend(page);
            next = page_next;
            pages += 1;
        }
        Ok(true)
    }

    /// Fetches one page of a JSON array listing at `url`, which must be on the API origin.
    async fn get_json_page(
        &self,
        url: &str,
        token: Option<&str>,
        what: &str,
    ) -> Result<JsonPage, ConnectorError> {
        let mut req = self
            .http
            .get(url)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", USER_AGENT)
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION);
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.map_err(|err| {
            ConnectorError::backend(format!("GitHub list {what} request '{url}' failed: {err}"))
        })?;
        let status = resp.status();
        if status == StatusCode::UNAUTHORIZED {
            return Err(ConnectorError::unauthorized(format!(
                "GitHub list {what} authentication failed (HTTP 401)"
            )));
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ConnectorError::backend(format!(
                "GitHub list {what} '{url}' returned HTTP {status}: {body}"
            )));
        }
        let next = next_page_url(resp.headers(), &self.api_base_url);
        let items: Vec<Value> = resp.json().await.map_err(|err| {
            ConnectorError::backend(format!("failed decoding GitHub {what} JSON: {err}"))
        })?;
        Ok((items, next))
    }

    async fn post_github_review(
        &self,
        reviews_url: &str,
        token: Option<&str>,
        target: &ReviewTarget,
        params: &ReviewParams,
        marker: &str,
    ) -> Result<ActionOutcome, ConnectorError> {
        let github_event = match params.verdict.as_str() {
            "approve" => "APPROVE",
            "request_changes" => "REQUEST_CHANGES",
            _ => "COMMENT",
        };
        let body_with_marker = build_review_body(&params.summary, &params.warnings, &[], marker);
        let mut payload = json!({
            "body": body_with_marker,
            "event": github_event,
        });
        if let Some(sha) = &target.commit_sha {
            payload["commit_id"] = json!(sha);
        }
        if !params.comments.is_empty() {
            let inline: Vec<Value> = params
                .comments
                .iter()
                .map(|c| {
                    json!({
                        "path": c.path,
                        "line": c.line,
                        "side": c.side,
                        "body": c.body,
                    })
                })
                .collect();
            payload["comments"] = Value::Array(inline);
        }

        let (status, resp_body) = self
            .post_review_request(reviews_url, token, &payload)
            .await?;

        if status.is_success() {
            let provider_resp: Value =
                serde_json::from_str(&resp_body).unwrap_or_else(|_| json!({ "raw": resp_body }));
            return Ok(ActionOutcome {
                result: json!({
                    "connector": "github",
                    "repo": target.repo,
                    "pr_number": target.pr_number,
                    "skipped_duplicate": false,
                    "degraded_comments": 0,
                    "marker": marker,
                    "provider_response": provider_resp,
                }),
                warnings: Vec::new(),
            });
        }

        if status == StatusCode::UNPROCESSABLE_ENTITY && !params.comments.is_empty() {
            return self
                .post_github_review_422_fallback(
                    reviews_url,
                    token,
                    target,
                    params,
                    github_event,
                    marker,
                )
                .await;
        }

        if status == StatusCode::UNAUTHORIZED {
            return Err(ConnectorError::unauthorized(format!(
                "GitHub create_review authentication failed (HTTP 401): {resp_body}"
            )));
        }

        Err(ConnectorError::backend(format!(
            "GitHub create_review POST '{reviews_url}' failed with HTTP {status}: {resp_body}"
        )))
    }

    async fn post_github_review_422_fallback(
        &self,
        reviews_url: &str,
        token: Option<&str>,
        target: &ReviewTarget,
        params: &ReviewParams,
        github_event: &str,
        marker: &str,
    ) -> Result<ActionOutcome, ConnectorError> {
        let folded_body =
            build_review_body(&params.summary, &params.warnings, &params.comments, marker);
        let mut fallback_payload = json!({
            "body": folded_body,
            "event": github_event,
        });
        if let Some(sha) = &target.commit_sha {
            fallback_payload["commit_id"] = json!(sha);
        }

        let (fb_status, fb_body) = self
            .post_review_request(reviews_url, token, &fallback_payload)
            .await?;
        if !fb_status.is_success() {
            return Err(ConnectorError::backend(format!(
                "GitHub review 422 fallback POST '{reviews_url}' failed with HTTP {fb_status}: {fb_body}"
            )));
        }

        let warning = format!(
            "GitHub returned HTTP 422 for inline comments; folded {} comment(s) into review body",
            params.comments.len()
        );
        let provider_resp: Value =
            serde_json::from_str(&fb_body).unwrap_or_else(|_| json!({ "raw": fb_body }));
        let warnings = vec![warning];
        Ok(ActionOutcome {
            result: json!({
                "connector": "github",
                "repo": target.repo,
                "pr_number": target.pr_number,
                "skipped_duplicate": false,
                "degraded_comments": params.comments.len(),
                "marker": marker,
                "warnings": warnings,
                "provider_response": provider_resp,
            }),
            warnings,
        })
    }

    async fn find_existing_review_by_marker(
        &self,
        reviews_url: &str,
        token: Option<&str>,
        marker: &str,
    ) -> Result<Option<Value>, ConnectorError> {
        let mut next = Some(format!("{reviews_url}?per_page={LIST_PAGE_SIZE}"));
        let mut pages = 0;
        while let Some(page_url) = next {
            if pages == MAX_LIST_PAGES {
                tracing::warn!(
                    url = %reviews_url,
                    pages,
                    "stopped scanning GitHub reviews for the idempotency marker at the page limit"
                );
                break;
            }
            let (reviews, page_next) = self.get_json_page(&page_url, token, "reviews").await?;
            if let Some(review) = reviews.into_iter().find(|review| {
                review
                    .get("body")
                    .and_then(Value::as_str)
                    .is_some_and(|b| b.contains(marker))
            }) {
                return Ok(Some(review.get("id").cloned().unwrap_or(Value::Null)));
            }
            next = page_next;
            pages += 1;
        }
        Ok(None)
    }

    async fn post_review_request(
        &self,
        reviews_url: &str,
        token: Option<&str>,
        payload: &Value,
    ) -> Result<(StatusCode, String), ConnectorError> {
        let mut req = self
            .http
            .post(reviews_url)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", USER_AGENT)
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(payload);
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.map_err(|err| {
            ConnectorError::backend(format!(
                "GitHub create_review request '{reviews_url}' failed: {err}"
            ))
        })?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        Ok((status, body))
    }
}

#[async_trait]
impl Connector for GithubConnector {
    fn name(&self) -> &'static str {
        "github"
    }

    async fn verify_and_parse_webhook(
        &self,
        req: &WebhookRequest,
        trigger: &TriggerManifest,
        creds: &ResolvedCredential,
    ) -> Result<Vec<TriggerEvent>, ConnectorError> {
        let secret = creds.secret.as_ref().ok_or_else(|| {
            ConnectorError::unauthorized(format!(
                "missing HMAC secret credential for GitHub trigger '{}'",
                trigger.name
            ))
        })?;

        let sig_header = get_header(&req.headers, "x-hub-signature-256").ok_or_else(|| {
            ConnectorError::unauthorized("missing 'X-Hub-Signature-256' header on GitHub webhook")
        })?;
        verify_hmac_sha256(secret.expose_bytes(), sig_header, &req.body)?;

        let payload: Value = serde_json::from_slice(&req.body).map_err(|err| {
            ConnectorError::invalid_input(format!("malformed GitHub webhook JSON payload: {err}"))
        })?;
        if !payload.is_object() {
            return Err(ConnectorError::invalid_input(
                "GitHub webhook payload must be a JSON object",
            ));
        }

        let gh_event = get_header(&req.headers, "x-github-event").unwrap_or("pull_request");
        if gh_event == "ping" || gh_event != "pull_request" {
            return Ok(Vec::new());
        }

        let action = payload
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ConnectorError::invalid_input("GitHub pull_request webhook missing 'action'")
            })?;
        let Some(event_type) = map_github_pr_action(action) else {
            return Ok(Vec::new());
        };

        let repo = payload
            .get("repository")
            .and_then(|r| r.get("full_name"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ConnectorError::invalid_input(
                    "GitHub pull_request webhook missing 'repository.full_name'",
                )
            })?
            .to_owned();

        if !is_repo_allowed(&trigger.repos, &repo)? {
            return Err(ConnectorError::forbidden(format!(
                "repository '{repo}' is not permitted by trigger '{}' repos allowlist",
                trigger.name
            )));
        }

        Ok(vec![self.normalize_webhook_pr(
            req, trigger, payload, event_type, repo,
        )?])
    }

    async fn poll(
        &self,
        trigger: &TriggerManifest,
        cursor: Option<&str>,
        creds: &ResolvedCredential,
    ) -> Result<PollBatch, ConnectorError> {
        let now = (self.clock)();
        let mut poll_cursor = PollCursor::parse(cursor)?;
        let mut emitted = Vec::new();
        let token = extract_token(creds);
        let mut outcome = RepoErrors::default();

        for repo in trigger.repos.iter().filter(|r| !is_glob_pattern(r)) {
            let existing = poll_cursor.repos.get(repo).cloned();
            let polled = self
                .poll_single_repo(trigger, repo, existing, token, now)
                .await;
            let Some((next_state, events)) = outcome.absorb("github", repo, polled)? else {
                continue;
            };
            if let Some(state) = next_state {
                poll_cursor.repos.insert(repo.clone(), state);
            }
            emitted.extend(events);
        }
        outcome.finish()?;

        Ok(PollBatch {
            events: emitted,
            next_cursor: Some(poll_cursor.to_json_string()?),
        })
    }

    async fn execute_action(
        &self,
        req: &ActionRequest,
        creds: &ResolvedCredential,
    ) -> Result<ActionOutcome, ConnectorError> {
        if req.capability != "vcs.pr.create_review" {
            return Err(ConnectorError::unsupported(format!(
                "GitHub connector does not support capability '{}'",
                req.capability
            )));
        }

        let target = parse_review_target(&req.target)?;
        let params = parse_review_params(&req.params)?;
        let token = extract_token(creds);
        let marker = format_review_marker(&req.flow_run_id, &req.step_id);
        let reviews_url = format!(
            "{}/repos/{}/pulls/{}/reviews",
            self.api_base_url, target.repo, target.pr_number
        );

        if let Some(existing_id) = self
            .find_existing_review_by_marker(&reviews_url, token, &marker)
            .await?
        {
            return Ok(ActionOutcome {
                result: json!({
                    "connector": "github",
                    "repo": target.repo,
                    "pr_number": target.pr_number,
                    "skipped_duplicate": true,
                    "existing_review_id": existing_id,
                    "degraded_comments": 0,
                    "marker": marker,
                }),
                warnings: Vec::new(),
            });
        }

        self.post_github_review(&reviews_url, token, &target, &params, &marker)
            .await
    }
}

fn collect_github_shas(prs: &[Value]) -> BTreeMap<u64, String> {
    let mut seen_shas = BTreeMap::new();
    for pr in prs {
        if let (Some(num), Some(sha)) = (
            pr.get("number").and_then(Value::as_u64),
            pr.get("head")
                .and_then(|h| h.get("sha"))
                .and_then(Value::as_str),
        ) {
            seen_shas.insert(num, sha.to_owned());
        }
    }
    seen_shas
}

fn diff_github_polled_prs(
    trigger: &TriggerManifest,
    repo: &str,
    mut state: RepoPollState,
    new_etag: Option<String>,
    prs: Vec<Value>,
) -> (RepoPollState, Vec<TriggerEvent>) {
    let mut emitted = Vec::new();
    let mut max_watermark = state.watermark;

    for pr in prs {
        let Some(pr_number) = pr.get("number").and_then(Value::as_u64) else {
            continue;
        };
        let Some(head_sha) = pr
            .get("head")
            .and_then(|h| h.get("sha"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
        else {
            continue;
        };
        let created_at = parse_rfc3339_field(&pr, "created_at").unwrap_or(state.watermark);
        let updated_at = parse_rfc3339_field(&pr, "updated_at").unwrap_or(created_at);

        let prev_sha = state.seen_shas.get(&pr_number);
        if prev_sha.map(String::as_str) == Some(head_sha.as_str()) {
            continue;
        }
        let is_changed =
            updated_at > state.watermark || created_at > state.watermark || prev_sha.is_some();
        if !is_changed {
            state.seen_shas.insert(pr_number, head_sha);
            continue;
        }

        let event_type =
            if prev_sha.is_none() && created_at > state.watermark && updated_at == created_at {
                "vcs.pr.opened"
            } else {
                "vcs.pr.synchronized"
            };
        state.seen_shas.insert(pr_number, head_sha.clone());
        if updated_at > max_watermark {
            max_watermark = updated_at;
        }
        if !trigger.events.is_empty() && !trigger.events.iter().any(|e| e == event_type) {
            continue;
        }

        let clone_url = pr
            .get("base")
            .and_then(|b| b.get("repo"))
            .and_then(|r| r.get("clone_url"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map_or_else(
                || format!("https://github.com/{repo}.git"),
                ToOwned::to_owned,
            );

        emitted.push(
            CanonicalPrEvent {
                trigger: trigger.name.clone(),
                connector: "github".to_owned(),
                event_type: event_type.to_owned(),
                occurred_at: updated_at,
                provider_delivery_id: None,
                repo: repo.to_owned(),
                clone_url,
                pr_number,
                title: str_field(&pr, "title"),
                head_sha,
                base_sha: nested_str_field(&pr, "base", "sha"),
                head_ref: nested_str_field(&pr, "head", "ref"),
                base_ref: nested_str_field(&pr, "base", "ref"),
                is_draft: pr.get("draft").and_then(Value::as_bool).unwrap_or(false),
                labels: extract_github_labels(&pr),
                raw: pr,
            }
            .into_trigger_event(),
        );
    }

    state.watermark = max_watermark;
    if new_etag.is_some() {
        state.etag = new_etag;
    }
    state.backoff_until = None;
    (state, emitted)
}

fn extract_token(creds: &ResolvedCredential) -> Option<&str> {
    creds
        .secret
        .as_ref()
        .and_then(|s| std::str::from_utf8(s.expose_bytes()).ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn str_field(obj: &Value, key: &str) -> String {
    obj.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn nested_str_field(obj: &Value, parent: &str, key: &str) -> String {
    obj.get(parent)
        .and_then(|p| p.get(key))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn map_github_pr_action(action: &str) -> Option<&'static str> {
    match action {
        "opened" => Some("vcs.pr.opened"),
        "synchronize" => Some("vcs.pr.synchronized"),
        "reopened" => Some("vcs.pr.reopened"),
        _ => None,
    }
}

fn extract_github_labels(pr: &Value) -> Vec<String> {
    pr.get("labels")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    item.get("name")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                })
                .collect()
        })
        .unwrap_or_default()
}

fn header_str(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
}

fn is_github_rate_limited(status: StatusCode, headers: &reqwest::header::HeaderMap) -> bool {
    if status == StatusCode::TOO_MANY_REQUESTS {
        return true;
    }
    if status == StatusCode::FORBIDDEN {
        let remaining_zero = header_str(headers, "x-ratelimit-remaining").as_deref() == Some("0");
        let has_retry_after = headers.contains_key("retry-after");
        return remaining_zero || has_retry_after;
    }
    false
}

fn parse_rfc3339_field(obj: &Value, field: &str) -> Option<DateTime<Utc>> {
    obj.get(field)
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
}
