//! Compiled-in GitLab Connector supporting push webhooks (`X-Gitlab-Token`),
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

use crate::github::ClockFn;
use crate::http::{
    LIST_PAGE_SIZE, MAX_LIST_PAGES, MAX_POLL_PAGES, POLL_PAGE_SIZE, USER_AGENT, http_client,
    next_page_url,
};
use crate::normalize::{
    CanonicalPrEvent, PollCursor, RepoErrors, RepoPollState, ReviewComment, ReviewParams,
    ReviewTarget, build_review_body, format_review_marker, get_header, is_glob_pattern,
    is_repo_allowed, parse_rate_limit_backoff, parse_review_params, parse_review_target,
    prune_seen_shas, verify_static_token,
};

/// One page of a GitLab JSON array listing and the same-origin `rel="next"` URL, if any.
type JsonPage = (Vec<Value>, Option<String>);

/// Default GitLab REST API v4 base URL.
pub const DEFAULT_GITLAB_API_BASE_URL: &str = "https://gitlab.com/api/v4";

/// Compiled-in GitLab Connector supporting push webhooks, conditional `ETag` polling, and
/// host-only MR review Actions.
#[derive(Clone)]
pub struct GitlabConnector {
    api_base_url: String,
    http: reqwest::Client,
    clock: ClockFn,
}

impl Debug for GitlabConnector {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitlabConnector")
            .field("api_base_url", &self.api_base_url)
            .finish_non_exhaustive()
    }
}

impl Default for GitlabConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl GitlabConnector {
    /// Creates a new [`GitlabConnector`] targeting `https://gitlab.com/api/v4`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            api_base_url: DEFAULT_GITLAB_API_BASE_URL.to_owned(),
            http: http_client(),
            clock: Arc::new(Utc::now),
        }
    }

    /// Overrides the GitLab API v4 base URL (for self-hosted GitLab or local mock servers).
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

    /// Returns the configured GitLab API v4 base URL.
    #[must_use]
    pub fn api_base_url(&self) -> &str {
        &self.api_base_url
    }

    fn normalize_webhook_mr(
        &self,
        req: &WebhookRequest,
        trigger: &TriggerManifest,
        payload: Value,
        attrs: &Value,
        event_type: &str,
        repo: String,
    ) -> Result<TriggerEvent, ConnectorError> {
        let pr_number = attrs.get("iid").and_then(Value::as_u64).ok_or_else(|| {
            ConnectorError::invalid_input(
                "GitLab merge_request webhook missing 'object_attributes.iid'",
            )
        })?;
        let head_sha = attrs
            .get("last_commit")
            .and_then(|c| c.get("id"))
            .and_then(Value::as_str)
            .or_else(|| attrs.get("sha").and_then(Value::as_str))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ConnectorError::invalid_input(
                    "GitLab merge_request webhook missing 'object_attributes.last_commit.id'",
                )
            })?
            .to_owned();
        let clone_url = payload
            .get("project")
            .and_then(|p| p.get("git_http_url").or_else(|| p.get("http_url")))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map_or_else(
                || format!("https://gitlab.com/{repo}.git"),
                ToOwned::to_owned,
            );
        let occurred_at = attrs
            .get("updated_at")
            .or_else(|| attrs.get("created_at"))
            .and_then(Value::as_str)
            .and_then(parse_gitlab_timestamp)
            .unwrap_or_else(|| (self.clock)());
        let provider_delivery_id = get_header(&req.headers, "x-gitlab-event-uuid")
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned);

        Ok(CanonicalPrEvent {
            trigger: trigger.name.clone(),
            connector: "gitlab".to_owned(),
            event_type: event_type.to_owned(),
            occurred_at,
            provider_delivery_id,
            repo,
            clone_url,
            pr_number,
            title: str_field(attrs, "title"),
            head_sha,
            base_sha: attrs
                .get("diff_refs")
                .and_then(|d| d.get("base_sha"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            head_ref: str_field(attrs, "source_branch"),
            base_ref: str_field(attrs, "target_branch"),
            is_draft: is_gitlab_draft(attrs),
            labels: extract_gitlab_webhook_labels(&payload),
            raw: payload,
        }
        .into_trigger_event())
    }

    async fn poll_single_repo(
        &self,
        trigger: &TriggerManifest,
        repo: &str,
        existing: Option<RepoPollState>,
        creds: &ResolvedCredential,
        now: DateTime<Utc>,
    ) -> Result<(Option<RepoPollState>, Vec<TriggerEvent>), ConnectorError> {
        if let Some(state) = &existing
            && let Some(until) = state.backoff_until
            && now < until
        {
            return Ok((existing, Vec::new()));
        }

        let token = extract_token(creds);
        let encoded_repo = encode_gitlab_project(repo);
        let url = format!(
            "{}/projects/{encoded_repo}/merge_requests?state=opened&order_by=updated_at&sort=desc&per_page={POLL_PAGE_SIZE}",
            self.api_base_url
        );
        let mut req = self.http.get(&url).header("User-Agent", USER_AGENT);
        if let Some(tok) = token {
            req = req.header("PRIVATE-TOKEN", tok);
        }
        if let Some(etag) = existing.as_ref().and_then(|s| s.etag.as_deref()) {
            req = req.header("If-None-Match", etag);
        }

        let resp = req.send().await.map_err(|err| {
            ConnectorError::backend(format!("GitLab poll request '{url}' failed: {err}"))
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

        if status == StatusCode::TOO_MANY_REQUESTS {
            let retry_after = header_str(resp.headers(), "retry-after");
            let reset = header_str(resp.headers(), "ratelimit-reset")
                .or_else(|| header_str(resp.headers(), "x-ratelimit-reset"));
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
                "GitLab poll authentication failed (HTTP 401) for '{repo}'"
            )));
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ConnectorError::backend(format!(
                "GitLab poll '{url}' returned HTTP {status}: {body}"
            )));
        }

        let new_etag = header_str(resp.headers(), "etag");
        let next = next_page_url(resp.headers(), &self.api_base_url);
        let mut mrs: Vec<Value> = resp.json().await.map_err(|err| {
            ConnectorError::backend(format!(
                "failed decoding GitLab merge_requests JSON for '{repo}': {err}"
            ))
        })?;
        let listing_complete = self
            .fetch_remaining_pages(&mut mrs, next, token, "merge_requests")
            .await?;

        let Some(state) = existing else {
            // Fresh cursor initializes at "now" with ZERO historical backfill.
            return Ok((
                Some(RepoPollState {
                    etag: new_etag,
                    watermark: now,
                    seen_shas: collect_gitlab_shas(&mrs),
                    backoff_until: None,
                }),
                Vec::new(),
            ));
        };

        let host = creds
            .extra
            .get("host")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("gitlab.com");
        let listed = mrs
            .iter()
            .filter_map(|mr| mr.get("iid").and_then(Value::as_u64))
            .collect();
        let (mut next_state, events) =
            diff_gitlab_polled_mrs(trigger, repo, host, state, new_etag, mrs);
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
        let mut req = self.http.get(url).header("User-Agent", USER_AGENT);
        if let Some(tok) = token {
            req = req.header("PRIVATE-TOKEN", tok);
        }
        let resp = req.send().await.map_err(|err| {
            ConnectorError::backend(format!("GitLab list {what} '{url}' failed: {err}"))
        })?;
        let status = resp.status();
        if status == StatusCode::UNAUTHORIZED {
            return Err(ConnectorError::unauthorized(format!(
                "GitLab list {what} authentication failed (HTTP 401)"
            )));
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ConnectorError::backend(format!(
                "GitLab list {what} '{url}' returned HTTP {status}: {body}"
            )));
        }
        let next = next_page_url(resp.headers(), &self.api_base_url);
        let items: Vec<Value> = resp.json().await.map_err(|err| {
            ConnectorError::backend(format!("failed decoding GitLab {what} JSON: {err}"))
        })?;
        Ok((items, next))
    }

    async fn post_inline_discussions(
        &self,
        mr_base: &str,
        token: Option<&str>,
        target: &ReviewTarget,
        comments: &[ReviewComment],
    ) -> Result<Vec<ReviewComment>, ConnectorError> {
        let mut folded = Vec::new();
        let discussions_url = format!("{mr_base}/discussions");

        for comment in comments {
            let mut position = json!({
                "position_type": "text",
                "new_path": comment.path,
                "old_path": comment.path,
            });
            if comment.side.eq_ignore_ascii_case("LEFT") {
                position["old_line"] = json!(comment.line);
            } else {
                position["new_line"] = json!(comment.line);
            }
            if let Some(sha) = &target.commit_sha {
                position["head_sha"] = json!(sha);
            }

            let mut dreq = self
                .http
                .post(&discussions_url)
                .header("User-Agent", USER_AGENT)
                .json(&json!({
                    "body": comment.body,
                    "position": position,
                }));
            if let Some(tok) = token {
                dreq = dreq.header("PRIVATE-TOKEN", tok);
            }

            let resp = dreq.send().await.map_err(|err| {
                ConnectorError::backend(format!(
                    "GitLab discussion POST '{discussions_url}' failed: {err}"
                ))
            })?;
            let status = resp.status();
            if status == StatusCode::UNPROCESSABLE_ENTITY || status == StatusCode::BAD_REQUEST {
                folded.push(comment.clone());
            } else if status == StatusCode::UNAUTHORIZED {
                return Err(ConnectorError::unauthorized(
                    "GitLab create discussion authentication failed (HTTP 401)",
                ));
            } else if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(ConnectorError::backend(format!(
                    "GitLab discussion POST '{discussions_url}' failed with HTTP {status}: {body}"
                )));
            }
        }
        Ok(folded)
    }

    async fn post_note_and_maybe_approve(
        &self,
        mr_base: &str,
        token: Option<&str>,
        target: &ReviewTarget,
        params: &ReviewParams,
        folded: &[ReviewComment],
        marker: &str,
    ) -> Result<ActionOutcome, ConnectorError> {
        let notes_url = format!("{mr_base}/notes");
        let mut warnings = Vec::new();
        if !folded.is_empty() {
            warnings.push(format!(
                "GitLab returned HTTP 422 for inline comments; folded {} comment(s) into review body",
                folded.len()
            ));
        }

        let note_body = build_review_body(&params.summary, &params.warnings, folded, marker);
        let mut note_req = self
            .http
            .post(&notes_url)
            .header("User-Agent", USER_AGENT)
            .json(&json!({ "body": note_body }));
        if let Some(tok) = token {
            note_req = note_req.header("PRIVATE-TOKEN", tok);
        }
        let note_resp = note_req.send().await.map_err(|err| {
            ConnectorError::backend(format!("GitLab note POST '{notes_url}' failed: {err}"))
        })?;
        let note_status = note_resp.status();
        let note_text = note_resp.text().await.unwrap_or_default();
        if note_status == StatusCode::UNAUTHORIZED {
            return Err(ConnectorError::unauthorized(format!(
                "GitLab note POST authentication failed (HTTP 401): {note_text}"
            )));
        }
        if !note_status.is_success() {
            return Err(ConnectorError::backend(format!(
                "GitLab note POST '{notes_url}' failed with HTTP {note_status}: {note_text}"
            )));
        }

        let mut approved = false;
        if params.verdict == "approve" {
            self.approve_merge_request(mr_base, token, target.commit_sha.as_deref())
                .await?;
            approved = true;
        }

        let provider_resp: Value =
            serde_json::from_str(&note_text).unwrap_or_else(|_| json!({ "raw": note_text }));
        Ok(ActionOutcome {
            result: json!({
                "connector": "gitlab",
                "repo": target.repo,
                "pr_number": target.pr_number,
                "skipped_duplicate": false,
                "degraded_comments": folded.len(),
                "approved": approved,
                "marker": marker,
                "warnings": warnings,
                "provider_response": provider_resp,
            }),
            warnings,
        })
    }

    async fn approve_merge_request(
        &self,
        mr_base: &str,
        token: Option<&str>,
        commit_sha: Option<&str>,
    ) -> Result<(), ConnectorError> {
        let approve_url = format!("{mr_base}/approve");
        let mut app_req = self
            .http
            .post(&approve_url)
            .header("User-Agent", USER_AGENT);
        if let Some(tok) = token {
            app_req = app_req.header("PRIVATE-TOKEN", tok);
        }
        if let Some(sha) = commit_sha {
            app_req = app_req.json(&json!({ "sha": sha }));
        }
        let app_resp = app_req.send().await.map_err(|err| {
            ConnectorError::backend(format!(
                "GitLab MR approve POST '{approve_url}' failed: {err}"
            ))
        })?;
        let app_status = app_resp.status();
        if !app_status.is_success() {
            let body = app_resp.text().await.unwrap_or_default();
            return Err(ConnectorError::backend(format!(
                "GitLab MR approve POST '{approve_url}' failed with HTTP {app_status}: {body}"
            )));
        }
        Ok(())
    }

    async fn find_existing_note_by_marker(
        &self,
        notes_url: &str,
        token: Option<&str>,
        marker: &str,
    ) -> Result<Option<Value>, ConnectorError> {
        let mut next = Some(format!("{notes_url}?per_page={LIST_PAGE_SIZE}"));
        let mut pages = 0;
        while let Some(page_url) = next {
            if pages == MAX_LIST_PAGES {
                tracing::warn!(
                    url = %notes_url,
                    pages,
                    "stopped scanning GitLab notes for the idempotency marker at the page limit"
                );
                break;
            }
            let (notes, page_next) = self.get_json_page(&page_url, token, "notes").await?;
            if let Some(note) = notes.into_iter().find(|note| {
                note.get("body")
                    .and_then(Value::as_str)
                    .is_some_and(|b| b.contains(marker))
            }) {
                return Ok(Some(note.get("id").cloned().unwrap_or(Value::Null)));
            }
            next = page_next;
            pages += 1;
        }
        Ok(None)
    }
}

#[async_trait]
impl Connector for GitlabConnector {
    fn name(&self) -> &'static str {
        "gitlab"
    }

    async fn verify_and_parse_webhook(
        &self,
        req: &WebhookRequest,
        trigger: &TriggerManifest,
        creds: &ResolvedCredential,
    ) -> Result<Vec<TriggerEvent>, ConnectorError> {
        let secret = creds.secret.as_ref().ok_or_else(|| {
            ConnectorError::unauthorized(format!(
                "missing webhook token credential for GitLab trigger '{}'",
                trigger.name
            ))
        })?;

        let token = get_header(&req.headers, "x-gitlab-token").ok_or_else(|| {
            ConnectorError::unauthorized("missing 'X-Gitlab-Token' header on GitLab webhook")
        })?;
        verify_static_token(secret.expose_bytes(), token)?;

        let payload: Value = serde_json::from_slice(&req.body).map_err(|err| {
            ConnectorError::invalid_input(format!("malformed GitLab webhook JSON payload: {err}"))
        })?;
        if !payload.is_object() {
            return Err(ConnectorError::invalid_input(
                "GitLab webhook payload must be a JSON object",
            ));
        }

        let object_kind = payload
            .get("object_kind")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if object_kind != "merge_request" {
            return Ok(Vec::new());
        }

        let attrs = payload
            .get("object_attributes")
            .ok_or_else(|| {
                ConnectorError::invalid_input(
                    "GitLab merge_request webhook missing 'object_attributes'",
                )
            })?
            .clone();
        let action = attrs.get("action").and_then(Value::as_str).unwrap_or("");
        let Some(event_type) = map_gitlab_mr_action(action) else {
            return Ok(Vec::new());
        };

        let repo = payload
            .get("project")
            .and_then(|p| p.get("path_with_namespace"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ConnectorError::invalid_input(
                    "GitLab merge_request webhook missing 'project.path_with_namespace'",
                )
            })?
            .to_owned();

        if !is_repo_allowed(&trigger.repos, &repo)? {
            return Err(ConnectorError::forbidden(format!(
                "repository '{repo}' is not permitted by trigger '{}' repos allowlist",
                trigger.name
            )));
        }

        Ok(vec![self.normalize_webhook_mr(
            req, trigger, payload, &attrs, event_type, repo,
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
        let mut outcome = RepoErrors::default();

        for repo in trigger.repos.iter().filter(|r| !is_glob_pattern(r)) {
            let existing = poll_cursor.repos.get(repo).cloned();
            let polled = self
                .poll_single_repo(trigger, repo, existing, creds, now)
                .await;
            let Some((next_state, events)) = outcome.absorb("gitlab", repo, polled)? else {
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
                "GitLab connector does not support capability '{}'",
                req.capability
            )));
        }

        let target = parse_review_target(&req.target)?;
        let params = parse_review_params(&req.params)?;
        let token = extract_token(creds);

        let encoded_repo = encode_gitlab_project(&target.repo);
        let mr_base = format!(
            "{}/projects/{encoded_repo}/merge_requests/{}",
            self.api_base_url, target.pr_number
        );
        let notes_url = format!("{mr_base}/notes");
        let marker = format_review_marker(&req.flow_run_id, &req.step_id);

        if let Some(existing_id) = self
            .find_existing_note_by_marker(&notes_url, token, &marker)
            .await?
        {
            return Ok(ActionOutcome {
                result: json!({
                    "connector": "gitlab",
                    "repo": target.repo,
                    "pr_number": target.pr_number,
                    "skipped_duplicate": true,
                    "existing_note_id": existing_id,
                    "degraded_comments": 0,
                    "approved": false,
                    "marker": marker,
                }),
                warnings: Vec::new(),
            });
        }

        let folded = self
            .post_inline_discussions(&mr_base, token, &target, &params.comments)
            .await?;

        self.post_note_and_maybe_approve(&mr_base, token, &target, &params, &folded, &marker)
            .await
    }
}

fn collect_gitlab_shas(mrs: &[Value]) -> BTreeMap<u64, String> {
    let mut seen_shas = BTreeMap::new();
    for mr in mrs {
        if let (Some(iid), Some(sha)) = (
            mr.get("iid").and_then(Value::as_u64),
            mr.get("sha").and_then(Value::as_str),
        ) {
            seen_shas.insert(iid, sha.to_owned());
        }
    }
    seen_shas
}

fn diff_gitlab_polled_mrs(
    trigger: &TriggerManifest,
    repo: &str,
    host: &str,
    mut state: RepoPollState,
    new_etag: Option<String>,
    mrs: Vec<Value>,
) -> (RepoPollState, Vec<TriggerEvent>) {
    let mut emitted = Vec::new();
    let mut max_watermark = state.watermark;

    for mr in mrs {
        let Some(pr_number) = mr.get("iid").and_then(Value::as_u64) else {
            continue;
        };
        let Some(head_sha) = mr
            .get("sha")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
        else {
            continue;
        };
        let created_at = mr
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(parse_gitlab_timestamp)
            .unwrap_or(state.watermark);
        let updated_at = mr
            .get("updated_at")
            .and_then(Value::as_str)
            .and_then(parse_gitlab_timestamp)
            .unwrap_or(created_at);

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

        let clone_url = mr
            .get("http_url_to_repo")
            .or_else(|| mr.get("clone_url"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("https://{host}/{repo}.git"), ToOwned::to_owned);

        emitted.push(
            CanonicalPrEvent {
                trigger: trigger.name.clone(),
                connector: "gitlab".to_owned(),
                event_type: event_type.to_owned(),
                occurred_at: updated_at,
                provider_delivery_id: None,
                repo: repo.to_owned(),
                clone_url,
                pr_number,
                title: str_field(&mr, "title"),
                head_sha,
                base_sha: mr
                    .get("diff_refs")
                    .and_then(|d| d.get("base_sha"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                head_ref: str_field(&mr, "source_branch"),
                base_ref: str_field(&mr, "target_branch"),
                is_draft: is_gitlab_draft(&mr),
                labels: extract_gitlab_webhook_labels(&mr),
                raw: mr,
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

fn is_gitlab_draft(obj: &Value) -> bool {
    obj.get("draft")
        .and_then(Value::as_bool)
        .or_else(|| obj.get("work_in_progress").and_then(Value::as_bool))
        .unwrap_or(false)
}

fn map_gitlab_mr_action(action: &str) -> Option<&'static str> {
    match action {
        "open" => Some("vcs.pr.opened"),
        "update" => Some("vcs.pr.synchronized"),
        "reopen" => Some("vcs.pr.reopened"),
        _ => None,
    }
}

fn extract_gitlab_webhook_labels(payload: &Value) -> Vec<String> {
    payload
        .get("labels")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    item.get("title")
                        .or_else(|| item.get("name"))
                        .and_then(Value::as_str)
                        .or_else(|| item.as_str())
                        .map(ToOwned::to_owned)
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_gitlab_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    // GitLab webhook payloads sometimes emit "YYYY-MM-DD HH:MM:SS UTC"
    chrono::NaiveDateTime::parse_from_str(raw.trim_end_matches(" UTC"), "%Y-%m-%d %H:%M:%S")
        .ok()
        .map(|ndt| ndt.and_utc())
}

pub(crate) fn encode_gitlab_project(repo: &str) -> String {
    url::form_urlencoded::byte_serialize(repo.as_bytes()).collect()
}

fn header_str(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
}
