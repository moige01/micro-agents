//! Outbound HTTP client and `Link` pagination shared by the compiled-in Connectors.

use std::time::Duration;

use reqwest::header::HeaderMap;
use url::Url;

/// TCP plus TLS connect budget per provider request; a healthy API host answers in well under a
/// second, so this only cuts off unreachable or black-holed endpoints.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// End-to-end budget per provider request, including the response body; one hung repository
/// must not stall the poll loop or an approval-gated Action indefinitely.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// `User-Agent` sent on every provider request; GitHub rejects requests without one.
pub(crate) const USER_AGENT: &str = "micro-agents";

/// GitHub REST API version pinned via `X-GitHub-Api-Version`, so response shapes the
/// connector parses cannot change underneath it.
pub(crate) const GITHUB_API_VERSION: &str = "2022-11-28";

/// Page size requested when polling open pull/merge requests (the provider maximum).
pub(crate) const POLL_PAGE_SIZE: u32 = 100;

/// Pages fetched per repository and poll; with [`POLL_PAGE_SIZE`] this covers 1000 open PRs.
pub(crate) const MAX_POLL_PAGES: usize = 10;

/// Page size requested when listing existing reviews or notes (the provider maximum).
pub(crate) const LIST_PAGE_SIZE: u32 = 100;

/// Pages scanned for an idempotency marker before a review is considered new.
pub(crate) const MAX_LIST_PAGES: usize = 20;

/// Builds the provider HTTP client: bounded timeouts and no redirect following.
///
/// Redirects are not followed so a provider-side `Location` can never carry the
/// `Authorization` or `PRIVATE-TOKEN` header to another host.
pub(crate) fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("reqwest client with the bundled rustls backend and static settings must build")
}

/// Returns the `rel="next"` URL of an RFC 8288 `Link` header when it shares `api_base_url`'s
/// origin, so pagination never sends credentials to another host.
pub(crate) fn next_page_url(headers: &HeaderMap, api_base_url: &str) -> Option<String> {
    let base = Url::parse(api_base_url).ok()?;
    headers
        .get_all(reqwest::header::LINK)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .find_map(|link| {
            let (target, params) = link.trim().split_once(';')?;
            let is_next = params.split(';').any(|param| {
                param
                    .trim()
                    .strip_prefix("rel=")
                    .is_some_and(|rel| rel.trim_matches('"').split(' ').any(|r| r == "next"))
            });
            let url = target.trim().strip_prefix('<')?.strip_suffix('>')?;
            is_next.then(|| Url::parse(url).ok()).flatten()
        })
        .filter(|next| next.origin() == base.origin())
        .map(String::from)
}
