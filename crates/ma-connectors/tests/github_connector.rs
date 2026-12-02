use std::collections::BTreeMap;

use bytes::Bytes;
use hmac::{Hmac, Mac};
use ma_connectors::GithubConnector;
use ma_core::domain::SecretBytes;
use ma_core::manifest::{TriggerManifest, TriggerMode};
use ma_core::traits::{Connector, ResolvedCredential, WebhookRequest};
use serde_json::json;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

fn sign_github(secret: &[u8], body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

fn github_trigger(repos: Vec<&str>) -> TriggerManifest {
    TriggerManifest {
        schema_version: "v1".to_owned(),
        name: "github-pr".to_owned(),
        connector: "github".to_owned(),
        mode: TriggerMode::PushOrPoll,
        webhook_credential: Some("github-webhook".to_owned()),
        poll_credential: Some("github-read".to_owned()),
        poll_interval: None,
        schedule: None,
        repos: repos.into_iter().map(ToOwned::to_owned).collect(),
        events: vec![
            "vcs.pr.opened".to_owned(),
            "vcs.pr.synchronized".to_owned(),
            "vcs.pr.reopened".to_owned(),
        ],
    }
}

fn webhook_creds(secret: &str) -> ResolvedCredential {
    ResolvedCredential {
        profile_name: "github-webhook".to_owned(),
        secret: Some(SecretBytes::new(secret.as_bytes().to_vec())),
        extra: BTreeMap::new(),
    }
}

fn pr_payload(repo: &str, action: &str, pr_number: u64, head_sha: &str) -> Bytes {
    Bytes::from(
        serde_json::to_vec(&json!({
            "action": action,
            "number": pr_number,
            "repository": {
                "full_name": repo,
                "clone_url": format!("https://github.com/{repo}.git")
            },
            "pull_request": {
                "number": pr_number,
                "title": "Add idempotency key validation to payout webhook",
                "draft": false,
                "updated_at": "2026-12-01T18:00:00Z",
                "created_at": "2026-12-01T17:00:00Z",
                "head": {
                    "sha": head_sha,
                    "ref": "feat/payout-idempotency"
                },
                "base": {
                    "sha": "4b227777d4dd1fc61c6f884f48641d02b4d121d3",
                    "ref": "main"
                },
                "labels": [
                    { "name": "payments" },
                    { "name": "security" }
                ]
            }
        }))
        .unwrap(),
    )
}

#[tokio::test]
async fn github_webhook_verifies_hmac_and_normalizes_canonical_pr_envelope() {
    let connector = GithubConnector::new();
    let trigger = github_trigger(vec!["acme/payments", "acme/core-*"]);
    let secret = "super-secret-hmac";
    let head_sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b";
    let body = pr_payload("acme/payments", "synchronize", 42, head_sha);

    let mut headers = BTreeMap::new();
    headers.insert("x-github-event".to_owned(), "pull_request".to_owned());
    headers.insert("x-github-delivery".to_owned(), "gh-deliv-001".to_owned());
    headers.insert(
        "x-hub-signature-256".to_owned(),
        sign_github(secret.as_bytes(), &body),
    );

    let events = connector
        .verify_and_parse_webhook(
            &WebhookRequest { headers, body },
            &trigger,
            &webhook_creds(secret),
        )
        .await
        .unwrap();

    assert_eq!(events.len(), 1);
    let ev = &events[0];
    assert_eq!(ev.trigger, "github-pr");
    assert_eq!(ev.connector, "github");
    assert_eq!(ev.event_type, "vcs.pr.synchronized");
    assert_eq!(
        ev.idempotency_key,
        "github:acme/payments#42:9f86d081884c:vcs.pr.synchronized"
    );
    assert_eq!(ev.concurrency_key, "github:acme/payments#42");
    assert_eq!(ev.provider_delivery_id.as_deref(), Some("gh-deliv-001"));
    assert_eq!(ev.data["repo"], "acme/payments");
    assert_eq!(ev.data["clone_url"], "https://github.com/acme/payments.git");
    assert_eq!(ev.data["pr_number"], 42);
    assert_eq!(
        ev.data["title"],
        "Add idempotency key validation to payout webhook"
    );
    assert_eq!(ev.data["head_sha"], head_sha);
    assert_eq!(
        ev.data["base_sha"],
        "4b227777d4dd1fc61c6f884f48641d02b4d121d3"
    );
    assert_eq!(ev.data["head_ref"], "feat/payout-idempotency");
    assert_eq!(ev.data["base_ref"], "main");
    assert_eq!(ev.data["is_draft"], false);
    assert_eq!(ev.data["labels"], json!(["payments", "security"]));
    assert_eq!(ev.raw["action"], "synchronize");
}

#[tokio::test]
async fn github_webhook_rejects_invalid_signature_and_disallowed_repos() {
    let connector = GithubConnector::new();
    let trigger = github_trigger(vec!["acme/payments", "acme/core-*"]);
    let secret = "super-secret-hmac";
    let body = pr_payload("acme/payments", "opened", 7, "111111111111aaaa");

    // 1. Wrong HMAC signature -> unauthorized
    let mut bad_sig_headers = BTreeMap::new();
    bad_sig_headers.insert("x-github-event".to_owned(), "pull_request".to_owned());
    bad_sig_headers.insert(
        "x-hub-signature-256".to_owned(),
        format!("sha256={}", "0".repeat(64)),
    );
    let err = connector
        .verify_and_parse_webhook(
            &WebhookRequest {
                headers: bad_sig_headers,
                body,
            },
            &trigger,
            &webhook_creds(secret),
        )
        .await
        .unwrap_err();
    assert!(err.is_unauthorized());

    // 2. Glob match succeeds for acme/core-api
    let glob_body = pr_payload("acme/core-api", "reopened", 9, "abcdef1234567890");
    let mut glob_headers = BTreeMap::new();
    glob_headers.insert("x-github-event".to_owned(), "pull_request".to_owned());
    glob_headers.insert(
        "x-hub-signature-256".to_owned(),
        sign_github(secret.as_bytes(), &glob_body),
    );
    let events = connector
        .verify_and_parse_webhook(
            &WebhookRequest {
                headers: glob_headers,
                body: glob_body,
            },
            &trigger,
            &webhook_creds(secret),
        )
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, "vcs.pr.reopened");
    assert_eq!(events[0].data["repo"], "acme/core-api");

    // 3. Repo outside allowlist -> forbidden
    let evil_body = pr_payload("evil/payments", "opened", 10, "abcdef1234567890");
    let mut evil_headers = BTreeMap::new();
    evil_headers.insert("x-github-event".to_owned(), "pull_request".to_owned());
    evil_headers.insert(
        "x-hub-signature-256".to_owned(),
        sign_github(secret.as_bytes(), &evil_body),
    );
    let err = connector
        .verify_and_parse_webhook(
            &WebhookRequest {
                headers: evil_headers,
                body: evil_body,
            },
            &trigger,
            &webhook_creds(secret),
        )
        .await
        .unwrap_err();
    assert!(err.is_forbidden());
}
