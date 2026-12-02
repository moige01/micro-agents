use std::collections::BTreeMap;

use bytes::Bytes;
use ma_connectors::GitlabConnector;
use ma_core::domain::SecretBytes;
use ma_core::manifest::{TriggerManifest, TriggerMode};
use ma_core::traits::{Connector, ResolvedCredential, WebhookRequest};
use serde_json::json;

fn gitlab_trigger(repos: Vec<&str>) -> TriggerManifest {
    TriggerManifest {
        schema_version: "v1".to_owned(),
        name: "gitlab-mr".to_owned(),
        connector: "gitlab".to_owned(),
        mode: TriggerMode::PushOrPoll,
        webhook_credential: Some("gitlab-webhook".to_owned()),
        poll_credential: Some("gitlab-read".to_owned()),
        poll_interval: None,
        schedule: None,
        repos: repos.into_iter().map(ToOwned::to_owned).collect(),
        events: vec!["vcs.pr.opened".to_owned(), "vcs.pr.synchronized".to_owned()],
    }
}

fn token_creds(token: &str) -> ResolvedCredential {
    ResolvedCredential {
        profile_name: "gitlab-webhook".to_owned(),
        secret: Some(SecretBytes::new(token.as_bytes().to_vec())),
        extra: BTreeMap::new(),
    }
}

fn mr_payload(repo: &str, action: &str, iid: u64, head_sha: &str) -> Bytes {
    Bytes::from(
        serde_json::to_vec(&json!({
            "object_kind": "merge_request",
            "project": {
                "path_with_namespace": repo,
                "git_http_url": format!("https://gitlab.com/{repo}.git")
            },
            "object_attributes": {
                "iid": iid,
                "title": "Add idempotency key validation to payout webhook",
                "action": action,
                "draft": false,
                "source_branch": "feat/payout-idempotency",
                "target_branch": "main",
                "updated_at": "2026-12-01T18:00:00Z",
                "last_commit": {
                    "id": head_sha
                },
                "diff_refs": {
                    "base_sha": "4b227777d4dd1fc61c6f884f48641d02b4d121d3"
                }
            },
            "labels": [
                { "title": "payments" },
                { "title": "security" }
            ]
        }))
        .unwrap(),
    )
}

#[tokio::test]
async fn gitlab_webhook_verifies_token_and_normalizes_identical_canonical_pr_envelope() {
    let connector = GitlabConnector::new();
    let trigger = gitlab_trigger(vec!["acme/payments"]);
    let head_sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b";
    let body = mr_payload("acme/payments", "update", 42, head_sha);

    let mut headers = BTreeMap::new();
    headers.insert("x-gitlab-token".to_owned(), "gl-secret-token".to_owned());
    headers.insert("x-gitlab-event".to_owned(), "Merge Request Hook".to_owned());
    headers.insert("x-gitlab-event-uuid".to_owned(), "gl-uuid-123".to_owned());

    let events = connector
        .verify_and_parse_webhook(
            &WebhookRequest { headers, body },
            &trigger,
            &token_creds("gl-secret-token"),
        )
        .await
        .unwrap();

    assert_eq!(events.len(), 1);
    let ev = &events[0];
    assert_eq!(ev.trigger, "gitlab-mr");
    assert_eq!(ev.connector, "gitlab");
    assert_eq!(ev.event_type, "vcs.pr.synchronized");
    assert_eq!(
        ev.idempotency_key,
        "gitlab:acme/payments#42:9f86d081884c:vcs.pr.synchronized"
    );
    assert_eq!(ev.concurrency_key, "gitlab:acme/payments#42");
    assert_eq!(ev.provider_delivery_id.as_deref(), Some("gl-uuid-123"));
    assert_eq!(ev.data["repo"], "acme/payments");
    assert_eq!(ev.data["clone_url"], "https://gitlab.com/acme/payments.git");
    assert_eq!(ev.data["pr_number"], 42);
    assert_eq!(ev.data["head_sha"], head_sha);
    assert_eq!(
        ev.data["base_sha"],
        "4b227777d4dd1fc61c6f884f48641d02b4d121d3"
    );
    assert_eq!(ev.data["head_ref"], "feat/payout-idempotency");
    assert_eq!(ev.data["base_ref"], "main");
    assert_eq!(ev.data["is_draft"], false);
    assert_eq!(ev.data["labels"], json!(["payments", "security"]));
}

#[tokio::test]
async fn gitlab_webhook_rejects_bad_token_and_disallowed_repo() {
    let connector = GitlabConnector::new();
    let trigger = gitlab_trigger(vec!["acme/payments"]);
    let body = mr_payload("acme/payments", "open", 5, "aaaaaaaaaaaa1111");

    // 1. Bad token -> unauthorized
    let mut bad_headers = BTreeMap::new();
    bad_headers.insert("x-gitlab-token".to_owned(), "wrong-token".to_owned());
    let err = connector
        .verify_and_parse_webhook(
            &WebhookRequest {
                headers: bad_headers,
                body,
            },
            &trigger,
            &token_creds("gl-secret-token"),
        )
        .await
        .unwrap_err();
    assert!(err.is_unauthorized());

    // 2. Disallowed repo -> forbidden
    let evil_body = mr_payload("other-org/payments", "open", 5, "aaaaaaaaaaaa1111");
    let mut ok_headers = BTreeMap::new();
    ok_headers.insert("x-gitlab-token".to_owned(), "gl-secret-token".to_owned());
    let err = connector
        .verify_and_parse_webhook(
            &WebhookRequest {
                headers: ok_headers,
                body: evil_body,
            },
            &trigger,
            &token_creds("gl-secret-token"),
        )
        .await
        .unwrap_err();
    assert!(err.is_forbidden());
}
