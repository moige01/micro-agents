use http::Method;
use ma_core::config::EgressCeilingConfig;
use ma_proxy::policy::{
    CredentialBinding, EffectiveEgressPolicy, EgressQuotas, ExfiltrationMode, HostDecision,
    L7Profile, QuotaTracker,
};
use ma_secrets::SentinelToken;

#[test]
fn effective_policy_handles_air_gap_ceiling_denies_selective_mitm_and_blind_tunnel() {
    let air_gapped = EffectiveEgressPolicy::builder().build().expect("air gap");
    assert!(air_gapped.is_air_gapped());
    assert!(!air_gapped.egress_enabled());

    let policy = EffectiveEgressPolicy::builder()
        .allow_domains(["registry.npmjs.org", "secret.internal"])
        .ceiling(EgressCeilingConfig {
            deny_domains: vec![
                "*.internal".to_owned(),
                "metadata.google.internal".to_owned(),
            ],
            sentinel_exfiltration_mode: "terminate_sandbox".to_owned(),
        })
        .credential(CredentialBinding {
            sentinel: SentinelToken::generate(),
            secret_name: "anthropic_api_key".to_owned(),
            allowed_hosts: vec!["api.anthropic.com".to_owned()],
            header: Some("x-api-key".to_owned()),
            prefix: None,
        })
        .l7_profile("api.github.com", L7Profile::RestReadOnly)
        .build()
        .expect("build effective policy");

    assert!(policy.egress_enabled());
    assert_eq!(
        policy.exfiltration_mode(),
        ExfiltrationMode::TerminateSandbox
    );
    assert!(!policy.allow_plaintext_http());
    assert!(!policy.allow_plaintext_sentinel());

    // Ceiling deny overrides manifest allowlist
    assert!(matches!(
        policy.evaluate_host("secret.internal"),
        HostDecision::Deny { .. }
    ));
    // Credential-bound host auto-included with selective MITM
    assert_eq!(
        policy.evaluate_host("api.anthropic.com"),
        HostDecision::SelectiveMitm {
            l7_profile: L7Profile::None
        }
    );
    // L7-filtered host uses selective MITM with its L7 profile
    assert_eq!(
        policy.evaluate_host("api.github.com"),
        HostDecision::SelectiveMitm {
            l7_profile: L7Profile::RestReadOnly
        }
    );
    // Plain allowlisted host uses SNI-verified blind CONNECT tunnel
    assert_eq!(
        policy.evaluate_host("registry.npmjs.org"),
        HostDecision::BlindTunnel
    );
    // Unlisted host denied by default-deny
    assert!(matches!(
        policy.evaluate_host("evil.example"),
        HostDecision::Deny { .. }
    ));
}

#[test]
fn l7_profiles_enforce_rest_read_only_and_git_read_only_repo_scoping() {
    let rest = L7Profile::RestReadOnly;
    rest.check_request(&Method::GET, "/repos/acme/payments")
        .expect("GET allowed");
    rest.check_request(&Method::HEAD, "/repos/acme/payments")
        .expect("HEAD allowed");
    for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        assert_eq!(
            rest.check_request(&method, "/repos/acme/payments"),
            Err("l7_rest_read_only_violation")
        );
    }

    let git = L7Profile::GitReadOnly {
        allowed_repos: vec!["acme/payments".to_owned()],
    };
    git.check_request(
        &Method::GET,
        "/acme/payments.git/info/refs?service=git-upload-pack",
    )
    .expect("git-upload-pack info/refs allowed");
    git.check_request(&Method::POST, "/acme/payments.git/git-upload-pack")
        .expect("git-upload-pack POST allowed");
    assert_eq!(
        git.check_request(
            &Method::GET,
            "/acme/payments.git/info/refs?service=git-receive-pack"
        ),
        Err("l7_git_receive_pack_denied")
    );
    assert_eq!(
        git.check_request(&Method::POST, "/acme/payments.git/git-receive-pack"),
        Err("l7_git_receive_pack_denied")
    );
    assert_eq!(
        git.check_request(
            &Method::GET,
            "/acme/other-repo.git/info/refs?service=git-upload-pack"
        ),
        Err("l7_git_repo_out_of_scope")
    );
}

#[test]
fn quota_tracker_enforces_connections_bytes_and_request_rate() {
    let quotas = EgressQuotas {
        max_concurrent_connections: 1,
        max_total_bytes: 100,
        max_requests_per_minute: 2,
        ..EgressQuotas::default()
    };
    let tracker = QuotaTracker::new(quotas);

    let permit = tracker.try_acquire_connection().expect("first conn");
    assert!(
        tracker
            .try_acquire_connection()
            .expect_err("second conn exceeds cap")
            .is_quota_exceeded()
    );
    drop(permit);
    let _permit2 = tracker
        .try_acquire_connection()
        .expect("slot released after drop");

    tracker.record_request().expect("req 1");
    tracker.record_request().expect("req 2");
    assert!(
        tracker
            .record_request()
            .expect_err("req 3 exceeds rpm")
            .is_quota_exceeded()
    );

    tracker.record_bytes(60).expect("60 bytes");
    assert_eq!(tracker.total_bytes(), 60);
    assert!(
        tracker
            .record_bytes(50)
            .expect_err("110 exceeds 100 byte cap")
            .is_quota_exceeded()
    );
}

#[test]
fn sse_observer_extracts_anthropic_and_openai_usage_across_arbitrary_chunks_without_storing_bodies()
{
    use ma_proxy::sse::{LlmTokenUsage, LlmUsageAccumulator, LlmUsageStreamObserver};
    use std::sync::Arc;

    let acc = Arc::new(LlmUsageAccumulator::new());

    // 1. Anthropic SSE stream split across tiny chunk boundaries
    let anthropic_sse = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"usage\":{\"input_tokens\":120,\"cache_read_input_tokens\":40,\"cache_creation_input_tokens\":10,\"output_tokens\":1}}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"TOP_SECRET_COMPLETION_BODY\"}}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":25}}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":55}}\n\n",
    );
    let mut obs1 = LlmUsageStreamObserver::new(Arc::clone(&acc));
    for chunk in anthropic_sse.as_bytes().chunks(13) {
        obs1.observe_chunk(chunk);
    }
    obs1.finish();
    assert!(!format!("{obs1:?}").contains("TOP_SECRET_COMPLETION_BODY"));
    assert_eq!(
        obs1.current_usage(),
        LlmTokenUsage {
            input_tokens: 120,
            output_tokens: 55,
            cache_read_tokens: 40,
            cache_creation_tokens: 10,
        }
    );

    // 2. OpenAI SSE stream with final usage chunk
    let openai_sse = concat!(
        "data: {\"id\":\"chatcmpl-1\",\"choices\":[{\"delta\":{\"content\":\"SENSITIVE_TEXT\"}}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"choices\":[],\"usage\":{\"prompt_tokens\":200,\"completion_tokens\":80}}\n\n",
        "data: [DONE]\n\n",
    );
    let mut obs2 = LlmUsageStreamObserver::new(Arc::clone(&acc));
    obs2.observe_chunk(openai_sse.as_bytes());
    obs2.finish();
    assert!(!format!("{obs2:?}").contains("SENSITIVE_TEXT"));

    assert_eq!(
        acc.snapshot(),
        LlmTokenUsage {
            input_tokens: 320,
            output_tokens: 135,
            cache_read_tokens: 40,
            cache_creation_tokens: 10,
        }
    );
}
