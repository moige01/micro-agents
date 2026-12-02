use ma_core::manifest::CliProfile;
use ma_obs::llm_usage::{
    LlmUsageSource, ModelPrice, PriceTable, extract_cli_llm_usage, reconcile_llm_usage,
};
use ma_proxy::sse::LlmTokenUsage;

#[test]
fn prefers_cli_profile_over_proxy_and_checks_discrepancy_threshold() {
    let cli = LlmTokenUsage {
        input_tokens: 1_000,
        output_tokens: 500,
        cache_read_tokens: 200,
        cache_creation_tokens: 100,
    };
    let proxy_close = LlmTokenUsage {
        input_tokens: 950,
        output_tokens: 480,
        cache_read_tokens: 200,
        cache_creation_tokens: 100,
    };

    let summary = reconcile_llm_usage(Some(cli), Some(proxy_close), Some("claude-sonnet-4"), None);
    assert_eq!(summary.source, LlmUsageSource::CliProfile);
    assert_eq!(summary.input_tokens, 1_000);
    assert_eq!(summary.output_tokens, 500);
    assert_eq!(summary.total_tokens, 1_800);
    assert!(!summary.discrepancy_detected);
    assert!(summary.discrepancy_ratio.is_some_and(|r| r < 0.25));
    assert_eq!(summary.estimated_cost_usd, None);

    // Exactly 25% difference: 1000 vs 750 -> ratio 0.25, NOT strictly > 25%
    let cli_exact = LlmTokenUsage {
        input_tokens: 1_000,
        output_tokens: 0,
        cache_read_tokens: 0,
        cache_creation_tokens: 0,
    };
    let proxy_exact = LlmTokenUsage {
        input_tokens: 750,
        output_tokens: 0,
        cache_read_tokens: 0,
        cache_creation_tokens: 0,
    };
    let exact_summary = reconcile_llm_usage(Some(cli_exact), Some(proxy_exact), None, None);
    assert!(!exact_summary.discrepancy_detected);

    // >25% discrepancy: 1000 vs 600 -> ratio 0.40 -> flagged
    let proxy_divergent = LlmTokenUsage {
        input_tokens: 600,
        output_tokens: 0,
        cache_read_tokens: 0,
        cache_creation_tokens: 0,
    };
    let flagged = reconcile_llm_usage(Some(cli_exact), Some(proxy_divergent), None, None);
    assert_eq!(flagged.source, LlmUsageSource::CliProfile);
    assert!(flagged.discrepancy_detected);
    assert!(
        flagged
            .discrepancy_ratio
            .is_some_and(|r| (r - 0.40).abs() < 1e-9)
    );
}

#[test]
fn falls_back_to_credential_proxy_and_none_when_sources_missing() {
    let proxy_only = LlmTokenUsage {
        input_tokens: 2_000,
        output_tokens: 400,
        cache_read_tokens: 0,
        cache_creation_tokens: 0,
    };
    let fallback = reconcile_llm_usage(None, Some(proxy_only), Some("gpt-4.1"), None);
    assert_eq!(fallback.source, LlmUsageSource::CredentialProxy);
    assert_eq!(fallback.input_tokens, 2_000);
    assert_eq!(fallback.output_tokens, 400);
    assert_eq!(fallback.total_tokens, 2_400);
    assert!(!fallback.discrepancy_detected);

    let none_summary = reconcile_llm_usage(None, None, None, None);
    assert_eq!(none_summary.source, LlmUsageSource::None);
    assert_eq!(none_summary.total_tokens, 0);
    assert!(!none_summary.discrepancy_detected);
}

#[test]
fn computes_estimated_usd_cost_from_price_table_with_exact_and_prefix_match() {
    let mut table = PriceTable::new();
    table.insert(
        "claude-sonnet-4",
        ModelPrice {
            input_per_1m_usd: 3.0,
            output_per_1m_usd: 15.0,
            cache_read_per_1m_usd: 0.30,
            cache_creation_per_1m_usd: 3.75,
        },
    );

    let usage = LlmTokenUsage {
        input_tokens: 500_000,        // $1.50
        output_tokens: 100_000,       // $1.50
        cache_read_tokens: 1_000_000, // $0.30
        cache_creation_tokens: 0,
    };

    let summary = reconcile_llm_usage(
        Some(usage),
        None,
        Some("claude-sonnet-4-20250514"),
        Some(&table),
    );
    let cost = summary.estimated_cost_usd.expect("cost must be computed");
    assert!((cost - 3.30).abs() < 1e-9, "expected $3.30, got {cost}");

    // Unknown model returns None
    let unknown = reconcile_llm_usage(Some(usage), None, Some("unknown-model"), Some(&table));
    assert_eq!(unknown.estimated_cost_usd, None);
}

#[test]
fn extracts_cli_profile_usage_without_storing_prompt_or_completion_bodies() {
    let claude_stdout = r#"{"type":"result","model":"claude-sonnet-4-20250514","result":"SUPER_SECRET_COMPLETION_TEXT","prompt":"SUPER_SECRET_PROMPT_TEXT","usage":{"input_tokens":1200,"output_tokens":350,"cache_read_input_tokens":800,"cache_creation_input_tokens":100}}"#;

    let report = extract_cli_llm_usage(CliProfile::Claude, claude_stdout)
        .expect("should parse Claude usage envelope");
    assert_eq!(report.model.as_deref(), Some("claude-sonnet-4-20250514"));
    assert_eq!(report.usage.input_tokens, 1_200);
    assert_eq!(report.usage.output_tokens, 350);
    assert_eq!(report.usage.cache_read_tokens, 800);
    assert_eq!(report.usage.cache_creation_tokens, 100);

    let summary = reconcile_llm_usage(Some(report.usage), None, report.model.as_deref(), None);
    let serialized = serde_json::to_string(&summary).unwrap();
    assert!(!serialized.contains("SUPER_SECRET_COMPLETION_TEXT"));
    assert!(!serialized.contains("SUPER_SECRET_PROMPT_TEXT"));
}
