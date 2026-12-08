use std::collections::BTreeMap;

use ma_obs::prometheus::{
    OVERFLOW_LABEL_VALUE, PrometheusConfig, PrometheusRegistry, RuntimeGaugeSnapshot,
};

#[test]
fn rejects_all_banned_high_cardinality_labels() {
    let reg = PrometheusRegistry::new(PrometheusConfig::default());

    // Literal list (not the implementation's constant) so dropping a label from the ban list
    // fails this test; the mixed-case entry covers case normalization.
    for banned in [
        "sandbox_id",
        "flow_run_id",
        "invocation_id",
        "repo",
        "pr_number",
        "host",
        "Sandbox_ID",
    ] {
        let mut labels = BTreeMap::new();
        labels.insert(banned.to_owned(), "high-card-val".to_owned());
        let err = reg
            .inc_counter("micro_agents_invocations_total", &labels, 1)
            .unwrap_err();
        assert!(
            err.is_invalid_input(),
            "expected invalid_input for banned label '{banned}'"
        );
    }

    let rendered = reg.render_text(&RuntimeGaugeSnapshot::default());
    assert!(!rendered.contains("high-card-val"));
}

#[test]
fn folds_series_beyond_max_metric_series_into_other() {
    let reg = PrometheusRegistry::new(PrometheusConfig {
        max_metric_series: 2,
    });

    for (agent, val) in [("alpha", 1), ("beta", 2), ("gamma", 3), ("delta", 4)] {
        let mut labels = BTreeMap::new();
        labels.insert("agent".to_owned(), agent.to_owned());
        reg.inc_counter("micro_agents_invocations_total", &labels, val)
            .unwrap();
    }

    let rendered = reg.render_text(&RuntimeGaugeSnapshot {
        sqlite_wal_bytes: 8_192,
        telemetry_dropped_total: 7,
        secrets_count: 3,
        active_sandboxes: 2,
    });

    assert!(rendered.contains(r#"micro_agents_invocations_total{agent="alpha"} 1"#));
    assert!(rendered.contains(r#"micro_agents_invocations_total{agent="beta"} 2"#));
    assert!(!rendered.contains(r#"agent="gamma""#));
    assert!(!rendered.contains(r#"agent="delta""#));
    assert!(rendered.contains(&format!(
        r#"micro_agents_invocations_total{{agent="{OVERFLOW_LABEL_VALUE}"}} 7"#
    )));
    assert!(rendered.contains("micro_agents_metric_series_overflow_total 2"));
    assert!(rendered.contains("micro_agents_sqlite_wal_bytes 8192"));
    assert!(rendered.contains("micro_agents_telemetry_dropped_total 7"));
    assert!(rendered.contains("micro_agents_secrets_count 3"));
    assert!(rendered.contains("micro_agents_up 1"));
}

#[test]
fn renders_prometheus_histogram_buckets_sum_and_count() {
    let reg = PrometheusRegistry::new(PrometheusConfig::default());
    let mut labels = BTreeMap::new();
    labels.insert("agent".to_owned(), "sheriff".to_owned());

    reg.observe_histogram("micro_agents_sandbox_exec_seconds", &labels, 0.2)
        .unwrap();
    reg.observe_histogram("micro_agents_sandbox_exec_seconds", &labels, 1.5)
        .unwrap();

    let rendered = reg.render_text(&RuntimeGaugeSnapshot::default());
    assert!(rendered.contains("# TYPE micro_agents_sandbox_exec_seconds histogram"));
    assert!(
        rendered
            .contains(r#"micro_agents_sandbox_exec_seconds_bucket{agent="sheriff",le="0.25"} 1"#)
    );
    assert!(
        rendered
            .contains(r#"micro_agents_sandbox_exec_seconds_bucket{agent="sheriff",le="2.5"} 2"#)
    );
    assert!(
        rendered
            .contains(r#"micro_agents_sandbox_exec_seconds_bucket{agent="sheriff",le="+Inf"} 2"#)
    );
    assert!(rendered.contains(r#"micro_agents_sandbox_exec_seconds_count{agent="sheriff"} 2"#));
    assert!(rendered.contains(r#"micro_agents_sandbox_exec_seconds_sum{agent="sheriff"} 1.7"#));
}
