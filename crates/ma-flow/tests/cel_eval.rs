use ma_flow::cel::{CelContext, eval_bool, eval_json, eval_string};
use serde_json::json;

#[test]
fn evaluates_v1_reference_cel_expressions_including_has_macro() {
    let ctx = CelContext::new()
        .with_event(json!({
            "connector": "github",
            "concurrency_key": "github:acme/payments#42",
            "data": {
                "repo": "acme/payments",
                "pr_number": 42,
                "is_draft": false,
                "labels": ["payments", "security"]
            }
        }))
        .with_step_output(
            "review",
            json!({
                "verdict": "comment",
                "summary": "Needs fix",
                "comments": [{"path": "src/lib.rs", "line": 10, "body": "fix"}]
            }),
        );

    assert!(eval_bool("!event.data.is_draft", &ctx).unwrap());
    assert!(eval_bool(r#"steps.review.output.verdict != "approve""#, &ctx).unwrap());
    assert!(!eval_bool(r#"steps.review.output.verdict == "approve""#, &ctx).unwrap());
    assert_eq!(
        eval_string("event.concurrency_key", &ctx).unwrap(),
        "github:acme/payments#42"
    );
    assert_eq!(eval_string(r#""approve""#, &ctx).unwrap(), "approve");
    assert_eq!(eval_json("event.data.pr_number", &ctx).unwrap(), json!(42));

    // `has()` macro when field is absent
    let warnings_missing = eval_json(
        "has(steps.review.output.consultation_warnings) ? steps.review.output.consultation_warnings : []",
        &ctx,
    )
    .unwrap();
    assert_eq!(warnings_missing, json!([]));

    // `has()` macro when field is present
    let ctx_with_warnings = ctx.with_step_output(
        "review",
        json!({
            "verdict": "comment",
            "consultation_warnings": ["sheriff timed out"]
        }),
    );
    let warnings_present = eval_json(
        "has(steps.review.output.consultation_warnings) ? steps.review.output.consultation_warnings : []",
        &ctx_with_warnings,
    )
    .unwrap();
    assert_eq!(warnings_present, json!(["sheriff timed out"]));
}

#[test]
fn rejects_non_boolean_in_eval_bool_and_non_string_in_eval_string() {
    let ctx = CelContext::new().with_event(json!({"data": {"pr_number": 7}}));
    let err_bool = eval_bool("event.data.pr_number", &ctx).unwrap_err();
    assert!(err_bool.is_type_mismatch());

    let err_str = eval_string("event.data.pr_number", &ctx).unwrap_err();
    assert!(err_str.is_type_mismatch());

    let err_compile = eval_bool("event.data..invalid(", &ctx).unwrap_err();
    assert!(err_compile.is_compile());
}
