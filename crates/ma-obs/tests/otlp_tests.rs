use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use ma_core::ids::{FlowRunId, InvocationId};
use ma_obs::otlp::{
    OtlpExporterConfig, OtlpHttpExporter, OtlpSpan, PersistedTraceContext, SpanKind, SpanLink,
    SpanStatusCode, SqliteTraceContextStore, TraceContext,
};
use ma_store::SqliteStateStore;
use parking_lot::Mutex;
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::TcpListener;

#[test]
fn mints_fresh_host_trace_context_and_ignores_untrusted_or_guest_trace_headers() {
    let guest_trace_id = "0123456789abcdef0123456789abcdef";
    let guest_span_id = "fedcba9876543210";
    let mut untrusted_headers = BTreeMap::new();
    untrusted_headers.insert(
        "traceparent".to_owned(),
        format!("00-{guest_trace_id}-{guest_span_id}-01"),
    );
    untrusted_headers.insert("tracestate".to_owned(), "vendor=spoofed".to_owned());

    let ctx = TraceContext::from_untrusted_headers(&untrusted_headers);
    assert_ne!(ctx.trace_id.to_hex(), guest_trace_id);
    assert_ne!(ctx.span_id.to_hex(), guest_span_id);
    assert_eq!(ctx.trace_id.to_hex().len(), 32);
    assert_eq!(ctx.span_id.to_hex().len(), 16);

    let tp = ctx.to_traceparent();
    let parsed = TraceContext::parse_traceparent(&tp).unwrap();
    assert_eq!(parsed, ctx);
}

#[test]
fn persists_trace_context_in_runtime_db_across_restarts_with_retry_and_async_links() {
    let tmp = TempDir::new().unwrap();
    let runtime_db = tmp.path().join("state").join("runtime.db");

    // Verify coexistence with real SqliteStateStore on state/runtime.db
    let _state_store = SqliteStateStore::open(&runtime_db).unwrap();

    let run_id = FlowRunId::new();
    let inv_attempt_1 = InvocationId::new();
    let inv_attempt_2 = InvocationId::new();
    let async_child = InvocationId::new();

    let root = TraceContext::mint_root();
    let attempt_1_ctx = root.child();
    let attempt_2_ctx = root.child();
    let async_ctx = TraceContext::mint_root();

    let retry_link = SpanLink::for_retry(&attempt_1_ctx, 1);
    let async_link = SpanLink::for_async_consultation(&attempt_2_ctx);

    let store = SqliteTraceContextStore::open(&runtime_db).unwrap();
    store
        .save(&PersistedTraceContext {
            entity_id: run_id.as_str().to_owned(),
            trace_id: root.trace_id,
            span_id: root.span_id,
            parent_span_id: None,
            links: Vec::new(),
        })
        .unwrap();
    store
        .save(&PersistedTraceContext {
            entity_id: inv_attempt_1.as_str().to_owned(),
            trace_id: attempt_1_ctx.trace_id,
            span_id: attempt_1_ctx.span_id,
            parent_span_id: Some(root.span_id),
            links: Vec::new(),
        })
        .unwrap();
    store
        .save(&PersistedTraceContext {
            entity_id: inv_attempt_2.as_str().to_owned(),
            trace_id: attempt_2_ctx.trace_id,
            span_id: attempt_2_ctx.span_id,
            parent_span_id: Some(root.span_id),
            links: vec![retry_link.clone()],
        })
        .unwrap();
    store
        .save(&PersistedTraceContext {
            entity_id: async_child.as_str().to_owned(),
            trace_id: async_ctx.trace_id,
            span_id: async_ctx.span_id,
            parent_span_id: None,
            links: vec![async_link.clone()],
        })
        .unwrap();
    drop(store);

    // Reopen store to simulate queue wait / daemon restart
    let reopened = SqliteTraceContextStore::open(&runtime_db).unwrap();
    let loaded_retry = reopened
        .load(inv_attempt_2.as_str())
        .unwrap()
        .expect("retry context persisted");
    assert_eq!(loaded_retry.trace_id, root.trace_id);
    assert_eq!(loaded_retry.parent_span_id, Some(root.span_id));
    assert_eq!(loaded_retry.links.len(), 1);
    assert_eq!(loaded_retry.links[0].trace_id, attempt_1_ctx.trace_id);
    assert_eq!(loaded_retry.links[0].span_id, attempt_1_ctx.span_id);
    assert_eq!(
        loaded_retry.links[0]
            .attributes
            .get("micro_agents.link_kind")
            .map(String::as_str),
        Some("retry")
    );

    let loaded_async = reopened
        .load(async_child.as_str())
        .unwrap()
        .expect("async consultation context persisted");
    assert_eq!(loaded_async.links.len(), 1);
    assert_eq!(loaded_async.links[0].trace_id, attempt_2_ctx.trace_id);
    assert_eq!(
        loaded_async.links[0]
            .attributes
            .get("micro_agents.link_kind")
            .map(String::as_str),
        Some("async_consultation")
    );
}

#[tokio::test]
async fn exports_valid_otlp_http_json_v1_spans_with_links_over_reqwest() {
    let received: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route(
            "/v1/traces",
            post(
                |State(buf): State<Arc<Mutex<Vec<Value>>>>, Json(body): Json<Value>| async move {
                    buf.lock().push(body);
                    StatusCode::OK
                },
            ),
        )
        .with_state(Arc::clone(&received));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let exporter = OtlpHttpExporter::new(OtlpExporterConfig {
        endpoint: format!("http://{addr}/v1/traces"),
        service_name: "micro-agents-runtime".to_owned(),
        headers: BTreeMap::new(),
        timeout_ms: 5_000,
    })
    .unwrap();

    let root = TraceContext::mint_root();
    let child = root.child();
    let mut attrs = BTreeMap::new();
    attrs.insert("micro_agents.agent".to_owned(), "code-reviewer".to_owned());

    let span = OtlpSpan {
        trace_id: child.trace_id,
        span_id: child.span_id,
        parent_span_id: Some(root.span_id),
        name: "invocation.exec".to_owned(),
        kind: SpanKind::Internal,
        start_time_unix_nano: 1_700_000_000_000_000_000,
        end_time_unix_nano: 1_700_000_001_500_000_000,
        attributes: attrs,
        links: vec![SpanLink::for_async_consultation(&root)],
        status_code: SpanStatusCode::Ok,
        status_message: None,
    };

    exporter.export_spans(&[span]).await.unwrap();

    let captured = received.lock().clone();
    assert_eq!(captured.len(), 1);
    let payload = &captured[0];
    let exported_span = &payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    assert_eq!(exported_span["traceId"], child.trace_id.to_hex());
    assert_eq!(exported_span["spanId"], child.span_id.to_hex());
    assert_eq!(exported_span["parentSpanId"], root.span_id.to_hex());
    assert_eq!(exported_span["name"], "invocation.exec");
    assert_eq!(exported_span["links"][0]["traceId"], root.trace_id.to_hex());

    server.abort();
}
