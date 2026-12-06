use ma_cli::cli::context::{ContextProfile, OperatorClient};
use ma_cli::server::auth::CreateSessionRequest;
use ma_cli::server::openapi::OpenApiSessionRequest;

#[test]
fn debug_implementations_redact_raw_bearer_tokens() {
    let raw_token = "ma_bearer_super_secret_raw_token_xyz123";

    let session_req = CreateSessionRequest {
        token: Some(raw_token.to_owned()),
    };
    let rendered = format!("{session_req:?}");
    assert!(
        !rendered.contains(raw_token),
        "CreateSessionRequest leaked token: {rendered}"
    );
    assert!(rendered.contains("[REDACTED]"));

    let openapi_req = OpenApiSessionRequest {
        token: Some(raw_token.to_owned()),
    };
    let rendered = format!("{openapi_req:?}");
    assert!(
        !rendered.contains(raw_token),
        "OpenApiSessionRequest leaked token: {rendered}"
    );
    assert!(rendered.contains("[REDACTED]"));

    let profile = ContextProfile {
        url: Some("https://agents.example.com".to_owned()),
        token: Some(raw_token.to_owned()),
        ..ContextProfile::default()
    };
    let rendered = format!("{profile:?}");
    assert!(
        !rendered.contains(raw_token),
        "ContextProfile leaked token: {rendered}"
    );
    assert!(rendered.contains("[REDACTED]"));
    assert!(rendered.contains("https://agents.example.com"));

    let client = OperatorClient::RemoteHttp {
        base_url: "https://agents.example.com".to_owned(),
        token: Some(raw_token.to_owned()),
        ca_cert: None,
    };
    let rendered = format!("{client:?}");
    assert!(
        !rendered.contains(raw_token),
        "OperatorClient leaked token: {rendered}"
    );
    assert!(rendered.contains("[REDACTED]"));
}
