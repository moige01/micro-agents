use std::fs;

use axum::Router;
use axum::http::HeaderMap;
use axum::routing::get;
use http::{Method, StatusCode};
use ma_cli::ipc::{LocalIpcClient, bind_local_ipc};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn echo_router() -> Router {
    Router::new().route(
        "/echo-idempotency",
        get(|headers: HeaderMap| async move {
            headers
                .get("idempotency-key")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("<none>")
                .to_owned()
        }),
    )
}

#[tokio::test]
async fn idempotency_key_reaches_the_daemon_over_local_ipc() {
    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("run").join("runtime.sock");
    let shutdown = CancellationToken::new();
    let handle = bind_local_ipc(sock.clone(), echo_router(), shutdown.clone())
        .await
        .unwrap();

    let resp = LocalIpcClient::new(&sock)
        .request_with_idempotency_key(Method::GET, "/echo-idempotency", None, Some("key-123"))
        .await
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.body.as_ref(), b"key-123");

    shutdown.cancel();
    handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn second_daemon_refuses_to_take_over_a_live_socket() {
    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("run").join("runtime.sock");
    let first_shutdown = CancellationToken::new();
    let first = bind_local_ipc(sock.clone(), echo_router(), first_shutdown.clone())
        .await
        .unwrap();

    let err = bind_local_ipc(sock.clone(), echo_router(), CancellationToken::new())
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("already listening"),
        "unexpected error: {err:#}"
    );

    let still_served = LocalIpcClient::new(&sock)
        .request(Method::GET, "/echo-idempotency", None)
        .await
        .unwrap();
    assert_eq!(still_served.status, StatusCode::OK);

    first_shutdown.cancel();
    first.await.unwrap().unwrap();
    assert!(!sock.exists(), "shutdown removes its own socket path");
}

#[tokio::test]
async fn stale_socket_path_from_a_dead_daemon_is_replaced() {
    let tmp = TempDir::new().unwrap();
    let run_dir = tmp.path().join("run");
    fs::create_dir_all(&run_dir).unwrap();
    let sock = run_dir.join("runtime.sock");
    fs::write(&sock, b"stale leftover").unwrap();

    let shutdown = CancellationToken::new();
    let handle = bind_local_ipc(sock.clone(), echo_router(), shutdown.clone())
        .await
        .unwrap();
    let resp = LocalIpcClient::new(&sock)
        .request(Method::GET, "/echo-idempotency", None)
        .await
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK);

    shutdown.cancel();
    handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn shutdown_leaves_a_socket_path_that_now_belongs_to_someone_else() {
    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("run").join("runtime.sock");
    let shutdown = CancellationToken::new();
    let handle = bind_local_ipc(sock.clone(), echo_router(), shutdown.clone())
        .await
        .unwrap();

    fs::remove_file(&sock).unwrap();
    fs::write(&sock, b"foreign daemon").unwrap();

    shutdown.cancel();
    handle.await.unwrap().unwrap();
    assert_eq!(fs::read(&sock).unwrap(), b"foreign daemon");
}

#[cfg(windows)]
#[tokio::test]
async fn windows_requests_without_the_rendezvous_token_are_unauthorized() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("run").join("runtime.sock");
    let shutdown = CancellationToken::new();
    let handle = bind_local_ipc(sock.clone(), echo_router(), shutdown.clone())
        .await
        .unwrap();

    let rendezvous: serde_json::Value = serde_json::from_slice(&fs::read(&sock).unwrap()).unwrap();
    let addr = rendezvous["addr"].as_str().unwrap();
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            b"GET /echo-idempotency HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(
        text.starts_with("HTTP/1.1 401"),
        "unexpected response: {text}"
    );

    shutdown.cancel();
    handle.await.unwrap().unwrap();
}
