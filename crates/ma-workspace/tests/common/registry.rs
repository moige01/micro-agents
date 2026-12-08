//! In-process OCI distribution registry mock and image builders shared by `ma-workspace` tests.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::Response;
use axum::routing::get;
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, watch};

/// Holds every manifest request until the test opens the gate.
#[derive(Clone, Default)]
pub struct ManifestGate {
    /// Notified (`notify_one`) when a manifest request reaches the gate.
    pub entered: Arc<Notify>,
    /// Latch: stays open once set, so a release can never be lost by a late subscriber.
    pub release: Arc<watch::Sender<bool>>,
}

/// Registry serving fixed manifests and blobs by digest, counting pulls.
#[derive(Clone)]
pub struct MockRegistry {
    manifests: Arc<BTreeMap<String, Vec<u8>>>,
    blobs: Arc<BTreeMap<String, Vec<u8>>>,
    /// Manifest requests served (including failed and gated ones).
    pub manifest_fetches: Arc<AtomicUsize>,
    /// Blob requests served.
    pub blob_fetches: Arc<AtomicUsize>,
    in_flight_now: Arc<AtomicUsize>,
    /// Highest number of requests in flight at once.
    pub max_observed_concurrency: Arc<AtomicUsize>,
    /// When set, the next manifest request fails with `503` and clears the flag.
    pub fail_once: Arc<AtomicBool>,
    /// Delay applied to every request before it is answered.
    pub delay: Duration,
    /// Optional gate holding manifest requests until released.
    pub gate: Option<ManifestGate>,
}

impl MockRegistry {
    /// Creates a registry serving `manifests` and `blobs` keyed by `sha256:` digest.
    pub fn new(manifests: BTreeMap<String, Vec<u8>>, blobs: BTreeMap<String, Vec<u8>>) -> Self {
        Self {
            manifests: Arc::new(manifests),
            blobs: Arc::new(blobs),
            manifest_fetches: Arc::new(AtomicUsize::new(0)),
            blob_fetches: Arc::new(AtomicUsize::new(0)),
            in_flight_now: Arc::new(AtomicUsize::new(0)),
            max_observed_concurrency: Arc::new(AtomicUsize::new(0)),
            fail_once: Arc::new(AtomicBool::new(false)),
            delay: Duration::ZERO,
            gate: None,
        }
    }

    /// Serves this registry on an ephemeral loopback port and returns its address.
    pub async fn serve(&self) -> SocketAddr {
        let app = Router::new()
            .route("/v2/{*rest}", get(handle_v2))
            .with_state(self.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        addr
    }
}

async fn handle_v2(State(state): State<MockRegistry>, Path(rest): Path<String>) -> Response {
    let cur = state.in_flight_now.fetch_add(1, Ordering::SeqCst) + 1;
    state
        .max_observed_concurrency
        .fetch_max(cur, Ordering::SeqCst);

    if !state.delay.is_zero() {
        tokio::time::sleep(state.delay).await;
    }

    let response = if let Some((_, digest)) = rest.rsplit_once("/manifests/") {
        state.manifest_fetches.fetch_add(1, Ordering::SeqCst);
        if let Some(gate) = &state.gate {
            gate.entered.notify_one();
            let mut release = gate.release.subscribe();
            let _ = release.wait_for(|open| *open).await;
        }
        if state.fail_once.swap(false, Ordering::SeqCst) {
            Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(Body::from("transient registry error"))
                .unwrap()
        } else {
            found_or_404(
                state.manifests.get(digest),
                "application/vnd.oci.image.manifest.v1+json",
            )
        }
    } else if let Some((_, digest)) = rest.rsplit_once("/blobs/") {
        state.blob_fetches.fetch_add(1, Ordering::SeqCst);
        found_or_404(state.blobs.get(digest), "application/octet-stream")
    } else {
        found_or_404(None, "")
    };

    state.in_flight_now.fetch_sub(1, Ordering::SeqCst);
    response
}

fn found_or_404(bytes: Option<&Vec<u8>>, content_type: &str) -> Response {
    match bytes {
        Some(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(bytes.clone()))
            .unwrap(),
        None => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .unwrap(),
    }
}

/// Builds a gzip tar layer holding `files`, returning its `sha256:` digest and bytes.
pub fn build_gzip_layer(files: &[(&str, &[u8])]) -> (String, Vec<u8>) {
    let mut tar_bytes = Vec::new();
    let mut builder = tar::Builder::new(&mut tar_bytes);
    for (path, content) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, *path, *content).unwrap();
    }
    builder.finish().unwrap();
    drop(builder);
    compress_layer(&tar_bytes)
}

/// Gzips a raw tar stream, returning its `sha256:` digest and bytes.
pub fn compress_layer(tar_bytes: &[u8]) -> (String, Vec<u8>) {
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(tar_bytes).unwrap();
    let compressed = gz.finish().unwrap();
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(&compressed)));
    (digest, compressed)
}

/// Builds an OCI image manifest over `(digest, size)` layers, returning its digest and bytes.
pub fn make_manifest(layers: &[(&str, usize)]) -> (String, Vec<u8>) {
    let layer_vals: Vec<_> = layers
        .iter()
        .map(|(digest, size)| {
            json!({
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": digest,
                "size": size
            })
        })
        .collect();
    let bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "layers": layer_vals
    }))
    .unwrap();
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
    (digest, bytes)
}
