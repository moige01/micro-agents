//! Embedded offline-bundled Web Dashboard asset serving and hardened security headers.
//!
//! Mounted exclusively on the authenticated Operator HTTP listener (never on Webhook Ingress or
//! Observability listeners). Behind the default-on `embed-ui` Cargo feature, compiles
//! `dashboard/dist` directly into the `micro-agents` binary via `rust-embed`.

use axum::http::{HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};

use crate::problem::ProblemDetails;

/// Strict Content-Security-Policy applied to every embedded Web Dashboard response.
pub const DASHBOARD_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'";

/// Referrer-Policy applied to every embedded Web Dashboard response.
pub const DASHBOARD_REFERRER_POLICY: &str = "no-referrer";

/// Maximum compressed total asset budget (`3 MiB`) for the embedded Web Dashboard (ADR-0009).
pub const MAX_EMBEDDED_DASHBOARD_COMPRESSED_BYTES: usize = 3 * 1024 * 1024;

/// Summary metrics for the statically embedded Web Dashboard asset bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddedDashboardStats {
    /// Number of embedded files.
    pub file_count: usize,
    /// Total uncompressed bytes across all embedded assets.
    pub uncompressed_bytes: usize,
    /// Total gzip-compressed bytes across all embedded assets.
    pub gzip_compressed_bytes: usize,
    /// Embedded asset paths.
    pub asset_paths: Vec<String>,
}

/// Returns `true` when `method` + `path` should be served as an embedded Web Dashboard static
/// asset or SPA client route rather than an authenticated Operator API or reserved route.
#[must_use]
pub fn is_dashboard_path(method: &Method, path: &str) -> bool {
    if !cfg!(feature = "embed-ui") {
        return false;
    }
    if *method != Method::GET && *method != Method::HEAD {
        return false;
    }
    !is_reserved_non_dashboard_path(path)
}

fn is_reserved_non_dashboard_path(path: &str) -> bool {
    path == "/api"
        || path.starts_with("/api/")
        || path == "/webhooks"
        || path.starts_with("/webhooks/")
        || path == "/_local"
        || path.starts_with("/_local/")
        || path == "/healthz"
        || path == "/readyz"
        || path == "/metrics"
}

#[cfg(feature = "embed-ui")]
mod embedded {
    use std::io::Write;

    use axum::body::Body;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::{
        DASHBOARD_CSP, DASHBOARD_REFERRER_POLICY, EmbeddedDashboardStats, HeaderName, HeaderValue,
        IntoResponse, Method, ProblemDetails, Response, StatusCode, Uri, header,
        is_reserved_non_dashboard_path,
    };

    #[derive(rust_embed::Embed)]
    #[folder = "../../dashboard/dist"]
    struct DashboardAssets;

    /// Computes file count, uncompressed bytes, and gzip-compressed size of embedded SPA assets.
    #[must_use]
    pub fn stats() -> EmbeddedDashboardStats {
        let mut asset_paths = Vec::new();
        let mut uncompressed_bytes = 0_usize;
        let mut gzip_compressed_bytes = 0_usize;

        for path in DashboardAssets::iter() {
            let path_str = path.as_ref().to_owned();
            if let Some(file) = DashboardAssets::get(&path_str) {
                uncompressed_bytes = uncompressed_bytes.saturating_add(file.data.len());
                let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
                let _ = encoder.write_all(&file.data);
                if let Ok(compressed) = encoder.finish() {
                    gzip_compressed_bytes = gzip_compressed_bytes.saturating_add(compressed.len());
                }
                asset_paths.push(path_str);
            }
        }
        asset_paths.sort();

        EmbeddedDashboardStats {
            file_count: asset_paths.len(),
            uncompressed_bytes,
            gzip_compressed_bytes,
            asset_paths,
        }
    }

    /// Reads an embedded asset by relative path (e.g. `"index.html"`).
    #[must_use]
    pub fn get_asset_bytes(path: &str) -> Option<Vec<u8>> {
        DashboardAssets::get(path).map(|f| f.data.into_owned())
    }

    /// Serves embedded SPA assets and client-side route fallbacks with strict security headers.
    pub fn serve(method: &Method, uri: &Uri) -> Response {
        let raw_path = uri.path();
        if (*method != Method::GET && *method != Method::HEAD)
            || is_reserved_non_dashboard_path(raw_path)
        {
            return ProblemDetails::not_found(format!("route '{raw_path}' does not exist"))
                .with_instance(raw_path)
                .into_response();
        }

        let trimmed = raw_path.trim_start_matches('/');
        let requested = if trimmed.is_empty() {
            "index.html"
        } else {
            trimmed
        };

        if let Some(file) = DashboardAssets::get(requested) {
            return build_asset_response(method, requested, file.data.into_owned(), false);
        }

        // Missing static file under `/assets/...` or explicit file extension returns 404
        if looks_like_static_file(requested) {
            return ProblemDetails::not_found(format!("dashboard asset '{raw_path}' not found"))
                .with_instance(raw_path)
                .into_response();
        }

        // Client-side SPA route fallback (`/fleet`, `/runs/:id`, `/logs/:id`, `/approvals`, etc.)
        if let Some(index) = DashboardAssets::get("index.html") {
            return build_asset_response(method, "index.html", index.data.into_owned(), true);
        }

        ProblemDetails::not_found("embedded dashboard index.html not found")
            .with_instance(raw_path)
            .into_response()
    }

    fn looks_like_static_file(path: &str) -> bool {
        if path.starts_with("assets/") {
            return true;
        }
        let last_segment = path.rsplit('/').next().unwrap_or(path);
        if let Some((_, ext)) = last_segment.rsplit_once('.') {
            return !ext.is_empty()
                && ext.len() <= 8
                && ext.chars().all(|c| c.is_ascii_alphanumeric());
        }
        false
    }

    fn build_asset_response(
        method: &Method,
        asset_path: &str,
        bytes: Vec<u8>,
        is_spa_fallback: bool,
    ) -> Response {
        let mime = mime_guess::from_path(asset_path).first_or_octet_stream();
        let content_type = if mime.type_() == "text" || mime.subtype() == "javascript" {
            format!("{mime}; charset=utf-8")
        } else {
            mime.to_string()
        };

        let body = if *method == Method::HEAD {
            Body::empty()
        } else {
            Body::from(bytes)
        };

        let mut resp = Response::builder()
            .status(StatusCode::OK)
            .body(body)
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());

        let headers = resp.headers_mut();
        if let Ok(ct) = HeaderValue::from_str(&content_type) {
            headers.insert(header::CONTENT_TYPE, ct);
        }
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(DASHBOARD_CSP),
        );
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static(DASHBOARD_REFERRER_POLICY),
        );
        let cache_ctrl = if !is_spa_fallback && asset_path.starts_with("assets/") {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache_ctrl));

        resp
    }
}

/// Returns compressed/uncompressed asset statistics when compiled with `embed-ui`, or `None` when
/// compiled with `--no-default-features`.
#[must_use]
pub fn embedded_dashboard_stats() -> Option<EmbeddedDashboardStats> {
    #[cfg(feature = "embed-ui")]
    {
        Some(embedded::stats())
    }
    #[cfg(not(feature = "embed-ui"))]
    {
        None
    }
}

/// Reads an embedded dashboard asset by relative path when compiled with `embed-ui`.
#[must_use]
pub fn embedded_asset_bytes(path: &str) -> Option<Vec<u8>> {
    #[cfg(feature = "embed-ui")]
    {
        embedded::get_asset_bytes(path)
    }
    #[cfg(not(feature = "embed-ui"))]
    {
        let _ = path;
        None
    }
}

/// Fallback handler mounted on the Operator HTTP listener to serve embedded Web Dashboard assets.
///
/// Under `--no-default-features` (without `embed-ui`), cleanly returns RFC 9457 `404 Not Found`
/// without requiring Node.js or `rust-embed`.
pub async fn serve_dashboard_fallback(method: Method, uri: Uri) -> Response {
    #[cfg(feature = "embed-ui")]
    {
        embedded::serve(&method, &uri)
    }
    #[cfg(not(feature = "embed-ui"))]
    {
        let _ = method;
        ProblemDetails::not_found(format!("route '{}' does not exist", uri.path()))
            .with_instance(uri.path())
            .into_response()
    }
}

// Keep unused imports quiet when `embed-ui` is disabled.
#[cfg(not(feature = "embed-ui"))]
const _: () = {
    let _ = (
        HeaderName::from_static,
        HeaderValue::from_static,
        StatusCode::OK,
        header::CONTENT_TYPE,
    );
};
