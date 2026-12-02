//! RFC 9457 `application/problem+json` error responses for the Operator API.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ma_core::validate::ValidationIssue;
use serde::{Deserialize, Serialize};

/// Media type mandated by RFC 9457 for machine-readable HTTP API errors.
pub const PROBLEM_JSON_CONTENT_TYPE: &str = "application/problem+json";

/// RFC 9457 Problem Details payload returned by all Operator API errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemDetails {
    /// URI reference identifying the problem type.
    #[serde(rename = "type")]
    pub problem_type: String,
    /// Short, human-readable summary of the problem type.
    pub title: String,
    /// HTTP status code for this occurrence of the problem.
    pub status: u16,
    /// Human-readable explanation specific to this occurrence.
    pub detail: String,
    /// Optional URI reference identifying the specific request or entity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// Optional structured validation diagnostics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<ValidationIssue>,
}

impl ProblemDetails {
    /// Creates a `400 Bad Request` problem response.
    #[must_use]
    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(
            "https://micro-agents.dev/problems/bad-request",
            "Bad Request",
            StatusCode::BAD_REQUEST,
            detail,
        )
    }

    /// Creates a `401 Unauthorized` problem response.
    #[must_use]
    pub fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(
            "https://micro-agents.dev/problems/unauthorized",
            "Unauthorized",
            StatusCode::UNAUTHORIZED,
            detail,
        )
    }

    /// Creates a `403 Forbidden` problem response.
    #[must_use]
    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self::new(
            "https://micro-agents.dev/problems/forbidden",
            "Forbidden",
            StatusCode::FORBIDDEN,
            detail,
        )
    }

    /// Creates a `404 Not Found` problem response.
    #[must_use]
    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(
            "https://micro-agents.dev/problems/not-found",
            "Not Found",
            StatusCode::NOT_FOUND,
            detail,
        )
    }

    /// Creates a `409 Conflict` problem response.
    #[must_use]
    pub fn conflict(detail: impl Into<String>) -> Self {
        Self::new(
            "https://micro-agents.dev/problems/conflict",
            "Conflict",
            StatusCode::CONFLICT,
            detail,
        )
    }

    /// Creates a `413 Payload Too Large` problem response.
    #[must_use]
    pub fn payload_too_large(detail: impl Into<String>) -> Self {
        Self::new(
            "https://micro-agents.dev/problems/payload-too-large",
            "Payload Too Large",
            StatusCode::PAYLOAD_TOO_LARGE,
            detail,
        )
    }

    /// Creates a `415 Unsupported Media Type` problem response.
    #[must_use]
    pub fn unsupported_media_type(detail: impl Into<String>) -> Self {
        Self::new(
            "https://micro-agents.dev/problems/unsupported-media-type",
            "Unsupported Media Type",
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            detail,
        )
    }

    /// Creates a `422 Unprocessable Entity` problem response with optional validation errors.
    #[must_use]
    pub fn unprocessable(detail: impl Into<String>, errors: Vec<ValidationIssue>) -> Self {
        let mut p = Self::new(
            "https://micro-agents.dev/problems/validation-failed",
            "Validation Failed",
            StatusCode::UNPROCESSABLE_ENTITY,
            detail,
        );
        p.errors = errors;
        p
    }

    /// Creates a `500 Internal Server Error` problem response.
    #[must_use]
    pub fn internal(detail: impl Into<String>) -> Self {
        Self::new(
            "https://micro-agents.dev/problems/internal-error",
            "Internal Server Error",
            StatusCode::INTERNAL_SERVER_ERROR,
            detail,
        )
    }

    /// Creates a `503 Service Unavailable` problem response.
    #[must_use]
    pub fn service_unavailable(detail: impl Into<String>) -> Self {
        Self::new(
            "https://micro-agents.dev/problems/service-unavailable",
            "Service Unavailable",
            StatusCode::SERVICE_UNAVAILABLE,
            detail,
        )
    }

    /// Attaches an `instance` URI reference to this problem payload.
    #[must_use]
    pub fn with_instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = Some(instance.into());
        self
    }

    fn new(problem_type: &str, title: &str, status: StatusCode, detail: impl Into<String>) -> Self {
        Self {
            problem_type: problem_type.to_owned(),
            title: title.to_owned(),
            status: status.as_u16(),
            detail: detail.into(),
            instance: None,
            errors: Vec::new(),
        }
    }
}

impl IntoResponse for ProblemDetails {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = serde_json::to_vec(&self).unwrap_or_else(|_| {
            br#"{"type":"about:blank","title":"Internal Server Error","status":500,"detail":"failed encoding problem details"}"#.to_vec()
        });
        let mut resp = (status, body).into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE),
        );
        resp
    }
}

/// Boxed [`ProblemDetails`] wrapper keeping HTTP handler `Result` error variants pointer-sized.
#[derive(Debug, Clone)]
pub struct ApiError(Box<ProblemDetails>);

/// Convenience result alias for Operator API handlers returning RFC 9457 errors.
pub type ApiResult<T> = Result<T, ApiError>;

impl From<ProblemDetails> for ApiError {
    fn from(problem: ProblemDetails) -> Self {
        Self(Box::new(problem))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (*self.0).into_response()
    }
}
