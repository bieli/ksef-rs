//! Error types.
//!
//! KSeF returns errors in two JSON shapes: the legacy `ExceptionResponse`
//! (`{"exception": {"exceptionDetailList": [...]}}`) and RFC 9457
//! *Problem Details* (`application/problem+json`). [`ApiError`] normalises both,
//! so callers can match on the numeric KSeF codes the same way for either shape.

use std::fmt;
use std::time::Duration;

use serde::Deserialize;

use crate::model::StatusInfo;

/// Convenience alias used across the crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// All errors produced by this crate.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The KSeF API answered with a non-success HTTP status.
    #[error("KSeF API error: {0}")]
    Api(Box<ApiError>),

    /// Transport-level failure (DNS, TLS, connection, timeout, ...).
    #[error("HTTP transport error: {0}")]
    Http(#[source] reqwest::Error),

    /// The response body could not be decoded.
    #[error("failed to decode KSeF response: {source}; body: {body}")]
    Decode {
        /// Underlying serde error.
        #[source]
        source: serde_json::Error,
        /// The (possibly truncated) raw body, for diagnostics. Redacted for
        /// responses that carry credentials.
        body: String,
    },

    /// An asynchronous KSeF operation (authentication, session, export, ...)
    /// finished with an error status code (`>= 300`).
    #[error("KSeF operation `{operation}` failed with status {} ({}){}", status.code, status.description, details_suffix(&status.details))]
    OperationFailed {
        /// Which operation failed, e.g. `"authentication"`.
        operation: &'static str,
        /// Status reported by KSeF.
        status: StatusInfo,
    },

    /// Polling an asynchronous operation did not reach a final state in time.
    #[error("timed out waiting for KSeF operation `{operation}` after {elapsed:?}")]
    Timeout {
        /// Which operation timed out.
        operation: &'static str,
        /// How long the client waited.
        elapsed: Duration,
    },

    /// An endpoint that needs an access token was called before authentication,
    /// or after both the access token and the refresh token expired.
    #[error("not authenticated: call one of the `authenticate_*` methods first")]
    NotAuthenticated,

    /// The KSeF public key needed for the given purpose was not found or has expired.
    #[error("no valid KSeF public key certificate for usage `{0}`")]
    NoPublicKey(&'static str),

    /// Cryptographic failure (bad key, bad certificate, decryption error, ...).
    #[error("cryptography error: {0}")]
    Crypto(String),

    /// Invalid argument passed by the caller (bad NIP, empty batch, ...).
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Data returned by KSeF failed an integrity check (e.g. SHA-256 mismatch).
    #[error("integrity check failed: {0}")]
    Integrity(String),

    /// Building a ZIP package failed.
    #[cfg(feature = "batch")]
    #[error("ZIP error: {0}")]
    Zip(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// I/O error while building a package.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

fn details_suffix(details: &[String]) -> String {
    if details.is_empty() { String::new() } else { format!(": {}", details.join("; ")) }
}

impl Error {
    /// Returns the [`ApiError`] if this is an API error.
    pub fn api_error(&self) -> Option<&ApiError> {
        match self {
            Self::Api(e) => Some(e),
            _ => None,
        }
    }

    /// HTTP status of an API error, if any.
    pub fn http_status(&self) -> Option<u16> {
        self.api_error().map(|e| e.status)
    }

    /// `true` if KSeF rejected the request because of rate limiting (HTTP 429).
    pub fn is_rate_limited(&self) -> bool {
        self.http_status() == Some(429)
    }

    /// `true` if any KSeF exception code in the error equals `code`.
    pub fn has_code(&self, code: i32) -> bool {
        self.api_error().is_some_and(|e| e.details.iter().any(|d| d.code == Some(code)))
    }
}

/// A normalised KSeF API error.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApiError {
    /// HTTP status code.
    pub status: u16,
    /// Short summary (Problem Details `title`, or the first exception description).
    pub title: Option<String>,
    /// Longer explanation (Problem Details `detail`).
    pub detail: Option<String>,
    /// KSeF-specific error entries (exception codes and descriptions).
    pub details: Vec<ApiErrorDetail>,
    /// KSeF reference number of the failed operation, if returned.
    pub reference_number: Option<String>,
    /// Trace id, useful when contacting KSeF support.
    pub trace_id: Option<String>,
    /// `Retry-After` hint (HTTP 429 / 503).
    pub retry_after: Option<Duration>,
    /// Raw response body (truncated to 4 KiB).
    pub raw_body: String,
}

/// One entry of the KSeF error list.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApiErrorDetail {
    /// Numeric KSeF code, e.g. `21405`.
    pub code: Option<i32>,
    /// Human readable description (usually Polish).
    pub description: Option<String>,
    /// Additional details.
    pub details: Vec<String>,
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HTTP {}", self.status)?;
        if let Some(t) = &self.title {
            write!(f, " {t}")?;
        }
        if let Some(d) = &self.detail {
            write!(f, ": {d}")?;
        }
        for d in &self.details {
            match (d.code, &d.description) {
                (Some(c), Some(desc)) => write!(f, " [{c}] {desc}")?,
                (Some(c), None) => write!(f, " [{c}]")?,
                (None, Some(desc)) => write!(f, " {desc}")?,
                (None, None) => {}
            }
            if !d.details.is_empty() {
                write!(f, " ({})", d.details.join("; "))?;
            }
        }
        if let Some(r) = &self.reference_number {
            write!(f, " (ref: {r})")?;
        }
        if let Some(t) = &self.trace_id {
            write!(f, " (trace: {t})")?;
        }
        Ok(())
    }
}

const MAX_RAW_BODY: usize = 4096;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExceptionResponse {
    exception: Option<ExceptionInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExceptionInfo {
    #[serde(default)]
    exception_detail_list: Vec<ExceptionDetails>,
    reference_number: Option<String>,
    service_code: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExceptionDetails {
    exception_code: Option<i32>,
    exception_description: Option<String>,
    #[serde(default)]
    details: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProblemDetails {
    title: Option<String>,
    detail: Option<String>,
    #[serde(default)]
    errors: Vec<ProblemError>,
    trace_id: Option<String>,
    reason_code: Option<String>,
    reference_number: Option<String>,
}

#[derive(Deserialize)]
struct ProblemError {
    code: Option<i32>,
    description: Option<String>,
    #[serde(default)]
    details: Option<Vec<String>>,
}

impl ApiError {
    /// Parses an error body of any shape KSeF produces. Never fails: unknown
    /// bodies are kept verbatim in [`ApiError::raw_body`].
    pub fn from_response(status: u16, body: &str, retry_after: Option<Duration>) -> Self {
        let raw_body = truncate(body, MAX_RAW_BODY);
        let mut err = Self {
            status,
            title: None,
            detail: None,
            details: Vec::new(),
            reference_number: None,
            trace_id: None,
            retry_after,
            raw_body,
        };

        if let Ok(ExceptionResponse { exception: Some(ex) }) = serde_json::from_str::<ExceptionResponse>(body) {
            err.reference_number = ex.reference_number;
            err.trace_id = ex.service_code;
            err.details = ex
                .exception_detail_list
                .into_iter()
                .map(|d| ApiErrorDetail {
                    code: d.exception_code,
                    description: d.exception_description,
                    details: d.details.unwrap_or_default(),
                })
                .collect();
            err.title = err.details.first().and_then(|d| d.description.clone());
            return err;
        }

        if let Ok(p) = serde_json::from_str::<ProblemDetails>(body)
            && (p.title.is_some() || p.detail.is_some() || !p.errors.is_empty())
        {
            err.title = p.title;
            err.detail = match (p.detail, p.reason_code) {
                (Some(d), Some(r)) => Some(format!("{d} (reason: {r})")),
                (d, r) => d.or(r),
            };
            err.trace_id = p.trace_id;
            err.reference_number = p.reference_number;
            err.details = p
                .errors
                .into_iter()
                .map(|e| ApiErrorDetail {
                    code: e.code,
                    description: e.description,
                    details: e.details.unwrap_or_default(),
                })
                .collect();
        }
        err
    }
}

pub(crate) fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

impl From<reqwest::Error> for Error {
    /// Drops the query string of the URL kept in the error: for pre-signed
    /// URLs it is a credential, and errors tend to end up in logs.
    fn from(mut e: reqwest::Error) -> Self {
        if let Some(url) = e.url_mut() {
            url.set_query(None);
        }
        Self::Http(e)
    }
}

impl From<ApiError> for Error {
    fn from(e: ApiError) -> Self {
        Self::Api(Box::new(e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_exception_response() {
        let body = r#"{"exception":{"exceptionDetailList":[{"exceptionCode":21405,"exceptionDescription":"Błąd walidacji danych wejściowych.","details":["Invalid NIP"]}],"referenceNumber":"20250101-EE-1","serviceCode":"abc","timestamp":"2025-01-01T00:00:00Z"}}"#;
        let e = ApiError::from_response(400, body, None);
        assert_eq!(e.status, 400);
        assert_eq!(e.details.len(), 1);
        assert_eq!(e.details[0].code, Some(21405));
        assert_eq!(e.details[0].details, vec!["Invalid NIP"]);
        assert_eq!(e.reference_number.as_deref(), Some("20250101-EE-1"));
        assert_eq!(e.title.as_deref(), Some("Błąd walidacji danych wejściowych."));
        let err: Error = e.into();
        assert!(err.has_code(21405));
        assert!(!err.has_code(1));
        assert_eq!(err.http_status(), Some(400));
        assert!(err.to_string().contains("21405"));
    }

    #[test]
    fn parses_problem_details() {
        let body = r#"{"title":"Bad Request","status":400,"instance":"/v2/x","detail":"Validation failed","errors":[{"code":21405,"description":"Błąd walidacji","details":["a","b"]}],"timestamp":"2025-01-01T00:00:00Z","traceId":"t-1"}"#;
        let e = ApiError::from_response(400, body, None);
        assert_eq!(e.title.as_deref(), Some("Bad Request"));
        assert_eq!(e.detail.as_deref(), Some("Validation failed"));
        assert_eq!(e.trace_id.as_deref(), Some("t-1"));
        assert_eq!(e.details[0].details, vec!["a", "b"]);
        let s = e.to_string();
        assert!(s.contains("HTTP 400") && s.contains("[21405]") && s.contains("trace: t-1"));
    }

    #[test]
    fn parses_forbidden_problem_with_reason() {
        let body = r#"{"title":"Forbidden","status":403,"detail":"No permission","reasonCode":"missing-permissions"}"#;
        let e = ApiError::from_response(403, body, None);
        assert_eq!(e.detail.as_deref(), Some("No permission (reason: missing-permissions)"));
    }

    #[test]
    fn keeps_unknown_bodies() {
        let e = ApiError::from_response(502, "<html>bad gateway</html>", Some(Duration::from_secs(3)));
        assert_eq!(e.details, []);
        assert_eq!(e.raw_body, "<html>bad gateway</html>");
        assert_eq!(e.retry_after, Some(Duration::from_secs(3)));
        assert_eq!(e.to_string(), "HTTP 502");
    }

    #[test]
    fn rate_limited_flag() {
        let err: Error = ApiError::from_response(429, "{}", None).into();
        assert!(err.is_rate_limited());
    }

    #[test]
    fn truncates_on_char_boundary() {
        let s = "ż".repeat(3000);
        let t = truncate(&s, 4095);
        assert!(t.ends_with('…'));
        assert!(t.len() <= 4095 + '…'.len_utf8());
    }

    #[test]
    fn operation_failed_message() {
        let err = Error::OperationFailed {
            operation: "authentication",
            status: StatusInfo {
                code: 450,
                description: "Błędny token".into(),
                details: vec!["Token nieaktywny".into()],
            },
        };
        assert_eq!(
            err.to_string(),
            "KSeF operation `authentication` failed with status 450 (Błędny token): Token nieaktywny"
        );
    }
}
