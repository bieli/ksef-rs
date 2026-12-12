//! API rate limits and context limits.

use serde::{Deserialize, Serialize};

use crate::Result;
use crate::client::KsefClient;

/// Allowed requests per second, minute and hour. KSeF reports `-1` for
/// "no limit"; [`RateLimit::second_limit`] and friends return it as `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RateLimit {
    /// Requests per second (`-1` = unlimited).
    pub per_second: i32,
    /// Requests per minute (`-1` = unlimited).
    pub per_minute: i32,
    /// Requests per hour (`-1` = unlimited).
    pub per_hour: i32,
}

impl RateLimit {
    /// Per-second limit, `None` if unlimited.
    pub fn second_limit(&self) -> Option<u32> {
        u32::try_from(self.per_second).ok()
    }

    /// Per-minute limit, `None` if unlimited.
    pub fn minute_limit(&self) -> Option<u32> {
        u32::try_from(self.per_minute).ok()
    }

    /// Per-hour limit, `None` if unlimited.
    pub fn hour_limit(&self) -> Option<u32> {
        u32::try_from(self.per_hour).ok()
    }
}

/// Effective rate limits per endpoint group (`GET /rate-limits`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(missing_docs)]
#[non_exhaustive]
pub struct RateLimits {
    pub online_session: RateLimit,
    pub online_session_close: RateLimit,
    pub batch_session: RateLimit,
    pub batch_session_close: RateLimit,
    pub invoice_send: RateLimit,
    pub invoice_status: RateLimit,
    pub session_list: RateLimit,
    pub session_invoice_list: RateLimit,
    pub session_misc: RateLimit,
    pub invoice_metadata: RateLimit,
    pub invoice_export: RateLimit,
    pub invoice_export_status: RateLimit,
    pub invoice_download: RateLimit,
    #[serde(default)]
    pub collective_identifier: Option<RateLimit>,
    pub other: RateLimit,
    #[serde(default)]
    pub anonymous: Option<RateLimit>,
    #[serde(default)]
    pub global: Option<RateLimit>,
}

/// Session size limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SessionLimits {
    /// Max invoice size (MB).
    #[serde(rename = "maxInvoiceSizeInMB")]
    pub max_invoice_size_mb: u32,
    /// Max invoice size with attachments (MB).
    #[serde(rename = "maxInvoiceWithAttachmentSizeInMB")]
    pub max_invoice_with_attachment_size_mb: u32,
    /// Max invoices per session.
    pub max_invoices: u32,
}

/// Limits of the current context (`GET /limits/context`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ContextLimits {
    /// Online sessions.
    pub online_session: SessionLimits,
    /// Batch sessions.
    pub batch_session: SessionLimits,
}

impl KsefClient {
    /// `GET /rate-limits`: rate limits that apply to the current context.
    pub async fn rate_limits(&self) -> Result<RateLimits> {
        self.send_json(self.get("/rate-limits")).await
    }

    /// `GET /limits/context`: session limits of the current context.
    pub async fn context_limits(&self) -> Result<ContextLimits> {
        self.send_json(self.get("/limits/context")).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_limits_names() {
        let json = r#"{"onlineSession":{"maxInvoiceSizeInMB":1,"maxInvoiceWithAttachmentSizeInMB":3,"maxInvoices":10000},"batchSession":{"maxInvoiceSizeInMB":1,"maxInvoiceWithAttachmentSizeInMB":3,"maxInvoices":10000},"tokens":{"maxTokens":5}}"#;
        let l: ContextLimits = serde_json::from_str(json).unwrap();
        assert_eq!(l.online_session.max_invoice_with_attachment_size_mb, 3);
    }

    #[test]
    fn unlimited_is_minus_one() {
        let r: RateLimit = serde_json::from_str(r#"{"perSecond":60,"perMinute":-1,"perHour":-1}"#).unwrap();
        assert_eq!(r.second_limit(), Some(60));
        assert_eq!(r.minute_limit(), None);
        assert_eq!(r.hour_limit(), None);
    }
}
