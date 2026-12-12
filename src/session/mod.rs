//! Sending invoices: online (interactive) and batch sessions, statuses and UPO.
//!
//! *UPO* (Urzędowe Poświadczenie Odbioru) is the official XML receipt that
//! proves an invoice was received by KSeF.

#[cfg(feature = "batch")]
pub mod batch;
pub mod online;

use std::collections::HashMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::client::{KsefClient, PollingOptions, path_segment};
use crate::model::{InvoicingMode, StatusInfo, null_as_default};
use crate::{Error, Result};

pub use online::{OnlineSession, SendInvoiceOptions};

/// Session type filter for [`KsefClient::list_sessions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SessionType {
    /// Interactive session.
    Online,
    /// Batch session.
    Batch,
}

/// Session status filter for [`KsefClient::list_sessions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SessionStatusFilter {
    /// Still open or processing.
    InProgress,
    /// Processed successfully.
    Succeeded,
    /// Failed.
    Failed,
    /// Cancelled.
    Cancelled,
}

/// One page of the UPO (large sessions produce several pages).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct UpoPage {
    /// UPO reference number.
    pub reference_number: String,
    /// Pre-signed download URL.
    pub download_url: String,
    /// When the URL expires.
    pub download_url_expiration_date: Timestamp,
}

/// UPO of a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Upo {
    /// Pages.
    pub pages: Vec<UpoPage>,
}

/// Status of a session (`GET /sessions/{referenceNumber}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SessionStatus {
    /// Status. Online: `100` open, `170` closed, `200` processed, `4xx` errors.
    /// Batch: `100` started, `150` processing, `200` processed, `4xx` errors.
    pub status: StatusInfo,
    /// Creation time.
    pub date_created: Timestamp,
    /// Last update.
    pub date_updated: Timestamp,
    /// Automatic close time.
    #[serde(default)]
    pub valid_until: Option<Timestamp>,
    /// Collective UPO, available after the session has been processed.
    #[serde(default)]
    pub upo: Option<Upo>,
    /// Number of invoices.
    #[serde(default)]
    pub invoice_count: Option<u32>,
    /// Successfully processed invoices.
    #[serde(default)]
    pub successful_invoice_count: Option<u32>,
    /// Rejected invoices.
    #[serde(default)]
    pub failed_invoice_count: Option<u32>,
}

/// Status of one invoice sent in a session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct InvoiceStatusInfo {
    /// `100` accepted, `150` processing, `200` success, `4xx` rejected
    /// (`440` duplicate, `450` semantic error, ...).
    pub code: i32,
    /// Description.
    pub description: String,
    /// Details (validation messages).
    #[serde(default, deserialize_with = "null_as_default")]
    pub details: Vec<String>,
    /// Extra data, e.g. `originalKsefNumber` for duplicates.
    #[serde(default, deserialize_with = "null_as_default")]
    pub extensions: HashMap<String, serde_json::Value>,
}

impl InvoiceStatusInfo {
    fn as_status(&self) -> StatusInfo {
        StatusInfo { code: self.code, description: self.description.clone(), details: self.details.clone() }
    }
}

/// An invoice sent in a session, with its processing status.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SessionInvoice {
    /// Position in the session.
    pub ordinal_number: u32,
    /// Invoice number (`P_2`).
    #[serde(default)]
    pub invoice_number: Option<String>,
    /// KSeF number, assigned on success.
    #[serde(default)]
    pub ksef_number: Option<String>,
    /// Reference number of the invoice in the session.
    pub reference_number: String,
    /// SHA-256 of the invoice XML (Base64).
    pub invoice_hash: String,
    /// File name inside a batch package.
    #[serde(default)]
    pub invoice_file_name: Option<String>,
    /// Acquisition date (legal receipt date).
    #[serde(default)]
    pub acquisition_date: Option<Timestamp>,
    /// When the invoice was received.
    pub invoicing_date: Timestamp,
    /// When it was permanently stored.
    #[serde(default)]
    pub permanent_storage_date: Option<Timestamp>,
    /// Pre-signed URL of the invoice UPO.
    #[serde(default)]
    pub upo_download_url: Option<String>,
    /// Expiry of `upo_download_url`.
    #[serde(default)]
    pub upo_download_url_expiration_date: Option<Timestamp>,
    /// Online or offline.
    #[serde(default)]
    pub invoicing_mode: Option<InvoicingMode>,
    /// Processing status.
    pub status: InvoiceStatusInfo,
}

/// A page of session invoices.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SessionInvoices {
    /// Pass back to get the next page.
    #[serde(default)]
    pub continuation_token: Option<String>,
    /// Invoices.
    pub invoices: Vec<SessionInvoice>,
}

/// Filters for [`KsefClient::list_sessions`].
#[derive(Debug, Clone, Default)]
pub struct SessionsQuery {
    /// Page size (10-1000).
    pub page_size: Option<u32>,
    /// Exact session reference number.
    pub reference_number: Option<String>,
    /// Created at or after.
    pub date_created_from: Option<Timestamp>,
    /// Created at or before.
    pub date_created_to: Option<Timestamp>,
    /// Closed at or after.
    pub date_closed_from: Option<Timestamp>,
    /// Closed at or before.
    pub date_closed_to: Option<Timestamp>,
    /// Status filter.
    pub statuses: Vec<SessionStatusFilter>,
    /// Continuation token from the previous page.
    pub continuation_token: Option<String>,
}

/// One session in a listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SessionSummary {
    /// Session reference number.
    pub reference_number: String,
    /// Status.
    pub status: StatusInfo,
    /// Creation time.
    pub date_created: Timestamp,
    /// Last update.
    pub date_updated: Timestamp,
    /// Automatic close time.
    #[serde(default)]
    pub valid_until: Option<Timestamp>,
    /// Invoices in the session.
    pub total_invoice_count: u32,
    /// Accepted invoices.
    pub successful_invoice_count: u32,
    /// Rejected invoices.
    pub failed_invoice_count: u32,
}

/// A page of sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SessionList {
    /// Pass back to get the next page.
    #[serde(default)]
    pub continuation_token: Option<String>,
    /// Sessions.
    pub sessions: Vec<SessionSummary>,
}

fn rfc3339(d: Timestamp) -> String {
    format!("{d:.3}")
}

impl KsefClient {
    /// `GET /sessions/{referenceNumber}`: session status (online or batch).
    pub async fn session_status(&self, session_reference: &str) -> Result<SessionStatus> {
        self.send_json(self.get(&format!("/sessions/{}", path_segment(session_reference)))).await
    }

    /// Waits until the session has been fully processed (status `200`) and
    /// its collective UPO is available.
    ///
    /// # Errors
    /// [`Error::OperationFailed`] if the session ends in an error state
    /// (e.g. `445`: no valid invoices), or [`Error::Timeout`].
    pub async fn wait_for_session(
        &self,
        session_reference: &str,
        options: Option<PollingOptions>,
    ) -> Result<SessionStatus> {
        let mut fetch = || self.session_status(session_reference);
        self.poll_until("session processing", options, &mut fetch, |s: &SessionStatus| {
            if s.status.is_failure() {
                return Err(Error::OperationFailed { operation: "session processing", status: s.status.clone() });
            }
            Ok(s.status.is_success() && s.upo.as_ref().is_some_and(|u| !u.pages.is_empty()))
        })
        .await
    }

    /// `GET /sessions`: lists sessions of the current context.
    pub async fn list_sessions(&self, session_type: SessionType, query: &SessionsQuery) -> Result<SessionList> {
        let mut req = self
            .get("/sessions")
            .query(
                "sessionType",
                match session_type {
                    SessionType::Online => "Online",
                    SessionType::Batch => "Batch",
                },
            )
            .query_opt("pageSize", query.page_size)
            .query_opt("referenceNumber", query.reference_number.as_deref())
            .query_opt("dateCreatedFrom", query.date_created_from.map(rfc3339))
            .query_opt("dateCreatedTo", query.date_created_to.map(rfc3339))
            .query_opt("dateClosedFrom", query.date_closed_from.map(rfc3339))
            .query_opt("dateClosedTo", query.date_closed_to.map(rfc3339))
            .header_opt("x-continuation-token", query.continuation_token.as_deref());
        for s in &query.statuses {
            req = req.query(
                "statuses",
                match s {
                    SessionStatusFilter::InProgress => "InProgress",
                    SessionStatusFilter::Succeeded => "Succeeded",
                    SessionStatusFilter::Failed => "Failed",
                    SessionStatusFilter::Cancelled => "Cancelled",
                },
            );
        }
        self.send_json(req).await
    }

    /// `GET /sessions/{ref}/invoices`: invoices of a session (paged).
    pub async fn session_invoices(
        &self,
        session_reference: &str,
        page_size: Option<u32>,
        continuation_token: Option<&str>,
    ) -> Result<SessionInvoices> {
        let req = self
            .get(&format!("/sessions/{}/invoices", path_segment(session_reference)))
            .query_opt("pageSize", page_size)
            .header_opt("x-continuation-token", continuation_token);
        self.send_json(req).await
    }

    /// `GET /sessions/{ref}/invoices/failed`: rejected invoices of a session (paged).
    pub async fn session_failed_invoices(
        &self,
        session_reference: &str,
        page_size: Option<u32>,
        continuation_token: Option<&str>,
    ) -> Result<SessionInvoices> {
        let req = self
            .get(&format!("/sessions/{}/invoices/failed", path_segment(session_reference)))
            .query_opt("pageSize", page_size)
            .header_opt("x-continuation-token", continuation_token);
        self.send_json(req).await
    }

    /// `GET /sessions/{ref}/invoices/{invoiceRef}`: status of one invoice.
    pub async fn session_invoice_status(
        &self,
        session_reference: &str,
        invoice_reference: &str,
    ) -> Result<SessionInvoice> {
        let path =
            format!("/sessions/{}/invoices/{}", path_segment(session_reference), path_segment(invoice_reference));
        self.send_json(self.get(&path)).await
    }

    /// Waits until an invoice is processed and returns it (with its KSeF number).
    ///
    /// # Errors
    /// [`Error::OperationFailed`] when KSeF rejects the invoice; the status
    /// details hold the validation messages.
    pub async fn wait_for_invoice(
        &self,
        session_reference: &str,
        invoice_reference: &str,
        options: Option<PollingOptions>,
    ) -> Result<SessionInvoice> {
        let mut fetch = || self.session_invoice_status(session_reference, invoice_reference);
        self.poll_until("invoice processing", options, &mut fetch, |inv: &SessionInvoice| {
            let status = inv.status.as_status();
            if status.is_failure() {
                return Err(Error::OperationFailed { operation: "invoice processing", status });
            }
            Ok(status.is_success())
        })
        .await
    }

    /// `GET /sessions/{ref}/invoices/{invoiceRef}/upo`: UPO XML of one invoice.
    pub async fn invoice_upo(&self, session_reference: &str, invoice_reference: &str) -> Result<String> {
        let path =
            format!("/sessions/{}/invoices/{}/upo", path_segment(session_reference), path_segment(invoice_reference));
        self.send_text(self.get(&path).accept("application/xml")).await
    }

    /// `GET /sessions/{ref}/invoices/ksef/{ksefNumber}/upo`: UPO XML of one invoice by KSeF number.
    pub async fn invoice_upo_by_ksef_number(&self, session_reference: &str, ksef_number: &str) -> Result<String> {
        let path =
            format!("/sessions/{}/invoices/ksef/{}/upo", path_segment(session_reference), path_segment(ksef_number));
        self.send_text(self.get(&path).accept("application/xml")).await
    }

    /// `GET /sessions/{ref}/upo/{upoRef}`: one page of the collective session UPO.
    pub async fn session_upo(&self, session_reference: &str, upo_reference: &str) -> Result<String> {
        let path = format!("/sessions/{}/upo/{}", path_segment(session_reference), path_segment(upo_reference));
        self.send_text(self.get(&path).accept("application/xml")).await
    }

    /// Downloads a UPO from a pre-signed URL (e.g. [`UpoPage::download_url`]).
    pub async fn download_upo(&self, url: &str) -> Result<String> {
        self.send_text(self.request_absolute(reqwest::Method::GET, url)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_invoice_from_api_sample() {
        let json = r#"{"ordinalNumber":1,"invoiceNumber":"FV/1","ksefNumber":"5265877635-20250826-0100001AF629-AF","referenceNumber":"20250826-EE-1","invoiceHash":"mkht+3m5trnfxlTYhq3QFn74LkEO69MFNlsMAkCDSPA=","invoicingDate":"2025-08-26T10:00:00.123+00:00","status":{"code":440,"description":"Duplikat faktury","details":null,"extensions":{"originalKsefNumber":"X"}}}"#;
        let inv: SessionInvoice = serde_json::from_str(json).unwrap();
        assert_eq!(inv.status.code, 440);
        assert_eq!(inv.status.extensions["originalKsefNumber"], "X");
        assert!(inv.status.as_status().is_failure());
    }

    #[test]
    fn session_status_with_upo() {
        let json = r#"{"status":{"code":200,"description":"Sesja interaktywna przetworzona pomyślnie"},"dateCreated":"2025-01-01T00:00:00Z","dateUpdated":"2025-01-01T00:01:00Z","upo":{"pages":[{"referenceNumber":"U-1","downloadUrl":"https://x/upo","downloadUrlExpirationDate":"2025-01-02T00:00:00Z"}]},"invoiceCount":1,"successfulInvoiceCount":1,"failedInvoiceCount":0}"#;
        let s: SessionStatus = serde_json::from_str(json).unwrap();
        assert_eq!(s.upo.unwrap().pages[0].reference_number, "U-1");
    }
}
