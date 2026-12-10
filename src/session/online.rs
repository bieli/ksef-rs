//! Online (interactive) sessions: one invoice per request.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::client::{KsefClient, PollingOptions, path_segment};
use crate::crypto::{FileMetadata, SymmetricKey};
use crate::model::{EncryptionInfo, FormCode};
use crate::security::PublicKeyUsage;
use crate::session::{SessionInvoice, SessionStatus};
use crate::{Error, Result};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OpenOnlineSessionRequest<'a> {
    form_code: &'a FormCode,
    encryption: EncryptionInfo,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OpenOnlineSessionResponse {
    reference_number: String,
    valid_until: DateTime<Utc>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SendInvoiceRequest<'a> {
    invoice_hash: String,
    invoice_size: u64,
    encrypted_invoice_hash: String,
    encrypted_invoice_size: u64,
    encrypted_invoice_content: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    offline_mode: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    hash_of_corrected_invoice: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendInvoiceResponse {
    reference_number: String,
}

/// Options for [`OnlineSession::send_invoice_with`].
#[derive(Debug, Clone, Default)]
pub struct SendInvoiceOptions<'a> {
    /// The invoice was issued offline (offline24, KSeF unavailability, ...).
    pub offline_mode: bool,
    /// For a *technical correction* of an offline invoice: SHA-256 (Base64)
    /// of the rejected original invoice.
    pub hash_of_corrected_invoice: Option<&'a str>,
}

/// Result of sending one invoice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentInvoice {
    /// Reference number of the invoice within the session.
    pub reference_number: String,
    /// SHA-256 (Base64) of the plain invoice XML. Keep it to match statuses
    /// and to build the QR verification link.
    pub invoice_hash: String,
}

/// An open online session.
///
/// Created with [`KsefClient::open_online_session`]. The session keeps the
/// AES key used to encrypt invoices; the key is wiped when the session is dropped.
#[derive(Debug)]
pub struct OnlineSession {
    client: KsefClient,
    reference_number: String,
    valid_until: DateTime<Utc>,
    key: SymmetricKey,
}

impl KsefClient {
    /// `POST /sessions/online`: opens an online session for the given schema.
    ///
    /// A fresh AES-256 key is generated and encrypted with the current MF
    /// public key (`SymmetricKeyEncryption`).
    pub async fn open_online_session(&self, form_code: FormCode) -> Result<OnlineSession> {
        let key = SymmetricKey::generate();
        let (cert, key_id) = self.encryption_certificate(PublicKeyUsage::SymmetricKeyEncryption).await?;
        let body = OpenOnlineSessionRequest {
            form_code: &form_code,
            encryption: key.to_encryption_info(&cert, Some(key_id))?,
        };
        let resp: OpenOnlineSessionResponse = self.send_json(self.post("/sessions/online").json(&body)?).await?;
        tracing::info!(session = %resp.reference_number, "opened KSeF online session");
        Ok(OnlineSession {
            client: self.clone(),
            reference_number: resp.reference_number,
            valid_until: resp.valid_until,
            key,
        })
    }
}

impl OnlineSession {
    /// Session reference number.
    pub fn reference_number(&self) -> &str {
        &self.reference_number
    }

    /// When KSeF closes the session automatically (12 h after opening).
    pub fn valid_until(&self) -> DateTime<Utc> {
        self.valid_until
    }

    /// Encrypts and sends one invoice (UTF-8 XML bytes).
    ///
    /// Sending is asynchronous: KSeF validates the invoice afterwards. Use
    /// [`Self::wait_for_invoice`] to get the KSeF number or the rejection reason.
    pub async fn send_invoice(&self, invoice_xml: &[u8]) -> Result<SentInvoice> {
        self.send_invoice_with(invoice_xml, &SendInvoiceOptions::default()).await
    }

    /// Like [`Self::send_invoice`] with options (offline mode, technical correction).
    pub async fn send_invoice_with(&self, invoice_xml: &[u8], options: &SendInvoiceOptions<'_>) -> Result<SentInvoice> {
        if invoice_xml.is_empty() {
            return Err(Error::InvalidInput("invoice XML must not be empty".into()));
        }
        let plain = FileMetadata::of(invoice_xml);
        let encrypted = self.key.encrypt(invoice_xml);
        let enc_meta = FileMetadata::of(&encrypted);
        let body = SendInvoiceRequest {
            invoice_hash: plain.hash.clone(),
            invoice_size: plain.size,
            encrypted_invoice_hash: enc_meta.hash,
            encrypted_invoice_size: enc_meta.size,
            encrypted_invoice_content: STANDARD.encode(&encrypted),
            offline_mode: options.offline_mode,
            hash_of_corrected_invoice: options.hash_of_corrected_invoice,
        };
        let path = format!("/sessions/online/{}/invoices", path_segment(&self.reference_number));
        let resp: SendInvoiceResponse = self.client.send_json(self.client.post(&path).json(&body)?).await?;
        Ok(SentInvoice { reference_number: resp.reference_number, invoice_hash: plain.hash })
    }

    /// Waits for the processing result of an invoice sent in this session.
    pub async fn wait_for_invoice(
        &self,
        sent: &SentInvoice,
        options: Option<PollingOptions>,
    ) -> Result<SessionInvoice> {
        self.client.wait_for_invoice(&self.reference_number, &sent.reference_number, options).await
    }

    /// Current session status.
    pub async fn status(&self) -> Result<SessionStatus> {
        self.client.session_status(&self.reference_number).await
    }

    /// `POST /sessions/online/{ref}/close`: closes the session, which starts
    /// generation of the collective UPO. Returns the session reference number,
    /// to use with [`KsefClient::wait_for_session`].
    pub async fn close(self) -> Result<String> {
        let path = format!("/sessions/online/{}/close", path_segment(&self.reference_number));
        self.client.send_empty(self.client.post(&path)).await?;
        tracing::info!(session = %self.reference_number, "closed KSeF online session");
        Ok(self.reference_number.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_request_omits_defaults() {
        let body = SendInvoiceRequest {
            invoice_hash: "h".into(),
            invoice_size: 1,
            encrypted_invoice_hash: "eh".into(),
            encrypted_invoice_size: 16,
            encrypted_invoice_content: "c".into(),
            offline_mode: false,
            hash_of_corrected_invoice: None,
        };
        assert_eq!(
            serde_json::to_value(&body).unwrap(),
            serde_json::json!({"invoiceHash":"h","invoiceSize":1,"encryptedInvoiceHash":"eh","encryptedInvoiceSize":16,"encryptedInvoiceContent":"c"})
        );
        let offline = SendInvoiceRequest { offline_mode: true, hash_of_corrected_invoice: Some("x"), ..body };
        let v = serde_json::to_value(&offline).unwrap();
        assert_eq!(v["offlineMode"], true);
        assert_eq!(v["hashOfCorrectedInvoice"], "x");
    }
}
