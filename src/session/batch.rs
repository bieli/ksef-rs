//! Batch sessions: many invoices in one ZIP package (feature `batch`, enabled by default).
//!
//! The flow is:
//! 1. Build a ZIP with [`BatchPackage::from_invoices`].
//! 2. [`KsefClient::open_batch_session`] splits it into parts (at most 100 MB
//!    each before encryption), encrypts every part and registers the package.
//! 3. [`BatchSession::upload_parts`] uploads the parts to the pre-signed URLs.
//! 4. [`BatchSession::close`] starts processing.
//!
//! [`KsefClient::send_batch`] runs steps 2-4 in one call.

use std::collections::HashMap;
use std::io::{Cursor, Write as _};

use bytes::Bytes;
use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::client::{KsefClient, path_segment};
use crate::crypto::{FileMetadata, SymmetricKey};
use crate::model::{CompressionType, EncryptionInfo, FormCode};
use crate::security::PublicKeyUsage;
use crate::{Error, Result};

/// Maximum size of one part before encryption (100 MB, as defined by KSeF).
pub const MAX_PART_SIZE: usize = 100_000_000;
/// Maximum number of parts.
pub const MAX_PARTS: usize = 50;
/// Maximum package size (5 GB).
pub const MAX_PACKAGE_SIZE: u64 = 5_000_000_000;

/// A ZIP package of invoices.
#[derive(Debug, Clone)]
pub struct BatchPackage {
    zip: Vec<u8>,
    invoices: Vec<PackagedInvoice>,
}

/// An invoice inside a [`BatchPackage`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PackagedInvoice {
    /// File name inside the ZIP.
    pub file_name: String,
    /// SHA-256 (Base64) of the invoice XML. KSeF reports statuses by this hash.
    pub invoice_hash: String,
}

impl BatchPackage {
    /// Builds a ZIP package from `(file name, invoice XML)` pairs.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] for an empty list or duplicate names, and
    /// [`Error::Zip`] if compression fails.
    pub fn from_invoices<N, D, I>(invoices: I) -> Result<Self>
    where
        I: IntoIterator<Item = (N, D)>,
        N: Into<String>,
        D: AsRef<[u8]>,
    {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        let mut listed = Vec::new();
        let mut names = std::collections::HashSet::new();
        for (name, data) in invoices {
            let name = name.into();
            if !names.insert(name.clone()) {
                return Err(Error::InvalidInput(format!("duplicate file name `{name}` in batch package")));
            }
            writer.start_file(name.as_str(), options).map_err(|e| Error::Zip(e.into()))?;
            writer.write_all(data.as_ref())?;
            listed.push(PackagedInvoice { file_name: name, invoice_hash: crate::crypto::sha256_base64(data.as_ref()) });
        }
        if listed.is_empty() {
            return Err(Error::InvalidInput("batch package must contain at least one invoice".into()));
        }
        let zip = writer.finish().map_err(|e| Error::Zip(e.into()))?.into_inner();
        Ok(Self { zip, invoices: listed })
    }

    /// Wraps a ZIP file you built yourself.
    pub fn from_zip(zip: Vec<u8>) -> Self {
        Self { zip, invoices: Vec::new() }
    }

    /// The ZIP bytes.
    pub fn zip_bytes(&self) -> &[u8] {
        &self.zip
    }

    /// Invoices added with [`Self::from_invoices`] (empty for [`Self::from_zip`]).
    pub fn invoices(&self) -> &[PackagedInvoice] {
        &self.invoices
    }
}

/// Options for batch sessions.
#[derive(Debug, Clone)]
pub struct BatchOptions {
    /// Invoices were issued in offline mode.
    pub offline_mode: bool,
    /// Maximum part size before encryption (≤ [`MAX_PART_SIZE`]).
    pub max_part_size: usize,
}

impl Default for BatchOptions {
    fn default() -> Self {
        Self { offline_mode: false, max_part_size: MAX_PART_SIZE }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OpenBatchSessionRequest<'a> {
    form_code: &'a FormCode,
    batch_file: BatchFileInfo,
    encryption: EncryptionInfo,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    offline_mode: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BatchFileInfo {
    file_size: u64,
    file_hash: String,
    compression_type: CompressionType,
    file_parts: Vec<BatchFilePartInfo>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BatchFilePartInfo {
    ordinal_number: u32,
    file_size: u64,
    file_hash: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OpenBatchSessionResponse {
    reference_number: String,
    part_upload_requests: Vec<PartUploadRequest>,
}

/// Where and how to upload one part (returned by KSeF).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PartUploadRequest {
    /// Part number (1-based).
    pub ordinal_number: u32,
    /// HTTP method (usually `PUT`).
    pub method: String,
    /// Pre-signed upload URL.
    pub url: String,
    /// Headers that must be sent with the upload.
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

/// An opened batch session with encrypted parts ready for upload.
#[derive(Debug)]
pub struct BatchSession {
    client: KsefClient,
    reference_number: String,
    parts: Vec<(Bytes, PartUploadRequest)>,
}

/// Splits `data` into `ceil(len / max)` parts of nearly equal size.
pub(crate) fn split_parts(data: &[u8], max_part_size: usize) -> Vec<&[u8]> {
    if data.is_empty() {
        return Vec::new();
    }
    let count = data.len().div_ceil(max_part_size);
    let size = data.len().div_ceil(count);
    data.chunks(size).collect()
}

impl KsefClient {
    /// `POST /sessions/batch`: registers a package and prepares its encrypted parts.
    pub async fn open_batch_session(
        &self,
        form_code: FormCode,
        package: &BatchPackage,
        options: &BatchOptions,
    ) -> Result<BatchSession> {
        let zip = package.zip_bytes();
        if zip.is_empty() {
            return Err(Error::InvalidInput("batch package is empty".into()));
        }
        if zip.len() as u64 > MAX_PACKAGE_SIZE {
            return Err(Error::InvalidInput(format!("batch package exceeds {MAX_PACKAGE_SIZE} bytes")));
        }
        if options.max_part_size == 0 || options.max_part_size > MAX_PART_SIZE {
            return Err(Error::InvalidInput(format!("max_part_size must be between 1 and {MAX_PART_SIZE}")));
        }
        let raw_parts = split_parts(zip, options.max_part_size);
        if raw_parts.len() > MAX_PARTS {
            return Err(Error::InvalidInput(format!(
                "package needs {} parts, KSeF allows {MAX_PARTS}",
                raw_parts.len()
            )));
        }

        let key = SymmetricKey::generate();
        let (cert, key_id) = self.encryption_certificate(PublicKeyUsage::SymmetricKeyEncryption).await?;
        let encrypted: Vec<Bytes> = raw_parts.iter().map(|p| key.encrypt(p).into()).collect();
        let whole = FileMetadata::of(zip);
        let body = OpenBatchSessionRequest {
            form_code: &form_code,
            batch_file: BatchFileInfo {
                file_size: whole.size,
                file_hash: whole.hash,
                compression_type: CompressionType::Zip,
                file_parts: encrypted
                    .iter()
                    .zip(1u32..)
                    .map(|(p, n)| {
                        let m = FileMetadata::of(p);
                        BatchFilePartInfo { ordinal_number: n, file_size: m.size, file_hash: m.hash }
                    })
                    .collect(),
            },
            encryption: key.to_encryption_info(&cert, Some(key_id))?,
            offline_mode: options.offline_mode,
        };
        let resp: OpenBatchSessionResponse = self.send_json(self.post("/sessions/batch").json(&body)?).await?;

        let mut uploads: HashMap<u32, PartUploadRequest> =
            resp.part_upload_requests.into_iter().map(|u| (u.ordinal_number, u)).collect();
        let mut parts = Vec::with_capacity(encrypted.len());
        for (data, n) in encrypted.into_iter().zip(1u32..) {
            let upload = uploads
                .remove(&n)
                .ok_or_else(|| Error::Integrity(format!("KSeF returned no upload URL for part {n}")))?;
            parts.push((data, upload));
        }
        tracing::info!(session = %resp.reference_number, parts = parts.len(), "opened KSeF batch session");
        Ok(BatchSession { client: self.clone(), reference_number: resp.reference_number, parts })
    }

    /// Opens a batch session, uploads all parts and closes it.
    /// Returns the session reference number (see [`KsefClient::wait_for_session`]).
    pub async fn send_batch(
        &self,
        form_code: FormCode,
        package: &BatchPackage,
        options: &BatchOptions,
    ) -> Result<String> {
        let session = self.open_batch_session(form_code, package, options).await?;
        session.upload_parts().await?;
        session.close().await
    }
}

impl BatchSession {
    /// Session reference number.
    pub fn reference_number(&self) -> &str {
        &self.reference_number
    }

    /// Number of parts.
    pub fn part_count(&self) -> usize {
        self.parts.len()
    }

    /// Uploads every encrypted part to its pre-signed URL, in order.
    pub async fn upload_parts(&self) -> Result<()> {
        for (data, upload) in &self.parts {
            let method = Method::from_bytes(upload.method.as_bytes())
                .map_err(|_| Error::Integrity(format!("invalid upload method `{}`", upload.method)))?;
            let mut req = self.client.request_absolute(method, &upload.url);
            for (k, v) in &upload.headers {
                req = req.header_dyn(k, v);
            }
            req = req.bytes(data.clone(), "application/octet-stream");
            self.client.send_empty(req).await?;
            tracing::debug!(session = %self.reference_number, part = upload.ordinal_number, "uploaded batch part");
        }
        Ok(())
    }

    /// `POST /sessions/batch/{ref}/close`: starts processing of the uploaded package.
    pub async fn close(self) -> Result<String> {
        let path = format!("/sessions/batch/{}/close", path_segment(&self.reference_number));
        self.client.send_empty(self.client.post(&path)).await?;
        Ok(self.reference_number)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_evenly() {
        let data = vec![0u8; 250];
        let parts = split_parts(&data, 100);
        assert_eq!(parts.iter().map(|p| p.len()).collect::<Vec<_>>(), vec![84, 84, 82]);
        assert_eq!(split_parts(&data, 1000).len(), 1);
        assert_eq!(split_parts(&data, 250).len(), 1);
        assert_eq!(split_parts(&data, 249).len(), 2);
        assert_eq!(split_parts(&[], 10), Vec::<&[u8]>::new());
        assert_eq!(split_parts(&data, 1).len(), 250);
    }

    #[test]
    fn builds_zip_with_hashes() {
        let pkg = BatchPackage::from_invoices([("a.xml", b"<a/>".as_slice()), ("b.xml", b"<b/>".as_slice())]).unwrap();
        assert_eq!(pkg.invoices().len(), 2);
        assert_eq!(pkg.invoices()[0].invoice_hash, crate::crypto::sha256_base64(b"<a/>"));
        let mut archive = zip::ZipArchive::new(Cursor::new(pkg.zip_bytes().to_vec())).unwrap();
        let mut content = String::new();
        std::io::Read::read_to_string(&mut archive.by_name("b.xml").unwrap(), &mut content).unwrap();
        assert_eq!(content, "<b/>");
    }

    #[test]
    fn rejects_empty_and_duplicates() {
        assert!(BatchPackage::from_invoices(Vec::<(String, Vec<u8>)>::new()).is_err());
        assert!(BatchPackage::from_invoices([("a.xml", "1"), ("a.xml", "2")]).is_err());
    }
}
