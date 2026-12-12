//! Downloading invoices: by KSeF number, metadata queries and asynchronous exports.

use jiff::Timestamp;
use jiff::civil::Date;
use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::client::{KsefClient, PollingOptions, path_segment};
use crate::crypto::{FileMetadata, SymmetricKey};
use crate::model::{CompressionType, FormCode, InvoicingMode, SortOrder, StatusInfo};
use crate::security::PublicKeyUsage;
use crate::{Error, Result};

/// Your role on the invoices you query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SubjectType {
    /// Seller (Podmiot1): invoices you **issued**.
    Subject1,
    /// Buyer (Podmiot2): invoices you **received**.
    Subject2,
    /// Third party (Podmiot3), e.g. a payer or recipient.
    Subject3,
    /// Authorised subject (e.g. a tax representative).
    SubjectAuthorized,
}

/// Which date the [`DateRange`] filters on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DateType {
    /// Issue date (`P_1`).
    Issue,
    /// Date KSeF received the invoice.
    Invoicing,
    /// Date of permanent storage. Recommended for incremental downloads.
    PermanentStorage,
}

/// Date range filter. KSeF allows at most 3 months per query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DateRange {
    /// Date type.
    pub date_type: DateType,
    /// Start (inclusive).
    pub from: Timestamp,
    /// End (inclusive). `None` means "now".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<Timestamp>,
    /// Limit results to invoices below the permanent-storage high-water mark
    /// (guarantees no invoice is missed in incremental synchronisation).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restrict_to_permanent_storage_hwm_date: Option<bool>,
}

impl DateRange {
    /// A range on `date_type` from `from` to `to`.
    pub fn new(date_type: DateType, from: Timestamp, to: Option<Timestamp>) -> Self {
        Self { date_type, from, to, restrict_to_permanent_storage_hwm_date: None }
    }
}

/// Amount type for [`AmountFilter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum AmountType {
    /// Gross.
    Brutto,
    /// Net.
    Netto,
    /// VAT.
    Vat,
}

/// Amount range filter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AmountFilter {
    /// Which amount.
    #[serde(rename = "type")]
    pub amount_type: AmountType,
    /// Minimum.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<f64>,
    /// Maximum.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<f64>,
}

/// Buyer identifier type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum BuyerIdentifierType {
    /// Polish NIP.
    Nip,
    /// EU VAT number.
    VatUe,
    /// Other identifier.
    Other,
    /// No identifier.
    None,
    /// Value added to the API later.
    #[serde(other)]
    Unknown,
}

/// Buyer identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuyerIdentifier {
    /// Type.
    #[serde(rename = "type")]
    pub identifier_type: BuyerIdentifierType,
    /// Value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// Invoice kind (`RodzajFaktury`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum InvoiceType {
    /// Basic VAT invoice.
    Vat,
    /// Advance payment invoice.
    Zal,
    /// Correction.
    Kor,
    /// Settlement invoice.
    Roz,
    /// Simplified invoice.
    Upr,
    /// Correction of an advance invoice.
    KorZal,
    /// Correction of a settlement invoice.
    KorRoz,
    /// Peppol VAT invoice.
    VatPef,
    /// Peppol VAT invoice (special).
    VatPefSp,
    /// Peppol correction.
    KorPef,
    /// VAT RR invoice.
    VatRr,
    /// VAT RR correction.
    KorVatRr,
    /// Value added to the API later.
    #[serde(other)]
    Unknown,
}

/// Document family filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[allow(clippy::upper_case_acronyms)]
#[non_exhaustive]
pub enum FormType {
    /// FA invoices.
    FA,
    /// Peppol invoices.
    PEF,
    /// VAT RR invoices.
    #[serde(rename = "FA_RR")]
    FaRr,
}

/// Filters for metadata queries and exports.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InvoiceQueryFilters {
    /// Your role.
    pub subject_type: SubjectType,
    /// Date range (required).
    pub date_range: DateRange,
    /// Exact KSeF number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ksef_number: Option<String>,
    /// Invoice number (`P_2`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invoice_number: Option<String>,
    /// Amount range.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<AmountFilter>,
    /// Seller NIP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seller_nip: Option<String>,
    /// Buyer identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub buyer_identifier: Option<BuyerIdentifier>,
    /// ISO 4217 currency codes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub currency_codes: Vec<String>,
    /// Online/offline.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invoicing_mode: Option<InvoicingMode>,
    /// Self-billing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_self_invoicing: Option<bool>,
    /// Document family.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub form_type: Option<FormType>,
    /// Invoice kinds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invoice_types: Vec<InvoiceType>,
    /// Has attachment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_attachment: Option<bool>,
}

impl InvoiceQueryFilters {
    /// Filters with only the required fields set.
    pub fn new(subject_type: SubjectType, date_range: DateRange) -> Self {
        Self {
            subject_type,
            date_range,
            ksef_number: None,
            invoice_number: None,
            amount: None,
            seller_nip: None,
            buyer_identifier: None,
            currency_codes: Vec::new(),
            invoicing_mode: None,
            is_self_invoicing: None,
            form_type: None,
            invoice_types: Vec::new(),
            has_attachment: None,
        }
    }
}

/// Paging for [`KsefClient::query_invoice_metadata`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Page {
    /// Page index (0-based).
    pub offset: Option<u32>,
    /// Page size (10-250).
    pub size: Option<u32>,
    /// Sort order.
    pub sort_order: Option<SortOrder>,
}

/// Seller in invoice metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct MetadataSeller {
    /// NIP.
    pub nip: String,
    /// Name.
    #[serde(default)]
    pub name: Option<String>,
}

/// Buyer in invoice metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct MetadataBuyer {
    /// Identifier.
    pub identifier: BuyerIdentifier,
    /// Name.
    #[serde(default)]
    pub name: Option<String>,
}

/// Identifier of a third party or authorised subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SubjectIdentifier {
    /// Type (`Nip`, `InternalId`, `VatUe`, `Other`, `None`).
    #[serde(rename = "type")]
    pub identifier_type: String,
    /// Value.
    #[serde(default)]
    pub value: Option<String>,
}

/// A third party (Podmiot3) in invoice metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct MetadataThirdSubject {
    /// Identifier.
    pub identifier: SubjectIdentifier,
    /// Name.
    #[serde(default)]
    pub name: Option<String>,
    /// Role code from the FA schema.
    pub role: i32,
}

/// The authorised subject in invoice metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct MetadataAuthorizedSubject {
    /// NIP.
    pub nip: String,
    /// Name.
    #[serde(default)]
    pub name: Option<String>,
    /// Role code.
    pub role: i32,
}

/// Metadata of one invoice.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct InvoiceMetadata {
    /// KSeF number.
    pub ksef_number: String,
    /// Invoice number (`P_2`).
    pub invoice_number: String,
    /// Issue date (`P_1`).
    pub issue_date: Date,
    /// When KSeF received it.
    pub invoicing_date: Timestamp,
    /// Acquisition date.
    pub acquisition_date: Timestamp,
    /// Permanent storage date.
    pub permanent_storage_date: Timestamp,
    /// Seller.
    pub seller: MetadataSeller,
    /// Buyer.
    pub buyer: MetadataBuyer,
    /// Net amount.
    pub net_amount: f64,
    /// Gross amount.
    pub gross_amount: f64,
    /// VAT amount.
    pub vat_amount: f64,
    /// Currency.
    pub currency: String,
    /// Online/offline.
    pub invoicing_mode: InvoicingMode,
    /// Invoice kind.
    pub invoice_type: InvoiceType,
    /// Schema.
    pub form_code: FormCode,
    /// Self-billing.
    pub is_self_invoicing: bool,
    /// Has attachment.
    pub has_attachment: bool,
    /// SHA-256 (Base64) of the invoice XML.
    pub invoice_hash: String,
    /// For technical corrections: hash of the corrected invoice.
    #[serde(default)]
    pub hash_of_corrected_invoice: Option<String>,
    /// Third parties.
    #[serde(default)]
    pub third_subjects: Vec<MetadataThirdSubject>,
    /// Authorised subject.
    #[serde(default)]
    pub authorized_subject: Option<MetadataAuthorizedSubject>,
}

/// Result page of [`KsefClient::query_invoice_metadata`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct InvoiceMetadataPage {
    /// More pages are available.
    pub has_more: bool,
    /// The result was truncated (narrow the date range and query again).
    pub is_truncated: bool,
    /// Permanent-storage high-water mark.
    #[serde(default)]
    pub permanent_storage_hwm_date: Option<Timestamp>,
    /// Invoices.
    pub invoices: Vec<InvoiceMetadata>,
}

/// Options for [`KsefClient::start_invoice_export`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ExportOptions {
    /// Export only metadata (`_metadata.json`), without invoice XML files.
    pub only_metadata: bool,
    /// Package compression.
    pub compression_type: Option<CompressionType>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InvoiceExportRequest<'a> {
    encryption: crate::model::EncryptionInfo,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    only_metadata: bool,
    filters: &'a InvoiceQueryFilters,
    #[serde(skip_serializing_if = "Option::is_none")]
    compression_type: Option<CompressionType>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExportResponse {
    reference_number: String,
}

/// A started export. Keep the key: you need it to decrypt the parts.
#[derive(Debug)]
pub struct InvoiceExport {
    /// Export reference number.
    pub reference_number: String,
    /// Key that KSeF uses to encrypt the package parts.
    pub key: SymmetricKey,
}

/// One downloadable part of an export package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct InvoicePackagePart {
    /// Part number.
    pub ordinal_number: u32,
    /// File name.
    pub part_name: String,
    /// HTTP method to use.
    pub method: String,
    /// Pre-signed download URL.
    pub url: String,
    /// Size after decryption.
    pub part_size: u64,
    /// SHA-256 after decryption.
    pub part_hash: String,
    /// Size of the encrypted download.
    pub encrypted_part_size: u64,
    /// SHA-256 of the encrypted download.
    pub encrypted_part_hash: String,
    /// URL expiry.
    pub expiration_date: Timestamp,
}

/// The export package description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct InvoicePackage {
    /// Number of invoices.
    pub invoice_count: u64,
    /// Total size.
    pub size: u64,
    /// Parts (concatenate them in order after decryption).
    pub parts: Vec<InvoicePackagePart>,
    /// Truncated because of limits: run another export from the `last_*` date.
    pub is_truncated: bool,
    /// Last issue date included.
    #[serde(default)]
    pub last_issue_date: Option<Date>,
    /// Last invoicing date included.
    #[serde(default)]
    pub last_invoicing_date: Option<Timestamp>,
    /// Last permanent storage date included.
    #[serde(default)]
    pub last_permanent_storage_date: Option<Timestamp>,
    /// High-water mark.
    #[serde(default)]
    pub permanent_storage_hwm_date: Option<Timestamp>,
    /// Compression.
    pub compression_type: CompressionType,
}

/// Status of an export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct InvoiceExportStatus {
    /// `100` in progress, `200` done, `210` expired, `4xx`/`5xx` errors.
    pub status: StatusInfo,
    /// Completion time.
    #[serde(default)]
    pub completed_date: Option<Timestamp>,
    /// Package expiry.
    #[serde(default)]
    pub package_expiration_date: Option<Timestamp>,
    /// The package, once ready.
    #[serde(default)]
    pub package: Option<InvoicePackage>,
}

impl KsefClient {
    /// `GET /invoices/ksef/{ksefNumber}`: downloads one invoice XML.
    pub async fn get_invoice(&self, ksef_number: &str) -> Result<String> {
        let path = format!("/invoices/ksef/{}", path_segment(ksef_number));
        self.send_text(self.get(&path).accept("application/xml")).await
    }

    /// `POST /invoices/query/metadata`: searches invoice metadata (synchronous, paged).
    pub async fn query_invoice_metadata(
        &self,
        filters: &InvoiceQueryFilters,
        page: Page,
    ) -> Result<InvoiceMetadataPage> {
        let req = self
            .post("/invoices/query/metadata")
            .query_opt("pageOffset", page.offset)
            .query_opt("pageSize", page.size)
            .query_opt("sortOrder", page.sort_order.map(SortOrder::as_str))
            .json(filters)?;
        self.send_json(req).await
    }

    /// `POST /invoices/exports`: starts an asynchronous export of invoices
    /// matching `filters`, encrypted with a freshly generated key.
    pub async fn start_invoice_export(
        &self,
        filters: &InvoiceQueryFilters,
        options: ExportOptions,
    ) -> Result<InvoiceExport> {
        let key = SymmetricKey::generate();
        let (cert, key_id) = self.encryption_certificate(PublicKeyUsage::SymmetricKeyEncryption).await?;
        let body = InvoiceExportRequest {
            encryption: key.to_encryption_info(&cert, Some(key_id))?,
            only_metadata: options.only_metadata,
            filters,
            compression_type: options.compression_type,
        };
        let resp: ExportResponse = self.send_json(self.post("/invoices/exports").json(&body)?).await?;
        Ok(InvoiceExport { reference_number: resp.reference_number, key })
    }

    /// `GET /invoices/exports/{referenceNumber}`: export status.
    pub async fn invoice_export_status(&self, reference_number: &str) -> Result<InvoiceExportStatus> {
        self.send_json(self.get(&format!("/invoices/exports/{}", path_segment(reference_number)))).await
    }

    /// Waits until the export finishes successfully.
    pub async fn wait_for_export(
        &self,
        reference_number: &str,
        options: Option<PollingOptions>,
    ) -> Result<InvoiceExportStatus> {
        let mut fetch = || self.invoice_export_status(reference_number);
        self.poll_until("invoice export", options, &mut fetch, |s: &InvoiceExportStatus| {
            if s.status.is_in_progress() {
                Ok(false)
            } else if s.status.is_success() {
                Ok(true)
            } else {
                Err(Error::OperationFailed { operation: "invoice export", status: s.status.clone() })
            }
        })
        .await
    }

    /// Downloads one export part, verifies both hashes and decrypts it.
    pub async fn download_export_part(&self, part: &InvoicePackagePart, key: &SymmetricKey) -> Result<Vec<u8>> {
        let method = Method::from_bytes(part.method.as_bytes())
            .map_err(|_| Error::Integrity(format!("invalid download method `{}`", part.method)))?;
        let encrypted = self.send_bytes(self.request_absolute(method, &part.url)).await?;
        let enc_meta = FileMetadata::of(&encrypted);
        if enc_meta.hash != part.encrypted_part_hash {
            return Err(Error::Integrity(format!("encrypted part {} hash mismatch", part.ordinal_number)));
        }
        let plain = key.decrypt(&encrypted)?;
        if FileMetadata::of(&plain).hash != part.part_hash {
            return Err(Error::Integrity(format!("decrypted part {} hash mismatch", part.ordinal_number)));
        }
        Ok(plain)
    }

    /// Downloads and decrypts all parts of a finished export and returns the
    /// complete archive (ZIP by default).
    pub async fn download_export(&self, package: &InvoicePackage, key: &SymmetricKey) -> Result<Vec<u8>> {
        let mut parts = package.parts.clone();
        parts.sort_by_key(|p| p.ordinal_number);
        let mut archive = Vec::new();
        for part in &parts {
            archive.extend(self.download_export_part(part, key).await?);
        }
        Ok(archive)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_serialise_minimal() {
        let from = "2026-01-01T00:00:00Z".parse::<Timestamp>().unwrap();
        let f = InvoiceQueryFilters::new(SubjectType::Subject2, DateRange::new(DateType::PermanentStorage, from, None));
        assert_eq!(
            serde_json::to_value(&f).unwrap(),
            serde_json::json!({"subjectType":"Subject2","dateRange":{"dateType":"PermanentStorage","from":"2026-01-01T00:00:00Z"}})
        );
    }

    #[test]
    fn filters_serialise_full() {
        let from = Timestamp::now();
        let mut f = InvoiceQueryFilters::new(SubjectType::Subject1, DateRange::new(DateType::Issue, from, Some(from)));
        f.amount = Some(AmountFilter { amount_type: AmountType::Brutto, from: Some(1.0), to: None });
        f.buyer_identifier =
            Some(BuyerIdentifier { identifier_type: BuyerIdentifierType::Nip, value: Some("5265877635".into()) });
        f.form_type = Some(FormType::FaRr);
        f.invoice_types = vec![InvoiceType::Vat, InvoiceType::KorZal];
        f.currency_codes = vec!["PLN".into()];
        let v = serde_json::to_value(&f).unwrap();
        assert_eq!(v["amount"], serde_json::json!({"type":"Brutto","from":1.0}));
        assert_eq!(v["buyerIdentifier"], serde_json::json!({"type":"Nip","value":"5265877635"}));
        assert_eq!(v["formType"], "FA_RR");
        assert_eq!(v["invoiceTypes"], serde_json::json!(["Vat", "KorZal"]));
    }

    #[test]
    fn metadata_page_from_api_sample() {
        let json = r#"{"hasMore":false,"isTruncated":false,"permanentStorageHwmDate":"2025-08-28T09:23:55.388+00:00","invoices":[{"ksefNumber":"5555555555-20250828-010080615740-E4","invoiceNumber":"FA/KUDYO1a7dddfe-610e-4843-84ba-6b887e35266e","issueDate":"2025-08-27","invoicingDate":"2025-08-28T09:22:13.388+00:00","acquisitionDate":"2025-08-28T09:22:56.388+00:00","permanentStorageDate":"2025-08-28T09:23:01.388+00:00","seller":{"nip":"5555555555","name":"Test Company 1"},"buyer":{"identifier":{"type":"Nip","value":"7352765225"},"name":"Test Company 4"},"netAmount":35260.63,"grossAmount":43370.57,"vatAmount":8109.94,"currency":"PLN","invoicingMode":"Offline","invoiceType":"Vat","formCode":{"systemCode":"FA (3)","schemaVersion":"1-0E","value":"FA"},"isSelfInvoicing":false,"hasAttachment":false,"invoiceHash":"mkht+3m5trnfxlTYhq3QFn74LkEO69MFNlsMAkCDSPA=","thirdSubjects":[{"identifier":{"type":"InternalId","value":"5555555555-12345"},"name":"Wystawca faktury","role":4}]}]}"#;
        let page: InvoiceMetadataPage = serde_json::from_str(json).unwrap();
        let inv = &page.invoices[0];
        assert_eq!(inv.issue_date, jiff::civil::date(2025, 8, 27));
        assert_eq!(inv.invoicing_mode, InvoicingMode::Offline);
        assert_eq!(inv.form_code, FormCode::fa3());
        assert_eq!(inv.third_subjects[0].role, 4);
    }
}
