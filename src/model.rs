//! Data types shared by several API areas.

use std::fmt;
use std::str::FromStr;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::Error;

/// Status of an asynchronous KSeF operation.
///
/// KSeF uses HTTP-like codes: `1xx` means *in progress*, `200` means *success*,
/// and codes `>= 300` are final failures (some, like `210` for an expired
/// export, are final without being a success).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct StatusInfo {
    /// Numeric status code.
    pub code: i32,
    /// Description (usually Polish).
    pub description: String,
    /// Additional details.
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_default")]
    pub details: Vec<String>,
}

impl StatusInfo {
    /// The operation is still running (`code < 200`).
    pub fn is_in_progress(&self) -> bool {
        self.code < 200
    }

    /// The operation finished successfully (`code == 200`).
    pub fn is_success(&self) -> bool {
        self.code == 200
    }

    /// The operation finished with an error (`code >= 300`).
    pub fn is_failure(&self) -> bool {
        self.code >= 300
    }
}

/// Deserialises `null` as `T::default()`.
pub(crate) fn null_as_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// A JWT together with its expiry time.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenInfo {
    /// The token (JWT).
    pub token: String,
    /// Expiry time.
    pub valid_until: Timestamp,
}

impl fmt::Debug for TokenInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenInfo").field("token", &"***").field("valid_until", &self.valid_until).finish()
    }
}

impl TokenInfo {
    /// `true` if the token is still valid `margin` from now.
    pub fn is_valid_for(&self, margin: std::time::Duration) -> bool {
        self.valid_until.checked_sub(margin).is_ok_and(|t| t > Timestamp::now())
    }
}

/// Polish tax identification number (NIP), validated with its checksum.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Nip(String);

const NIP_WEIGHTS: [u32; 9] = [6, 5, 7, 2, 3, 4, 5, 6, 7];

impl Nip {
    /// Parses a NIP. Dashes and spaces are ignored, so `"526-025-02-74"` is accepted.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] if the value is not 10 digits or the checksum is wrong.
    pub fn parse(value: &str) -> crate::Result<Self> {
        let digits: String = value.chars().filter(|c| !matches!(c, '-' | ' ')).collect();
        if digits.len() != 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidInput(format!("NIP must have 10 digits, got `{value}`")));
        }
        let d: Vec<u32> = digits.bytes().map(|b| u32::from(b - b'0')).collect();
        let sum: u32 = NIP_WEIGHTS.iter().zip(&d).map(|(w, x)| w * x).sum();
        if sum % 11 != d[9] {
            return Err(Error::InvalidInput(format!("NIP `{value}` has an invalid checksum")));
        }
        Ok(Self(digits))
    }

    /// Generates a random NIP with a valid checksum.
    ///
    /// Use it only with the shared **TEST** environment, where the official
    /// documentation asks integrators to use random identifiers.
    pub fn random() -> Self {
        use rand::RngExt as _;
        let mut rng = rand::rng();
        loop {
            // First digit 1-9 keeps it looking like a real NIP (tax office code).
            let mut d = [0u32; 10];
            d[0] = rng.random_range(1..=9);
            for x in d.iter_mut().take(9).skip(1) {
                *x = rng.random_range(0..=9);
            }
            let check = NIP_WEIGHTS.iter().zip(&d).map(|(w, x)| w * x).sum::<u32>() % 11;
            if check == 10 {
                continue;
            }
            d[9] = check;
            return Self(d.iter().map(|x| char::from_digit(*x, 10).unwrap_or('0')).collect());
        }
    }

    /// The 10 digits.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Nip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Nip {
    type Err = Error;
    fn from_str(s: &str) -> crate::Result<Self> {
        Self::parse(s)
    }
}

impl TryFrom<String> for Nip {
    type Error = Error;
    fn try_from(s: String) -> crate::Result<Self> {
        Self::parse(&s)
    }
}

impl From<Nip> for String {
    fn from(n: Nip) -> Self {
        n.0
    }
}

/// The *context* of an operation: the entity on whose behalf the API is used.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "value")]
#[non_exhaustive]
pub enum ContextIdentifier {
    /// A Polish company or sole trader identified by NIP.
    Nip(String),
    /// Internal identifier of a subunit (`NIP-5digits`).
    InternalId(String),
    /// Composite identifier `NIP-VATUE` for EU entities.
    NipVatUe(String),
    /// Peppol service provider identifier.
    PeppolId(String),
}

impl ContextIdentifier {
    /// Context of a company identified by a validated NIP.
    pub fn nip(nip: &Nip) -> Self {
        Self::Nip(nip.as_str().to_owned())
    }

    /// Identifier type name as used by KSeF (`"Nip"`, `"InternalId"`, ...).
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Nip(_) => "Nip",
            Self::InternalId(_) => "InternalId",
            Self::NipVatUe(_) => "NipVatUe",
            Self::PeppolId(_) => "PeppolId",
        }
    }

    /// The identifier value.
    pub fn value(&self) -> &str {
        match self {
            Self::Nip(v) | Self::InternalId(v) | Self::NipVatUe(v) | Self::PeppolId(v) => v,
        }
    }
}

impl From<Nip> for ContextIdentifier {
    fn from(n: Nip) -> Self {
        Self::Nip(n.0)
    }
}

/// Invoice schema ("form code") declared when a session is opened.
///
/// Constructors are provided for the common schemas. For any other schema
/// (e.g. Peppol `PEF (3)`), use [`FormCode::new`] with the values from the
/// official KSeF documentation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FormCode {
    /// System code, e.g. `"FA (3)"`.
    pub system_code: String,
    /// Schema version, e.g. `"1-0E"`.
    pub schema_version: String,
    /// Form value, e.g. `"FA"`.
    pub value: String,
}

impl FormCode {
    /// Builds a custom form code (use it for schemas newer than this crate).
    pub fn new(system_code: impl Into<String>, schema_version: impl Into<String>, value: impl Into<String>) -> Self {
        Self { system_code: system_code.into(), schema_version: schema_version.into(), value: value.into() }
    }

    /// Structured VAT invoice **FA(3)**: the schema required from 1 February 2026.
    pub fn fa3() -> Self {
        Self::new("FA (3)", "1-0E", "FA")
    }

    /// Structured VAT invoice **FA(2)**, accepted only on the TEST environment.
    pub fn fa2() -> Self {
        Self::new("FA (2)", "1-0E", "FA")
    }

    /// VAT RR invoice (flat-rate farmers), **`FA_RR` (1)**, version `1-1E`.
    pub fn fa_rr() -> Self {
        Self::new("FA_RR (1)", "1-1E", "FA_RR")
    }
}

impl Default for FormCode {
    fn default() -> Self {
        Self::fa3()
    }
}

/// Symmetric key material sent to KSeF (the AES key encrypted with the MF public key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptionInfo {
    /// AES-256 key encrypted with RSA-OAEP (SHA-256), base64.
    pub encrypted_symmetric_key: String,
    /// AES initialisation vector, base64.
    pub initialization_vector: String,
    /// Identifier of the MF public key that was used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_id: Option<String>,
}

/// Compression of batch packages and exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[non_exhaustive]
pub enum CompressionType {
    /// ZIP archive (default).
    #[default]
    Zip,
    /// gzip-compressed tar archive.
    TarGz,
    /// A value added to the API after this crate was released.
    #[serde(other)]
    Unknown,
}

/// How the invoice was issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum InvoicingMode {
    /// Sent to KSeF at issue time.
    Online,
    /// Issued offline and sent later.
    Offline,
    /// A value added to the API after this crate was released.
    #[serde(other)]
    Unknown,
}

/// Sort order for paged queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SortOrder {
    /// Ascending.
    Asc,
    /// Descending.
    Desc,
}

impl SortOrder {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Asc => "Asc",
            Self::Desc => "Desc",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nip_validation() {
        assert!(Nip::parse("5260250274").is_ok()); // Ministry of Finance
        assert_eq!(Nip::parse("526-025-02-74").unwrap().as_str(), "5260250274");
        assert!(Nip::parse("5260250275").is_err());
        assert!(Nip::parse("123").is_err());
        assert!(Nip::parse("abcdefghij").is_err());
        assert!("5260250274".parse::<Nip>().is_ok());
    }

    #[test]
    fn random_nips_are_valid() {
        for _ in 0..200 {
            let n = Nip::random();
            assert!(Nip::parse(n.as_str()).is_ok(), "{n}");
        }
    }

    #[test]
    fn nip_serde_roundtrip_and_validation() {
        let n: Nip = serde_json::from_str("\"5260250274\"").unwrap();
        assert_eq!(serde_json::to_string(&n).unwrap(), "\"5260250274\"");
        assert!(serde_json::from_str::<Nip>("\"1111111112\"").is_err());
    }

    #[test]
    fn context_identifier_serialisation() {
        let c = ContextIdentifier::Nip("5260250274".into());
        assert_eq!(serde_json::to_string(&c).unwrap(), r#"{"type":"Nip","value":"5260250274"}"#);
        let back: ContextIdentifier =
            serde_json::from_str(r#"{"type":"InternalId","value":"5260250274-00001"}"#).unwrap();
        assert_eq!(back.type_name(), "InternalId");
        assert_eq!(back.value(), "5260250274-00001");
    }

    #[test]
    fn form_codes() {
        let fa3 = serde_json::to_value(FormCode::fa3()).unwrap();
        assert_eq!(fa3, serde_json::json!({"systemCode":"FA (3)","schemaVersion":"1-0E","value":"FA"}));
        assert_eq!(FormCode::default(), FormCode::fa3());
    }

    #[test]
    fn status_info_states() {
        let s = |code| StatusInfo { code, description: String::new(), details: vec![] };
        assert!(s(100).is_in_progress() && s(150).is_in_progress());
        assert!(s(200).is_success());
        assert!(s(450).is_failure() && !s(210).is_failure() && !s(210).is_success());
        let parsed: StatusInfo = serde_json::from_str(r#"{"code":200,"description":"OK","details":null}"#).unwrap();
        assert_eq!(parsed.details, Vec::<String>::new());
    }

    #[test]
    fn unknown_enum_values_do_not_break_parsing() {
        let c: CompressionType = serde_json::from_str("\"SevenZip\"").unwrap();
        assert_eq!(c, CompressionType::Unknown);
        let m: InvoicingMode = serde_json::from_str("\"Hybrid\"").unwrap();
        assert_eq!(m, InvoicingMode::Unknown);
    }

    #[test]
    fn token_info_debug_hides_secret() {
        let t = TokenInfo { token: "secret.jwt".into(), valid_until: Timestamp::now() };
        assert!(!format!("{t:?}").contains("secret"));
    }
}
