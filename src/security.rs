//! Ministry of Finance public key certificates (`GET /security/public-key-certificates`).

use jiff::Timestamp;
use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::Result;
use crate::client::{Auth, KsefClient};
use crate::crypto::b64_decode;

/// What a Ministry of Finance public key may be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PublicKeyUsage {
    /// Encrypting `token|timestamp` during KSeF-token authentication.
    KsefTokenEncryption,
    /// Encrypting the AES key of sessions and exports.
    SymmetricKeyEncryption,
    /// A value added to the API after this crate was released.
    #[serde(other)]
    Unknown,
}

impl PublicKeyUsage {
    /// The name used by the API.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KsefTokenEncryption => "KsefTokenEncryption",
            Self::SymmetricKeyEncryption => "SymmetricKeyEncryption",
            Self::Unknown => "Unknown",
        }
    }
}

/// A public key certificate published by the Ministry of Finance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PublicKeyCertificate {
    /// DER certificate, standard Base64.
    pub certificate: String,
    /// Certificate identifier.
    #[serde(default)]
    pub certificate_id: Option<String>,
    /// Public key identifier (send it back as `publicKeyId`).
    pub public_key_id: String,
    /// Start of validity.
    pub valid_from: Timestamp,
    /// End of validity.
    pub valid_to: Timestamp,
    /// Allowed usages.
    pub usage: Vec<PublicKeyUsage>,
}

impl PublicKeyCertificate {
    /// Decodes [`Self::certificate`] into DER bytes.
    ///
    /// # Errors
    /// [`crate::Error::Crypto`] if the Base64 is malformed.
    pub fn certificate_der(&self) -> Result<Vec<u8>> {
        b64_decode(&self.certificate, "public key certificate")
    }
}

impl KsefClient {
    /// Downloads the current Ministry of Finance public key certificates
    /// (anonymous endpoint). The client also caches them for its own use.
    pub async fn public_key_certificates(&self) -> Result<Vec<PublicKeyCertificate>> {
        self.send_json(self.request(Method::GET, "/security/public-key-certificates", Auth::None)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserialises_api_sample() {
        let json = r#"[{"certificate":"AAEC","certificateId":"x","publicKeyId":"IPbPM4CB49vtoR/x/3fEI+Y+Q6lK/bVVehQ7/NlPJoo=","validFrom":"2025-09-29T06:03:19+00:00","validTo":"2027-09-29T06:03:18+00:00","usage":["KsefTokenEncryption","SomethingNew"]}]"#;
        let certs: Vec<PublicKeyCertificate> = serde_json::from_str(json).unwrap();
        assert_eq!(certs[0].usage, vec![PublicKeyUsage::KsefTokenEncryption, PublicKeyUsage::Unknown]);
        assert_eq!(certs[0].certificate_der().unwrap(), vec![0, 1, 2]);
    }
}
