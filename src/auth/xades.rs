//! `AuthTokenRequest` documents and their XAdES-BES enveloped signature.
//!
//! KSeF accepts an *enveloped* XAdES signature that uses exclusive XML
//! canonicalisation (`http://www.w3.org/2001/10/xml-exc-c14n#`). This module
//! writes the document, `SignedInfo` and `SignedProperties` directly in their
//! canonical form, so the digests can be computed without a general-purpose
//! XML canonicaliser and are byte-exact.
//!
//! Supported keys: RSA (≥ 2048 bits, `rsa-sha256`) and ECDSA P-256
//! (`ecdsa-sha256`, `R || S` encoding), both supplied as PKCS#8.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use der::Decode;
use jiff::Timestamp;
use p256::ecdsa::signature::Signer as _;
use pkcs8::{DecodePrivateKey, EncodePublicKey as _};
use rsa::PrivateKey;
use sha2::Sha256;

use crate::auth::AuthorizationPolicy;
use crate::crypto::sha256;
use crate::model::ContextIdentifier;
use crate::{Error, Result};

/// XML namespace of `AuthTokenRequest`.
pub const AUTH_TOKEN_REQUEST_NS: &str = "http://ksef.mf.gov.pl/auth/token/2.0";
const DS_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XADES_NS: &str = "http://uri.etsi.org/01903/v1.3.2#";
const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const SHA256_URI: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const RSA_SHA256_URI: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const ECDSA_SHA256_URI: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const SIGNED_PROPERTIES_TYPE: &str = "http://uri.etsi.org/01903#SignedProperties";
const SIGNATURE_ID: &str = "Signature";
const SIGNED_PROPERTIES_ID: &str = "SignedProperties";

/// How KSeF identifies the signer from the certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SubjectIdentifierType {
    /// NIP or PESEL read from the certificate subject (`serialNumber` or
    /// `organizationIdentifier` attribute).
    CertificateSubject,
    /// SHA-256 fingerprint of the certificate (for certificates without
    /// those attributes; permissions must be granted to the fingerprint).
    CertificateFingerprint,
}

impl SubjectIdentifierType {
    fn as_str(self) -> &'static str {
        match self {
            Self::CertificateSubject => "certificateSubject",
            Self::CertificateFingerprint => "certificateFingerprint",
        }
    }
}

/// The `AuthTokenRequest` document (schema `http://ksef.mf.gov.pl/auth/token/2.0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthTokenRequest {
    /// Challenge from `POST /auth/challenge`.
    pub challenge: String,
    /// Context to authenticate in.
    pub context: ContextIdentifier,
    /// How to identify the signer.
    pub subject_identifier_type: SubjectIdentifierType,
    /// Optional IP restrictions.
    pub authorization_policy: Option<AuthorizationPolicy>,
}

impl AuthTokenRequest {
    /// Creates a request without IP restrictions.
    pub fn new(challenge: &str, context: ContextIdentifier, subject_identifier_type: SubjectIdentifierType) -> Self {
        Self { challenge: challenge.to_owned(), context, subject_identifier_type, authorization_policy: None }
    }

    /// The unsigned document in exclusive-canonical form (no XML declaration).
    pub fn to_xml(&self) -> String {
        let mut x = String::with_capacity(512);
        let _ = write!(x, r#"<AuthTokenRequest xmlns="{AUTH_TOKEN_REQUEST_NS}">"#);
        element(&mut x, "Challenge", &self.challenge);
        x.push_str("<ContextIdentifier>");
        element(&mut x, self.context.type_name(), self.context.value());
        x.push_str("</ContextIdentifier>");
        element(&mut x, "SubjectIdentifierType", self.subject_identifier_type.as_str());
        if let Some(ips) = self.authorization_policy.as_ref().and_then(|p| p.allowed_ips.as_ref()) {
            x.push_str("<AuthorizationPolicy><AllowedIps>");
            for v in &ips.ip4_addresses {
                element(&mut x, "Ip4Address", v);
            }
            for v in &ips.ip4_ranges {
                element(&mut x, "Ip4Range", v);
            }
            for v in &ips.ip4_masks {
                element(&mut x, "Ip4Mask", v);
            }
            x.push_str("</AllowedIps></AuthorizationPolicy>");
        }
        x.push_str("</AuthTokenRequest>");
        x
    }
}

enum SigningKey {
    Rsa(Box<rsa::pkcs1v15::SigningKey<Sha256>>),
    EcP256(p256::ecdsa::SigningKey),
}

impl SigningKey {
    /// `true` if `cert` was issued for this key.
    fn matches(&self, cert: &x509_cert::Certificate) -> Result<bool> {
        let public = match self {
            Self::Rsa(k) => {
                let k: &PrivateKey = k.as_ref().as_ref();
                k.to_public_key().to_public_key_der()
            }
            Self::EcP256(k) => k.verifying_key().to_public_key_der(),
        }
        .map_err(|e| Error::Crypto(format!("cannot encode the public key: {e}")))?;
        let certified = der::Encode::to_der(cert.tbs_certificate().subject_public_key_info())
            .map_err(|e| Error::Crypto(format!("invalid SubjectPublicKeyInfo: {e}")))?;
        Ok(public.as_bytes() == certified)
    }
}

/// Signs `AuthTokenRequest` documents with a certificate and its private key.
pub struct XadesSigner {
    cert_der: Vec<u8>,
    issuer_name: String,
    serial_decimal: String,
    key: SigningKey,
}

impl std::fmt::Debug for XadesSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XadesSigner")
            .field("issuer", &self.issuer_name)
            .field("serial", &self.serial_decimal)
            .field("certificate_len", &self.cert_der.len())
            .field(
                "key",
                &match self.key {
                    SigningKey::Rsa(_) => "RSA",
                    SigningKey::EcP256(_) => "ECDSA P-256",
                },
            )
            .finish()
    }
}

impl XadesSigner {
    /// Loads a PEM certificate and a PEM PKCS#8 private key (`BEGIN PRIVATE KEY`).
    ///
    /// `certificate_pem` may hold a whole chain, as exported from most `.p12`
    /// files. The certificate that belongs to the private key is used.
    ///
    /// To convert a `.p12`/`.pfx` file:
    /// `openssl pkcs12 -in cert.p12 -nokeys -out cert.pem` and
    /// `openssl pkcs12 -in cert.p12 -nocerts -nodes | openssl pkcs8 -topk8 -nocrypt -out key.pem`.
    ///
    /// # Errors
    /// [`Error::Crypto`] if the certificate or key cannot be parsed, the key type
    /// is unsupported, or no certificate belongs to the key.
    pub fn from_pem(certificate_pem: &str, private_key_pem: &str) -> Result<Self> {
        let chain = x509_cert::Certificate::load_pem_chain(certificate_pem.as_bytes())
            .map_err(|e| Error::Crypto(format!("invalid PEM certificate: {e}")))?;
        let key = if let Ok(k) = PrivateKey::from_pkcs8_pem(private_key_pem) {
            SigningKey::Rsa(Box::new(rsa::pkcs1v15::SigningKey::<Sha256>::new(k)))
        } else if let Ok(k) = p256::ecdsa::SigningKey::from_pkcs8_pem(private_key_pem) {
            SigningKey::EcP256(k)
        } else {
            return Err(Error::Crypto("private key must be PKCS#8 PEM, RSA or ECDSA P-256".into()));
        };
        for cert in &chain {
            if key.matches(cert)? {
                let cert_der = der::Encode::to_der(cert).map_err(|e| Error::Crypto(e.to_string()))?;
                return Ok(Self::new(cert_der, cert, key));
            }
        }
        Err(key_mismatch())
    }

    /// Loads a DER certificate and a DER PKCS#8 private key.
    ///
    /// # Errors
    /// [`Error::Crypto`] if parsing fails, the key type is unsupported, or the
    /// certificate does not belong to the key.
    pub fn from_der(certificate_der: &[u8], private_key_der: &[u8]) -> Result<Self> {
        let key = if let Ok(k) = PrivateKey::from_pkcs8_der(private_key_der) {
            SigningKey::Rsa(Box::new(rsa::pkcs1v15::SigningKey::<Sha256>::new(k)))
        } else if let Ok(k) = p256::ecdsa::SigningKey::from_pkcs8_der(private_key_der) {
            SigningKey::EcP256(k)
        } else {
            return Err(Error::Crypto("private key must be PKCS#8 DER, RSA or ECDSA P-256".into()));
        };
        let cert = x509_cert::Certificate::from_der(certificate_der)
            .map_err(|e| Error::Crypto(format!("invalid certificate: {e}")))?;
        if !key.matches(&cert)? {
            return Err(key_mismatch());
        }
        Ok(Self::new(certificate_der.to_vec(), &cert, key))
    }

    fn new(cert_der: Vec<u8>, cert: &x509_cert::Certificate, key: SigningKey) -> Self {
        let issuer_name = cert.tbs_certificate().issuer().to_string();
        let serial_decimal = big_endian_to_decimal(cert.tbs_certificate().serial_number().as_bytes());
        Self { cert_der, issuer_name, serial_decimal, key }
    }

    /// The certificate in DER form.
    pub fn certificate_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// SHA-256 fingerprint of the certificate (upper-case hex), as used with
    /// [`SubjectIdentifierType::CertificateFingerprint`].
    pub fn certificate_fingerprint(&self) -> String {
        sha256(&self.cert_der).iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02X}");
            s
        })
    }

    /// Signs the request and returns the complete XML document to send to
    /// `POST /auth/xades-signature`.
    ///
    /// # Errors
    /// [`Error::Crypto`] if signing fails.
    pub fn sign(&self, request: &AuthTokenRequest) -> Result<String> {
        self.sign_at(request, Timestamp::now())
    }

    /// Like [`Self::sign`] with an explicit signing time (for deterministic tests).
    ///
    /// # Errors
    /// [`Error::Crypto`] if signing fails.
    pub fn sign_at(&self, request: &AuthTokenRequest, signing_time: Timestamp) -> Result<String> {
        let document = request.to_xml();
        let document_digest = STANDARD.encode(sha256(document.as_bytes()));

        let signed_properties_c14n = self.signed_properties(signing_time, true);
        let signed_properties_digest = STANDARD.encode(sha256(signed_properties_c14n.as_bytes()));

        let algorithm = match self.key {
            SigningKey::Rsa(_) => RSA_SHA256_URI,
            SigningKey::EcP256(_) => ECDSA_SHA256_URI,
        };
        let signed_info_c14n = signed_info(algorithm, &document_digest, &signed_properties_digest, true);
        let signature_value = STANDARD.encode(self.raw_sign(signed_info_c14n.as_bytes())?);

        let mut sig = String::with_capacity(4096);
        let _ = write!(sig, r#"<ds:Signature xmlns:ds="{DS_NS}" Id="{SIGNATURE_ID}">"#);
        sig.push_str(&signed_info(algorithm, &document_digest, &signed_properties_digest, false));
        let _ = write!(sig, "<ds:SignatureValue>{signature_value}</ds:SignatureValue>");
        let _ = write!(
            sig,
            "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>",
            STANDARD.encode(&self.cert_der)
        );
        let _ = write!(
            sig,
            r##"<ds:Object><xades:QualifyingProperties xmlns:xades="{XADES_NS}" Target="#{SIGNATURE_ID}">"##
        );
        sig.push_str(&self.signed_properties(signing_time, false));
        sig.push_str("</xades:QualifyingProperties></ds:Object></ds:Signature>");

        let closing = "</AuthTokenRequest>";
        let body = document.strip_suffix(closing).ok_or_else(|| Error::Crypto("unexpected document shape".into()))?;
        Ok(format!(r#"<?xml version="1.0" encoding="utf-8"?>{body}{sig}{closing}"#))
    }

    fn raw_sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        match &self.key {
            SigningKey::Rsa(k) => {
                let sig: rsa::pkcs1v15::Signature =
                    k.try_sign(data).map_err(|e| Error::Crypto(format!("RSA signing failed: {e}")))?;
                Ok(Box::<[u8]>::from(sig).into_vec())
            }
            SigningKey::EcP256(k) => {
                let sig: p256::ecdsa::Signature = k.sign(data);
                Ok(sig.to_bytes().to_vec()) // fixed-size R || S, as XMLDSig requires
            }
        }
    }

    /// `xades:SignedProperties`; `apex = true` renders it as the root of
    /// exclusive canonicalisation (namespace declarations where visibly used).
    fn signed_properties(&self, signing_time: Timestamp, apex: bool) -> String {
        let ds = if apex { format!(r#" xmlns:ds="{DS_NS}""#) } else { String::new() };
        let xades = if apex { format!(r#" xmlns:xades="{XADES_NS}""#) } else { String::new() };
        let cert_digest = STANDARD.encode(sha256(&self.cert_der));
        let mut x = String::with_capacity(1024);
        let _ = write!(x, r#"<xades:SignedProperties{xades} Id="{SIGNED_PROPERTIES_ID}">"#);
        x.push_str("<xades:SignedSignatureProperties>");
        let _ = write!(x, "<xades:SigningTime>{signing_time:.0}</xades:SigningTime>");
        x.push_str("<xades:SigningCertificate><xades:Cert><xades:CertDigest>");
        let _ = write!(x, r#"<ds:DigestMethod{ds} Algorithm="{SHA256_URI}"></ds:DigestMethod>"#);
        let _ = write!(x, "<ds:DigestValue{ds}>{cert_digest}</ds:DigestValue>");
        x.push_str("</xades:CertDigest><xades:IssuerSerial>");
        let _ = write!(x, "<ds:X509IssuerName{ds}>{}</ds:X509IssuerName>", escape_text(&self.issuer_name));
        let _ = write!(x, "<ds:X509SerialNumber{ds}>{}</ds:X509SerialNumber>", self.serial_decimal);
        x.push_str("</xades:IssuerSerial></xades:Cert></xades:SigningCertificate>");
        x.push_str("</xades:SignedSignatureProperties></xades:SignedProperties>");
        x
    }
}

fn key_mismatch() -> Error {
    Error::Crypto("the certificate does not belong to the private key".into())
}

/// `ds:SignedInfo`; `apex = true` renders the canonical form used for signing.
fn signed_info(algorithm: &str, document_digest: &str, properties_digest: &str, apex: bool) -> String {
    let ds = if apex { format!(r#" xmlns:ds="{DS_NS}""#) } else { String::new() };
    let mut x = String::with_capacity(1024);
    let _ = write!(x, "<ds:SignedInfo{ds}>");
    let _ = write!(x, r#"<ds:CanonicalizationMethod Algorithm="{EXC_C14N}"></ds:CanonicalizationMethod>"#);
    let _ = write!(x, r#"<ds:SignatureMethod Algorithm="{algorithm}"></ds:SignatureMethod>"#);
    x.push_str(r#"<ds:Reference URI="">"#);
    let _ = write!(
        x,
        r#"<ds:Transforms><ds:Transform Algorithm="{ENVELOPED}"></ds:Transform><ds:Transform Algorithm="{EXC_C14N}"></ds:Transform></ds:Transforms>"#
    );
    let _ = write!(x, r#"<ds:DigestMethod Algorithm="{SHA256_URI}"></ds:DigestMethod>"#);
    let _ = write!(x, "<ds:DigestValue>{document_digest}</ds:DigestValue></ds:Reference>");
    let _ = write!(x, r##"<ds:Reference Type="{SIGNED_PROPERTIES_TYPE}" URI="#{SIGNED_PROPERTIES_ID}">"##);
    let _ = write!(x, r#"<ds:Transforms><ds:Transform Algorithm="{EXC_C14N}"></ds:Transform></ds:Transforms>"#);
    let _ = write!(x, r#"<ds:DigestMethod Algorithm="{SHA256_URI}"></ds:DigestMethod>"#);
    let _ = write!(x, "<ds:DigestValue>{properties_digest}</ds:DigestValue></ds:Reference>");
    x.push_str("</ds:SignedInfo>");
    x
}

fn element(out: &mut String, name: &str, text: &str) {
    let _ = write!(out, "<{name}>{}</{name}>", escape_text(text));
}

/// Escapes text content exactly as XML canonicalisation does.
fn escape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
    out
}

/// Converts an unsigned big-endian integer to its decimal representation.
fn big_endian_to_decimal(bytes: &[u8]) -> String {
    let mut digits: Vec<u8> = vec![0]; // little-endian base-10 digits
    for &byte in bytes {
        let mut carry = u32::from(byte);
        for d in &mut digits {
            let v = u32::from(*d) * 256 + carry;
            *d = u8::try_from(v % 10).unwrap_or(0);
            carry = v / 10;
        }
        while carry > 0 {
            digits.push(u8::try_from(carry % 10).unwrap_or(0));
            carry /= 10;
        }
    }
    while digits.len() > 1 && digits.last() == Some(&0) {
        digits.pop();
    }
    digits.iter().rev().map(|d| char::from(b'0' + d)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AllowedIps;
    use p256::ecdsa::signature::Verifier as _;
    use rsa::pkcs1v15::VerifyingKey;

    const CERT: &str = include_str!("../../tests/fixtures/rsa_test_cert.pem");
    const KEY: &str = include_str!("../../tests/fixtures/rsa_test_key.pem");

    fn request() -> AuthTokenRequest {
        AuthTokenRequest::new(
            "20250604-CR-461EA5B000-537A6BA15D-D7",
            ContextIdentifier::Nip("5265877635".into()),
            SubjectIdentifierType::CertificateSubject,
        )
    }

    fn between<'a>(s: &'a str, start: &str, end: &str) -> &'a str {
        let i = s.find(start).unwrap() + start.len();
        let j = s[i..].find(end).unwrap() + i;
        &s[i..j]
    }

    #[test]
    fn unsigned_document_matches_official_example() {
        assert_eq!(
            request().to_xml(),
            concat!(
                r#"<AuthTokenRequest xmlns="http://ksef.mf.gov.pl/auth/token/2.0">"#,
                "<Challenge>20250604-CR-461EA5B000-537A6BA15D-D7</Challenge>",
                "<ContextIdentifier><Nip>5265877635</Nip></ContextIdentifier>",
                "<SubjectIdentifierType>certificateSubject</SubjectIdentifierType>",
                "</AuthTokenRequest>"
            )
        );
    }

    #[test]
    fn document_with_policy_and_escaping() {
        let mut r = request();
        r.context = ContextIdentifier::InternalId("5265877635-12345".into());
        r.subject_identifier_type = SubjectIdentifierType::CertificateFingerprint;
        r.authorization_policy = Some(AuthorizationPolicy {
            allowed_ips: Some(AllowedIps {
                ip4_addresses: vec!["1.2.3.4".into()],
                ip4_ranges: vec!["1.1.1.1-1.1.1.9".into()],
                ip4_masks: vec!["10.0.0.0/8".into()],
            }),
        });
        let xml = r.to_xml();
        assert!(xml.contains("<InternalId>5265877635-12345</InternalId>"));
        assert!(xml.contains("certificateFingerprint"));
        assert!(xml.contains("<AuthorizationPolicy><AllowedIps><Ip4Address>1.2.3.4</Ip4Address><Ip4Range>1.1.1.1-1.1.1.9</Ip4Range><Ip4Mask>10.0.0.0/8</Ip4Mask></AllowedIps></AuthorizationPolicy>"));
        assert_eq!(escape_text("a&b<c>d\r"), "a&amp;b&lt;c&gt;d&#xD;");
    }

    #[test]
    fn decimal_conversion() {
        assert_eq!(big_endian_to_decimal(&[]), "0");
        assert_eq!(big_endian_to_decimal(&[0]), "0");
        assert_eq!(big_endian_to_decimal(&[1, 0]), "256");
        assert_eq!(big_endian_to_decimal(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]), u64::MAX.to_string());
        let big = [0x01u8; 20];
        let expected = big.iter().fold(0u128, |acc, b| acc.wrapping_mul(256).wrapping_add(u128::from(*b)));
        assert!(big_endian_to_decimal(&big[4..]).ends_with(&(expected % 10).to_string()));
        assert_eq!(big_endian_to_decimal(&big[4..]), {
            let v = big[4..].iter().fold(0u128, |acc, b| acc * 256 + u128::from(*b));
            v.to_string()
        });
    }

    #[test]
    fn rsa_signature_is_valid_and_digests_match() {
        let signer = XadesSigner::from_pem(CERT, KEY).unwrap();
        let time = "2026-01-02T03:04:05Z".parse::<Timestamp>().unwrap();
        let xml = signer.sign_at(&request(), time).unwrap();

        assert!(xml.starts_with(
            r#"<?xml version="1.0" encoding="utf-8"?><AuthTokenRequest xmlns="http://ksef.mf.gov.pl/auth/token/2.0">"#
        ));
        assert!(xml.ends_with("</ds:Signature></AuthTokenRequest>"));
        assert!(xml.contains("<xades:SigningTime>2026-01-02T03:04:05Z</xades:SigningTime>"));

        // Enveloped-signature transform: removing ds:Signature yields the unsigned document.
        let start = xml.find("<ds:Signature").unwrap();
        let end = xml.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
        let without_sig = format!("{}{}", &xml[..start], &xml[end..]);
        let without_decl = without_sig.split_once("?>").unwrap().1;
        assert_eq!(without_decl, request().to_xml());

        let digests: Vec<&str> =
            xml.match_indices("<ds:DigestValue>").map(|(i, _)| between(&xml[i..], "<ds:DigestValue>", "<")).collect();
        assert_eq!(digests[0], STANDARD.encode(sha256(request().to_xml().as_bytes())));
        let props = signer.signed_properties(time, true);
        assert_eq!(digests[1], STANDARD.encode(sha256(props.as_bytes())));

        // The signature verifies over the canonical SignedInfo.
        let si = signed_info(RSA_SHA256_URI, digests[0], digests[1], true);
        let sig_bytes = STANDARD.decode(between(&xml, "<ds:SignatureValue>", "<")).unwrap();
        let public = crate::crypto::rsa_public_key_from_certificate(signer.certificate_der()).unwrap();
        let vk = VerifyingKey::<Sha256>::new(public);
        let sig = rsa::pkcs1v15::Signature::try_from(sig_bytes.as_slice()).unwrap();
        vk.verify(si.as_bytes(), &sig).unwrap();

        // The SignedInfo embedded in the document equals the canonical one minus the apex namespace declaration.
        let embedded =
            format!("<ds:SignedInfo>{}</ds:SignedInfo>", between(&xml, "<ds:SignedInfo>", "</ds:SignedInfo>"));
        assert_eq!(embedded, signed_info(RSA_SHA256_URI, digests[0], digests[1], false));
        assert_eq!(signer.certificate_fingerprint().len(), 64);
    }

    #[test]
    fn ecdsa_signature_is_raw_r_s_and_valid() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(rcgen::DnType::CommonName, "Jan & Co <test>");
        let cert = params.self_signed(&key).unwrap();
        let signer = XadesSigner::from_pem(&cert.pem(), &key.serialize_pem()).unwrap();
        assert!(format!("{signer:?}").contains("ECDSA"));

        let time = Timestamp::now();
        let xml = signer.sign_at(&request(), time).unwrap();
        assert!(xml.contains(ECDSA_SHA256_URI));
        let issuer = between(&xml, "<ds:X509IssuerName>", "</ds:X509IssuerName>");
        assert!(issuer.contains("Jan &amp; Co") && !issuer.contains('<'), "issuer name is XML-escaped: {issuer}");
        let sig_bytes = STANDARD.decode(between(&xml, "<ds:SignatureValue>", "<")).unwrap();
        assert_eq!(sig_bytes.len(), 64, "R || S for P-256");

        let digests: Vec<&str> =
            xml.match_indices("<ds:DigestValue>").map(|(i, _)| between(&xml[i..], "<ds:DigestValue>", "<")).collect();
        let si = signed_info(ECDSA_SHA256_URI, digests[0], digests[1], true);
        let sig = p256::ecdsa::Signature::from_slice(&sig_bytes).unwrap();
        let vk = *p256::ecdsa::SigningKey::from_pkcs8_pem(&key.serialize_pem()).unwrap().verifying_key();
        vk.verify(si.as_bytes(), &sig).unwrap();
    }

    /// A leaf certificate, its CA certificate and the leaf key, all PEM.
    fn issued_certificate() -> (String, String, String) {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name.push(rcgen::DnType::CommonName, "Test CA");
        let ca_pem = ca.self_signed(&ca_key).unwrap().pem();

        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        leaf.distinguished_name.push(rcgen::DnType::CommonName, "Leaf");
        let leaf_pem = leaf.signed_by(&key, &rcgen::Issuer::new(ca, ca_key)).unwrap().pem();
        (leaf_pem, ca_pem, key.serialize_pem())
    }

    #[test]
    fn picks_the_signing_certificate_from_an_openssl_chain() {
        let (leaf, ca, key) = issued_certificate();
        let expected = XadesSigner::from_pem(&leaf, &key).unwrap().certificate_fingerprint();
        // `openssl pkcs12 -nokeys` prints attributes before each certificate, in no fixed order.
        for (first, second) in [(&leaf, &ca), (&ca, &leaf)] {
            let chain = format!(
                "Bag Attributes\n    localKeyID: A0 CE\nsubject=CN = a\n\nissuer=CN = b\n\n{first}Bag Attributes: <No Attributes>\nsubject=CN = c\n\n{second}"
            );
            let signer = XadesSigner::from_pem(&chain, &key).unwrap();
            assert_eq!(signer.certificate_fingerprint(), expected);
        }
    }

    #[test]
    fn rejects_a_key_that_does_not_match_the_certificate() {
        let (leaf, _, _) = issued_certificate();
        let (_, _, other_key) = issued_certificate();
        assert!(XadesSigner::from_pem(&leaf, &other_key).is_err(), "EC key of another certificate");
        assert!(XadesSigner::from_pem(CERT, &other_key).is_err(), "RSA certificate with an EC key");
    }

    #[test]
    fn rejects_bad_inputs() {
        assert!(XadesSigner::from_pem("garbage", KEY).is_err());
        assert!(XadesSigner::from_pem(CERT, "garbage").is_err());
        assert!(XadesSigner::from_der(b"x", b"y").is_err());
    }
}
