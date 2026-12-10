//! Cryptography required by KSeF.
//!
//! * Invoices, batch parts and export packages are encrypted with
//!   **AES-256-CBC + PKCS#7** using a fresh 256-bit key and a 128-bit IV.
//! * The AES key, and the `token|timestampMs` string used in KSeF-token
//!   authentication, are encrypted with **RSA-OAEP (SHA-256, MGF1-SHA-256)**
//!   using the Ministry of Finance public key certificate.
//! * Integrity fields are **SHA-256** digests encoded as standard Base64.

use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use der::{Decode, Encode};
use rand::Rng as _;
use rsa::pkcs8::DecodePublicKey;
use rsa::{Oaep, PublicKey};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::model::EncryptionInfo;
use crate::{Error, Result};

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

/// A fresh AES-256 key and IV used to encrypt one session or one export.
///
/// The key material is wiped from memory when the value is dropped.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey {
    key: [u8; 32],
    iv: [u8; 16],
}

impl std::fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SymmetricKey(***)")
    }
}

impl SymmetricKey {
    /// Generates a random key and IV with a CSPRNG seeded from the operating system.
    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        let mut iv = [0u8; 16];
        let mut rng = rand::rng();
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut iv);
        Self { key, iv }
    }

    /// Builds a key from explicit bytes (useful in tests or to resume an export).
    pub fn from_bytes(key: [u8; 32], iv: [u8; 16]) -> Self {
        Self { key, iv }
    }

    /// The initialisation vector.
    pub fn iv(&self) -> &[u8; 16] {
        &self.iv
    }

    /// The raw key bytes. Handle with care.
    pub fn key_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    /// AES-256-CBC encryption with PKCS#7 padding.
    pub fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        Aes256CbcEnc::new(&self.key.into(), &self.iv.into()).encrypt_padded_vec::<Pkcs7>(plaintext)
    }

    /// AES-256-CBC decryption with PKCS#7 padding.
    ///
    /// # Errors
    /// [`Error::Crypto`] if the padding is invalid (wrong key or corrupted data).
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        Aes256CbcDec::new(&self.key.into(), &self.iv.into())
            .decrypt_padded_vec::<Pkcs7>(ciphertext)
            .map_err(|_| Error::Crypto("AES decryption failed: invalid padding (wrong key or corrupted data)".into()))
    }

    /// Encrypts this key for KSeF with the given MF certificate (DER).
    ///
    /// # Errors
    /// [`Error::Crypto`] if the certificate does not hold a usable RSA key.
    pub fn to_encryption_info(
        &self,
        mf_certificate_der: &[u8],
        public_key_id: Option<String>,
    ) -> Result<EncryptionInfo> {
        let encrypted = rsa_oaep_encrypt(mf_certificate_der, &self.key)?;
        Ok(EncryptionInfo {
            encrypted_symmetric_key: STANDARD.encode(encrypted),
            initialization_vector: STANDARD.encode(self.iv),
            public_key_id,
        })
    }
}

/// Size and SHA-256 hash of a file, as required by many KSeF requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMetadata {
    /// SHA-256 digest, standard Base64.
    pub hash: String,
    /// Size in bytes.
    pub size: u64,
}

impl FileMetadata {
    /// Computes the metadata of `data`.
    pub fn of(data: &[u8]) -> Self {
        Self { hash: sha256_base64(data), size: data.len() as u64 }
    }
}

/// SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// SHA-256 digest of `data`, encoded as standard Base64 (KSeF `Sha256HashBase64`).
pub fn sha256_base64(data: &[u8]) -> String {
    STANDARD.encode(sha256(data))
}

/// SHA-256 digest of `data`, encoded as unpadded Base64URL (used in QR links).
pub fn sha256_base64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(sha256(data))
}

/// Extracts the RSA public key from an X.509 certificate in DER form.
///
/// # Errors
/// [`Error::Crypto`] if the certificate cannot be parsed or its key is not RSA.
pub fn rsa_public_key_from_certificate(cert_der: &[u8]) -> Result<PublicKey> {
    let cert = x509_cert::Certificate::from_der(cert_der)
        .map_err(|e| Error::Crypto(format!("invalid X.509 certificate: {e}")))?;
    let spki_der = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| Error::Crypto(format!("invalid SubjectPublicKeyInfo: {e}")))?;
    PublicKey::from_public_key_der(&spki_der)
        .map_err(|e| Error::Crypto(format!("certificate does not contain an RSA public key: {e}")))
}

/// RSA-OAEP encryption with SHA-256 and MGF1-SHA-256, using the key from `cert_der`.
///
/// # Errors
/// [`Error::Crypto`] on invalid certificate or too long input.
pub fn rsa_oaep_encrypt(cert_der: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let key = rsa_public_key_from_certificate(cert_der)?;
    key.encrypt(&mut rand::rng(), Oaep::<Sha256>::new(), plaintext)
        .map_err(|e| Error::Crypto(format!("RSA-OAEP encryption failed: {e}")))
}

/// Encrypts a KSeF token for `POST /auth/ksef-token`.
///
/// The plaintext is `"{token}|{timestamp_ms}"`, where `timestamp_ms` is the
/// challenge timestamp in Unix milliseconds. The result is standard Base64.
///
/// # Errors
/// [`Error::Crypto`] on invalid certificate.
pub fn encrypt_ksef_token(cert_der: &[u8], ksef_token: &str, timestamp_ms: i64) -> Result<String> {
    let plaintext = format!("{ksef_token}|{timestamp_ms}");
    Ok(STANDARD.encode(rsa_oaep_encrypt(cert_der, plaintext.as_bytes())?))
}

pub(crate) fn b64_decode(value: &str, what: &str) -> Result<Vec<u8>> {
    STANDARD.decode(value.trim()).map_err(|e| Error::Crypto(format!("invalid base64 in {what}: {e}")))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rsa::PrivateKey;
    use rsa::pkcs8::DecodePrivateKey;

    pub(crate) const TEST_CERT_PEM: &str = include_str!("../tests/fixtures/rsa_test_cert.pem");
    pub(crate) const TEST_KEY_PEM: &str = include_str!("../tests/fixtures/rsa_test_key.pem");

    pub(crate) fn test_cert_der() -> Vec<u8> {
        let (_, der) = pem_rfc7468_decode(TEST_CERT_PEM);
        der
    }

    fn pem_rfc7468_decode(pem: &str) -> (String, Vec<u8>) {
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        ("CERTIFICATE".into(), STANDARD.decode(body).unwrap())
    }

    fn test_private_key() -> PrivateKey {
        PrivateKey::from_pkcs8_pem(TEST_KEY_PEM).unwrap()
    }

    #[test]
    fn aes_roundtrip_and_padding() {
        let k = SymmetricKey::generate();
        for len in [0usize, 1, 15, 16, 17, 1000] {
            let data = vec![0xAB; len];
            let enc = k.encrypt(&data);
            assert_eq!(enc.len(), (len / 16 + 1) * 16, "PKCS#7 always adds padding");
            assert_eq!(k.decrypt(&enc).unwrap(), data);
        }
    }

    #[test]
    fn aes_known_answer() {
        // NIST SP 800-38A F.2.5 CBC-AES256.Encrypt, first block (+ PKCS#7 block).
        let key: [u8; 32] = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4").try_into().unwrap();
        let iv: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let k = SymmetricKey::from_bytes(key, iv);
        let ct = k.encrypt(&hex("6bc1bee22e409f96e93d7e117393172a"));
        assert_eq!(&ct[..16], hex("f58c4c04d6e5f1ba779eabfb5f7bfbd6").as_slice());
    }

    #[test]
    fn aes_wrong_key_fails() {
        let a = SymmetricKey::generate();
        let b = SymmetricKey::generate();
        let enc = a.encrypt(b"hello world, this is an invoice");
        // Wrong key yields garbage padding with overwhelming probability.
        assert!(!b.decrypt(&enc).is_ok_and(|p| p == b"hello world, this is an invoice"));
    }

    #[test]
    fn debug_hides_key() {
        assert_eq!(format!("{:?}", SymmetricKey::generate()), "SymmetricKey(***)");
    }

    #[test]
    fn sha256_encodings() {
        // SHA-256("abc")
        assert_eq!(sha256_base64(b"abc"), "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=");
        assert_eq!(sha256_base64url(b"abc"), "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
        let m = FileMetadata::of(b"abc");
        assert_eq!(m.size, 3);
    }

    #[test]
    fn rsa_oaep_sha256_roundtrip() {
        let der = test_cert_der();
        let ct = rsa_oaep_encrypt(&der, b"secret").unwrap();
        let pt = test_private_key().decrypt(Oaep::<Sha256>::new(), &ct).unwrap();
        assert_eq!(pt, b"secret");
    }

    #[test]
    fn ksef_token_format() {
        let der = test_cert_der();
        let b64 = encrypt_ksef_token(&der, "20251010-EC-ABC|nip-123|tok", 1_733_000_000_123).unwrap();
        let pt = test_private_key().decrypt(Oaep::<Sha256>::new(), &STANDARD.decode(b64).unwrap()).unwrap();
        assert_eq!(String::from_utf8(pt).unwrap(), "20251010-EC-ABC|nip-123|tok|1733000000123");
    }

    #[test]
    fn encryption_info_contains_wrapped_key() {
        let der = test_cert_der();
        let k = SymmetricKey::generate();
        let info = k.to_encryption_info(&der, Some("kid".into())).unwrap();
        let wrapped = STANDARD.decode(&info.encrypted_symmetric_key).unwrap();
        let unwrapped = test_private_key().decrypt(Oaep::<Sha256>::new(), &wrapped).unwrap();
        assert_eq!(unwrapped, k.key_bytes());
        assert_eq!(STANDARD.decode(&info.initialization_vector).unwrap(), k.iv());
        assert_eq!(info.public_key_id.as_deref(), Some("kid"));
    }

    #[test]
    fn rejects_bad_certificate() {
        assert!(matches!(rsa_oaep_encrypt(b"not a cert", b"x"), Err(Error::Crypto(_))));
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
}
