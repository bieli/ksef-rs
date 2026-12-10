//! Helpers shared by integration tests.
#![allow(dead_code)]

use chrono::{NaiveDate, Utc};
use ksef_rs::{Nip, XadesSigner};

/// FA(3) invoice template (validated against the official XSD).
pub const INVOICE_TEMPLATE: &str = include_str!("../fixtures/invoice_fa3.xml");

/// Fills the invoice template.
pub fn invoice_xml(seller: &Nip, buyer: &Nip, issue_date: NaiveDate, number: &str) -> String {
    INVOICE_TEMPLATE
        .replace("{{SELLER_NIP}}", seller.as_str())
        .replace("{{BUYER_NIP}}", buyer.as_str())
        .replace("{{ISSUE_DATE}}", &issue_date.format("%Y-%m-%d").to_string())
        .replace("{{INVOICE_NUMBER}}", number)
        .replace("2026-12-10T10:00:00Z", &Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

/// A self-signed "company seal" certificate (organizationIdentifier = VATPL-{nip}).
///
/// Accepted only by the KSeF TEST environment.
pub fn self_signed_company_seal(nip: &Nip) -> XadesSigner {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key generation");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    let dn = &mut params.distinguished_name;
    dn.push(rcgen::DnType::CountryName, "PL");
    dn.push(rcgen::DnType::OrganizationName, "ksef-rs integration test");
    dn.push(rcgen::DnType::CustomDnType(vec![2, 5, 4, 97]), format!("VATPL-{nip}"));
    dn.push(rcgen::DnType::CommonName, "ksef-rs test seal");
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after = rcgen::date_time_ymd(2030, 1, 1);
    let cert = params.self_signed(&key).expect("self-signed certificate");
    XadesSigner::from_pem(&cert.pem(), &key.serialize_pem()).expect("signer")
}

/// Enables `RUST_LOG`-controlled logging once.
pub fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
}
