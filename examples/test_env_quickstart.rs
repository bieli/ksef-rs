//! Zero-setup tour of the KSeF **TEST** environment.
//!
//! Creates a random NIP and a self-signed company-seal certificate (accepted
//! only by TEST), authenticates with XAdES, and generates a KSeF token you
//! can then use with the other examples.
//!
//! ```text
//! cargo run --example test_env_quickstart
//! ```

use ksef_rs::tokens::{GenerateTokenRequest, TokenPermission};
use ksef_rs::{ContextIdentifier, Environment, KsefClient, Nip, SubjectIdentifierType, XadesSigner};

fn self_signed_seal(nip: &Nip) -> Result<XadesSigner, Box<dyn std::error::Error>> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name.push(rcgen::DnType::CountryName, "PL");
    params.distinguished_name.push(rcgen::DnType::OrganizationName, "Example Sp. z o.o.");
    params.distinguished_name.push(rcgen::DnType::CustomDnType(vec![2, 5, 4, 97]), format!("VATPL-{nip}"));
    params.distinguished_name.push(rcgen::DnType::CommonName, "Example seal");
    let cert = params.self_signed(&key)?;
    Ok(XadesSigner::from_pem(&cert.pem(), &key.serialize_pem())?)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let nip = Nip::random();
    println!("random test NIP: {nip}");

    let client = KsefClient::new(Environment::Test)?;
    let signer = self_signed_seal(&nip)?;
    client
        .authenticate_with_xades(&ContextIdentifier::nip(&nip), SubjectIdentifierType::CertificateSubject, &signer)
        .await?;
    println!("authenticated with XAdES");

    let token = client
        .generate_token(&GenerateTokenRequest {
            permissions: vec![TokenPermission::InvoiceRead, TokenPermission::InvoiceWrite],
            description: "ksef-rs quickstart".into(),
            valid_from: None,
            valid_to: None,
        })
        .await?;
    client.wait_for_token_active(&token.reference_number, None).await?;
    println!("\nexport KSEF_ENV=test KSEF_NIP={nip} KSEF_TOKEN='{}'", token.token);
    println!("\nNow try: cargo run --example send_invoice -- tests/fixtures/invoice_fa3.xml");
    println!("(replace the {{{{...}}}} placeholders in a copy of that file first)");
    Ok(())
}
