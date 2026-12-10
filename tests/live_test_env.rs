//! End-to-end tests against the public KSeF **TEST** environment
//! (`https://api-test.ksef.mf.gov.pl`).
//!
//! They are `#[ignore]`d by default because they need network access and take
//! a few minutes. Run them with:
//!
//! ```text
//! cargo test --test live_test_env -- --ignored --nocapture --test-threads=1
//! ```
//!
//! No secrets are needed: each run creates a random NIP and a self-signed
//! company-seal certificate, which only the TEST environment accepts. Never
//! point these tests at DEMO or PRODUCTION.

mod common;

use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use ksef_rs::invoices::{DateRange, DateType, ExportOptions, InvoiceQueryFilters, Page, SubjectType};
use ksef_rs::tokens::{GenerateTokenRequest, TokenPermission};
use ksef_rs::{ContextIdentifier, Environment, FormCode, KsefClient, Nip, PollingOptions, SubjectIdentifierType};

#[allow(clippy::unnecessary_wraps)] // passed straight to `Option<PollingOptions>` parameters
fn polling() -> Option<PollingOptions> {
    Some(PollingOptions { interval: Duration::from_secs(2), timeout: Duration::from_secs(300) })
}

async fn authenticated_client(nip: &Nip) -> KsefClient {
    let client = KsefClient::builder(Environment::Test).user_agent("ksef-rs-live-tests").build().unwrap();
    let signer = common::self_signed_company_seal(nip);
    client
        .authenticate_with_xades(&ContextIdentifier::nip(nip), SubjectIdentifierType::CertificateSubject, &signer)
        .await
        .expect("XAdES authentication on TEST");
    client
}

#[tokio::test]
#[ignore = "talks to the public KSeF TEST environment"]
async fn anonymous_endpoints() {
    let client = KsefClient::new(Environment::Test).unwrap();
    let keys = client.public_key_certificates().await.unwrap();
    assert!(keys.iter().any(|k| k.usage.contains(&ksef_rs::security::PublicKeyUsage::SymmetricKeyEncryption)));
    assert!(keys.iter().any(|k| k.usage.contains(&ksef_rs::security::PublicKeyUsage::KsefTokenEncryption)));
    let challenge = client.auth_challenge().await.unwrap();
    assert_ne!(challenge.challenge, "");
    assert!(challenge.timestamp_ms > 0);
}

#[tokio::test]
#[ignore = "talks to the public KSeF TEST environment"]
async fn full_invoice_lifecycle() {
    common::init_tracing();
    let seller = Nip::random();
    let buyer = Nip::random();
    println!("seller NIP: {seller}, buyer NIP: {buyer}");

    // --- XAdES authentication -------------------------------------------------
    let client = authenticated_client(&seller).await;
    assert!(client.is_authenticated());
    let limits = client.context_limits().await.unwrap();
    assert!(limits.online_session.max_invoices > 0);
    client.rate_limits().await.unwrap();
    let refreshed = client.refresh_access_token().await.unwrap();
    assert!(refreshed.valid_until > Timestamp::now());

    // --- online session -------------------------------------------------------
    let today = Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::UTC).date();
    let xml = common::invoice_xml(&seller, &buyer, today, &format!("FV/{}", Timestamp::now().as_millisecond()));
    let session = client.open_online_session(FormCode::fa3()).await.unwrap();
    let sent = session.send_invoice(xml.as_bytes()).await.unwrap();
    let invoice = session.wait_for_invoice(&sent, polling()).await.unwrap();
    let ksef_number = invoice.ksef_number.clone().expect("KSeF number assigned");
    println!("invoice accepted: {ksef_number}");
    assert_eq!(invoice.invoice_hash, sent.invoice_hash);

    let session_ref = session.close().await.unwrap();
    let status = client.wait_for_session(&session_ref, polling()).await.unwrap();
    assert_eq!(status.successful_invoice_count, Some(1));
    let upo_page = &status.upo.as_ref().unwrap().pages[0];
    let upo = client.session_upo(&session_ref, &upo_page.reference_number).await.unwrap();
    assert!(upo.contains(&ksef_number), "session UPO mentions the invoice");
    let invoice_upo = client.invoice_upo_by_ksef_number(&session_ref, &ksef_number).await.unwrap();
    assert!(invoice_upo.contains(&ksef_number));

    let listed = client.session_invoices(&session_ref, Some(10), None).await.unwrap();
    assert_eq!(listed.invoices.len(), 1);

    // --- download & search ----------------------------------------------------
    let downloaded = client.get_invoice(&ksef_number).await.unwrap();
    assert!(downloaded.contains(seller.as_str()));

    let filters = InvoiceQueryFilters::new(
        SubjectType::Subject1,
        DateRange::new(
            DateType::Invoicing,
            Timestamp::now() - SignedDuration::from_hours(1),
            Some(Timestamp::now() + SignedDuration::from_mins(5)),
        ),
    );
    // invoiceMetadata is limited to 20 requests/hour on TEST: poll sparingly.
    let mut found = false;
    for _ in 0..6 {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let page = client.query_invoice_metadata(&filters, Page { size: Some(10), ..Page::default() }).await.unwrap();
        if page.invoices.iter().any(|i| i.ksef_number == ksef_number) {
            found = true;
            break;
        }
    }
    assert!(found, "invoice visible in metadata search");

    // --- export ---------------------------------------------------------------
    let export = client.start_invoice_export(&filters, ExportOptions::default()).await.unwrap();
    let export_status = client.wait_for_export(&export.reference_number, polling()).await.unwrap();
    let package = export_status.package.expect("package");
    if package.invoice_count > 0 {
        let archive = client.download_export(&package, &export.key).await.unwrap();
        assert_eq!(&archive[..2], b"PK", "decrypted export is a ZIP archive");
    }

    // --- batch session --------------------------------------------------------
    #[cfg(feature = "batch")]
    {
        use ksef_rs::session::batch::{BatchOptions, BatchPackage};
        let stamp = Timestamp::now().as_millisecond();
        let package = BatchPackage::from_invoices([
            ("1.xml", common::invoice_xml(&seller, &buyer, today, &format!("B1/{stamp}"))),
            ("2.xml", common::invoice_xml(&seller, &buyer, today, &format!("B2/{stamp}"))),
        ])
        .unwrap();
        let batch_ref = client.send_batch(FormCode::fa3(), &package, &BatchOptions::default()).await.unwrap();
        let batch_status = client.wait_for_session(&batch_ref, polling()).await.unwrap();
        assert_eq!(batch_status.successful_invoice_count, Some(2));
    }

    // --- KSeF token lifecycle --------------------------------------------------
    let generated = client
        .generate_token(&GenerateTokenRequest {
            permissions: vec![TokenPermission::InvoiceRead, TokenPermission::InvoiceWrite],
            description: "ksef-rs live test".into(),
            valid_from: None,
            valid_to: None,
        })
        .await
        .unwrap();
    client.wait_for_token_active(&generated.reference_number, polling()).await.unwrap();

    let token_client = KsefClient::new(Environment::Test).unwrap();
    token_client.authenticate_with_ksef_token(&ContextIdentifier::nip(&seller), &generated.token).await.unwrap();
    let page = token_client.query_invoice_metadata(&filters, Page { size: Some(10), ..Page::default() }).await.unwrap();
    assert!(page.invoices.iter().any(|i| i.ksef_number == ksef_number));
    token_client.logout().await.unwrap();
    assert!(!token_client.is_authenticated());

    client.revoke_token(&generated.reference_number).await.unwrap();
    let sessions = client.list_auth_sessions(Some(10), None).await.unwrap();
    assert!(sessions.items.iter().any(|s| s.is_current));
    client.logout().await.unwrap();
}
