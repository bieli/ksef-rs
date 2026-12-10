//! Send one invoice with a KSeF token, print its KSeF number and QR link,
//! and save the UPO receipt.
//!
//! ```text
//! KSEF_ENV=test KSEF_NIP=5265877635 KSEF_TOKEN='...' \
//!     cargo run --example send_invoice -- invoice.xml
//! ```

use ksef_rs::jiff::Timestamp;
use ksef_rs::jiff::civil::Date;
use ksef_rs::{ContextIdentifier, Environment, FormCode, KsefClient, Nip, qr};

fn environment() -> Environment {
    match std::env::var("KSEF_ENV").unwrap_or_default().to_lowercase().as_str() {
        "prod" | "production" => Environment::Production,
        "demo" => Environment::Demo,
        _ => Environment::Test,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("usage: send_invoice <invoice.xml>")?;
    let invoice = std::fs::read(&path)?;
    let nip = Nip::parse(&std::env::var("KSEF_NIP")?)?;
    let token = std::env::var("KSEF_TOKEN")?;

    let client = KsefClient::builder(environment()).user_agent("ksef-rs-example").build()?;
    client.authenticate_with_ksef_token(&ContextIdentifier::nip(&nip), &token).await?;
    println!("authenticated in context {nip} on {}", client.environment());

    let session = client.open_online_session(FormCode::fa3()).await?;
    let sent = session.send_invoice(&invoice).await?;
    let result = session.wait_for_invoice(&sent, None).await;
    let session_ref = session.close().await?;

    match result {
        Ok(accepted) => {
            let ksef_number = accepted.ksef_number.unwrap_or_default();
            println!("accepted, KSeF number: {ksef_number}");
            // P_1 (issue date) is needed for the QR link; here we take today's date for brevity.
            let issue_date: Date = Timestamp::now().to_zoned_datetime(ksef_rs::jiff::tz::TimeZone::UTC).date();
            println!("QR link: {}", qr::invoice_verification_url(client.environment(), &nip, issue_date, &invoice));

            let upo = client.invoice_upo(&session_ref, &sent.reference_number).await?;
            let upo_path = format!("{path}.upo.xml");
            std::fs::write(&upo_path, upo)?;
            println!("UPO saved to {upo_path}");
        }
        Err(ksef_rs::Error::OperationFailed { status, .. }) => {
            eprintln!("rejected: {} {}", status.code, status.description);
            for d in status.details {
                eprintln!("  - {d}");
            }
        }
        Err(e) => return Err(e.into()),
    }
    client.logout().await?;
    Ok(())
}
