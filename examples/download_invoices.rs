//! Download invoices **received** (you are the buyer) in the last 7 days.
//!
//! ```text
//! KSEF_NIP=5265877635 KSEF_TOKEN='...' cargo run --example download_invoices -- ./inbox
//! ```

use ksef_rs::invoices::{DateRange, DateType, InvoiceQueryFilters, Page, SubjectType};
use ksef_rs::jiff::{SignedDuration, Timestamp};
use ksef_rs::{ContextIdentifier, Environment, KsefClient, Nip};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out_dir = std::path::PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| "inbox".into()));
    std::fs::create_dir_all(&out_dir)?;
    let nip = Nip::parse(&std::env::var("KSEF_NIP")?)?;

    let client = KsefClient::new(Environment::Test)?;
    client.authenticate_with_ksef_token(&ContextIdentifier::nip(&nip), &std::env::var("KSEF_TOKEN")?).await?;

    let filters = InvoiceQueryFilters::new(
        SubjectType::Subject2,
        DateRange::new(DateType::PermanentStorage, Timestamp::now() - SignedDuration::from_hours(7 * 24), None),
    );
    let mut offset = 0;
    loop {
        let page = client
            .query_invoice_metadata(&filters, Page { offset: Some(offset), size: Some(100), sort_order: None })
            .await?;
        for meta in &page.invoices {
            let xml = client.get_invoice(&meta.ksef_number).await?;
            let file = out_dir.join(format!("{}.xml", meta.ksef_number));
            std::fs::write(&file, xml)?;
            println!(
                "{}  {:>12.2} {}  from {} ({})",
                meta.issue_date,
                meta.gross_amount,
                meta.currency,
                meta.seller.name.as_deref().unwrap_or("?"),
                meta.seller.nip
            );
        }
        if !page.has_more {
            break;
        }
        offset += 1;
    }
    Ok(())
}
