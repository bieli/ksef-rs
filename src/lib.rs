//! # ksef-rs
//!
//! An async Rust client for **KSeF 2.0**, the Polish National e-Invoice System
//! (*Krajowy System e-Faktur*) operated by the Ministry of Finance.
//!
//! It targets the official API (`https://api.ksef.mf.gov.pl/v2`) and covers:
//!
//! * **authentication**: KSeF token or XAdES signature (qualified certificate,
//!   company seal, KSeF certificate, or self-signed on TEST), with automatic
//!   access-token refresh ([`auth`]);
//! * **sending invoices** in online and batch sessions, with the required
//!   AES-256/RSA-OAEP encryption done for you, plus statuses and UPO receipts ([`session`]);
//! * **receiving invoices**: download by KSeF number, metadata search and
//!   encrypted bulk exports ([`invoices`]);
//! * **KSeF token** management ([`tokens`]), common **permission** grants
//!   ([`permissions`]), **limits** ([`limits`]) and **QR verification links** ([`qr`]).
//!
//! ## Quick start
//!
//! ```no_run
//! use ksef_rs::{ContextIdentifier, Environment, FormCode, KsefClient, Nip};
//!
//! # async fn run() -> ksef_rs::Result<()> {
//! let client = KsefClient::new(Environment::Test)?;
//! let nip = Nip::parse("5265877635")?;
//!
//! // 1. Authenticate with a KSeF token (generated in the KSeF taxpayer app).
//! client.authenticate_with_ksef_token(&ContextIdentifier::nip(&nip), "<KSeF token>").await?;
//!
//! // 2. Send an FA(3) invoice in an online session.
//! let session = client.open_online_session(FormCode::fa3()).await?;
//! let sent = session.send_invoice(std::fs::read("invoice.xml")?.as_slice()).await?;
//! let invoice = session.wait_for_invoice(&sent, None).await?;
//! println!("KSeF number: {:?}", invoice.ksef_number);
//!
//! // 3. Close the session and fetch the official receipt (UPO).
//! let reference = session.close().await?;
//! let status = client.wait_for_session(&reference, None).await?;
//! for page in status.upo.into_iter().flat_map(|u| u.pages) {
//!     let upo_xml = client.session_upo(&reference, &page.reference_number).await?;
//!     println!("{upo_xml}");
//! }
//! # Ok(()) }
//! ```
//!
//! ## Feature flags
//!
//! | Feature | Default | Description |
//! |---------|---------|-------------|
//! | `batch` | yes     | Batch sessions (ZIP packages) via the `zip` crate. |
//! | `qr`    | no      | Render verification QR codes as SVG. |
#![cfg_attr(docsrs, feature(doc_cfg))]

pub mod auth;
mod client;
pub mod crypto;
pub mod environment;
pub mod error;
pub mod invoices;
pub mod limits;
pub mod model;
pub mod permissions;
pub mod qr;
pub mod security;
pub mod session;
pub mod tokens;

/// Date and time types used in the API ([`jiff::Timestamp`], [`jiff::civil::Date`]),
/// re-exported so you do not need a matching `jiff` dependency.
pub use jiff;
/// The HTTP client, re-exported for [`KsefClientBuilder::http_client`] and [`Error::Http`].
pub use reqwest;

pub use auth::{AuthTokens, SubjectIdentifierType, XadesSigner};
pub use client::{KsefClient, KsefClientBuilder, PollingOptions, RetryPolicy};
pub use environment::Environment;
pub use error::{ApiError, ApiErrorDetail, Error, Result};
pub use model::{ContextIdentifier, FormCode, Nip, StatusInfo};

// Compile the code samples of both READMEs as doctests, so they never drift from the API.
// They use every optional feature, so they are compiled only when all are enabled.
#[cfg(all(doctest, feature = "batch", feature = "qr"))]
#[doc = include_str!("../README.md")]
struct ReadmeEnglish;

#[cfg(all(doctest, feature = "batch", feature = "qr"))]
#[doc = include_str!("../README.pl.md")]
struct ReadmePolish;
