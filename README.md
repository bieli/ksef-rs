# ksef-rs

[![crates.io](https://img.shields.io/crates/v/ksef-rs.svg)](https://crates.io/crates/ksef-rs)
[![docs.rs](https://docs.rs/ksef-rs/badge.svg)](https://docs.rs/ksef-rs)
[![CI](https://github.com/bieli/ksef-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/bieli/ksef-rs/actions/workflows/ci.yml)
[![Live tests](https://github.com/bieli/ksef-rs/actions/workflows/live-tests.yml/badge.svg)](https://github.com/bieli/ksef-rs/actions/workflows/live-tests.yml)
![MSRV](https://img.shields.io/badge/MSRV-1.89-blue)
![License](https://img.shields.io/crates/l/ksef-rs.svg)

**🇵🇱 [Polska wersja dokumentacji → README.pl.md](README.pl.md)**

An async Rust client for **KSeF 2.0**, the Polish National e-Invoice System
(*Krajowy System e-Faktur*) run by the Ministry of Finance.

It is meant as a general-purpose library for anyone who has to talk to KSeF:
sole traders, companies, ERP/e-commerce vendors and software for accounting
offices. You get typed requests and responses, the mandatory cryptography is
done for you, and the whole flow is tested both against a mock server and
against the real KSeF TEST environment.

> **Disclaimer.** This is an independent open-source project. It is not
> affiliated with or endorsed by the Polish Ministry of Finance. It talks
> only to the official API (`api[-test|-demo].ksef.mf.gov.pl`). Always
> validate your integration on the TEST/DEMO environments before using
> production.

---

## Table of contents

- [Features](#features)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Environments](#environments)
- [Authentication](#authentication)
- [Sending invoices](#sending-invoices)
- [Receiving invoices](#receiving-invoices)
- [QR verification codes](#qr-verification-codes)
- [KSeF tokens and permissions](#ksef-tokens-and-permissions)
- [Errors, rate limits and retries](#errors-rate-limits-and-retries)
- [Security notes](#security-notes)
- [Testing](#testing)
- [Scope and roadmap](#scope-and-roadmap)
- [Contributing and releases](#contributing-and-releases)
- [License](#license)

## Features

| Area | What is covered |
|------|-----------------|
| Authentication | KSeF token (RSA-OAEP encrypted `token\|timestamp`). **XAdES-BES** signing of `AuthTokenRequest` with RSA or ECDSA P-256 keys (qualified certificate, company seal, KSeF certificate, or self-signed on TEST). Status polling, token redeem, **automatic access-token refresh**, logout, listing and revoking sessions |
| Online sessions | Open/close, AES-256-CBC encryption of every invoice, SHA-256 metadata, offline mode, technical corrections, waiting for the KSeF number, rejection details |
| Batch sessions | Builds the ZIP, splits it into ≤100 MB parts, encrypts and uploads them to pre-signed URLs, closes the session |
| Statuses and UPO | Session and invoice status, paged lists of session and failed invoices, UPO download per invoice, per session page, or from a pre-signed URL |
| Receiving invoices | Download XML by KSeF number, metadata search with all filters and paging, **encrypted bulk exports** with hash verification and decryption |
| KSeF tokens | Generate, list, status, wait until active, revoke |
| Permissions | Grant permissions to people (PESEL/NIP) and to entities such as accounting offices (NIP), revoke, check operation status, query your own permissions |
| Limits | API rate limits and context limits |
| QR codes | KOD I verification link (`qr`-feature SVG rendering) |
| Quality | `#![forbid(unsafe_code)]`, clippy pedantic, `Send + Sync + Clone` client, secrets redacted in `Debug`, AES keys zeroised on drop, forward-compatible enums, MSRV 1.89 |

## Installation

```toml
[dependencies]
ksef-rs = "0.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

| Cargo feature | Default | Description |
|---------------|---------|-------------|
| `batch` | ✅ | Batch sessions (adds the `zip` crate) |
| `qr` | ❌ | Render QR codes as SVG (adds the `qrcode` crate) |

TLS is provided by `rustls`, so OpenSSL is not needed (building its crypto
backend takes a C compiler). Server certificates are checked against the trust
store of the operating system: in minimal containers install `ca-certificates`.

## Quick start

```rust,no_run
use ksef_rs::{ContextIdentifier, Environment, FormCode, KsefClient, Nip};

#[tokio::main]
async fn main() -> ksef_rs::Result<()> {
    let client = KsefClient::new(Environment::Test)?;
    let nip = Nip::parse("5265877635")?; // checksum is validated

    // 1. Log in with a KSeF token generated in the KSeF taxpayer application.
    client.authenticate_with_ksef_token(&ContextIdentifier::nip(&nip), "<KSeF token>").await?;

    // 2. Send an FA(3) invoice.
    let session = client.open_online_session(FormCode::fa3()).await?;
    let sent = session.send_invoice(&std::fs::read("invoice.xml")?).await?;
    let invoice = session.wait_for_invoice(&sent, None).await?;
    println!("KSeF number: {}", invoice.ksef_number.unwrap_or_default());

    // 3. Close the session and fetch the official receipt (UPO).
    let session_ref = session.close().await?;
    let upo_xml = client.invoice_upo(&session_ref, &sent.reference_number).await?;
    std::fs::write("upo.xml", upo_xml)?;
    Ok(())
}
```

You don't have a KSeF token yet? Run the zero-setup tour of the TEST environment.
It creates a random NIP and a self-signed certificate, logs in with XAdES and
prints a fresh token:

```bash
cargo run --example test_env_quickstart
```

Other examples: [`send_invoice`](examples/send_invoice.rs) and
[`download_invoices`](examples/download_invoices.rs).

## Environments

| `Environment` | API | Purpose |
|---------------|-----|---------|
| `Test` | `https://api-test.ksef.mf.gov.pl/v2` | Integration testing, release candidates, self-signed certificates allowed. Data is **shared** between integrators, so use fictitious data only |
| `Demo` | `https://api-demo.ksef.mf.gov.pl/v2` | Pre-production with the production configuration |
| `Production` | `https://api.ksef.mf.gov.pl/v2` | Legally binding invoices |
| `Custom { .. }` | anything | Mock servers, proxies |

Official API reference: <https://api.ksef.mf.gov.pl/docs/v2/index.html> ·
documentation: <https://github.com/CIRFMF/ksef-docs>.

## Authentication

Every API session starts in a **context**: the company (NIP), subunit
(internal id), EU entity (NIP-VAT UE) or Peppol provider on whose behalf you
act.

### With a KSeF token

Best for servers and integrations. The token is created once (in the MF web
application or with `generate_token`) and has a subset of the creator's permissions.

```rust,no_run
# async fn f(client: ksef_rs::KsefClient, nip: ksef_rs::Nip) -> ksef_rs::Result<()> {
use ksef_rs::ContextIdentifier;
let tokens = client
    .authenticate_with_ksef_token(&ContextIdentifier::nip(&nip), &std::env::var("KSEF_TOKEN").unwrap())
    .await?;
# Ok(()) }
```

### With a XAdES signature (certificate)

Use a qualified certificate of a person (PESEL/NIP in `serialNumber`), a
company seal (`organizationIdentifier = VATPL-<NIP>`) or a KSeF certificate.
Keys must be PKCS#8 PEM/DER (RSA ≥ 2048 or ECDSA P-256). To convert a `.p12` file:

```bash
# cert.pem may contain the whole chain, the certificate of the key is picked automatically
openssl pkcs12 -in cert.p12 -nokeys -out cert.pem
openssl pkcs12 -in cert.p12 -nocerts -nodes | openssl pkcs8 -topk8 -nocrypt -out key.pem
```

```rust,no_run
# async fn f(client: ksef_rs::KsefClient, nip: ksef_rs::Nip) -> ksef_rs::Result<()> {
use ksef_rs::{ContextIdentifier, SubjectIdentifierType, XadesSigner};
let signer = XadesSigner::from_pem(&std::fs::read_to_string("cert.pem")?, &std::fs::read_to_string("key.pem")?)?;
client
    .authenticate_with_xades(&ContextIdentifier::nip(&nip), SubjectIdentifierType::CertificateSubject, &signer)
    .await?;
# Ok(()) }
```

The signature is an enveloped XAdES-BES with exclusive canonicalisation. KSeF
accepts it, and it is verified against the real TEST environment in CI.
For hardware tokens or Profil Zaufany, sign the XML from
`AuthTokenRequest::to_xml()` with your own tool and pass the signed document to
`submit_xades_auth`. Then call `wait_for_authentication` and `redeem_tokens`.

### Token lifecycle

* The access token is refreshed automatically shortly before it expires, and
  once more if KSeF answers `401`.
* Persist the tokens (securely!) with `client.tokens()`, and restore them with
  `KsefClient::builder(env).tokens(saved)` or `client.set_tokens(..)`.
* `client.logout()` revokes the session on the server and clears the tokens.

## Sending invoices

### Online session (one invoice per request)

```rust,no_run
# async fn f(client: ksef_rs::KsefClient, xml: Vec<u8>) -> ksef_rs::Result<()> {
use ksef_rs::session::SendInvoiceOptions;
use ksef_rs::FormCode;

let session = client.open_online_session(FormCode::fa3()).await?;
let sent = session.send_invoice(&xml).await?;
// For an invoice issued offline:
let _ = session.send_invoice_with(&xml, &SendInvoiceOptions { offline_mode: true, ..Default::default() }).await;

match session.wait_for_invoice(&sent, None).await {
    Ok(inv) => println!("accepted: {:?}", inv.ksef_number),
    Err(ksef_rs::Error::OperationFailed { status, .. }) => println!("rejected {}: {:?}", status.code, status.details),
    Err(e) => return Err(e),
}
let reference = session.close().await?;
let status = client.wait_for_session(&reference, None).await?; // collective UPO ready
# Ok(()) }
```

Form codes: `FormCode::fa3()` (FA(3), required since 1 Feb 2026),
`FormCode::fa2()` (TEST only), `FormCode::fa_rr()`, or `FormCode::new(..)` for
any other schema.

### Batch session (many invoices)

```rust,no_run
# async fn f(client: ksef_rs::KsefClient) -> ksef_rs::Result<()> {
use ksef_rs::session::batch::{BatchOptions, BatchPackage};
use ksef_rs::FormCode;

let package = BatchPackage::from_invoices([
    ("FV-1.xml", std::fs::read("FV-1.xml")?),
    ("FV-2.xml", std::fs::read("FV-2.xml")?),
])?;
let reference = client.send_batch(FormCode::fa3(), &package, &BatchOptions::default()).await?;
let status = client.wait_for_session(&reference, None).await?;
println!("{:?} accepted, {:?} rejected", status.successful_invoice_count, status.failed_invoice_count);
let rejected = client.session_failed_invoices(&reference, None, None).await?;
# Ok(()) }
```

## Receiving invoices

```rust,no_run
# async fn f(client: ksef_rs::KsefClient) -> ksef_rs::Result<()> {
use ksef_rs::jiff::{SignedDuration, Timestamp};
use ksef_rs::invoices::{DateRange, DateType, ExportOptions, InvoiceQueryFilters, Page, SubjectType};

// Invoices where you are the buyer, from the last 7 days.
let filters = InvoiceQueryFilters::new(
    SubjectType::Subject2,
    DateRange::new(DateType::PermanentStorage, Timestamp::now() - SignedDuration::from_hours(7 * 24), None),
);
let page = client.query_invoice_metadata(&filters, Page { size: Some(100), ..Page::default() }).await?;
for meta in &page.invoices {
    let xml = client.get_invoice(&meta.ksef_number).await?;
}

// Large volumes: asynchronous, encrypted export (ZIP with XML files and _metadata.json).
let export = client.start_invoice_export(&filters, ExportOptions::default()).await?;
let status = client.wait_for_export(&export.reference_number, None).await?;
if let Some(package) = status.package {
    let zip = client.download_export(&package, &export.key).await?; // hashes verified, decrypted
}
# Ok(()) }
```

`SubjectType`: `Subject1` = issued by you (seller), `Subject2` = received (buyer),
`Subject3` = third party, `SubjectAuthorized` = authorised subject.

## QR verification codes

Invoices handed to the buyer outside KSeF (PDF, paper) must show a QR code
(KOD I) that links to the invoice in KSeF:

```rust
use ksef_rs::{qr, Environment, Nip};

let url = qr::invoice_verification_url(
    &Environment::Production,
    &Nip::parse("1111111111").unwrap(),
    ksef_rs::jiff::civil::date(2026, 2, 1),        // P_1, issue date
    b"<Faktura>...</Faktura>",                     // exact bytes sent to KSeF
);
// With the `qr` feature: let svg = qr::render_svg(&url, 5)?;
```

Print the KSeF number under the code, or `OFFLINE` while you don't have it yet.

## KSeF tokens and permissions

```rust,no_run
# async fn f(client: ksef_rs::KsefClient) -> ksef_rs::Result<()> {
use ksef_rs::tokens::{GenerateTokenRequest, TokenPermission};
use ksef_rs::permissions::{EntityPermission, EntityPermissionType, EntityPermissionsGrant};

// A token for your ERP system (the secret is shown only once!).
let token = client.generate_token(&GenerateTokenRequest {
    permissions: vec![TokenPermission::InvoiceRead, TokenPermission::InvoiceWrite],
    description: "ERP integration".into(),
    valid_from: None,
    valid_to: None,
}).await?;
client.wait_for_token_active(&token.reference_number, None).await?;

// Let your accounting office (by NIP) read and send invoices.
let op = client.grant_entity_permissions(&EntityPermissionsGrant {
    nip: "5260250274".into(),
    full_name: "Biuro Rachunkowe Sp. z o.o.".into(),
    permissions: vec![
        EntityPermission { permission_type: EntityPermissionType::InvoiceRead, can_delegate: true },
        EntityPermission { permission_type: EntityPermissionType::InvoiceWrite, can_delegate: true },
    ],
    description: "Accounting".into(),
}).await?;
client.wait_for_permission_operation(&op, None).await?;
# Ok(()) }
```

## Errors, rate limits and retries

All fallible calls return `ksef_rs::Result<T>`. Key variants of `ksef_rs::Error`:

| Variant | Meaning |
|---------|---------|
| `Api(ApiError)` | HTTP error from KSeF. The legacy `ExceptionResponse` and RFC 9457 Problem Details formats are both normalised: `status`, `title`, `detail`, `details[].code` (e.g. `21405`), `trace_id`, `retry_after` |
| `OperationFailed { operation, status }` | An asynchronous operation ended with an error code (e.g. authentication `450`, invoice `450` semantic error, `440` duplicate) |
| `Timeout` | A `wait_for_*` helper gave up (see `PollingOptions`) |
| `NotAuthenticated` | No valid tokens |
| `Integrity` / `Crypto` | Hash mismatch, bad certificate, decryption error |
| `InvalidInput` | Rejected locally before any request was sent |

Helpers: `err.has_code(21405)`, `err.http_status()`, `err.is_rate_limited()`.

KSeF enforces per-endpoint [rate limits](https://github.com/CIRFMF/ksef-docs/blob/main/limity/limity-api.md).
Responses `429` and `503` are retried automatically, honouring `Retry-After`
(`RetryPolicy`: 3 retries by default, never waiting longer than `max_delay`).
`client.rate_limits()` returns the limits that currently apply.

```rust,no_run
use std::time::Duration;
use ksef_rs::{Environment, KsefClient, PollingOptions, RetryPolicy};
let client = KsefClient::builder(Environment::Production)
    .user_agent("my-erp/2.3")
    .timeout(Duration::from_secs(30))            // a single API request
    .transfer_timeout(Duration::from_secs(1200)) // a single batch/export part
    .retry_policy(RetryPolicy { max_retries: 5, ..RetryPolicy::default() })
    .polling(PollingOptions { interval: Duration::from_secs(2), timeout: Duration::from_secs(600) })
    .build()?;
# Ok::<(), ksef_rs::Error>(())
```

Logging uses [`tracing`](https://docs.rs/tracing) (`RUST_LOG=ksef_rs=debug`).
Secrets are never logged.

## Security notes

* KSeF tokens, access/refresh tokens and private keys are secrets: keep them
  in a secrets manager, not in source code. `Debug` output of this crate's
  types shows `***` instead of secrets, and AES keys are zeroised on drop.
  Error messages and logs contain neither tokens nor the signatures of
  pre-signed URLs.
* Only the Ministry of Finance public keys downloaded over TLS from the
  selected environment are used for encryption. They are cached and
  refreshed when they expire.
* Download hashes of export parts are verified before decryption.
* Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## Testing

```bash
cargo test --all-features   # unit tests + mock-server integration tests + doctests (offline)
cargo test --all-features --test live_test_env -- --ignored --nocapture --test-threads=1   # real KSeF TEST
```

* **Unit tests** cover crypto known-answer vectors, RSA-OAEP round trips, XAdES
  digests and signature verification, NIP checksum, serde shapes taken from
  the official OpenAPI spec, and error parsing.
* **Mock integration tests** (`tests/mock_api.rs`, [wiremock]) check every
  request on the wire. The mock holds the private key, so it decrypts the
  token, AES key, invoices and batch parts. Retries, 401 refresh, polling
  timeouts and tampered downloads are covered too.
* **Live tests** (`tests/live_test_env.rs`) need **no secrets**. They create a
  random NIP and a self-signed seal, then run the whole lifecycle on KSeF TEST:
  XAdES login → online invoice → UPO → download → metadata search → export →
  batch → token generation → token login → revoke → logout. They run on a
  schedule in GitHub Actions.

[wiremock]: https://docs.rs/wiremock

## Scope and roadmap

Not implemented yet (contributions welcome):

* KOD II (offline certificate QR code) and KSeF certificate enrollment (`/certificates`)
* The full permissions API (subunits, EU entities, indirect grants, authorizations)
* Subunit internal ids, collective identifiers, Peppol provider queries, `/testdata` helpers
* Building and validating FA(3) XML (this crate sends XML you produce)
* XAdES with PKCS#11 hardware tokens (sign externally, see above)

## Contributing and releases

* Issues and pull requests are welcome. Please run `cargo fmt`,
  `cargo clippy --all-targets --all-features -- -D warnings` and `cargo test --all-features`
  before submitting. See [CONTRIBUTING.md](CONTRIBUTING.md).
* CI runs on every push and PR: fmt, clippy (3 feature sets), tests on
  Linux/macOS/Windows, MSRV, docs, `cargo-deny`, coverage and a packaging dry run.
* **Releases** are automated: update `version` in `Cargo.toml` and
  `CHANGELOG.md` on `main`, then push a tag `vX.Y.Z`. The `release` workflow verifies,
  publishes to [crates.io](https://crates.io/crates/ksef-rs) (Trusted Publishing or
  a `CRATES_TOKEN` secret) and creates a GitHub release.
* Versioning follows [SemVer](https://semver.org/). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Unless you
explicitly state otherwise, any contribution you intentionally submit for
inclusion in this crate shall be licensed as above, without any additional
terms or conditions.
