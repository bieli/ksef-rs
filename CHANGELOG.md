# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-12

Initial release, targeting KSeF API 2.0 (verified against API 2.10.1 on PROD and 2.11.0 on TEST/DEMO).

### Added
- `KsefClient`: async, `Send + Sync + Clone`, with retries on `429`/`503` that honour `Retry-After`, automatic access-token refresh, a cached MF public key, and separate timeouts for API requests and file transfers.
- Authentication with a KSeF token and with XAdES-BES (RSA / ECDSA P-256, certificate chains from `.p12` files), status polling, token redeem and refresh, logout, and authentication-session management.
- Online and batch sessions with AES-256-CBC / RSA-OAEP encryption, statuses, failed-invoice lists and UPO download.
- Invoice download by KSeF number, metadata queries, and encrypted exports with hash verification.
- KSeF token management (`rev2` endpoints), common permission grants, rate and context limits.
- KOD I QR verification links, plus optional SVG rendering (`qr` feature).
- Unit tests, mock-server integration tests, and live end-to-end tests against the KSeF TEST environment.
- CI (fmt, clippy, tests on 3 OSes, MSRV 1.89, docs, cargo-deny, coverage) and a tag-driven release to crates.io.
- Dates and times use [`jiff`](https://crates.io/crates/jiff) (`jiff::Timestamp`, `jiff::civil::Date`), re-exported as `ksef_rs::jiff`.
