//! Verification links and QR codes printed on invoice visualisations (KOD I).
//!
//! When an invoice reaches the buyer outside KSeF (PDF, paper, e-mail), its
//! visualisation must carry a QR code with a link of this form:
//!
//! `{qr-host}/invoice/{sellerNip}/{DD-MM-YYYY}/{SHA-256 of the XML, Base64URL}`
//!
//! Under the code, print the KSeF number, or `OFFLINE` while it is not known yet.

use chrono::NaiveDate;

use crate::crypto::sha256_base64url;
use crate::environment::Environment;
use crate::model::Nip;

/// Builds the KOD I verification URL from the invoice XML bytes.
///
/// `issue_date` is the `P_1` field of the invoice and `seller_nip` the
/// `Podmiot1` NIP. The XML must be byte-identical to the file sent to KSeF.
///
/// ```
/// use chrono::NaiveDate;
/// use ksef_rs::{Environment, Nip, qr};
/// let url = qr::invoice_verification_url(
///     &Environment::Test,
///     &Nip::parse("1111111111").unwrap(),
///     NaiveDate::from_ymd_opt(2026, 2, 1).unwrap(),
///     b"<Faktura/>",
/// );
/// assert!(url.starts_with("https://qr-test.ksef.mf.gov.pl/invoice/1111111111/01-02-2026/"));
/// ```
pub fn invoice_verification_url(
    env: &Environment,
    seller_nip: &Nip,
    issue_date: NaiveDate,
    invoice_xml: &[u8],
) -> String {
    invoice_verification_url_from_hash(env, seller_nip, issue_date, &sha256_base64url(invoice_xml))
}

/// Builds the KOD I verification URL from an already computed hash.
///
/// `invoice_hash` may be standard Base64 (as returned by KSeF APIs) or
/// Base64URL; it is normalised to unpadded Base64URL.
pub fn invoice_verification_url_from_hash(
    env: &Environment,
    seller_nip: &Nip,
    issue_date: NaiveDate,
    invoice_hash: &str,
) -> String {
    let hash: String = invoice_hash
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    format!("{}/invoice/{}/{}/{}", env.qr_base_url(), seller_nip, issue_date.format("%d-%m-%Y"), hash)
}

/// Renders `data` (e.g. a verification URL) as an SVG QR code
/// (ISO/IEC 18004, error correction level M). Requires the `qr` feature.
///
/// # Errors
/// [`crate::Error::InvalidInput`] if the data is too long for a QR code.
#[cfg(feature = "qr")]
pub fn render_svg(data: &str, module_px: u32) -> crate::Result<String> {
    let code = qrcode::QrCode::with_error_correction_level(data.as_bytes(), qrcode::EcLevel::M)
        .map_err(|e| crate::Error::InvalidInput(format!("cannot encode QR code: {e}")))?;
    Ok(code.render::<qrcode::render::svg::Color<'_>>().module_dimensions(module_px, module_px).quiet_zone(true).build())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_documentation_example() {
        // From the official KSeF documentation (kody-qr.md).
        let url = invoice_verification_url_from_hash(
            &Environment::Test,
            &Nip::parse("1111111111").unwrap(),
            NaiveDate::from_ymd_opt(2026, 2, 1).unwrap(),
            "UtQp9Gpc51y-u3xApZjIjgkpZ01js-J8KflSPW8WzIE",
        );
        assert_eq!(
            url,
            "https://qr-test.ksef.mf.gov.pl/invoice/1111111111/01-02-2026/UtQp9Gpc51y-u3xApZjIjgkpZ01js-J8KflSPW8WzIE"
        );
    }

    #[test]
    fn standard_base64_is_normalised() {
        let url = invoice_verification_url_from_hash(
            &Environment::Production,
            &Nip::parse("1111111111").unwrap(),
            NaiveDate::from_ymd_opt(2026, 12, 31).unwrap(),
            "UtQp9Gpc51y+u3xApZjIjgkpZ01js+J8KflSPW8WzIE=",
        );
        assert_eq!(
            url,
            "https://qr.ksef.mf.gov.pl/invoice/1111111111/31-12-2026/UtQp9Gpc51y-u3xApZjIjgkpZ01js-J8KflSPW8WzIE"
        );
    }

    #[test]
    fn hash_is_computed_from_xml() {
        let nip = Nip::parse("1111111111").unwrap();
        let date = NaiveDate::from_ymd_opt(2026, 2, 1).unwrap();
        let a = invoice_verification_url(&Environment::Demo, &nip, date, b"abc");
        assert_eq!(
            a,
            "https://qr-demo.ksef.mf.gov.pl/invoice/1111111111/01-02-2026/ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
        );
    }

    #[cfg(feature = "qr")]
    #[test]
    fn renders_svg() {
        let svg = render_svg("https://qr-test.ksef.mf.gov.pl/invoice/x", 4).unwrap();
        assert!(svg.starts_with("<?xml") && svg.contains("<svg"));
    }
}
