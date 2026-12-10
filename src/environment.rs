//! KSeF environments (TEST, DEMO, PRODUCTION) and their base URLs.

use std::fmt;

use url::Url;

/// A KSeF environment published by the Polish Ministry of Finance.
///
/// | Variant      | API base URL                          | QR verification host            |
/// |--------------|---------------------------------------|---------------------------------|
/// | `Test`       | `https://api-test.ksef.mf.gov.pl/v2`  | `https://qr-test.ksef.mf.gov.pl`|
/// | `Demo`       | `https://api-demo.ksef.mf.gov.pl/v2`  | `https://qr-demo.ksef.mf.gov.pl`|
/// | `Production` | `https://api.ksef.mf.gov.pl/v2`       | `https://qr.ksef.mf.gov.pl`     |
///
/// `Test` accepts self-signed certificates and fictitious data. It is shared
/// between all integrators, so never send real data there. `Demo` mirrors the
/// production configuration. `Production` issues legally binding invoices.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Environment {
    /// Integration test environment (release candidates, self-signed certificates allowed).
    Test,
    /// Pre-production environment, configured like production.
    Demo,
    /// Production environment: invoices sent here are legally binding.
    Production,
    /// Custom endpoints, for example a mock server in tests or a proxy.
    Custom {
        /// API base URL including the version prefix, e.g. `http://127.0.0.1:8080/v2`.
        api_base: Url,
        /// Base URL used to build QR verification links.
        qr_base: Url,
    },
}

impl Environment {
    /// Builds a [`Environment::Custom`] from string URLs.
    ///
    /// # Errors
    /// Returns [`crate::Error::InvalidInput`] if either URL cannot be parsed.
    pub fn custom(api_base: &str, qr_base: &str) -> crate::Result<Self> {
        let parse = |s: &str| Url::parse(s).map_err(|e| crate::Error::InvalidInput(format!("invalid URL `{s}`: {e}")));
        Ok(Self::Custom { api_base: parse(api_base)?, qr_base: parse(qr_base)? })
    }

    /// API base URL including the `/v2` version prefix, without a trailing slash.
    pub fn api_base_url(&self) -> String {
        match self {
            Self::Test => "https://api-test.ksef.mf.gov.pl/v2".to_owned(),
            Self::Demo => "https://api-demo.ksef.mf.gov.pl/v2".to_owned(),
            Self::Production => "https://api.ksef.mf.gov.pl/v2".to_owned(),
            Self::Custom { api_base, .. } => api_base.as_str().trim_end_matches('/').to_owned(),
        }
    }

    /// Base URL of the QR-code verification service, without a trailing slash.
    pub fn qr_base_url(&self) -> String {
        match self {
            Self::Test => "https://qr-test.ksef.mf.gov.pl".to_owned(),
            Self::Demo => "https://qr-demo.ksef.mf.gov.pl".to_owned(),
            Self::Production => "https://qr.ksef.mf.gov.pl".to_owned(),
            Self::Custom { qr_base, .. } => qr_base.as_str().trim_end_matches('/').to_owned(),
        }
    }

    /// `true` only for [`Environment::Production`].
    pub fn is_production(&self) -> bool {
        matches!(self, Self::Production)
    }
}

impl fmt::Display for Environment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Test => f.write_str("TEST"),
            Self::Demo => f.write_str("DEMO"),
            Self::Production => f.write_str("PRODUCTION"),
            Self::Custom { api_base, .. } => write!(f, "CUSTOM({api_base})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_urls() {
        assert_eq!(Environment::Test.api_base_url(), "https://api-test.ksef.mf.gov.pl/v2");
        assert_eq!(Environment::Demo.api_base_url(), "https://api-demo.ksef.mf.gov.pl/v2");
        assert_eq!(Environment::Production.api_base_url(), "https://api.ksef.mf.gov.pl/v2");
        assert_eq!(Environment::Test.qr_base_url(), "https://qr-test.ksef.mf.gov.pl");
        assert_eq!(Environment::Production.qr_base_url(), "https://qr.ksef.mf.gov.pl");
    }

    #[test]
    fn custom_strips_trailing_slash() {
        let env = Environment::custom("http://localhost:1234/v2/", "http://localhost:1234/qr/").unwrap();
        assert_eq!(env.api_base_url(), "http://localhost:1234/v2");
        assert_eq!(env.qr_base_url(), "http://localhost:1234/qr");
        assert!(!env.is_production());
    }

    #[test]
    fn custom_rejects_garbage() {
        assert!(Environment::custom("not a url", "http://x").is_err());
    }

    #[test]
    fn only_production_is_production() {
        assert!(Environment::Production.is_production());
        assert!(!Environment::Test.is_production());
        assert_eq!(Environment::Demo.to_string(), "DEMO");
    }
}
