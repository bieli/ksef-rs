//! Authentication: challenge → (KSeF token | XAdES signature) → status → token redeem/refresh.
//!
//! Most applications only need one of the high-level helpers:
//!
//! * [`KsefClient::authenticate_with_ksef_token`]: uses a KSeF token generated
//!   in the taxpayer web application or through [`KsefClient::generate_token`].
//! * [`KsefClient::authenticate_with_xades`]: signs an `AuthTokenRequest`
//!   document with your certificate (a qualified certificate, a company seal,
//!   a KSeF certificate, or a self-signed one on TEST).
//!
//! Both run the whole flow and store the resulting [`AuthTokens`] in the
//! client. Afterwards, every call refreshes the access token automatically.

pub mod xades;

use jiff::Timestamp;
use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::client::{Auth, KsefClient, PollingOptions, path_segment};
use crate::crypto::encrypt_ksef_token;
use crate::model::{ContextIdentifier, StatusInfo, TokenInfo};
use crate::security::PublicKeyUsage;
use crate::{Error, Result};

pub use xades::{AuthTokenRequest, SubjectIdentifierType, XadesSigner};

/// Response of `POST /auth/challenge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AuthChallenge {
    /// The challenge, valid for 10 minutes.
    pub challenge: String,
    /// Challenge timestamp.
    pub timestamp: Timestamp,
    /// Challenge timestamp in Unix milliseconds (used to encrypt KSeF tokens).
    pub timestamp_ms: i64,
    /// Client IP address as seen by KSeF.
    #[serde(default)]
    pub client_ip: Option<String>,
}

/// Optional IP restrictions for the issued access token.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizationPolicy {
    /// Allowed client IP addresses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_ips: Option<AllowedIps>,
}

/// Allowed IPv4 addresses, ranges (`a.b.c.d-e.f.g.h`) and masks (CIDR).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AllowedIps {
    /// Single addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip4_addresses: Vec<String>,
    /// Ranges.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip4_ranges: Vec<String>,
    /// CIDR masks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip4_masks: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InitTokenAuthenticationRequest<'a> {
    challenge: &'a str,
    context_identifier: &'a ContextIdentifier,
    encrypted_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization_policy: Option<&'a AuthorizationPolicy>,
}

/// Response of `POST /auth/ksef-token` and `POST /auth/xades-signature`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AuthenticationInit {
    /// Reference number of the authentication operation.
    pub reference_number: String,
    /// Temporary token used to check status and redeem tokens.
    pub authentication_token: TokenInfo,
}

/// A value with a machine code, the raw code sent by the server and a display name.
///
/// KSeF uses this shape (in `rev2` endpoints) so that new values can be added
/// without breaking clients: unknown codes become `FutureValue`/`Unknown`, and
/// `raw_code` keeps the original string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Coded<T> {
    /// Parsed code.
    pub code: T,
    /// The code exactly as sent by the server.
    pub raw_code: String,
    /// Human readable name.
    pub display_name: String,
}

/// Category of the authentication method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum AuthenticationMethodCategory {
    /// XAdES signature (qualified signature/seal, trusted profile, KSeF certificate).
    XadesSignature,
    /// National node (login.gov.pl).
    NationalNode,
    /// KSeF token.
    Token,
    /// Value added to the API later.
    #[serde(other)]
    Unknown,
}

/// How the subject authenticated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AuthenticationMethodInfo {
    /// Method category.
    pub category: Coded<AuthenticationMethodCategory>,
    /// Detailed method code.
    pub code: String,
    /// Human readable name.
    pub display_name: String,
}

/// Status of an authentication operation (`GET /auth/rev2/{referenceNumber}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AuthenticationStatus {
    /// When authentication started.
    pub start_date: Timestamp,
    /// Method used.
    pub authentication_method_info: AuthenticationMethodInfo,
    /// Status: `100` in progress, `200` success, `>= 400` failure.
    pub status: StatusInfo,
    /// Whether tokens have already been redeemed.
    #[serde(default)]
    pub is_token_redeemed: Option<bool>,
    /// Last refresh of the access token.
    #[serde(default)]
    pub last_token_refresh_date: Option<Timestamp>,
    /// Refresh token expiry.
    #[serde(default)]
    pub refresh_token_valid_until: Option<Timestamp>,
}

/// One authentication session (`GET /auth/sessions/rev2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AuthenticationSession {
    /// Reference number (use it to revoke the session).
    pub reference_number: String,
    /// `true` for the session of the token used in this request.
    #[serde(default)]
    pub is_current: bool,
    /// When authentication started.
    pub start_date: Timestamp,
    /// Method used.
    pub authentication_method_info: AuthenticationMethodInfo,
    /// Status.
    pub status: StatusInfo,
    /// Whether tokens were redeemed.
    #[serde(default)]
    pub is_token_redeemed: Option<bool>,
    /// Last refresh of the access token.
    #[serde(default)]
    pub last_token_refresh_date: Option<Timestamp>,
    /// Refresh token expiry.
    #[serde(default)]
    pub refresh_token_valid_until: Option<Timestamp>,
}

/// A page of authentication sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AuthenticationSessionList {
    /// Token for the next page (pass it back to get more).
    #[serde(default)]
    pub continuation_token: Option<String>,
    /// Sessions.
    pub items: Vec<AuthenticationSession>,
}

/// Access and refresh tokens.
///
/// The access token is short-lived (minutes). The refresh token lasts up to
/// 7 days. Treat both as secrets: `Debug` output hides them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthTokens {
    /// JWT used as `Authorization: Bearer` for API calls.
    pub access_token: TokenInfo,
    /// JWT used to obtain new access tokens.
    pub refresh_token: TokenInfo,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RefreshResponse {
    access_token: TokenInfo,
}

impl KsefClient {
    // ------------------------------------------------------------ low level

    /// `POST /auth/challenge`: starts authentication.
    pub async fn auth_challenge(&self) -> Result<AuthChallenge> {
        self.send_json(self.request(Method::POST, "/auth/challenge", Auth::None)).await
    }

    /// `POST /auth/ksef-token`: submits an encrypted KSeF token.
    ///
    /// The token is encrypted here with the current MF public key
    /// (`KsefTokenEncryption`), as `token|timestampMs` with RSA-OAEP-SHA256.
    pub async fn submit_ksef_token_auth(
        &self,
        challenge: &AuthChallenge,
        context: &ContextIdentifier,
        ksef_token: &str,
        policy: Option<&AuthorizationPolicy>,
    ) -> Result<AuthenticationInit> {
        if ksef_token.trim().is_empty() {
            return Err(Error::InvalidInput("KSeF token must not be empty".into()));
        }
        let (cert, key_id) = self.encryption_certificate(PublicKeyUsage::KsefTokenEncryption).await?;
        let body = InitTokenAuthenticationRequest {
            challenge: &challenge.challenge,
            context_identifier: context,
            encrypted_token: encrypt_ksef_token(&cert, ksef_token.trim(), challenge.timestamp_ms)?,
            public_key_id: Some(key_id),
            authorization_policy: policy,
        };
        self.send_json(self.request(Method::POST, "/auth/ksef-token", Auth::None).json(&body)?.secret_response()).await
    }

    /// `POST /auth/xades-signature`: submits a signed `AuthTokenRequest` XML.
    ///
    /// `verify_certificate_chain` is meaningful only on TEST, where `false`
    /// allows self-signed certificates. Pass `None` to use the server default.
    pub async fn submit_xades_auth(
        &self,
        signed_xml: &str,
        verify_certificate_chain: Option<bool>,
    ) -> Result<AuthenticationInit> {
        let req = self
            .request(Method::POST, "/auth/xades-signature", Auth::None)
            .query_opt("verifyCertificateChain", verify_certificate_chain)
            .xml(signed_xml.to_owned())
            .secret_response();
        self.send_json(req).await
    }

    /// `GET /auth/rev2/{referenceNumber}`: status of an authentication operation.
    pub async fn auth_status(&self, init: &AuthenticationInit) -> Result<AuthenticationStatus> {
        let path = format!("/auth/rev2/{}", path_segment(&init.reference_number));
        self.send_json(self.request(Method::GET, &path, Auth::Bearer(&init.authentication_token.token))).await
    }

    /// Polls [`Self::auth_status`] until authentication succeeds or fails.
    ///
    /// # Errors
    /// [`Error::OperationFailed`] with the KSeF status (e.g. `450` invalid
    /// token, `460` certificate error) or [`Error::Timeout`].
    pub async fn wait_for_authentication(
        &self,
        init: &AuthenticationInit,
        options: Option<PollingOptions>,
    ) -> Result<AuthenticationStatus> {
        self.poll_status("authentication", options, || self.auth_status(init), |s| &s.status).await
    }

    /// `POST /auth/token/redeem`: exchanges a successful authentication for
    /// access and refresh tokens, and stores them in the client. This works
    /// only once per authentication.
    pub async fn redeem_tokens(&self, init: &AuthenticationInit) -> Result<AuthTokens> {
        let req = self
            .request(Method::POST, "/auth/token/redeem", Auth::Bearer(&init.authentication_token.token))
            .secret_response();
        let tokens: AuthTokens = self.send_json(req).await?;
        self.set_tokens(Some(tokens.clone()));
        Ok(tokens)
    }

    /// `POST /auth/token/refresh`: obtains a new access token with the stored
    /// refresh token. Called automatically when needed.
    pub async fn refresh_access_token(&self) -> Result<TokenInfo> {
        let tokens = self.tokens().ok_or(Error::NotAuthenticated)?;
        let req = self
            .request(Method::POST, "/auth/token/refresh", Auth::Bearer(&tokens.refresh_token.token))
            .secret_response();
        // Boxed: `execute` may call this method, which calls `execute` again.
        let resp: RefreshResponse = Box::pin(self.send_json(req)).await?;
        self.store_refreshed(&tokens.refresh_token, resp.access_token.clone());
        Ok(resp.access_token)
    }

    // ----------------------------------------------------------- high level

    /// Runs the whole KSeF-token authentication flow and stores the tokens.
    ///
    /// ```no_run
    /// # async fn demo() -> ksef_rs::Result<()> {
    /// use ksef_rs::{ContextIdentifier, Environment, KsefClient, Nip};
    /// let client = KsefClient::new(Environment::Test)?;
    /// let ctx = ContextIdentifier::nip(&Nip::parse("5265877635")?);
    /// client.authenticate_with_ksef_token(&ctx, &std::env::var("KSEF_TOKEN").unwrap()).await?;
    /// # Ok(()) }
    /// ```
    pub async fn authenticate_with_ksef_token(
        &self,
        context: &ContextIdentifier,
        ksef_token: &str,
    ) -> Result<AuthTokens> {
        let challenge = self.auth_challenge().await?;
        let init = self.submit_ksef_token_auth(&challenge, context, ksef_token, None).await?;
        self.wait_for_authentication(&init, None).await?;
        self.redeem_tokens(&init).await
    }

    /// Runs the whole XAdES authentication flow and stores the tokens.
    ///
    /// The `AuthTokenRequest` is built and signed locally with `signer`.
    /// Self-signed certificates are accepted only by the TEST environment.
    pub async fn authenticate_with_xades(
        &self,
        context: &ContextIdentifier,
        subject_identifier_type: SubjectIdentifierType,
        signer: &XadesSigner,
    ) -> Result<AuthTokens> {
        let challenge = self.auth_challenge().await?;
        let request = AuthTokenRequest::new(&challenge.challenge, context.clone(), subject_identifier_type);
        let signed_xml = signer.sign(&request)?;
        let verify_chain = if matches!(self.environment(), crate::Environment::Test) { Some(false) } else { None };
        let init = self.submit_xades_auth(&signed_xml, verify_chain).await?;
        self.wait_for_authentication(&init, None).await?;
        self.redeem_tokens(&init).await
    }

    /// `GET /auth/sessions/rev2`: lists active authentication sessions of the context.
    pub async fn list_auth_sessions(
        &self,
        page_size: Option<u32>,
        continuation_token: Option<&str>,
    ) -> Result<AuthenticationSessionList> {
        let req = self
            .get("/auth/sessions/rev2")
            .query_opt("pageSize", page_size)
            .header_opt("x-continuation-token", continuation_token);
        self.send_json(req).await
    }

    /// `DELETE /auth/sessions/{referenceNumber}`: revokes another authentication session.
    pub async fn revoke_auth_session(&self, reference_number: &str) -> Result<()> {
        self.send_empty(self.delete(&format!("/auth/sessions/{}", path_segment(reference_number)))).await
    }

    /// `DELETE /auth/sessions/current`: logs out. The refresh token stops
    /// working and the stored tokens are cleared.
    pub async fn logout(&self) -> Result<()> {
        self.send_empty(self.delete("/auth/sessions/current")).await?;
        self.set_tokens(None);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_status_rev2_deserialises() {
        let json = r#"{"startDate":"2025-10-01T10:00:00+00:00","authenticationMethodInfo":{"category":{"code":"Token","rawCode":"Token","displayName":"Token KSeF"},"code":"token.ksef","displayName":"Token KSeF"},"status":{"code":200,"description":"Uwierzytelnianie zakończone sukcesem"},"isTokenRedeemed":false}"#;
        let s: AuthenticationStatus = serde_json::from_str(json).unwrap();
        assert!(s.status.is_success());
        assert_eq!(s.authentication_method_info.category.code, AuthenticationMethodCategory::Token);
        let future = r#"{"code":"FutureValue","rawCode":"Biometrics","displayName":"x"}"#;
        let c: Coded<AuthenticationMethodCategory> = serde_json::from_str(future).unwrap();
        assert_eq!(c.code, AuthenticationMethodCategory::Unknown);
        assert_eq!(c.raw_code, "Biometrics");
    }

    #[test]
    fn ksef_token_request_shape() {
        let ctx = ContextIdentifier::Nip("5265877635".into());
        let body = InitTokenAuthenticationRequest {
            challenge: "20250514-CR-226FB7B000-3ACF9BE4C0-10",
            context_identifier: &ctx,
            encrypted_token: "ZW5j".into(),
            public_key_id: None,
            authorization_policy: None,
        };
        assert_eq!(
            serde_json::to_value(&body).unwrap(),
            serde_json::json!({
                "challenge": "20250514-CR-226FB7B000-3ACF9BE4C0-10",
                "contextIdentifier": {"type": "Nip", "value": "5265877635"},
                "encryptedToken": "ZW5j"
            })
        );
    }

    #[test]
    fn authorization_policy_skips_empty() {
        let p = AuthorizationPolicy {
            allowed_ips: Some(AllowedIps { ip4_masks: vec!["10.0.0.0/8".into()], ..AllowedIps::default() }),
        };
        assert_eq!(serde_json::to_value(&p).unwrap(), serde_json::json!({"allowedIps":{"ip4Masks":["10.0.0.0/8"]}}));
    }
}
