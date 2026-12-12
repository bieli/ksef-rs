//! The [`KsefClient`]: configuration, HTTP plumbing, token storage, retries and polling.

use std::future::Future;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderValue, RETRY_AFTER, USER_AGENT};
use reqwest::{Method, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::auth::AuthTokens;
use crate::environment::Environment;
use crate::error::{ApiError, Error, Result, truncate};
use crate::model::{StatusInfo, TokenInfo};
use crate::security::{PublicKeyCertificate, PublicKeyUsage};

const DEFAULT_USER_AGENT: &str = concat!("ksef-rs/", env!("CARGO_PKG_VERSION"));
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Enough for a 100 MB part on a slow (about 1.5 Mbit/s) link.
const DEFAULT_TRANSFER_TIMEOUT: Duration = Duration::from_secs(600);

/// Retry behaviour for throttled (`429`) and temporarily unavailable (`503`) responses.
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    /// Maximum number of retries after the first attempt (0 disables retries).
    pub max_retries: u32,
    /// Delay used when the server sends no `Retry-After`; doubled on each retry.
    pub base_delay: Duration,
    /// Upper bound for any single wait. If `Retry-After` asks for more, the
    /// error is returned to the caller instead of blocking for a long time.
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self { max_retries: 3, base_delay: Duration::from_secs(1), max_delay: Duration::from_secs(60) }
    }
}

impl RetryPolicy {
    /// A policy that never retries.
    pub fn none() -> Self {
        Self { max_retries: 0, ..Self::default() }
    }
}

/// How long and how often the `wait_for_*` helpers poll asynchronous operations.
#[derive(Debug, Clone, Copy)]
pub struct PollingOptions {
    /// Delay between two status checks.
    pub interval: Duration,
    /// Give up (with [`Error::Timeout`]) after this long.
    pub timeout: Duration,
}

impl Default for PollingOptions {
    fn default() -> Self {
        Self { interval: Duration::from_secs(1), timeout: Duration::from_secs(180) }
    }
}

/// Builder for [`KsefClient`].
#[derive(Debug)]
pub struct KsefClientBuilder {
    environment: Environment,
    http: Option<reqwest::Client>,
    timeout: Duration,
    transfer_timeout: Option<Duration>,
    user_agent: String,
    retry: RetryPolicy,
    polling: PollingOptions,
    tokens: Option<AuthTokens>,
    token_refresh_margin: Duration,
}

impl KsefClientBuilder {
    /// Uses your own [`reqwest::Client`] (proxies, custom TLS, ...).
    /// Build it with the re-exported [`crate::reqwest`] to get a matching version.
    ///
    /// Your client's own timeouts then apply: [`Self::timeout`] is ignored, and
    /// [`Self::transfer_timeout`] is used only if you set it explicitly.
    #[must_use]
    pub fn http_client(mut self, client: reqwest::Client) -> Self {
        self.http = Some(client);
        self
    }

    /// Timeout of a single API request (default 60 s).
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Timeout of a single file transfer over a pre-signed URL: a batch part,
    /// an export part or a UPO (default 10 min, as parts can reach 100 MB).
    #[must_use]
    pub fn transfer_timeout(mut self, timeout: Duration) -> Self {
        self.transfer_timeout = Some(timeout);
        self
    }

    /// Appends your application name to the `User-Agent` header,
    /// e.g. `"my-erp/1.2"` gives `ksef-rs/x.y.z my-erp/1.2`.
    #[must_use]
    pub fn user_agent(mut self, app: &str) -> Self {
        self.user_agent = format!("{DEFAULT_USER_AGENT} {app}");
        self
    }

    /// Retry policy for `429`/`503` responses.
    #[must_use]
    pub fn retry_policy(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    /// Polling options for the `wait_for_*` helpers.
    #[must_use]
    pub fn polling(mut self, polling: PollingOptions) -> Self {
        self.polling = polling;
        self
    }

    /// Starts with previously obtained tokens (e.g. restored from secure storage).
    #[must_use]
    pub fn tokens(mut self, tokens: AuthTokens) -> Self {
        self.tokens = Some(tokens);
        self
    }

    /// Refresh the access token when it expires within this margin (default 60 s).
    #[must_use]
    pub fn token_refresh_margin(mut self, margin: Duration) -> Self {
        self.token_refresh_margin = margin;
        self
    }

    /// Builds the client.
    ///
    /// # Errors
    /// [`Error::Http`] if the underlying HTTP client cannot be created, and
    /// [`Error::InvalidInput`] if the user agent is not a valid header value.
    pub fn build(self) -> Result<KsefClient> {
        let user_agent = HeaderValue::from_str(&self.user_agent)
            .map_err(|_| Error::InvalidInput(format!("invalid user agent {:?}", self.user_agent)))?;
        let (http, transfer_timeout) = match self.http {
            Some(client) => (client, self.transfer_timeout),
            None => (
                reqwest::Client::builder()
                    .timeout(self.timeout)
                    .connect_timeout(CONNECT_TIMEOUT)
                    .tls_backend_rustls()
                    .build()?,
                Some(self.transfer_timeout.unwrap_or(DEFAULT_TRANSFER_TIMEOUT)),
            ),
        };
        Ok(KsefClient {
            inner: Arc::new(Inner {
                api_base: self.environment.api_base_url(),
                environment: self.environment,
                http,
                transfer_timeout,
                user_agent,
                retry: self.retry,
                polling: self.polling,
                token_refresh_margin: self.token_refresh_margin,
                tokens: RwLock::new(self.tokens),
                public_keys: RwLock::new(None),
                refresh_lock: tokio::sync::Mutex::new(()),
            }),
        })
    }
}

/// Async client for the KSeF 2.0 API.
///
/// `KsefClient` is cheap to clone (all clones share the same connection pool,
/// tokens and key cache) and is `Send + Sync`, so it can be shared freely
/// between tasks.
///
/// ```no_run
/// # async fn demo() -> ksef_rs::Result<()> {
/// use ksef_rs::{ContextIdentifier, Environment, KsefClient, Nip};
///
/// let client = KsefClient::new(Environment::Test)?;
/// let nip = Nip::parse("5265877635")?;
/// client.authenticate_with_ksef_token(&ContextIdentifier::nip(&nip), "<KSeF token>").await?;
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct KsefClient {
    pub(crate) inner: Arc<Inner>,
}

impl std::fmt::Debug for KsefClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KsefClient")
            .field("environment", &self.inner.environment)
            .field("authenticated", &self.is_authenticated())
            .finish_non_exhaustive()
    }
}

pub(crate) struct Inner {
    environment: Environment,
    api_base: String,
    http: reqwest::Client,
    transfer_timeout: Option<Duration>,
    user_agent: HeaderValue,
    retry: RetryPolicy,
    polling: PollingOptions,
    token_refresh_margin: Duration,
    tokens: RwLock<Option<AuthTokens>>,
    public_keys: RwLock<Option<Vec<PublicKeyCertificate>>>,
    refresh_lock: tokio::sync::Mutex<()>,
}

/// How a request authenticates.
#[derive(Clone, Copy)]
pub(crate) enum Auth<'a> {
    /// Anonymous endpoint.
    None,
    /// A specific bearer token (authentication or refresh token).
    Bearer(&'a str),
    /// The stored access token, refreshed automatically.
    Access,
}

/// A request description that can be replayed on retry.
pub(crate) struct Request<'a> {
    method: Method,
    url: String,
    auth: Auth<'a>,
    query: Vec<(&'static str, String)>,
    headers: Vec<(String, String)>,
    body: Option<(Bytes, &'static str)>,
    accept: &'static str,
    /// Overrides the timeout of the HTTP client.
    timeout: Option<Duration>,
    /// The response carries credentials, so it must not end up in error messages.
    secret_response: bool,
}

impl Request<'_> {
    #[allow(clippy::needless_pass_by_value)]
    pub(crate) fn query(mut self, key: &'static str, value: impl ToString) -> Self {
        self.query.push((key, value.to_string()));
        self
    }

    pub(crate) fn query_opt(self, key: &'static str, value: Option<impl ToString>) -> Self {
        match value {
            Some(v) => self.query(key, v),
            None => self,
        }
    }

    pub(crate) fn header(mut self, key: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((key.to_owned(), value.into()));
        self
    }

    #[cfg_attr(not(feature = "batch"), allow(dead_code))]
    pub(crate) fn header_dyn(mut self, key: &str, value: &str) -> Self {
        self.headers.push((key.to_owned(), value.to_owned()));
        self
    }

    #[cfg_attr(not(feature = "batch"), allow(dead_code))]
    pub(crate) fn bytes(mut self, body: Bytes, content_type: &'static str) -> Self {
        self.body = Some((body, content_type));
        self
    }

    pub(crate) fn header_opt(self, key: &'static str, value: Option<&str>) -> Self {
        match value {
            Some(v) => self.header(key, v),
            None => self,
        }
    }

    pub(crate) fn json<B: Serialize + ?Sized>(mut self, body: &B) -> Result<Self> {
        let bytes =
            serde_json::to_vec(body).map_err(|e| Error::InvalidInput(format!("cannot serialise request: {e}")))?;
        self.body = Some((bytes.into(), "application/json"));
        Ok(self)
    }

    pub(crate) fn xml(mut self, body: String) -> Self {
        self.body = Some((body.into(), "application/xml"));
        self
    }

    pub(crate) fn accept(mut self, accept: &'static str) -> Self {
        self.accept = accept;
        self
    }

    /// Marks the response as containing credentials.
    pub(crate) fn secret_response(mut self) -> Self {
        self.secret_response = true;
        self
    }
}

impl KsefClient {
    /// Creates a client with default settings.
    ///
    /// # Errors
    /// [`Error::Http`] if the HTTP client cannot be created.
    pub fn new(environment: Environment) -> Result<Self> {
        Self::builder(environment).build()
    }

    /// Starts building a client for `environment`.
    pub fn builder(environment: Environment) -> KsefClientBuilder {
        KsefClientBuilder {
            environment,
            http: None,
            timeout: Duration::from_secs(60),
            transfer_timeout: None,
            user_agent: DEFAULT_USER_AGENT.to_owned(),
            retry: RetryPolicy::default(),
            polling: PollingOptions::default(),
            tokens: None,
            token_refresh_margin: Duration::from_secs(60),
        }
    }

    /// The environment this client talks to.
    pub fn environment(&self) -> &Environment {
        &self.inner.environment
    }

    /// Polling options used by the `wait_for_*` helpers.
    pub fn polling_options(&self) -> PollingOptions {
        self.inner.polling
    }

    // ----------------------------------------------------------------- tokens

    /// Currently stored tokens, if any. Persist them (securely!) to resume
    /// later with [`KsefClientBuilder::tokens`] or [`Self::set_tokens`].
    pub fn tokens(&self) -> Option<AuthTokens> {
        self.inner.tokens.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Replaces the stored tokens.
    pub fn set_tokens(&self, tokens: Option<AuthTokens>) {
        *self.inner.tokens.write().unwrap_or_else(PoisonError::into_inner) = tokens;
    }

    /// Stores a refreshed access token, unless the tokens were cleared or
    /// replaced (logout, new login) while the refresh was in flight.
    pub(crate) fn store_refreshed(&self, refresh_token: &TokenInfo, access_token: TokenInfo) {
        let mut guard = self.inner.tokens.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(tokens) = guard.as_mut().filter(|t| t.refresh_token == *refresh_token) {
            tokens.access_token = access_token;
        }
    }

    /// `true` if a refresh token that has not expired is stored.
    pub fn is_authenticated(&self) -> bool {
        self.tokens().is_some_and(|t| t.refresh_token.is_valid_for(Duration::ZERO))
    }

    /// Returns a valid access token, refreshing it first if it is about to expire.
    ///
    /// # Errors
    /// [`Error::NotAuthenticated`] if no usable tokens are stored.
    pub async fn access_token(&self) -> Result<String> {
        let margin = self.inner.token_refresh_margin;
        let tokens = self.tokens().ok_or(Error::NotAuthenticated)?;
        if tokens.access_token.is_valid_for(margin) {
            return Ok(tokens.access_token.token);
        }
        let _guard = self.inner.refresh_lock.lock().await;
        // Another task may have refreshed while we waited for the lock.
        let tokens = self.tokens().ok_or(Error::NotAuthenticated)?;
        if tokens.access_token.is_valid_for(margin) {
            return Ok(tokens.access_token.token);
        }
        if !tokens.refresh_token.is_valid_for(Duration::from_secs(5)) {
            return Err(Error::NotAuthenticated);
        }
        Ok(self.refresh_access_token().await?.token)
    }

    /// Replaces an access token that KSeF answered with `401`. Returns `false`
    /// if that is not possible because there is no usable refresh token.
    async fn replace_rejected_token(&self, rejected: &str) -> Result<bool> {
        let _guard = self.inner.refresh_lock.lock().await;
        let Some(tokens) = self.tokens() else { return Ok(false) };
        if tokens.access_token.token != rejected {
            return Ok(true); // another task refreshed it while we waited for the lock
        }
        if !tokens.refresh_token.is_valid_for(Duration::from_secs(5)) {
            return Ok(false);
        }
        self.refresh_access_token().await?;
        Ok(true)
    }

    // ------------------------------------------------------------ public keys

    /// Returns the DER certificate and key id for `usage`, using a cache that
    /// is refreshed when empty or when the cached certificate expired.
    pub(crate) async fn encryption_certificate(&self, usage: PublicKeyUsage) -> Result<(Vec<u8>, String)> {
        if let Some(found) = self.cached_certificate(usage) {
            return Ok(found);
        }
        let fresh = self.public_key_certificates().await?;
        *self.inner.public_keys.write().unwrap_or_else(PoisonError::into_inner) = Some(fresh);
        self.cached_certificate(usage).ok_or(Error::NoPublicKey(usage.as_str()))
    }

    fn cached_certificate(&self, usage: PublicKeyUsage) -> Option<(Vec<u8>, String)> {
        let cache = self.inner.public_keys.read().unwrap_or_else(PoisonError::into_inner);
        let now = jiff::Timestamp::now();
        cache
            .as_ref()?
            .iter()
            .filter(|c| c.usage.contains(&usage) && c.valid_from <= now && now < c.valid_to)
            .max_by_key(|c| c.valid_from)
            .and_then(|c| Some((c.certificate_der().ok()?, c.public_key_id.clone())))
    }

    // --------------------------------------------------------------- requests

    pub(crate) fn request<'a>(&self, method: Method, path: &str, auth: Auth<'a>) -> Request<'a> {
        Request {
            method,
            url: format!("{}{}", self.inner.api_base, path),
            auth,
            query: Vec::new(),
            headers: Vec::new(),
            body: None,
            accept: "application/json",
            timeout: None,
            secret_response: false,
        }
    }

    /// A request to an absolute URL returned by KSeF (UPO, export parts, batch parts).
    /// Such URLs are pre-signed, so no token is sent.
    pub(crate) fn request_absolute(&self, method: Method, url: &str) -> Request<'static> {
        Request {
            method,
            url: url.to_owned(),
            auth: Auth::None,
            query: Vec::new(),
            headers: Vec::new(),
            body: None,
            accept: "*/*",
            timeout: self.inner.transfer_timeout,
            secret_response: false,
        }
    }

    pub(crate) fn get<'a>(&self, path: &str) -> Request<'a> {
        self.request(Method::GET, path, Auth::Access)
    }

    pub(crate) fn post<'a>(&self, path: &str) -> Request<'a> {
        self.request(Method::POST, path, Auth::Access)
    }

    pub(crate) fn delete<'a>(&self, path: &str) -> Request<'a> {
        self.request(Method::DELETE, path, Auth::Access)
    }

    pub(crate) async fn send_json<T: DeserializeOwned>(&self, req: Request<'_>) -> Result<T> {
        let secret = req.secret_response;
        let body = self.execute(req).await?.text().await?;
        serde_json::from_str(&body).map_err(|source| {
            if secret { redacted_decode_error(&source) } else { Error::Decode { source, body: truncate(&body, 2048) } }
        })
    }

    pub(crate) async fn send_text(&self, req: Request<'_>) -> Result<String> {
        Ok(self.execute(req).await?.text().await?)
    }

    pub(crate) async fn send_bytes(&self, req: Request<'_>) -> Result<Vec<u8>> {
        Ok(self.execute(req).await?.bytes().await?.into())
    }

    pub(crate) async fn send_empty(&self, req: Request<'_>) -> Result<()> {
        self.execute(req).await.map(drop)
    }

    /// Sends a request with retries on `429`/`503` and one token refresh on `401`.
    pub(crate) async fn execute(&self, req: Request<'_>) -> Result<reqwest::Response> {
        let mut attempt: u32 = 0;
        let mut refreshed_after_401 = false;
        loop {
            let token = match req.auth {
                Auth::None => None,
                Auth::Bearer(t) => Some(t.to_owned()),
                Auth::Access => Some(self.access_token().await?),
            };
            let mut builder = self
                .inner
                .http
                .request(req.method.clone(), &req.url)
                .headers(self.default_headers(req.accept))
                .query(&req.query);
            for (k, v) in &req.headers {
                builder = builder.header(k.as_str(), v);
            }
            if let Some(t) = &token {
                builder = builder.bearer_auth(t);
            }
            if let Some(timeout) = req.timeout {
                builder = builder.timeout(timeout);
            }
            if let Some((bytes, content_type)) = &req.body {
                // Pre-signed upload URLs may dictate their own Content-Type.
                if !req.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")) {
                    builder = builder.header(CONTENT_TYPE, *content_type);
                }
                builder = builder.body(bytes.clone());
            }

            // The query string of a pre-signed URL is a credential.
            let url = req.url.split('?').next().unwrap_or_default();
            tracing::debug!(method = %req.method, url, attempt, "KSeF request");
            let resp = builder.send().await?;
            let status = resp.status();
            if status.is_success() {
                return Ok(resp);
            }

            let retry_after = parse_retry_after(resp.headers());
            let body = resp.text().await.unwrap_or_default();
            let error = ApiError::from_response(status.as_u16(), &body, retry_after);
            tracing::debug!(%status, error = %error, "KSeF error response");

            if status == StatusCode::UNAUTHORIZED
                && matches!(req.auth, Auth::Access)
                && !refreshed_after_401
                && let Some(rejected) = &token
            {
                refreshed_after_401 = true;
                if self.replace_rejected_token(rejected).await? {
                    continue;
                }
            }

            let retryable = status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE;
            if retryable && attempt < self.inner.retry.max_retries {
                let backoff = self.inner.retry.base_delay.saturating_mul(2u32.saturating_pow(attempt));
                let delay = retry_after.unwrap_or(backoff);
                if delay <= self.inner.retry.max_delay {
                    tracing::info!(%status, ?delay, attempt, "KSeF throttled the request, retrying");
                    tokio::time::sleep(delay).await;
                    attempt += 1;
                    continue;
                }
            }
            return Err(error.into());
        }
    }

    fn default_headers(&self, accept: &'static str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(ACCEPT, HeaderValue::from_static(accept));
        h.insert(USER_AGENT, self.inner.user_agent.clone());
        // Ask for RFC 9457 Problem Details; ApiError parses both formats anyway.
        h.insert("X-Error-Format", HeaderValue::from_static("problem-details"));
        h
    }

    // ---------------------------------------------------------------- polling

    /// Polls `fetch` until `status_of` reports a final state.
    pub(crate) async fn poll_status<T, F, Fut>(
        &self,
        operation: &'static str,
        options: Option<PollingOptions>,
        mut fetch: F,
        status_of: impl Fn(&T) -> &StatusInfo,
    ) -> Result<T>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        self.poll_until(operation, options, &mut fetch, |value| {
            let status = status_of(value);
            if status.is_in_progress() {
                Ok(false)
            } else if status.is_failure() {
                Err(Error::OperationFailed { operation, status: status.clone() })
            } else {
                Ok(true)
            }
        })
        .await
    }

    /// Polls `fetch` until `done` returns `Ok(true)` or an error.
    pub(crate) async fn poll_until<T, F, Fut>(
        &self,
        operation: &'static str,
        options: Option<PollingOptions>,
        fetch: &mut F,
        done: impl Fn(&T) -> Result<bool>,
    ) -> Result<T>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let opts = options.unwrap_or(self.inner.polling);
        let start = Instant::now();
        loop {
            let value = fetch().await?;
            if done(&value)? {
                return Ok(value);
            }
            if start.elapsed() + opts.interval > opts.timeout {
                return Err(Error::Timeout { operation, elapsed: start.elapsed() });
            }
            tokio::time::sleep(opts.interval).await;
        }
    }
}

/// A decode error without the body and without serde's message, which may quote
/// values from it.
fn redacted_decode_error(source: &serde_json::Error) -> Error {
    let message = format!("{:?} error at line {} column {}", source.classify(), source.line(), source.column());
    Error::Decode { source: serde::de::Error::custom(message), body: "<redacted: contains credentials>".into() }
}

fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(secs) = value.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let date = jiff::fmt::rfc2822::DateTimeParser::new().parse_timestamp(value).ok()?;
    Duration::try_from(date.duration_since(jiff::Timestamp::now())).ok().or(Some(Duration::ZERO))
}

/// Percent-encodes a value used as a URL path segment.
pub(crate) fn path_segment(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>().replace('+', "%20")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_seconds_and_dates() {
        let mut h = HeaderMap::new();
        h.insert(RETRY_AFTER, HeaderValue::from_static("7"));
        assert_eq!(parse_retry_after(&h), Some(Duration::from_secs(7)));
        h.insert(RETRY_AFTER, HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"));
        assert_eq!(parse_retry_after(&h), Some(Duration::ZERO), "dates in the past mean retry now");
        h.insert(RETRY_AFTER, HeaderValue::from_static("soon"));
        assert_eq!(parse_retry_after(&h), None);
    }

    #[test]
    fn retry_after_future_http_date() {
        let at = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(120);
        let value = jiff::fmt::rfc2822::DateTimePrinter::new().timestamp_to_rfc9110_string(&at).unwrap();
        let mut h = HeaderMap::new();
        h.insert(RETRY_AFTER, HeaderValue::from_str(&value).unwrap());
        let delay = parse_retry_after(&h).unwrap();
        assert!(delay > Duration::from_secs(100) && delay <= Duration::from_secs(120), "{value} -> {delay:?}");
    }

    #[test]
    fn path_segments_are_encoded() {
        assert_eq!(path_segment("20250101-SE-ABC"), "20250101-SE-ABC");
        assert_eq!(path_segment("a/b c"), "a%2Fb%20c");
    }

    #[test]
    fn client_is_send_sync_clone() {
        fn assert_traits<T: Send + Sync + Clone + 'static>() {}
        assert_traits::<KsefClient>();
    }

    #[tokio::test]
    async fn not_authenticated_without_tokens() {
        let c = KsefClient::new(Environment::Test).unwrap();
        assert!(!c.is_authenticated());
        assert!(matches!(c.access_token().await, Err(Error::NotAuthenticated)));
        assert!(format!("{c:?}").contains("authenticated: false"));
    }
}
