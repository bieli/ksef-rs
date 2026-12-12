//! Deterministic integration tests against a local mock of the KSeF API.
//!
//! The mock checks what goes over the wire: paths, headers, JSON shapes and,
//! using the test RSA private key, that every encrypted field decrypts to the
//! expected plaintext.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use jiff::{SignedDuration, Timestamp};
use ksef_rs::crypto::{SymmetricKey, sha256_base64};
use ksef_rs::model::TokenInfo;
use ksef_rs::{AuthTokens, ContextIdentifier, Environment, Error, FormCode, KsefClient, PollingOptions, RetryPolicy};
use rsa::pkcs8::DecodePrivateKey;
use rsa::{Oaep, PrivateKey};
use serde_json::{Value, json};
use sha2::Sha256;
use wiremock::matchers::{body_partial_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

#[cfg(feature = "batch")]
type Uploads = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

const CERT_PEM: &str = include_str!("fixtures/rsa_test_cert.pem");
const KEY_PEM: &str = include_str!("fixtures/rsa_test_key.pem");

fn cert_b64() -> String {
    CERT_PEM.lines().filter(|l| !l.starts_with("-----")).collect()
}

fn private_key() -> PrivateKey {
    PrivateKey::from_pkcs8_pem(KEY_PEM).unwrap()
}

fn rsa_decrypt(b64: &str) -> Vec<u8> {
    private_key().decrypt(Oaep::<Sha256>::new(), &STANDARD.decode(b64).unwrap()).unwrap()
}

fn fast_polling() -> PollingOptions {
    PollingOptions { interval: Duration::from_millis(10), timeout: Duration::from_secs(5) }
}

fn client_for(server: &MockServer) -> KsefClient {
    let env = Environment::custom(&format!("{}/v2", server.uri()), "http://qr.local").unwrap();
    KsefClient::builder(env)
        .polling(fast_polling())
        .retry_policy(RetryPolicy {
            max_retries: 2,
            base_delay: Duration::from_millis(5),
            max_delay: Duration::from_secs(1),
        })
        .build()
        .unwrap()
}

fn tokens(access_valid_for: SignedDuration) -> AuthTokens {
    AuthTokens {
        access_token: TokenInfo { token: "access-1".into(), valid_until: Timestamp::now() + access_valid_for },
        refresh_token: TokenInfo {
            token: "refresh-1".into(),
            valid_until: Timestamp::now() + SignedDuration::from_hours(168),
        },
    }
}

async fn mount_public_keys(server: &MockServer) {
    let now = Timestamp::now();
    let body = json!([
        {"certificate": cert_b64(), "certificateId": "c1", "publicKeyId": "kid-token", "validFrom": now - SignedDuration::from_hours(24), "validTo": now + SignedDuration::from_hours(8760), "usage": ["KsefTokenEncryption"]},
        {"certificate": cert_b64(), "certificateId": "c2", "publicKeyId": "kid-sym", "validFrom": now - SignedDuration::from_hours(24), "validTo": now + SignedDuration::from_hours(8760), "usage": ["SymmetricKeyEncryption"]},
        {"certificate": "ZXhwaXJlZA==", "certificateId": "c0", "publicKeyId": "kid-expired", "validFrom": now - SignedDuration::from_hours(240), "validTo": now - SignedDuration::from_hours(24), "usage": ["SymmetricKeyEncryption"]}
    ]);
    Mock::given(method("GET"))
        .and(path("/v2/security/public-key-certificates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .expect(1) // cached after the first call
        .mount(server)
        .await;
}

/// Responds with a sequence of templates, repeating the last one.
struct Sequence(Vec<ResponseTemplate>, AtomicUsize);

impl Respond for Sequence {
    fn respond(&self, _: &Request) -> ResponseTemplate {
        let i = self.1.fetch_add(1, Ordering::SeqCst).min(self.0.len() - 1);
        self.0[i].clone()
    }
}

fn status_json(code: i32) -> Value {
    json!({
        "startDate": Timestamp::now(),
        "authenticationMethodInfo": {"category": {"code": "Token", "rawCode": "Token", "displayName": "Token"}, "code": "token", "displayName": "Token"},
        "status": {"code": code, "description": if code == 200 { "OK" } else if code == 100 { "W toku" } else { "Błąd" }, "details": if code >= 400 { json!(["Token nieaktywny"]) } else { json!(null) }}
    })
}

// ------------------------------------------------------------------ auth

#[tokio::test]
async fn ksef_token_authentication_flow() {
    let server = MockServer::start().await;
    mount_public_keys(&server).await;
    let ts_ms = 1_765_000_000_123_i64;
    Mock::given(method("POST"))
        .and(path("/v2/auth/challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "challenge": "20251210-CR-1", "timestamp": "2025-12-06T05:46:40.123Z", "timestampMs": ts_ms, "clientIp": "127.0.0.1"
        })))
        .mount(&server)
        .await;

    let captured: Arc<Mutex<Option<Value>>> = Arc::default();
    let cap = captured.clone();
    Mock::given(method("POST"))
        .and(path("/v2/auth/ksef-token"))
        .and(header("content-type", "application/json"))
        .and(body_partial_json(json!({"challenge": "20251210-CR-1", "contextIdentifier": {"type": "Nip", "value": "5265877635"}, "publicKeyId": "kid-token"})))
        .respond_with(move |req: &Request| {
            *cap.lock().unwrap() = Some(serde_json::from_slice(&req.body).unwrap());
            ResponseTemplate::new(202).set_body_json(json!({
                "referenceNumber": "20251210-AU-1",
                "authenticationToken": {"token": "auth-jwt", "validUntil": Timestamp::now() + SignedDuration::from_mins(10)}
            }))
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v2/auth/rev2/20251210-AU-1"))
        .and(header("authorization", "Bearer auth-jwt"))
        .respond_with(Sequence(
            vec![
                ResponseTemplate::new(200).set_body_json(status_json(100)),
                ResponseTemplate::new(200).set_body_json(status_json(200)),
            ],
            AtomicUsize::new(0),
        ))
        .expect(2)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v2/auth/token/redeem"))
        .and(header("authorization", "Bearer auth-jwt"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessToken": {"token": "access-jwt", "validUntil": Timestamp::now() + SignedDuration::from_mins(15)},
            "refreshToken": {"token": "refresh-jwt", "validUntil": Timestamp::now() + SignedDuration::from_hours(168)}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = client_for(&server);
    let ctx = ContextIdentifier::Nip("5265877635".into());
    let tokens = client.authenticate_with_ksef_token(&ctx, "my-secret-token").await.unwrap();
    assert_eq!(tokens.access_token.token, "access-jwt");
    assert!(client.is_authenticated());
    assert_eq!(client.access_token().await.unwrap(), "access-jwt");

    let body = captured.lock().unwrap().clone().unwrap();
    let plain = rsa_decrypt(body["encryptedToken"].as_str().unwrap());
    assert_eq!(String::from_utf8(plain).unwrap(), format!("my-secret-token|{ts_ms}"));
}

#[tokio::test]
async fn failed_authentication_reports_ksef_status() {
    let server = MockServer::start().await;
    mount_public_keys(&server).await;
    Mock::given(method("POST"))
        .and(path("/v2/auth/challenge"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"challenge": "c", "timestamp": Timestamp::now(), "timestampMs": 1})),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v2/auth/ksef-token"))
        .respond_with(ResponseTemplate::new(202).set_body_json(
            json!({"referenceNumber": "r", "authenticationToken": {"token": "t", "validUntil": Timestamp::now()}}),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v2/auth/rev2/r"))
        .respond_with(ResponseTemplate::new(200).set_body_json(status_json(450)))
        .mount(&server)
        .await;

    let err = client_for(&server)
        .authenticate_with_ksef_token(&ContextIdentifier::Nip("5265877635".into()), "bad")
        .await
        .unwrap_err();
    match err {
        Error::OperationFailed { operation, status } => {
            assert_eq!(operation, "authentication");
            assert_eq!(status.code, 450);
            assert_eq!(status.details, vec!["Token nieaktywny"]);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[tokio::test]
async fn polling_times_out() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/auth/rev2/r"))
        .respond_with(ResponseTemplate::new(200).set_body_json(status_json(100)))
        .mount(&server)
        .await;
    let client = client_for(&server);
    let init: ksef_rs::auth::AuthenticationInit = serde_json::from_value(
        json!({"referenceNumber": "r", "authenticationToken": {"token": "t", "validUntil": Timestamp::now()}}),
    )
    .unwrap();
    let err = client
        .wait_for_authentication(
            &init,
            Some(PollingOptions { interval: Duration::from_millis(5), timeout: Duration::from_millis(40) }),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Timeout { operation: "authentication", .. }), "{err:?}");
}

#[tokio::test]
async fn expired_access_token_is_refreshed_before_the_call() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v2/auth/token/refresh"))
        .and(header("authorization", "Bearer refresh-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"accessToken": {"token": "access-2", "validUntil": Timestamp::now() + SignedDuration::from_mins(15)}}),
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v2/rate-limits"))
        .and(header("authorization", "Bearer access-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(rate_limits_json()))
        .expect(1)
        .mount(&server)
        .await;

    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_secs(10)))); // inside the 60 s refresh margin
    client.rate_limits().await.unwrap();
    let stored = client.tokens().unwrap();
    assert_eq!(stored.access_token.token, "access-2");
    assert_eq!(stored.refresh_token.token, "refresh-1", "refresh token is kept");
}

#[tokio::test]
async fn unauthorized_triggers_one_refresh_and_retry() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/rate-limits"))
        .and(header("authorization", "Bearer access-1"))
        .respond_with(ResponseTemplate::new(401).set_body_json(
            json!({"title": "Unauthorized", "status": 401, "detail": "expired", "timestamp": Timestamp::now()}),
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v2/auth/token/refresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"accessToken": {"token": "access-2", "validUntil": Timestamp::now() + SignedDuration::from_mins(15)}}),
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v2/rate-limits"))
        .and(header("authorization", "Bearer access-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(rate_limits_json()))
        .expect(1)
        .mount(&server)
        .await;

    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    client.rate_limits().await.unwrap();
}

#[tokio::test]
async fn not_authenticated_without_tokens() {
    let server = MockServer::start().await;
    let err = client_for(&server).rate_limits().await.unwrap_err();
    assert!(matches!(err, Error::NotAuthenticated));
}

#[tokio::test]
async fn logout_clears_tokens() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/v2/auth/sessions/current"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    client.logout().await.unwrap();
    assert!(client.tokens().is_none());
}

// ------------------------------------------------------- errors / retries

fn rate_limits_json() -> Value {
    let l = json!({"perSecond": 1, "perMinute": 2, "perHour": -1});
    json!({
        "onlineSession": l, "onlineSessionClose": l, "batchSession": l, "batchSessionClose": l, "invoiceSend": l,
        "invoiceStatus": l, "sessionList": l, "sessionInvoiceList": l, "sessionMisc": l, "invoiceMetadata": l,
        "invoiceExport": l, "invoiceExportStatus": l, "invoiceDownload": l, "other": l
    })
}

#[tokio::test]
async fn retries_after_429_with_retry_after() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/rate-limits"))
        .respond_with(Sequence(
            vec![
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", "0")
                    .set_body_json(json!({"status": {"code": 429, "description": "Too many requests"}})),
                ResponseTemplate::new(200).set_body_json(rate_limits_json()),
            ],
            AtomicUsize::new(0),
        ))
        .expect(2)
        .mount(&server)
        .await;
    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    let limits = client.rate_limits().await.unwrap();
    assert_eq!(limits.invoice_send.hour_limit(), None);
}

#[tokio::test]
async fn gives_up_after_max_retries() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/rate-limits"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "0"))
        .expect(3) // 1 attempt + 2 retries
        .mount(&server)
        .await;
    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    let err = client.rate_limits().await.unwrap_err();
    assert!(err.is_rate_limited());
    assert_eq!(err.api_error().unwrap().retry_after, Some(Duration::ZERO));
}

#[tokio::test]
async fn does_not_wait_longer_than_max_delay() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/rate-limits"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "3600"))
        .expect(1)
        .mount(&server)
        .await;
    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    let started = std::time::Instant::now();
    assert!(client.rate_limits().await.unwrap_err().is_rate_limited());
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn api_errors_are_parsed_and_problem_details_requested() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/invoices/ksef/1-2-3"))
        .and(header("x-error-format", "problem-details"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "title": "Bad Request", "status": 400, "instance": "/v2/invoices/ksef/1-2-3", "detail": "Validation failed",
            "errors": [{"code": 21405, "description": "Błąd walidacji danych wejściowych.", "details": ["ksefNumber"]}],
            "timestamp": Timestamp::now(), "traceId": "trace-123"
        })))
        .mount(&server)
        .await;
    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    let err = client.get_invoice("1-2-3").await.unwrap_err();
    assert!(err.has_code(21405));
    assert_eq!(err.http_status(), Some(400));
    assert_eq!(err.api_error().unwrap().trace_id.as_deref(), Some("trace-123"));
}

#[tokio::test]
async fn user_agent_is_sent() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v2/auth/challenge"))
        .and(header("user-agent", concat!("ksef-rs/", env!("CARGO_PKG_VERSION"), " my-erp/1.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"challenge": "c", "timestamp": Timestamp::now(), "timestampMs": 1})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let env = Environment::custom(&format!("{}/v2", server.uri()), "http://qr.local").unwrap();
    let client = KsefClient::builder(env).user_agent("my-erp/1.0").build().unwrap();
    client.auth_challenge().await.unwrap();
}

// --------------------------------------------------------------- sessions

#[tokio::test]
async fn online_session_encrypts_invoice_correctly() {
    let server = MockServer::start().await;
    mount_public_keys(&server).await;

    let open_body: Arc<Mutex<Option<Value>>> = Arc::default();
    let ob = open_body.clone();
    Mock::given(method("POST")).and(path("/v2/sessions/online")).and(header("authorization", "Bearer access-1"))
        .and(body_partial_json(json!({"formCode": {"systemCode": "FA (3)", "schemaVersion": "1-0E", "value": "FA"}, "encryption": {"publicKeyId": "kid-sym"}})))
        .respond_with(move |req: &Request| {
            *ob.lock().unwrap() = Some(serde_json::from_slice(&req.body).unwrap());
            ResponseTemplate::new(201).set_body_json(json!({"referenceNumber": "20251210-SO-1", "validUntil": Timestamp::now() + SignedDuration::from_hours(12)}))
        })
        .expect(1)
        .mount(&server).await;

    let send_body: Arc<Mutex<Option<Value>>> = Arc::default();
    let sb = send_body.clone();
    Mock::given(method("POST"))
        .and(path("/v2/sessions/online/20251210-SO-1/invoices"))
        .respond_with(move |req: &Request| {
            *sb.lock().unwrap() = Some(serde_json::from_slice(&req.body).unwrap());
            ResponseTemplate::new(202).set_body_json(json!({"referenceNumber": "20251210-EE-1"}))
        })
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET")).and(path("/v2/sessions/20251210-SO-1/invoices/20251210-EE-1"))
        .respond_with(Sequence(vec![
            ResponseTemplate::new(200).set_body_json(json!({"ordinalNumber": 1, "referenceNumber": "20251210-EE-1", "invoiceHash": "h", "invoicingDate": Timestamp::now(), "status": {"code": 150, "description": "Trwa przetwarzanie"}})),
            ResponseTemplate::new(200).set_body_json(json!({"ordinalNumber": 1, "referenceNumber": "20251210-EE-1", "ksefNumber": "5265877635-20251210-0100001AF629-AF", "invoiceHash": "h", "invoicingDate": Timestamp::now(), "status": {"code": 200, "description": "Sukces"}})),
        ], AtomicUsize::new(0)))
        .mount(&server).await;

    Mock::given(method("POST"))
        .and(path("/v2/sessions/online/20251210-SO-1/close"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    let invoice = common::invoice_xml(
        &ksef_rs::Nip::parse("5265877635").unwrap(),
        &ksef_rs::Nip::parse("5260250274").unwrap(),
        Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::UTC).date(),
        "FV/1",
    );

    let session = client.open_online_session(FormCode::fa3()).await.unwrap();
    assert_eq!(session.reference_number(), "20251210-SO-1");
    let sent = session.send_invoice(invoice.as_bytes()).await.unwrap();
    assert_eq!(sent.invoice_hash, sha256_base64(invoice.as_bytes()));
    let processed = session.wait_for_invoice(&sent, None).await.unwrap();
    assert_eq!(processed.ksef_number.as_deref(), Some("5265877635-20251210-0100001AF629-AF"));
    assert_eq!(session.close().await.unwrap(), "20251210-SO-1");

    // Unwrap the AES key with the "MF" private key and decrypt what was sent.
    let open = open_body.lock().unwrap().clone().unwrap();
    let key: [u8; 32] = rsa_decrypt(open["encryption"]["encryptedSymmetricKey"].as_str().unwrap()).try_into().unwrap();
    let iv: [u8; 16] =
        STANDARD.decode(open["encryption"]["initializationVector"].as_str().unwrap()).unwrap().try_into().unwrap();
    let sent_json = send_body.lock().unwrap().clone().unwrap();
    let ciphertext = STANDARD.decode(sent_json["encryptedInvoiceContent"].as_str().unwrap()).unwrap();
    assert_eq!(sent_json["encryptedInvoiceSize"], ciphertext.len());
    assert_eq!(sent_json["encryptedInvoiceHash"], sha256_base64(&ciphertext));
    assert_eq!(sent_json["invoiceSize"], invoice.len());
    assert_eq!(sent_json["invoiceHash"], sha256_base64(invoice.as_bytes()));
    assert!(sent_json.get("offlineMode").is_none());
    let plain = SymmetricKey::from_bytes(key, iv).decrypt(&ciphertext).unwrap();
    assert_eq!(plain, invoice.as_bytes());
}

#[tokio::test]
async fn rejected_invoice_surfaces_validation_details() {
    let server = MockServer::start().await;
    Mock::given(method("GET")).and(path("/v2/sessions/S/invoices/I"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ordinalNumber": 1, "referenceNumber": "I", "invoiceHash": "h", "invoicingDate": Timestamp::now(),
            "status": {"code": 450, "description": "Błąd weryfikacji semantyki dokumentu faktury", "details": ["P_15 must equal sum"]}
        })))
        .mount(&server).await;
    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    match client.wait_for_invoice("S", "I", None).await.unwrap_err() {
        Error::OperationFailed { status, .. } => assert_eq!(status.details, vec!["P_15 must equal sum"]),
        e => panic!("{e:?}"),
    }
}

#[tokio::test]
async fn session_upo_is_downloaded_after_processing() {
    let server = MockServer::start().await;
    let upo_url = format!("{}/upo-blob/U-1", server.uri());
    Mock::given(method("GET")).and(path("/v2/sessions/S"))
        .respond_with(Sequence(vec![
            ResponseTemplate::new(200).set_body_json(json!({"status": {"code": 170, "description": "Sesja interaktywna zamknięta"}, "dateCreated": Timestamp::now(), "dateUpdated": Timestamp::now()})),
            ResponseTemplate::new(200).set_body_json(json!({"status": {"code": 200, "description": "OK"}, "dateCreated": Timestamp::now(), "dateUpdated": Timestamp::now(),
                "upo": {"pages": [{"referenceNumber": "U-1", "downloadUrl": upo_url, "downloadUrlExpirationDate": Timestamp::now()}]},
                "invoiceCount": 1, "successfulInvoiceCount": 1, "failedInvoiceCount": 0})),
        ], AtomicUsize::new(0)))
        .mount(&server).await;
    Mock::given(method("GET"))
        .and(path("/upo-blob/U-1"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<UPO/>"))
        .mount(&server)
        .await;
    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    let status = client.wait_for_session("S", None).await.unwrap();
    let page = &status.upo.unwrap().pages[0];
    assert_eq!(client.download_upo(&page.download_url).await.unwrap(), "<UPO/>");
}

#[tokio::test]
async fn list_sessions_sends_filters_and_continuation_token() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/sessions"))
        .and(query_param("sessionType", "Batch"))
        .and(query_param("pageSize", "20"))
        .and(query_param("statuses", "Succeeded"))
        .and(header("x-continuation-token", "next-page"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"continuationToken": null, "sessions": []})))
        .expect(1)
        .mount(&server)
        .await;
    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    let q = ksef_rs::session::SessionsQuery {
        page_size: Some(20),
        statuses: vec![ksef_rs::session::SessionStatusFilter::Succeeded],
        continuation_token: Some("next-page".into()),
        ..Default::default()
    };
    let list = client.list_sessions(ksef_rs::session::SessionType::Batch, &q).await.unwrap();
    assert_eq!(list.sessions, []);
}

#[cfg(feature = "batch")]
#[tokio::test]
async fn batch_session_uploads_encrypted_parts() {
    use ksef_rs::session::batch::{BatchOptions, BatchPackage};

    let server = MockServer::start().await;
    mount_public_keys(&server).await;
    let open_body: Arc<Mutex<Option<Value>>> = Arc::default();
    let ob = open_body.clone();
    let uri = server.uri();
    Mock::given(method("POST")).and(path("/v2/sessions/batch"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            let parts = body["batchFile"]["fileParts"].as_array().unwrap().len();
            *ob.lock().unwrap() = Some(body);
            let uploads: Vec<Value> = (1..=parts)
                .map(|n| json!({"ordinalNumber": n, "method": "PUT", "url": format!("{uri}/upload/{n}"), "headers": {"x-ms-blob-type": "BlockBlob"}}))
                .collect();
            ResponseTemplate::new(201).set_body_json(json!({"referenceNumber": "SB-1", "partUploadRequests": uploads}))
        })
        .expect(1)
        .mount(&server).await;

    let uploaded: Uploads = Arc::default();
    let up = uploaded.clone();
    Mock::given(method("PUT"))
        .and(header("x-ms-blob-type", "BlockBlob"))
        .respond_with(move |req: &Request| {
            assert!(req.headers.get("authorization").is_none(), "no bearer token on pre-signed URLs");
            up.lock().unwrap().push((req.url.path().to_owned(), req.body.clone()));
            ResponseTemplate::new(201)
        })
        .expect(3)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v2/sessions/batch/SB-1/close"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let invoices: Vec<(String, Vec<u8>)> = (0..20)
        .map(|i| (format!("{i}.xml"), format!("<Faktura n=\"{i}\">{}</Faktura>", "x".repeat(i * 37)).into_bytes()))
        .collect();
    let package = BatchPackage::from_invoices(invoices).unwrap();
    let max_part = package.zip_bytes().len().div_ceil(3);

    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    let reference = client
        .send_batch(FormCode::fa3(), &package, &BatchOptions { offline_mode: true, max_part_size: max_part })
        .await
        .unwrap();
    assert_eq!(reference, "SB-1");

    let body = open_body.lock().unwrap().clone().unwrap();
    assert_eq!(body["offlineMode"], true);
    assert_eq!(body["batchFile"]["fileSize"], package.zip_bytes().len());
    assert_eq!(body["batchFile"]["fileHash"], sha256_base64(package.zip_bytes()));
    let key: [u8; 32] = rsa_decrypt(body["encryption"]["encryptedSymmetricKey"].as_str().unwrap()).try_into().unwrap();
    let iv: [u8; 16] =
        STANDARD.decode(body["encryption"]["initializationVector"].as_str().unwrap()).unwrap().try_into().unwrap();
    let aes = SymmetricKey::from_bytes(key, iv);

    let mut parts = uploaded.lock().unwrap().clone();
    parts.sort();
    let declared = body["batchFile"]["fileParts"].as_array().unwrap();
    let mut reassembled = Vec::new();
    for ((_, data), meta) in parts.iter().zip(declared) {
        assert_eq!(meta["fileSize"], data.len());
        assert_eq!(meta["fileHash"], sha256_base64(data));
        reassembled.extend(aes.decrypt(data).unwrap());
    }
    assert_eq!(reassembled, package.zip_bytes());
}

// --------------------------------------------------------------- invoices

#[tokio::test]
async fn export_parts_are_verified_and_decrypted() {
    let server = MockServer::start().await;
    mount_public_keys(&server).await;
    let export_key: Arc<Mutex<Option<SymmetricKey>>> = Arc::default();
    let ek = export_key.clone();
    Mock::given(method("POST"))
        .and(path("/v2/invoices/exports"))
        .and(body_partial_json(json!({"filters": {"subjectType": "Subject2"}})))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            let key: [u8; 32] =
                rsa_decrypt(body["encryption"]["encryptedSymmetricKey"].as_str().unwrap()).try_into().unwrap();
            let iv: [u8; 16] = STANDARD
                .decode(body["encryption"]["initializationVector"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            *ek.lock().unwrap() = Some(SymmetricKey::from_bytes(key, iv));
            ResponseTemplate::new(201).set_body_json(json!({"referenceNumber": "EX-1"}))
        })
        .mount(&server)
        .await;

    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    let filters = ksef_rs::invoices::InvoiceQueryFilters::new(
        ksef_rs::invoices::SubjectType::Subject2,
        ksef_rs::invoices::DateRange::new(
            ksef_rs::invoices::DateType::PermanentStorage,
            Timestamp::now() - SignedDuration::from_hours(24),
            None,
        ),
    );
    let export = client.start_invoice_export(&filters, ksef_rs::invoices::ExportOptions::default()).await.unwrap();

    // KSeF encrypts the package with the key we sent.
    let server_key = export_key.lock().unwrap().clone().unwrap();
    let plain_parts: [&[u8]; 2] = [b"PK\x03\x04first-half", b"second-half"];
    let mut parts_json = Vec::new();
    for (i, p) in plain_parts.iter().enumerate() {
        let enc = server_key.encrypt(p);
        let n = i + 1;
        Mock::given(method("GET"))
            .and(path(format!("/blob/{n}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(enc.clone()))
            .mount(&server)
            .await;
        parts_json.push(json!({
            "ordinalNumber": n, "partName": format!("part{n}.zip.aes"), "method": "GET", "url": format!("{}/blob/{n}", server.uri()),
            "partSize": p.len(), "partHash": sha256_base64(p), "encryptedPartSize": enc.len(), "encryptedPartHash": sha256_base64(&enc),
            "expirationDate": Timestamp::now() + SignedDuration::from_hours(1)
        }));
    }
    parts_json.reverse(); // order must be restored by ordinalNumber
    Mock::given(method("GET")).and(path("/v2/invoices/exports/EX-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": {"code": 200, "description": "OK"},
            "package": {"invoiceCount": 2, "size": 33, "parts": parts_json, "isTruncated": false, "compressionType": "Zip"}
        })))
        .mount(&server).await;

    let status = client.wait_for_export(&export.reference_number, None).await.unwrap();
    let mut package = status.package.unwrap();
    let archive = client.download_export(&package, &export.key).await.unwrap();
    assert_eq!(archive, b"PK\x03\x04first-halfsecond-half");

    // A tampered hash must be detected.
    package.parts[0].encrypted_part_hash = sha256_base64(b"tampered");
    let err = client.download_export(&package, &export.key).await.unwrap_err();
    assert!(matches!(err, Error::Integrity(_)), "{err:?}");
}

#[tokio::test]
async fn metadata_query_sends_paging_as_query_params() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v2/invoices/query/metadata"))
        .and(query_param("pageOffset", "2"))
        .and(query_param("pageSize", "50"))
        .and(query_param("sortOrder", "Desc"))
        .and(body_partial_json(json!({"subjectType": "Subject1", "dateRange": {"dateType": "Issue"}})))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"hasMore": false, "isTruncated": false, "invoices": []})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    let filters = ksef_rs::invoices::InvoiceQueryFilters::new(
        ksef_rs::invoices::SubjectType::Subject1,
        ksef_rs::invoices::DateRange::new(ksef_rs::invoices::DateType::Issue, Timestamp::now(), None),
    );
    let page = client
        .query_invoice_metadata(
            &filters,
            ksef_rs::invoices::Page {
                offset: Some(2),
                size: Some(50),
                sort_order: Some(ksef_rs::model::SortOrder::Desc),
            },
        )
        .await
        .unwrap();
    assert!(!page.has_more);
}

#[tokio::test]
async fn get_invoice_returns_xml() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/invoices/ksef/5265877635-20251210-0100001AF629-AF"))
        .and(header("accept", "application/xml"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<Faktura/>"))
        .mount(&server)
        .await;
    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    assert_eq!(client.get_invoice("5265877635-20251210-0100001AF629-AF").await.unwrap(), "<Faktura/>");
}

// ------------------------------------------------------------------ tokens

#[tokio::test]
async fn token_generation_validates_input_locally() {
    let server = MockServer::start().await;
    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    let req = ksef_rs::tokens::GenerateTokenRequest {
        permissions: vec![],
        description: "x".into(),
        valid_from: None,
        valid_to: None,
    };
    assert!(matches!(client.generate_token(&req).await, Err(Error::InvalidInput(_))));
}

#[tokio::test]
async fn token_revoke_and_wait_active() {
    let server = MockServer::start().await;
    let details = |status: &str| {
        json!({
            "referenceNumber": "T-1",
            "authorIdentifier": {"type": {"code": "Nip", "rawCode": "Nip", "displayName": "NIP"}, "value": "5265877635"},
            "contextIdentifier": {"type": {"code": "Nip", "rawCode": "Nip", "displayName": "NIP"}, "value": "5265877635"},
            "description": "ERP", "requestedPermissions": [], "dateCreated": Timestamp::now(), "validFrom": Timestamp::now(), "validTo": Timestamp::now(),
            "status": {"code": status, "rawCode": status, "displayName": status}
        })
    };
    Mock::given(method("GET"))
        .and(path("/v2/tokens/rev2/T-1"))
        .respond_with(Sequence(
            vec![
                ResponseTemplate::new(200).set_body_json(details("Pending")),
                ResponseTemplate::new(200).set_body_json(details("Active")),
            ],
            AtomicUsize::new(0),
        ))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/v2/tokens/T-1"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    let t = client.wait_for_token_active("T-1", None).await.unwrap();
    assert_eq!(t.status.code, ksef_rs::tokens::TokenStatus::Active);
    client.revoke_token("T-1").await.unwrap();
}

// ------------------------------------------------------------ robustness

#[tokio::test]
async fn concurrent_401_responses_trigger_a_single_refresh() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/rate-limits"))
        .and(header("authorization", "Bearer access-1"))
        .respond_with(ResponseTemplate::new(401).set_delay(Duration::from_millis(50)))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v2/auth/token/refresh"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(50)).set_body_json(
            json!({"accessToken": {"token": "access-2", "validUntil": Timestamp::now() + SignedDuration::from_mins(15)}}),
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v2/rate-limits"))
        .and(header("authorization", "Bearer access-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(rate_limits_json()))
        .mount(&server)
        .await;

    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    let (a, b, c) = tokio::join!(client.rate_limits(), client.rate_limits(), client.rate_limits());
    a.unwrap();
    b.unwrap();
    c.unwrap();
}

#[tokio::test]
async fn logout_during_a_refresh_is_not_undone() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v2/auth/token/refresh"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(200)).set_body_json(
            json!({"accessToken": {"token": "access-2", "validUntil": Timestamp::now() + SignedDuration::from_mins(15)}}),
        ))
        .mount(&server)
        .await;

    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    let clear = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        client.set_tokens(None);
    };
    let (refreshed, ()) = tokio::join!(client.refresh_access_token(), clear);
    refreshed.unwrap();
    assert!(client.tokens().is_none(), "a late refresh must not resurrect cleared tokens");
}

#[tokio::test]
async fn decode_errors_do_not_leak_credentials() {
    let server = MockServer::start().await;
    // Well-formed JSON of an unexpected shape: serde quotes the offending string in its message.
    Mock::given(method("POST"))
        .and(path("/v2/auth/token/refresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"accessToken": "super-secret-jwt"})))
        .mount(&server)
        .await;
    let client = client_for(&server);
    client.set_tokens(Some(tokens(SignedDuration::from_mins(15))));
    let err = client.refresh_access_token().await.unwrap_err();
    assert!(matches!(err, Error::Decode { .. }), "{err:?}");
    assert!(!format!("{err} {err:?}").contains("super-secret-jwt"), "{err:?}");
}

#[tokio::test]
async fn transport_errors_do_not_leak_pre_signed_urls() {
    let client = KsefClient::new(Environment::Test).unwrap();
    // Nothing listens on port 1, so this fails to connect.
    let err = client.download_upo("http://127.0.0.1:1/upo/U-1?sig=super-secret-signature").await.unwrap_err();
    assert!(matches!(err, Error::Http(_)), "{err:?}");
    let shown = format!("{err} {err:?}");
    assert!(!shown.contains("super-secret-signature"), "{shown}");
    assert!(shown.contains("/upo/U-1"), "the path stays for diagnostics: {shown}");
}

#[tokio::test]
async fn pre_signed_transfers_are_not_cut_off_by_the_api_timeout() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/blob"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(600)).set_body_string("<UPO/>"))
        .mount(&server)
        .await;
    let client = KsefClient::builder(Environment::Test).timeout(Duration::from_millis(200)).build().unwrap();
    assert_eq!(client.download_upo(&format!("{}/blob", server.uri())).await.unwrap(), "<UPO/>");
}

#[test]
fn invalid_user_agent_is_reported() {
    let err = KsefClient::builder(Environment::Test).user_agent("bad\nagent").build().unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)), "{err:?}");
}
