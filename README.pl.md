# ksef-rs

[![crates.io](https://img.shields.io/crates/v/ksef-rs.svg)](https://crates.io/crates/ksef-rs)
[![docs.rs](https://docs.rs/ksef-rs/badge.svg)](https://docs.rs/ksef-rs)
[![CI](https://github.com/bieli/ksef-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/bieli/ksef-rs/actions/workflows/ci.yml)
[![Testy na żywo](https://github.com/bieli/ksef-rs/actions/workflows/live-tests.yml/badge.svg)](https://github.com/bieli/ksef-rs/actions/workflows/live-tests.yml)
![MSRV](https://img.shields.io/badge/MSRV-1.89-blue)
![Licencja](https://img.shields.io/crates/l/ksef-rs.svg)

**🇬🇧 [English documentation → README.md](README.md)**

Asynchroniczny klient w języku Rust dla **KSeF 2.0**, czyli Krajowego Systemu
e-Faktur prowadzonego przez Ministerstwo Finansów.

To uniwersalna biblioteka dla każdego, kto musi komunikować się z KSeF:
jednoosobowych działalności gospodarczych, firm, dostawców systemów ERP
i e-commerce oraz oprogramowania dla biur rachunkowych. Zapytania i odpowiedzi
są typowane, wymagana kryptografia wykonuje się automatycznie, a cały proces
jest testowany zarówno na serwerze-atrapie, jak i na prawdziwym środowisku
testowym KSeF.

> **Zastrzeżenie.** To niezależny projekt open source. Nie jest powiązany
> z Ministerstwem Finansów ani przez nie zatwierdzony. Biblioteka łączy się
> wyłącznie z oficjalnym API (`api[-test|-demo].ksef.mf.gov.pl`). Zawsze
> sprawdź swoją integrację na środowiskach TEST/DEMO przed użyciem produkcji.

---

## Spis treści

- [Funkcje](#funkcje)
- [Instalacja](#instalacja)
- [Szybki start](#szybki-start)
- [Środowiska](#środowiska)
- [Uwierzytelnianie](#uwierzytelnianie)
- [Wysyłka faktur](#wysyłka-faktur)
- [Odbieranie faktur](#odbieranie-faktur)
- [Kody QR weryfikujące](#kody-qr-weryfikujące)
- [Tokeny KSeF i uprawnienia](#tokeny-ksef-i-uprawnienia)
- [Błędy, limity i ponowienia](#błędy-limity-i-ponowienia)
- [Bezpieczeństwo](#bezpieczeństwo)
- [Testy](#testy)
- [Zakres i plany](#zakres-i-plany)
- [Współtworzenie i wydania](#współtworzenie-i-wydania)
- [Licencja](#licencja)

## Funkcje

| Obszar | Zakres |
|--------|--------|
| Uwierzytelnianie | Token KSeF (szyfrowanie `token\|timestamp` algorytmem RSA-OAEP). Podpis **XAdES-BES** dokumentu `AuthTokenRequest` kluczem RSA lub ECDSA P-256 (certyfikat kwalifikowany, pieczęć firmowa, certyfikat KSeF, na TEST także samopodpisany). Sprawdzanie statusu, pobranie tokenów, **automatyczne odświeżanie tokena dostępowego**, wylogowanie, lista i unieważnianie sesji |
| Sesja interaktywna | Otwarcie i zamknięcie, szyfrowanie każdej faktury AES-256-CBC, metadane SHA-256, tryb offline, korekta techniczna, oczekiwanie na numer KSeF, szczegóły odrzucenia |
| Sesja wsadowa | Budowa paczki ZIP, podział na części ≤100 MB, szyfrowanie i wysyłka na adresy pre-signed, zamknięcie sesji |
| Statusy i UPO | Status sesji i faktury, stronicowane listy faktur sesji (w tym odrzuconych), pobieranie UPO faktury, strony UPO sesji lub z adresu pre-signed |
| Odbieranie faktur | Pobranie XML po numerze KSeF, wyszukiwanie metadanych ze wszystkimi filtrami i stronicowaniem, **szyfrowany eksport paczek** z weryfikacją skrótów i odszyfrowaniem |
| Tokeny KSeF | Generowanie, lista, status, oczekiwanie na aktywację, unieważnienie |
| Uprawnienia | Nadawanie uprawnień osobom (PESEL/NIP) i podmiotom, np. biurom rachunkowym (NIP), odbieranie, status operacji, lista własnych uprawnień |
| Limity | Limity API oraz limity kontekstu |
| Kody QR | Link weryfikacyjny KOD I (render SVG z funkcją `qr`) |
| Jakość | `#![forbid(unsafe_code)]`, clippy pedantic, klient `Send + Sync + Clone`, sekrety ukryte w `Debug`, klucze AES zerowane w pamięci, enumy odporne na nowe wartości API, MSRV 1.89 |

## Instalacja

```toml
[dependencies]
ksef-rs = "0.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

| Funkcja Cargo | Domyślnie | Opis |
|---------------|-----------|------|
| `batch` | ✅ | Sesje wsadowe (dodaje bibliotekę `zip`) |
| `qr` | ❌ | Generowanie kodów QR jako SVG (dodaje bibliotekę `qrcode`) |

TLS zapewnia `rustls`, więc OpenSSL nie jest potrzebny (kompilacja jego
modułu kryptograficznego wymaga kompilatora C). Certyfikaty serwerów są
sprawdzane z magazynem zaufanych certyfikatów systemu operacyjnego:
w minimalnych kontenerach zainstaluj pakiet `ca-certificates`.

## Szybki start

```rust,no_run
use ksef_rs::{ContextIdentifier, Environment, FormCode, KsefClient, Nip};

#[tokio::main]
async fn main() -> ksef_rs::Result<()> {
    let client = KsefClient::new(Environment::Test)?;
    let nip = Nip::parse("5265877635")?; // suma kontrolna jest sprawdzana

    // 1. Logowanie tokenem KSeF wygenerowanym w Aplikacji Podatnika KSeF.
    client.authenticate_with_ksef_token(&ContextIdentifier::nip(&nip), "<token KSeF>").await?;

    // 2. Wysyłka faktury FA(3).
    let session = client.open_online_session(FormCode::fa3()).await?;
    let sent = session.send_invoice(&std::fs::read("faktura.xml")?).await?;
    let invoice = session.wait_for_invoice(&sent, None).await?;
    println!("Numer KSeF: {}", invoice.ksef_number.unwrap_or_default());

    // 3. Zamknięcie sesji i pobranie Urzędowego Poświadczenia Odbioru (UPO).
    let session_ref = session.close().await?;
    let upo_xml = client.invoice_upo(&session_ref, &sent.reference_number).await?;
    std::fs::write("upo.xml", upo_xml)?;
    Ok(())
}
```

Nie masz jeszcze tokena KSeF? Uruchom przykład, który nie wymaga żadnej
konfiguracji. Tworzy losowy NIP i samopodpisany certyfikat, loguje się podpisem
XAdES na środowisku TEST i wypisuje nowy token:

```bash
cargo run --example test_env_quickstart
```

Pozostałe przykłady: [`send_invoice`](examples/send_invoice.rs) (wysyłka)
i [`download_invoices`](examples/download_invoices.rs) (pobieranie faktur zakupowych).

## Środowiska

| `Environment` | API | Przeznaczenie |
|---------------|-----|---------------|
| `Test` | `https://api-test.ksef.mf.gov.pl/v2` | Testy integracji, wersje RC, dozwolone certyfikaty samopodpisane. Dane są **współdzielone** między integratorami, więc używaj wyłącznie fikcyjnych danych |
| `Demo` | `https://api-demo.ksef.mf.gov.pl/v2` | Przedprodukcja z konfiguracją produkcyjną |
| `Production` | `https://api.ksef.mf.gov.pl/v2` | Faktury o pełnej mocy prawnej |
| `Custom { .. }` | dowolny | Serwery-atrapy, proxy |

Oficjalna specyfikacja API: <https://api.ksef.mf.gov.pl/docs/v2/index.html> ·
dokumentacja: <https://github.com/CIRFMF/ksef-docs>.

## Uwierzytelnianie

Każda sesja API działa w **kontekście**, czyli w imieniu konkretnego podmiotu:
firmy (NIP), jednostki podrzędnej (identyfikator wewnętrzny), podmiotu unijnego
(NIP-VAT UE) lub dostawcy usług Peppol.

### Tokenem KSeF

Najlepsza metoda dla serwerów i integracji. Token tworzy się raz (w aplikacji
MF albo metodą `generate_token`) i ma podzbiór uprawnień swojego twórcy.

```rust,no_run
# async fn f(client: ksef_rs::KsefClient, nip: ksef_rs::Nip) -> ksef_rs::Result<()> {
use ksef_rs::ContextIdentifier;
let tokens = client
    .authenticate_with_ksef_token(&ContextIdentifier::nip(&nip), &std::env::var("KSEF_TOKEN").unwrap())
    .await?;
# Ok(()) }
```

### Podpisem XAdES (certyfikatem)

Możesz użyć certyfikatu kwalifikowanego osoby (PESEL/NIP w atrybucie
`serialNumber`), pieczęci firmowej (`organizationIdentifier = VATPL-<NIP>`)
albo certyfikatu KSeF. Klucz musi być w formacie PKCS#8 PEM/DER (RSA ≥ 2048
lub ECDSA P-256). Konwersja pliku `.p12`:

```bash
# cert.pem może zawierać cały łańcuch, certyfikat pasujący do klucza jest wybierany automatycznie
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

Biblioteka tworzy podpis otaczany (enveloped) XAdES-BES z kanonikalizacją
wyłączną (exclusive c14n). KSeF go akceptuje, co CI sprawdza na prawdziwym
środowisku TEST. Przy kartach kryptograficznych lub Profilu Zaufanym podpisz
XML z `AuthTokenRequest::to_xml()` własnym narzędziem i przekaż podpisany
dokument do `submit_xades_auth`. Następnie wywołaj `wait_for_authentication`
i `redeem_tokens`.

### Cykl życia tokenów

* Token dostępowy odświeża się automatycznie tuż przed wygaśnięciem, a także
  jednorazowo, gdy KSeF odpowie kodem `401`.
* Tokeny możesz zapisać (bezpiecznie!) przez `client.tokens()` i przywrócić
  przez `KsefClient::builder(env).tokens(zapisane)` lub `client.set_tokens(..)`.
* `client.logout()` unieważnia sesję po stronie KSeF i czyści tokeny.

## Wysyłka faktur

### Sesja interaktywna (jedna faktura na żądanie)

```rust,no_run
# async fn f(client: ksef_rs::KsefClient, xml: Vec<u8>) -> ksef_rs::Result<()> {
use ksef_rs::session::SendInvoiceOptions;
use ksef_rs::FormCode;

let session = client.open_online_session(FormCode::fa3()).await?;
let sent = session.send_invoice(&xml).await?;
// Faktura wystawiona w trybie offline:
let _ = session.send_invoice_with(&xml, &SendInvoiceOptions { offline_mode: true, ..Default::default() }).await;

match session.wait_for_invoice(&sent, None).await {
    Ok(inv) => println!("przyjęta: {:?}", inv.ksef_number),
    Err(ksef_rs::Error::OperationFailed { status, .. }) => println!("odrzucona {}: {:?}", status.code, status.details),
    Err(e) => return Err(e),
}
let reference = session.close().await?;
let status = client.wait_for_session(&reference, None).await?; // zbiorcze UPO gotowe
# Ok(()) }
```

Kody formularzy: `FormCode::fa3()` (FA(3), obowiązkowa od 1 lutego 2026),
`FormCode::fa2()` (tylko TEST), `FormCode::fa_rr()` oraz `FormCode::new(..)`
dla dowolnej innej schemy.

### Sesja wsadowa (wiele faktur)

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
println!("przyjęte: {:?}, odrzucone: {:?}", status.successful_invoice_count, status.failed_invoice_count);
let rejected = client.session_failed_invoices(&reference, None, None).await?;
# Ok(()) }
```

## Odbieranie faktur

```rust,no_run
# async fn f(client: ksef_rs::KsefClient) -> ksef_rs::Result<()> {
use ksef_rs::jiff::{SignedDuration, Timestamp};
use ksef_rs::invoices::{DateRange, DateType, ExportOptions, InvoiceQueryFilters, Page, SubjectType};

// Faktury zakupowe (jesteś nabywcą) z ostatnich 7 dni.
let filters = InvoiceQueryFilters::new(
    SubjectType::Subject2,
    DateRange::new(DateType::PermanentStorage, Timestamp::now() - SignedDuration::from_hours(7 * 24), None),
);
let page = client.query_invoice_metadata(&filters, Page { size: Some(100), ..Page::default() }).await?;
for meta in &page.invoices {
    let xml = client.get_invoice(&meta.ksef_number).await?;
}

// Duże wolumeny: asynchroniczny, szyfrowany eksport (ZIP z plikami XML i _metadata.json).
let export = client.start_invoice_export(&filters, ExportOptions::default()).await?;
let status = client.wait_for_export(&export.reference_number, None).await?;
if let Some(package) = status.package {
    let zip = client.download_export(&package, &export.key).await?; // skróty sprawdzone, odszyfrowane
}
# Ok(()) }
```

`SubjectType`: `Subject1` to faktury wystawione przez Ciebie (sprzedawca),
`Subject2` to faktury otrzymane (nabywca), `Subject3` to podmiot trzeci,
a `SubjectAuthorized` to podmiot upoważniony.

## Kody QR weryfikujące

Faktura przekazana nabywcy poza KSeF (PDF, wydruk) musi zawierać kod QR
(KOD I) z linkiem do faktury w KSeF:

```rust
use ksef_rs::{qr, Environment, Nip};

let url = qr::invoice_verification_url(
    &Environment::Production,
    &Nip::parse("1111111111").unwrap(),
    ksef_rs::jiff::civil::date(2026, 2, 1),        // P_1, data wystawienia
    b"<Faktura>...</Faktura>",                     // dokładnie te bajty, które trafiły do KSeF
);
// Z funkcją `qr`: let svg = qr::render_svg(&url, 5)?;
```

Pod kodem umieść numer KSeF, a dopóki go nie znasz, napis `OFFLINE`.

## Tokeny KSeF i uprawnienia

```rust,no_run
# async fn f(client: ksef_rs::KsefClient) -> ksef_rs::Result<()> {
use ksef_rs::tokens::{GenerateTokenRequest, TokenPermission};
use ksef_rs::permissions::{EntityPermission, EntityPermissionType, EntityPermissionsGrant};

// Token dla systemu ERP (sekret jest pokazywany tylko raz!).
let token = client.generate_token(&GenerateTokenRequest {
    permissions: vec![TokenPermission::InvoiceRead, TokenPermission::InvoiceWrite],
    description: "Integracja ERP".into(),
    valid_from: None,
    valid_to: None,
}).await?;
client.wait_for_token_active(&token.reference_number, None).await?;

// Uprawnienie dla biura rachunkowego (po NIP) do odczytu i wysyłki faktur.
let op = client.grant_entity_permissions(&EntityPermissionsGrant {
    nip: "5260250274".into(),
    full_name: "Biuro Rachunkowe Sp. z o.o.".into(),
    permissions: vec![
        EntityPermission { permission_type: EntityPermissionType::InvoiceRead, can_delegate: true },
        EntityPermission { permission_type: EntityPermissionType::InvoiceWrite, can_delegate: true },
    ],
    description: "Księgowość".into(),
}).await?;
client.wait_for_permission_operation(&op, None).await?;
# Ok(()) }
```

## Błędy, limity i ponowienia

Każda operacja, która może się nie udać, zwraca `ksef_rs::Result<T>`.
Najważniejsze warianty `ksef_rs::Error`:

| Wariant | Znaczenie |
|---------|-----------|
| `Api(ApiError)` | Błąd HTTP z KSeF. Starszy format `ExceptionResponse` i Problem Details (RFC 9457) są ujednolicone: `status`, `title`, `detail`, `details[].code` (np. `21405`), `trace_id`, `retry_after` |
| `OperationFailed { operation, status }` | Operacja asynchroniczna zakończyła się kodem błędu (np. uwierzytelnienie `450`, faktura `450` błąd semantyki, `440` duplikat) |
| `Timeout` | Metoda `wait_for_*` przestała czekać (zob. `PollingOptions`) |
| `NotAuthenticated` | Brak ważnych tokenów |
| `Integrity` / `Crypto` | Niezgodny skrót, błędny certyfikat, błąd odszyfrowania |
| `InvalidInput` | Dane odrzucone lokalnie, zanim cokolwiek zostało wysłane |

Metody pomocnicze: `err.has_code(21405)`, `err.http_status()`, `err.is_rate_limited()`.

KSeF stosuje [limity żądań](https://github.com/CIRFMF/ksef-docs/blob/main/limity/limity-api.md)
dla poszczególnych endpointów. Odpowiedzi `429` i `503` są automatycznie
ponawiane z uwzględnieniem nagłówka `Retry-After` (`RetryPolicy`: domyślnie
3 ponowienia, nigdy dłuższe czekanie niż `max_delay`). Aktualne limity zwraca
`client.rate_limits()`.

```rust,no_run
use std::time::Duration;
use ksef_rs::{Environment, KsefClient, PollingOptions, RetryPolicy};
let client = KsefClient::builder(Environment::Production)
    .user_agent("moj-erp/2.3")
    .timeout(Duration::from_secs(30))            // pojedyncze żądanie API
    .transfer_timeout(Duration::from_secs(1200)) // pojedyncza część paczki lub eksportu
    .retry_policy(RetryPolicy { max_retries: 5, ..RetryPolicy::default() })
    .polling(PollingOptions { interval: Duration::from_secs(2), timeout: Duration::from_secs(600) })
    .build()?;
# Ok::<(), ksef_rs::Error>(())
```

Logowanie odbywa się przez [`tracing`](https://docs.rs/tracing)
(`RUST_LOG=ksef_rs=debug`). Sekrety nigdy nie trafiają do logów.

## Bezpieczeństwo

* Tokeny KSeF, tokeny dostępowe i odświeżające oraz klucze prywatne są
  sekretami. Trzymaj je w menedżerze sekretów, nie w kodzie. Typy tej
  biblioteki pokazują w `Debug` gwiazdki (`***`) zamiast sekretów, a klucze
  AES są zerowane przy zwalnianiu pamięci. Komunikaty błędów i logi nie
  zawierają tokenów ani podpisów z podpisanych adresów URL.
* Do szyfrowania używane są wyłącznie klucze publiczne Ministerstwa Finansów
  pobrane przez TLS z wybranego środowiska. Są przechowywane w pamięci
  podręcznej i odświeżane po wygaśnięciu.
* Skróty części eksportu są weryfikowane przed odszyfrowaniem.
* Podatności zgłaszaj poufnie, zob. [SECURITY.md](SECURITY.md).

## Testy

```bash
cargo test --all-features   # testy jednostkowe + integracyjne z serwerem-atrapą + doctesty (offline)
cargo test --all-features --test live_test_env -- --ignored --nocapture --test-threads=1   # prawdziwy KSeF TEST
```

* **Testy jednostkowe** obejmują wektory testowe kryptografii, szyfrowanie
  RSA-OAEP w obie strony, skróty i weryfikację podpisu XAdES, sumę kontrolną
  NIP, kształty JSON zgodne z oficjalną specyfikacją OpenAPI oraz parsowanie błędów.
* **Testy z serwerem-atrapą** (`tests/mock_api.rs`, [wiremock]) sprawdzają
  każde żądanie na poziomie protokołu. Atrapa ma klucz prywatny, więc
  odszyfrowuje token, klucz AES, faktury i części paczek. Testy obejmują też
  ponowienia, odświeżanie po `401`, przekroczenie czasu oczekiwania
  i podmienione pliki do pobrania.
* **Testy na żywo** (`tests/live_test_env.rs`) nie wymagają **żadnych sekretów**.
  Tworzą losowy NIP i samopodpisaną pieczęć, a potem przechodzą pełny cykl na
  KSeF TEST: logowanie XAdES → faktura online → UPO → pobranie → wyszukiwanie
  → eksport → sesja wsadowa → wygenerowanie tokena → logowanie tokenem →
  unieważnienie → wylogowanie. Uruchamiają się cyklicznie w GitHub Actions.

[wiremock]: https://docs.rs/wiremock

## Zakres i plany

Jeszcze niezaimplementowane (zapraszamy do współpracy):

* KOD II (kod QR certyfikatu offline) i wnioski o certyfikaty KSeF (`/certificates`)
* Pełne API uprawnień (jednostki podrzędne, podmioty unijne, uprawnienia pośrednie i podmiotowe)
* Identyfikatory wewnętrzne, identyfikatory zbiorcze, zapytania o dostawców Peppol, pomocnicze `/testdata`
* Budowanie i walidacja XML faktury FA(3) (biblioteka wysyła XML przygotowany przez Ciebie)
* XAdES z kartami kryptograficznymi PKCS#11 (podpisz zewnętrznie, jak opisano wyżej)

## Współtworzenie i wydania

* Zgłoszenia (issues) i pull requesty są mile widziane. Przed wysłaniem
  uruchom `cargo fmt`, `cargo clippy --all-targets --all-features -- -D warnings`
  oraz `cargo test --all-features`. Szczegóły: [CONTRIBUTING.md](CONTRIBUTING.md).
* CI działa przy każdym pushu i PR: fmt, clippy (3 zestawy funkcji), testy na
  Linux/macOS/Windows, MSRV, dokumentacja, `cargo-deny`, pokrycie kodu
  i próbne pakowanie.
* **Wydania** są automatyczne: zaktualizuj `version` w `Cargo.toml`
  i `CHANGELOG.md` na gałęzi `main`, a potem wypchnij tag `vX.Y.Z`. Workflow `release` sprawdza
  kod, publikuje na [crates.io](https://crates.io/crates/ksef-rs) (Trusted
  Publishing albo sekret `CRATES_TOKEN`) i tworzy wydanie na GitHubie.
* Wersjonowanie zgodne z [SemVer](https://semver.org/lang/pl/). Zmiany opisuje [CHANGELOG.md](CHANGELOG.md).

## Licencja

Projekt jest udostępniony na [licencji Apache, wersja 2.0](LICENSE).
O ile wyraźnie nie zaznaczysz inaczej, każdy wkład celowo zgłoszony do tego
projektu jest objęty tą licencją, bez dodatkowych warunków.
