# authgate

Reusable Rust authentication crate implementing **Email + 6-digit OTP**, **WebAuthn Passkeys**, **Device Bound Session Credentials (DBSC)**, **short-lived sessions with idle & absolute expiration**, **session ID rotation**, and **passkey step-up** for sensitive actions.

## Features

- **Email + OTP:** 6-digit CSPRNG codes, single-use, 5-attempt burn, browser-bound HMAC-SHA256 flow cookies, per-email (5 / 15 min) and per-IP (20 / 1 h) sliding-window rate limits, anti-enumeration responses.
- **Passkeys (WebAuthn):** resident keys (`Discoverable`), `UserVerificationPolicy::Required`, strict exact-origin verification, signature counter / clone checks, single-use ceremonies.
- **Device Bound Session Credentials (DBSC):**
  - Emits `Secure-Session-Registration: (ES256 RS256);path="/auth/dbsc/register";challenge="..."` on sign-in.
  - `POST /auth/dbsc/register` verifies the self-signed `dbsc+jwt` proof (`ES256` P-256 or `RS256` ≥ 2048-bit), persists the canonical public JWK alongside the session, and returns W3C DBSC instructions (`include_site: false` by default).
  - `POST /auth/dbsc/refresh` issues single-use, expiring (`2m`) challenges (`403` + `Secure-Session-Challenge`), rejects embedded `jwk` on refresh, and rotates the short-lived cookie only upon valid signature verification.
  - Any verification failure (wrong key, replayed or expired challenge) **immediately revokes the session and deletes its stored public key** (`{"continue": false}`).
  - Browsers without DBSC continue working seamlessly with the short-lived cookie and idle/absolute ceilings.
- **Session lifecycle:** short-lived cookie (`5m`–`10m`, default `10m`) with `HttpOnly`, `Secure` (HTTPS), `SameSite=Lax`, `Path=/`, `Max-Age`, and `__Host-` prefix over HTTPS; inactivity timeout (`1h`); hard absolute ceiling (`12h`); session ID, cookie token, and CSRF rotation on re-login, passkey registration, and step-up; public key deleted on every revocation.
- **Passkey step-up:** `POST /api/auth/step-up/options` + `POST /api/auth/step-up` require user verification, rotate the session, and emit a single-use, short-lived (`2m`) `X-Step-Up-Token`. Mount `authgate::axum::require_step_up` on any sensitive route in your app.
- **Decoupled architecture:**
  - Core (`--no-default-features`) has zero HTTP framework or SQLite dependencies — implement `AuthStore` and `Mailer` for any backend.
  - Built-in email providers via `MailerConfig`: `LogMailer` (dev), `SendmailMailer` (local Postfix `/usr/sbin/sendmail`, zero extra deps), `SmtpMailer` *(feature `smtp` — Postfix, STARTTLS, implicit TLS, or plain localhost relay via `lettre` + `rustls`)*, and `MailgunMailer` *(feature `mailgun` — US & EU regions via `reqwest` + `rustls`)*.
  - Feature `sqlite` *(default)*: built-in `SqliteStore` with bundled SQLite and automatic migrations.
  - Feature `axum` *(default)*: ready-to-mount `axum::Router`, `require_user`, `require_step_up`, and `Authenticated` extractor.

## Installation

Add `authgate` to your `Cargo.toml` (directly from GitHub or once published to crates.io):

```toml
[dependencies]
# Default (axum + sqlite + sendmail/log mailers):
authgate = { git = "https://github.com/jgermade/authgate" }

# Enable SMTP (Postfix/relays) and/or Mailgun HTTP API:
# authgate = { git = "https://github.com/jgermade/authgate", features = ["smtp", "mailgun"] }

# Core-only without Axum or SQLite:
# authgate = { git = "https://github.com/jgermade/authgate", default-features = false }
```

## Email providers (`MailerConfig`)

Pick any provider in code or deserialize `MailerConfig` directly from YAML/TOML/JSON (using `#[serde(tag = "type")]`):

```rust
use std::sync::Arc;
use authgate::{EmailTemplate, MailerConfig};

let template = EmailTemplate::new("My App", Some("https://app.example.com".into()));

// Local Postfix via /usr/sbin/sendmail (no open SMTP port or password needed):
let sendmail_cfg: MailerConfig = serde_json::from_str(r#"{
    "type": "sendmail",
    "from": "My App <no-reply@example.com>"
}"#)?;

// SMTP relay (Postfix localhost:25 with tls="none", or STARTTLS :587 / TLS :465) — requires feature "smtp":
// { "type": "smtp", "host": "smtp.example.com", "tls": "start_tls", "username": "...", "password": "...", "from": "My App <no-reply@example.com>" }

// Mailgun HTTP API (region: "us" or "eu") — requires feature "mailgun":
// { "type": "mailgun", "domain": "mg.example.com", "api_key": "key-...", "region": "eu", "from": "My App <no-reply@mg.example.com>" }

let mailer = Arc::new(sendmail_cfg.build(template)?); // Box<dyn Mailer> implements Mailer
```

## Quickstart with Axum + SQLite

```rust
use std::sync::Arc;
use axum::{Extension, Json, Router, middleware, routing::post};
use authgate::{AuthConfig, AuthGate, EmailCode, Mailer, Result, SqliteStore};
use authgate::axum::{Authenticated, require_step_up, require_user};

struct MyMailer;

#[async_trait::async_trait]
impl Mailer for MyMailer {
    async fn send_code(&self, msg: EmailCode) -> Result<()> {
        // Send msg.code to msg.to via SMTP, Resend, SES, Postmark, etc.
        println!("OTP for {}: {}", msg.to, msg.code);
        Ok(())
    }
}

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let secret = vec![0x42u8; 32]; // Load a stable 32+ byte secret from env/disk in production
    let cfg = AuthConfig::new("https://app.example.com", "My App", secret)?;
    let store = Arc::new(SqliteStore::open("auth.db")?);
    let auth = Arc::new(AuthGate::new(cfg, store, Arc::new(MyMailer))?);

    // Protect your own sensitive routes with require_user + require_step_up:
    let sensitive_app_routes = Router::new()
        .route("/api/ssh-keys", post(add_ssh_key))
        .layer(middleware::from_fn_with_state(auth.clone(), require_step_up))
        .layer(middleware::from_fn_with_state(auth.clone(), require_user));

    let app = Router::new()
        .merge(authgate::axum::router(auth.clone()))
        .merge(sensitive_app_routes);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn add_ssh_key(Extension(authed): Extension<Authenticated>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true, "user": authed.user.email }))
}
```

## Endpoints provided by `authgate::axum::router`

| Method & Path | Auth | Purpose |
| --- | --- | --- |
| `POST /api/login/email` | Same-origin | Request 6-digit OTP email and set signed flow cookie |
| `DELETE /api/login/email` | Same-origin | Cancel pending email OTP flow |
| `POST /api/login/code` | Same-origin | Verify OTP, start short-lived session, emit `Secure-Session-Registration` |
| `POST /api/login/passkey/options` | Same-origin | Start discoverable passkey login (`UV=required`) |
| `POST /api/login/passkey` | Same-origin | Verify passkey login, start session, emit `Secure-Session-Registration` |
| `POST /api/logout` | User + CSRF | Revoke session and delete stored DBSC public key |
| `GET /api/account` | User | Return signed-in user, `csrf`, `device_bound`, and passkeys |
| `POST /api/account/passkeys/options` | User + CSRF | Start resident passkey registration |
| `POST /api/account/passkeys` | User + CSRF + Step-Up* | Save passkey and rotate session ID/cookie/CSRF (*exempt for first passkey) |
| `DELETE /api/account/passkeys/{id}` | User + CSRF + Step-Up | Delete passkey |
| `POST /api/auth/step-up/options` | User + CSRF | Start user-verified passkey step-up ceremony |
| `POST /api/auth/step-up` | User + CSRF | Verify passkey, rotate session, return single-use `step_up_token` + new `csrf` |
| `POST /auth/dbsc/register` | Session cookie | Bind ES256/RS256 public JWK to session, return DBSC instructions |
| `POST /auth/dbsc/refresh` | `Sec-Secure-Session-Id` | Issue challenge (`403`) or verify signed proof and rotate short cookie (`200`) |

## Security model and limitations

**What `authgate` protects against:**
- **Stolen cookies replayed from another device:** with DBSC, a copied session cookie stops working after `session_cookie_ttl` (5–10 min) and cannot be refreshed without the non-exportable device private key; any forged or replayed refresh proof immediately revokes the session and deletes its public key.
- **Persistence during the short cookie window:** sensitive endpoints protected with `require_step_up` demand a recent (`2m`), single-use, user-verified passkey assertion even if the short cookie is valid.
- **Session fixation & CSRF:** only SHA-256 hashes of tokens are stored; cookies use `__Host-`, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, and `Max-Age`; state changes check both `Origin` and constant-time `X-CSRF-Token`; session IDs rotate on re-login, passkey enrollment, and step-up.

**What `authgate` does not protect against:**
- **Browser support for DBSC:** currently implemented in Chromium-based browsers (Chrome/Edge with TPM or Secure Enclave). Firefox and Safari fall back to the short cookie expiry and idle/absolute ceilings without automatic background renewal.
- **Residual short-cookie window:** read-only endpoints that do not require step-up remain accessible with a stolen cookie until the 5–10 min cookie expires or the session is revoked.
- **Active malware on the same device/browser:** DBSC stops cookie export to another machine, not malware running live inside the user's browser that asks the local TPM to sign challenges.
- **Accounts without passkeys:** `require_step_up` only enforces passkey confirmation once the user has registered at least one passkey (so email-only onboarding continues to work).

## Development

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo test --no-default-features
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
