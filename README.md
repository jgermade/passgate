# authgate

Reusable **Rust crate** and **Go module** implementing **Email + 6-digit OTP**, **WebAuthn Passkeys**, **Device Bound Session Credentials (DBSC)**, **short-lived sessions with idle & absolute expiration**, **session ID rotation**, and **passkey step-up** for sensitive actions.

## Features

- **Email + OTP:** 6-digit CSPRNG codes, single-use, 5-attempt burn, browser-bound HMAC-SHA256 flow cookies, per-email (5 / 15 min) and per-IP (20 / 1 h) sliding-window rate limits, anti-enumeration responses.
- **Passkeys (WebAuthn):** resident keys (`Discoverable`), `UserVerificationPolicy::Required`, strict exact-origin verification, signature counter / clone checks, single-use ceremonies.
- **Device Bound Session Credentials (DBSC):**
  - Emits `Secure-Session-Registration: (ES256 RS256);path="/auth/dbsc/register";challenge="..."` on sign-in.
  - `POST /auth/dbsc/register` verifies the self-signed `dbsc+jwt` proof (`ES256` P-256 or `RS256` ≥ 2048-bit), persists the canonical public JWK alongside the session, and returns W3C DBSC instructions (`include_site: false` by default, configurable `allowed_refresh_initiators`).
  - `POST /auth/dbsc/refresh` issues single-use, expiring (`2m`) challenges (`403` + `Secure-Session-Challenge`), rejects embedded `jwk` on refresh, and rotates the short-lived cookie only upon valid signature verification.
  - When a browser re-sends its cached challenge from the previous refresh (normal Chromium behavior) with a **valid cryptographic signature**, the server responds `403` with a fresh challenge so the browser retries seamlessly (revoking the session after > 3 consecutive stale retries).
  - Any cryptographic failure (wrong key, tampered JWT, embedded `jwk`, or excess retries) **immediately revokes the session and deletes its stored public key** (`401 Unauthorized` + `{"continue": false}` per W3C DBSC §8.8).
  - **30-second DBSC rotation grace window:** keeps the immediately preceding session token valid for 30 s across asynchronous DBSC bind/refresh rotations so concurrent in-flight SPA requests do not cause spurious `401`s (cleared immediately on explicit logout or privilege rotation).
- **Session lifecycle:**
  - Short-lived cookie (`5m`–`10m`, default `10m`) with `HttpOnly`, `Secure` (HTTPS), `SameSite=Lax`, `Path=/`, `Max-Age`, and `__Host-` prefix over HTTPS.
  - Inactivity timeout (`1h`) and hard absolute ceiling (`12h`).
  - **Active non-DBSC sessions** (e.g. Firefox, Safari, or environments without DBSC) automatically slide their short-lived cookie forward when less than half the cookie TTL remains, capped by both the idle timeout and the 12 h absolute ceiling. **DBSC-bound sessions never slide on normal traffic** — they only renew via a signed `/auth/dbsc/refresh` proof.
  - Session ID, cookie token, and CSRF rotation on re-login, passkey registration, and step-up; public key deleted on every revocation.
- **Passkey step-up:** `POST /api/auth/step-up/options` + `POST /api/auth/step-up` require user verification, rotate the session, and emit a single-use, short-lived (`2m`) `X-Step-Up-Token`. Mount `require_step_up` / `RequireStepUp` on any sensitive route in your app.
- **Built-in email providers (Rust & Go):**
  - `log` (dev logger),
  - `sendmail` (local Postfix `/usr/sbin/sendmail -i -t`, zero extra deps),
  - `smtp` (Postfix / external relay with `starttls`, implicit `tls`, or plain localhost `none`),
  - `mailgun` (Mailgun HTTP API, US & EU regions).

---

## Rust Crate

### Installation

```toml
[dependencies]
# Default (axum + sqlite + sendmail/log mailers):
authgate = { git = "https://github.com/jgermade/authgate" }

# Enable SMTP (Postfix/relays) and/or Mailgun HTTP API:
# authgate = { git = "https://github.com/jgermade/authgate", features = ["smtp", "mailgun"] }

# Core-only without Axum or SQLite:
# authgate = { git = "https://github.com/jgermade/authgate", default-features = false }
```

### Email providers (`MailerConfig`)

Pick any provider in code or deserialize `MailerConfig` from YAML/TOML/JSON (using `#[serde(tag = "type")]`):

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

let mailer = Arc::new(sendmail_cfg.build(template)?);
```

### Quickstart with Axum + SQLite

```rust
use std::sync::Arc;
use axum::{Extension, Json, Router, middleware, routing::post};
use authgate::{AuthConfig, AuthGate, EmailCode, Mailer, Result, SqliteStore};
use authgate::axum::{Authenticated, require_step_up, require_user};

struct MyMailer;

#[async_trait::async_trait]
impl Mailer for MyMailer {
    async fn send_code(&self, msg: EmailCode) -> Result<()> {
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

---

## Go Module

The Go implementation mirrors the Rust crate's security model, endpoints, and SQLite schema using pure Go (zero CGO required).

### Packages

- `github.com/jgermade/authgate/go` (`package authgate`) — core `Service`, `Config`, `Store` interface + `MemoryStore`, `Mailer` interface + `LogMailer`/`MemoryMailer`, DBSC, WebAuthn passkeys, step-up, and `net/http` handlers & middleware (`Handler`, `RequireUser`, `RequireStepUp`, `RequireSameOrigin`, `CurrentAuth`).
- `github.com/jgermade/authgate/go/sqlite` (`package sqlite`) — pure-Go SQLite `Store` backed by `modernc.org/sqlite` with automatic migrations and WAL mode.
- `github.com/jgermade/authgate/go/mailer` (`package mailer`) — built-in `Sendmail` (Postfix), `SMTP` (`starttls`/`tls`/`none`), and `Mailgun` (US/EU) mailers plus config-driven `mailer.Config.Build()`.

### Installation

```bash
go get github.com/jgermade/authgate/go
go get github.com/jgermade/authgate/go/sqlite
go get github.com/jgermade/authgate/go/mailer
```

### Quickstart with `net/http` + SQLite + Mailer

```go
package main

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"

	authgate "github.com/jgermade/authgate/go"
	"github.com/jgermade/authgate/go/mailer"
	"github.com/jgermade/authgate/go/sqlite"
)

func main() {
	secret := bytes.Repeat([]byte{0x42}, 32) // Load a stable 32+ byte secret from env/disk in production
	cfg := authgate.DefaultConfig("https://app.example.com", "My App", secret)

	store, err := sqlite.Open("auth.db")
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()

	// Pick ProviderSendmail, ProviderSMTP, ProviderMailgun, or ProviderLog:
	m, err := (mailer.Config{
		Provider: mailer.ProviderSendmail,
		AppName:  "My App",
		From:     "My App <no-reply@example.com>",
	}).Build()
	if err != nil {
		log.Fatal(err)
	}

	svc, err := authgate.New(cfg, store, m)
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/", svc.Handler())

	// Protect sensitive application endpoints with RequireUser + RequireStepUp:
	addSSHKey := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authed := authgate.CurrentAuth(r)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":   true,
			"user": authed.User.Email,
		})
	})
	mux.Handle("POST /api/ssh-keys", svc.RequireUser(svc.RequireStepUp(addSSHKey)))

	log.Fatal(http.ListenAndServe("127.0.0.1:3000", mux))
}
```

---

## HTTP Endpoints

Both `authgate::axum::router` (Rust) and `(*authgate.Service).Handler()` (Go) expose the exact same contract:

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
| `POST /auth/dbsc/refresh` | `Sec-Secure-Session-Id` | Issue challenge (`403`), retry stale cached challenge (`403`), rotate short cookie (`200`), or terminate (`401`) |

## Security model and limitations

**What `authgate` protects against:**
- **Stolen cookies replayed from another device:** with DBSC, a copied session cookie stops working after `session_cookie_ttl` (5–10 min) and cannot be refreshed without the non-exportable device private key; any forged proof immediately revokes the session (`401`) and deletes its public key.
- **Persistence during the short cookie window:** sensitive endpoints protected with `require_step_up` / `RequireStepUp` demand a recent (`2m`), single-use, user-verified passkey assertion even if the short cookie is valid.
- **Session fixation & CSRF:** only SHA-256 hashes of tokens are stored; cookies use `__Host-`, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, and `Max-Age`; state changes check both `Origin` and constant-time `X-CSRF-Token`; session IDs rotate on re-login, passkey enrollment, and step-up.

**What `authgate` does not protect against:**
- **Browser support for DBSC:** currently implemented in Chromium-based browsers (Chrome/Edge with TPM or Secure Enclave). Firefox and Safari fall back to short cookies that slide during active use within the idle (`1h`) and absolute (`12h`) ceilings, without hardware key binding.
- **Residual short-cookie window:** read-only endpoints that do not require step-up remain accessible with a stolen cookie until the 5–10 min cookie expires or the session is revoked.
- **Active malware on the same device/browser:** DBSC stops cookie export to another machine, not malware running live inside the user's browser that asks the local TPM to sign challenges.
- **Accounts without passkeys:** `require_step_up` / `RequireStepUp` only enforces passkey confirmation once the user has registered at least one passkey (so email-only onboarding continues to work).

## CI & Releases

Two GitHub Actions workflows live in `.github/workflows/`:

- **[`build.yml`](.github/workflows/build.yml):** runs automatically on every push and PR to `main` (and is called by `release.yml`). Runs Rust `fmt`, `clippy`, feature-matrix tests, `cargo build --release`, and `cargo package`, plus Go `mod verify`, `gofmt`, `go vet`, `go test -race ./...`, 6-platform cross-compilation, and Go release archives.
- **[`release.yml`](.github/workflows/release.yml):** triggered manually via **Actions → Release → Run workflow**, asking for the version bump (`patch`, `minor`, or `major`) and an optional `dry-run` toggle. Bumps `VERSION` and `Cargo.toml`, commits and tags `vX.Y.Z`, calls `build.yml`, attaches all build artifacts + `SHA256SUMS` + build provenance attestations to the GitHub Release, publishes the Rust crate to [crates.io](https://crates.io) (when the `CARGO_REGISTRY_TOKEN` repository secret is configured), and warms [proxy.golang.org](https://proxy.golang.org) for the Go module tag.

## Development

```bash
# Rust
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo clippy --all-targets --no-default-features -- -D warnings
cargo test --all-features
cargo test --no-default-features
cargo test --no-default-features --features smtp
cargo test --no-default-features --features mailgun
cargo package

# Go
test -z "$(gofmt -l go)"
go vet ./...
go test -race ./...
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
