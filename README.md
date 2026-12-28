# passgate

Reusable **Rust crate** and **Go module** implementing composable authentication factors — **Email/Username + 6-digit OTP**, **Email/Username + Password (Argon2id)**, **TOTP (RFC 6238)**, and **WebAuthn Passkeys** — backed by **Device Bound Session Credentials (DBSC)**, **short-lived sessions with idle & absolute expiration**, **session ID rotation**, and **passkey / TOTP / email-code step-up** for sensitive actions.

## Composable Authentication Factors

Every integration picks which factors are allowed for **primary login** (`primary_factors`), **second factor / 2FA** (`second_factors`), and **sensitive-action step-up** (`step_up_factors`):

| Factor | Wire name | Primary login | 2FA | Step-up |
| --- | --- | --- | --- | --- |
| **Email / Username + OTP** | `email_otp` | 6-digit OTP sent to email (username resolves email) | Yes | Yes (verified address) |
| **Password** | `password` | Email and/or username + Argon2id password | Yes | — |
| **TOTP (RFC 6238)** | `totp` | Standalone 6-digit TOTP (no email/username) | Yes (+ recovery codes) | Yes |
| **Passkey (WebAuthn)** | `passkey` | Discoverable resident passkey (`UV=required`) | Yes | Yes |

Example policies per application:
- `email + password`, 2FA `TOTP` or optional `passkey?`: `primary: [Password]`, `second: [Totp, Passkey]`
- `email + password`, 2FA `email` or optional `passkey?`: `primary: [Password]`, `second: [EmailOtp, Passkey]`
- `email/username + password`, 2FA `TOTP`: `allow_username_identifier: true`, `primary: [Password]`, `second: [Totp]`
- `email + OTP`, 2FA `TOTP`: `primary: [EmailOtp]`, `second: [Totp]`
- `TOTP` (no email/username), 2FA `email` or `passkey?`: `primary: [Totp]`, `second: [EmailOtp, Passkey]`

Defaults remain `[EmailOtp, Passkey]` primary with no 2FA and `[Passkey]` step-up.

A step-up factor counts once the user has it: a passkey, a confirmed TOTP, or, for `EmailOtp`,
a verified email address. With `EmailOtp` among the step-up factors, every user with a verified
address confirms sensitive actions with a code sent there (`CodePurpose::StepUp` /
`PurposeStepUp`), the code bound to the session that asked for it. It is the weakest of the
three (it proves the mailbox, not the device), so offer it beside passkeys or TOTP for accounts
that have neither.

## Security Features

- **Email + OTP:** 6-digit CSPRNG codes, single-use, 5-attempt burn, browser-bound HMAC-SHA256 flow cookies, per-email (5 / 15 min) and per-IP (20 / 1 h) sliding-window rate limits, anti-enumeration responses.
- **Passwords (Argon2id):** OWASP-recommended PHC format (`m=19456, t=2, p=1`, cross-compatible between Rust and Go), dummy hash verification on unknown users to prevent timing enumeration, per-IP/per-identifier rate limiting, optional self-signup (`allow_password_signup`) with email ownership verification via sent OTP (`require_email_verification`).
- **TOTP (RFC 6238):** 160-bit CSPRNG secrets encrypted at rest with AES-256-GCM (derived from `secret`, wire-compatible between Rust and Go), `otpauth://` provisioning URIs, anti-replay per 30 s time step, 8 single-use SHA-256-hashed recovery codes, strict per-IP rate limiting (5 / 15 min), and constant-time collision rejection in standalone TOTP-only mode.
- **Passkeys (WebAuthn):** resident keys (`Discoverable`), `UserVerificationPolicy::Required`, strict exact-origin verification, signature counter / clone checks, single-use ceremonies; sign-ins started and never finished cannot fill the store (Rust keeps the last 10,000; Go keeps none).
- **Device Bound Session Credentials (DBSC):**
  - Emits `Secure-Session-Registration: (ES256 RS256);path="/auth/dbsc/register";challenge="..."` on sign-in.
  - `POST /auth/dbsc/register` verifies the self-signed `dbsc+jwt` proof (`ES256` P-256 or `RS256` ≥ 2048-bit), persists the canonical public JWK alongside the session, and returns W3C DBSC instructions (`include_site: false` by default, configurable `allowed_refresh_initiators`).
  - `POST /auth/dbsc/refresh` issues single-use, expiring (`2m`) challenges (`403` + `Secure-Session-Challenge`), rejects embedded `jwk` on refresh, and rotates the short-lived cookie only upon valid signature verification.
  - Re-sent cached challenges with a valid cryptographic signature receive `403` + a fresh challenge (revoking after > 3 consecutive stale retries); cryptographic failures immediately revoke the session and delete its stored public key (`401 Unauthorized` + `{"continue": false}` per W3C DBSC §8.8).
  - **30-second DBSC rotation grace window** across asynchronous bind/refresh rotations (cleared immediately on explicit logout or privilege rotation).
- **Session lifecycle:** short-lived cookie (`5m`–`10m`, default `10m`) with `HttpOnly`, `Secure` (HTTPS), `SameSite=Lax`, `Path=/`, `Max-Age`, and `__Host-` prefix over HTTPS; inactivity timeout (`24h`); hard absolute ceiling (`7d`); active non-DBSC sessions slide forward within the idle and 7 d absolute ceilings while DBSC-bound sessions never slide on normal traffic; session ID, cookie token, and CSRF rotate on re-login, passkey/TOTP enrollment, password change, and step-up.
- **Email is the application's:** passgate hands each one-time code to a `Mailer` the application implements (what the code is for, the account, the language asked for); the application writes the email and sends it however it sends mail. Included: a log-only mailer for development, an in-memory one for tests, and a swappable one. `examples/demo.rs` and `go/examples/demo` show a small mailer of their own.

---

## Rust Crate

### Installation

```toml
[dependencies]
# Default (axum):
passgate = "0.3"

# With the SQLite credential and session store:
# passgate = { version = "0.3", features = ["sqlite"] }

# Core only, without Axum:
# passgate = { version = "0.3", default-features = false }
```

### Quickstart with Axum + SQLite

```rust
use std::sync::Arc;
use axum::{Extension, Json, Router, middleware, routing::post};
use passgate::{AuthConfig, EmailCode, Factor, Mailer, PassGate, SqliteStore, Stores};
use passgate::axum::{Authenticated, require_step_up, require_user};

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let secret = vec![0x42u8; 32]; // Load a stable 32+ byte secret from env/disk in production
    let mut cfg = AuthConfig::new("https://app.example.com", "My App", secret)?;

    // Example: email/username + password with TOTP or optional passkey 2FA:
    cfg.primary_factors = vec![Factor::Password, Factor::Passkey];
    cfg.second_factors = vec![Factor::Totp, Factor::Passkey];
    cfg.step_up_factors = vec![Factor::Passkey, Factor::Totp];
    cfg.allow_username_identifier = true;
    cfg.allow_password_signup = true;
    cfg.require_email_verification = true;

    // Users are yours (MyUsers implements passgate::UserStore over your users table);
    // passgate keeps credentials and sessions, here in SQLite.
    let sqlite = SqliteStore::open("auth.db")?;
    let store = Arc::new(Stores::new(MyUsers::new(), sqlite.clone(), sqlite));
    let mailer = Arc::new(MyMailer); // yours: writes and sends each code's email
    let auth = Arc::new(PassGate::new(cfg, store, mailer)?);

    let sensitive_app_routes = Router::new()
        .route("/api/ssh-keys", post(add_ssh_key))
        .layer(middleware::from_fn_with_state(auth.clone(), require_step_up))
        .layer(middleware::from_fn_with_state(auth.clone(), require_user));

    let app = Router::new()
        .merge(passgate::axum::router(auth.clone()))
        .merge(sensitive_app_routes);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn add_ssh_key(Extension(authed): Extension<Authenticated>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true, "user": authed.user.account_label() }))
}

struct MyMailer;

#[async_trait::async_trait]
impl Mailer for MyMailer {
    async fn send_code(&self, msg: EmailCode) -> passgate::Result<()> {
        // Word it for msg.purpose in msg.locale, then send it with your SMTP client,
        // email API or queue.
        todo!("send {} to {}", msg.code, msg.to)
    }
}
```

`cargo run --example demo` starts a server whose mailer prints each email in the terminal.

### Your own routes

`passgate::axum::router` is a shortcut. The handlers (`passgate::axum::handle_*`) and the guards
(`require_same_origin`, `require_user`, `require_step_up`, `bearer_transport`) are public, so the
endpoints can sit at any path, under any prefix, beside the application's own middleware. Each
handler's documentation names the guards it needs:

```rust
let sign_in = Router::new()
    .route("/sign-in/email", post(handle_email_login))
    .route("/sign-in/code", post(handle_code_login))
    .route_layer(middleware::from_fn_with_state(auth.clone(), require_same_origin));
let account = Router::new()
    .route("/me", get(handle_account))
    .route_layer(middleware::from_fn_with_state(auth.clone(), require_user));
let app = Router::new().nest("/auth", sign_in.merge(account).with_state(auth));
```

Outside Axum, `PassGate`'s methods (`start_email_login`, `authenticate_cookie`, and so on) are
the same flows without HTTP.

### Users are the application's; storage is yours to choose

passgate keeps to security: credentials (password hashes, TOTP, passkeys), sessions and the
short-lived state of each flow. The users are the application's. passgate reads them through
the `UserStore` trait (look a user up by ID, email or username; create one when a sign-in may
create accounts; mark an email verified; change it), and the application implements it over its
own users table, with whatever columns it likes beyond `User`'s.

The store is three traits: `UserStore`, `CredentialStore` and `SessionStore`. `AuthStore` is any
type that has all three, and `Stores::new(users, credentials, sessions)` joins three different
ones. Nothing requires SQLite: implement `CredentialStore` and `SessionStore` over Postgres,
Redis or anything else, or use the ones passgate ships:

- `MemoryStore` implements all three, for tests and demos. Its `set_user_disabled` stands in for
  the application's own flag.
- `SqliteStore` (feature `sqlite`) implements `CredentialStore` and `SessionStore`.

`PassGate` checks the user on every request: a user the application disables (`User::disabled`)
is refused at once, whatever sessions it holds. `PassGate::forget_user(user_id)` deletes a
user's sessions and credentials when the application deletes the user, and
`credentials_of(&user)` says which ones a user has (password, TOTP, passkeys).

`SqliteStore` can live in your application's database:

```rust
// The connection handed over, or shared (Arc<Mutex<Connection>>) with your own queries;
// every table and index named with the prefix.
let store = SqliteStore::from_connection(conn, "auth_")?;
let store = SqliteStore::shared(conn.clone(), "auth_")?;
```

Its migrations are recorded in `{prefix}migrations`, so it never touches your
`PRAGMA user_version`. A database from before (versioned with `user_version`) is taken up where it
was. Its tables keep no foreign keys to the application's users. A database of passgate 0.2,
which kept users itself, has its password hashes and passkey user handles moved to
`{prefix}passwords` and `{prefix}webauthn_handles`; its `{prefix}users` table is left to the
application, or dropped if it is empty.

### Short-lived state, and several instances

Pending email codes, attempt counts, step-up grants, DBSC challenges, passkey ceremonies and
single-use nonces live in an `EphemeralStore`. The default, `MemoryEphemeral`, keeps them in the
process: they are lost on a restart and not seen by another instance. Behind a load balancer,
give every instance the same one:

```rust
// SqliteStore implements it in the same database (tables {prefix}ephemeral, {prefix}ephemeral_hits).
let auth = PassGate::new(cfg, store, mailer)?.with_ephemeral(Arc::new(sqlite.clone()));
```

The trait has six operations (`put`, `put_new`, `take`, `hits`, `hit`, `clear`), so Redis or a
SQL table of your own can implement it: `take` and `put_new` must be atomic (`GETDEL`, `SET NX`),
and `hit` should be, as every attempt is counted before its secret is checked. A seventh, optional
one (`unhit`, Go's `HitReleaser`) gives back the attempts that were right; without it, successful
password sign-ins count towards the per-IP limit too.

### The client's IP, behind proxies

The per-IP limits read the client's address from `X-Forwarded-For`, so passgate must know how many
of your proxies stand in front of the application (`trusted_proxies` / `TrustedProxies`, default
`1`): it takes that many entries from the end.

| In front of the application | `trusted_proxies` | `TrustedProxies` |
| --- | --- | --- |
| Nothing: clients connect to it | `0` | `passgate.NoProxies` |
| One proxy (nginx, Traefik, a load balancer) | `1` | `1` |
| Two (a CDN such as Cloudflare, then Traefik) | `2` | `2` |

Set too high, a client can write its own address and dodge the limits; too low, every client shares
one. Each proxy must add to the header, not pass it on as it came. Without the header, the
connection's address is used: in Rust, serve the router with
`into_make_service_with_connect_info::<SocketAddr>()`, or every such client counts as one.

---

## Go Module

The Go implementation mirrors the Rust crate's security model, composable factors, endpoints, and SQLite schema (including cross-compatible Argon2id PHC hashes and AES-256-GCM TOTP encryption) using pure Go (zero CGO required).

### Packages

- `github.com/jgermade/passgate/go` (`package passgate`) — core `Service`, `Config`, `Factor`, `Store` interface + `MemoryStore`, `Mailer` interface + `LogMailer`/`MemoryMailer`, password hashing, TOTP, DBSC, WebAuthn passkeys, step-up, and `net/http` handlers & middleware.
- `github.com/jgermade/passgate/go/sqlite` (`package sqlite`) — optional pure-Go SQLite credential and session store backed by `modernc.org/sqlite` with automatic migrations and WAL mode.

### Installation

```bash
go get github.com/jgermade/passgate/go
go get github.com/jgermade/passgate/go/sqlite
```

### Quickstart with `net/http` + SQLite

```go
package main

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"

	passgate "github.com/jgermade/passgate/go"
	"github.com/jgermade/passgate/go/sqlite"
)

func main() {
	secret := bytes.Repeat([]byte{0x42}, 32) // Load a stable 32+ byte secret from env/disk in production
	cfg := passgate.DefaultConfig("https://app.example.com", "My App", secret)
	cfg.PrimaryFactors = []passgate.Factor{passgate.FactorPassword, passgate.FactorPasskey}
	cfg.SecondFactors = []passgate.Factor{passgate.FactorTOTP, passgate.FactorPasskey}
	cfg.StepUpFactors = []passgate.Factor{passgate.FactorPasskey, passgate.FactorTOTP}
	cfg.AllowUsernameIdentifier = true
	cfg.AllowPasswordSignup = true
	cfg.RequireEmailVerification = true

	db, err := sqlite.Open("auth.db")
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	// Users are yours (myUsers implements passgate.UserStore over your users table);
	// passgate keeps credentials and sessions, here in SQLite.
	store := passgate.Stores{UserStore: myUsers{}, CredentialStore: db, SessionStore: db}

	// myMailer is yours: a passgate.Mailer that writes and sends each code's email.
	svc, err := passgate.New(cfg, store, myMailer{})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/", svc.Handler())

	addSSHKey := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authed := passgate.CurrentAuth(r)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":   true,
			"user": authed.User.AccountLabel(),
		})
	})
	mux.Handle("POST /api/ssh-keys", svc.RequireUser(svc.RequireStepUp(addSSHKey)))

	log.Fatal(http.ListenAndServe("127.0.0.1:3000", mux))
}
```

`go run ./go/examples/demo` starts a server whose mailer prints each email in the terminal.

### Any router in Go

`svc.Handler()` is a shortcut over a `net/http` mux. passgate leaves the router to you:
`svc.Handlers()` gives every endpoint as a plain `http.Handler`, its guards (same-origin, the
signed-in user and CSRF, step-up) already in place, to mount at any path. `svc.Routes()` lists
them with the default paths, to register in a loop:

```go
h := svc.Handlers()
r := chi.NewRouter()
r.Post("/auth/sign-in/email", h.EmailLogin.ServeHTTP)
r.Get("/auth/me", h.Account.ServeHTTP)

// or every endpoint at the default paths
for _, rt := range svc.Routes() {
	r.Method(rt.Method, rt.Path, rt.Handler)
}

// gin
g.POST("/auth/sign-in/email", gin.WrapH(h.EmailLogin))
```

Two things are fixed: `DBSCRegister` and `DBSCRefresh` must be served at `Config.DBSCRegisterPath`
and `Config.DBSCRefreshPath` (the browser is told those paths), and `DeletePasskey` reads the
passkey's ID from the router's path value `id` (`net/http` patterns, chi), or else from the
path's last segment.

### Storage in Go

The same split holds in Go: `UserStore`, `CredentialStore` and `SessionStore` interfaces,
`Store` embedding all three, and `passgate.Stores{UserStore: ..., CredentialStore: ...,
SessionStore: ...}` to join different ones. The users are the application's `UserStore`;
`passgate.MemoryStore` implements all three (tests, demos) and `sqlite.Store` the credential
and session stores. `Service.ForgetUser` deletes a user's sessions and credentials, and
`Service.CredentialsOf` says which ones a user has.

```go
// passgate's tables in your own *sql.DB, each named with the prefix; Close leaves db open.
store, err := sqlite.New(ctx, db, "auth_")
```

Migrations are recorded in `{prefix}migrations`, and a database from before (versioned with
`PRAGMA user_version`) is taken up where it was, its users' passwords and passkey handles moved
over as in Rust.

Short-lived state is in an `EphemeralStore` (`MemoryEphemeral` by default); give every instance
the same one with `passgate.WithEphemeralStore(store)`, where `sqlite.Store` implements it. If it
fails, passgate fails closed: the limit refuses and the code or nonce does not count.

---

## Accounts and limits

**Who gets an account.** By default an unknown email address that confirms a sign-in code gets
an account. To keep accounts to the ones the application makes (invitations, an administrator's
form), turn that off: `AuthConfig::auto_create_users = false` (Rust) or
`Config.DisableAutoCreateUsers = true` (Go). An unknown address is then answered as a known one
(no enumeration) but gets no code. The application creates accounts in its own users table,
which its `UserStore` reads; its `create_user` / `CreateUser` may also refuse (`Forbidden`) to
keep sign-up closed whatever the configuration says.

**Sessions.** Each session keeps when it was last used and the IP and `User-Agent` it started
from (noted by the `session_client` middleware in Rust, `Service.SessionClient` in Go, both
applied for you). `list_sessions` / `ListSessions`, `revoke_user_session` / `RevokeUserSession`,
`revoke_other_sessions` / `RevokeOtherSessions` and `revoke_all_sessions` / `RevokeAllSessions`
give an account page its "where you're signed in" and "sign out everywhere"; the endpoints
below serve the same.

**Changing the email address.** `start_email_change` / `StartEmailChange` sends a code to the
new address and returns a signed flow cookie; `finish_email_change` / `FinishEmailChange` with
that code moves the account to it (verified) and rotates the session. Nothing changes until the
new address answers, so an account cannot be moved to a mailbox its owner does not read. A store
of your own implements `set_user_email` / `SetUserEmail` for it.

**Changing settings while running.** `PassGate::reconfigure(cfg)` / `Service.Reconfigure(cfg)`
validates a new configuration and applies it to the next request: factors, identifiers,
sign-up, lifetimes, rate limits, cookie names, the passkey relying party. Limits keep what they
have counted. The `secret` cannot change this way (it encrypts stored TOTP secrets), and the
routes are mounted once, so new DBSC paths need the router built again. Changing the relying
party leaves passkeys registered for the old one unusable; changing the cookie base name signs
browsers out. `config()` now returns the configuration in force (`Arc<AuthConfig>` in Rust).

**Tokens of your own.** `sign_token(purpose, value, ttl)` / `SignToken(purpose, body, ttl)` sign
a short-lived token with the service secret, bound to its purpose (an invitation link, a media
URL); `verify_token` / `VerifyToken` check it. They live apart from passgate's own tokens, so
neither can pass for the other. The contents are readable: put nothing secret in them.

**Hearing what happens.** `PassGate::on_event(|event| …)` / `WithEventHook(func(ctx, event))`
gives the application every event as it happens, once the change is stored:

| Event | When |
| --- | --- |
| `signed_in` | A sign-in finished: the session, the factors used (primary, then second), bearer or not |
| `sign_in_failed` | A wrong password or code for a known account (unknown ones tell of no one) |
| `session_ended` | A session ended early: `signed_out`, `revoked` (from the list, "everywhere", or `revoke_all_sessions` when the application disables someone), `device_proof_failed` (DBSC) |
| `credential_changed` | A password, TOTP, passkey, API key or email address `added`, `changed` or `removed`; a recovery code `used` |
| `stepped_up` | A step-up with a factor, in the rotated session |

An audit log, a "new sign-in" email or an alert on repeated failures is yours to build on it.
The hook runs inline and cannot fail the call: keep it quick and hand slow work to a task or a
goroutine. As JSON each event has its kind under `"event"` (`AuthEvent` in Rust, `Event` in Go).

**API keys.** With `AuthConfig::api_keys` / `Config.APIKeys`, a user makes long-lived keys for
their scripts and other apps: `create_api_key(user, name, scopes, ttl)` / `CreateAPIKey` returns
the key once (passgate keeps only its SHA-256) with its record: name, a hint to tell it apart
(its first characters), scopes, when it was made, last used and expires. Scopes are the
application's names (`"library:read"`); a key with none reaches whatever its user may.
`list_api_keys` / `ListAPIKeys` and `revoke_api_key` / `RevokeAPIKey` serve an account page, and
`GET`, `POST` (behind step-up) and `DELETE /api/account/api-keys[/{id}]` the same over HTTP. On
the application's own routes, `require_api_key` (axum) / `Service.RequireAPIKey` (Go) takes the
key from `X-API-Key` or `Authorization: Bearer` and hands the handler the key and its user
(`ApiKeyAuthenticated` / `CurrentAPIKey`), whose scopes it checks with `allows` / `Allows`;
`authenticate_api_key` / `AuthenticateAPIKey` does the same for a key carried elsewhere (a query
parameter some protocol asks for). Keys start with `api_key_prefix` / `APIKeyPrefix` (`pgk_`), so
secret scanners can spot a leaked one; a disabled user's keys stop working with them. Up to 50
keys a user, 32 scopes a key.

**Attempt limits.** `AuthConfig::rate_limits` / `Config.RateLimits`:

| Limit | Default |
| --- | --- |
| Sign-in codes per address | 5 per 15 min |
| Sign-in codes per IP | 20 per hour |
| Wrong guesses per code | 5 |
| Failed passwords per identifier and per IP | 10 per 15 min |
| Failed TOTP codes per IP and per user | 5 per 15 min |

In Go a zero field takes its default.

**Emails in your words and language.** Each code a `Mailer` receives says what it is for
(`purpose`: sign-in, second factor, verifying a new account's address, confirming a changed
address), which account it is for when there is one (`user_id` / `UserID`), and the language
the request asked in (`locale`: the JSON body's `"locale"`, else the first tag of
`Accept-Language`; the service methods take it as an argument). Your `Mailer` words and
translates each email. To change mailers while the service runs, give passgate a
`SwappableMailer` and `set` / `Set` another mailer on it.

## HTTP Endpoints

Both `passgate::axum::router` (Rust) and `(*passgate.Service).Handler()` / `Routes()` (Go) expose the exact same contract at these default paths (mount the handlers elsewhere as above):

| Method & Path | Auth | Purpose |
| --- | --- | --- |
| `POST /api/register/password` | Same-origin | Optional password sign-up (`email` and/or `username` + `password`); sends ownership OTP when email verification is enabled |
| `POST /api/verify-email` | Same-origin | Verify email ownership OTP and complete sign-in |
| `POST /api/login/email` | Same-origin | Request 6-digit OTP email (accepts `email`, `username`, or `identifier`) and set signed flow cookie |
| `DELETE /api/login/email` | Same-origin | Cancel pending email OTP flow |
| `POST /api/login/code` | Same-origin | Verify email OTP; starts session or returns `{"mfa_required": true, "methods": [...]}` |
| `POST /api/login/password` | Same-origin | Verify email/username + Argon2id password; starts session or prompts for 2FA |
| `POST /api/login/totp` | Same-origin | Standalone 6-digit TOTP login (no email/username); starts session or prompts for 2FA |
| `POST /api/login/passkey/options` | Same-origin | Start discoverable passkey login (`UV=required`) |
| `POST /api/login/passkey` | Same-origin | Verify passkey login; starts session or prompts for 2FA |
| `POST /api/login/2fa/totp` | Same-origin + 2FA cookie | Complete 2FA with 6-digit TOTP or single-use recovery code |
| `POST /api/login/2fa/email` | Same-origin + 2FA cookie | Send 6-digit OTP to pending user's email for 2FA |
| `POST /api/login/2fa/email/verify` | Same-origin + 2FA cookie | Complete email-OTP 2FA |
| `POST /api/login/2fa/passkey/options` | Same-origin + 2FA cookie | Start passkey 2FA ceremony |
| `POST /api/login/2fa/passkey` | Same-origin + 2FA cookie | Complete passkey 2FA |
| `POST /api/logout` | User + CSRF | Revoke session and delete stored DBSC public key |
| `GET /api/account` | User | Return signed-in user, `csrf`, `device_bound`, `passkeys`, `step_up_methods`, and `credentials` (`password`, `totp`, `passkeys`) |
| `POST /api/account/password` | User + CSRF + Step-Up | Set or change password, end the user's other sessions and rotate this one |
| `POST /api/account/email` | User + CSRF + Step-Up | Start an email change: `{"email"}`; a code goes to the new address (`409` if another account has it) |
| `POST /api/account/email/verify` | User + CSRF | Finish it with `{"code"}`: the account takes the address, verified, and the session rotates; returns `{"user", "csrf"}` |
| `POST /api/account/totp/setup` | User + CSRF + Step-Up | Generate new encrypted TOTP secret and `otpauth://` URI (`409` with a confirmed TOTP: delete it first) |
| `POST /api/account/totp/confirm` | User + CSRF | Verify first TOTP code, activate TOTP, rotate session, return 8 recovery codes |
| `DELETE /api/account/totp` | User + CSRF + Step-Up | Disable TOTP and remove recovery codes |
| `POST /api/account/passkeys/options` | User + CSRF | Start resident passkey registration |
| `POST /api/account/passkeys` | User + CSRF + Step-Up* | Save passkey and rotate session ID/cookie/CSRF (*exempt when no step-up factor enrolled) |
| `DELETE /api/account/passkeys/{id}` | User + CSRF + Step-Up | Delete passkey |
| `GET /api/account/sessions` | User | The user's live sessions, newest first: `id`, `created_at`, `last_used_at`, `expires_at`, `client_ip`, `user_agent`, `device_bound`, `bearer`, `current` |
| `DELETE /api/account/sessions/{id}` | User + CSRF | Revoke one of the user's sessions (the current one clears its cookie) |
| `POST /api/account/sessions/revoke-others` | User + CSRF | Revoke every session of the user but this one; returns `{"revoked": n}` |
| `GET /api/account/api-keys` | User | The user's API keys, oldest first (never the keys): `id`, `name`, `hint`, `scopes`, `created_at`, `last_used_at`, `expires_at` |
| `POST /api/account/api-keys` | User + CSRF + step-up | `{ "name", "scopes"?, "expires_in_days"? }` → `201 { "key", "api_key" }`, the key shown this once (with `api_keys` on) |
| `DELETE /api/account/api-keys/{id}` | User + CSRF | Revoke one of the user's API keys |
| `POST /api/auth/step-up/options` | User + CSRF | Start user-verified passkey step-up ceremony |
| `POST /api/auth/step-up` | User + CSRF | Verify passkey, rotate session, return single-use `step_up_token` + new `csrf` |
| `POST /api/auth/step-up/totp` | User + CSRF | Verify TOTP code for step-up, rotate session, return single-use `step_up_token` + new `csrf` |
| `POST /api/auth/step-up/email` | User + CSRF | Send a step-up code to the account's verified address; returns `{"email"}` |
| `POST /api/auth/step-up/email/verify` | User + CSRF | Verify it with `{"code"}`, rotate session, return single-use `step_up_token` + new `csrf` |
| `POST /auth/dbsc/register` | Session cookie | Bind ES256/RS256 public JWK to session, return DBSC instructions |
| `POST /auth/dbsc/refresh` | `Sec-Secure-Session-Id` | Issue challenge (`403`), retry stale cached challenge (`403`), rotate short cookie (`200`), or terminate (`401`) |

### Bearer sessions (native clients)

With `AuthConfig::bearer_sessions = true` in Rust, or `Config.BearerSessions = true` in Go (off by default), a native client
(a mobile or desktop app with no browser cookie jar) runs the same endpoints without cookies:

- It sends `X-Session-Transport: bearer` on login requests. No `Origin` is needed, and the
  request's cookies are ignored.
- Where a browser would get a flow cookie (email OTP, 2FA, passkey ceremony), it gets an
  `X-PassGate-Flow: name=value` header and echoes it back on the flow's next request.
- A login that completes returns `{"user", "token", "expires_at"}` in place of a session
  cookie and `csrf`. That is a bearer session: it has no DBSC, and its token lasts the idle
  window (`24h`), sliding with use up to the absolute ceiling (`7d`).
- On protected routes it sends `Authorization: Bearer <token>`. No CSRF token is needed: nothing
  is ambient, since browsers never send this header on their own. `POST /api/logout` revokes it.

A bearer token is refused as a cookie, and a cookie session's token is refused as a bearer
token. In Rust, `PassGate::start_bearer_session`, `authenticate_bearer` and
`exchange_for_bearer` expose the same flow outside axum; in Go, `Service.StartBearerSession`,
`AuthenticateBearer` and `ExchangeForBearer`. Over HTTP, the transport is a middleware applied
for you: `passgate::axum::bearer_transport` in `router`, and `Service.BearerTransport` around
every handler of `Service.Handlers()` in Go (so any router gets it). In both, `expires_at` is in
Unix seconds.

## Security model and limitations

**What `passgate` protects against:**
- **Stolen cookies replayed from another device:** with DBSC, a copied session cookie stops working after `session_cookie_ttl` (5–10 min) and cannot be refreshed without the non-exportable device private key; any forged proof immediately revokes the session (`401`) and deletes its public key.
- **Persistence during the short cookie window:** sensitive endpoints protected with `require_step_up` / `RequireStepUp` demand a recent (`2m`), single-use passkey or TOTP confirmation even if the short cookie is valid.
- **Session fixation & CSRF:** only SHA-256 hashes of tokens are stored; cookies use `__Host-`, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, and `Max-Age`; state changes check both `Origin` and constant-time `X-CSRF-Token`; session IDs rotate on re-login, passkey/TOTP enrollment, password change, and step-up.
- **Signing up with someone else's address:** a password set on an account whose email nobody had proved is dropped, and its sessions ended, when the address's owner first signs in with a code. An application that creates accounts with passwords itself should mark their email verified.
- **Guessing codes from many addresses:** TOTP as a second factor is limited by user, whatever IP the attempts come from.

**What `passgate` does not protect against:**
- **Browser support for DBSC:** currently implemented in Chromium-based browsers (Chrome/Edge with TPM or Secure Enclave). Firefox and Safari fall back to short cookies that slide during active use within the idle (`24h`) and absolute (`7d`) ceilings, without hardware key binding.
- **Standalone TOTP-only login scale:** TOTP without email/username is designed for single-user or small-team apps; as user count grows, occasional 6-digit collisions within the same 30 s window are rejected safely (requiring the user to wait for the next 30 s code).
- **Active malware on the same device/browser:** DBSC stops cookie export to another machine, not malware running live inside the user's browser.

## CI & Releases

Two GitHub Actions workflows live in `.github/workflows/`:

- **[`build.yml`](.github/workflows/build.yml):** runs automatically on every push and PR to `main` (and is called by `release.yml`). Runs Rust `fmt`, `clippy`, feature-matrix tests, `cargo build --release`, and `cargo package`, plus Go `mod verify`, `gofmt`, `go vet`, `go test -race ./...`, 6-platform cross-compilation, and Go release archives.
- **[`release.yml`](.github/workflows/release.yml):** triggered manually via **Actions → Release → Run workflow**, asking for the version bump (`patch`, `minor`, or `major`) and an optional `dry-run` toggle. Bumps `VERSION` and `Cargo.toml`, commits and tags `vX.Y.Z`, calls `build.yml`, attaches all build artifacts + `SHA256SUMS` + build provenance attestations to the GitHub Release, publishes the Rust crate to [crates.io](https://crates.io) (when `CARGO_REGISTRY_TOKEN` is configured), and warms [proxy.golang.org](https://proxy.golang.org) for the Go module tag.

## Development

```bash
# Rust
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo clippy --all-targets --no-default-features -- -D warnings
cargo test --all-features
cargo test --no-default-features
cargo package

# Go
test -z "$(gofmt -l go)"
go vet ./...
go test -race ./...
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
