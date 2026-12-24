//! # passgate
//!
//! Reusable Rust authentication library implementing composable primary and second factors:
//! - **Email / Username + 6-digit OTP** (browser-bound signed flow, single-use, 5-attempt burn, per-email & per-IP rate limiting, anti-enumeration).
//! - **Email / Username + Password** (Argon2id PHC hashing, optional self-signup with email ownership verification via sent OTP, timing-safe anti-enumeration, rate limiting).
//! - **TOTP (RFC 6238)** (AES-256-GCM encrypted secrets at rest, anti-replay per 30 s step, single-use recovery codes, usable as standalone passwordless login without email/username, as 2FA, or for step-up).
//! - **WebAuthn Passkeys** (resident keys, discoverable login, `UserVerificationPolicy::Required`, exact origin validation, signature counter checks, usable as primary, 2FA, or step-up).
//! - **Device Bound Session Credentials (DBSC)** (`Secure-Session-Registration`, `Secure-Session-Challenge`, `Secure-Session-Response`, `ES256` & `RS256` JWK verification, single-use expiring challenges, immediate session + public key revocation on verification failure, 30 s rotation grace window, graceful sliding short-cookie fallback for non-DBSC browsers).
//! - **Short-lived session cookies** (5–10 min, `__Host-` prefix over HTTPS, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, `Max-Age`) with **inactivity** (`24h`) and **absolute** (`7d`) ceilings, plus **session ID rotation** on re-login and privilege elevation.
//! - **Step-up verification** (recent, single-use passkey or TOTP confirmation) for sensitive operations.
//!
//! ## Feature flags
//! - `axum` *(default)*: ready-to-mount [`axum::router`], [`axum::require_user`], and [`axum::require_step_up`] middleware.
//! - `sqlite`: [`store::sqlite::SqliteStore`], passgate's credentials and sessions in bundled
//!   SQLite with automatic migrations. Storage is behind traits ([`UserStore`],
//!   [`CredentialStore`], [`SessionStore`]); this is one implementation, not a requirement.
//!
//! ## Email
//! passgate sends one-time codes through a [`Mailer`] the application provides: it neither
//! writes nor delivers emails itself. See `examples/demo.rs` for a small one.

mod client_ip;
pub mod clock;
pub mod config;
pub mod crypto;
pub mod dbsc;
pub mod email;
pub mod ephemeral;
pub mod error;
pub mod events;
pub mod passkeys;
pub mod password;
pub mod service;
pub mod stepup;
pub mod store;
pub mod totp;

#[cfg(feature = "axum")]
pub mod axum;

pub use client_ip::client_ip;
pub use clock::{Clock, MockClock, SystemClock};
pub use config::{AuthConfig, CookieNames, Factor, Limit, RateLimits};
pub use dbsc::DbscInstructions;
pub use email::{CodePurpose, EmailCode, LogMailer, Mailer, MemoryMailer, SwappableMailer};
pub use ephemeral::{EphemeralStore, MemoryEphemeral};
pub use error::{AuthError, Result};
pub use events::{AuthEvent, Credential, CredentialChange, EventHook, SessionEnd};
pub use service::{
    DbscRefreshOutcome, EmailPolicy, LoginOutcome, PassGate, PasswordSignupOutcome, SessionInfo,
    StartedSession, StepUpResult, TotpConfirmResult, TotpSetup, UserCredentials,
};
pub use stepup::STEP_UP_HEADER;
pub use store::{
    ApiKeyRecord, AuthStore, CredentialStore, MemoryStore, NewApiKey, PasskeyRecord, Session,
    SessionStore, Stores, TotpRecord, User, UserStore, normalize_email, normalize_username,
    validate_username,
};

#[cfg(feature = "sqlite")]
pub use store::sqlite::SqliteStore;
