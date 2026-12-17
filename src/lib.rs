//! # authgate
//!
//! Reusable Rust authentication library implementing:
//! - **Email + 6-digit OTP** (browser-bound signed flow, single-use, 5-attempt burn, per-email & per-IP rate limiting, anti-enumeration).
//! - **WebAuthn Passkeys** (resident keys, discoverable login, `UserVerificationPolicy::Required`, exact origin validation, signature counter checks).
//! - **Device Bound Session Credentials (DBSC)** (`Secure-Session-Registration`, `Secure-Session-Challenge`, `Secure-Session-Response`, `ES256` & `RS256` JWK verification, single-use expiring challenges, immediate session + public key revocation on verification failure, graceful short-cookie fallback for non-DBSC browsers).
//! - **Short-lived session cookies** (5–10 min, `__Host-` prefix over HTTPS, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, `Max-Age`) with **inactivity** (`1h`) and **absolute** (`12h`) ceilings, plus **session ID rotation** on re-login and privilege elevation.
//! - **Passkey step-up** (recent, single-use, user-verified assertion) for sensitive operations.
//!
//! ## Feature flags
//! - `axum` *(default)*: ready-to-mount [`axum::router`], [`axum::require_user`], and [`axum::require_step_up`] middleware.
//! - `sqlite` *(default)*: built-in [`store::sqlite::SqliteStore`] backed by bundled SQLite with automatic migrations.
//! - `smtp`: async [`SmtpMailer`] (Postfix, STARTTLS, implicit TLS, or plain localhost relay) powered by `lettre` + `rustls`.
//! - `mailgun`: async [`MailgunMailer`] (US & EU regions) powered by `reqwest` + `rustls`.

pub mod clock;
pub mod config;
pub mod crypto;
pub mod dbsc;
pub mod email;
pub mod error;
pub mod passkeys;
pub mod service;
pub mod stepup;
pub mod store;

#[cfg(feature = "axum")]
pub mod axum;

pub use clock::{Clock, MockClock, SystemClock};
pub use config::{AuthConfig, CookieNames};
pub use dbsc::DbscInstructions;
pub use email::{
    EmailCode, EmailTemplate, LogMailer, Mailer, MailerConfig, MemoryMailer, RenderedEmail,
    SendmailMailer,
};
pub use error::{AuthError, Result};
pub use service::{AuthGate, DbscRefreshOutcome, EmailPolicy, StartedSession, StepUpResult};
pub use stepup::STEP_UP_HEADER;
pub use store::{AuthStore, MemoryStore, PasskeyRecord, Session, User};

#[cfg(feature = "mailgun")]
pub use email::mailgun::{MailgunConfig, MailgunMailer, MailgunRegion};
#[cfg(feature = "smtp")]
pub use email::smtp::{SmtpConfig, SmtpMailer, SmtpTls};
#[cfg(feature = "sqlite")]
pub use store::sqlite::SqliteStore;
