use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::ephemeral::EphemeralStore;
use crate::error::Result;

/// What a code sent by email is for, so a [`Mailer`] can word each kind of email.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodePurpose {
    /// Signing in by email code.
    SignIn,
    /// A second factor after the first.
    SecondFactor,
    /// Proving a new account's address (password sign-up).
    VerifyEmail,
    /// Proving the address an account is changing to.
    ChangeEmail,
    /// Confirming a sensitive action (step-up) by the account's address.
    StepUp,
}

impl CodePurpose {
    /// `"sign_in"`, `"second_factor"`, `"verify_email"`, `"change_email"` or `"step_up"`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SignIn => "sign_in",
            Self::SecondFactor => "second_factor",
            Self::VerifyEmail => "verify_email",
            Self::ChangeEmail => "change_email",
            Self::StepUp => "step_up",
        }
    }
}

/// A code to send by email, passed to a [`Mailer`] implementation: to whom, what for, and in
/// which language the person asked for it (so each application words and translates its own
/// emails).
#[derive(Debug, Clone)]
pub struct EmailCode {
    pub to: String,
    pub code: String,
    pub ttl: Duration,
    /// What the code is for.
    pub purpose: CodePurpose,
    /// The language the request asked in (a BCP 47 tag such as `"es"` or `"pt-BR"`), when it
    /// said: the request body's `locale`, or else its `Accept-Language`.
    pub locale: Option<String>,
    /// The account the code is for, when there is one already (not for a new address signing
    /// in), to look up the person's own preferences.
    pub user_id: Option<i64>,
}

impl EmailCode {
    /// A code for `to`, with no locale or account.
    pub fn new(
        to: impl Into<String>,
        code: impl Into<String>,
        ttl: Duration,
        purpose: CodePurpose,
    ) -> Self {
        Self {
            to: to.into(),
            code: code.into(),
            ttl,
            purpose,
            locale: None,
            user_id: None,
        }
    }
}

/// Delivers the one-time codes passgate sends by email. passgate neither writes nor sends
/// emails itself: the application implements this, wording each email for its
/// [`CodePurpose`] and [`EmailCode::locale`] and sending it however it sends mail.
///
/// Included: [`LogMailer`] (development), [`MemoryMailer`] (tests) and [`SwappableMailer`]
/// (to change mailers while running). `examples/demo.rs` has a small mailer of its own.
#[async_trait]
pub trait Mailer: Send + Sync {
    async fn send_code(&self, msg: EmailCode) -> Result<()>;
}

#[async_trait]
impl Mailer for Box<dyn Mailer> {
    async fn send_code(&self, msg: EmailCode) -> Result<()> {
        (**self).send_code(msg).await
    }
}

#[async_trait]
impl Mailer for Arc<dyn Mailer> {
    async fn send_code(&self, msg: EmailCode) -> Result<()> {
        (**self).send_code(msg).await
    }
}

/// A [`Mailer`] that can be replaced while the service runs (an application whose mail
/// settings change from its own settings page): every code goes to the mailer set last.
pub struct SwappableMailer {
    current: std::sync::RwLock<Arc<dyn Mailer>>,
}

impl SwappableMailer {
    /// Start with `mailer`.
    pub fn new(mailer: Arc<dyn Mailer>) -> Self {
        Self {
            current: std::sync::RwLock::new(mailer),
        }
    }

    /// Send every code from now on with `mailer`.
    pub fn set(&self, mailer: Arc<dyn Mailer>) {
        *self.current.write().expect("mailer lock poisoned") = mailer;
    }

    /// The mailer codes go to now.
    pub fn get(&self) -> Arc<dyn Mailer> {
        self.current.read().expect("mailer lock poisoned").clone()
    }
}

#[async_trait]
impl Mailer for SwappableMailer {
    async fn send_code(&self, msg: EmailCode) -> Result<()> {
        self.get().send_code(msg).await
    }
}

/// Development [`Mailer`] that prints each code to stderr instead of sending it (never use
/// in production).
#[derive(Debug, Clone, Default)]
pub struct LogMailer;

impl LogMailer {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Mailer for LogMailer {
    async fn send_code(&self, msg: EmailCode) -> Result<()> {
        eprintln!(
            "[passgate:log-mailer] to={} purpose={} locale={} code={}",
            msg.to,
            msg.purpose.as_str(),
            msg.locale.as_deref().unwrap_or("-"),
            msg.code
        );
        Ok(())
    }
}

/// Signed cookie payload binding an OTP challenge to the browser that requested it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailFlow {
    #[serde(rename = "i")]
    pub id: String,
    #[serde(rename = "e")]
    pub email: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeCheck {
    Ok,
    Wrong,
    Expired,
}

/// One-time codes sent by email, kept in the [`EphemeralStore`] hashed with their flow: single-use,
/// burned after the configured wrong guesses, and limited per address and per IP.
pub struct CodeStore {
    max_attempts: AtomicUsize,
    by_email: Window,
    by_ip: Window,
}

impl Default for CodeStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CodeStore {
    /// A store with the default limits ([`crate::config::RateLimits::default`]).
    pub fn new() -> Self {
        Self::with_limits(&crate::config::RateLimits::default())
    }

    /// A store enforcing `limits` (codes per address and per IP, guesses per code).
    pub fn with_limits(limits: &crate::config::RateLimits) -> Self {
        let s = Self {
            max_attempts: AtomicUsize::new(0),
            by_email: Window::default(),
            by_ip: Window::default(),
        };
        s.set_limits(limits);
        s
    }

    /// Change the limits; requests and guesses already counted keep counting.
    pub fn set_limits(&self, limits: &crate::config::RateLimits) {
        self.max_attempts
            .store(limits.code_attempts, Ordering::Relaxed);
        self.by_email.set(&limits.codes_per_email);
        self.by_ip.set(&limits.codes_per_ip);
    }

    /// Count a code asked for `email` from `client_ip`: `false` past either limit.
    pub async fn allow_request(
        &self,
        eph: &dyn EphemeralStore,
        email: &str,
        client_ip: &str,
        now_unix: i64,
    ) -> Result<bool> {
        Ok(self
            .by_ip
            .hit(eph, &format!("codes:ip:{client_ip}"), now_unix)
            .await?
            && self
                .by_email
                .hit(eph, &format!("codes:email:{email}"), now_unix)
                .await?)
    }

    /// Keep `code` for `flow_id` until `ttl` from now.
    pub async fn add(
        &self,
        eph: &dyn EphemeralStore,
        flow_id: &str,
        code: &str,
        now_unix: i64,
        ttl: Duration,
    ) -> Result<()> {
        let expires_unix = now_unix + ttl.as_secs() as i64;
        let pending = PendingCode {
            hash: hash_code(flow_id, code),
            attempts: 0,
            expires_unix,
        };
        eph.put(&code_key(flow_id), pending.encode(), now_unix, expires_unix)
            .await
    }

    /// Verify a 6-digit code in constant time. Single-use; burned after the configured wrong
    /// guesses (5 by default).
    pub async fn check(
        &self,
        eph: &dyn EphemeralStore,
        flow_id: &str,
        code: &str,
        now_unix: i64,
    ) -> Result<CodeCheck> {
        let key = code_key(flow_id);
        let Some(mut entry) = eph
            .take(&key, now_unix)
            .await?
            .and_then(|raw| PendingCode::decode(&raw))
        else {
            return Ok(CodeCheck::Expired);
        };
        if bool::from(entry.hash.ct_eq(&hash_code(flow_id, code))) {
            return Ok(CodeCheck::Ok);
        }
        entry.attempts += 1;
        if entry.attempts as usize >= self.max_attempts.load(Ordering::Relaxed) {
            return Ok(CodeCheck::Expired);
        }
        eph.put(&key, entry.encode(), now_unix, entry.expires_unix)
            .await?;
        Ok(CodeCheck::Wrong)
    }
}

fn code_key(flow_id: &str) -> String {
    format!("code:{flow_id}")
}

/// A pending code as kept: its hash, the wrong guesses so far and when it expires.
struct PendingCode {
    hash: [u8; 32],
    attempts: u32,
    expires_unix: i64,
}

impl PendingCode {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(44);
        out.extend_from_slice(&self.hash);
        out.extend_from_slice(&self.attempts.to_be_bytes());
        out.extend_from_slice(&self.expires_unix.to_be_bytes());
        out
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() != 44 {
            return None;
        }
        Some(Self {
            hash: raw[..32].try_into().ok()?,
            attempts: u32::from_be_bytes(raw[32..36].try_into().ok()?),
            expires_unix: i64::from_be_bytes(raw[36..44].try_into().ok()?),
        })
    }
}

fn hash_code(flow_id: &str, code: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(flow_id.as_bytes());
    h.update(b":");
    h.update(code.as_bytes());
    h.finalize().into()
}

/// A limit's numbers, changeable while the service runs, counted in the [`EphemeralStore`].
#[derive(Default)]
struct Window {
    max: AtomicUsize,
    window_secs: AtomicI64,
}

impl Window {
    fn set(&self, limit: &crate::config::Limit) {
        self.max.store(limit.max, Ordering::Relaxed);
        self.window_secs
            .store(limit.window.as_secs() as i64, Ordering::Relaxed);
    }

    async fn hit(&self, eph: &dyn EphemeralStore, key: &str, now_unix: i64) -> Result<bool> {
        eph.hit(
            key,
            now_unix,
            self.window_secs.load(Ordering::Relaxed),
            self.max.load(Ordering::Relaxed),
        )
        .await
    }
}

/// Basic email validation matching RFC-style `local@domain.tld` without display names.
pub fn validate_email(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 254 || trimmed.contains(char::is_whitespace) {
        return None;
    }
    let (local, domain) = trimmed.split_once('@')?;
    if local.is_empty() || domain.is_empty() || domain.contains('@') || !domain.contains('.') {
        return None;
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return None;
    }
    Some(trimmed.to_lowercase())
}

/// In-memory [`Mailer`] capturing sent codes (handy for tests and local dev).
#[derive(Default)]
pub struct MemoryMailer {
    sent: Mutex<Vec<EmailCode>>,
}

impl MemoryMailer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the most recently sent email code, if any.
    pub fn last(&self) -> Option<EmailCode> {
        self.sent
            .lock()
            .expect("mailer lock poisoned")
            .last()
            .cloned()
    }

    /// Return all captured email codes.
    pub fn all(&self) -> Vec<EmailCode> {
        self.sent.lock().expect("mailer lock poisoned").clone()
    }
}

#[async_trait]
impl Mailer for MemoryMailer {
    async fn send_code(&self, msg: EmailCode) -> Result<()> {
        self.sent.lock().expect("mailer lock poisoned").push(msg);
        Ok(())
    }
}
