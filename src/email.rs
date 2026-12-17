use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::Result;

const MAX_CODE_ATTEMPTS: usize = 5;
const CODES_PER_EMAIL: usize = 5;
const CODE_EMAIL_WINDOW_SECS: i64 = 15 * 60;
const CODES_PER_IP: usize = 20;
const CODE_IP_WINDOW_SECS: i64 = 60 * 60;

/// Sign-in OTP email payload passed to a [`Mailer`] implementation.
#[derive(Debug, Clone)]
pub struct EmailCode {
    pub to: String,
    pub code: String,
    pub ttl: Duration,
}

/// Outbound email delivery trait for OTP sign-in codes.
///
/// Implement this trait with your SMTP client, Postmark, SES, Resend, etc.
#[async_trait]
pub trait Mailer: Send + Sync {
    async fn send_code(&self, msg: EmailCode) -> Result<()>;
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

struct PendingCode {
    hash: [u8; 32],
    expires_unix: i64,
    attempts: usize,
}

/// In-memory OTP store with single-use verification, attempt burning, and sliding-window rate limits.
pub struct CodeStore {
    pending: Mutex<HashMap<String, PendingCode>>,
    by_email: RateLimiter,
    by_ip: RateLimiter,
}

impl Default for CodeStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CodeStore {
    pub fn new() -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
            by_email: RateLimiter::new(CODES_PER_EMAIL, CODE_EMAIL_WINDOW_SECS),
            by_ip: RateLimiter::new(CODES_PER_IP, CODE_IP_WINDOW_SECS),
        }
    }

    pub fn allow_request(&self, email: &str, client_ip: &str, now_unix: i64) -> bool {
        self.by_ip.allow(client_ip, now_unix) && self.by_email.allow(email, now_unix)
    }

    pub fn add(&self, flow_id: &str, code: &str, now_unix: i64, ttl: Duration) {
        let mut pending = self.pending.lock().expect("code store lock poisoned");
        pending.retain(|_, p| now_unix < p.expires_unix);
        pending.insert(
            flow_id.to_string(),
            PendingCode {
                hash: hash_code(flow_id, code),
                expires_unix: now_unix + ttl.as_secs() as i64,
                attempts: 0,
            },
        );
    }

    /// Verify a 6-digit code in constant time. Single-use; burned after 5 wrong guesses.
    pub fn check(&self, flow_id: &str, code: &str, now_unix: i64) -> CodeCheck {
        let mut pending = self.pending.lock().expect("code store lock poisoned");
        let Some(entry) = pending.get_mut(flow_id) else {
            return CodeCheck::Expired;
        };
        if now_unix >= entry.expires_unix {
            pending.remove(flow_id);
            return CodeCheck::Expired;
        }
        let want = hash_code(flow_id, code);
        if bool::from(entry.hash.ct_eq(&want)) {
            pending.remove(flow_id);
            return CodeCheck::Ok;
        }
        entry.attempts += 1;
        if entry.attempts >= MAX_CODE_ATTEMPTS {
            pending.remove(flow_id);
            return CodeCheck::Expired;
        }
        CodeCheck::Wrong
    }
}

fn hash_code(flow_id: &str, code: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(flow_id.as_bytes());
    h.update(b":");
    h.update(code.as_bytes());
    h.finalize().into()
}

struct RateLimiter {
    max: usize,
    window_secs: i64,
    hits: Mutex<HashMap<String, Vec<i64>>>,
}

impl RateLimiter {
    fn new(max: usize, window_secs: i64) -> Self {
        Self {
            max,
            window_secs,
            hits: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, key: &str, now_unix: i64) -> bool {
        let mut hits = self.hits.lock().expect("rate limiter lock poisoned");
        if hits.len() > 10_000 {
            hits.retain(|_, v| v.last().is_some_and(|t| now_unix - *t <= self.window_secs));
        }
        let list = hits.entry(key.to_string()).or_default();
        list.retain(|t| now_unix - *t <= self.window_secs);
        if list.len() >= self.max {
            return false;
        }
        list.push(now_unix);
        true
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

    /// Pop and return the most recently sent email code, if any.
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
