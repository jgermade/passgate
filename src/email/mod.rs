#[cfg(feature = "mailgun")]
pub mod mailgun;
#[cfg(feature = "smtp")]
pub mod smtp;

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::crypto::random_token;
use crate::error::{AuthError, Result};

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
}

impl CodePurpose {
    /// `"sign_in"`, `"second_factor"`, `"verify_email"` or `"change_email"`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SignIn => "sign_in",
            Self::SecondFactor => "second_factor",
            Self::VerifyEmail => "verify_email",
            Self::ChangeEmail => "change_email",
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

/// Rendered OTP email content (subject, plain text, and HTML bodies).
#[derive(Debug, Clone)]
pub struct RenderedEmail {
    pub subject: String,
    pub text: String,
    pub html: String,
}

/// Customizable renderer for OTP sign-in emails.
#[derive(Debug, Clone)]
pub struct EmailTemplate {
    /// Application display name (e.g. `"My App"`).
    pub app_name: String,
    /// Optional site URL included as context in the email body.
    pub site_url: Option<String>,
}

impl EmailTemplate {
    /// Create a template with `app_name` and optional `site_url`.
    pub fn new(app_name: impl Into<String>, site_url: Option<String>) -> Self {
        Self {
            app_name: app_name.into(),
            site_url,
        }
    }

    /// Render an [`EmailCode`] into subject, plain text, and HTML bodies.
    pub fn render(&self, msg: &EmailCode) -> RenderedEmail {
        let mins = (msg.ttl.as_secs() / 60).max(1);
        let (kind, action) = match msg.purpose {
            CodePurpose::SignIn | CodePurpose::SecondFactor => ("sign-in", "sign in"),
            CodePurpose::VerifyEmail => ("verification", "verify your email address"),
            CodePurpose::ChangeEmail => ("verification", "confirm your new email address"),
        };
        let subject = format!("{} is your {} {kind} code", msg.code, self.app_name);
        let site_line = self
            .site_url
            .as_deref()
            .map(|u| format!(" at {u}"))
            .unwrap_or_default();
        let text = format!(
            "Your {} {kind} code is: {}\n\nEnter this code to {action}{}.\nThis code expires in {} minutes.\n\nIf you did not request this code, you can safely ignore this email.\n",
            self.app_name, msg.code, site_line, mins
        );

        let app_html = html_escape(&self.app_name);
        let code_html = html_escape(&msg.code);
        let site_html = self
            .site_url
            .as_deref()
            .map(|u| format!(" at <strong>{}</strong>", html_escape(u)))
            .unwrap_or_default();
        let html = format!(
            "<!doctype html><html><body style=\"font-family:system-ui,-apple-system,sans-serif;line-height:1.5;color:#111\">\
             <h2 style=\"margin:0 0 12px\">Your {app_html} {kind} code</h2>\
             <p>Enter this code to {action}{site_html}:</p>\
             <p style=\"font-size:28px;font-weight:700;letter-spacing:4px;margin:16px 0\">{code_html}</p>\
             <p style=\"color:#555;font-size:14px\">This code expires in {mins} minutes. If you did not ask for it, you can safely ignore this email.</p>\
             </body></html>"
        );
        RenderedEmail {
            subject,
            text,
            html,
        }
    }
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

pub(crate) fn ensure_no_header_injection(field: &str, value: &str) -> Result<()> {
    if value.contains('\r') || value.contains('\n') || value.contains('\0') {
        return Err(AuthError::InvalidInput(format!(
            "invalid characters in email {field}"
        )));
    }
    Ok(())
}

/// Outbound email delivery trait for OTP sign-in codes.
///
/// Built-in implementations include [`LogMailer`], [`MemoryMailer`], [`SendmailMailer`],
/// [`smtp::SmtpMailer`] (feature `smtp`), and [`mailgun::MailgunMailer`] (feature `mailgun`).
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

/// Unified, serde-friendly configuration for constructing a [`Mailer`] from YAML/TOML/JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MailerConfig {
    /// Local development only: writes OTP codes to stderr instead of sending emails.
    Log,
    /// Local Postfix / Sendmail binary (defaults to `/usr/sbin/sendmail`).
    Sendmail {
        from: String,
        #[serde(default)]
        path: Option<PathBuf>,
    },
    /// SMTP relay (Postfix, STARTTLS, implicit TLS, or plain localhost relay).
    #[cfg(feature = "smtp")]
    Smtp(smtp::SmtpConfig),
    /// Mailgun HTTP API (US or EU region).
    #[cfg(feature = "mailgun")]
    Mailgun(mailgun::MailgunConfig),
}

impl MailerConfig {
    /// Validate and build a boxed [`Mailer`] from this configuration.
    pub fn build(&self, template: EmailTemplate) -> Result<Box<dyn Mailer>> {
        match self {
            Self::Log => Ok(Box::new(LogMailer::new(template))),
            Self::Sendmail { from, path } => Ok(Box::new(SendmailMailer::new(
                from.clone(),
                path.clone()
                    .unwrap_or_else(|| PathBuf::from("/usr/sbin/sendmail")),
                template,
            )?)),
            #[cfg(feature = "smtp")]
            Self::Smtp(cfg) => Ok(Box::new(smtp::SmtpMailer::new(cfg.clone(), template)?)),
            #[cfg(feature = "mailgun")]
            Self::Mailgun(cfg) => Ok(Box::new(mailgun::MailgunMailer::new(
                cfg.clone(),
                template,
            )?)),
        }
    }
}

/// Development [`Mailer`] that prints OTP codes to stderr (never use in production).
#[derive(Debug, Clone)]
pub struct LogMailer {
    template: EmailTemplate,
}

impl LogMailer {
    pub fn new(template: EmailTemplate) -> Self {
        Self { template }
    }
}

#[async_trait]
impl Mailer for LogMailer {
    async fn send_code(&self, msg: EmailCode) -> Result<()> {
        let rendered = self.template.render(&msg);
        eprintln!(
            "[passgate:log-mailer] to={} subject={:?} code={}",
            msg.to, rendered.subject, msg.code
        );
        Ok(())
    }
}

/// Local Sendmail / Postfix submission mailer invoking `/usr/sbin/sendmail -t -i`
/// (or a custom binary path) without requiring an open SMTP port or password.
#[derive(Debug, Clone)]
pub struct SendmailMailer {
    from: String,
    path: PathBuf,
    template: EmailTemplate,
}

impl SendmailMailer {
    /// Create a [`SendmailMailer`] with sender header `from` and binary `path`.
    pub fn new(from: String, path: PathBuf, template: EmailTemplate) -> Result<Self> {
        let from = from.trim().to_string();
        if from.is_empty() {
            return Err(AuthError::InvalidConfig(
                "sendmail from address is required".into(),
            ));
        }
        ensure_no_header_injection("from", &from)?;
        Ok(Self {
            from,
            path,
            template,
        })
    }

    /// Format an RFC 5322 `multipart/alternative` message for sendmail stdin.
    pub fn format_message(&self, msg: &EmailCode) -> Result<String> {
        ensure_no_header_injection("to", &msg.to)?;
        let rendered = self.template.render(msg);
        ensure_no_header_injection("subject", &rendered.subject)?;
        let boundary = format!("passgate-{}", random_token(12));
        Ok(format!(
            "From: {}\r\n\
             To: {}\r\n\
             Subject: {}\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\
             \r\n\
             --{boundary}\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             \r\n\
             {}\r\n\
             --{boundary}\r\n\
             Content-Type: text/html; charset=utf-8\r\n\
             \r\n\
             {}\r\n\
             --{boundary}--\r\n",
            self.from, msg.to, rendered.subject, rendered.text, rendered.html
        ))
    }
}

#[async_trait]
impl Mailer for SendmailMailer {
    async fn send_code(&self, msg: EmailCode) -> Result<()> {
        let raw = self.format_message(&msg)?;
        let mut child = Command::new(&self.path)
            .args(["-t", "-i"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| AuthError::Mailer(format!("spawn {}: {e}", self.path.display())))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(raw.as_bytes())
                .map_err(|e| AuthError::Mailer(format!("write sendmail stdin: {e}")))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| AuthError::Mailer(format!("wait sendmail: {e}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AuthError::Mailer(format!(
                "sendmail exited with {}: {}",
                output.status,
                stderr.trim()
            )));
        }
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

struct PendingCode {
    hash: [u8; 32],
    expires_unix: i64,
    attempts: usize,
}

/// In-memory OTP store with single-use verification, attempt burning, and sliding-window rate limits.
pub struct CodeStore {
    pending: Mutex<HashMap<String, PendingCode>>,
    max_attempts: AtomicUsize,
    by_email: RateLimiter,
    by_ip: RateLimiter,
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
        Self {
            pending: Mutex::new(HashMap::new()),
            max_attempts: AtomicUsize::new(limits.code_attempts),
            by_email: RateLimiter::new(
                limits.codes_per_email.max,
                limits.codes_per_email.window.as_secs() as i64,
            ),
            by_ip: RateLimiter::new(
                limits.codes_per_ip.max,
                limits.codes_per_ip.window.as_secs() as i64,
            ),
        }
    }

    /// Change the limits; requests and guesses already counted keep counting.
    pub fn set_limits(&self, limits: &crate::config::RateLimits) {
        self.max_attempts
            .store(limits.code_attempts, Ordering::Relaxed);
        self.by_email.set(
            limits.codes_per_email.max,
            limits.codes_per_email.window.as_secs() as i64,
        );
        self.by_ip.set(
            limits.codes_per_ip.max,
            limits.codes_per_ip.window.as_secs() as i64,
        );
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

    /// Verify a 6-digit code in constant time. Single-use; burned after the configured wrong guesses (5 by default).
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
        if entry.attempts >= self.max_attempts.load(Ordering::Relaxed) {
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
    max: AtomicUsize,
    window_secs: AtomicI64,
    hits: Mutex<HashMap<String, Vec<i64>>>,
}

impl RateLimiter {
    fn new(max: usize, window_secs: i64) -> Self {
        Self {
            max: AtomicUsize::new(max),
            window_secs: AtomicI64::new(window_secs),
            hits: Mutex::new(HashMap::new()),
        }
    }

    fn set(&self, max: usize, window_secs: i64) {
        self.max.store(max, Ordering::Relaxed);
        self.window_secs.store(window_secs, Ordering::Relaxed);
    }

    fn allow(&self, key: &str, now_unix: i64) -> bool {
        let window_secs = self.window_secs.load(Ordering::Relaxed);
        let mut hits = self.hits.lock().expect("rate limiter lock poisoned");
        if hits.len() > 10_000 {
            hits.retain(|_, v| v.last().is_some_and(|t| now_unix - *t <= window_secs));
        }
        let list = hits.entry(key.to_string()).or_default();
        list.retain(|t| now_unix - *t <= window_secs);
        if list.len() >= self.max.load(Ordering::Relaxed) {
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
