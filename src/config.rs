use std::time::Duration;
use url::Url;

use crate::error::{AuthError, Result};

/// Minimum allowed short-lived session cookie lifetime (5 minutes).
pub const MIN_SESSION_COOKIE_TTL: Duration = Duration::from_secs(5 * 60);
/// Maximum allowed short-lived session cookie lifetime (10 minutes).
pub const MAX_SESSION_COOKIE_TTL: Duration = Duration::from_secs(10 * 60);

/// Configuration for [`crate::AuthGate`].
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Bare public origin where auth endpoints are hosted, e.g. `https://app.example.com`.
    pub public_url: Url,
    /// Display name presented to WebAuthn authenticators (e.g. `"My App"`).
    pub rp_name: String,
    /// Optional explicit WebAuthn RP ID; defaults to `public_url.host_str()`.
    pub rp_id: Option<String>,
    /// Secret key (at least 32 bytes) used to sign short-lived flow cookies (HMAC-SHA256).
    pub secret: Vec<u8>,
    /// Base cookie name (default `"authgate"`). Over HTTPS, `__Host-` is prepended automatically.
    pub cookie_base_name: String,
    /// Short-lived session cookie TTL (`5m` to `10m`; default `10m`).
    pub session_cookie_ttl: Duration,
    /// Inactivity timeout (`>= session_cookie_ttl`; default `1h`).
    pub session_idle_ttl: Duration,
    /// Absolute maximum session lifetime from sign-in (`>= session_idle_ttl`; default `12h`).
    pub session_max_ttl: Duration,
    /// Email OTP code TTL (`1m` to `1h`; default `10m`).
    pub email_code_ttl: Duration,
    /// Single-use DBSC challenge TTL (default `2m`).
    pub dbsc_challenge_ttl: Duration,
    /// Single-use passkey step-up token TTL (default `2m`).
    pub step_up_ttl: Duration,
    /// WebAuthn ceremony TTL (default `5m`).
    pub passkey_ceremony_ttl: Duration,
    /// Enable WebAuthn passkeys (default `true`).
    pub passkeys_enabled: bool,
    /// Whether DBSC scope sets `include_site: true` (default `false` — host-only origin scope).
    pub dbsc_include_site: bool,
    /// Optional host patterns allowed to initiate cross-origin DBSC refreshes
    /// (e.g. `["*.example.com"]` or `["*"]`), per W3C DBSC §8.4.
    pub dbsc_allowed_refresh_initiators: Vec<String>,
    /// Path where DBSC registration is mounted (default `"/auth/dbsc/register"`).
    pub dbsc_register_path: String,
    /// Path where DBSC refresh is mounted (default `"/auth/dbsc/refresh"`).
    pub dbsc_refresh_path: String,
}

/// Resolved cookie names for all `authgate` cookies.
#[derive(Debug, Clone)]
pub struct CookieNames {
    pub session: String,
    pub email_login: String,
    pub passkey: String,
    pub step_up: String,
}

impl AuthConfig {
    /// Build a configuration with secure defaults for `public_url` and a `>= 32`-byte `secret`.
    pub fn new(public_url: &str, rp_name: impl Into<String>, secret: Vec<u8>) -> Result<Self> {
        let parsed = Url::parse(public_url)
            .map_err(|e| AuthError::InvalidConfig(format!("invalid public_url: {e}")))?;
        let cfg = Self {
            public_url: parsed,
            rp_name: rp_name.into(),
            rp_id: None,
            secret,
            cookie_base_name: "authgate".to_string(),
            session_cookie_ttl: Duration::from_secs(10 * 60),
            session_idle_ttl: Duration::from_secs(60 * 60),
            session_max_ttl: Duration::from_secs(12 * 60 * 60),
            email_code_ttl: Duration::from_secs(10 * 60),
            dbsc_challenge_ttl: Duration::from_secs(2 * 60),
            step_up_ttl: Duration::from_secs(2 * 60),
            passkey_ceremony_ttl: Duration::from_secs(5 * 60),
            passkeys_enabled: true,
            dbsc_include_site: false,
            dbsc_allowed_refresh_initiators: Vec::new(),
            dbsc_register_path: "/auth/dbsc/register".to_string(),
            dbsc_refresh_path: "/auth/dbsc/refresh".to_string(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate all configuration invariants.
    pub fn validate(&self) -> Result<()> {
        let scheme = self.public_url.scheme();
        if scheme != "http" && scheme != "https" {
            return Err(AuthError::InvalidConfig(
                "public_url must use http:// or https://".into(),
            ));
        }
        if self.public_url.host_str().is_none()
            || (self.public_url.path() != "" && self.public_url.path() != "/")
            || self.public_url.query().is_some()
            || self.public_url.fragment().is_some()
        {
            return Err(AuthError::InvalidConfig(
                "public_url must be a bare origin like https://app.example.com".into(),
            ));
        }
        if self.secret.len() < 32 {
            return Err(AuthError::InvalidConfig(
                "secret must be at least 32 bytes".into(),
            ));
        }
        if self.cookie_base_name.trim().is_empty() {
            return Err(AuthError::InvalidConfig(
                "cookie_base_name cannot be empty".into(),
            ));
        }
        if self.session_cookie_ttl < MIN_SESSION_COOKIE_TTL
            || self.session_cookie_ttl > MAX_SESSION_COOKIE_TTL
        {
            return Err(AuthError::InvalidConfig(
                "session_cookie_ttl must be between 5m and 10m".into(),
            ));
        }
        if self.session_idle_ttl < self.session_cookie_ttl {
            return Err(AuthError::InvalidConfig(
                "session_idle_ttl must be at least session_cookie_ttl".into(),
            ));
        }
        if self.session_max_ttl < self.session_idle_ttl {
            return Err(AuthError::InvalidConfig(
                "session_max_ttl must be at least session_idle_ttl".into(),
            ));
        }
        if self.email_code_ttl < Duration::from_secs(60)
            || self.email_code_ttl > Duration::from_secs(3600)
        {
            return Err(AuthError::InvalidConfig(
                "email_code_ttl must be between 1m and 1h".into(),
            ));
        }
        if self.dbsc_challenge_ttl.is_zero() || self.step_up_ttl.is_zero() {
            return Err(AuthError::InvalidConfig(
                "dbsc_challenge_ttl and step_up_ttl must be positive".into(),
            ));
        }
        Ok(())
    }

    /// True when `public_url` uses `https://` (enables `Secure` and `__Host-` cookie prefix).
    pub fn secure(&self) -> bool {
        self.public_url.scheme() == "https"
    }

    /// Canonical bare origin string without trailing slash (e.g. `https://app.example.com`).
    pub fn origin(&self) -> String {
        let mut s = format!(
            "{}://{}",
            self.public_url.scheme(),
            self.public_url.host_str().unwrap_or_default()
        );
        if let Some(port) = self.public_url.port() {
            s.push(':');
            s.push_str(&port.to_string());
        }
        s
    }

    /// Effective WebAuthn RP ID (hostname of `public_url` unless overridden).
    pub fn rp_id(&self) -> String {
        self.rp_id.clone().unwrap_or_else(|| {
            self.public_url
                .host_str()
                .unwrap_or_default()
                .to_lowercase()
        })
    }

    /// Derived cookie names, automatically prefixed with `__Host-` over HTTPS.
    pub fn cookie_names(&self) -> CookieNames {
        let prefix = if self.secure() { "__Host-" } else { "" };
        let base = &self.cookie_base_name;
        CookieNames {
            session: format!("{prefix}{base}"),
            email_login: format!("{prefix}{base}-email"),
            passkey: format!("{prefix}{base}-passkey"),
            step_up: format!("{prefix}{base}-stepup"),
        }
    }
}
