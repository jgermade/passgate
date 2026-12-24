use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{AuthError, Result};
use crate::password::MAX_PASSWORD_LEN;

/// Minimum allowed short-lived session cookie lifetime (5 minutes).
pub const MIN_SESSION_COOKIE_TTL: Duration = Duration::from_secs(5 * 60);
/// Maximum allowed short-lived session cookie lifetime (10 minutes).
pub const MAX_SESSION_COOKIE_TTL: Duration = Duration::from_secs(10 * 60);
/// Minimum configurable password length floor.
pub const MIN_ALLOWED_PASSWORD_LEN: usize = 8;

/// Authentication factor that an integration may enable as primary login,
/// second factor (2FA), or step-up verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Factor {
    /// 6-digit OTP sent to the user's email address.
    EmailOtp,
    /// Email and/or username + Argon2id password.
    Password,
    /// RFC 6238 6-digit Time-based OTP (authenticator app).
    /// May be used standalone without email/username as a primary factor,
    /// as a second factor (2FA), or for step-up.
    Totp,
    /// WebAuthn resident passkey (`UserVerificationPolicy::Required`).
    Passkey,
}

impl Factor {
    /// Canonical wire name used in JSON responses and HTTP payloads.
    pub fn as_str(&self) -> &'static str {
        match self {
            Factor::EmailOtp => "email_otp",
            Factor::Password => "password",
            Factor::Totp => "totp",
            Factor::Passkey => "passkey",
        }
    }
}

/// Configuration for [`crate::PassGate`].
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Bare public origin where auth endpoints are hosted, e.g. `https://app.example.com`.
    pub public_url: Url,
    /// Display name presented to WebAuthn authenticators (e.g. `"My App"`).
    pub rp_name: String,
    /// Optional explicit WebAuthn RP ID; defaults to `public_url.host_str()`.
    pub rp_id: Option<String>,
    /// Secret key (at least 32 bytes) used to sign short-lived flow cookies (HMAC-SHA256)
    /// and derive the AES-256-GCM key for encrypting TOTP secrets at rest.
    pub secret: Vec<u8>,
    /// Base cookie name (default `"passgate"`). Over HTTPS, `__Host-` is prepended automatically.
    pub cookie_base_name: String,
    /// Short-lived session cookie TTL (`5m` to `10m`; default `10m`).
    pub session_cookie_ttl: Duration,
    /// Inactivity timeout (`>= session_cookie_ttl`; default `24h`).
    pub session_idle_ttl: Duration,
    /// Absolute maximum session lifetime from sign-in (`>= session_idle_ttl`; default `7d`).
    pub session_max_ttl: Duration,
    /// Email OTP code TTL (`1m` to `1h`; default `10m`).
    pub email_code_ttl: Duration,
    /// Single-use DBSC challenge TTL (default `2m`).
    pub dbsc_challenge_ttl: Duration,
    /// Single-use step-up token TTL (default `2m`).
    pub step_up_ttl: Duration,
    /// WebAuthn ceremony TTL (default `5m`).
    pub passkey_ceremony_ttl: Duration,
    /// Pending 2FA flow cookie TTL (default `5m`).
    pub mfa_flow_ttl: Duration,
    /// Enable WebAuthn passkeys engine (default `true`). Setting this to `false`
    /// disables [`Factor::Passkey`] everywhere even if listed in factor lists.
    pub passkeys_enabled: bool,
    /// Allowed primary login factors (default `[Factor::EmailOtp, Factor::Passkey]`).
    pub primary_factors: Vec<Factor>,
    /// Allowed second factors (2FA) after a primary factor succeeds (default `[]`).
    /// The factor already used in step 1 is automatically excluded.
    pub second_factors: Vec<Factor>,
    /// When `true` and `second_factors` is non-empty, 2FA is mandatory: a user with
    /// no eligible second factor enrolled cannot complete login.
    /// When `false` (default), 2FA is prompted whenever the user has at least one
    /// eligible second factor enrolled (e.g. optional `passkey?` / `TOTP?`).
    pub require_second_factor: bool,
    /// Factors accepted for sensitive-action step-up verification (default `[Factor::Passkey]`).
    /// Supported values: [`Factor::Passkey`] and [`Factor::Totp`].
    pub step_up_factors: Vec<Factor>,
    /// Allow identifying users by email address (default `true`).
    pub allow_email_identifier: bool,
    /// Allow identifying users by unique username (default `false`).
    pub allow_username_identifier: bool,
    /// Allow public self-registration via `POST /api/register/password` (default `false`).
    pub allow_password_signup: bool,
    /// Require verifying email ownership via sent OTP when signing up with an email + password
    /// (default `true`).
    pub require_email_verification: bool,
    /// Minimum password length in Unicode characters (`8..=128`; default `12`).
    pub min_password_len: usize,
    /// Optional issuer label embedded in `otpauth://` TOTP URIs (defaults to `rp_name`).
    pub totp_issuer: Option<String>,
    /// Send every cookie with `SameSite=Strict` instead of `SameSite=Lax` (default `false`).
    /// The browser then leaves them out of navigations that start on another site: someone who
    /// follows a link to the application looks signed out until its own page makes a request.
    pub same_site_strict: bool,
    /// The proxies whose `X-Forwarded-For` tells the client's address: IPs or CIDR ranges
    /// (default loopback, `["127.0.0.0/8", "::1/128"]`; empty trusts none). From any other peer
    /// the header is ignored, since a client can write it to escape the limits per IP. The
    /// `axum` handlers use it ([`crate::client_ip`]).
    pub trusted_proxies: Vec<String>,
    /// Whether DBSC scope sets `include_site: true` (default `false` — host-only origin scope).
    pub dbsc_include_site: bool,
    /// Optional host patterns allowed to initiate cross-origin DBSC refreshes
    /// (e.g. `["*.example.com"]` or `["*"]`), per W3C DBSC §8.4.
    pub dbsc_allowed_refresh_initiators: Vec<String>,
    /// Path where DBSC registration is mounted (default `"/auth/dbsc/register"`).
    pub dbsc_register_path: String,
    /// Path where DBSC refresh is mounted (default `"/auth/dbsc/refresh"`).
    pub dbsc_refresh_path: String,
    /// Accept bearer sessions for native clients (default `false`): `Authorization: Bearer`
    /// on protected routes, and logins answering `X-Session-Transport: bearer` with a token in
    /// place of cookies (see the `axum` module).
    pub bearer_sessions: bool,
    /// Create an account when an unknown email address confirms a sign-in code (default
    /// `true`). With `false` only accounts the application created (with
    /// [`crate::UserStore::create_user`], or password sign-up when allowed) sign in: an unknown
    /// address is answered as a known one (anti-enumeration) but gets no code.
    pub auto_create_users: bool,
    /// Let users make API keys for their scripts and other apps (default `false`): long-lived,
    /// named, revocable, optionally limited to scopes ([`crate::PassGate::create_api_key`]).
    pub api_keys: bool,
    /// What every API key starts with (default `"pgk_"`), so one is told at a glance and found
    /// by secret scanners: 1 to 16 of `a-z`, `0-9` and `_`.
    pub api_key_prefix: String,
    /// Attempt limits (defaults: 5 codes per address per 15 min, 20 per IP per hour, 5 guesses
    /// per code, 10 failed passwords and 5 failed TOTP codes per 15 min).
    pub rate_limits: RateLimits,
}

/// At most `max` events per sliding `window`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    pub max: usize,
    pub window: Duration,
}

impl Limit {
    /// `max` events per `window`.
    pub const fn new(max: usize, window: Duration) -> Self {
        Self { max, window }
    }
}

/// The attempt limits [`crate::PassGate`] enforces, per [`AuthConfig::rate_limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimits {
    /// Sign-in codes sent to one address.
    pub codes_per_email: Limit,
    /// Sign-in codes requested from one IP.
    pub codes_per_ip: Limit,
    /// Wrong guesses before a code is burned.
    pub code_attempts: usize,
    /// Failed passwords per identifier and per IP.
    pub password_failures: Limit,
    /// Failed TOTP codes per IP and per user.
    pub totp_failures: Limit,
}

impl Default for RateLimits {
    fn default() -> Self {
        const MIN: u64 = 60;
        Self {
            codes_per_email: Limit::new(5, Duration::from_secs(15 * MIN)),
            codes_per_ip: Limit::new(20, Duration::from_secs(60 * MIN)),
            code_attempts: 5,
            password_failures: Limit::new(10, Duration::from_secs(15 * MIN)),
            totp_failures: Limit::new(5, Duration::from_secs(15 * MIN)),
        }
    }
}

/// Resolved cookie names for all `passgate` cookies.
#[derive(Debug, Clone)]
pub struct CookieNames {
    pub session: String,
    pub email_login: String,
    pub passkey: String,
    pub step_up: String,
    pub mfa: String,
    pub email_verify: String,
    pub email_change: String,
    pub step_up_email: String,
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
            cookie_base_name: "passgate".to_string(),
            session_cookie_ttl: Duration::from_secs(10 * 60),
            session_idle_ttl: Duration::from_secs(24 * 60 * 60),
            session_max_ttl: Duration::from_secs(7 * 24 * 60 * 60),
            email_code_ttl: Duration::from_secs(10 * 60),
            dbsc_challenge_ttl: Duration::from_secs(2 * 60),
            step_up_ttl: Duration::from_secs(2 * 60),
            passkey_ceremony_ttl: Duration::from_secs(5 * 60),
            mfa_flow_ttl: Duration::from_secs(5 * 60),
            passkeys_enabled: true,
            primary_factors: vec![Factor::EmailOtp, Factor::Passkey],
            second_factors: Vec::new(),
            require_second_factor: false,
            step_up_factors: vec![Factor::Passkey],
            allow_email_identifier: true,
            allow_username_identifier: false,
            allow_password_signup: false,
            require_email_verification: true,
            min_password_len: 12,
            totp_issuer: None,
            same_site_strict: false,
            trusted_proxies: vec!["127.0.0.0/8".into(), "::1/128".into()],
            dbsc_include_site: false,
            dbsc_allowed_refresh_initiators: Vec::new(),
            dbsc_register_path: "/auth/dbsc/register".to_string(),
            dbsc_refresh_path: "/auth/dbsc/refresh".to_string(),
            bearer_sessions: false,
            auto_create_users: true,
            api_keys: false,
            api_key_prefix: "pgk_".to_string(),
            rate_limits: RateLimits::default(),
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
        if let Some(entry) = self
            .trusted_proxies
            .iter()
            .find(|entry| crate::client_ip::parse_network(entry).is_none())
        {
            return Err(AuthError::InvalidConfig(format!(
                "trusted_proxies: {entry:?} is not an IP or a CIDR range"
            )));
        }
        if self.api_key_prefix.is_empty()
            || self.api_key_prefix.len() > 16
            || !self
                .api_key_prefix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(AuthError::InvalidConfig(
                "api_key_prefix must be 1 to 16 of a-z, 0-9 and _".into(),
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
        if self.dbsc_challenge_ttl.is_zero()
            || self.step_up_ttl.is_zero()
            || self.mfa_flow_ttl.is_zero()
        {
            return Err(AuthError::InvalidConfig(
                "dbsc_challenge_ttl, step_up_ttl, and mfa_flow_ttl must be positive".into(),
            ));
        }
        if self.primary_factors.is_empty() {
            return Err(AuthError::InvalidConfig(
                "primary_factors must contain at least one factor".into(),
            ));
        }
        if !self.allow_email_identifier && !self.allow_username_identifier {
            return Err(AuthError::InvalidConfig(
                "at least one of allow_email_identifier or allow_username_identifier must be true"
                    .into(),
            ));
        }
        if self.min_password_len < MIN_ALLOWED_PASSWORD_LEN
            || self.min_password_len > MAX_PASSWORD_LEN
        {
            return Err(AuthError::InvalidConfig(format!(
                "min_password_len must be between {MIN_ALLOWED_PASSWORD_LEN} and {MAX_PASSWORD_LEN}"
            )));
        }
        let l = &self.rate_limits;
        for (name, limit) in [
            ("codes_per_email", l.codes_per_email),
            ("codes_per_ip", l.codes_per_ip),
            ("password_failures", l.password_failures),
            ("totp_failures", l.totp_failures),
        ] {
            if limit.max == 0 || limit.window.is_zero() {
                return Err(AuthError::InvalidConfig(format!(
                    "rate_limits.{name} needs a max and a window above zero"
                )));
            }
        }
        if l.code_attempts == 0 {
            return Err(AuthError::InvalidConfig(
                "rate_limits.code_attempts must be at least 1".into(),
            ));
        }
        for f in &self.step_up_factors {
            if !matches!(f, Factor::Passkey | Factor::Totp | Factor::EmailOtp) {
                return Err(AuthError::InvalidConfig(format!(
                    "unsupported step_up factor: {}",
                    f.as_str()
                )));
            }
        }
        Ok(())
    }

    /// True when `factor` is enabled as a primary login method.
    pub fn allows_primary(&self, factor: Factor) -> bool {
        if factor == Factor::Passkey && !self.passkeys_enabled {
            return false;
        }
        self.primary_factors.contains(&factor)
    }

    /// True when `factor` is enabled as a second factor (2FA).
    pub fn allows_second(&self, factor: Factor) -> bool {
        if factor == Factor::Passkey && !self.passkeys_enabled {
            return false;
        }
        self.second_factors.contains(&factor)
    }

    /// True when `factor` is enabled for sensitive-action step-up.
    pub fn allows_step_up(&self, factor: Factor) -> bool {
        if factor == Factor::Passkey && !self.passkeys_enabled {
            return false;
        }
        self.step_up_factors.contains(&factor)
    }

    /// True when `Factor::Totp` is enabled in any role (primary, 2FA, or step-up).
    pub fn totp_enabled(&self) -> bool {
        self.primary_factors.contains(&Factor::Totp)
            || self.second_factors.contains(&Factor::Totp)
            || self.step_up_factors.contains(&Factor::Totp)
    }

    /// True when `Factor::Password` is enabled in any role.
    pub fn password_enabled(&self) -> bool {
        self.primary_factors.contains(&Factor::Password)
            || self.second_factors.contains(&Factor::Password)
            || self.allow_password_signup
    }

    /// Effective TOTP issuer label (`totp_issuer` or `rp_name`).
    pub fn totp_issuer(&self) -> &str {
        self.totp_issuer
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.rp_name)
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
            mfa: format!("{prefix}{base}-2fa"),
            email_verify: format!("{prefix}{base}-verify"),
            email_change: format!("{prefix}{base}-newemail"),
            step_up_email: format!("{prefix}{base}-stepup-email"),
        }
    }
}
