#[cfg(feature = "sqlite")]
pub mod sqlite;

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::{hash_token, random_token};
use crate::error::{AuthError, Result};

/// Normalize an email address for lookup and storage.
pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// Normalize a username for lookup and storage.
pub fn normalize_username(username: &str) -> String {
    username.trim().to_lowercase()
}

/// Validate and normalize a username (`3..=32` chars, `[a-z0-9._-]`, no `@`,
/// cannot start or end with `.`).
pub fn validate_username(raw: &str) -> Option<String> {
    let s = normalize_username(raw);
    if s.len() < 3 || s.len() > 32 {
        return None;
    }
    if s.starts_with('.') || s.ends_with('.') || s.contains("..") {
        return None;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return None;
    }
    Some(s)
}

/// A person of the application's, as passgate sees them: an id, the addresses they sign in
/// with, whether their email is verified and whether they may sign in at all. The application
/// keeps its people where and how it likes ([`UserStore`]); passgate keeps only their
/// credentials and sessions, by `id`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct User {
    pub id: i64,
    /// Normalized email address (empty for username-only accounts).
    pub email: String,
    /// Optional unique normalized username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// A disabled user cannot sign in, and their sessions stop working.
    #[serde(default)]
    pub disabled: bool,
    /// Unix timestamp when email ownership was verified (`0` if unverified).
    #[serde(default)]
    pub email_verified_at: i64,
}

impl User {
    /// Human-readable account label for WebAuthn and `otpauth://` URIs.
    pub fn account_label(&self) -> &str {
        if !self.email.is_empty() {
            &self.email
        } else if let Some(ref u) = self.username {
            u
        } else {
            "user"
        }
    }

    /// True when `email` is non-empty and its ownership has been verified.
    pub fn email_verified(&self) -> bool {
        !self.email.is_empty() && self.email_verified_at > 0
    }
}

/// Persisted TOTP enrollment for a [`User`] (encrypted secret + anti-replay step + recovery hashes).
#[derive(Debug, Clone)]
pub struct TotpRecord {
    pub user_id: i64,
    /// AES-256-GCM encrypted raw TOTP secret bytes.
    pub secret_enc: Vec<u8>,
    /// Unix timestamp when enrollment was confirmed (`0` while pending setup).
    pub confirmed_at: i64,
    /// Last accepted 30-second TOTP step (`unix / 30`) to prevent replay.
    pub last_step: i64,
    /// SHA-256 hex digests of remaining single-use recovery codes.
    pub recovery_hashes: Vec<String>,
}

/// A persisted WebAuthn passkey record belonging to a [`User`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyRecord {
    pub id: i64,
    pub user_id: i64,
    pub credential_id: Vec<u8>,
    pub name: String,
    /// Opaque JSON serialization of the `webauthn_rs::prelude::Passkey`.
    pub credential_json: String,
    pub created_at: i64,
    pub last_used_at: i64,
}

/// One of a user's API keys, as passgate keeps it: never the key itself, only its SHA-256.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiKeyRecord {
    pub id: i64,
    pub user_id: i64,
    /// The name its user gave it ("backup script", "phone").
    pub name: String,
    /// The key's first characters (its prefix and a few more), to tell keys apart in a list.
    pub hint: String,
    /// What it may do, as the application names it (`"library:read"`); empty: whatever its user
    /// may. [`ApiKeyRecord::allows`] checks one.
    pub scopes: Vec<String>,
    pub created_at: i64,
    /// When it was last used (`0`: never); noted at most once a minute.
    pub last_used_at: i64,
    /// When it stops working (`0`: never).
    pub expires_at: i64,
}

/// A new API key for [`CredentialStore::add_api_key`]: what its record will hold, and the key's
/// SHA-256 (never the key).
#[derive(Debug, Clone, Copy)]
pub struct NewApiKey<'a> {
    pub user_id: i64,
    pub name: &'a str,
    pub hint: &'a str,
    pub key_hash: &'a [u8; 32],
    pub scopes: &'a [String],
    pub created_at: i64,
    /// `0`: never.
    pub expires_at: i64,
}

impl ApiKeyRecord {
    /// Whether the key may do `scope`: it lists it, or lists none (its user's full reach).
    pub fn allows(&self, scope: &str) -> bool {
        self.scopes.is_empty() || self.scopes.iter().any(|s| s == scope)
    }
}

/// Duration for which the previous cookie token remains accepted after an
/// asynchronous DBSC bind or proactive refresh so concurrent SPA requests
/// do not trigger spurious 401s or clear the freshly issued cookie.
pub const DBSC_ROTATION_GRACE_SECS: i64 = 30;

/// A server-side browser session with short-lived cookie expiry, idle &
/// absolute ceilings, and optional DBSC device-key binding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub user_id: i64,
    pub csrf_token: String,
    pub created_at: i64,
    /// Short-lived cookie expiration (Unix seconds).
    pub expires_at: i64,
    /// Sliding inactivity expiration (Unix seconds).
    pub idle_expires_at: i64,
    /// Hard absolute expiration from initial sign-in (Unix seconds).
    pub absolute_expires_at: i64,
    /// DBSC `session_identifier`, set once registered and preserved across step-up session rotations.
    pub dbsc_id: Option<String>,
    /// Canonical JWK JSON of the device-bound public key.
    pub dbsc_public_key: Option<Vec<u8>>,
    /// JWS algorithm (`"ES256"` or `"RS256"`).
    pub dbsc_alg: Option<String>,
    /// A bearer session (`Authorization: Bearer`, for native clients): no cookie, no CSRF, no
    /// DBSC; its token lives as long as the idle window, sliding with use.
    #[serde(default)]
    pub bearer: bool,
    /// When it was last used (Unix seconds): its start, then each time its expiry slides or
    /// its token rotates (so to within a minute or so).
    #[serde(default)]
    pub last_used_at: i64,
    /// The IP it started from, as the HTTP layer saw it ([`SessionStore::set_session_client`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    /// The `User-Agent` it started with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// True when `session_by_token` matched the brief DBSC rotation overlap window.
    #[serde(default, skip_serializing)]
    pub prev_token_used: bool,
    /// True when `authenticate_cookie` slid an active unbound session's cookie
    /// expiry and the HTTP layer should re-issue `Set-Cookie` with the new `Max-Age`.
    #[serde(default, skip_serializing)]
    pub cookie_extended: bool,
}

impl Session {
    /// Returns `true` if this session is bound to a DBSC device public key.
    pub fn is_device_bound(&self) -> bool {
        self.dbsc_id.is_some() && self.dbsc_public_key.as_ref().is_some_and(|k| !k.is_empty())
    }
}

/// The application's people, which passgate reads and, in its own flows, asks to create or
/// change: implemented by the application over its own users. passgate keeps no users of its
/// own; [`MemoryStore`] has an in-memory one for tests and demos.
#[async_trait]
pub trait UserStore: Send + Sync {
    /// Look up a user by ID.
    async fn user_by_id(&self, id: i64) -> Result<User>;

    /// Look up a user by normalized email address.
    async fn user_by_email(&self, email: &str) -> Result<User>;

    /// Look up a user by normalized username.
    async fn user_by_username(&self, username: &str) -> Result<User>;

    /// Create a user, when someone signs up through passgate: an unknown address confirming a
    /// sign-in code (with [`AuthConfig::auto_create_users`](crate::AuthConfig::auto_create_users))
    /// or a password sign-up. `email_verified_at` is `0` while the address is unproven.
    /// `Err(AuthError::Conflict)` if the email or username is taken; an application that makes
    /// its accounts itself answers `Err(AuthError::Forbidden(..))`.
    async fn create_user(
        &self,
        email: Option<&str>,
        username: Option<&str>,
        email_verified_at: i64,
        now_unix: i64,
    ) -> Result<User>;

    /// Mark `user_id`'s email as verified at `now_unix` (it proved it with a code).
    async fn mark_email_verified(&self, user_id: i64, now_unix: i64) -> Result<User>;

    /// Replace `user_id`'s email address with `email` (normalized), verified at `verified_at`
    /// (an email change proved with a code). `Err(AuthError::Conflict)` if another account
    /// has that address.
    async fn set_user_email(&self, user_id: i64, email: &str, verified_at: i64) -> Result<User>;
}

/// Credentials, by user id: password hashes, TOTP enrollments, recovery codes, WebAuthn
/// user handles and passkeys.
#[async_trait]
pub trait CredentialStore: Send + Sync {
    /// The Argon2id password hash of `user_id`, if they have a password.
    async fn password_hash(&self, user_id: i64) -> Result<Option<String>>;

    /// Set or replace the Argon2id password hash of `user_id`; an empty one removes the password.
    async fn set_password_hash(&self, user_id: i64, password_hash: &str) -> Result<()>;

    /// The WebAuthn user handle of `user_id`, if one was given.
    async fn webauthn_handle(&self, user_id: i64) -> Result<Option<Uuid>>;

    /// Give `user_id` their WebAuthn user handle (once; it never changes after).
    /// `Err(AuthError::Conflict)` if another user has it.
    async fn set_webauthn_handle(&self, user_id: i64, handle: Uuid) -> Result<()>;

    /// The user a WebAuthn user handle belongs to.
    async fn user_id_by_webauthn_handle(&self, handle: Uuid) -> Result<i64>;

    /// Store or overwrite a pending (unconfirmed) encrypted TOTP secret for `user_id`.
    /// `Err(AuthError::Conflict)`, and nothing changed, if they have a confirmed one.
    async fn set_totp_pending(&self, user_id: i64, secret_enc: &[u8]) -> Result<()>;

    /// Mark `user_id`'s pending TOTP enrollment as confirmed and store recovery code hashes.
    async fn confirm_totp(
        &self,
        user_id: i64,
        confirmed_at: i64,
        last_step: i64,
        recovery_hashes: &[String],
    ) -> Result<()>;

    /// Fetch the TOTP record (pending or confirmed) for `user_id`.
    async fn totp_by_user(&self, user_id: i64) -> Result<Option<TotpRecord>>;

    /// List all confirmed TOTP enrollments (used for TOTP-only login). `PassGate` skips the
    /// ones whose user is disabled.
    async fn list_confirmed_totps(&self) -> Result<Vec<TotpRecord>>;

    /// Record the latest accepted 30-second TOTP step for anti-replay.
    async fn update_totp_step(&self, user_id: i64, last_step: i64) -> Result<()>;

    /// Consume a single-use recovery code hash if present; returns `true` on match.
    async fn consume_totp_recovery(&self, user_id: i64, code_hash: &str) -> Result<bool>;

    /// Remove `user_id`'s TOTP enrollment and recovery codes.
    async fn delete_totp(&self, user_id: i64) -> Result<()>;

    /// Store a newly registered passkey credential.
    async fn add_passkey(
        &self,
        user_id: i64,
        name: &str,
        credential_id: &[u8],
        credential_json: &str,
        now_unix: i64,
    ) -> Result<PasskeyRecord>;

    /// List all passkeys owned by `user_id`, oldest first.
    async fn passkeys_by_user(&self, user_id: i64) -> Result<Vec<PasskeyRecord>>;

    /// Persist updated WebAuthn credential state (e.g. signature counter) and `last_used_at`.
    async fn update_passkey(
        &self,
        credential_id: &[u8],
        credential_json: &str,
        now_unix: i64,
    ) -> Result<()>;

    /// Delete one passkey belonging to `user_id`.
    async fn delete_passkey(&self, user_id: i64, passkey_id: i64) -> Result<()>;

    /// Store a new API key: only its SHA-256 (`key_hash`, unique), never the key.
    async fn add_api_key(&self, key: NewApiKey<'_>) -> Result<ApiKeyRecord>;

    /// The API key whose SHA-256 is `key_hash` (expired ones too: `PassGate` checks).
    async fn api_key_by_hash(&self, key_hash: &[u8; 32]) -> Result<ApiKeyRecord>;

    /// The API keys of `user_id`, oldest first.
    async fn api_keys_by_user(&self, user_id: i64) -> Result<Vec<ApiKeyRecord>>;

    /// Note an API key's use at `now_unix`.
    async fn touch_api_key(&self, id: i64, now_unix: i64) -> Result<()>;

    /// Delete one of `user_id`'s API keys; another user's, or one gone, is `Err(NotFound)`.
    async fn delete_api_key(&self, user_id: i64, id: i64) -> Result<()>;

    /// Delete every credential of `user_id`: password, TOTP enrollment, recovery codes,
    /// WebAuthn handle, passkeys and API keys (the user is gone).
    async fn delete_user_credentials(&self, user_id: i64) -> Result<()>;
}

/// Sessions: short-lived tokens, idle and absolute ceilings, rotation and DBSC binding.
#[async_trait]
pub trait SessionStore: Send + Sync {
    /// Create a new session and return `(secret_token, session)`; `bearer` marks a bearer
    /// session ([`Session::bearer`]), kept across rotations.
    /// Implementations MUST store only a cryptographic hash (SHA-256) of the token.
    async fn create_session(
        &self,
        user_id: i64,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
        max_ttl: Duration,
        bearer: bool,
    ) -> Result<(String, Session)>;

    /// Look up a live session by its short-lived token (or previous token during the brief
    /// DBSC rotation grace window). Must reject expired sessions; `PassGate` checks the user.
    async fn session_by_token(&self, token: &str, now_unix: i64) -> Result<Session>;

    /// Look up a live session by its public `id`.
    async fn session_by_id(&self, id: &str, now_unix: i64) -> Result<Session>;

    /// Look up a DBSC-bound session by its `dbsc_id`.
    /// Must succeed even after the short-lived `expires_at` passed, while within `idle_expires_at` and `absolute_expires_at`.
    async fn session_by_dbsc_id(&self, dbsc_id: &str, now_unix: i64) -> Result<Session>;

    /// Bind a device public key to an unbound live session, assign a `dbsc_id`,
    /// rotate the cookie token with a fresh short TTL (preserving the prior token
    /// for [`DBSC_ROTATION_GRACE_SECS`]), and return `(new_token, session)`.
    async fn bind_session_dbsc(
        &self,
        session_id: &str,
        alg: &str,
        pub_key_jwk: &[u8],
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
    ) -> Result<(String, Session)>;

    /// Rotate the short-lived cookie token of a DBSC-bound session after proof verification
    /// and slide `idle_expires_at` up to `absolute_expires_at`.
    /// When refreshing proactively (before the previous cookie expired), the previous
    /// token remains valid for [`DBSC_ROTATION_GRACE_SECS`].
    async fn refresh_session_dbsc(
        &self,
        session_id: &str,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
    ) -> Result<(String, Session)>;

    /// Rotate `session.id`, cookie token, and `csrf_token` (e.g. on passkey registration
    /// or step-up privilege elevation), preserving `absolute_expires_at` and DBSC binding
    /// and immediately invalidating any prior token overlap.
    async fn rotate_session(
        &self,
        old_session_id: &str,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
    ) -> Result<(String, Session)>;

    /// Slide both `expires_at` and `idle_expires_at` of an active non-DBSC session
    /// (never past `absolute_expires_at`). Must be a no-op (`Ok(None)`) for DBSC-bound
    /// or expired sessions.
    async fn extend_unbound_session(
        &self,
        session_id: &str,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
    ) -> Result<Option<i64>>;

    /// Slide `idle_expires_at` up to `absolute_expires_at` without extending `expires_at`.
    async fn touch_session_idle(
        &self,
        session_id: &str,
        now_unix: i64,
        idle_ttl: Duration,
    ) -> Result<()>;

    /// Revoke a session and delete any associated DBSC public key.
    async fn delete_session(&self, session_id: &str) -> Result<()>;

    /// Purge sessions past absolute or idle expiry, and unbound sessions past short cookie expiry.
    async fn delete_expired_sessions(&self, now_unix: i64) -> Result<usize>;

    /// Revoke every session of `user_id` (and their DBSC keys); returns how many there were.
    async fn delete_user_sessions(&self, user_id: i64) -> Result<usize>;

    /// The live sessions of `user_id` (not past any expiry at `now_unix`), newest first.
    async fn sessions_by_user(&self, user_id: i64, now_unix: i64) -> Result<Vec<Session>>;

    /// Note where a session started: the client's IP and `User-Agent` (either may be empty).
    async fn set_session_client(
        &self,
        session_id: &str,
        client_ip: &str,
        user_agent: &str,
    ) -> Result<()>;
}

/// What passgate works with: the application's people ([`UserStore`]) and passgate's own
/// credentials and sessions ([`CredentialStore`], [`SessionStore`]). Implemented for every type
/// that implements the three: [`Stores`] joins the application's users with a store for the
/// rest (`SqliteStore`, or one of the application's own); [`MemoryStore`] does all three, for
/// tests and demos.
pub trait AuthStore: UserStore + CredentialStore + SessionStore {}

impl<T: UserStore + CredentialStore + SessionStore + ?Sized> AuthStore for T {}

/// Three stores joined into one [`AuthStore`]: the application's users with passgate's
/// credentials and sessions.
pub struct Stores<U, C, S> {
    pub users: U,
    pub credentials: C,
    pub sessions: S,
}

impl<U, C, S> Stores<U, C, S> {
    pub fn new(users: U, credentials: C, sessions: S) -> Self {
        Self {
            users,
            credentials,
            sessions,
        }
    }
}

#[async_trait]
impl<U, C, S> UserStore for Stores<U, C, S>
where
    U: UserStore,
    C: CredentialStore,
    S: SessionStore,
{
    async fn user_by_id(&self, id: i64) -> Result<User> {
        self.users.user_by_id(id).await
    }

    async fn user_by_email(&self, email: &str) -> Result<User> {
        self.users.user_by_email(email).await
    }

    async fn user_by_username(&self, username: &str) -> Result<User> {
        self.users.user_by_username(username).await
    }

    async fn create_user(
        &self,
        email: Option<&str>,
        username: Option<&str>,
        email_verified_at: i64,
        now_unix: i64,
    ) -> Result<User> {
        self.users
            .create_user(email, username, email_verified_at, now_unix)
            .await
    }

    async fn mark_email_verified(&self, user_id: i64, now_unix: i64) -> Result<User> {
        self.users.mark_email_verified(user_id, now_unix).await
    }

    async fn set_user_email(&self, user_id: i64, email: &str, verified_at: i64) -> Result<User> {
        self.users.set_user_email(user_id, email, verified_at).await
    }
}

#[async_trait]
impl<U, C, S> CredentialStore for Stores<U, C, S>
where
    U: UserStore,
    C: CredentialStore,
    S: SessionStore,
{
    async fn password_hash(&self, user_id: i64) -> Result<Option<String>> {
        self.credentials.password_hash(user_id).await
    }

    async fn set_password_hash(&self, user_id: i64, password_hash: &str) -> Result<()> {
        self.credentials
            .set_password_hash(user_id, password_hash)
            .await
    }

    async fn webauthn_handle(&self, user_id: i64) -> Result<Option<Uuid>> {
        self.credentials.webauthn_handle(user_id).await
    }

    async fn set_webauthn_handle(&self, user_id: i64, handle: Uuid) -> Result<()> {
        self.credentials.set_webauthn_handle(user_id, handle).await
    }

    async fn user_id_by_webauthn_handle(&self, handle: Uuid) -> Result<i64> {
        self.credentials.user_id_by_webauthn_handle(handle).await
    }

    async fn set_totp_pending(&self, user_id: i64, secret_enc: &[u8]) -> Result<()> {
        self.credentials.set_totp_pending(user_id, secret_enc).await
    }

    async fn confirm_totp(
        &self,
        user_id: i64,
        confirmed_at: i64,
        last_step: i64,
        recovery_hashes: &[String],
    ) -> Result<()> {
        self.credentials
            .confirm_totp(user_id, confirmed_at, last_step, recovery_hashes)
            .await
    }

    async fn totp_by_user(&self, user_id: i64) -> Result<Option<TotpRecord>> {
        self.credentials.totp_by_user(user_id).await
    }

    async fn list_confirmed_totps(&self) -> Result<Vec<TotpRecord>> {
        self.credentials.list_confirmed_totps().await
    }

    async fn update_totp_step(&self, user_id: i64, last_step: i64) -> Result<()> {
        self.credentials.update_totp_step(user_id, last_step).await
    }

    async fn consume_totp_recovery(&self, user_id: i64, code_hash: &str) -> Result<bool> {
        self.credentials
            .consume_totp_recovery(user_id, code_hash)
            .await
    }

    async fn delete_totp(&self, user_id: i64) -> Result<()> {
        self.credentials.delete_totp(user_id).await
    }

    async fn add_passkey(
        &self,
        user_id: i64,
        name: &str,
        credential_id: &[u8],
        credential_json: &str,
        now_unix: i64,
    ) -> Result<PasskeyRecord> {
        self.credentials
            .add_passkey(user_id, name, credential_id, credential_json, now_unix)
            .await
    }

    async fn passkeys_by_user(&self, user_id: i64) -> Result<Vec<PasskeyRecord>> {
        self.credentials.passkeys_by_user(user_id).await
    }

    async fn update_passkey(
        &self,
        credential_id: &[u8],
        credential_json: &str,
        now_unix: i64,
    ) -> Result<()> {
        self.credentials
            .update_passkey(credential_id, credential_json, now_unix)
            .await
    }

    async fn delete_passkey(&self, user_id: i64, passkey_id: i64) -> Result<()> {
        self.credentials.delete_passkey(user_id, passkey_id).await
    }

    async fn add_api_key(&self, key: NewApiKey<'_>) -> Result<ApiKeyRecord> {
        self.credentials.add_api_key(key).await
    }

    async fn api_key_by_hash(&self, key_hash: &[u8; 32]) -> Result<ApiKeyRecord> {
        self.credentials.api_key_by_hash(key_hash).await
    }

    async fn api_keys_by_user(&self, user_id: i64) -> Result<Vec<ApiKeyRecord>> {
        self.credentials.api_keys_by_user(user_id).await
    }

    async fn touch_api_key(&self, id: i64, now_unix: i64) -> Result<()> {
        self.credentials.touch_api_key(id, now_unix).await
    }

    async fn delete_api_key(&self, user_id: i64, id: i64) -> Result<()> {
        self.credentials.delete_api_key(user_id, id).await
    }

    async fn delete_user_credentials(&self, user_id: i64) -> Result<()> {
        self.credentials.delete_user_credentials(user_id).await
    }
}

#[async_trait]
impl<U, C, S> SessionStore for Stores<U, C, S>
where
    U: UserStore,
    C: CredentialStore,
    S: SessionStore,
{
    async fn create_session(
        &self,
        user_id: i64,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
        max_ttl: Duration,
        bearer: bool,
    ) -> Result<(String, Session)> {
        self.sessions
            .create_session(user_id, now_unix, cookie_ttl, idle_ttl, max_ttl, bearer)
            .await
    }

    async fn session_by_token(&self, token: &str, now_unix: i64) -> Result<Session> {
        self.sessions.session_by_token(token, now_unix).await
    }

    async fn session_by_id(&self, id: &str, now_unix: i64) -> Result<Session> {
        self.sessions.session_by_id(id, now_unix).await
    }

    async fn session_by_dbsc_id(&self, dbsc_id: &str, now_unix: i64) -> Result<Session> {
        self.sessions.session_by_dbsc_id(dbsc_id, now_unix).await
    }

    async fn bind_session_dbsc(
        &self,
        session_id: &str,
        alg: &str,
        pub_key_jwk: &[u8],
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
    ) -> Result<(String, Session)> {
        self.sessions
            .bind_session_dbsc(session_id, alg, pub_key_jwk, now_unix, cookie_ttl, idle_ttl)
            .await
    }

    async fn refresh_session_dbsc(
        &self,
        session_id: &str,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
    ) -> Result<(String, Session)> {
        self.sessions
            .refresh_session_dbsc(session_id, now_unix, cookie_ttl, idle_ttl)
            .await
    }

    async fn rotate_session(
        &self,
        old_session_id: &str,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
    ) -> Result<(String, Session)> {
        self.sessions
            .rotate_session(old_session_id, now_unix, cookie_ttl, idle_ttl)
            .await
    }

    async fn extend_unbound_session(
        &self,
        session_id: &str,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
    ) -> Result<Option<i64>> {
        self.sessions
            .extend_unbound_session(session_id, now_unix, cookie_ttl, idle_ttl)
            .await
    }

    async fn touch_session_idle(
        &self,
        session_id: &str,
        now_unix: i64,
        idle_ttl: Duration,
    ) -> Result<()> {
        self.sessions
            .touch_session_idle(session_id, now_unix, idle_ttl)
            .await
    }

    async fn delete_session(&self, session_id: &str) -> Result<()> {
        self.sessions.delete_session(session_id).await
    }

    async fn delete_expired_sessions(&self, now_unix: i64) -> Result<usize> {
        self.sessions.delete_expired_sessions(now_unix).await
    }

    async fn delete_user_sessions(&self, user_id: i64) -> Result<usize> {
        self.sessions.delete_user_sessions(user_id).await
    }

    async fn sessions_by_user(&self, user_id: i64, now_unix: i64) -> Result<Vec<Session>> {
        self.sessions.sessions_by_user(user_id, now_unix).await
    }

    async fn set_session_client(
        &self,
        session_id: &str,
        client_ip: &str,
        user_agent: &str,
    ) -> Result<()> {
        self.sessions
            .set_session_client(session_id, client_ip, user_agent)
            .await
    }
}

/// Thread-safe in-memory [`AuthStore`] suitable for tests and local prototypes. Its credentials
/// and sessions do not need its own users: it can hold them for users kept elsewhere ([`Stores`]).
#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<MemState>,
}

struct MemSessionEntry {
    token_hash: [u8; 32],
    prev_token: Option<([u8; 32], i64)>,
    session: Session,
}

#[derive(Default)]
struct MemState {
    next_user_id: i64,
    next_passkey_id: i64,
    users: HashMap<i64, User>,
    password_hashes: HashMap<i64, String>,
    webauthn_handles: HashMap<i64, Uuid>,
    totps: HashMap<i64, TotpRecord>,
    passkeys: HashMap<i64, PasskeyRecord>,
    next_api_key_id: i64,
    api_keys: HashMap<i64, ([u8; 32], ApiKeyRecord)>,
    sessions: HashMap<String, MemSessionEntry>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl UserStore for MemoryStore {
    async fn user_by_id(&self, id: i64) -> Result<User> {
        let st = self.inner.lock().expect("memory store lock poisoned");
        st.users.get(&id).cloned().ok_or(AuthError::NotFound)
    }

    async fn user_by_email(&self, email: &str) -> Result<User> {
        let email = normalize_email(email);
        if email.is_empty() {
            return Err(AuthError::NotFound);
        }
        let st = self.inner.lock().expect("memory store lock poisoned");
        st.users
            .values()
            .find(|u| u.email == email)
            .cloned()
            .ok_or(AuthError::NotFound)
    }

    async fn user_by_username(&self, username: &str) -> Result<User> {
        let username = normalize_username(username);
        if username.is_empty() {
            return Err(AuthError::NotFound);
        }
        let st = self.inner.lock().expect("memory store lock poisoned");
        st.users
            .values()
            .find(|u| u.username.as_deref() == Some(username.as_str()))
            .cloned()
            .ok_or(AuthError::NotFound)
    }

    async fn create_user(
        &self,
        email: Option<&str>,
        username: Option<&str>,
        email_verified_at: i64,
        _now_unix: i64,
    ) -> Result<User> {
        let email_norm = email.map(normalize_email).unwrap_or_default();
        let username_norm = username.map(normalize_username).filter(|s| !s.is_empty());
        if email_norm.is_empty() && username_norm.is_none() {
            return Err(AuthError::InvalidInput(
                "email or username is required".into(),
            ));
        }
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        let taken = st.users.values().any(|u| {
            (!email_norm.is_empty() && u.email == email_norm)
                || (username_norm.is_some() && u.username == username_norm)
        });
        if taken {
            return Err(AuthError::Conflict);
        }
        st.next_user_id += 1;
        let u = User {
            id: st.next_user_id,
            email: email_norm,
            username: username_norm,
            disabled: false,
            email_verified_at,
        };
        st.users.insert(u.id, u.clone());
        Ok(u)
    }

    async fn mark_email_verified(&self, user_id: i64, now_unix: i64) -> Result<User> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        let u = st.users.get_mut(&user_id).ok_or(AuthError::NotFound)?;
        if u.email_verified_at == 0 {
            u.email_verified_at = now_unix;
        }
        Ok(u.clone())
    }

    async fn set_user_email(&self, user_id: i64, email: &str, verified_at: i64) -> Result<User> {
        let email = normalize_email(email);
        if email.is_empty() {
            return Err(AuthError::InvalidInput("email is required".into()));
        }
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        if st
            .users
            .values()
            .any(|u| u.id != user_id && u.email == email)
        {
            return Err(AuthError::Conflict);
        }
        let u = st.users.get_mut(&user_id).ok_or(AuthError::NotFound)?;
        u.email = email;
        u.email_verified_at = verified_at;
        Ok(u.clone())
    }
}

impl MemoryStore {
    /// Disable or re-enable one of this in-memory directory's users (tests and demos; an
    /// application disables its own users, and passgate refuses them from the next request).
    pub fn set_user_disabled(&self, user_id: i64, disabled: bool) -> Result<()> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        let u = st.users.get_mut(&user_id).ok_or(AuthError::NotFound)?;
        u.disabled = disabled;
        Ok(())
    }
}

#[async_trait]
impl CredentialStore for MemoryStore {
    async fn password_hash(&self, user_id: i64) -> Result<Option<String>> {
        let st = self.inner.lock().expect("memory store lock poisoned");
        Ok(st.password_hashes.get(&user_id).cloned())
    }

    async fn set_password_hash(&self, user_id: i64, password_hash: &str) -> Result<()> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        if password_hash.is_empty() {
            st.password_hashes.remove(&user_id);
        } else {
            st.password_hashes
                .insert(user_id, password_hash.to_string());
        }
        Ok(())
    }

    async fn webauthn_handle(&self, user_id: i64) -> Result<Option<Uuid>> {
        let st = self.inner.lock().expect("memory store lock poisoned");
        Ok(st.webauthn_handles.get(&user_id).copied())
    }

    async fn set_webauthn_handle(&self, user_id: i64, handle: Uuid) -> Result<()> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        if st
            .webauthn_handles
            .iter()
            .any(|(&id, &h)| h == handle && id != user_id)
        {
            return Err(AuthError::Conflict);
        }
        st.webauthn_handles.entry(user_id).or_insert(handle);
        Ok(())
    }

    async fn user_id_by_webauthn_handle(&self, handle: Uuid) -> Result<i64> {
        let st = self.inner.lock().expect("memory store lock poisoned");
        st.webauthn_handles
            .iter()
            .find(|(_, h)| **h == handle)
            .map(|(&id, _)| id)
            .ok_or(AuthError::NotFound)
    }

    async fn set_totp_pending(&self, user_id: i64, secret_enc: &[u8]) -> Result<()> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        if st.totps.get(&user_id).is_some_and(|r| r.confirmed_at > 0) {
            return Err(AuthError::Conflict);
        }
        st.totps.insert(
            user_id,
            TotpRecord {
                user_id,
                secret_enc: secret_enc.to_vec(),
                confirmed_at: 0,
                last_step: 0,
                recovery_hashes: Vec::new(),
            },
        );
        Ok(())
    }

    async fn confirm_totp(
        &self,
        user_id: i64,
        confirmed_at: i64,
        last_step: i64,
        recovery_hashes: &[String],
    ) -> Result<()> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        let rec = st.totps.get_mut(&user_id).ok_or(AuthError::NotFound)?;
        rec.confirmed_at = confirmed_at;
        rec.last_step = last_step;
        rec.recovery_hashes = recovery_hashes.to_vec();
        Ok(())
    }

    async fn totp_by_user(&self, user_id: i64) -> Result<Option<TotpRecord>> {
        let st = self.inner.lock().expect("memory store lock poisoned");
        Ok(st.totps.get(&user_id).cloned())
    }

    async fn list_confirmed_totps(&self) -> Result<Vec<TotpRecord>> {
        let st = self.inner.lock().expect("memory store lock poisoned");
        Ok(st
            .totps
            .values()
            .filter(|rec| rec.confirmed_at > 0)
            .cloned()
            .collect())
    }

    async fn update_totp_step(&self, user_id: i64, last_step: i64) -> Result<()> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        let rec = st.totps.get_mut(&user_id).ok_or(AuthError::NotFound)?;
        if last_step > rec.last_step {
            rec.last_step = last_step;
        }
        Ok(())
    }

    async fn consume_totp_recovery(&self, user_id: i64, code_hash: &str) -> Result<bool> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        let Some(rec) = st.totps.get_mut(&user_id) else {
            return Ok(false);
        };
        if rec.confirmed_at <= 0 {
            return Ok(false);
        }
        let before = rec.recovery_hashes.len();
        rec.recovery_hashes.retain(|h| h != code_hash);
        Ok(rec.recovery_hashes.len() < before)
    }

    async fn delete_totp(&self, user_id: i64) -> Result<()> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        st.totps.remove(&user_id);
        Ok(())
    }

    async fn add_passkey(
        &self,
        user_id: i64,
        name: &str,
        credential_id: &[u8],
        credential_json: &str,
        now_unix: i64,
    ) -> Result<PasskeyRecord> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        if st
            .passkeys
            .values()
            .any(|p| p.credential_id.as_slice() == credential_id)
        {
            return Err(AuthError::Conflict);
        }
        st.next_passkey_id += 1;
        let rec = PasskeyRecord {
            id: st.next_passkey_id,
            user_id,
            credential_id: credential_id.to_vec(),
            name: name.to_string(),
            credential_json: credential_json.to_string(),
            created_at: now_unix,
            last_used_at: 0,
        };
        st.passkeys.insert(rec.id, rec.clone());
        Ok(rec)
    }

    async fn passkeys_by_user(&self, user_id: i64) -> Result<Vec<PasskeyRecord>> {
        let st = self.inner.lock().expect("memory store lock poisoned");
        let mut list: Vec<_> = st
            .passkeys
            .values()
            .filter(|p| p.user_id == user_id)
            .cloned()
            .collect();
        list.sort_by_key(|p| (p.created_at, p.id));
        Ok(list)
    }

    async fn update_passkey(
        &self,
        credential_id: &[u8],
        credential_json: &str,
        now_unix: i64,
    ) -> Result<()> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        for p in st.passkeys.values_mut() {
            if p.credential_id.as_slice() == credential_id {
                p.credential_json = credential_json.to_string();
                p.last_used_at = now_unix;
                return Ok(());
            }
        }
        Err(AuthError::NotFound)
    }

    async fn delete_passkey(&self, user_id: i64, passkey_id: i64) -> Result<()> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        match st.passkeys.get(&passkey_id) {
            Some(p) if p.user_id == user_id => {
                st.passkeys.remove(&passkey_id);
                Ok(())
            }
            _ => Err(AuthError::NotFound),
        }
    }

    async fn delete_user_credentials(&self, user_id: i64) -> Result<()> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        st.totps.remove(&user_id);
        st.passkeys.retain(|_, p| p.user_id != user_id);
        st.password_hashes.remove(&user_id);
        st.webauthn_handles.remove(&user_id);
        st.api_keys.retain(|_, (_, k)| k.user_id != user_id);
        Ok(())
    }

    async fn add_api_key(&self, key: NewApiKey<'_>) -> Result<ApiKeyRecord> {
        let NewApiKey {
            user_id,
            name,
            hint,
            key_hash,
            scopes,
            created_at,
            expires_at,
        } = key;
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        if st.api_keys.values().any(|(h, _)| h == key_hash) {
            return Err(AuthError::Conflict);
        }
        st.next_api_key_id += 1;
        let rec = ApiKeyRecord {
            id: st.next_api_key_id,
            user_id,
            name: name.to_string(),
            hint: hint.to_string(),
            scopes: scopes.to_vec(),
            created_at,
            last_used_at: 0,
            expires_at,
        };
        st.api_keys.insert(rec.id, (*key_hash, rec.clone()));
        Ok(rec)
    }

    async fn api_key_by_hash(&self, key_hash: &[u8; 32]) -> Result<ApiKeyRecord> {
        let st = self.inner.lock().expect("memory store lock poisoned");
        st.api_keys
            .values()
            .find(|(h, _)| h == key_hash)
            .map(|(_, k)| k.clone())
            .ok_or(AuthError::NotFound)
    }

    async fn api_keys_by_user(&self, user_id: i64) -> Result<Vec<ApiKeyRecord>> {
        let st = self.inner.lock().expect("memory store lock poisoned");
        let mut out: Vec<ApiKeyRecord> = st
            .api_keys
            .values()
            .filter(|(_, k)| k.user_id == user_id)
            .map(|(_, k)| k.clone())
            .collect();
        out.sort_by_key(|k| (k.created_at, k.id));
        Ok(out)
    }

    async fn touch_api_key(&self, id: i64, now_unix: i64) -> Result<()> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        match st.api_keys.get_mut(&id) {
            Some((_, k)) => {
                k.last_used_at = now_unix;
                Ok(())
            }
            None => Err(AuthError::NotFound),
        }
    }

    async fn delete_api_key(&self, user_id: i64, id: i64) -> Result<()> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        match st.api_keys.get(&id) {
            Some((_, k)) if k.user_id == user_id => {
                st.api_keys.remove(&id);
                Ok(())
            }
            _ => Err(AuthError::NotFound),
        }
    }
}

#[async_trait]
impl SessionStore for MemoryStore {
    async fn create_session(
        &self,
        user_id: i64,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
        max_ttl: Duration,
        bearer: bool,
    ) -> Result<(String, Session)> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        let abs_exp = now_unix + max_ttl.as_secs() as i64;
        let idle_exp = (now_unix + idle_ttl.as_secs() as i64).min(abs_exp);
        let cookie_exp = (now_unix + cookie_ttl.as_secs() as i64).min(idle_exp);

        let token = random_token(32);
        let sess = Session {
            id: random_token(16),
            user_id,
            csrf_token: random_token(32),
            created_at: now_unix,
            expires_at: cookie_exp,
            idle_expires_at: idle_exp,
            absolute_expires_at: abs_exp,
            dbsc_id: None,
            dbsc_public_key: None,
            dbsc_alg: None,
            bearer,
            last_used_at: now_unix,
            client_ip: None,
            user_agent: None,
            prev_token_used: false,
            cookie_extended: false,
        };
        st.sessions.insert(
            sess.id.clone(),
            MemSessionEntry {
                token_hash: hash_token(&token),
                prev_token: None,
                session: sess.clone(),
            },
        );
        Ok((token, sess))
    }

    async fn session_by_token(&self, token: &str, now_unix: i64) -> Result<Session> {
        let target = hash_token(token);
        let st = self.inner.lock().expect("memory store lock poisoned");
        if let Some(entry) = st.sessions.values().find(|e| e.token_hash == target) {
            if now_unix >= entry.session.expires_at
                || now_unix >= entry.session.idle_expires_at
                || now_unix >= entry.session.absolute_expires_at
            {
                return Err(AuthError::NotFound);
            }
            return Ok(entry.session.clone());
        }
        let entry = st
            .sessions
            .values()
            .find(|e| matches!(e.prev_token, Some((h, exp)) if h == target && now_unix < exp))
            .ok_or(AuthError::NotFound)?;
        if now_unix >= entry.session.idle_expires_at
            || now_unix >= entry.session.absolute_expires_at
        {
            return Err(AuthError::NotFound);
        }
        let mut sess = entry.session.clone();
        sess.prev_token_used = true;
        Ok(sess)
    }

    async fn session_by_id(&self, id: &str, now_unix: i64) -> Result<Session> {
        let st = self.inner.lock().expect("memory store lock poisoned");
        let sess = &st.sessions.get(id).ok_or(AuthError::NotFound)?.session;
        if now_unix >= sess.idle_expires_at
            || now_unix >= sess.absolute_expires_at
            || (!sess.is_device_bound() && now_unix >= sess.expires_at)
        {
            return Err(AuthError::NotFound);
        }
        Ok(sess.clone())
    }

    async fn session_by_dbsc_id(&self, dbsc_id: &str, now_unix: i64) -> Result<Session> {
        if dbsc_id.is_empty() {
            return Err(AuthError::NotFound);
        }
        let st = self.inner.lock().expect("memory store lock poisoned");
        let sess = &st
            .sessions
            .values()
            .find(|e| e.session.dbsc_id.as_deref() == Some(dbsc_id))
            .ok_or(AuthError::NotFound)?
            .session;
        if !sess.is_device_bound()
            || now_unix >= sess.idle_expires_at
            || now_unix >= sess.absolute_expires_at
        {
            return Err(AuthError::NotFound);
        }
        Ok(sess.clone())
    }

    async fn bind_session_dbsc(
        &self,
        session_id: &str,
        alg: &str,
        pub_key_jwk: &[u8],
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
    ) -> Result<(String, Session)> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        let user_id = st
            .sessions
            .get(session_id)
            .map(|e| e.session.user_id)
            .ok_or(AuthError::NotFound)?;
        if st.users.get(&user_id).is_none_or(|u| u.disabled) {
            return Err(AuthError::NotFound);
        }
        let entry = st.sessions.get_mut(session_id).ok_or(AuthError::NotFound)?;
        if now_unix >= entry.session.expires_at
            || now_unix >= entry.session.idle_expires_at
            || now_unix >= entry.session.absolute_expires_at
        {
            return Err(AuthError::NotFound);
        }
        if entry.session.is_device_bound() {
            return Err(AuthError::Conflict);
        }
        let new_token = random_token(32);
        let idle_exp =
            (now_unix + idle_ttl.as_secs() as i64).min(entry.session.absolute_expires_at);
        let cookie_exp = (now_unix + cookie_ttl.as_secs() as i64).min(idle_exp);
        let prev_exp = (now_unix + DBSC_ROTATION_GRACE_SECS)
            .min(entry.session.expires_at)
            .min(idle_exp);
        entry.prev_token = Some((entry.token_hash, prev_exp));
        entry.token_hash = hash_token(&new_token);
        entry.session.expires_at = cookie_exp;
        entry.session.idle_expires_at = idle_exp;
        entry.session.last_used_at = now_unix;
        entry.session.dbsc_id = Some(random_token(16));
        entry.session.dbsc_public_key = Some(pub_key_jwk.to_vec());
        entry.session.dbsc_alg = Some(alg.to_string());
        Ok((new_token, entry.session.clone()))
    }

    async fn refresh_session_dbsc(
        &self,
        session_id: &str,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
    ) -> Result<(String, Session)> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        let user_id = st
            .sessions
            .get(session_id)
            .map(|e| e.session.user_id)
            .ok_or(AuthError::NotFound)?;
        if st.users.get(&user_id).is_none_or(|u| u.disabled) {
            return Err(AuthError::NotFound);
        }
        let entry = st.sessions.get_mut(session_id).ok_or(AuthError::NotFound)?;
        if !entry.session.is_device_bound()
            || now_unix >= entry.session.idle_expires_at
            || now_unix >= entry.session.absolute_expires_at
        {
            return Err(AuthError::NotFound);
        }
        let new_token = random_token(32);
        let idle_exp =
            (now_unix + idle_ttl.as_secs() as i64).min(entry.session.absolute_expires_at);
        let cookie_exp = (now_unix + cookie_ttl.as_secs() as i64).min(idle_exp);
        if now_unix < entry.session.expires_at {
            let prev_exp = (now_unix + DBSC_ROTATION_GRACE_SECS)
                .min(entry.session.expires_at)
                .min(idle_exp);
            entry.prev_token = Some((entry.token_hash, prev_exp));
        } else {
            entry.prev_token = None;
        }
        entry.token_hash = hash_token(&new_token);
        entry.session.expires_at = cookie_exp;
        entry.session.idle_expires_at = idle_exp;
        entry.session.last_used_at = now_unix;
        Ok((new_token, entry.session.clone()))
    }

    async fn rotate_session(
        &self,
        old_session_id: &str,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
    ) -> Result<(String, Session)> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        let existing = &st
            .sessions
            .get(old_session_id)
            .ok_or(AuthError::NotFound)?
            .session;
        if st.users.get(&existing.user_id).is_none_or(|u| u.disabled)
            || now_unix >= existing.expires_at
            || now_unix >= existing.idle_expires_at
            || now_unix >= existing.absolute_expires_at
        {
            return Err(AuthError::NotFound);
        }
        let mut sess = st
            .sessions
            .remove(old_session_id)
            .ok_or(AuthError::NotFound)?
            .session;
        let new_token = random_token(32);
        let idle_exp = (now_unix + idle_ttl.as_secs() as i64).min(sess.absolute_expires_at);
        let cookie_exp = (now_unix + cookie_ttl.as_secs() as i64).min(idle_exp);
        sess.id = random_token(16);
        sess.csrf_token = random_token(32);
        sess.expires_at = cookie_exp;
        sess.idle_expires_at = idle_exp;
        sess.last_used_at = now_unix;
        st.sessions.insert(
            sess.id.clone(),
            MemSessionEntry {
                token_hash: hash_token(&new_token),
                prev_token: None,
                session: sess.clone(),
            },
        );
        Ok((new_token, sess))
    }

    async fn extend_unbound_session(
        &self,
        session_id: &str,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
    ) -> Result<Option<i64>> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        let Some(entry) = st.sessions.get_mut(session_id) else {
            return Ok(None);
        };
        let sess = &mut entry.session;
        if sess.is_device_bound()
            || now_unix >= sess.expires_at
            || now_unix >= sess.idle_expires_at
            || now_unix >= sess.absolute_expires_at
        {
            return Ok(None);
        }
        let new_idle = (now_unix + idle_ttl.as_secs() as i64).min(sess.absolute_expires_at);
        let new_cookie = (now_unix + cookie_ttl.as_secs() as i64).min(new_idle);
        sess.idle_expires_at = new_idle;
        sess.expires_at = new_cookie;
        sess.last_used_at = now_unix;
        Ok(Some(new_cookie))
    }

    async fn touch_session_idle(
        &self,
        session_id: &str,
        now_unix: i64,
        idle_ttl: Duration,
    ) -> Result<()> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        if let Some(entry) = st.sessions.get_mut(session_id)
            && now_unix < entry.session.idle_expires_at
            && now_unix < entry.session.absolute_expires_at
        {
            entry.session.idle_expires_at =
                (now_unix + idle_ttl.as_secs() as i64).min(entry.session.absolute_expires_at);
            entry.session.last_used_at = now_unix;
        }
        Ok(())
    }

    async fn delete_session(&self, session_id: &str) -> Result<()> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        st.sessions.remove(session_id);
        Ok(())
    }

    async fn delete_expired_sessions(&self, now_unix: i64) -> Result<usize> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        let before = st.sessions.len();
        st.sessions.retain(|_, e| {
            let s = &e.session;
            now_unix < s.absolute_expires_at
                && now_unix < s.idle_expires_at
                && (s.is_device_bound() || now_unix < s.expires_at)
        });
        Ok(before - st.sessions.len())
    }

    async fn delete_user_sessions(&self, user_id: i64) -> Result<usize> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        let before = st.sessions.len();
        st.sessions.retain(|_, e| e.session.user_id != user_id);
        Ok(before - st.sessions.len())
    }

    async fn sessions_by_user(&self, user_id: i64, now_unix: i64) -> Result<Vec<Session>> {
        let st = self.inner.lock().expect("memory store lock poisoned");
        let mut out: Vec<Session> = st
            .sessions
            .values()
            .map(|e| &e.session)
            .filter(|s| {
                s.user_id == user_id
                    && now_unix < s.absolute_expires_at
                    && now_unix < s.idle_expires_at
                    && (s.is_device_bound() || now_unix < s.expires_at)
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    async fn set_session_client(
        &self,
        session_id: &str,
        client_ip: &str,
        user_agent: &str,
    ) -> Result<()> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        if let Some(entry) = st.sessions.get_mut(session_id) {
            entry.session.client_ip = Some(client_ip.to_string()).filter(|v| !v.is_empty());
            entry.session.user_agent = Some(user_agent.to_string()).filter(|v| !v.is_empty());
        }
        Ok(())
    }
}
