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

/// An authenticated user account identified by a verified email address.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub webauthn_id: Uuid,
    pub disabled: bool,
    pub created_at: i64,
    pub last_login_at: i64,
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

/// Persistence interface for users, passkeys, and sessions.
///
/// Implement this trait to plug `authgate` into PostgreSQL, MySQL, DynamoDB,
/// or any existing application database. Built-in [`MemoryStore`] and
/// (with feature `sqlite`) [`sqlite::SqliteStore`] are provided out of the box.
#[async_trait]
pub trait AuthStore: Send + Sync {
    /// Return the account for `email`, creating it if it does not exist.
    async fn ensure_user(&self, email: &str, now_unix: i64) -> Result<User>;

    /// Look up a user by ID.
    async fn user_by_id(&self, id: i64) -> Result<User>;

    /// Look up a user by email address.
    async fn user_by_email(&self, email: &str) -> Result<User>;

    /// Look up a user by their WebAuthn user handle.
    async fn user_by_webauthn_id(&self, webauthn_id: Uuid) -> Result<User>;

    /// Disable or re-enable a user. Disabling MUST revoke all of the user's sessions and DBSC keys.
    async fn set_user_disabled(&self, user_id: i64, disabled: bool) -> Result<()>;

    /// Delete a user and cascade-delete their passkeys and sessions/DBSC keys.
    async fn delete_user(&self, user_id: i64) -> Result<()>;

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

    /// Create a new session and return `(secret_cookie_token, session)`.
    /// Implementations MUST store only a cryptographic hash (SHA-256) of the token.
    async fn create_session(
        &self,
        user_id: i64,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
        max_ttl: Duration,
    ) -> Result<(String, Session)>;

    /// Look up a live session by its short-lived cookie token (or previous
    /// token during the brief DBSC rotation grace window).
    /// Must reject disabled users and expired sessions.
    async fn session_by_token(&self, token: &str, now_unix: i64) -> Result<(Session, User)>;

    /// Look up a live session by its public `id`.
    async fn session_by_id(&self, id: &str, now_unix: i64) -> Result<(Session, User)>;

    /// Look up a DBSC-bound session by its `dbsc_id`.
    /// Must succeed even after the short-lived `expires_at` passed, while within `idle_expires_at` and `absolute_expires_at`.
    async fn session_by_dbsc_id(&self, dbsc_id: &str, now_unix: i64) -> Result<(Session, User)>;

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
}

/// Thread-safe in-memory [`AuthStore`] suitable for tests and local prototypes.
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
    passkeys: HashMap<i64, PasskeyRecord>,
    sessions: HashMap<String, MemSessionEntry>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl AuthStore for MemoryStore {
    async fn ensure_user(&self, email: &str, now_unix: i64) -> Result<User> {
        let email = normalize_email(email);
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        if let Some(u) = st.users.values().find(|u| u.email == email) {
            return Ok(u.clone());
        }
        st.next_user_id += 1;
        let u = User {
            id: st.next_user_id,
            email,
            webauthn_id: Uuid::new_v4(),
            disabled: false,
            created_at: now_unix,
            last_login_at: 0,
        };
        st.users.insert(u.id, u.clone());
        Ok(u)
    }

    async fn user_by_id(&self, id: i64) -> Result<User> {
        let st = self.inner.lock().expect("memory store lock poisoned");
        st.users.get(&id).cloned().ok_or(AuthError::NotFound)
    }

    async fn user_by_email(&self, email: &str) -> Result<User> {
        let email = normalize_email(email);
        let st = self.inner.lock().expect("memory store lock poisoned");
        st.users
            .values()
            .find(|u| u.email == email)
            .cloned()
            .ok_or(AuthError::NotFound)
    }

    async fn user_by_webauthn_id(&self, webauthn_id: Uuid) -> Result<User> {
        let st = self.inner.lock().expect("memory store lock poisoned");
        st.users
            .values()
            .find(|u| u.webauthn_id == webauthn_id)
            .cloned()
            .ok_or(AuthError::NotFound)
    }

    async fn set_user_disabled(&self, user_id: i64, disabled: bool) -> Result<()> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        let u = st.users.get_mut(&user_id).ok_or(AuthError::NotFound)?;
        u.disabled = disabled;
        if disabled {
            st.sessions.retain(|_, e| e.session.user_id != user_id);
        }
        Ok(())
    }

    async fn delete_user(&self, user_id: i64) -> Result<()> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        if st.users.remove(&user_id).is_none() {
            return Err(AuthError::NotFound);
        }
        st.passkeys.retain(|_, p| p.user_id != user_id);
        st.sessions.retain(|_, e| e.session.user_id != user_id);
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
        if !st.users.contains_key(&user_id) {
            return Err(AuthError::NotFound);
        }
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

    async fn create_session(
        &self,
        user_id: i64,
        now_unix: i64,
        cookie_ttl: Duration,
        idle_ttl: Duration,
        max_ttl: Duration,
    ) -> Result<(String, Session)> {
        let mut st = self.inner.lock().expect("memory store lock poisoned");
        let u = st.users.get_mut(&user_id).ok_or(AuthError::NotFound)?;
        u.last_login_at = now_unix;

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

    async fn session_by_token(&self, token: &str, now_unix: i64) -> Result<(Session, User)> {
        let target = hash_token(token);
        let st = self.inner.lock().expect("memory store lock poisoned");
        if let Some(entry) = st.sessions.values().find(|e| e.token_hash == target) {
            let user = st
                .users
                .get(&entry.session.user_id)
                .ok_or(AuthError::NotFound)?;
            if user.disabled
                || now_unix >= entry.session.expires_at
                || now_unix >= entry.session.idle_expires_at
                || now_unix >= entry.session.absolute_expires_at
            {
                return Err(AuthError::NotFound);
            }
            return Ok((entry.session.clone(), user.clone()));
        }
        let entry = st
            .sessions
            .values()
            .find(|e| matches!(e.prev_token, Some((h, exp)) if h == target && now_unix < exp))
            .ok_or(AuthError::NotFound)?;
        let user = st
            .users
            .get(&entry.session.user_id)
            .ok_or(AuthError::NotFound)?;
        if user.disabled
            || now_unix >= entry.session.idle_expires_at
            || now_unix >= entry.session.absolute_expires_at
        {
            return Err(AuthError::NotFound);
        }
        let mut sess = entry.session.clone();
        sess.prev_token_used = true;
        Ok((sess, user.clone()))
    }

    async fn session_by_id(&self, id: &str, now_unix: i64) -> Result<(Session, User)> {
        let st = self.inner.lock().expect("memory store lock poisoned");
        let entry = st.sessions.get(id).ok_or(AuthError::NotFound)?;
        let sess = &entry.session;
        let user = st.users.get(&sess.user_id).ok_or(AuthError::NotFound)?;
        if user.disabled
            || now_unix >= sess.idle_expires_at
            || now_unix >= sess.absolute_expires_at
            || (!sess.is_device_bound() && now_unix >= sess.expires_at)
        {
            return Err(AuthError::NotFound);
        }
        Ok((sess.clone(), user.clone()))
    }

    async fn session_by_dbsc_id(&self, dbsc_id: &str, now_unix: i64) -> Result<(Session, User)> {
        if dbsc_id.is_empty() {
            return Err(AuthError::NotFound);
        }
        let st = self.inner.lock().expect("memory store lock poisoned");
        let entry = st
            .sessions
            .values()
            .find(|e| e.session.dbsc_id.as_deref() == Some(dbsc_id))
            .ok_or(AuthError::NotFound)?;
        let sess = &entry.session;
        let user = st.users.get(&sess.user_id).ok_or(AuthError::NotFound)?;
        if user.disabled
            || !sess.is_device_bound()
            || now_unix >= sess.idle_expires_at
            || now_unix >= sess.absolute_expires_at
        {
            return Err(AuthError::NotFound);
        }
        Ok((sess.clone(), user.clone()))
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
}
