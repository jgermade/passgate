use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::crypto::random_token;
use crate::ephemeral::EphemeralStore;
use crate::error::Result;

/// HTTP request header carrying the single-use passkey step-up token.
pub const STEP_UP_HEADER: &str = "X-Step-Up-Token";

/// Short-lived, single-use step-up tokens, each bound to a rotated session and its user, kept in
/// the [`EphemeralStore`] (one per session: a session rotates on each step-up).
pub struct StepUpStore {
    ttl_secs: AtomicU64,
}

impl StepUpStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl_secs: AtomicU64::new(ttl.as_secs()),
        }
    }

    /// Change how long new entries last.
    pub fn set_ttl(&self, ttl: Duration) {
        self.ttl_secs.store(ttl.as_secs(), Ordering::Relaxed);
    }

    /// Issue a fresh single-use step-up token bound to `(session_id, user_id)`.
    pub async fn issue(
        &self,
        eph: &dyn EphemeralStore,
        session_id: &str,
        user_id: i64,
        now_unix: i64,
    ) -> Result<String> {
        let token = random_token(32);
        let expires_unix = now_unix + self.ttl_secs.load(Ordering::Relaxed) as i64;
        let grant = format!("{user_id}:{session_id}").into_bytes();
        eph.put(&grant_key(&token), grant, now_unix, expires_unix)
            .await?;
        eph.put(
            &session_key(session_id),
            token.clone().into_bytes(),
            now_unix,
            expires_unix,
        )
        .await?;
        Ok(token)
    }

    /// Verify and immediately consume `token`. Returns `true` only once, for the
    /// matching session and user, before expiration.
    pub async fn consume(
        &self,
        eph: &dyn EphemeralStore,
        token: &str,
        session_id: &str,
        user_id: i64,
        now_unix: i64,
    ) -> Result<bool> {
        let token = token.trim();
        if token.is_empty() {
            return Ok(false);
        }
        let Some(grant) = eph.take(&grant_key(token), now_unix).await? else {
            return Ok(false);
        };
        let ok = grant == format!("{user_id}:{session_id}").into_bytes();
        if ok {
            eph.clear(&session_key(session_id)).await?;
        }
        Ok(ok)
    }

    /// Drop any unused step-up grant of `session_id`.
    pub async fn revoke_session(&self, eph: &dyn EphemeralStore, session_id: &str) -> Result<()> {
        // Taken with no expiry check that matters: anything there is dropped.
        if let Some(token) = eph.take(&session_key(session_id), i64::MIN).await? {
            eph.clear(&grant_key(&String::from_utf8_lossy(&token)))
                .await?;
        }
        Ok(())
    }
}

fn grant_key(token: &str) -> String {
    format!("stepup:{token}")
}

fn session_key(session_id: &str) -> String {
    format!("stepup-of:{session_id}")
}
