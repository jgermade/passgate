use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::crypto::random_token;

/// HTTP request header carrying the single-use passkey step-up token.
pub const STEP_UP_HEADER: &str = "X-Step-Up-Token";

struct StepUpGrant {
    session_id: String,
    user_id: i64,
    expires_unix: i64,
}

/// Short-lived, single-use passkey step-up token store bound to a rotated session and user.
pub struct StepUpStore {
    grants: Mutex<HashMap<String, StepUpGrant>>,
    ttl_secs: AtomicU64,
}

impl StepUpStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            grants: Mutex::new(HashMap::new()),
            ttl_secs: AtomicU64::new(ttl.as_secs()),
        }
    }

    /// Change how long new entries last.
    pub fn set_ttl(&self, ttl: Duration) {
        self.ttl_secs.store(ttl.as_secs(), Ordering::Relaxed);
    }

    /// Issue a fresh single-use step-up token bound to `(session_id, user_id)`.
    pub fn issue(&self, session_id: &str, user_id: i64, now_unix: i64) -> String {
        let mut grants = self.grants.lock().expect("step-up lock poisoned");
        if grants.len() > 1024 {
            grants.retain(|_, g| now_unix < g.expires_unix);
        }
        let token = random_token(32);
        grants.insert(
            token.clone(),
            StepUpGrant {
                session_id: session_id.to_string(),
                user_id,
                expires_unix: now_unix + self.ttl_secs.load(Ordering::Relaxed) as i64,
            },
        );
        token
    }

    /// Verify and immediately consume `token`. Returns `true` only once, for the
    /// matching session and user, before expiration.
    pub fn consume(&self, token: &str, session_id: &str, user_id: i64, now_unix: i64) -> bool {
        let token = token.trim();
        if token.is_empty() {
            return false;
        }
        let mut grants = self.grants.lock().expect("step-up lock poisoned");
        let Some(g) = grants.remove(token) else {
            return false;
        };
        g.session_id == session_id && g.user_id == user_id && now_unix < g.expires_unix
    }

    /// Drop any unused step-up grants associated with `session_id`.
    pub fn revoke_session(&self, session_id: &str) {
        let mut grants = self.grants.lock().expect("step-up lock poisoned");
        grants.retain(|_, g| g.session_id != session_id);
    }
}
