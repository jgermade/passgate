//! What happened, told to the application as it happens: [`AuthEvent`], through the hook given
//! to [`PassGate::on_event`](crate::PassGate::on_event). An audit log, a "new sign-in" email,
//! an alert on repeated failures or a metrics counter are the application's to build on it.

use std::sync::Arc;

use serde::Serialize;

use crate::config::Factor;

/// A hook receiving every [`AuthEvent`]. It runs inline, after the change it tells of is stored
/// and before the call that made it returns: keep it quick and hand slow work (email, a remote
/// log) to a task of its own. It cannot fail the call nor change its outcome.
pub type EventHook = Arc<dyn Fn(&AuthEvent) + Send + Sync>;

/// Something passgate did for a user, as [`EventHook`] receives it. Serialized with its kind in
/// `"event"` (`"signed_in"`, `"sign_in_failed"`, …) and its fields beside it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[non_exhaustive]
pub enum AuthEvent {
    /// A sign-in finished: a session was started for the user with `factors` (the primary
    /// first, then the second factor if one was asked for).
    SignedIn {
        user_id: i64,
        /// The new session's ID (it changes as the session rotates).
        session_id: String,
        factors: Vec<Factor>,
        /// A native client's bearer session rather than a browser's cookie.
        bearer: bool,
    },
    /// A known user's sign-in was refused at `factor`: a wrong password or code. Attempts at
    /// accounts that do not exist tell of no one, and are not reported.
    SignInFailed { user_id: i64, factor: Factor },
    /// One of the user's sessions ended before its time. A session replaced by a new sign-in
    /// from the same browser, or traded for a bearer one, is not reported.
    SessionEnded {
        user_id: i64,
        session_id: String,
        reason: SessionEnd,
    },
    /// One of the user's credentials was added, changed, removed or used up.
    CredentialChanged {
        user_id: i64,
        credential: Credential,
        change: CredentialChange,
        /// The passkey's or API key's ID, for [`Credential::Passkey`] and [`Credential::ApiKey`].
        #[serde(skip_serializing_if = "Option::is_none")]
        credential_id: Option<i64>,
    },
    /// The user proved themselves again with `factor` (step-up) in the session `session_id`
    /// (the rotated one, which the step-up token is bound to).
    SteppedUp {
        user_id: i64,
        session_id: String,
        factor: Factor,
    },
}

impl AuthEvent {
    /// The user the event is about.
    pub fn user_id(&self) -> i64 {
        match self {
            AuthEvent::SignedIn { user_id, .. }
            | AuthEvent::SignInFailed { user_id, .. }
            | AuthEvent::SessionEnded { user_id, .. }
            | AuthEvent::CredentialChanged { user_id, .. }
            | AuthEvent::SteppedUp { user_id, .. } => *user_id,
        }
    }
}

/// Why a session ended ([`AuthEvent::SessionEnded`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SessionEnd {
    /// Its own user signed out of it ([`PassGate::revoke_session`](crate::PassGate::revoke_session),
    /// the bundled sign-out).
    SignedOut,
    /// Revoked from elsewhere: from the user's list of sessions, "everywhere else", or every
    /// session at once ([`PassGate::revoke_all_sessions`](crate::PassGate::revoke_all_sessions),
    /// as when the application disables someone).
    Revoked,
    /// A device-bound session (DBSC) whose device could not prove its key: ended for safety.
    DeviceProofFailed,
}

/// Which credential ([`AuthEvent::CredentialChanged`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Credential {
    Password,
    Totp,
    /// A TOTP recovery code (used up when it signs someone in).
    RecoveryCode,
    Passkey,
    /// The account's email address (changed with a code to the new one).
    Email,
    /// An API key ([`PassGate::create_api_key`](crate::PassGate::create_api_key)).
    ApiKey,
}

/// What happened to it ([`AuthEvent::CredentialChanged`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CredentialChange {
    Added,
    Changed,
    Removed,
    /// Spent: a recovery code works once.
    Used,
}
