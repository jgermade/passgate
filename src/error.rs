use thiserror::Error;

/// Result alias for `authgate` operations.
pub type Result<T> = std::result::Result<T, AuthError>;

/// Errors returned by `authgate` services, stores, and HTTP handlers.
#[derive(Debug, Error)]
pub enum AuthError {
    /// Invalid crate configuration.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// Caller supplied malformed or invalid input.
    #[error("{0}")]
    InvalidInput(String),

    /// Authentication is missing or the session has expired.
    #[error("unauthenticated")]
    Unauthenticated,

    /// Caller is authenticated (or attempting to authenticate) but not permitted.
    #[error("{0}")]
    Forbidden(String),

    /// Sensitive action requires a fresh, single-use passkey step-up assertion.
    #[error("passkey step-up verification required")]
    StepUpRequired,

    /// Requested resource was not found.
    #[error("not found")]
    NotFound,

    /// Resource already exists (duplicate email, credential ID, or DBSC binding).
    #[error("already exists")]
    Conflict,

    /// Too many OTP requests within the rate-limit window.
    #[error("too many requests; try again later")]
    RateLimited,

    /// Email OTP code or flow has expired or exceeded attempt limits.
    #[error("code expired")]
    CodeExpired,

    /// Email OTP code did not match (attempts remain).
    #[error("invalid code")]
    InvalidCode,

    /// DBSC proof verification failed (session was revoked).
    #[error("dbsc verification failed: {0}")]
    DbscFailed(String),

    /// WebAuthn / passkey verification failed.
    #[error("passkey error: {0}")]
    WebAuthn(String),

    /// Mail delivery failed.
    #[error("mailer error: {0}")]
    Mailer(String),

    /// Backing storage failed.
    #[error("store error: {0}")]
    Store(String),
}
