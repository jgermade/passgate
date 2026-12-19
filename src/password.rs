use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;

use crate::error::{AuthError, Result};

/// Maximum password length in bytes (protects against hashing DoS).
pub const MAX_PASSWORD_LEN: usize = 128;

/// OWASP-recommended Argon2id parameters (19 MiB, 2 iterations, 1 lane).
fn argon2_instance() -> Argon2<'static> {
    let params = Params::new(19 * 1024, 2, 1, Some(32)).expect("valid Argon2id params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Validate password length against policy bounds.
pub fn validate_password(password: &str, min_len: usize) -> Result<()> {
    let char_len = password.chars().count();
    if char_len < min_len {
        return Err(AuthError::InvalidInput(format!(
            "password must be at least {min_len} characters"
        )));
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(AuthError::InvalidInput(format!(
            "password must be at most {MAX_PASSWORD_LEN} bytes"
        )));
    }
    Ok(())
}

/// Hash `password` using Argon2id with a random 128-bit salt in PHC string format.
pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    argon2_instance()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AuthError::Store(format!("hash password: {e}")))
}

/// Verify `password` against a PHC-formatted Argon2id hash in constant time.
pub fn verify_password(password: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    argon2_instance()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Run a dummy Argon2id verification so invalid-user login attempts take the
/// same time as wrong-password attempts (prevents timing enumeration).
pub fn verify_dummy_password(password: &str) {
    // Valid PHC Argon2id hash for an unguessable dummy value (same params: m=19456,t=2,p=1).
    const DUMMY_PHC: &str = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let _ = verify_password(password, DUMMY_PHC);
}
