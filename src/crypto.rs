use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::ephemeral::EphemeralStore;
use crate::error::{AuthError, Result};

type HmacSha256 = Hmac<Sha256>;

/// Generate `byte_len` cryptographically random bytes encoded as URL-safe base64 (no padding).
pub fn random_token(byte_len: usize) -> String {
    let mut buf = vec![0u8; byte_len];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// SHA-256 digest of `token`, used to store only hashed session tokens at rest.
pub fn hash_token(token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.finalize().into()
}

/// Constant-time equality check for strings (e.g. CSRF tokens).
pub fn ct_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Generate a uniform 6-digit numeric OTP code using rejection sampling over [`OsRng`].
pub fn six_digits() -> String {
    const LIMIT: u32 = 1_000_000;
    const THRESHOLD: u32 = u32::MAX - (u32::MAX % LIMIT);
    loop {
        let v = OsRng.next_u32();
        if v < THRESHOLD {
            return format!("{:06}", v % LIMIT);
        }
    }
}

/// Purpose-bound HMAC-SHA256 signer for short-lived tamper-proof tokens (cookies).
///
/// The `purpose` string is authenticated alongside the payload so a token minted
/// for one flow (e.g. `"email-login"`) can never be replayed as another.
#[derive(Clone)]
pub struct Signer {
    key: Vec<u8>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Envelope<T> {
    exp: i64,
    data: T,
}

impl Signer {
    /// Create a new signer from a secret key (`>= 32` bytes).
    pub fn new(key: Vec<u8>) -> Self {
        Self { key }
    }

    fn mac(&self, purpose: &str, payload: &str) -> Vec<u8> {
        let mut mac = HmacSha256::new_from_slice(&self.key).expect("HMAC accepts any key size");
        mac.update(purpose.as_bytes());
        mac.update(&[0u8]);
        mac.update(payload.as_bytes());
        mac.finalize().into_bytes().to_vec()
    }

    /// Sign `value` for `purpose` valid until `now_unix + ttl`.
    pub fn sign<T: Serialize>(
        &self,
        purpose: &str,
        value: &T,
        now_unix: i64,
        ttl: Duration,
    ) -> String {
        self.sign_until(purpose, value, now_unix + ttl.as_secs() as i64)
    }

    /// Sign `value` for `purpose` valid until Unix timestamp `exp_unix`.
    pub fn sign_until<T: Serialize>(&self, purpose: &str, value: &T, exp_unix: i64) -> String {
        let env = Envelope {
            exp: exp_unix,
            data: value,
        };
        let raw = serde_json::to_vec(&env).expect("envelope serialization is infallible");
        let payload = URL_SAFE_NO_PAD.encode(raw);
        let sig = URL_SAFE_NO_PAD.encode(self.mac(purpose, &payload));
        format!("{payload}.{sig}")
    }

    /// Verify a token's MAC, purpose, and expiration against `now_unix`.
    pub fn verify<T: DeserializeOwned>(
        &self,
        purpose: &str,
        token: &str,
        now_unix: i64,
    ) -> Result<T> {
        let Some((payload, sig_b64)) = token.split_once('.') else {
            return Err(AuthError::InvalidInput("invalid or expired token".into()));
        };
        let sig = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| AuthError::InvalidInput("invalid or expired token".into()))?;
        let expected = self.mac(purpose, payload);
        if !bool::from(sig.ct_eq(&expected)) {
            return Err(AuthError::InvalidInput("invalid or expired token".into()));
        }
        let raw = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| AuthError::InvalidInput("invalid or expired token".into()))?;
        let env: Envelope<T> = serde_json::from_slice(&raw)
            .map_err(|_| AuthError::InvalidInput("invalid or expired token".into()))?;
        if now_unix >= env.exp {
            return Err(AuthError::InvalidInput("invalid or expired token".into()));
        }
        Ok(env.data)
    }
}

/// Single-use nonces, remembered in the [`EphemeralStore`] until they expire.
pub struct NonceSet {
    prefix: &'static str,
}

impl NonceSet {
    /// Nonces kept under `prefix`.
    pub const fn new(prefix: &'static str) -> Self {
        Self { prefix }
    }

    /// Mark `nonce` as used until `expires_unix`. Returns `true` only on first use.
    pub async fn use_once(
        &self,
        eph: &dyn EphemeralStore,
        nonce: &str,
        now_unix: i64,
        expires_unix: i64,
    ) -> Result<bool> {
        let key = format!("{}{nonce}", self.prefix);
        eph.put_new(&key, Vec::new(), now_unix, expires_unix.max(now_unix + 1))
            .await
    }
}
