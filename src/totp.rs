use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::crypto::hash_token;
use crate::error::{AuthError, Result};

type HmacSha1 = Hmac<Sha1>;

/// Standard TOTP time-step interval (RFC 6238: 30 seconds).
pub const TOTP_PERIOD_SECS: i64 = 30;
/// Number of decimal digits in TOTP codes.
pub const TOTP_DIGITS: u32 = 6;
/// Allowed clock skew in steps (±1 = ±30 s).
pub const TOTP_SKEW_STEPS: i64 = 1;
/// Number of single-use recovery codes issued when confirming TOTP.
pub const TOTP_RECOVERY_CODE_COUNT: usize = 8;

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const ENC_VERSION_V1: u8 = 1;

/// Generate a fresh 20-byte (160-bit) CSPRNG TOTP secret.
pub fn generate_secret() -> Vec<u8> {
    let mut buf = vec![0u8; 20];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// Encode bytes as RFC 4648 Base32 (uppercase, no padding).
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;
    for &b in data {
        buffer = (buffer << 8) | u32::from(b);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1F) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1F) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

/// Decode RFC 4648 Base32 (case-insensitive, ignores spaces/hyphens/padding).
pub fn base32_decode(input: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;
    for ch in input.bytes() {
        if ch == b'=' || ch == b' ' || ch == b'-' {
            continue;
        }
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a',
            b'2'..=b'7' => ch - b'2' + 26,
            _ => return Err(AuthError::InvalidInput("invalid base32 TOTP secret".into())),
        };
        buffer = (buffer << 5) | u32::from(val);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }
    Ok(out)
}

/// Compute the 6-digit RFC 6238 TOTP code for `secret` at `step` (`unix_secs / 30`).
pub fn totp_at_step(secret: &[u8], step: i64) -> String {
    let counter = (step as u64).to_be_bytes();
    let mut mac =
        <HmacSha1 as Mac>::new_from_slice(secret).expect("HMAC-SHA1 accepts any key size");
    mac.update(&counter);
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let bin_code = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let code = bin_code % 10u32.pow(TOTP_DIGITS);
    format!("{code:06}")
}

/// Normalize a user-supplied 6-digit TOTP code (strips spaces and hyphens).
pub fn normalize_totp_code(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if cleaned.len() == 6 && cleaned.bytes().all(|b| b.is_ascii_digit()) {
        Some(cleaned)
    } else {
        None
    }
}

/// Verify a 6-digit TOTP code at `now_unix` within `±TOTP_SKEW_STEPS`, rejecting
/// any time step `<= last_step` to prevent replay within the 30-second window.
/// Returns `Some(matched_step)` on match.
pub fn verify_totp_code(
    secret: &[u8],
    raw_code: &str,
    now_unix: i64,
    last_step: i64,
) -> Option<i64> {
    let code = normalize_totp_code(raw_code)?;
    let current_step = now_unix.div_euclid(TOTP_PERIOD_SECS);
    let mut matched: Option<i64> = None;
    for delta in -TOTP_SKEW_STEPS..=TOTP_SKEW_STEPS {
        let step = current_step + delta;
        if step <= last_step {
            continue;
        }
        let expected = totp_at_step(secret, step);
        if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) && matched.is_none() {
            matched = Some(step);
        }
    }
    matched
}

/// Build an `otpauth://totp/...` provisioning URI for authenticator apps / QR codes.
pub fn otpauth_uri(issuer: &str, account: &str, secret: &[u8]) -> String {
    let b32 = base32_encode(secret);
    let enc_issuer = pct_encode(issuer);
    let enc_account = pct_encode(account);
    format!(
        "otpauth://totp/{enc_issuer}:{enc_account}?secret={b32}&issuer={enc_issuer}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECS}"
    )
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Generate `count` human-friendly single-use recovery codes (`XXXX-XXXX`) and
/// their SHA-256 hex hashes for storage.
pub fn generate_recovery_codes(count: usize) -> (Vec<String>, Vec<String>) {
    let mut plain = Vec::with_capacity(count);
    let mut hashes = Vec::with_capacity(count);
    for _ in 0..count {
        let mut raw = [0u8; 5]; // 40 bits -> 8 base32 chars
        OsRng.fill_bytes(&mut raw);
        let b32 = base32_encode(&raw);
        let code = format!("{}-{}", &b32[..4], &b32[4..8]);
        hashes.push(hash_recovery_code(&code));
        plain.push(code);
    }
    (plain, hashes)
}

/// Canonical SHA-256 hex digest of a recovery code (case-insensitive, ignores spaces/hyphens).
pub fn hash_recovery_code(raw: &str) -> String {
    let norm: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let digest = hash_token(&norm);
    hex_encode(&digest)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Derive a 256-bit AES-GCM key from the service secret for encrypting TOTP secrets at rest.
fn derive_totp_key(app_secret: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"passgate-totp-key-v1\0");
    h.update(app_secret);
    h.finalize().into()
}

/// Encrypt a raw TOTP secret using AES-256-GCM (`v1 || 12-byte nonce || ciphertext+tag`).
pub fn encrypt_secret(app_secret: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let key = derive_totp_key(app_secret);
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| AuthError::Store(format!("init totp cipher: {e}")))?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(&Nonce::from(nonce_bytes), plaintext)
        .map_err(|e| AuthError::Store(format!("encrypt totp secret: {e}")))?;
    let mut out = Vec::with_capacity(1 + 12 + ct.len());
    out.push(ENC_VERSION_V1);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a TOTP secret produced by [`encrypt_secret`].
pub fn decrypt_secret(app_secret: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < 1 + 12 + 16 || blob[0] != ENC_VERSION_V1 {
        return Err(AuthError::Store("corrupted encrypted TOTP secret".into()));
    }
    let key = derive_totp_key(app_secret);
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| AuthError::Store(format!("init totp cipher: {e}")))?;
    let nonce_bytes: [u8; 12] = blob[1..13]
        .try_into()
        .map_err(|_| AuthError::Store("corrupted encrypted TOTP secret".into()))?;
    cipher
        .decrypt(&Nonce::from(nonce_bytes), &blob[13..])
        .map_err(|_| AuthError::Store("failed to decrypt TOTP secret".into()))
}

/// Sliding-window rate limiter for password and TOTP login attempts.
pub struct AttemptLimiter {
    window_secs: AtomicI64,
    max_attempts: AtomicUsize,
    hits: Mutex<HashMap<String, Vec<i64>>>,
}

impl AttemptLimiter {
    pub fn new(max_attempts: usize, window_secs: i64) -> Self {
        Self {
            window_secs: AtomicI64::new(window_secs),
            max_attempts: AtomicUsize::new(max_attempts),
            hits: Mutex::new(HashMap::new()),
        }
    }

    /// Change the limit; attempts already counted keep counting.
    pub fn set_limit(&self, max_attempts: usize, window_secs: i64) {
        self.max_attempts.store(max_attempts, Ordering::Relaxed);
        self.window_secs.store(window_secs, Ordering::Relaxed);
    }

    /// Returns `true` if `key` is currently under the failure threshold.
    pub fn is_allowed(&self, key: &str, now_unix: i64) -> bool {
        let mut map = self.hits.lock().expect("limiter lock poisoned");
        let cutoff = now_unix - self.window_secs.load(Ordering::Relaxed);
        let Some(entries) = map.get_mut(key) else {
            return true;
        };
        entries.retain(|&t| t > cutoff);
        entries.len() < self.max_attempts.load(Ordering::Relaxed)
    }

    /// Record a failed attempt for `key`.
    pub fn record_failure(&self, key: &str, now_unix: i64) {
        let mut map = self.hits.lock().expect("limiter lock poisoned");
        let cutoff = now_unix - self.window_secs.load(Ordering::Relaxed);
        if map.len() > 2048 {
            map.retain(|_, v| {
                v.retain(|&t| t > cutoff);
                !v.is_empty()
            });
        }
        let entries = map.entry(key.to_string()).or_default();
        entries.retain(|&t| t > cutoff);
        entries.push(now_unix);
    }

    /// Reset failure counter for `key` on successful authentication.
    pub fn reset(&self, key: &str) {
        let mut map = self.hits.lock().expect("limiter lock poisoned");
        map.remove(key);
    }
}
