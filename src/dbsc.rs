use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature as Es256Signature, VerifyingKey as Es256VerifyingKey};
use rsa::pkcs1v15::{Signature as Rs256Signature, VerifyingKey as Rs256VerifyingKey};
use rsa::{BigUint, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::config::AuthConfig;
use crate::crypto::random_token;
use crate::ephemeral::EphemeralStore;
use crate::error::{AuthError, Result};
use crate::store::Session;

const DBSC_CLOCK_SKEW_SECS: i64 = 5 * 60;
/// Maximum consecutive stale/expired-challenge refresh proofs signed by the
/// valid device key before revoking the session. Real browsers only need 1 retry.
pub const DBSC_MAX_CHALLENGE_RETRIES: usize = 3;

/// Error classification for DBSC refresh proof verification.
#[derive(Debug)]
pub enum RefreshProofError {
    /// Signature matched the bound device key, but the challenge (`jti`) was
    /// expired or already consumed (e.g. Chrome's cached challenge on 2nd+ refresh).
    StaleChallenge,
    /// Cryptographic or structural failure (wrong key, bad signature, embedded JWK,
    /// malformed JWT, out-of-range `iat`) -> must revoke session immediately.
    Terminal(AuthError),
}

/// Single-use, expiring DBSC challenges, one per `(kind, target)`, kept in the
/// [`EphemeralStore`] with the count of stale ones answered in a row.
pub struct DbscStore {
    ttl_secs: AtomicU64,
}

/// How long a run of stale challenges is remembered.
const STALE_WINDOW_SECS: i64 = 3600;

fn challenge_key(kind: &str, target: &str) -> String {
    format!("dbsc:{kind}:{target}")
}

fn stale_key(dbsc_id: &str) -> String {
    format!("dbsc-stale:{dbsc_id}")
}

impl DbscStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl_secs: AtomicU64::new(ttl.as_secs()),
        }
    }

    /// Change how long new entries last.
    pub fn set_ttl(&self, ttl: Duration) {
        self.ttl_secs.store(ttl.as_secs(), Ordering::Relaxed);
    }

    /// Issue a fresh single-use challenge for `(kind, target)`, replacing any unused previous one.
    pub async fn issue(
        &self,
        eph: &dyn EphemeralStore,
        kind: &'static str,
        target: &str,
        now_unix: i64,
    ) -> Result<String> {
        let nonce = random_token(32);
        let expires_unix = now_unix + self.ttl_secs.load(Ordering::Relaxed) as i64;
        let value = format!("{expires_unix}:{nonce}").into_bytes();
        eph.put(&challenge_key(kind, target), value, now_unix, expires_unix)
            .await?;
        Ok(nonce)
    }

    /// Verify and burn the challenge of `(kind, target)` if `nonce` is it; another nonce leaves
    /// it as it is.
    pub async fn consume(
        &self,
        eph: &dyn EphemeralStore,
        kind: &'static str,
        target: &str,
        nonce: &str,
        now_unix: i64,
    ) -> Result<bool> {
        if nonce.is_empty() {
            return Ok(false);
        }
        let key = challenge_key(kind, target);
        let Some(raw) = eph.take(&key, now_unix).await? else {
            return Ok(false);
        };
        let raw = String::from_utf8_lossy(&raw).into_owned();
        let Some((expires_unix, held)) = raw
            .split_once(':')
            .and_then(|(exp, held)| Some((exp.parse::<i64>().ok()?, held)))
        else {
            return Ok(false);
        };
        if !crate::crypto::ct_eq(held, nonce) {
            eph.put(&key, raw.clone().into_bytes(), now_unix, expires_unix)
                .await?;
            return Ok(false);
        }
        if kind == "ref" {
            eph.clear(&stale_key(target)).await?;
        }
        Ok(true)
    }

    /// Count one more stale challenge answered for `dbsc_id`, and return how many in a row.
    pub async fn record_stale_challenge(
        &self,
        eph: &dyn EphemeralStore,
        dbsc_id: &str,
        now_unix: i64,
    ) -> Result<usize> {
        let key = stale_key(dbsc_id);
        eph.hit(&key, now_unix, STALE_WINDOW_SECS, usize::MAX)
            .await?;
        eph.hits(&key, now_unix, STALE_WINDOW_SECS).await
    }

    /// Drop any pending challenge for `(kind, target)`.
    pub async fn revoke(
        &self,
        eph: &dyn EphemeralStore,
        kind: &'static str,
        target: &str,
    ) -> Result<()> {
        eph.clear(&challenge_key(kind, target)).await?;
        if kind == "ref" {
            eph.clear(&stale_key(target)).await?;
        }
        Ok(())
    }
}

/// W3C DBSC JSON session instructions returned by register/refresh endpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbscInstructions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<DbscScope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credentials: Option<Vec<DbscCredential>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_refresh_initiators: Vec<String>,
    #[serde(rename = "continue", skip_serializing_if = "Option::is_none")]
    pub continue_session: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbscScope {
    pub origin: String,
    pub include_site: bool,
    pub scope_specification: Vec<DbscScopeRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbscScopeRule {
    #[serde(rename = "type")]
    pub rule_type: String,
    pub domain: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbscCredential {
    #[serde(rename = "type")]
    pub cred_type: String,
    pub name: String,
    pub attributes: String,
}

impl DbscInstructions {
    /// Build active DBSC session instructions for `sess`.
    pub fn active(cfg: &AuthConfig, sess: &Session) -> Self {
        // They must match the session cookie's own attributes.
        let attributes = format!(
            "HttpOnly; {}SameSite={}; Path=/",
            if cfg.secure() { "Secure; " } else { "" },
            if cfg.same_site_strict {
                "Strict"
            } else {
                "Lax"
            }
        );
        Self {
            session_identifier: sess.dbsc_id.clone(),
            refresh_url: Some(cfg.dbsc_refresh_path.clone()),
            scope: Some(DbscScope {
                origin: cfg.origin(),
                include_site: cfg.dbsc_include_site,
                scope_specification: Vec::new(),
            }),
            credentials: Some(vec![DbscCredential {
                cred_type: "cookie".to_string(),
                name: cfg.cookie_names().session,
                attributes,
            }]),
            allowed_refresh_initiators: cfg.dbsc_allowed_refresh_initiators.clone(),
            continue_session: None,
        }
    }

    /// Build a session termination response (`{"continue": false}`).
    pub fn terminate() -> Self {
        Self {
            session_identifier: None,
            refresh_url: None,
            scope: None,
            credentials: None,
            allowed_refresh_initiators: Vec::new(),
            continue_session: Some(false),
        }
    }
}

/// Format the `Secure-Session-Registration` response header value.
pub fn format_registration_header(register_path: &str, challenge: &str) -> String {
    format!("(ES256 RS256);path=\"{register_path}\";challenge=\"{challenge}\"")
}

/// Format the `Secure-Session-Challenge` response header value.
pub fn format_challenge_header(challenge: &str, dbsc_id: &str) -> String {
    format!("\"{challenge}\";id=\"{dbsc_id}\"")
}

/// Parse an RFC 9651 structured-field string (`"..."`) while also accepting
/// unquoted header values (as emitted by some Chromium builds).
pub fn unquote_sf_string(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\'
                && let Some(next) = chars.next()
            {
                out.push(next);
            } else {
                out.push(c);
            }
        }
        return out;
    }
    trimmed.to_string()
}

#[derive(Deserialize)]
struct JwsHeader {
    alg: String,
    #[serde(default)]
    typ: String,
    #[serde(default)]
    jwk: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct DbscClaims {
    jti: String,
    #[serde(default)]
    iat: Option<i64>,
}

#[derive(Serialize, Deserialize)]
struct EcPublicJwk {
    kty: String,
    crv: String,
    x: String,
    y: String,
}

#[derive(Serialize, Deserialize)]
struct RsaPublicJwk {
    kty: String,
    n: String,
    e: String,
}

enum ParsedPublicKey {
    Es256 {
        key: Es256VerifyingKey,
        canonical_jwk: Vec<u8>,
    },
    Rs256 {
        key: Rs256VerifyingKey<Sha256>,
        canonical_jwk: Vec<u8>,
    },
}

fn parse_jwk(alg: &str, val: &serde_json::Value) -> Result<ParsedPublicKey> {
    let obj = val
        .as_object()
        .ok_or_else(|| AuthError::DbscFailed("jwk must be a JSON object".into()))?;
    // Never accept private key parameters in a public JWK.
    for private_param in ["d", "p", "q", "dp", "dq", "qi"] {
        if obj.contains_key(private_param) {
            return Err(AuthError::DbscFailed(
                "jwk must contain only public key parameters".into(),
            ));
        }
    }

    match alg {
        "ES256" => {
            let jwk: EcPublicJwk = serde_json::from_value(val.clone())
                .map_err(|_| AuthError::DbscFailed("invalid ES256 jwk".into()))?;
            if jwk.kty != "EC" || jwk.crv != "P-256" {
                return Err(AuthError::DbscFailed(
                    "ES256 requires an EC P-256 public key".into(),
                ));
            }
            let x = URL_SAFE_NO_PAD
                .decode(&jwk.x)
                .map_err(|_| AuthError::DbscFailed("invalid EC x coordinate".into()))?;
            let y = URL_SAFE_NO_PAD
                .decode(&jwk.y)
                .map_err(|_| AuthError::DbscFailed("invalid EC y coordinate".into()))?;
            if x.len() != 32 || y.len() != 32 {
                return Err(AuthError::DbscFailed(
                    "ES256 coordinates must be 32 bytes each".into(),
                ));
            }
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            let key = Es256VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|_| AuthError::DbscFailed("invalid P-256 public key point".into()))?;
            let canonical_jwk = serde_json::to_vec(&jwk).expect("jwk serialization infallible");
            Ok(ParsedPublicKey::Es256 { key, canonical_jwk })
        }
        "RS256" => {
            let jwk: RsaPublicJwk = serde_json::from_value(val.clone())
                .map_err(|_| AuthError::DbscFailed("invalid RS256 jwk".into()))?;
            if jwk.kty != "RSA" {
                return Err(AuthError::DbscFailed(
                    "RS256 requires an RSA public key".into(),
                ));
            }
            let n_bytes = URL_SAFE_NO_PAD
                .decode(&jwk.n)
                .map_err(|_| AuthError::DbscFailed("invalid RSA modulus".into()))?;
            let e_bytes = URL_SAFE_NO_PAD
                .decode(&jwk.e)
                .map_err(|_| AuthError::DbscFailed("invalid RSA exponent".into()))?;
            let n = BigUint::from_bytes_be(&n_bytes);
            if n.bits() < 2048 {
                return Err(AuthError::DbscFailed(
                    "RS256 requires an RSA key of at least 2048 bits".into(),
                ));
            }
            let e = BigUint::from_bytes_be(&e_bytes);
            let pub_key = RsaPublicKey::new(n, e)
                .map_err(|_| AuthError::DbscFailed("invalid RSA public key".into()))?;
            let key = Rs256VerifyingKey::<Sha256>::new(pub_key);
            let canonical_jwk = serde_json::to_vec(&jwk).expect("jwk serialization infallible");
            Ok(ParsedPublicKey::Rs256 { key, canonical_jwk })
        }
        _ => Err(AuthError::DbscFailed("unsupported algorithm".into())),
    }
}

/// Verified DBSC registration proof output (`alg` + canonical public JWK bytes).
pub struct VerifiedRegistration {
    pub alg: String,
    pub canonical_jwk: Vec<u8>,
}

/// Verify a DBSC registration JWT (`Secure-Session-Response`).
/// Requires `typ: "dbsc+jwt"`, `alg` in `{ES256, RS256}`, embedded public `jwk`,
/// valid self-signature, valid `iat` (if present), and a live single-use registration `jti`.
pub async fn verify_registration_proof(
    store: &DbscStore,
    eph: &dyn EphemeralStore,
    raw_header: &str,
    session_id: &str,
    now_unix: i64,
) -> Result<VerifiedRegistration> {
    let (hdr, signing_input, payload_bytes, sig_bytes) = parse_compact_jws(raw_header)?;
    let jwk_val = hdr
        .jwk
        .as_ref()
        .ok_or_else(|| AuthError::DbscFailed("missing jwk in registration proof".into()))?;
    let parsed = parse_jwk(&hdr.alg, jwk_val)?;
    verify_signature(&parsed, signing_input.as_bytes(), &sig_bytes)?;
    verify_claims(store, eph, "reg", session_id, &payload_bytes, now_unix)
        .await
        .map_err(|e| match e {
            RefreshProofError::StaleChallenge => {
                AuthError::DbscFailed("invalid or expired challenge".into())
            }
            RefreshProofError::Terminal(err) => err,
        })?;
    let canonical_jwk = match parsed {
        ParsedPublicKey::Es256 { canonical_jwk, .. }
        | ParsedPublicKey::Rs256 { canonical_jwk, .. } => canonical_jwk,
    };
    Ok(VerifiedRegistration {
        alg: hdr.alg,
        canonical_jwk,
    })
}

/// Verify a DBSC refresh JWT (`Secure-Session-Response`) against the server-stored public key.
/// Rejects any embedded `jwk`, checks `alg`, signature, `iat`, and single-use refresh `jti`.
/// Returns `Err(RefreshProofError::StaleChallenge)` ONLY after the cryptographic signature
/// matched the stored key.
pub async fn verify_refresh_proof(
    store: &DbscStore,
    eph: &dyn EphemeralStore,
    raw_header: &str,
    dbsc_id: &str,
    stored_alg: &str,
    stored_jwk: &[u8],
    now_unix: i64,
) -> std::result::Result<(), RefreshProofError> {
    let (hdr, signing_input, payload_bytes, sig_bytes) =
        parse_compact_jws(raw_header).map_err(RefreshProofError::Terminal)?;
    if hdr.jwk.is_some() {
        return Err(RefreshProofError::Terminal(AuthError::DbscFailed(
            "unexpected jwk in refresh proof".into(),
        )));
    }
    if !stored_alg.is_empty() && hdr.alg != stored_alg {
        return Err(RefreshProofError::Terminal(AuthError::DbscFailed(
            "algorithm mismatch".into(),
        )));
    }
    let jwk_val: serde_json::Value = serde_json::from_slice(stored_jwk).map_err(|_| {
        RefreshProofError::Terminal(AuthError::DbscFailed("corrupt stored jwk".into()))
    })?;
    let parsed = parse_jwk(&hdr.alg, &jwk_val).map_err(RefreshProofError::Terminal)?;
    verify_signature(&parsed, signing_input.as_bytes(), &sig_bytes)
        .map_err(RefreshProofError::Terminal)?;
    verify_claims(store, eph, "ref", dbsc_id, &payload_bytes, now_unix).await
}

fn parse_compact_jws(raw_header: &str) -> Result<(JwsHeader, String, Vec<u8>, Vec<u8>)> {
    let token = unquote_sf_string(raw_header);
    if token.is_empty() {
        return Err(AuthError::DbscFailed("missing proof".into()));
    }
    let mut parts = token.split('.');
    let (Some(hdr_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(AuthError::DbscFailed("malformed compact JWS".into()));
    };
    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(hdr_b64)
        .map_err(|_| AuthError::DbscFailed("invalid JWS header encoding".into()))?;
    let hdr: JwsHeader = serde_json::from_slice(&hdr_bytes)
        .map_err(|_| AuthError::DbscFailed("invalid JWS header JSON".into()))?;
    if !hdr.typ.eq_ignore_ascii_case("dbsc+jwt") {
        return Err(AuthError::DbscFailed("unexpected jwt typ".into()));
    }
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| AuthError::DbscFailed("invalid JWS payload encoding".into()))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| AuthError::DbscFailed("invalid JWS signature encoding".into()))?;
    Ok((
        hdr,
        format!("{hdr_b64}.{payload_b64}"),
        payload_bytes,
        sig_bytes,
    ))
}

fn verify_signature(key: &ParsedPublicKey, signing_input: &[u8], sig_bytes: &[u8]) -> Result<()> {
    match key {
        ParsedPublicKey::Es256 { key, .. } => {
            let sig = Es256Signature::from_slice(sig_bytes)
                .map_err(|_| AuthError::DbscFailed("invalid ES256 signature format".into()))?;
            key.verify(signing_input, &sig)
                .map_err(|_| AuthError::DbscFailed("invalid ES256 signature".into()))
        }
        ParsedPublicKey::Rs256 { key, .. } => {
            let sig = Rs256Signature::try_from(sig_bytes)
                .map_err(|_| AuthError::DbscFailed("invalid RS256 signature format".into()))?;
            key.verify(signing_input, &sig)
                .map_err(|_| AuthError::DbscFailed("invalid RS256 signature".into()))
        }
    }
}

async fn verify_claims(
    store: &DbscStore,
    eph: &dyn EphemeralStore,
    kind: &'static str,
    target: &str,
    payload_bytes: &[u8],
    now_unix: i64,
) -> std::result::Result<(), RefreshProofError> {
    let claims: DbscClaims = serde_json::from_slice(payload_bytes).map_err(|_| {
        RefreshProofError::Terminal(AuthError::DbscFailed("invalid claims JSON".into()))
    })?;
    if let Some(iat) = claims.iat
        && (iat > now_unix + DBSC_CLOCK_SKEW_SECS || iat < now_unix - DBSC_CLOCK_SKEW_SECS)
    {
        return Err(RefreshProofError::Terminal(AuthError::DbscFailed(
            "iat out of range".into(),
        )));
    }
    let fresh = store
        .consume(eph, kind, target, &claims.jti, now_unix)
        .await
        .map_err(RefreshProofError::Terminal)?;
    if !fresh {
        return Err(RefreshProofError::StaleChallenge);
    }
    Ok(())
}
