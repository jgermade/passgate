use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, Signature as Es256Signature, SigningKey};
use rand::RngCore;
use rand::rngs::OsRng;
use rsa::RsaPrivateKey;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::signature::SignatureEncoding;
use rsa::traits::PublicKeyParts;
use serde_cbor::Value as Cbor;
use sha2::{Digest, Sha256};
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};

use passgate::{
    AuthConfig, AuthError, Clock, DbscRefreshOutcome, Factor, Limit, MemoryMailer, MemoryStore,
    MockClock, PassGate, SessionStore, UserStore,
};

fn test_config(url: &str) -> AuthConfig {
    AuthConfig::new(url, "PassGate Test", vec![0xAB; 32]).expect("valid config")
}

// --- DBSC device simulators (ES256 & RS256) ---

enum DbscTestKey {
    Es256(SigningKey),
    Rs256(Box<RsaPrivateKey>),
}

impl DbscTestKey {
    fn new_es256() -> Self {
        Self::Es256(SigningKey::random(&mut OsRng))
    }

    fn new_rs256() -> Self {
        Self::Rs256(Box::new(
            RsaPrivateKey::new(&mut OsRng, 2048).expect("rsa keygen"),
        ))
    }

    fn sign_proof(&self, challenge: &str, include_jwk: bool, now_unix: i64) -> String {
        let (alg, jwk) = match self {
            Self::Es256(sk) => {
                let pt = sk.verifying_key().to_encoded_point(false);
                let x = URL_SAFE_NO_PAD.encode(pt.x().expect("x"));
                let y = URL_SAFE_NO_PAD.encode(pt.y().expect("y"));
                (
                    "ES256",
                    serde_json::json!({ "kty": "EC", "crv": "P-256", "x": x, "y": y }),
                )
            }
            Self::Rs256(sk) => {
                let pub_key = sk.to_public_key();
                let n = URL_SAFE_NO_PAD.encode(pub_key.n().to_bytes_be());
                let e = URL_SAFE_NO_PAD.encode(pub_key.e().to_bytes_be());
                ("RS256", serde_json::json!({ "kty": "RSA", "n": n, "e": e }))
            }
        };

        let header = if include_jwk {
            serde_json::json!({ "alg": alg, "typ": "dbsc+jwt", "jwk": jwk })
        } else {
            serde_json::json!({ "alg": alg, "typ": "dbsc+jwt" })
        };
        let payload = serde_json::json!({ "jti": challenge, "iat": now_unix });
        let hdr_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let pay_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let input = format!("{hdr_b64}.{pay_b64}");

        let sig_bytes: Vec<u8> = match self {
            Self::Es256(sk) => {
                let sig: Es256Signature = sk.sign(input.as_bytes());
                sig.to_bytes().to_vec()
            }
            Self::Rs256(sk) => {
                let signer = RsaSigningKey::<Sha256>::new((**sk).clone());
                signer.sign(input.as_bytes()).to_vec()
            }
        };
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig_bytes))
    }
}

fn extract_reg_challenge(header: &str) -> String {
    let marker = "challenge=\"";
    let start = header.find(marker).expect("challenge param") + marker.len();
    let end = header[start..].find('"').expect("closing quote") + start;
    header[start..end].to_string()
}

fn extract_refresh_challenge(header: &str) -> String {
    let start = header.find('"').expect("opening quote") + 1;
    let end = header[start..].find('"').expect("closing quote") + start;
    header[start..end].to_string()
}

// --- Software WebAuthn authenticator (ES256, "none" attestation) ---

struct SoftAuthenticator {
    sk: SigningKey,
    cred_id: Vec<u8>,
    user_handle: Vec<u8>,
    rp_id: String,
    counter: u32,
}

impl SoftAuthenticator {
    fn new() -> Self {
        let mut cred_id = vec![0u8; 16];
        OsRng.fill_bytes(&mut cred_id);
        Self {
            sk: SigningKey::random(&mut OsRng),
            cred_id,
            user_handle: Vec::new(),
            rp_id: String::new(),
            counter: 0,
        }
    }

    fn auth_data(&self, flags: u8, attested: &[u8]) -> Vec<u8> {
        let rp_hash: [u8; 32] = Sha256::digest(self.rp_id.as_bytes()).into();
        let mut out = Vec::with_capacity(37 + attested.len());
        out.extend_from_slice(&rp_hash);
        out.push(flags);
        out.extend_from_slice(&self.counter.to_be_bytes());
        out.extend_from_slice(attested);
        out
    }

    fn create(
        &mut self,
        options_json: &serde_json::Value,
        origin: &str,
    ) -> RegisterPublicKeyCredential {
        let pk = &options_json["publicKey"];
        let challenge = pk["challenge"].as_str().expect("challenge");
        self.rp_id = pk["rp"]["id"].as_str().expect("rp.id").to_string();
        self.user_handle = URL_SAFE_NO_PAD
            .decode(pk["user"]["id"].as_str().expect("user.id"))
            .expect("decode user.id");

        let pt = self.sk.verifying_key().to_encoded_point(false);
        let mut cose_map = BTreeMap::new();
        cose_map.insert(Cbor::Integer(1), Cbor::Integer(2)); // kty: EC2
        cose_map.insert(Cbor::Integer(3), Cbor::Integer(-7)); // alg: ES256
        cose_map.insert(Cbor::Integer(-1), Cbor::Integer(1)); // crv: P-256
        cose_map.insert(Cbor::Integer(-2), Cbor::Bytes(pt.x().unwrap().to_vec()));
        cose_map.insert(Cbor::Integer(-3), Cbor::Bytes(pt.y().unwrap().to_vec()));
        let cose = serde_cbor::to_vec(&Cbor::Map(cose_map)).unwrap();

        let mut attested = Vec::new();
        attested.extend_from_slice(&[0u8; 16]); // AAGUID
        attested.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
        attested.extend_from_slice(&self.cred_id);
        attested.extend_from_slice(&cose);

        let mut att_obj = BTreeMap::new();
        att_obj.insert(Cbor::Text("fmt".into()), Cbor::Text("none".into()));
        att_obj.insert(Cbor::Text("attStmt".into()), Cbor::Map(BTreeMap::new()));
        // UP (0x01) | UV (0x04) | AT (0x40) | BE (0x08) | BS (0x10)
        att_obj.insert(
            Cbor::Text("authData".into()),
            Cbor::Bytes(self.auth_data(0x45, &attested)),
        );
        let att_bytes = serde_cbor::to_vec(&Cbor::Map(att_obj)).unwrap();

        let client_data = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": origin,
            "crossOrigin": false,
        }))
        .unwrap();

        let id_b64 = URL_SAFE_NO_PAD.encode(&self.cred_id);
        let payload = serde_json::json!({
            "id": id_b64,
            "rawId": id_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data),
                "attestationObject": URL_SAFE_NO_PAD.encode(&att_bytes),
            },
            "extensions": {},
        });
        serde_json::from_value(payload).expect("valid RegisterPublicKeyCredential")
    }

    fn get(
        &mut self,
        options_json: &serde_json::Value,
        origin: &str,
        flags: u8,
    ) -> PublicKeyCredential {
        self.counter += 1;
        let challenge = options_json["publicKey"]["challenge"]
            .as_str()
            .expect("challenge");
        let client_data = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": origin,
            "crossOrigin": false,
        }))
        .unwrap();
        let auth_data = self.auth_data(flags, &[]);
        let cd_hash: [u8; 32] = Sha256::digest(&client_data).into();
        let mut to_sign = Vec::with_capacity(auth_data.len() + 32);
        to_sign.extend_from_slice(&auth_data);
        to_sign.extend_from_slice(&cd_hash);
        let sig: DerSignature = self.sk.sign(&to_sign);

        let id_b64 = URL_SAFE_NO_PAD.encode(&self.cred_id);
        let payload = serde_json::json!({
            "id": id_b64,
            "rawId": id_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data),
                "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
                "signature": URL_SAFE_NO_PAD.encode(sig.as_bytes()),
                "userHandle": URL_SAFE_NO_PAD.encode(&self.user_handle),
            },
            "extensions": {},
        });
        serde_json::from_value(payload).expect("valid PublicKeyCredential")
    }
}

#[test]
fn config_validation_and_host_prefix() {
    let https = test_config("https://app.example.com");
    assert!(https.secure());
    assert_eq!(https.cookie_names().session, "__Host-passgate");
    assert_eq!(https.cookie_names().step_up, "__Host-passgate-stepup");

    let http = test_config("http://localhost:8080");
    assert!(!http.secure());
    assert_eq!(http.cookie_names().session, "passgate");

    let mut bad = test_config("https://app.example.com");
    bad.session_cookie_ttl = Duration::from_secs(60);
    assert!(bad.validate().is_err());

    let mut bad2 = test_config("https://app.example.com");
    bad2.session_cookie_ttl = Duration::from_secs(15 * 60);
    assert!(bad2.validate().is_err());

    assert!(AuthConfig::new("https://app.example.com", "App", vec![1; 16]).is_err());
}

#[tokio::test]
async fn email_otp_login_and_anti_enumeration() {
    let clock = Arc::new(MockClock::now());
    let store = Arc::new(MemoryStore::new());
    let mailer = Arc::new(MemoryMailer::new());
    let auth = PassGate::new(
        test_config("https://app.example.com"),
        store,
        mailer.clone(),
    )
    .unwrap()
    .with_clock(clock.clone())
    .with_email_policy(|email| email.ends_with("@example.com"));

    // Disallowed address produces identical response without sending email.
    let (email, flow_denied) = auth
        .start_email_login("intruder@evil.org", "1.2.3.4", None)
        .await
        .unwrap();
    assert_eq!(email, "intruder@evil.org");
    assert!(mailer.last().is_none());
    assert!(matches!(
        auth.finish_email_login(&flow_denied, "123456", None).await,
        Err(AuthError::CodeExpired)
    ));

    // Allowed address gets a 6-digit OTP; wrong code rejected; right code works once.
    let (_, flow) = auth
        .start_email_login("Alice@Example.com", "1.2.3.4", None)
        .await
        .unwrap();
    let code = mailer.last().expect("email sent").code;
    assert_eq!(code.len(), 6);
    assert!(matches!(
        auth.finish_email_login(&flow, "000000", None).await,
        Err(AuthError::InvalidCode)
    ));
    let started = auth
        .finish_email_login(&flow, &code, None)
        .await
        .expect("valid OTP");
    assert_eq!(started.user.email, "alice@example.com");
    assert!(started.dbsc_registration_header.is_some());

    // Single-use: replaying the code fails.
    assert!(matches!(
        auth.finish_email_login(&flow, &code, None).await,
        Err(AuthError::CodeExpired)
    ));
}

#[tokio::test]
async fn dbsc_es256_and_rs256_lifecycle_and_stolen_cookie_revocation() {
    for (name, key_fn) in [
        ("ES256", DbscTestKey::new_es256 as fn() -> DbscTestKey),
        ("RS256", DbscTestKey::new_rs256 as fn() -> DbscTestKey),
    ] {
        let clock = Arc::new(MockClock::now());
        let store = Arc::new(MemoryStore::new());
        let mailer = Arc::new(MemoryMailer::new());
        let auth = PassGate::new(
            test_config("https://app.example.com"),
            store.clone(),
            mailer,
        )
        .unwrap()
        .with_clock(clock.clone());

        let user = store
            .create_user(
                Some("alice@example.com"),
                None,
                clock.now_unix(),
                clock.now_unix(),
            )
            .await
            .unwrap();
        let started = auth.start_session(&user, None).await.unwrap();
        let reg_challenge =
            extract_reg_challenge(started.dbsc_registration_header.as_deref().unwrap());

        let dev = key_fn();
        let reg_proof = dev.sign_proof(&reg_challenge, true, clock.now_unix());
        let (cookie_after_reg, bound_sess, inst) = auth
            .dbsc_register(&started.cookie_token, &reg_proof)
            .await
            .unwrap_or_else(|e| panic!("{name} register failed: {e}"));
        let dbsc_id = inst.session_identifier.clone().expect("dbsc id");
        assert!(bound_sess.is_device_bound());

        // Pre-bind token remains accepted during the 30s overlap grace window
        // so concurrent in-flight SPA requests do not fail mid-registration.
        let (grace_sess, _) = auth
            .authenticate_cookie(&started.cookie_token)
            .await
            .expect("pre-bind token valid during grace window");
        assert!(grace_sess.prev_token_used);
        assert!(!grace_sess.cookie_extended);

        // Active requests on a DBSC-bound session do NOT slide the short cookie.
        clock.advance(Duration::from_secs(7 * 60));
        assert!(
            auth.authenticate_cookie(&started.cookie_token)
                .await
                .is_err()
        );
        let (mid_sess, _) = auth
            .authenticate_cookie(&cookie_after_reg)
            .await
            .expect("bound cookie valid at 7m");
        assert!(!mid_sess.cookie_extended);

        // Short cookie expires after 10 minutes (7m + 4m = 11m).
        clock.advance(Duration::from_secs(4 * 60));
        assert!(matches!(
            auth.authenticate_cookie(&cookie_after_reg).await,
            Err(AuthError::Unauthenticated)
        ));

        // Step 1: refresh without proof -> challenge.
        let challenge_hdr = match auth.dbsc_refresh(&dbsc_id, None).await.unwrap() {
            DbscRefreshOutcome::Challenge { header_value } => header_value,
            other => panic!("{name}: expected challenge, got {other:?}"),
        };
        let challenge = extract_refresh_challenge(&challenge_hdr);

        // Step 2: refresh with valid signed proof -> fresh short cookie.
        let proof = dev.sign_proof(&challenge, false, clock.now_unix());
        let (refreshed_cookie, _) = match auth.dbsc_refresh(&dbsc_id, Some(&proof)).await.unwrap() {
            DbscRefreshOutcome::Refreshed {
                cookie_token,
                session,
                ..
            } => (cookie_token, session),
            other => panic!("{name}: expected refreshed, got {other:?}"),
        };
        assert!(auth.authenticate_cookie(&refreshed_cookie).await.is_ok());

        // Proactive 2nd refresh at t=8m: browser presents its cached previous
        // challenge first -> server rejects with fresh challenge (no cookie),
        // then accepts proof signed over the fresh challenge and preserves a
        // 30s grace window for in-flight requests carrying the prior cookie.
        clock.advance(Duration::from_secs(8 * 60));
        let stale_proof = dev.sign_proof(&challenge, false, clock.now_unix());
        let fresh_ch = match auth
            .dbsc_refresh(&dbsc_id, Some(&stale_proof))
            .await
            .unwrap()
        {
            DbscRefreshOutcome::Challenge { header_value } => {
                extract_refresh_challenge(&header_value)
            }
            other => panic!("{name}: expected fresh challenge on stale cached jti, got {other:?}"),
        };
        let (second_cookie, _) = match auth
            .dbsc_refresh(
                &dbsc_id,
                Some(&dev.sign_proof(&fresh_ch, false, clock.now_unix())),
            )
            .await
            .unwrap()
        {
            DbscRefreshOutcome::Refreshed {
                cookie_token,
                session,
                ..
            } => (cookie_token, session),
            other => panic!("{name}: expected 2nd refresh success, got {other:?}"),
        };
        let (prev_ok, _) = auth
            .authenticate_cookie(&refreshed_cookie)
            .await
            .expect("pre-refresh token accepted during 30s grace window");
        assert!(prev_ok.prev_token_used);
        assert!(auth.authenticate_cookie(&second_cookie).await.is_ok());

        // Replaying stale challenges past the retry bound (> 3) revokes the session + key.
        let replay_proof = dev.sign_proof(&fresh_ch, false, clock.now_unix());
        for _ in 0..3 {
            assert!(matches!(
                auth.dbsc_refresh(&dbsc_id, Some(&replay_proof))
                    .await
                    .unwrap(),
                DbscRefreshOutcome::Challenge { .. }
            ));
        }
        let replay = auth
            .dbsc_refresh(&dbsc_id, Some(&replay_proof))
            .await
            .unwrap();
        assert!(matches!(replay, DbscRefreshOutcome::Terminated { .. }));
        assert!(
            store
                .session_by_dbsc_id(&dbsc_id, clock.now_unix())
                .await
                .is_err()
        );
        assert!(auth.authenticate_cookie(&second_cookie).await.is_err());
    }
}

#[tokio::test]
async fn dbsc_wrong_key_and_expired_challenge_revoke_session_and_non_dbsc_short_expiry() {
    let clock = Arc::new(MockClock::now());
    let store = Arc::new(MemoryStore::new());
    let mailer = Arc::new(MemoryMailer::new());
    let cfg = test_config("https://app.example.com");
    assert_eq!(cfg.session_idle_ttl, Duration::from_secs(24 * 60 * 60));
    assert_eq!(cfg.session_max_ttl, Duration::from_secs(7 * 24 * 60 * 60));
    let auth = PassGate::new(cfg, store.clone(), mailer)
        .unwrap()
        .with_clock(clock.clone());
    let user = store
        .create_user(
            Some("alice@example.com"),
            None,
            clock.now_unix(),
            clock.now_unix(),
        )
        .await
        .unwrap();

    // 1a) Idle non-DBSC session expires after 10m of inactivity.
    let plain = auth.start_session(&user, None).await.unwrap();
    assert!(auth.authenticate_cookie(&plain.cookie_token).await.is_ok());
    clock.advance(Duration::from_secs(11 * 60));
    assert!(auth.authenticate_cookie(&plain.cookie_token).await.is_err());

    // 1b) Active non-DBSC session slides on activity past 10m, but still
    // hard-expires at the 7d absolute ceiling.
    let active_plain = auth.start_session(&user, None).await.unwrap();
    for step in 1..=1679 {
        clock.advance(Duration::from_secs(6 * 60));
        let (sess, _) = auth
            .authenticate_cookie(&active_plain.cookie_token)
            .await
            .unwrap_or_else(|e| panic!("active non-DBSC failed at step {step}: {e}"));
        assert!(sess.cookie_extended);
    }
    clock.advance(Duration::from_secs(7 * 60));
    assert!(
        auth.authenticate_cookie(&active_plain.cookie_token)
            .await
            .is_err()
    );

    // 2) Stolen DBSC cookie signed with attacker's key revokes the session & deletes public key.
    let s1 = auth.start_session(&user, None).await.unwrap();
    let victim = DbscTestKey::new_es256();
    let reg_ch = extract_reg_challenge(s1.dbsc_registration_header.as_deref().unwrap());
    let (_, _, inst) = auth
        .dbsc_register(
            &s1.cookie_token,
            &victim.sign_proof(&reg_ch, true, clock.now_unix()),
        )
        .await
        .unwrap();
    let dbsc_id = inst.session_identifier.unwrap();
    let ch_hdr = match auth.dbsc_refresh(&dbsc_id, None).await.unwrap() {
        DbscRefreshOutcome::Challenge { header_value } => header_value,
        _ => panic!("expected challenge"),
    };
    let ch = extract_refresh_challenge(&ch_hdr);
    let attacker = DbscTestKey::new_es256();
    let outcome = auth
        .dbsc_refresh(
            &dbsc_id,
            Some(&attacker.sign_proof(&ch, false, clock.now_unix())),
        )
        .await
        .unwrap();
    assert!(matches!(outcome, DbscRefreshOutcome::Terminated { .. }));
    assert!(
        store
            .session_by_dbsc_id(&dbsc_id, clock.now_unix())
            .await
            .is_err()
    );

    // 3) Expired challenge (> 2m) is rejected (no cookie) and revokes after > 3 stale attempts.
    let s2 = auth.start_session(&user, None).await.unwrap();
    let reg_ch2 = extract_reg_challenge(s2.dbsc_registration_header.as_deref().unwrap());
    let (_, _, inst2) = auth
        .dbsc_register(
            &s2.cookie_token,
            &victim.sign_proof(&reg_ch2, true, clock.now_unix()),
        )
        .await
        .unwrap();
    let dbsc_id2 = inst2.session_identifier.unwrap();
    let ch2 = match auth.dbsc_refresh(&dbsc_id2, None).await.unwrap() {
        DbscRefreshOutcome::Challenge { header_value } => extract_refresh_challenge(&header_value),
        _ => panic!("expected challenge"),
    };
    clock.advance(Duration::from_secs(3 * 60));
    for _ in 0..3 {
        let outcome = auth
            .dbsc_refresh(
                &dbsc_id2,
                Some(&victim.sign_proof(&ch2, false, clock.now_unix())),
            )
            .await
            .unwrap();
        assert!(matches!(outcome, DbscRefreshOutcome::Challenge { .. }));
    }
    let outcome2 = auth
        .dbsc_refresh(
            &dbsc_id2,
            Some(&victim.sign_proof(&ch2, false, clock.now_unix())),
        )
        .await
        .unwrap();
    assert!(matches!(outcome2, DbscRefreshOutcome::Terminated { .. }));
    assert!(
        store
            .session_by_dbsc_id(&dbsc_id2, clock.now_unix())
            .await
            .is_err()
    );

    // 4) Hard 7d absolute ceiling stops DBSC refresh even while active (within 24h idle).
    let s3 = auth.start_session(&user, None).await.unwrap();
    let reg_ch3 = extract_reg_challenge(s3.dbsc_registration_header.as_deref().unwrap());
    let (_, _, inst3) = auth
        .dbsc_register(
            &s3.cookie_token,
            &victim.sign_proof(&reg_ch3, true, clock.now_unix()),
        )
        .await
        .unwrap();
    let dbsc_id3 = inst3.session_identifier.unwrap();
    for _ in 0..13 {
        clock.advance(Duration::from_secs(12 * 60 * 60));
        let ch = match auth.dbsc_refresh(&dbsc_id3, None).await.unwrap() {
            DbscRefreshOutcome::Challenge { header_value } => {
                extract_refresh_challenge(&header_value)
            }
            other => panic!("expected challenge within 7d, got {other:?}"),
        };
        let res = auth
            .dbsc_refresh(
                &dbsc_id3,
                Some(&victim.sign_proof(&ch, false, clock.now_unix())),
            )
            .await
            .unwrap();
        assert!(matches!(res, DbscRefreshOutcome::Refreshed { .. }));
    }
    clock.advance(Duration::from_secs(13 * 60 * 60));
    let past_max = auth.dbsc_refresh(&dbsc_id3, None).await.unwrap();
    assert!(matches!(past_max, DbscRefreshOutcome::Terminated { .. }));
}

#[tokio::test]
async fn passkey_registration_login_step_up_and_rotation() {
    let clock = Arc::new(MockClock::now());
    let store = Arc::new(MemoryStore::new());
    let mailer = Arc::new(MemoryMailer::new());
    let origin = "https://app.example.com";
    let auth = PassGate::new(test_config(origin), store.clone(), mailer)
        .unwrap()
        .with_clock(clock.clone());

    let user = store
        .create_user(
            Some("alice@example.com"),
            None,
            clock.now_unix(),
            clock.now_unix(),
        )
        .await
        .unwrap();
    let started = auth.start_session(&user, None).await.unwrap();
    let dev = DbscTestKey::new_es256();
    let reg_ch = extract_reg_challenge(started.dbsc_registration_header.as_deref().unwrap());
    let (cookie_bound, sess_bound, _) = auth
        .dbsc_register(
            &started.cookie_token,
            &dev.sign_proof(&reg_ch, true, clock.now_unix()),
        )
        .await
        .unwrap();

    // Without passkeys, step-up allows onboarding.
    assert!(auth.verify_step_up(&sess_bound, &user, None).await.is_ok());

    // Register a passkey -> rotates session ID, cookie token, and CSRF while preserving DBSC ID.
    let (opts, reg_cookie) = auth.begin_passkey_register(&user).await.unwrap();
    // Sign-in names no credential, so it must be a discoverable one.
    let selection = &serde_json::to_value(&opts).unwrap()["publicKey"]["authenticatorSelection"];
    assert_eq!(selection["residentKey"], "required");
    assert_eq!(selection["requireResidentKey"], true);
    let opts_val = serde_json::to_value(&opts).unwrap();
    let mut soft = SoftAuthenticator::new();
    let cred = soft.create(&opts_val, origin);
    let (pk_rec, cookie_after_pk, sess_after_pk) = auth
        .finish_passkey_register(&sess_bound, &user, &reg_cookie, "Laptop", &cred)
        .await
        .unwrap();
    assert_eq!(pk_rec.name, "Laptop");
    assert_ne!(sess_after_pk.id, sess_bound.id);
    assert_ne!(sess_after_pk.csrf_token, sess_bound.csrf_token);
    assert_ne!(cookie_after_pk, cookie_bound);
    assert_eq!(sess_after_pk.dbsc_id, sess_bound.dbsc_id);

    // Now step-up is required!
    assert!(matches!(
        auth.verify_step_up(&sess_after_pk, &user, None).await,
        Err(AuthError::StepUpRequired)
    ));

    // Step-up without UV (0x01 UP only) MUST fail.
    let (su_opts, su_cookie_bad) = auth.begin_step_up(&user).await.unwrap();
    let bad_assert = soft.get(&serde_json::to_value(&su_opts).unwrap(), origin, 0x01);
    assert!(
        auth.finish_step_up(&sess_after_pk, &user, &su_cookie_bad, &bad_assert)
            .await
            .is_err()
    );

    // Valid UV step-up (0x05 UP|UV) rotates session ID + CSRF and returns a single-use token.
    let (su_opts2, su_cookie) = auth.begin_step_up(&user).await.unwrap();
    let good_assert = soft.get(&serde_json::to_value(&su_opts2).unwrap(), origin, 0x05);
    let step_up = auth
        .finish_step_up(&sess_after_pk, &user, &su_cookie, &good_assert)
        .await
        .unwrap();
    assert_ne!(step_up.session.id, sess_after_pk.id);
    assert_ne!(step_up.session.csrf_token, sess_after_pk.csrf_token);
    assert_eq!(step_up.session.dbsc_id, sess_bound.dbsc_id);

    // Token works once, then replay is rejected.
    assert!(
        auth.verify_step_up(&step_up.session, &user, Some(&step_up.step_up_token))
            .await
            .is_ok()
    );
    assert!(matches!(
        auth.verify_step_up(&step_up.session, &user, Some(&step_up.step_up_token))
            .await,
        Err(AuthError::StepUpRequired)
    ));

    // Discoverable passkey login works on a new browser, and rejects wrong origins.
    let (login_opts, login_cookie) = auth.begin_passkey_login().await.unwrap();
    let wrong_origin = soft.get(
        &serde_json::to_value(&login_opts).unwrap(),
        "https://evil.example.com",
        0x05,
    );
    assert!(
        auth.finish_passkey_login(&login_cookie, &wrong_origin, None)
            .await
            .is_err()
    );

    let (login_opts2, login_cookie2) = auth.begin_passkey_login().await.unwrap();
    let ok_login = soft.get(&serde_json::to_value(&login_opts2).unwrap(), origin, 0x05);
    let logged_in = auth
        .finish_passkey_login(&login_cookie2, &ok_login, None)
        .await
        .unwrap();
    assert_eq!(logged_in.user.id, user.id);
}

// Users kept in one store (an application's own table, say), credentials and sessions in
// another, joined with `Stores`: sign-in, sessions and disabling work across them.
#[tokio::test]
async fn stores_join_users_with_sessions_kept_elsewhere() {
    use passgate::Stores;
    let clock = Arc::new(MockClock::from_unix(1_700_000_000));
    let users = MemoryStore::new();
    let user = users
        .create_user(Some("zoe@example.com"), None, 1_700_000_000, 1_700_000_000)
        .await
        .unwrap();
    let store = Arc::new(Stores::new(users, MemoryStore::new(), MemoryStore::new()));
    let cfg = AuthConfig::new("https://app.example.com", "App", vec![7u8; 32]).unwrap();
    let auth = PassGate::new(cfg, store.clone(), Arc::new(MemoryMailer::default()))
        .unwrap()
        .with_clock(clock.clone());

    let started = auth.start_session(&user, None).await.unwrap();
    let (_, signed_in) = auth
        .authenticate_cookie(&started.cookie_token)
        .await
        .unwrap();
    assert_eq!(signed_in.id, user.id);

    // The application disables its user: refused from the next request.
    store.users.set_user_disabled(user.id, true).unwrap();
    assert!(
        auth.authenticate_cookie(&started.cookie_token)
            .await
            .is_err()
    );
    // It deletes them: passgate forgets their sessions and credentials.
    auth.forget_user(user.id).await.unwrap();
    assert_eq!(
        store.sessions.delete_user_sessions(user.id).await.unwrap(),
        0
    );
}

#[tokio::test]
async fn rate_limits_come_from_the_config() {
    let mut cfg = test_config("https://app.example.com");
    cfg.rate_limits.codes_per_email = Limit::new(2, Duration::from_secs(60));
    cfg.rate_limits.code_attempts = 2;
    let mailer = Arc::new(MemoryMailer::new());
    let auth = PassGate::new(cfg, Arc::new(MemoryStore::new()), mailer.clone()).unwrap();

    // Two codes per address, then refused.
    auth.start_email_login("a@example.com", "1.1.1.1", None)
        .await
        .unwrap();
    let (_, flow) = auth
        .start_email_login("a@example.com", "2.2.2.2", None)
        .await
        .unwrap();
    assert!(matches!(
        auth.start_email_login("a@example.com", "3.3.3.3", None)
            .await,
        Err(AuthError::RateLimited)
    ));
    // Two wrong guesses burn the code.
    let code = mailer.last().unwrap().code;
    assert!(matches!(
        auth.finish_email_login(&flow, "000000", None).await,
        Err(AuthError::InvalidCode)
    ));
    assert!(matches!(
        auth.finish_email_login(&flow, "000001", None).await,
        Err(AuthError::CodeExpired)
    ));
    assert!(matches!(
        auth.finish_email_login(&flow, &code, None).await,
        Err(AuthError::CodeExpired)
    ));

    let mut bad = test_config("https://app.example.com");
    bad.rate_limits.totp_failures = Limit::new(0, Duration::from_secs(60));
    assert!(matches!(bad.validate(), Err(AuthError::InvalidConfig(_))));
}

#[tokio::test]
async fn only_accounts_the_application_created_sign_in() {
    let mut cfg = test_config("https://app.example.com");
    cfg.auto_create_users = false;
    let store = Arc::new(MemoryStore::new());
    let mailer = Arc::new(MemoryMailer::new());
    let auth = PassGate::new(cfg, store.clone(), mailer.clone()).unwrap();

    // An unknown address is answered as a known one, but gets no code and no account.
    let (email, flow) = auth
        .start_email_login("stranger@example.com", "1.1.1.1", None)
        .await
        .unwrap();
    assert_eq!(email, "stranger@example.com");
    assert!(mailer.last().is_none());
    assert!(
        auth.finish_email_login(&flow, "123456", None)
            .await
            .is_err()
    );
    assert!(matches!(
        store.user_by_email("stranger@example.com").await,
        Err(AuthError::NotFound)
    ));

    // An account the application created signs in.
    let user = store
        .create_user(Some("invited@example.com"), None, 0, 0)
        .await
        .unwrap();
    let (_, flow) = auth
        .start_email_login("invited@example.com", "1.1.1.1", None)
        .await
        .unwrap();
    let code = mailer.last().expect("code sent").code;
    let started = auth.finish_email_login(&flow, &code, None).await.unwrap();
    assert_eq!(started.user.id, user.id);
    // The code proved the address.
    assert!(started.user.email_verified());
}

#[tokio::test]
async fn email_changes_only_once_the_new_address_confirms() {
    let store = Arc::new(MemoryStore::new());
    let mailer = Arc::new(MemoryMailer::new());
    let auth = PassGate::new(
        test_config("https://app.example.com"),
        store.clone(),
        mailer.clone(),
    )
    .unwrap();
    let user = store
        .create_user(Some("old@example.com"), None, 1, 1)
        .await
        .unwrap();
    let taken = store
        .create_user(Some("taken@example.com"), None, 1, 1)
        .await
        .unwrap();
    let started = auth.start_session(&user, None).await.unwrap();
    let sess = started.session.clone();

    // Bad, same and taken addresses are refused before any code goes out.
    assert!(matches!(
        auth.start_email_change(&user, "nope", "1.1.1.1", None)
            .await,
        Err(AuthError::InvalidInput(_))
    ));
    assert!(matches!(
        auth.start_email_change(&user, "Old@Example.com", "1.1.1.1", None)
            .await,
        Err(AuthError::InvalidInput(_))
    ));
    assert!(matches!(
        auth.start_email_change(&user, "taken@example.com", "1.1.1.1", None)
            .await,
        Err(AuthError::Conflict)
    ));
    assert!(mailer.last().is_none());

    let (email, flow) = auth
        .start_email_change(&user, " New@Example.com ", "1.1.1.1", Some("es"))
        .await
        .unwrap();
    assert_eq!(email, "new@example.com");
    let sent = mailer.last().expect("code sent");
    assert_eq!(sent.to, "new@example.com");
    assert_eq!(sent.purpose, passgate::CodePurpose::ChangeEmail);
    assert_eq!(sent.locale.as_deref(), Some("es"));
    assert_eq!(sent.user_id, Some(user.id));
    // Nothing changes until the code comes back.
    assert_eq!(
        store.user_by_id(user.id).await.unwrap().email,
        "old@example.com"
    );

    // Another account cannot use the flow; a wrong code does not change it.
    assert!(matches!(
        auth.finish_email_change(&sess, &taken, &flow, &sent.code)
            .await,
        Err(AuthError::CodeExpired)
    ));
    assert!(matches!(
        auth.finish_email_change(&sess, &user, &flow, "000000")
            .await,
        Err(AuthError::InvalidCode)
    ));

    let (token, rotated, updated) = auth
        .finish_email_change(&sess, &user, &flow, &sent.code)
        .await
        .unwrap();
    assert_eq!(updated.email, "new@example.com");
    assert!(updated.email_verified());
    assert_ne!(rotated.id, sess.id);
    assert!(auth.authenticate_cookie(&token).await.is_ok());
    assert!(
        auth.authenticate_cookie(&started.cookie_token)
            .await
            .is_err()
    );
    assert!(store.user_by_email("old@example.com").await.is_err());
    assert_eq!(
        store.user_by_email("new@example.com").await.unwrap().id,
        user.id
    );

    // The store refuses an address another account has.
    assert!(matches!(
        store.set_user_email(user.id, "taken@example.com", 1).await,
        Err(AuthError::Conflict)
    ));
}

#[tokio::test]
async fn reconfigure_takes_effect_without_a_restart() {
    let store = Arc::new(MemoryStore::new());
    let mailer = Arc::new(MemoryMailer::new());
    let cfg = test_config("https://app.example.com");
    let auth = PassGate::new(cfg.clone(), store.clone(), mailer.clone()).unwrap();
    assert!(auth.passkeys_enabled());

    // Tighter limits apply to the next request.
    let mut next = cfg.clone();
    next.rate_limits.codes_per_email = Limit {
        max: 1,
        window: Duration::from_secs(60),
    };
    next.passkeys_enabled = false;
    next.cookie_base_name = "acct".into();
    auth.reconfigure(next.clone()).unwrap();
    assert!(!auth.passkeys_enabled());
    assert_eq!(auth.config().cookie_names().session, "__Host-acct");
    auth.start_email_login("a@example.com", "1.1.1.1", None)
        .await
        .unwrap();
    assert!(matches!(
        auth.start_email_login("a@example.com", "2.2.2.2", None)
            .await,
        Err(AuthError::RateLimited)
    ));
    assert!(matches!(
        auth.begin_passkey_login().await,
        Err(AuthError::NotFound)
    ));

    // The secret stays; an invalid configuration changes nothing.
    let mut other_secret = next.clone();
    other_secret.secret = vec![9u8; 32];
    assert!(matches!(
        auth.reconfigure(other_secret),
        Err(AuthError::InvalidConfig(_))
    ));
    let mut invalid = next.clone();
    invalid.primary_factors.clear();
    assert!(auth.reconfigure(invalid).is_err());
    assert_eq!(auth.config().cookie_names().session, "__Host-acct");

    // Passkeys back on.
    auth.reconfigure(cfg).unwrap();
    assert!(auth.passkeys_enabled());
    assert!(auth.begin_passkey_login().await.is_ok());
}

#[tokio::test]
async fn tokens_of_the_application_s_own() {
    let clock = Arc::new(MockClock::from_unix(1_700_000_000));
    let auth = PassGate::new(
        test_config("https://app.example.com"),
        Arc::new(MemoryStore::new()),
        Arc::new(MemoryMailer::new()),
    )
    .unwrap()
    .with_clock(clock.clone());
    let tok = auth.sign_token("invite", &"a@example.com", Duration::from_secs(60));
    let email: String = auth.verify_token("invite", &tok).unwrap();
    assert_eq!(email, "a@example.com");
    assert!(auth.verify_token::<String>("media", &tok).is_err());
    // A token the app signs under one of passgate's purposes is not passgate's.
    let forged = auth.sign_token(
        "email-login",
        &serde_json::json!({"flow_id": "x", "email": "a@example.com"}),
        Duration::from_secs(60),
    );
    assert!(
        auth.finish_email_login(&forged, "123456", None)
            .await
            .is_err()
    );
    clock.advance(Duration::from_secs(61));
    assert!(auth.verify_token::<String>("invite", &tok).is_err());
}

#[tokio::test]
async fn step_up_by_email_code() {
    let store = Arc::new(MemoryStore::new());
    let mailer = Arc::new(MemoryMailer::new());
    let mut cfg = test_config("https://app.example.com");
    cfg.step_up_factors = vec![Factor::EmailOtp];
    let auth = PassGate::new(cfg, store.clone(), mailer.clone()).unwrap();
    let user = store
        .create_user(Some("ana@example.com"), None, 1, 1)
        .await
        .unwrap();
    let other = store
        .create_user(Some("bo@example.com"), None, 1, 1)
        .await
        .unwrap();
    let unverified = store
        .create_user(Some("cy@example.com"), None, 0, 1)
        .await
        .unwrap();
    let sess = auth.start_session(&user, None).await.unwrap().session;
    let other_sess = auth.start_session(&user, None).await.unwrap().session;

    // A verified address counts as enrolled: sensitive actions now ask for a step-up.
    assert_eq!(
        auth.available_step_up_factors(&user).await.unwrap(),
        vec![Factor::EmailOtp]
    );
    assert!(matches!(
        auth.verify_step_up(&sess, &user, None).await,
        Err(AuthError::StepUpRequired)
    ));
    // An unverified one does not: no code goes to an address nobody confirmed.
    assert!(
        auth.available_step_up_factors(&unverified)
            .await
            .unwrap()
            .is_empty()
    );
    let unverified_sess = auth.start_session(&unverified, None).await.unwrap().session;
    assert!(matches!(
        auth.start_step_up_email(&unverified_sess, &unverified, "1.1.1.1", None)
            .await,
        Err(AuthError::Forbidden(_))
    ));

    let (email, flow) = auth
        .start_step_up_email(&sess, &user, "1.1.1.1", Some("es"))
        .await
        .unwrap();
    assert_eq!(email, "ana@example.com");
    let sent = mailer.last().expect("code sent");
    assert_eq!(sent.to, "ana@example.com");
    assert_eq!(sent.purpose, passgate::CodePurpose::StepUp);
    assert_eq!(sent.locale.as_deref(), Some("es"));

    // The flow belongs to this user and this session.
    assert!(matches!(
        auth.finish_step_up_email(&sess, &other, &flow, &sent.code)
            .await,
        Err(AuthError::Unauthenticated)
    ));
    assert!(matches!(
        auth.finish_step_up_email(&other_sess, &user, &flow, &sent.code)
            .await,
        Err(AuthError::Unauthenticated)
    ));
    assert!(matches!(
        auth.finish_step_up_email(&sess, &user, &flow, "000000")
            .await,
        Err(AuthError::InvalidCode)
    ));

    let res = auth
        .finish_step_up_email(&sess, &user, &flow, &sent.code)
        .await
        .unwrap();
    assert_ne!(res.session.id, sess.id, "the session rotates");
    // The code is single-use.
    assert!(matches!(
        auth.finish_step_up_email(&res.session, &user, &flow, &sent.code)
            .await,
        Err(AuthError::Unauthenticated | AuthError::CodeExpired)
    ));
    // The token passes once, on the rotated session.
    auth.verify_step_up(&res.session, &user, Some(&res.step_up_token))
        .await
        .unwrap();
    assert!(matches!(
        auth.verify_step_up(&res.session, &user, Some(&res.step_up_token))
            .await,
        Err(AuthError::StepUpRequired)
    ));

    // Not configured, it is not offered.
    let plain = PassGate::new(
        test_config("https://app.example.com"),
        store.clone(),
        mailer.clone(),
    )
    .unwrap();
    assert!(matches!(
        plain
            .start_step_up_email(&sess, &user, "1.1.1.1", None)
            .await,
        Err(AuthError::NotFound)
    ));
}

async fn api_keys_on<S: passgate::AuthStore + 'static>(store: Arc<S>) {
    use passgate::{AuthEvent, Credential, CredentialChange};
    use std::sync::Mutex;

    let clock = Arc::new(MockClock::from_unix(1_700_000_000));
    let mut cfg = test_config("https://app.example.com");
    cfg.api_keys = true;
    cfg.api_key_prefix = "jbk_".into();
    let heard: Arc<Mutex<Vec<AuthEvent>>> = Arc::default();
    let log = heard.clone();
    let auth = PassGate::new(cfg, store.clone(), Arc::new(MemoryMailer::new()))
        .unwrap()
        .with_clock(clock.clone())
        .on_event(move |e| log.lock().unwrap().push(e.clone()));
    let ana = store
        .create_user(Some("ana@example.com"), None, 1, 1)
        .await
        .unwrap();
    let bo = store
        .create_user(Some("bo@example.com"), None, 1, 1)
        .await
        .unwrap();

    // Made, shown once: its prefix, a hint to tell it apart, its scopes in order, no expiry.
    let scopes = vec!["library:write".to_string(), "library:read".to_string()];
    let (key, rec) = auth
        .create_api_key(&ana, " backup script ", &scopes, None)
        .await
        .unwrap();
    assert!(key.starts_with("jbk_") && key.len() > 40, "{key}");
    assert_eq!(rec.name, "backup script");
    assert!(key.starts_with(&rec.hint) && rec.hint.len() == 10);
    assert_eq!(rec.scopes, vec!["library:read", "library:write"]);
    assert_eq!((rec.expires_at, rec.last_used_at), (0, 0));
    assert_eq!(
        heard.lock().unwrap().pop(),
        Some(AuthEvent::CredentialChanged {
            user_id: ana.id,
            credential: Credential::ApiKey,
            change: CredentialChange::Added,
            credential_id: Some(rec.id),
        })
    );

    // It acts for Ana, within its scopes; its use noted, at most once a minute.
    let (found, user) = auth.authenticate_api_key(&key).await.unwrap();
    assert_eq!((found.id, user.id), (rec.id, ana.id));
    assert!(found.allows("library:read") && !found.allows("people:write"));
    assert_eq!(found.last_used_at, clock.now_unix());
    clock.advance(Duration::from_secs(30));
    auth.authenticate_api_key(&key).await.unwrap();
    assert_eq!(
        auth.list_api_keys(&ana).await.unwrap()[0].last_used_at,
        clock.now_unix() - 30
    );
    // A key never shows in a list; nor in its record.
    assert!(!format!("{:?}", auth.list_api_keys(&ana).await.unwrap()).contains(&key));

    // Wrong, foreign-prefixed or altered keys do not work.
    for bad in [
        "jbk_nope".to_string(),
        key.replacen("jbk_", "pgk_", 1),
        format!("{key}x"),
    ] {
        assert!(matches!(
            auth.authenticate_api_key(&bad).await,
            Err(AuthError::Unauthenticated)
        ));
    }

    // One with no scopes reaches whatever its user may; one with a lifetime ends.
    let (full, full_rec) = auth
        .create_api_key(&ana, "phone", &[], Some(Duration::from_secs(3600)))
        .await
        .unwrap();
    assert!(full_rec.allows("anything") && full_rec.expires_at == clock.now_unix() + 3600);
    clock.advance(Duration::from_secs(3601));
    assert!(matches!(
        auth.authenticate_api_key(&full).await,
        Err(AuthError::Unauthenticated)
    ));

    // Bad names and scopes are refused.
    for (name, scopes) in [
        ("", vec![]),
        ("x", vec!["Library".to_string()]),
        ("x", vec!["a b".to_string()]),
    ] {
        assert!(matches!(
            auth.create_api_key(&ana, name, &scopes, None).await,
            Err(AuthError::InvalidInput(_))
        ));
    }

    // Bo cannot revoke Ana's key; Ana can, and it stops working.
    assert!(matches!(
        auth.revoke_api_key(&bo, rec.id).await,
        Err(AuthError::NotFound)
    ));
    assert!(auth.list_api_keys(&bo).await.unwrap().is_empty());
    auth.revoke_api_key(&ana, rec.id).await.unwrap();
    assert!(matches!(
        auth.authenticate_api_key(&key).await,
        Err(AuthError::Unauthenticated)
    ));
    assert_eq!(auth.list_api_keys(&ana).await.unwrap().len(), 1);

    // Forgetting a user takes their keys too.
    let (bo_key, _) = auth.create_api_key(&bo, "cli", &[], None).await.unwrap();
    auth.forget_user(bo.id).await.unwrap();
    assert!(auth.authenticate_api_key(&bo_key).await.is_err());

    // With API keys off, none is made or works.
    let mut off = test_config("https://app.example.com");
    off.api_key_prefix = "jbk_".into();
    let plain = PassGate::new(off, store.clone(), Arc::new(MemoryMailer::new())).unwrap();
    assert!(matches!(
        plain.create_api_key(&ana, "x", &[], None).await,
        Err(AuthError::NotFound)
    ));
    let (live, _) = auth.create_api_key(&ana, "live", &[], None).await.unwrap();
    assert!(plain.authenticate_api_key(&live).await.is_err());
}

#[tokio::test]
async fn api_keys_made_used_and_revoked() {
    api_keys_on(Arc::new(MemoryStore::new())).await;
    #[cfg(feature = "sqlite")]
    {
        let sqlite = passgate::SqliteStore::open_in_memory().unwrap();
        api_keys_on(Arc::new(passgate::Stores::new(
            MemoryStore::new(),
            sqlite.clone(),
            sqlite,
        )))
        .await;
    }
}

#[test]
fn api_key_prefix_is_checked() {
    let mut cfg = test_config("https://app.example.com");
    for bad in ["", "Bad_", "a-b", "seventeen_chars__"] {
        cfg.api_key_prefix = bad.into();
        assert!(cfg.validate().is_err(), "{bad}");
    }
    cfg.api_key_prefix = "jb_live_".into();
    cfg.validate().unwrap();
}
