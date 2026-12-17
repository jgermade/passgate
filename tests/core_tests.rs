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

use authgate::{
    AuthConfig, AuthError, AuthGate, AuthStore, Clock, DbscRefreshOutcome, MemoryMailer,
    MemoryStore, MockClock,
};

fn test_config(url: &str) -> AuthConfig {
    AuthConfig::new(url, "AuthGate Test", vec![0xAB; 32]).expect("valid config")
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
    assert_eq!(https.cookie_names().session, "__Host-authgate");
    assert_eq!(https.cookie_names().step_up, "__Host-authgate-stepup");

    let http = test_config("http://localhost:8080");
    assert!(!http.secure());
    assert_eq!(http.cookie_names().session, "authgate");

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
    let auth = AuthGate::new(
        test_config("https://app.example.com"),
        store,
        mailer.clone(),
    )
    .unwrap()
    .with_clock(clock.clone())
    .with_email_policy(|email| email.ends_with("@example.com"));

    // Disallowed address produces identical response without sending email.
    let (email, flow_denied) = auth
        .start_email_login("intruder@evil.org", "1.2.3.4")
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
        .start_email_login("Alice@Example.com", "1.2.3.4")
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
        let auth = AuthGate::new(
            test_config("https://app.example.com"),
            store.clone(),
            mailer,
        )
        .unwrap()
        .with_clock(clock.clone());

        let user = store
            .ensure_user("alice@example.com", clock.now_unix())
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

        // Short cookie expires after 10 minutes.
        clock.advance(Duration::from_secs(11 * 60));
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

        // Replaying the same proof/challenge MUST be rejected AND revoke the session + key.
        let replay = auth.dbsc_refresh(&dbsc_id, Some(&proof)).await.unwrap();
        assert!(matches!(replay, DbscRefreshOutcome::Terminated { .. }));
        assert!(
            store
                .session_by_dbsc_id(&dbsc_id, clock.now_unix())
                .await
                .is_err()
        );
        assert!(auth.authenticate_cookie(&refreshed_cookie).await.is_err());
    }
}

#[tokio::test]
async fn dbsc_wrong_key_and_expired_challenge_revoke_session_and_non_dbsc_short_expiry() {
    let clock = Arc::new(MockClock::now());
    let store = Arc::new(MemoryStore::new());
    let mailer = Arc::new(MemoryMailer::new());
    let auth = AuthGate::new(
        test_config("https://app.example.com"),
        store.clone(),
        mailer,
    )
    .unwrap()
    .with_clock(clock.clone());
    let user = store
        .ensure_user("alice@example.com", clock.now_unix())
        .await
        .unwrap();

    // 1) Non-DBSC session works within 10m and expires after 10m.
    let plain = auth.start_session(&user, None).await.unwrap();
    assert!(auth.authenticate_cookie(&plain.cookie_token).await.is_ok());
    clock.advance(Duration::from_secs(11 * 60));
    assert!(auth.authenticate_cookie(&plain.cookie_token).await.is_err());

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

    // 3) Expired challenge (> 2m) revokes the session.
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

    // 4) Hard 12h absolute ceiling stops DBSC refresh even while active.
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
    for _ in 0..23 {
        clock.advance(Duration::from_secs(30 * 60));
        let ch = match auth.dbsc_refresh(&dbsc_id3, None).await.unwrap() {
            DbscRefreshOutcome::Challenge { header_value } => {
                extract_refresh_challenge(&header_value)
            }
            other => panic!("expected challenge within 12h, got {other:?}"),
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
    clock.advance(Duration::from_secs(31 * 60));
    let past_max = auth.dbsc_refresh(&dbsc_id3, None).await.unwrap();
    assert!(matches!(past_max, DbscRefreshOutcome::Terminated { .. }));
}

#[tokio::test]
async fn passkey_registration_login_step_up_and_rotation() {
    let clock = Arc::new(MockClock::now());
    let store = Arc::new(MemoryStore::new());
    let mailer = Arc::new(MemoryMailer::new());
    let origin = "https://app.example.com";
    let auth = AuthGate::new(test_config(origin), store.clone(), mailer)
        .unwrap()
        .with_clock(clock.clone());

    let user = store
        .ensure_user("alice@example.com", clock.now_unix())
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
    let (login_opts, login_cookie) = auth.begin_passkey_login().unwrap();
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

    let (login_opts2, login_cookie2) = auth.begin_passkey_login().unwrap();
    let ok_login = soft.get(&serde_json::to_value(&login_opts2).unwrap(), origin, 0x05);
    let logged_in = auth
        .finish_passkey_login(&login_cookie2, &ok_login, None)
        .await
        .unwrap();
    assert_eq!(logged_in.user.id, user.id);
}
