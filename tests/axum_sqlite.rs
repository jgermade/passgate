#![cfg(all(feature = "axum", feature = "sqlite"))]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::header::{COOKIE, ORIGIN, SET_COOKIE};
use axum::http::{Request, StatusCode};
use axum::routing::post;
use axum::{Extension, Json, Router, middleware};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, Signature as Es256Signature, SigningKey};
use rand::RngCore;
use rand::rngs::OsRng;
use serde_cbor::Value as Cbor;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use passgate::axum::{Authenticated, require_step_up, require_user};
use passgate::{
    AuthConfig, Clock, MemoryMailer, MockClock, PassGate, STEP_UP_HEADER, SessionStore, UserStore,
};

const ORIGIN_URL: &str = "https://app.example.com";

#[derive(Default)]
struct CookieJar {
    cookies: HashMap<String, String>,
}

impl CookieJar {
    fn absorb(&mut self, headers: &axum::http::HeaderMap) {
        for val in headers.get_all(SET_COOKIE) {
            let raw = val.to_str().unwrap();
            let first = raw.split(';').next().unwrap();
            let (name, value) = first.split_once('=').unwrap();
            if raw.contains("Max-Age=0") || value.is_empty() {
                self.cookies.remove(name.trim());
            } else {
                self.cookies
                    .insert(name.trim().to_string(), value.trim().to_string());
            }
        }
    }

    fn header_value(&self) -> String {
        self.cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.cookies.get(name).map(String::as_str)
    }
}

async fn read_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    if bytes.is_empty() {
        return serde_json::Value::Null;
    }
    serde_json::from_slice(&bytes).unwrap()
}

fn sign_es256_proof(sk: &SigningKey, challenge: &str, include_jwk: bool, now_unix: i64) -> String {
    let pt = sk.verifying_key().to_encoded_point(false);
    let header = if include_jwk {
        serde_json::json!({
            "alg": "ES256",
            "typ": "dbsc+jwt",
            "jwk": {
                "kty": "EC",
                "crv": "P-256",
                "x": URL_SAFE_NO_PAD.encode(pt.x().unwrap()),
                "y": URL_SAFE_NO_PAD.encode(pt.y().unwrap()),
            }
        })
    } else {
        serde_json::json!({ "alg": "ES256", "typ": "dbsc+jwt" })
    };
    let payload = serde_json::json!({ "jti": challenge, "iat": now_unix });
    let hdr_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let pay_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
    let input = format!("{hdr_b64}.{pay_b64}");
    let sig: Es256Signature = sk.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

fn extract_quoted(raw: &str, prefix: &str) -> String {
    let start = raw.find(prefix).expect("prefix") + prefix.len();
    let end = raw[start..].find('"').expect("closing quote") + start;
    raw[start..end].to_string()
}

struct SoftAuth {
    sk: SigningKey,
    cred_id: Vec<u8>,
    user_handle: Vec<u8>,
    rp_id: String,
    counter: u32,
}

impl SoftAuth {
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

    fn create(&mut self, opts: &serde_json::Value) -> serde_json::Value {
        let pk = &opts["publicKey"];
        let challenge = pk["challenge"].as_str().unwrap();
        self.rp_id = pk["rp"]["id"].as_str().unwrap().to_string();
        self.user_handle = URL_SAFE_NO_PAD
            .decode(pk["user"]["id"].as_str().unwrap())
            .unwrap();
        let pt = self.sk.verifying_key().to_encoded_point(false);
        let mut cose_map = BTreeMap::new();
        cose_map.insert(Cbor::Integer(1), Cbor::Integer(2));
        cose_map.insert(Cbor::Integer(3), Cbor::Integer(-7));
        cose_map.insert(Cbor::Integer(-1), Cbor::Integer(1));
        cose_map.insert(Cbor::Integer(-2), Cbor::Bytes(pt.x().unwrap().to_vec()));
        cose_map.insert(Cbor::Integer(-3), Cbor::Bytes(pt.y().unwrap().to_vec()));
        let cose = serde_cbor::to_vec(&Cbor::Map(cose_map)).unwrap();
        let mut attested = Vec::new();
        attested.extend_from_slice(&[0u8; 16]);
        attested.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
        attested.extend_from_slice(&self.cred_id);
        attested.extend_from_slice(&cose);
        let mut att_obj = BTreeMap::new();
        att_obj.insert(Cbor::Text("fmt".into()), Cbor::Text("none".into()));
        att_obj.insert(Cbor::Text("attStmt".into()), Cbor::Map(BTreeMap::new()));
        att_obj.insert(
            Cbor::Text("authData".into()),
            Cbor::Bytes(self.auth_data(0x45, &attested)),
        );
        let att_bytes = serde_cbor::to_vec(&Cbor::Map(att_obj)).unwrap();
        let client_data = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": ORIGIN_URL,
            "crossOrigin": false,
        }))
        .unwrap();
        let id_b64 = URL_SAFE_NO_PAD.encode(&self.cred_id);
        serde_json::json!({
            "id": id_b64,
            "rawId": id_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data),
                "attestationObject": URL_SAFE_NO_PAD.encode(&att_bytes),
            },
            "extensions": {},
        })
    }

    fn get(&mut self, opts: &serde_json::Value) -> serde_json::Value {
        self.counter += 1;
        let challenge = opts["publicKey"]["challenge"].as_str().unwrap();
        let client_data = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": ORIGIN_URL,
            "crossOrigin": false,
        }))
        .unwrap();
        let auth_data = self.auth_data(0x05, &[]);
        let cd_hash: [u8; 32] = Sha256::digest(&client_data).into();
        let mut to_sign = Vec::with_capacity(auth_data.len() + 32);
        to_sign.extend_from_slice(&auth_data);
        to_sign.extend_from_slice(&cd_hash);
        let sig: DerSignature = self.sk.sign(&to_sign);
        let id_b64 = URL_SAFE_NO_PAD.encode(&self.cred_id);
        serde_json::json!({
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
        })
    }
}

async fn custom_sensitive_action(
    Extension(authed): Extension<Authenticated>,
) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true, "email": authed.user.email }))
}

#[tokio::test]
async fn full_axum_sqlite_flow_dbsc_and_step_up() {
    let clock = Arc::new(MockClock::now());
    let store = Arc::new(sqlite_with_users());
    let mailer = Arc::new(MemoryMailer::new());
    let cfg = AuthConfig::new(ORIGIN_URL, "PassGate App", vec![0x77; 32]).unwrap();
    let auth = Arc::new(
        PassGate::new(cfg, store.clone(), mailer.clone())
            .unwrap()
            .with_clock(clock.clone()),
    );

    let app_sensitive = Router::new()
        .route("/api/app/secret-action", post(custom_sensitive_action))
        .layer(middleware::from_fn_with_state(
            auth.clone(),
            require_step_up,
        ))
        .layer(middleware::from_fn_with_state(auth.clone(), require_user));

    let app = Router::new()
        .merge(passgate::axum::router(auth.clone()))
        .merge(app_sensitive);

    let mut jar = CookieJar::default();

    // 1) Email+OTP login over HTTPS sets __Host- cookies with HttpOnly, Secure, SameSite=Lax, Max-Age.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/login/email")
                .header(ORIGIN, ORIGIN_URL)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"email":"alice@example.com"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    jar.absorb(resp.headers());
    assert!(jar.get("__Host-passgate-email").is_some());

    let code = mailer.last().expect("otp sent").code;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/login/code")
                .header(ORIGIN, ORIGIN_URL)
                .header(COOKIE, jar.header_value())
                .header("content-type", "application/json")
                .body(Body::from(format!(r#"{{"code":"{code}"}}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let set_cookies: Vec<String> = resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    let sess_set = set_cookies
        .iter()
        .find(|s| s.starts_with("__Host-passgate="))
        .expect("__Host-passgate cookie");
    assert!(sess_set.contains("HttpOnly"));
    assert!(sess_set.contains("Secure"));
    assert!(sess_set.contains("SameSite=Lax"));
    assert!(sess_set.contains("Path=/"));
    assert!(sess_set.contains("Max-Age=600"));
    let reg_hdr = resp
        .headers()
        .get("secure-session-registration")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    jar.absorb(resp.headers());
    let mut csrf = read_json(resp).await["csrf"].as_str().unwrap().to_string();

    // 2) Register DBSC device key at /auth/dbsc/register.
    let dev_sk = SigningKey::random(&mut OsRng);
    let reg_ch = extract_quoted(&reg_hdr, "challenge=\"");
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/dbsc/register")
                .header(COOKIE, jar.header_value())
                .header(
                    "secure-session-response",
                    sign_es256_proof(&dev_sk, &reg_ch, true, clock.now_unix()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    jar.absorb(resp.headers());
    let inst = read_json(resp).await;
    let dbsc_id = inst["session_identifier"].as_str().unwrap().to_string();
    assert_eq!(inst["scope"]["include_site"], false);
    assert_eq!(inst["credentials"][0]["name"], "__Host-passgate");

    // 3) Register a passkey -> rotates session cookie and X-CSRF-Token.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/account/passkeys/options")
                .header(ORIGIN, ORIGIN_URL)
                .header(COOKIE, jar.header_value())
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    jar.absorb(resp.headers());
    let reg_opts = read_json(resp).await;

    let mut soft = SoftAuth::new();
    let att = soft.create(&reg_opts);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/account/passkeys?name=YubiKey")
                .header(ORIGIN, ORIGIN_URL)
                .header(COOKIE, jar.header_value())
                .header("X-CSRF-Token", &csrf)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&att).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    csrf = resp
        .headers()
        .get("x-csrf-token")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    jar.absorb(resp.headers());

    // 4) Custom sensitive route requires step-up now that a passkey is registered.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/app/secret-action")
                .header(ORIGIN, ORIGIN_URL)
                .header(COOKIE, jar.header_value())
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(read_json(resp).await["step_up_required"], true);

    // Complete passkey step-up and execute the custom sensitive route.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/step-up/options")
                .header(ORIGIN, ORIGIN_URL)
                .header(COOKIE, jar.header_value())
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    jar.absorb(resp.headers());
    let su_opts = read_json(resp).await;
    let assertion = soft.get(&su_opts);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/step-up")
                .header(ORIGIN, ORIGIN_URL)
                .header(COOKIE, jar.header_value())
                .header("X-CSRF-Token", &csrf)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&assertion).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    jar.absorb(resp.headers());
    let su_body = read_json(resp).await;
    let step_up_token = su_body["step_up_token"].as_str().unwrap().to_string();
    csrf = su_body["csrf"].as_str().unwrap().to_string();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/app/secret-action")
                .header(ORIGIN, ORIGIN_URL)
                .header(COOKIE, jar.header_value())
                .header("X-CSRF-Token", &csrf)
                .header(STEP_UP_HEADER, &step_up_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_json(resp).await["ok"], true);

    // 5) Advance past 10m cookie TTL -> account fails (401), DBSC refresh succeeds (403 challenge -> 200).
    clock.advance(Duration::from_secs(11 * 60));
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/account")
                .header(COOKIE, jar.header_value())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/dbsc/refresh")
                .header("sec-secure-session-id", &dbsc_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let ch_hdr = resp
        .headers()
        .get("secure-session-challenge")
        .unwrap()
        .to_str()
        .unwrap();
    let ch = extract_quoted(ch_hdr, "\"");

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/dbsc/refresh")
                .header("sec-secure-session-id", format!("\"{dbsc_id}\""))
                .header(
                    "secure-session-response",
                    format!(
                        "\"{}\"",
                        sign_es256_proof(&dev_sk, &ch, false, clock.now_unix())
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    jar.absorb(resp.headers());

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/account")
                .header(COOKIE, jar.header_value())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let acct = read_json(resp).await;
    assert_eq!(acct["device_bound"], true);

    // 6) Logout revokes session and deletes stored DBSC public key in SQLite.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/logout")
                .header(ORIGIN, ORIGIN_URL)
                .header(COOKIE, jar.header_value())
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert!(
        store
            .session_by_dbsc_id(&dbsc_id, clock.now_unix())
            .await
            .is_err()
    );

    // Revoked DBSC refresh returns 401 Unauthorized + {"continue": false}.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/dbsc/refresh")
                .header("sec-secure-session-id", &dbsc_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(resp).await["continue"], false);

    // 7) Active non-DBSC browser receives refreshed Set-Cookie past 10m via SQLite.
    let user = store.user_by_email("alice@example.com").await.unwrap();
    let plain = auth.start_session(&user, None).await.unwrap();
    let plain_cookie = format!("__Host-passgate={}", plain.cookie_token);
    for _ in 0..3 {
        clock.advance(Duration::from_secs(6 * 60));
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/account")
                    .header(COOKIE, &plain_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let refreshed_hdr = resp
            .headers()
            .get(SET_COOKIE)
            .expect("Set-Cookie emitted to slide active unbound session")
            .to_str()
            .unwrap();
        assert!(refreshed_hdr.contains("Max-Age=600"));
    }
}

// A native client: the same login as a browser's, cookies swapped for headers, then a bearer
// session on protected routes with no Origin and no CSRF token.
#[tokio::test]
async fn bearer_sessions_for_native_clients() {
    let clock = Arc::new(MockClock::now());
    let store = Arc::new(sqlite_with_users());
    let mailer = Arc::new(MemoryMailer::new());
    let mut cfg = AuthConfig::new(ORIGIN_URL, "PassGate App", vec![0x55; 32]).unwrap();
    cfg.bearer_sessions = true;
    let auth = Arc::new(
        PassGate::new(cfg, store.clone(), mailer.clone())
            .unwrap()
            .with_clock(clock.clone()),
    );
    let app = passgate::axum::router(auth.clone());

    // No Origin: a native client's login asks for bearer transport.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/login/email")
                .header("x-session-transport", "bearer")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"email":"nat@example.com"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get(SET_COOKIE).is_none());
    let flow = resp
        .headers()
        .get("x-passgate-flow")
        .expect("flow header")
        .to_str()
        .unwrap()
        .to_string();
    assert!(flow.starts_with("__Host-passgate-email="));

    let code = mailer.last().expect("otp sent").code;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/login/code")
                .header("x-session-transport", "bearer")
                .header("x-passgate-flow", &flow)
                .header("content-type", "application/json")
                .body(Body::from(format!(r#"{{"code":"{code}"}}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get(SET_COOKIE).is_none());
    assert!(resp.headers().get("secure-session-registration").is_none());
    let body = read_json(resp).await;
    assert!(body.get("csrf").is_none());
    assert_eq!(body["user"]["email"], "nat@example.com");
    let token = body["token"].as_str().expect("bearer token").to_string();
    // The token lives the idle window (24h by default), not the cookie's 10 minutes.
    assert!(body["expires_at"].as_i64().unwrap() >= clock.now_unix() + 23 * 3600);

    // Protected routes: the bearer header alone; a POST needs no Origin or CSRF token.
    let account = |tok: String| {
        Request::builder()
            .method("GET")
            .uri("/api/account")
            .header("authorization", format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap()
    };
    let resp = app.clone().oneshot(account(token.clone())).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // The bearer token is no cookie.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/account")
                .header(COOKIE, format!("__Host-passgate={token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // It slides: an hour before the idle window ends, a request moves it a whole window on.
    clock.advance(Duration::from_secs(23 * 3600));
    let resp = app.clone().oneshot(account(token.clone())).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    clock.advance(Duration::from_secs(12 * 3600));
    let resp = app.clone().oneshot(account(token.clone())).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/logout")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let resp = app.clone().oneshot(account(token)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// Without `bearer_sessions` the header is ignored: no Origin, no login.
#[tokio::test]
async fn bearer_transport_off_by_default() {
    let store = Arc::new(sqlite_with_users());
    let cfg = AuthConfig::new(ORIGIN_URL, "PassGate App", vec![0x56; 32]).unwrap();
    let auth = Arc::new(PassGate::new(cfg, store, Arc::new(MemoryMailer::new())).unwrap());
    let resp = passgate::axum::router(auth)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/login/email")
                .header("x-session-transport", "bearer")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"email":"nat@example.com"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

/// The public handlers on routes of the application's own, with its own prefix: guards where
/// the handlers' documentation puts them, the flow as through `router`.
#[tokio::test]
async fn handlers_on_routes_of_your_own() {
    use axum::routing::get;
    use passgate::axum::{
        handle_account, handle_code_login, handle_email_login, require_same_origin,
    };

    let store = Arc::new(sqlite_with_users());
    let mailer = Arc::new(MemoryMailer::new());
    let cfg = AuthConfig::new(ORIGIN_URL, "PassGate App", vec![0x77; 32]).unwrap();
    let auth = Arc::new(PassGate::new(cfg, store, mailer.clone()).unwrap());

    let sign_in = Router::new()
        .route("/sign-in/email", post(handle_email_login))
        .route("/sign-in/code", post(handle_code_login))
        .route_layer(middleware::from_fn_with_state(
            auth.clone(),
            require_same_origin,
        ));
    let account = Router::new()
        .route("/me", get(handle_account))
        .route_layer(middleware::from_fn_with_state(auth.clone(), require_user));
    let app = Router::new().nest(
        "/auth",
        Router::new().merge(sign_in).merge(account).with_state(auth),
    );

    let send = |method: &str, uri: &str, origin: &str, cookies: String, body: String| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(ORIGIN, origin)
            .header(COOKIE, cookies)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    let mut jar = CookieJar::default();
    let email = r#"{"email":"alice@example.com"}"#.to_string();

    let resp = app
        .clone()
        .oneshot(send(
            "POST",
            "/auth/sign-in/email",
            "https://evil.example",
            String::new(),
            email.clone(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let resp = app
        .clone()
        .oneshot(send(
            "GET",
            "/auth/me",
            ORIGIN_URL,
            String::new(),
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = app
        .clone()
        .oneshot(send(
            "POST",
            "/auth/sign-in/email",
            ORIGIN_URL,
            String::new(),
            email,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    jar.absorb(resp.headers());
    let code = mailer.last().expect("otp sent").code;
    let resp = app
        .clone()
        .oneshot(send(
            "POST",
            "/auth/sign-in/code",
            ORIGIN_URL,
            jar.header_value(),
            format!(r#"{{"code":"{code}"}}"#),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    jar.absorb(resp.headers());
    let resp = app
        .clone()
        .oneshot(send(
            "GET",
            "/auth/me",
            ORIGIN_URL,
            jar.header_value(),
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_json(resp).await["user"]["email"], "alice@example.com");
}

/// A user signed in on two devices lists both (where from, which is this one), signs the other
/// out, and cannot touch another user's session.
#[tokio::test]
async fn sessions_listed_and_revoked() {
    let store = Arc::new(sqlite_with_users());
    let mailer = Arc::new(MemoryMailer::new());
    let cfg = AuthConfig::new(ORIGIN_URL, "PassGate App", vec![0x77; 32]).unwrap();
    let auth = Arc::new(PassGate::new(cfg, store, mailer.clone()).unwrap());
    let app = passgate::axum::router(auth.clone());

    let req = |method: &str, uri: &str, jar: &CookieJar, csrf: &str, ua: &str, body: String| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(ORIGIN, ORIGIN_URL)
            .header(COOKIE, jar.header_value())
            .header("x-csrf-token", csrf)
            .header("user-agent", ua)
            .header("x-forwarded-for", "198.51.100.1, 203.0.113.9")
            .extension(PROXY)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    let sign_in = |email: &'static str, ua: &'static str| {
        let app = app.clone();
        let mailer = mailer.clone();
        async move {
            let mut jar = CookieJar::default();
            let resp = app
                .clone()
                .oneshot(req(
                    "POST",
                    "/api/login/email",
                    &jar,
                    "",
                    ua,
                    format!(r#"{{"email":"{email}"}}"#),
                ))
                .await
                .unwrap();
            jar.absorb(resp.headers());
            let code = mailer.last().unwrap().code;
            let resp = app
                .oneshot(req(
                    "POST",
                    "/api/login/code",
                    &jar,
                    "",
                    ua,
                    format!(r#"{{"code":"{code}"}}"#),
                ))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            jar.absorb(resp.headers());
            let csrf = read_json(resp).await["csrf"].as_str().unwrap().to_string();
            (jar, csrf)
        }
    };

    let (laptop, laptop_csrf) = sign_in("alice@example.com", "Laptop/1.0").await;
    let (phone, _) = sign_in("alice@example.com", "Phone/2.0").await;
    let (mallory, mallory_csrf) = sign_in("mallory@example.com", "Evil/0.1").await;

    let resp = app
        .clone()
        .oneshot(req(
            "GET",
            "/api/account/sessions",
            &laptop,
            "",
            "Laptop/1.0",
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let list = read_json(resp).await["sessions"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(list.len(), 2);
    let mine = list.iter().find(|s| s["current"] == true).unwrap();
    assert_eq!(mine["user_agent"], "Laptop/1.0");
    assert_eq!(mine["client_ip"], "203.0.113.9");
    let other = list.iter().find(|s| s["current"] == false).unwrap();
    assert_eq!(other["user_agent"], "Phone/2.0");
    let other_id = other["id"].as_str().unwrap().to_string();

    // Another user cannot revoke it.
    let resp = app
        .clone()
        .oneshot(req(
            "DELETE",
            &format!("/api/account/sessions/{other_id}"),
            &mallory,
            &mallory_csrf,
            "Evil/0.1",
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Signing out everywhere else leaves the laptop alone.
    let resp = app
        .clone()
        .oneshot(req(
            "POST",
            "/api/account/sessions/revoke-others",
            &laptop,
            &laptop_csrf,
            "Laptop/1.0",
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_json(resp).await["revoked"], 1);
    let resp = app
        .clone()
        .oneshot(req(
            "GET",
            "/api/account",
            &phone,
            "",
            "Phone/2.0",
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = app
        .clone()
        .oneshot(req(
            "GET",
            "/api/account",
            &laptop,
            "",
            "Laptop/1.0",
            String::new(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn email_change_over_http() {
    let store = Arc::new(sqlite_with_users());
    let mailer = Arc::new(MemoryMailer::new());
    let cfg = AuthConfig::new(ORIGIN_URL, "PassGate App", vec![0x78; 32]).unwrap();
    let auth = Arc::new(PassGate::new(cfg, store.clone(), mailer.clone()).unwrap());
    let app = passgate::axum::router(auth.clone());
    let mut jar = CookieJar::default();

    async fn post(
        app: &Router,
        jar: &mut CookieJar,
        csrf: &str,
        uri: &str,
        body: String,
    ) -> (StatusCode, serde_json::Value) {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header(ORIGIN, ORIGIN_URL)
                    .header(COOKIE, jar.header_value())
                    .header("X-CSRF-Token", csrf)
                    .header("Accept-Language", "ca-ES,ca;q=0.9")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        jar.absorb(resp.headers());
        let status = resp.status();
        (status, read_json(resp).await)
    }

    let (status, _) = post(
        &app,
        &mut jar,
        "",
        "/api/login/email",
        r#"{"email":"ana@example.com"}"#.into(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let code = mailer.last().unwrap().code;
    let (status, body) = post(
        &app,
        &mut jar,
        "",
        "/api/login/code",
        format!(r#"{{"code":"{code}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let csrf = body["csrf"].as_str().unwrap().to_string();

    // No passkey or TOTP yet, so step-up has nothing to ask for.
    let (status, body) = post(
        &app,
        &mut jar,
        &csrf,
        "/api/account/email",
        r#"{"email":"ana@new.example"}"#.into(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["email"], "ana@new.example");
    assert!(jar.get("__Host-passgate-newemail").is_some());
    let sent = mailer.last().unwrap();
    assert_eq!(sent.to, "ana@new.example");
    assert_eq!(sent.purpose, passgate::CodePurpose::ChangeEmail);
    assert_eq!(sent.locale.as_deref(), Some("ca-ES"));

    let (status, _) = post(
        &app,
        &mut jar,
        &csrf,
        "/api/account/email/verify",
        r#"{"code":"000000"}"#.into(),
    )
    .await;
    assert!(status.is_client_error());
    let (status, body) = post(
        &app,
        &mut jar,
        &csrf,
        "/api/account/email/verify",
        format!(r#"{{"code":"{}"}}"#, sent.code),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["user"]["email"], "ana@new.example");
    assert_ne!(body["csrf"].as_str().unwrap(), csrf);
    assert!(jar.get("__Host-passgate-newemail").is_none());
    assert!(store.user_by_email("ana@example.com").await.is_err());
}

/// passgate's SQLite store for credentials and sessions, with an in-memory directory of users
/// standing in for the application's.
fn sqlite_with_users()
-> passgate::Stores<passgate::MemoryStore, passgate::SqliteStore, passgate::SqliteStore> {
    let sqlite = passgate::SqliteStore::open_in_memory().unwrap();
    passgate::Stores::new(passgate::MemoryStore::new(), sqlite.clone(), sqlite)
}

#[tokio::test]
async fn step_up_by_email_over_http() {
    let store = Arc::new(sqlite_with_users());
    let mailer = Arc::new(MemoryMailer::new());
    let mut cfg = AuthConfig::new(ORIGIN_URL, "PassGate App", vec![0x79; 32]).unwrap();
    cfg.step_up_factors = vec![passgate::Factor::EmailOtp];
    let auth = Arc::new(PassGate::new(cfg, store.clone(), mailer.clone()).unwrap());
    let app = passgate::axum::router(auth.clone());
    let mut jar = CookieJar::default();

    async fn post(
        app: &Router,
        jar: &mut CookieJar,
        csrf: &str,
        step_up: &str,
        uri: &str,
        body: String,
    ) -> (StatusCode, serde_json::Value) {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header(ORIGIN, ORIGIN_URL)
                    .header(COOKIE, jar.header_value())
                    .header("X-CSRF-Token", csrf)
                    .header("X-Step-Up-Token", step_up)
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        jar.absorb(resp.headers());
        let status = resp.status();
        (status, read_json(resp).await)
    }

    post(
        &app,
        &mut jar,
        "",
        "",
        "/api/login/email",
        r#"{"email":"ana@example.com"}"#.into(),
    )
    .await;
    let code = mailer.last().unwrap().code;
    let (status, body) = post(
        &app,
        &mut jar,
        "",
        "",
        "/api/login/code",
        format!(r#"{{"code":"{code}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let csrf = body["csrf"].as_str().unwrap().to_string();

    // The verified address is a step-up factor, so a sensitive action asks for one.
    let change = r#"{"email":"ana@new.example"}"#;
    let (status, _) = post(
        &app,
        &mut jar,
        &csrf,
        "",
        "/api/account/email",
        change.into(),
    )
    .await;
    assert_ne!(status, StatusCode::OK);

    let (status, body) = post(
        &app,
        &mut jar,
        &csrf,
        "",
        "/api/auth/step-up/email",
        "{}".into(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["email"], "ana@example.com");
    assert!(jar.get("__Host-passgate-stepup-email").is_some());
    let sent = mailer.last().unwrap();
    assert_eq!(sent.purpose, passgate::CodePurpose::StepUp);

    let (status, body) = post(
        &app,
        &mut jar,
        &csrf,
        "",
        "/api/auth/step-up/email/verify",
        format!(r#"{{"code":"{}"}}"#, sent.code),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let csrf = body["csrf"].as_str().unwrap().to_string();
    let token = body["step_up_token"].as_str().unwrap().to_string();
    assert!(jar.get("__Host-passgate-stepup-email").is_none());

    let (status, body) = post(
        &app,
        &mut jar,
        &csrf,
        &token,
        "/api/account/email",
        change.into(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn api_keys_over_http() {
    use axum::routing::get;
    use passgate::axum::{ApiKeyAuthenticated, require_api_key};

    let store = Arc::new(sqlite_with_users());
    let mailer = Arc::new(MemoryMailer::new());
    let mut cfg = AuthConfig::new(ORIGIN_URL, "PassGate App", vec![0x7a; 32]).unwrap();
    cfg.api_keys = true;
    let auth = Arc::new(PassGate::new(cfg, store.clone(), mailer.clone()).unwrap());

    // The application's own route for scripts: it reads the key's user and checks a scope.
    async fn songs(Extension(k): Extension<ApiKeyAuthenticated>) -> axum::response::Response {
        use axum::response::IntoResponse;
        if !k.key.allows("songs:read") {
            return StatusCode::FORBIDDEN.into_response();
        }
        Json(serde_json::json!({ "for": k.user.email, "key": k.key.name })).into_response()
    }
    let api = Router::new()
        .route("/v1/songs", get(songs))
        .layer(middleware::from_fn_with_state(
            auth.clone(),
            require_api_key,
        ));
    let app = passgate::axum::router(auth.clone()).merge(api);
    let mut jar = CookieJar::default();

    async fn call(
        app: &Router,
        jar: &mut CookieJar,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: String,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(ORIGIN, ORIGIN_URL)
            .header(COOKIE, jar.header_value())
            .header("content-type", "application/json");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let resp = app
            .clone()
            .oneshot(req.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        jar.absorb(resp.headers());
        let status = resp.status();
        (status, read_json(resp).await)
    }

    call(
        &app,
        &mut jar,
        "POST",
        "/api/login/email",
        &[],
        r#"{"email":"ana@example.com"}"#.into(),
    )
    .await;
    let code = mailer.last().unwrap().code;
    let (status, body) = call(
        &app,
        &mut jar,
        "POST",
        "/api/login/code",
        &[],
        format!(r#"{{"code":"{code}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let csrf = body["csrf"].as_str().unwrap().to_string();
    let with_csrf = [("X-CSRF-Token", csrf.as_str())];

    // Two keys: one for reading songs, one for something else, with a lifetime.
    let (status, body) = call(
        &app,
        &mut jar,
        "POST",
        "/api/account/api-keys",
        &with_csrf,
        r#"{"name":"backup","scopes":["songs:read"]}"#.into(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let key = body["key"].as_str().unwrap().to_string();
    assert!(key.starts_with("pgk_"));
    assert_eq!(body["api_key"]["scopes"], serde_json::json!(["songs:read"]));
    let id = body["api_key"]["id"].as_i64().unwrap();
    let (status, body) = call(
        &app,
        &mut jar,
        "POST",
        "/api/account/api-keys",
        &with_csrf,
        r#"{"name":"other","scopes":["people:read"],"expires_in_days":30}"#.into(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let other = body["key"].as_str().unwrap().to_string();
    assert!(body["api_key"]["expires_at"].as_i64().unwrap() > 0);

    // Listed without the keys.
    let (status, body) = call(
        &app,
        &mut jar,
        "GET",
        "/api/account/api-keys",
        &[],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["api_keys"].as_array().unwrap().len(), 2);
    assert!(!body.to_string().contains(&key));

    // A script calls with no cookie: by X-API-Key or a bearer token.
    let mut bare = CookieJar::default();
    let (status, body) = call(
        &app,
        &mut bare,
        "GET",
        "/v1/songs",
        &[("X-API-Key", &key)],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        serde_json::json!({ "for": "ana@example.com", "key": "backup" })
    );
    let bearer = format!("Bearer {key}");
    let (status, _) = call(
        &app,
        &mut bare,
        "GET",
        "/v1/songs",
        &[("Authorization", &bearer)],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Out of its scopes, the application says no; none, or a wrong one, is 401.
    let (status, _) = call(
        &app,
        &mut bare,
        "GET",
        "/v1/songs",
        &[("X-API-Key", &other)],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(&app, &mut bare, "GET", "/v1/songs", &[], String::new()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(
        &app,
        &mut bare,
        "GET",
        "/v1/songs",
        &[("X-API-Key", "pgk_wrong")],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A key is no session: the account's routes do not take it.
    let (status, _) = call(
        &app,
        &mut bare,
        "GET",
        "/api/account",
        &[("X-API-Key", &key)],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Revoked, it stops working.
    let (status, _) = call(
        &app,
        &mut jar,
        "DELETE",
        &format!("/api/account/api-keys/{id}"),
        &with_csrf,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &app,
        &mut bare,
        "GET",
        "/v1/songs",
        &[("X-API-Key", &key)],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// `same_site_strict` covers every cookie, cleared ones too, and DBSC's instructions, which have
/// to describe the session cookie exactly.
#[tokio::test]
async fn strict_cookies() {
    let mut cfg = AuthConfig::new(ORIGIN_URL, "PassGate App", vec![0x77; 32]).unwrap();
    cfg.same_site_strict = true;
    let mailer = Arc::new(MemoryMailer::new());
    let auth = Arc::new(PassGate::new(cfg, Arc::new(sqlite_with_users()), mailer.clone()).unwrap());
    let app = passgate::axum::router(auth.clone());

    let mut jar = CookieJar::default();
    let mut seen = 0;
    let mut all_strict = |headers: &axum::http::HeaderMap| {
        for cookie in headers.get_all(SET_COOKIE) {
            let cookie = cookie.to_str().unwrap();
            assert!(cookie.contains("SameSite=Strict"), "{cookie}");
            seen += 1;
        }
    };
    let send = |uri: &str, cookies: String, body: String| {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(ORIGIN, ORIGIN_URL)
            .header(COOKIE, cookies)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    let email = r#"{"email":"alice@example.com"}"#.to_string();
    let resp = app
        .clone()
        .oneshot(send("/api/login/email", String::new(), email))
        .await
        .unwrap();
    all_strict(resp.headers());
    jar.absorb(resp.headers());
    let code = mailer.last().expect("otp sent").code;
    let resp = app
        .clone()
        .oneshot(send(
            "/api/login/code",
            jar.header_value(),
            format!(r#"{{"code":"{code}"}}"#),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    all_strict(resp.headers());
    assert!(seen >= 3, "the code's cookie, its removal and the session");

    jar.absorb(resp.headers());
    let token = jar.get("__Host-passgate").expect("a session");
    let (session, _) = auth.authenticate_cookie(token).await.unwrap();
    let credentials = passgate::DbscInstructions::active(&auth.config(), &session).credentials;
    assert_eq!(
        credentials.unwrap()[0].attributes,
        "HttpOnly; Secure; SameSite=Strict; Path=/"
    );
}

/// The connection of a proxy on the same machine, as
/// `into_make_service_with_connect_info` tells it.
const PROXY: axum::extract::ConnectInfo<std::net::SocketAddr> = axum::extract::ConnectInfo(
    std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 4711),
);

/// Over a real connection: a client cannot escape the limit per IP by writing the header, and
/// behind a trusted proxy each client has its own.
#[tokio::test]
async fn the_limit_per_ip_trusts_only_proxies() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for (trusted, want_last) in [(vec![], 429), (vec!["127.0.0.1".to_string()], 401)] {
        let mut cfg = AuthConfig::new(ORIGIN_URL, "PassGate App", vec![0x77; 32]).unwrap();
        cfg.primary_factors = vec![passgate::Factor::Totp];
        cfg.trusted_proxies = trusted;
        let auth = PassGate::new(
            cfg,
            Arc::new(sqlite_with_users()),
            Arc::new(MemoryMailer::new()),
        )
        .unwrap();
        let app = passgate::axum::router(Arc::new(auth))
            .into_make_service_with_connect_info::<std::net::SocketAddr>();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });

        let attempt = async |forwarded: String| -> u16 {
            let body = r#"{"code":"000000"}"#;
            let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
            let request = format!(
                "POST /api/login/totp HTTP/1.1\r\nHost: x\r\nOrigin: {ORIGIN_URL}\r\n\
                 X-Forwarded-For: {forwarded}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            conn.write_all(request.as_bytes()).await.unwrap();
            let mut answer = String::new();
            conn.read_to_string(&mut answer).await.unwrap();
            answer.split(' ').nth(1).unwrap().parse().unwrap()
        };
        for i in 0..5 {
            assert_eq!(attempt(format!("203.0.113.{i}")).await, 401);
        }
        assert_eq!(attempt("203.0.113.9".into()).await, want_last);
        // What the client itself wrote never counts.
        for i in 0..5 {
            attempt(format!("198.51.100.{i}, 203.0.113.200")).await;
        }
        assert_eq!(attempt("198.51.100.9, 203.0.113.200".into()).await, 429);
    }
}

#[test]
fn trusted_proxies_are_validated() {
    let mut cfg = AuthConfig::new(ORIGIN_URL, "PassGate App", vec![0x77; 32]).unwrap();
    cfg.trusted_proxies = vec!["10.0.0.0/8".into(), "proxy".into()];
    assert!(cfg.validate().is_err());
}
