#![cfg(all(feature = "axum", feature = "sqlite"))]
//! What an attacker must not manage: each test is an attack that once worked.

use std::sync::Arc;
use std::time::Duration;

use ::axum::Extension;
use ::axum::body::Body;
use ::axum::extract::ConnectInfo;
use ::axum::http::header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use ::axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use passgate::totp::{base32_decode, totp_at_step};
use passgate::{
    AuthConfig, AuthError, Clock, EphemeralStore, Factor, LoginOutcome, MemoryEphemeral,
    MemoryMailer, MemoryStore, MockClock, PassGate, PasswordSignupOutcome, SqliteStore,
    StartedSession, Stores,
};
use tower::ServiceExt;

const URL: &str = "https://app.example.com";
const PW: &str = "correct-horse-battery-staple";
const PW2: &str = "another-strong-password-42";

type Store = Stores<MemoryStore, SqliteStore, SqliteStore>;
type Gate = Arc<PassGate<Store, MemoryMailer>>;

fn gate(change: impl FnOnce(&mut AuthConfig)) -> (Gate, Arc<MemoryMailer>, Arc<MockClock>) {
    let clock = Arc::new(MockClock::from_unix(1_700_000_000));
    let mailer = Arc::new(MemoryMailer::default());
    let sqlite = SqliteStore::open_in_memory().unwrap();
    let store = Stores::new(MemoryStore::new(), sqlite.clone(), sqlite.clone());
    let mut cfg = AuthConfig::new(URL, "Test", vec![0xCD; 32]).unwrap();
    cfg.primary_factors = vec![Factor::Password, Factor::EmailOtp];
    cfg.allow_username_identifier = true;
    cfg.allow_password_signup = true;
    change(&mut cfg);
    let auth = PassGate::new(cfg, Arc::new(store), mailer.clone())
        .unwrap()
        .with_clock(clock.clone())
        .with_ephemeral(Arc::new(sqlite));
    (Arc::new(auth), mailer, clock)
}

async fn sign_up(auth: &Gate, name: &str) -> StartedSession {
    match auth
        .register_password(None, Some(name), PW, "1.1.1.1", None, None)
        .await
        .unwrap()
    {
        PasswordSignupOutcome::Login(LoginOutcome::Authenticated(s)) => *s,
        _ => panic!("expected a session"),
    }
}

async fn log_in(auth: &Gate, name: &str, ip: &str) -> StartedSession {
    match auth.login_password(name, PW, ip, None).await.unwrap() {
        LoginOutcome::Authenticated(s) => *s,
        LoginOutcome::MfaRequired { .. } => panic!("unexpected second factor"),
    }
}

fn code(secret: &str, clock: &MockClock) -> String {
    totp_at_step(&base32_decode(secret).unwrap(), clock.now_unix() / 30)
}

async fn post(
    auth: &Gate,
    path: &str,
    (token, csrf): (&str, &str),
    body: serde_json::Value,
) -> (StatusCode, HeaderMap, serde_json::Value) {
    let req = Request::post(path)
        .header(ORIGIN, URL)
        .header(CONTENT_TYPE, "application/json")
        .header(COOKIE, format!("__Host-passgate={token}"))
        .header("X-CSRF-Token", csrf)
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = passgate::axum::router(auth.clone())
        .oneshot(req)
        .await
        .unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or_default(),
    )
}

#[tokio::test]
async fn a_password_planted_on_someone_elses_address_is_dropped() {
    let (auth, mailer, _) = gate(|_| {});
    auth.register_password(Some("victim@x.com"), None, PW, "6.6.6.6", None, None)
        .await
        .unwrap();
    let (_, flow) = auth
        .start_email_login("victim@x.com", "2.2.2.2", None)
        .await
        .unwrap();
    let code = mailer.last().unwrap().code;
    let victim = auth.finish_email_login(&flow, &code, None).await.unwrap();
    assert!(victim.user.email_verified());
    assert!(!auth.credentials_of(&victim.user).await.unwrap().password);
    assert!(matches!(
        auth.login_password("victim@x.com", PW, "6.6.6.6", None)
            .await,
        Err(AuthError::Unauthenticated)
    ));

    // Once verified, a password stays through sign-ins by code.
    auth.set_password(&victim.session, &victim.user, None, PW2)
        .await
        .unwrap();
    let (_, flow) = auth
        .start_email_login("victim@x.com", "2.2.2.2", None)
        .await
        .unwrap();
    let code = mailer.last().unwrap().code;
    auth.finish_email_login(&flow, &code, None).await.unwrap();
    assert!(
        auth.login_password("victim@x.com", PW2, "2.2.2.2", None)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn totp_is_not_replaced_nor_added_without_step_up() {
    let (auth, _, clock) = gate(|c| {
        c.second_factors = vec![Factor::Totp];
        c.step_up_factors = vec![Factor::Passkey, Factor::Totp];
    });
    let s = sign_up(&auth, "alice").await;
    // Nothing enrolled yet: no step-up to ask for.
    let (status, _, body) = post(
        &auth,
        "/api/account/totp/setup",
        (&s.cookie_token, &s.session.csrf_token),
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let secret = body["secret"].as_str().unwrap().to_string();
    let done = auth
        .confirm_totp_setup(&s.session, &s.user, &code(&secret, &clock))
        .await
        .unwrap();

    let (status, _, body) = post(
        &auth,
        "/api/account/totp/setup",
        (&done.cookie_token, &done.session.csrf_token),
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["step_up_required"], true);
    // Nor by an application's own route: the confirmed one is removed first.
    assert!(matches!(
        auth.begin_totp_setup(&s.user).await,
        Err(AuthError::Conflict)
    ));
    assert!(auth.credentials_of(&s.user).await.unwrap().totp);
    assert!(matches!(
        auth.login_password("alice", PW, "9.9.9.9", None)
            .await
            .unwrap(),
        LoginOutcome::MfaRequired { .. }
    ));
}

#[tokio::test]
async fn second_factor_guesses_count_by_user_whatever_the_address() {
    let (auth, _, clock) = gate(|c| c.second_factors = vec![Factor::Totp]);
    let s = sign_up(&auth, "carl").await;
    let setup = auth.begin_totp_setup(&s.user).await.unwrap();
    auth.confirm_totp_setup(&s.session, &s.user, &code(&setup.secret, &clock))
        .await
        .unwrap();
    let LoginOutcome::MfaRequired { mfa_cookie, .. } = auth
        .login_password("carl", PW, "6.6.6.6", None)
        .await
        .unwrap()
    else {
        panic!("expected a second factor")
    };
    let mut checked = 0;
    for i in 0..40 {
        match auth
            .finish_mfa_totp(&mfa_cookie, "not-it", &format!("10.0.0.{i}"), None)
            .await
        {
            Err(AuthError::InvalidCode) => checked += 1,
            Err(AuthError::RateLimited) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(checked, 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn attempts_at_once_do_not_pass_the_limit() {
    let (auth, _, _) = gate(|_| {});
    sign_up(&auth, "bob").await;
    let tries: Vec<_> = (0..40)
        .map(|_| {
            let auth = auth.clone();
            tokio::spawn(async move {
                auth.login_password("bob", "wrong-password-xx", "6.6.6.6", None)
                    .await
            })
        })
        .collect();
    let mut checked = 0;
    for t in tries {
        checked += usize::from(matches!(t.await.unwrap(), Err(AuthError::Unauthenticated)));
    }
    assert_eq!(checked, 10);
}

#[tokio::test]
async fn right_passwords_do_not_use_up_the_limit() {
    let (auth, _, _) = gate(|_| {});
    sign_up(&auth, "bob").await;
    for _ in 0..12 {
        log_in(&auth, "bob", "1.1.1.1").await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_totp_code_works_once_even_at_once() {
    let (auth, _, clock) = gate(|c| {
        c.primary_factors = vec![Factor::Password, Factor::Totp];
        c.rate_limits.totp_failures.max = 100;
    });
    let s = sign_up(&auth, "dora").await;
    let setup = auth.begin_totp_setup(&s.user).await.unwrap();
    auth.confirm_totp_setup(&s.session, &s.user, &code(&setup.secret, &clock))
        .await
        .unwrap();
    clock.advance(Duration::from_secs(60));
    let now = code(&setup.secret, &clock);
    let tries: Vec<_> = (0..50)
        .map(|_| {
            let (auth, now) = (auth.clone(), now.clone());
            tokio::spawn(async move { auth.login_totp(&now, "1.1.1.1", None).await.is_ok() })
        })
        .collect();
    let mut entered = 0;
    for t in tries {
        entered += usize::from(t.await.unwrap());
    }
    assert_eq!(entered, 1);
}

#[tokio::test]
async fn changing_the_password_ends_other_sessions_and_is_limited() {
    let (auth, _, _) = gate(|_| {});
    sign_up(&auth, "bob").await;
    let other = log_in(&auth, "bob", "6.6.6.6").await;
    let mut checked = 0;
    for _ in 0..30 {
        match auth
            .set_password(&other.session, &other.user, Some("wrong-password-xx"), PW2)
            .await
        {
            Err(AuthError::Forbidden(_)) => checked += 1,
            Err(AuthError::RateLimited) => {}
            _ => panic!("expected a refusal"),
        }
    }
    assert_eq!(checked, 10);

    let (auth, _, _) = gate(|_| {});
    let s = sign_up(&auth, "bob").await;
    let other = log_in(&auth, "bob", "6.6.6.6").await;
    let (token, _) = auth
        .set_password(&s.session, &s.user, Some(PW), PW2)
        .await
        .unwrap();
    assert!(auth.authenticate_cookie(&token).await.is_ok());
    assert!(auth.authenticate_cookie(&other.cookie_token).await.is_err());
}

#[tokio::test]
async fn a_rotated_session_is_not_undone_by_the_sliding_cookie() {
    let (auth, _, clock) = gate(|_| {});
    let s = sign_up(&auth, "dora").await;
    clock.advance(Duration::from_secs(6 * 60)); // past half the cookie's life: it slides
    let (status, headers, _) = post(
        &auth,
        "/api/account/password",
        (&s.cookie_token, &s.session.csrf_token),
        serde_json::json!({ "current_password": PW, "new_password": PW2 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cookies: Vec<&str> = headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok()?.strip_prefix("__Host-passgate="))
        .collect();
    assert_eq!(cookies.len(), 1);
    let token = cookies[0].split(';').next().unwrap();
    assert!(auth.authenticate_cookie(token).await.is_ok());
}

#[tokio::test]
async fn the_client_ip_is_read_past_trusted_proxies_only() {
    async fn seen(proxies: usize, lines: &[&str], peer: Option<&str>) -> String {
        let (auth, _, _) = gate(|c| c.trusted_proxies = proxies);
        let mut req = Request::post("/api/register/password")
            .header(ORIGIN, URL)
            .header(CONTENT_TYPE, "application/json");
        for line in lines {
            req = req.header("X-Forwarded-For", *line);
        }
        let req = req
            .body(Body::from(
                serde_json::json!({ "username": "erin", "password": PW }).to_string(),
            ))
            .unwrap();
        let mut app = passgate::axum::router(auth.clone());
        if let Some(peer) = peer {
            let peer: std::net::SocketAddr = peer.parse().unwrap();
            app = app.layer(Extension(ConnectInfo(peer)));
        }
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let raw = resp.headers()[SET_COOKIE].to_str().unwrap();
        let token = raw.split(['=', ';']).nth(1).unwrap();
        let (sess, _) = auth.authenticate_cookie(token).await.unwrap();
        sess.client_ip.unwrap()
    }
    let peer = Some("192.0.2.9:4000");
    assert_eq!(seen(1, &["6.6.6.6, 10.0.0.1"], peer).await, "10.0.0.1");
    assert_eq!(seen(1, &["6.6.6.6", "10.0.0.1"], peer).await, "10.0.0.1");
    assert_eq!(
        seen(2, &["6.6.6.6, 10.0.0.1, 10.0.0.2"], peer).await,
        "10.0.0.1"
    );
    assert_eq!(seen(2, &["6.6.6.6"], peer).await, "192.0.2.9");
    assert_eq!(seen(0, &["6.6.6.6"], peer).await, "192.0.2.9");
    assert_eq!(seen(1, &[], peer).await, "192.0.2.9");
    assert_eq!(seen(1, &[], None).await, "unknown");
}

#[tokio::test]
async fn a_hit_is_given_back() {
    let sqlite = SqliteStore::open_in_memory().unwrap();
    let stores: [Arc<dyn EphemeralStore>; 2] = [Arc::new(sqlite), Arc::new(MemoryEphemeral::new())];
    for store in stores {
        assert!(store.hit("a", 10, 60, 2).await.unwrap());
        assert!(store.hit("a", 10, 60, 2).await.unwrap());
        store.unhit("a").await.unwrap();
        assert_eq!(store.hits("a", 10, 60).await.unwrap(), 1);
        store.unhit("none").await.unwrap();
    }
}
