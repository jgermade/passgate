use std::sync::Arc;
use std::time::Duration;

use passgate::totp::{TOTP_PERIOD_SECS, base32_decode, totp_at_step};
use passgate::{
    AuthConfig, AuthError, Clock, CredentialStore, Factor, LoginOutcome, MemoryMailer, MemoryStore,
    MockClock, PassGate, PasswordSignupOutcome, UserStore,
};

fn base_config(url: &str) -> AuthConfig {
    AuthConfig::new(url, "PassGate Test", vec![0xCD; 32]).expect("valid config")
}

#[tokio::test]
async fn password_signup_email_verification_and_username_login() {
    let clock = Arc::new(MockClock::from_unix(1_700_000_000));
    let store = Arc::new(MemoryStore::new());
    let mailer = Arc::new(MemoryMailer::default());

    let mut cfg = base_config("https://app.example.com");
    cfg.primary_factors = vec![Factor::Password, Factor::EmailOtp];
    cfg.allow_email_identifier = true;
    cfg.allow_username_identifier = true;
    cfg.allow_password_signup = true;
    cfg.require_email_verification = true;

    let auth = PassGate::new(cfg, store.clone(), mailer.clone())
        .unwrap()
        .with_clock(clock.clone());

    // Weak password rejected.
    assert!(matches!(
        auth.register_password(
            Some("alice@example.com"),
            Some("alice"),
            "short",
            "1.2.3.4",
            None,
            None
        )
        .await,
        Err(AuthError::InvalidInput(_))
    ));

    // Sign up with email + username + password -> requires email ownership OTP.
    let signup = auth
        .register_password(
            Some("Alice@Example.com"),
            Some("Alice_01"),
            "correct-horse-battery-staple",
            "1.2.3.4",
            None,
            None,
        )
        .await
        .unwrap();
    let verify_cookie = match signup {
        PasswordSignupOutcome::VerificationRequired {
            email,
            verify_cookie,
        } => {
            assert_eq!(email, "alice@example.com");
            verify_cookie
        }
        PasswordSignupOutcome::Login(_) => panic!("expected email verification"),
    };

    // Password login before email ownership verification is blocked.
    assert!(matches!(
        auth.login_password(
            "alice@example.com",
            "correct-horse-battery-staple",
            "1.2.3.4",
            None
        )
        .await,
        Err(AuthError::Forbidden(_))
    ));

    // Verify ownership via sent OTP -> authenticated!
    let sent = mailer.all();
    assert_eq!(sent.len(), 1);
    let outcome = auth
        .verify_email_ownership(&verify_cookie, &sent[0].code, None)
        .await
        .unwrap();
    let started = match outcome {
        LoginOutcome::Authenticated(s) => s,
        LoginOutcome::MfaRequired { .. } => panic!("unexpected MFA"),
    };
    assert_eq!(started.user.email, "alice@example.com");
    assert_eq!(started.user.username.as_deref(), Some("alice_01"));
    assert!(started.user.email_verified());
    assert!(auth.credentials_of(&started.user).await.unwrap().password);

    // Login with email OR username both succeed.
    assert!(matches!(
        auth.login_password(
            "alice@example.com",
            "correct-horse-battery-staple",
            "1.2.3.4",
            None
        )
        .await
        .unwrap(),
        LoginOutcome::Authenticated(_)
    ));
    assert!(matches!(
        auth.login_password("ALICE_01", "correct-horse-battery-staple", "1.2.3.4", None)
            .await
            .unwrap(),
        LoginOutcome::Authenticated(_)
    ));

    // Wrong password fails and unknown user fails with the same error.
    assert!(matches!(
        auth.login_password("alice_01", "wrong-password-1234", "1.2.3.4", None)
            .await,
        Err(AuthError::Unauthenticated)
    ));
    assert!(matches!(
        auth.login_password("nobody", "wrong-password-1234", "1.2.3.4", None)
            .await,
        Err(AuthError::Unauthenticated)
    ));

    // Username-only signup (no email) works without email verification.
    let uname_only = auth
        .register_password(
            None,
            Some("bob_ops"),
            "another-strong-password-42",
            "1.2.3.4",
            None,
            None,
        )
        .await
        .unwrap();
    match uname_only {
        PasswordSignupOutcome::Login(LoginOutcome::Authenticated(s)) => {
            assert_eq!(s.user.email, "");
            assert_eq!(s.user.username.as_deref(), Some("bob_ops"));
        }
        _ => panic!("expected immediate login for username-only signup"),
    }

    // Email OTP login using username resolves the user's email and sends OTP there.
    let (target_email, flow_cookie) = auth
        .start_email_login("alice_01", "9.9.9.9", None)
        .await
        .unwrap();
    assert_eq!(target_email, "alice@example.com");
    let code = mailer.all().last().unwrap().code.clone();
    let otp_session = auth
        .finish_email_login(&flow_cookie, &code, None)
        .await
        .unwrap();
    assert_eq!(otp_session.user.username.as_deref(), Some("alice_01"));
}

#[tokio::test]
async fn password_plus_totp_2fa_recovery_and_totp_step_up() {
    let clock = Arc::new(MockClock::from_unix(1_700_000_100));
    let store = Arc::new(MemoryStore::new());
    let mailer = Arc::new(MemoryMailer::default());

    let mut cfg = base_config("https://app.example.com");
    cfg.primary_factors = vec![Factor::Password];
    cfg.second_factors = vec![Factor::Totp, Factor::Passkey];
    cfg.require_second_factor = false; // 2FA prompted once enrolled (e.g. TOTP / passkey?)
    cfg.step_up_factors = vec![Factor::Passkey, Factor::Totp];
    cfg.allow_password_signup = true;
    cfg.require_email_verification = false;

    let auth = PassGate::new(cfg, store.clone(), mailer)
        .unwrap()
        .with_clock(clock.clone());

    let started = match auth
        .register_password(
            Some("carol@example.com"),
            None,
            "super-secure-passphrase-1",
            "1.1.1.1",
            None,
            None,
        )
        .await
        .unwrap()
    {
        PasswordSignupOutcome::Login(LoginOutcome::Authenticated(s)) => s,
        _ => panic!("expected direct login before 2FA enrollment"),
    };

    // Enroll TOTP.
    let setup = auth.begin_totp_setup(&started.user).await.unwrap();
    assert!(setup.otpauth_url.starts_with("otpauth://totp/"));
    let secret = base32_decode(&setup.secret).unwrap();
    let step0 = clock.now_unix().div_euclid(TOTP_PERIOD_SECS);
    let code0 = totp_at_step(&secret, step0);

    let confirmed = auth
        .confirm_totp_setup(&started.session, &started.user, &code0)
        .await
        .unwrap();
    assert_eq!(confirmed.recovery_codes.len(), 8);
    assert_ne!(confirmed.session.id, started.session.id);

    // Next password login must now require TOTP 2FA.
    let mfa_cookie = match auth
        .login_password(
            "carol@example.com",
            "super-secure-passphrase-1",
            "1.1.1.1",
            None,
        )
        .await
        .unwrap()
    {
        LoginOutcome::MfaRequired {
            mfa_cookie,
            methods,
        } => {
            assert_eq!(methods, vec![Factor::Totp]);
            mfa_cookie
        }
        LoginOutcome::Authenticated(_) => panic!("expected MFA challenge"),
    };

    // Replaying the same TOTP step used during confirmation is rejected (anti-replay).
    assert!(matches!(
        auth.finish_mfa_totp(&mfa_cookie, &code0, "1.1.1.1", None)
            .await,
        Err(AuthError::InvalidCode)
    ));

    // Advance 30 s -> next step succeeds and consumes the MFA cookie nonce.
    clock.advance(Duration::from_secs(30));
    let step1 = clock.now_unix().div_euclid(TOTP_PERIOD_SECS);
    let code1 = totp_at_step(&secret, step1);
    let authed = auth
        .finish_mfa_totp(&mfa_cookie, &code1, "1.1.1.1", None)
        .await
        .unwrap();
    assert_eq!(authed.user.email, "carol@example.com");

    // Reusing the same MFA cookie is rejected.
    clock.advance(Duration::from_secs(30));
    let code2 = totp_at_step(&secret, clock.now_unix().div_euclid(TOTP_PERIOD_SECS));
    assert!(matches!(
        auth.finish_mfa_totp(&mfa_cookie, &code2, "1.1.1.1", None)
            .await,
        Err(AuthError::Unauthenticated)
    ));

    // Step-up is required now that TOTP is enabled and in step_up_factors.
    assert!(matches!(
        auth.verify_step_up(&authed.session, &authed.user, None)
            .await,
        Err(AuthError::StepUpRequired)
    ));
    let stepup = auth
        .step_up_totp(&authed.session, &authed.user, &code2)
        .await
        .unwrap();
    assert_ne!(stepup.session.id, authed.session.id);
    auth.verify_step_up(&stepup.session, &authed.user, Some(&stepup.step_up_token))
        .await
        .unwrap();
    // Single-use step-up token cannot be replayed.
    assert!(matches!(
        auth.verify_step_up(&stepup.session, &authed.user, Some(&stepup.step_up_token))
            .await,
        Err(AuthError::StepUpRequired)
    ));

    // Recovery code works once for 2FA and is then burned.
    let mfa_cookie2 = match auth
        .login_password(
            "carol@example.com",
            "super-secure-passphrase-1",
            "1.1.1.1",
            None,
        )
        .await
        .unwrap()
    {
        LoginOutcome::MfaRequired { mfa_cookie, .. } => mfa_cookie,
        _ => panic!("expected MFA"),
    };
    let rec = &confirmed.recovery_codes[0];
    auth.finish_mfa_totp(&mfa_cookie2, rec, "1.1.1.1", None)
        .await
        .unwrap();

    let mfa_cookie3 = match auth
        .login_password(
            "carol@example.com",
            "super-secure-passphrase-1",
            "1.1.1.1",
            None,
        )
        .await
        .unwrap()
    {
        LoginOutcome::MfaRequired { mfa_cookie, .. } => mfa_cookie,
        _ => panic!("expected MFA"),
    };
    assert!(matches!(
        auth.finish_mfa_totp(&mfa_cookie3, rec, "1.1.1.1", None)
            .await,
        Err(AuthError::InvalidCode)
    ));
}

#[tokio::test]
async fn standalone_totp_without_user_plus_email_2fa_and_collision_rejection() {
    let clock = Arc::new(MockClock::from_unix(1_700_000_200));
    let store = Arc::new(MemoryStore::new());
    let mailer = Arc::new(MemoryMailer::default());

    let mut cfg = base_config("https://app.example.com");
    cfg.primary_factors = vec![Factor::Totp];
    cfg.second_factors = vec![Factor::EmailOtp, Factor::Passkey];
    cfg.require_second_factor = true;

    let auth = PassGate::new(cfg, store.clone(), mailer.clone())
        .unwrap()
        .with_clock(clock.clone());

    // Provision a user and enroll TOTP.
    let user = store
        .create_user(
            Some("dave@example.com"),
            None,
            clock.now_unix(),
            clock.now_unix(),
        )
        .await
        .unwrap();
    let sess = auth.start_session(&user, None).await.unwrap();
    let setup = auth.begin_totp_setup(&user).await.unwrap();
    let secret = base32_decode(&setup.secret).unwrap();
    let step0 = clock.now_unix().div_euclid(TOTP_PERIOD_SECS);
    auth.confirm_totp_setup(&sess.session, &user, &totp_at_step(&secret, step0))
        .await
        .unwrap();

    // Advance 30 s and sign in using ONLY the 6-digit TOTP code (no email/username!).
    clock.advance(Duration::from_secs(30));
    let step1 = clock.now_unix().div_euclid(TOTP_PERIOD_SECS);
    let mfa_cookie = match auth
        .login_totp(&totp_at_step(&secret, step1), "2.2.2.2", None)
        .await
        .unwrap()
    {
        LoginOutcome::MfaRequired {
            mfa_cookie,
            methods,
        } => {
            assert_eq!(methods, vec![Factor::EmailOtp]);
            mfa_cookie
        }
        LoginOutcome::Authenticated(_) => panic!("expected EmailOtp 2FA"),
    };

    // Finish 2FA via Email OTP.
    let (email, mfa_email_cookie) = auth
        .start_mfa_email(&mfa_cookie, "2.2.2.2", None)
        .await
        .unwrap();
    assert_eq!(email, "dave@example.com");
    let email_code = mailer.all().last().unwrap().code.clone();
    let authed = auth
        .finish_mfa_email(&mfa_cookie, &mfa_email_cookie, &email_code, None)
        .await
        .unwrap();
    assert_eq!(authed.user.email, "dave@example.com");

    // Collision test: if a second user has the exact same TOTP secret, standalone
    // TOTP login must reject safely instead of logging into the wrong account.
    let user2 = store
        .create_user(
            Some("eve@example.com"),
            None,
            clock.now_unix(),
            clock.now_unix(),
        )
        .await
        .unwrap();
    let rec1 = store.totp_by_user(user.id).await.unwrap().unwrap();
    store
        .set_totp_pending(user2.id, &rec1.secret_enc)
        .await
        .unwrap();
    store
        .confirm_totp(user2.id, clock.now_unix(), step1, &[])
        .await
        .unwrap();

    clock.advance(Duration::from_secs(30));
    let step2 = clock.now_unix().div_euclid(TOTP_PERIOD_SECS);
    assert!(matches!(
        auth.login_totp(&totp_at_step(&secret, step2), "3.3.3.3", None)
            .await,
        Err(AuthError::InvalidCode)
    ));

    // Strict per-IP rate limit (5 failed attempts -> 6th returns RateLimited).
    for _ in 0..4 {
        assert!(matches!(
            auth.login_totp("000000", "3.3.3.3", None).await,
            Err(AuthError::InvalidCode)
        ));
    }
    assert!(matches!(
        auth.login_totp("000000", "3.3.3.3", None).await,
        Err(AuthError::RateLimited)
    ));
}

#[cfg(all(feature = "axum", feature = "sqlite"))]
#[tokio::test]
async fn axum_sqlite_password_and_totp_2fa_http_flow() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use http_body_util::BodyExt;
    use passgate::STEP_UP_HEADER;
    use std::collections::HashMap;
    use tower::ServiceExt;

    let clock = Arc::new(MockClock::from_unix(1_700_000_500));
    let store = Arc::new(sqlite_with_users());
    let mailer = Arc::new(MemoryMailer::default());

    let mut cfg = base_config("https://app.example.com");
    cfg.primary_factors = vec![Factor::Password, Factor::Totp];
    cfg.second_factors = vec![Factor::Totp];
    cfg.step_up_factors = vec![Factor::Totp];
    cfg.allow_username_identifier = true;
    cfg.allow_password_signup = true;
    cfg.require_email_verification = true;

    let auth = Arc::new(
        PassGate::new(cfg, store, mailer.clone())
            .unwrap()
            .with_clock(clock.clone()),
    );
    let app = passgate::axum::router(auth);

    let mut jar: HashMap<String, String> = HashMap::new();
    let cookie_hdr = |jar: &HashMap<String, String>| -> String {
        jar.iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    };
    let update_jar = |jar: &mut HashMap<String, String>, headers: &axum::http::HeaderMap| {
        for v in headers.get_all(header::SET_COOKIE) {
            let s = v.to_str().unwrap();
            let first = s.split(';').next().unwrap();
            if let Some((k, val)) = first.split_once('=') {
                if val.is_empty() || s.contains("Max-Age=0") {
                    jar.remove(k);
                } else {
                    jar.insert(k.to_string(), val.to_string());
                }
            }
        }
    };

    // 1. Register with email + username + password -> 201 verification_required.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/register/password")
                .header(header::ORIGIN, "https://app.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"email":"frank@example.com","username":"frank","password":"very-strong-password-99"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    update_jar(&mut jar, resp.headers());

    // 2. Verify email ownership with sent OTP -> 200 + session cookie.
    let code = mailer.all().last().unwrap().code.clone();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/verify-email")
                .header(header::ORIGIN, "https://app.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie_hdr(&jar))
                .body(Body::from(format!(r#"{{"code":"{code}"}}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    update_jar(&mut jar, resp.headers());
    let body: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let csrf = body["csrf"].as_str().unwrap().to_string();

    // 3. Setup + confirm TOTP.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/account/totp/setup")
                .header(header::ORIGIN, "https://app.example.com")
                .header("X-CSRF-Token", &csrf)
                .header(header::COOKIE, cookie_hdr(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let setup: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let secret = base32_decode(setup["secret"].as_str().unwrap()).unwrap();

    let totp0 = totp_at_step(&secret, clock.now_unix().div_euclid(TOTP_PERIOD_SECS));
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/account/totp/confirm")
                .header(header::ORIGIN, "https://app.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .header("X-CSRF-Token", &csrf)
                .header(header::COOKIE, cookie_hdr(&jar))
                .body(Body::from(format!(r#"{{"code":"{totp0}"}}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    update_jar(&mut jar, resp.headers());

    // 4. Sign in with username + password -> 200 mfa_required: true, methods: ["totp"].
    jar.clear();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/login/password")
                .header(header::ORIGIN, "https://app.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"identifier":"frank","password":"very-strong-password-99"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    update_jar(&mut jar, resp.headers());
    let mfa_body: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(mfa_body["mfa_required"], true);
    assert_eq!(mfa_body["methods"], serde_json::json!(["totp"]));

    // 5. Complete 2FA with TOTP -> 200 + session cookie + DBSC registration header.
    clock.advance(Duration::from_secs(30));
    let totp1 = totp_at_step(&secret, clock.now_unix().div_euclid(TOTP_PERIOD_SECS));
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/login/2fa/totp")
                .header(header::ORIGIN, "https://app.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie_hdr(&jar))
                .body(Body::from(format!(r#"{{"code":"{totp1}"}}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().contains_key("secure-session-registration"));
    update_jar(&mut jar, resp.headers());
    let login_body: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let mut csrf = login_body["csrf"].as_str().unwrap().to_string();

    // 6. DELETE /api/account/totp without step-up -> 403 step_up_required.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/account/totp")
                .header(header::ORIGIN, "https://app.example.com")
                .header("X-CSRF-Token", &csrf)
                .header(header::COOKIE, cookie_hdr(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 7. Step-up via TOTP -> 200 step_up_token, then DELETE /api/account/totp -> 204.
    clock.advance(Duration::from_secs(30));
    let totp2 = totp_at_step(&secret, clock.now_unix().div_euclid(TOTP_PERIOD_SECS));
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/step-up/totp")
                .header(header::ORIGIN, "https://app.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .header("X-CSRF-Token", &csrf)
                .header(header::COOKIE, cookie_hdr(&jar))
                .body(Body::from(format!(r#"{{"code":"{totp2}"}}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    update_jar(&mut jar, resp.headers());
    let su_body: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let step_up_token = su_body["step_up_token"].as_str().unwrap().to_string();
    csrf = su_body["csrf"].as_str().unwrap().to_string();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/account/totp")
                .header(header::ORIGIN, "https://app.example.com")
                .header("X-CSRF-Token", &csrf)
                .header(STEP_UP_HEADER, &step_up_token)
                .header(header::COOKIE, cookie_hdr(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
}

/// passgate's SQLite store for credentials and sessions, with an in-memory directory of users
/// standing in for the application's.
#[cfg(all(feature = "axum", feature = "sqlite"))]
fn sqlite_with_users()
-> passgate::Stores<passgate::MemoryStore, passgate::SqliteStore, passgate::SqliteStore> {
    let sqlite = passgate::SqliteStore::open_in_memory().unwrap();
    passgate::Stores::new(passgate::MemoryStore::new(), sqlite.clone(), sqlite)
}

#[tokio::test]
async fn the_application_hears_of_sign_ins_failures_sessions_and_credentials() {
    use passgate::{AuthEvent, Credential, CredentialChange, SessionEnd};
    use std::sync::Mutex;

    let clock = Arc::new(MockClock::from_unix(1_700_000_100));
    let store = Arc::new(MemoryStore::new());
    let mut cfg = base_config("https://app.example.com");
    cfg.primary_factors = vec![Factor::Password];
    cfg.second_factors = vec![Factor::Totp];
    cfg.step_up_factors = vec![Factor::Totp];
    cfg.allow_password_signup = true;
    cfg.require_email_verification = false;

    let heard: Arc<Mutex<Vec<AuthEvent>>> = Arc::default();
    let log = heard.clone();
    let auth = PassGate::new(cfg, store.clone(), Arc::new(MemoryMailer::default()))
        .unwrap()
        .with_clock(clock.clone())
        .on_event(move |event| log.lock().unwrap().push(event.clone()));
    let take = || std::mem::take(&mut *heard.lock().unwrap());

    // A sign-up that signs in at once is a sign-in, with its password.
    let started = match auth
        .register_password(
            Some("dee@example.com"),
            None,
            "a-long-enough-passphrase",
            "1.1.1.1",
            None,
            None,
        )
        .await
        .unwrap()
    {
        PasswordSignupOutcome::Login(LoginOutcome::Authenticated(s)) => s,
        _ => panic!("expected a direct sign-in"),
    };
    let id = started.user.id;
    assert_eq!(
        take(),
        vec![AuthEvent::SignedIn {
            user_id: id,
            session_id: started.session.id.clone(),
            factors: vec![Factor::Password],
            bearer: false,
        }]
    );

    // TOTP added, then the password changed.
    let setup = auth.begin_totp_setup(&started.user).await.unwrap();
    let secret = base32_decode(&setup.secret).unwrap();
    let code =
        |clock: &MockClock| totp_at_step(&secret, clock.now_unix().div_euclid(TOTP_PERIOD_SECS));
    let confirmed = auth
        .confirm_totp_setup(&started.session, &started.user, &code(&clock))
        .await
        .unwrap();
    let (_, sess) = auth
        .set_password(
            &confirmed.session,
            &started.user,
            Some("a-long-enough-passphrase"),
            "another-long-passphrase",
        )
        .await
        .unwrap();
    let changed = |credential, change| AuthEvent::CredentialChanged {
        user_id: id,
        credential,
        change,
        credential_id: None,
    };
    assert_eq!(
        take(),
        vec![
            changed(Credential::Totp, CredentialChange::Added),
            changed(Credential::Password, CredentialChange::Changed),
        ]
    );

    // A wrong password tells of the failure; nobody's account tells of nothing.
    assert!(
        auth.login_password("dee@example.com", "wrong-passphrase-123", "1.1.1.1", None)
            .await
            .is_err()
    );
    assert!(
        auth.login_password(
            "nobody@example.com",
            "wrong-passphrase-123",
            "1.1.1.1",
            None
        )
        .await
        .is_err()
    );
    assert_eq!(
        take(),
        vec![AuthEvent::SignInFailed {
            user_id: id,
            factor: Factor::Password
        }]
    );

    // Password then a wrong TOTP code, then a recovery code: both factors named.
    let LoginOutcome::MfaRequired { mfa_cookie, .. } = auth
        .login_password(
            "dee@example.com",
            "another-long-passphrase",
            "1.1.1.1",
            None,
        )
        .await
        .unwrap()
    else {
        panic!("expected a second factor");
    };
    assert!(
        auth.finish_mfa_totp(&mfa_cookie, "000000", "1.1.1.1", None)
            .await
            .is_err()
    );
    let second = auth
        .finish_mfa_totp(&mfa_cookie, &confirmed.recovery_codes[0], "1.1.1.1", None)
        .await
        .unwrap();
    assert_eq!(
        take(),
        vec![
            AuthEvent::SignInFailed {
                user_id: id,
                factor: Factor::Totp
            },
            changed(Credential::RecoveryCode, CredentialChange::Used),
            AuthEvent::SignedIn {
                user_id: id,
                session_id: second.session.id.clone(),
                factors: vec![Factor::Password, Factor::Totp],
                bearer: false,
            },
        ]
    );

    // A step-up, on the rotated session.
    clock.advance(Duration::from_secs(30));
    let stepped = auth
        .step_up_totp(&second.session, &second.user, &code(&clock))
        .await
        .unwrap();
    assert_eq!(
        take(),
        vec![AuthEvent::SteppedUp {
            user_id: id,
            session_id: stepped.session.id.clone(),
            factor: Factor::Totp
        }]
    );

    // Signing out of one session, then every other revoked; TOTP removed.
    auth.revoke_session(&stepped.session).await.unwrap();
    assert_eq!(auth.revoke_all_sessions(id).await.unwrap(), 1);
    auth.disable_totp(&second.user).await.unwrap();
    auth.disable_totp(&second.user).await.unwrap(); // none left: nothing to tell
    assert_eq!(
        take(),
        vec![
            AuthEvent::SessionEnded {
                user_id: id,
                session_id: stepped.session.id.clone(),
                reason: SessionEnd::SignedOut
            },
            AuthEvent::SessionEnded {
                user_id: id,
                session_id: sess.id.clone(),
                reason: SessionEnd::Revoked
            },
            changed(Credential::Totp, CredentialChange::Removed),
        ]
    );

    // As JSON, its kind under "event".
    let json = serde_json::to_value(changed(Credential::Totp, CredentialChange::Removed)).unwrap();
    assert_eq!(
        json,
        serde_json::json!({"event": "credential_changed", "user_id": id, "credential": "totp", "change": "removed"})
    );
}
