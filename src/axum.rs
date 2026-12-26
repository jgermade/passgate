//! Axum endpoints for [`PassGate`].
//!
//! [`router`] mounts them all at passgate's default paths (the README's "HTTP Endpoints"), the
//! shortcut. For paths, prefixes or middleware of the application's own, the handlers
//! (`handle_*`) and the guards ([`require_same_origin`], [`require_user`], [`require_step_up`],
//! [`bearer_transport`], [`session_client`]) are public: each handler's documentation names
//! the guards it must sit behind (a handler needing the signed-in user answers 500 without [`require_user`], never
//! serving anyone). The DBSC handlers must be served at
//! [`crate::AuthConfig::dbsc_register_path`] and [`crate::AuthConfig::dbsc_refresh_path`]: the
//! browser is told those paths.
//!
//! ```no_run
//! use std::sync::Arc;
//! use axum::{middleware, routing::{get, post}, Router};
//! use passgate::axum::*;
//! use passgate::{AuthStore, Mailer, PassGate};
//!
//! fn auth_routes<S: AuthStore + 'static, M: Mailer + 'static>(auth: Arc<PassGate<S, M>>) -> Router {
//!     let sign_in = Router::new()
//!         .route("/sign-in/email", post(handle_email_login::<S, M>))
//!         .route("/sign-in/code", post(handle_code_login::<S, M>))
//!         .route_layer(middleware::from_fn_with_state(auth.clone(), require_same_origin::<S, M>));
//!     let account = Router::new()
//!         .route("/me", get(handle_account::<S, M>))
//!         .route("/sign-out", post(handle_logout::<S, M>))
//!         .route_layer(middleware::from_fn_with_state(auth.clone(), require_user::<S, M>));
//!     Router::new().merge(sign_in).merge(account).with_state(auth)
//! }
//! ```

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRequestParts, Path, Query, Request, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, COOKIE, ORIGIN, REFERER, SET_COOKIE, USER_AGENT,
};
use axum::http::request::Parts;
use axum::http::{Extensions, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use cookie::time::Duration as CookieDuration;
use cookie::{Cookie, SameSite};
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};

use crate::crypto::ct_eq;
use crate::dbsc::DbscInstructions;
use crate::email::Mailer;
use crate::error::AuthError;
use crate::service::{
    DbscRefreshOutcome, LoginOutcome, PassGate, PasswordSignupOutcome, StartedSession,
};
use crate::stepup::STEP_UP_HEADER;
use crate::store::{ApiKeyRecord, AuthStore, PasskeyRecord, Session, User};

const CSRF_HEADER: &str = "X-CSRF-Token";
/// Request header asking a login for a bearer session (`bearer`) in place of cookies.
pub const TRANSPORT_HEADER: &str = "X-Session-Transport";
/// Header carrying a flow's state (`name=value`) for a native client, in place of a cookie:
/// sent by the server where it would set the cookie (an empty value clears it), echoed by the
/// client on the flow's next request.
pub const FLOW_HEADER: &str = "X-PassGate-Flow";
const CORP_HEADER: &str = "Cross-Origin-Resource-Policy";
/// Request header carrying an API key ([`require_api_key`]); `Authorization: Bearer <key>` works
/// too.
pub const API_KEY_HEADER: &str = "X-API-Key";

/// Authenticated session and user inserted into request extensions by [`require_user`].
#[derive(Debug, Clone)]
pub struct Authenticated {
    pub session: Session,
    pub user: User,
}

/// The API key a request came with and the user it acts for, inserted into request extensions by
/// [`require_api_key`]. Check a scope with `key.allows("…")`.
#[derive(Debug, Clone)]
pub struct ApiKeyAuthenticated {
    pub key: ApiKeyRecord,
    pub user: User,
}

#[derive(Serialize)]
struct ApiErrorBody {
    error: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    expired: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    step_up_required: bool,
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    json_response(
        status,
        &ApiErrorBody {
            error: msg.into(),
            expired: false,
            step_up_required: false,
        },
    )
}

fn json_response<T: Serialize>(status: StatusCode, body: &T) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn map_error(err: AuthError) -> Response {
    match err {
        AuthError::InvalidInput(msg) => json_error(StatusCode::BAD_REQUEST, msg),
        AuthError::Unauthenticated => json_error(
            StatusCode::UNAUTHORIZED,
            "Your session has ended. Please sign in again.",
        ),
        AuthError::Forbidden(msg) => json_error(StatusCode::FORBIDDEN, msg),
        AuthError::StepUpRequired => json_response(
            StatusCode::FORBIDDEN,
            &ApiErrorBody {
                error: "Confirm with your passkey to continue.".into(),
                expired: false,
                step_up_required: true,
            },
        ),
        AuthError::NotFound => json_error(StatusCode::NOT_FOUND, "Not found."),
        AuthError::Conflict => json_error(StatusCode::CONFLICT, "Already exists."),
        AuthError::RateLimited => json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many codes requested. Wait a few minutes and try again.",
        ),
        AuthError::CodeExpired => json_response(
            StatusCode::UNAUTHORIZED,
            &ApiErrorBody {
                error: "That code has expired or was tried too many times. Ask for a new one."
                    .into(),
                expired: true,
                step_up_required: false,
            },
        ),
        AuthError::InvalidCode => json_error(
            StatusCode::UNAUTHORIZED,
            "That code is not right. Check the email and try again.",
        ),
        AuthError::WebAuthn(msg) => json_error(StatusCode::FORBIDDEN, msg),
        AuthError::DbscFailed(_) => {
            let mut resp = json_response(StatusCode::UNAUTHORIZED, &DbscInstructions::terminate());
            resp.headers_mut().insert(
                HeaderName::from_static("cross-origin-resource-policy"),
                HeaderValue::from_static("same-origin"),
            );
            resp
        }
        AuthError::InvalidConfig(_) | AuthError::Mailer(_) | AuthError::Store(_) => {
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong.")
        }
    }
}

fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(COOKIE) {
        let Ok(raw) = val.to_str() else { continue };
        for part in raw.split(';') {
            if let Ok(c) = Cookie::parse(part.trim())
                && c.name() == name
            {
                return Some(c.value().to_string());
            }
        }
    }
    None
}

fn build_set_cookie(name: &str, value: &str, max_age_secs: i64, secure: bool) -> HeaderValue {
    let cookie = Cookie::build((name.to_string(), value.to_string()))
        .path("/")
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Lax)
        .max_age(CookieDuration::seconds(max_age_secs.max(1)))
        .build();
    HeaderValue::from_str(&cookie.to_string()).expect("valid Set-Cookie header")
}

fn build_clear_cookie(name: &str, secure: bool) -> HeaderValue {
    let cookie = Cookie::build((name.to_string(), String::new()))
        .path("/")
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Lax)
        .max_age(CookieDuration::seconds(0))
        .build();
    HeaderValue::from_str(&cookie.to_string()).expect("valid clear Set-Cookie header")
}

fn check_same_origin(headers: &HeaderMap, expected_origin: &str) -> bool {
    if let Some(o) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {
        return o == expected_origin;
    }
    if let Some(r) = headers.get(REFERER).and_then(|v| v.to_str().ok()) {
        return r == expected_origin
            || r.strip_prefix(expected_origin)
                .is_some_and(|rest| rest.starts_with('/'));
    }
    false
}

/// The token of an `Authorization: Bearer` header.
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = raw.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// Whether a request is a native client's, answered with bearer tokens and flow headers in
/// place of cookies: bearer sessions enabled, and a bearer token or `X-Session-Transport: bearer`.
fn wants_bearer<S: AuthStore, M: Mailer>(auth: &PassGate<S, M>, headers: &HeaderMap) -> bool {
    auth.config().bearer_sessions
        && (bearer_token(headers).is_some()
            || headers
                .get(TRANSPORT_HEADER)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("bearer")))
}

/// Build an Axum [`Router`] exposing all composable auth endpoints (Email+OTP,
/// Password, TOTP, WebAuthn passkeys, 2FA, step-up, and DBSC) at passgate's default paths,
/// guarded, with [`bearer_transport`]: a shortcut over the public handlers (see the module's
/// documentation to mount them on routes of your own).
pub fn router<S, M>(auth: Arc<PassGate<S, M>>) -> Router
where
    S: AuthStore + 'static,
    M: Mailer + 'static,
{
    let dbsc_reg_path = auth.config().dbsc_register_path.clone();
    let dbsc_ref_path = auth.config().dbsc_refresh_path.clone();

    let public_login = Router::new()
        .route("/api/login/email", post(handle_email_login::<S, M>))
        .route("/api/login/email", delete(handle_email_cancel::<S, M>))
        .route("/api/login/code", post(handle_code_login::<S, M>))
        .route("/api/login/password", post(handle_password_login::<S, M>))
        .route("/api/login/totp", post(handle_totp_login::<S, M>))
        .route(
            "/api/login/passkey/options",
            post(handle_passkey_login_options::<S, M>),
        )
        .route("/api/login/passkey", post(handle_passkey_login::<S, M>))
        .route("/api/login/2fa/totp", post(handle_mfa_totp::<S, M>))
        .route("/api/login/2fa/email", post(handle_mfa_email_start::<S, M>))
        .route(
            "/api/login/2fa/email/verify",
            post(handle_mfa_email_finish::<S, M>),
        )
        .route(
            "/api/login/2fa/passkey/options",
            post(handle_mfa_passkey_options::<S, M>),
        )
        .route(
            "/api/login/2fa/passkey",
            post(handle_mfa_passkey_finish::<S, M>),
        )
        .route(
            "/api/register/password",
            post(handle_password_register::<S, M>),
        )
        .route("/api/verify-email", post(handle_verify_email::<S, M>))
        .layer(middleware::from_fn_with_state(
            auth.clone(),
            require_same_origin::<S, M>,
        ));

    let sensitive_user = Router::new()
        .route(
            "/api/account/passkeys",
            post(handle_passkey_register::<S, M>),
        )
        .route(
            "/api/account/passkeys/{id}",
            delete(handle_delete_passkey::<S, M>),
        )
        .route("/api/account/password", post(handle_set_password::<S, M>))
        .route("/api/account/email", post(handle_email_change::<S, M>))
        .route("/api/account/totp/setup", post(handle_totp_setup::<S, M>))
        .route("/api/account/totp", delete(handle_delete_totp::<S, M>))
        .route("/api/account/api-keys", post(handle_create_api_key::<S, M>))
        .layer(middleware::from_fn_with_state(
            auth.clone(),
            require_step_up::<S, M>,
        ));

    let protected_user = Router::new()
        .route("/api/logout", post(handle_logout::<S, M>))
        .route("/api/account", get(handle_account::<S, M>))
        .route(
            "/api/account/passkeys/options",
            post(handle_passkey_register_options::<S, M>),
        )
        .route(
            "/api/account/totp/confirm",
            post(handle_totp_confirm::<S, M>),
        )
        .route(
            "/api/auth/step-up/options",
            post(handle_step_up_options::<S, M>),
        )
        .route(
            "/api/account/email/verify",
            post(handle_email_change_verify::<S, M>),
        )
        .route("/api/account/sessions", get(handle_sessions::<S, M>))
        .route("/api/account/api-keys", get(handle_api_keys::<S, M>))
        .route(
            "/api/account/api-keys/{id}",
            delete(handle_revoke_api_key::<S, M>),
        )
        .route(
            "/api/account/sessions/{id}",
            delete(handle_revoke_session::<S, M>),
        )
        .route(
            "/api/account/sessions/revoke-others",
            post(handle_revoke_other_sessions::<S, M>),
        )
        .route("/api/auth/step-up", post(handle_step_up::<S, M>))
        .route("/api/auth/step-up/totp", post(handle_step_up_totp::<S, M>))
        .route(
            "/api/auth/step-up/email",
            post(handle_step_up_email_start::<S, M>),
        )
        .route(
            "/api/auth/step-up/email/verify",
            post(handle_step_up_email::<S, M>),
        )
        .merge(sensitive_user)
        .layer(middleware::from_fn_with_state(
            auth.clone(),
            require_user::<S, M>,
        ));

    let dbsc_routes = Router::new()
        .route(&dbsc_reg_path, post(handle_dbsc_register::<S, M>))
        .route(&dbsc_ref_path, post(handle_dbsc_refresh::<S, M>));

    Router::new()
        .merge(public_login)
        .merge(protected_user)
        .merge(dbsc_routes)
        .layer(middleware::from_fn_with_state(
            auth.clone(),
            session_client::<S, M>,
        ))
        .layer(middleware::from_fn_with_state(
            auth.clone(),
            bearer_transport::<S, M>,
        ))
        .with_state(auth)
}

/// Middleware serving native clients with bearer sessions ([`crate::AuthConfig::bearer_sessions`]),
/// for requests carrying `Authorization: Bearer` or `X-Session-Transport: bearer`; others pass
/// untouched. Applied by [`router`]; the same flows as a browser's, cookies swapped for headers:
///
/// - Coming in, the request's cookies are dropped (nothing ambient: no CSRF to guard against),
///   and each `X-PassGate-Flow: name=value` header becomes a cookie for the flow's handler.
/// - Going out, each flow cookie set becomes an `X-PassGate-Flow` header; a session started
///   becomes a bearer session, its token in the JSON body (`token`, `expires_at`) in place of
///   `csrf`; DBSC's registration header is dropped.
pub async fn bearer_transport<S, M>(
    State(auth): State<Arc<PassGate<S, M>>>,
    mut req: Request,
    next: Next,
) -> Response
where
    S: AuthStore + 'static,
    M: Mailer + 'static,
{
    if !wants_bearer(&auth, req.headers()) {
        return next.run(req).await;
    }
    let (client_ip, user_agent) = client_of(&auth, &req);
    let names = auth.config().cookie_names();
    let flow_names = [
        &names.email_login,
        &names.passkey,
        &names.step_up,
        &names.mfa,
        &names.email_verify,
        &names.email_change,
        &names.step_up_email,
    ];
    let flows: Vec<String> = req
        .headers()
        .get_all(FLOW_HEADER)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            let name = name.trim();
            (flow_names.iter().any(|n| n.as_str() == name) && !value.trim().is_empty())
                .then(|| format!("{name}={}", value.trim()))
        })
        .collect();
    req.headers_mut().remove(COOKIE);
    if !flows.is_empty()
        && let Ok(val) = HeaderValue::from_str(&flows.join("; "))
    {
        req.headers_mut().insert(COOKIE, val);
    }

    let resp = next.run(req).await;
    let (mut parts, body) = resp.into_parts();
    let set: Vec<String> = parts
        .headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect();
    parts.headers.remove(SET_COOKIE);
    parts
        .headers
        .remove(HeaderName::from_static("secure-session-registration"));
    let mut session_token = None;
    for raw in set {
        let Some((name, value)) = raw.split(';').next().and_then(|p| p.split_once('=')) else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        if name == names.session {
            if !value.is_empty() {
                session_token = Some(value.to_string());
            }
        } else if flow_names.iter().any(|n| n.as_str() == name)
            && let Ok(val) = HeaderValue::from_str(&format!("{name}={value}"))
        {
            parts
                .headers
                .append(HeaderName::from_static("x-passgate-flow"), val);
        }
    }
    let Some(token) = session_token else {
        return Response::from_parts(parts, body);
    };
    let started = match auth.exchange_for_bearer(&token).await {
        Ok(started) => started,
        Err(err) => return map_error(err),
    };
    let _ = auth
        .note_session_client(&started.session.id, &client_ip, &user_agent)
        .await;
    let bytes = axum::body::to_bytes(body, 1 << 20)
        .await
        .unwrap_or_default();
    let mut json = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .filter(serde_json::Value::is_object)
        .unwrap_or_else(|| serde_json::json!({}));
    if let Some(obj) = json.as_object_mut() {
        obj.remove("csrf");
        obj.insert("token".into(), started.cookie_token.into());
        obj.insert("expires_at".into(), started.session.expires_at.into());
    }
    parts.headers.remove(CSRF_HEADER);
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    parts.headers.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Response::from_parts(parts, axum::body::Body::from(json.to_string()))
}

/// The client's IP and `User-Agent`, as a session's list shows them.
fn client_of<S: AuthStore, M: Mailer>(auth: &PassGate<S, M>, req: &Request) -> (String, String) {
    let user_agent = req
        .headers()
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    (
        client_ip(
            req.headers(),
            req.extensions(),
            auth.config().trusted_proxies,
        ),
        user_agent.to_string(),
    )
}

/// Middleware noting the client's IP and `User-Agent` on each session a response starts or
/// rotates ([`PassGate::note_session_client`]), for [`handle_sessions`]. Applied by [`router`]
/// inside [`bearer_transport`]; layer it the same way on routes of your own.
pub async fn session_client<S, M>(
    State(auth): State<Arc<PassGate<S, M>>>,
    req: Request,
    next: Next,
) -> Response
where
    S: AuthStore + 'static,
    M: Mailer + 'static,
{
    let (client_ip, user_agent) = client_of(&auth, &req);
    let resp = next.run(req).await;
    let name = auth.config().cookie_names().session;
    let token = resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|raw| raw.split(';').next()?.split_once('='))
        .find(|(n, v)| n.trim() == name && !v.trim().is_empty())
        .map(|(_, v)| v.trim().to_string());
    if let Some(token) = token
        && let Ok(sess) = auth.store().session_by_token(&token, auth.now_unix()).await
    {
        let _ = auth
            .note_session_client(&sess.id, &client_ip, &user_agent)
            .await;
    }
    resp
}

/// Middleware enforcing same-origin (`Origin` or `Referer`) on unauthenticated POST/DELETE endpoints.
pub async fn require_same_origin<S, M>(
    State(auth): State<Arc<PassGate<S, M>>>,
    req: Request,
    next: Next,
) -> Response
where
    S: AuthStore + 'static,
    M: Mailer + 'static,
{
    if !wants_bearer(&auth, req.headers())
        && !check_same_origin(req.headers(), &auth.config().origin())
    {
        return json_error(StatusCode::FORBIDDEN, "Cross-origin request blocked.");
    }
    next.run(req).await
}

/// Middleware authenticating the short-lived session cookie, enforcing `Origin` + `X-CSRF-Token`
/// on state-changing methods, and inserting [`Authenticated`] into request extensions.
///
/// With [`crate::AuthConfig::bearer_sessions`], an `Authorization: Bearer` header is taken
/// instead: a bearer session's token, no cookie read, no `Origin` or CSRF check (a header the
/// browser never sends by itself).
pub async fn require_user<S, M>(
    State(auth): State<Arc<PassGate<S, M>>>,
    mut req: Request,
    next: Next,
) -> Response
where
    S: AuthStore + 'static,
    M: Mailer + 'static,
{
    if auth.config().bearer_sessions
        && let Some(token) = bearer_token(req.headers())
    {
        let (session, user) = match auth.authenticate_bearer(token).await {
            Ok(pair) => pair,
            Err(err) => return map_error(err),
        };
        req.extensions_mut().insert(Authenticated { session, user });
        return next.run(req).await;
    }
    let names = auth.config().cookie_names();
    let Some(token) = read_cookie(req.headers(), &names.session) else {
        return map_error(AuthError::Unauthenticated);
    };
    let (session, user) = match auth.authenticate_cookie(&token).await {
        Ok(pair) => pair,
        Err(err) => {
            let mut resp = map_error(err);
            resp.headers_mut().append(
                SET_COOKIE,
                build_clear_cookie(&names.session, auth.config().secure()),
            );
            return resp;
        }
    };

    if req.method() != Method::GET && req.method() != Method::HEAD {
        if !check_same_origin(req.headers(), &auth.config().origin()) {
            return json_error(StatusCode::FORBIDDEN, "Cross-origin request blocked.");
        }
        let csrf = req
            .headers()
            .get(CSRF_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if !ct_eq(csrf, &session.csrf_token) {
            return json_error(
                StatusCode::FORBIDDEN,
                "Invalid request token. Reload the page and try again.",
            );
        }
    }

    let extended_max_age = session
        .cookie_extended
        .then(|| session.expires_at - auth.now_unix());
    req.extensions_mut().insert(Authenticated { session, user });
    let mut resp = next.run(req).await;
    // Unless the handler set the session's cookie itself (rotated or cleared): the browser would
    // keep the last one, the token it has just lost.
    let own = format!("{}=", names.session);
    let already_set = resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .any(|v| v.as_bytes().starts_with(own.as_bytes()));
    if let Some(max_age) = extended_max_age
        && !already_set
    {
        resp.headers_mut().append(
            SET_COOKIE,
            build_set_cookie(&names.session, &token, max_age, auth.config().secure()),
        );
    }
    resp
}

/// Middleware enforcing a recent, single-use, user-verified passkey step-up (`X-Step-Up-Token`)
/// whenever passkeys are enabled and the user has at least one passkey registered.
///
/// Must be layered inside [`require_user`]. Mount this on your application's own sensitive routes.
pub async fn require_step_up<S, M>(
    State(auth): State<Arc<PassGate<S, M>>>,
    req: Request,
    next: Next,
) -> Response
where
    S: AuthStore + 'static,
    M: Mailer + 'static,
{
    let Some(authed) = req.extensions().get::<Authenticated>().cloned() else {
        return map_error(AuthError::Unauthenticated);
    };
    let step_up_tok = req
        .headers()
        .get(STEP_UP_HEADER)
        .and_then(|v| v.to_str().ok());
    if let Err(err) = auth
        .verify_step_up(&authed.session, &authed.user, step_up_tok)
        .await
    {
        return map_error(err);
    }
    next.run(req).await
}

/// Middleware for the application's own routes that scripts and other apps call with an API key
/// (`X-API-Key: <key>`, or `Authorization: Bearer <key>`): the key's record and its user go into
/// the request's extensions as [`ApiKeyAuthenticated`]; with no key, or one that does not work,
/// `401`. No cookie, CSRF token or step-up: a key is its own credential. Check its scopes in
/// the handler.
///
/// ```ignore
/// let api = Router::new()
///     .route("/api/v1/songs", get(list_songs))
///     .layer(middleware::from_fn_with_state(auth.clone(), passgate::axum::require_api_key));
/// ```
pub async fn require_api_key<S, M>(
    State(auth): State<Arc<PassGate<S, M>>>,
    mut req: Request,
    next: Next,
) -> Response
where
    S: AuthStore + 'static,
    M: Mailer + 'static,
{
    let key = req
        .headers()
        .get(API_KEY_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .or_else(|| bearer_token(req.headers()));
    let Some(key) = key else {
        return json_error(StatusCode::UNAUTHORIZED, "An API key is required.");
    };
    match auth.authenticate_api_key(key).await {
        Ok((key, user)) => {
            req.extensions_mut()
                .insert(ApiKeyAuthenticated { key, user });
            next.run(req).await
        }
        Err(AuthError::Unauthenticated) => {
            json_error(StatusCode::UNAUTHORIZED, "That API key does not work.")
        }
        Err(err) => map_error(err),
    }
}

/// The language a request asks in: the body's `locale` when it says, else the first tag of
/// `Accept-Language` (a BCP 47 tag of letters, digits and hyphens, at most 35 characters).
fn locale_of(body: Option<&str>, headers: &HeaderMap) -> Option<String> {
    let header = headers
        .get(axum::http::header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|v| v.split(';').next().unwrap_or_default());
    [body, header]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|tag| {
            !tag.is_empty()
                && *tag != "*"
                && tag.len() <= 35
                && tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
        .map(str::to_string)
}

/// The client's IP, as the per-IP limits count it: see [`crate::AuthConfig::trusted_proxies`].
#[derive(Debug, Clone)]
pub struct ClientIp(pub String);

impl<S: AuthStore, M: Mailer> FromRequestParts<Arc<PassGate<S, M>>> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        auth: &Arc<PassGate<S, M>>,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(client_ip(
            &parts.headers,
            &parts.extensions,
            auth.config().trusted_proxies,
        )))
    }
}

fn client_ip(headers: &HeaderMap, extensions: &Extensions, trusted_proxies: usize) -> String {
    // Every line of the header: a proxy may add its own instead of extending the client's.
    let forwarded: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .collect();
    if trusted_proxies > 0
        && let Some(ip) = forwarded.iter().nth_back(trusted_proxies - 1)
        && !ip.is_empty()
    {
        return (*ip).to_string();
    }
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map_or_else(|| "unknown".into(), |c| c.0.ip().to_canonical().to_string())
}

fn started_session_response<S: AuthStore, M: Mailer>(
    auth: &PassGate<S, M>,
    started: StartedSession,
) -> Response {
    let names = auth.config().cookie_names();
    let mut resp = json_response(
        StatusCode::OK,
        &serde_json::json!({
            "user": started.user,
            "csrf": started.session.csrf_token,
        }),
    );
    let max_age = started.session.expires_at - auth.now_unix();
    resp.headers_mut().append(
        SET_COOKIE,
        build_set_cookie(
            &names.session,
            &started.cookie_token,
            max_age,
            auth.config().secure(),
        ),
    );
    if let Some(reg_hdr) = started.dbsc_registration_header
        && let Ok(val) = HeaderValue::from_str(&reg_hdr)
    {
        resp.headers_mut()
            .insert(HeaderName::from_static("secure-session-registration"), val);
    }
    resp
}

fn login_outcome_response<S: AuthStore, M: Mailer>(
    auth: &PassGate<S, M>,
    outcome: LoginOutcome,
) -> Response {
    let names = auth.config().cookie_names();
    match outcome {
        LoginOutcome::Authenticated(started) => started_session_response(auth, *started),
        LoginOutcome::MfaRequired {
            mfa_cookie,
            methods,
        } => {
            let mut resp = json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "mfa_required": true,
                    "methods": methods,
                }),
            );
            resp.headers_mut().append(
                SET_COOKIE,
                build_set_cookie(
                    &names.mfa,
                    &mfa_cookie,
                    auth.config().mfa_flow_ttl.as_secs() as i64,
                    auth.config().secure(),
                ),
            );
            resp
        }
    }
}

#[derive(Deserialize)]
/// Body of [`handle_email_login`]: `email`, `username` or `identifier`.
pub struct EmailLoginReq {
    #[serde(default)]
    email: String,
    #[serde(default)]
    identifier: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    locale: Option<String>,
}

impl EmailLoginReq {
    fn identifier(&self) -> &str {
        if !self.identifier.trim().is_empty() {
            &self.identifier
        } else if !self.email.trim().is_empty() {
            &self.email
        } else {
            &self.username
        }
    }
}

/// Start an email (or username) + OTP sign-in: sends the code, sets the flow cookie. Behind [`require_same_origin`].
pub async fn handle_email_login<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    ClientIp(client_ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<EmailLoginReq>,
) -> Response {
    let locale = locale_of(req.locale.as_deref(), &headers);
    match auth
        .start_email_login(req.identifier(), &client_ip, locale.as_deref())
        .await
    {
        Ok((email, flow_cookie)) => {
            let names = auth.config().cookie_names();
            let mut resp = json_response(StatusCode::OK, &serde_json::json!({ "email": email }));
            resp.headers_mut().append(
                SET_COOKIE,
                build_set_cookie(
                    &names.email_login,
                    &flow_cookie,
                    auth.config().email_code_ttl.as_secs() as i64,
                    auth.config().secure(),
                ),
            );
            resp
        }
        Err(err) => map_error(err),
    }
}

/// Cancel a pending email OTP sign-in. Behind [`require_same_origin`].
pub async fn handle_email_cancel<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
) -> Response {
    let names = auth.config().cookie_names();
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().append(
        SET_COOKIE,
        build_clear_cookie(&names.email_login, auth.config().secure()),
    );
    resp
}

#[derive(Deserialize)]
/// Body carrying a six-digit `code`.
pub struct CodeLoginReq {
    code: String,
}

/// Verify the emailed code: starts a session or asks for a second factor. Behind [`require_same_origin`].
pub async fn handle_code_login<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    headers: HeaderMap,
    Json(req): Json<CodeLoginReq>,
) -> Response {
    let names = auth.config().cookie_names();
    let Some(flow_cookie) = read_cookie(&headers, &names.email_login) else {
        return map_error(AuthError::CodeExpired);
    };
    let prev_session = read_cookie(&headers, &names.session);
    match auth
        .finish_email_login_outcome(&flow_cookie, &req.code, prev_session.as_deref())
        .await
    {
        Ok(outcome) => {
            let mut resp = login_outcome_response(&auth, outcome);
            resp.headers_mut().append(
                SET_COOKIE,
                build_clear_cookie(&names.email_login, auth.config().secure()),
            );
            resp
        }
        Err(err @ AuthError::CodeExpired) => {
            let mut resp = map_error(err);
            resp.headers_mut().append(
                SET_COOKIE,
                build_clear_cookie(&names.email_login, auth.config().secure()),
            );
            resp
        }
        Err(err) => map_error(err),
    }
}

#[derive(Deserialize)]
/// Body of [`handle_password_login`]: `email`, `username` or `identifier`, and `password`.
pub struct PasswordLoginReq {
    #[serde(default)]
    identifier: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    username: String,
    password: String,
}

impl PasswordLoginReq {
    fn identifier(&self) -> &str {
        if !self.identifier.trim().is_empty() {
            &self.identifier
        } else if !self.email.trim().is_empty() {
            &self.email
        } else {
            &self.username
        }
    }
}

/// Sign in with email or username and password. Behind [`require_same_origin`].
pub async fn handle_password_login<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    ClientIp(client_ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<PasswordLoginReq>,
) -> Response {
    let names = auth.config().cookie_names();
    let prev_session = read_cookie(&headers, &names.session);
    match auth
        .login_password(
            req.identifier(),
            &req.password,
            &client_ip,
            prev_session.as_deref(),
        )
        .await
    {
        Ok(outcome) => login_outcome_response(&auth, outcome),
        Err(err) => map_error(err),
    }
}

/// Standalone TOTP sign-in. Behind [`require_same_origin`].
pub async fn handle_totp_login<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    ClientIp(client_ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<CodeLoginReq>,
) -> Response {
    let names = auth.config().cookie_names();
    let prev_session = read_cookie(&headers, &names.session);
    match auth
        .login_totp(&req.code, &client_ip, prev_session.as_deref())
        .await
    {
        Ok(outcome) => login_outcome_response(&auth, outcome),
        Err(err) => map_error(err),
    }
}

#[derive(Deserialize)]
/// Body of [`handle_password_register`]: `email` and/or `username`, and `password`.
pub struct PasswordRegisterReq {
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    username: Option<String>,
    password: String,
    #[serde(default)]
    locale: Option<String>,
}

/// Password sign-up, sending the ownership code when email verification is on. Behind [`require_same_origin`].
pub async fn handle_password_register<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    ClientIp(client_ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<PasswordRegisterReq>,
) -> Response {
    let names = auth.config().cookie_names();
    let prev_session = read_cookie(&headers, &names.session);
    match auth
        .register_password(
            req.email.as_deref(),
            req.username.as_deref(),
            &req.password,
            &client_ip,
            locale_of(req.locale.as_deref(), &headers).as_deref(),
            prev_session.as_deref(),
        )
        .await
    {
        Ok(PasswordSignupOutcome::VerificationRequired {
            email,
            verify_cookie,
        }) => {
            let mut resp = json_response(
                StatusCode::CREATED,
                &serde_json::json!({
                    "verification_required": true,
                    "email": email,
                }),
            );
            resp.headers_mut().append(
                SET_COOKIE,
                build_set_cookie(
                    &names.email_verify,
                    &verify_cookie,
                    auth.config().email_code_ttl.as_secs() as i64,
                    auth.config().secure(),
                ),
            );
            resp
        }
        Ok(PasswordSignupOutcome::Login(outcome)) => login_outcome_response(&auth, outcome),
        Err(err) => map_error(err),
    }
}

/// Verify a sign-up's ownership code and sign in. Behind [`require_same_origin`].
pub async fn handle_verify_email<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    headers: HeaderMap,
    Json(req): Json<CodeLoginReq>,
) -> Response {
    let names = auth.config().cookie_names();
    let Some(verify_cookie) = read_cookie(&headers, &names.email_verify) else {
        return map_error(AuthError::CodeExpired);
    };
    let prev_session = read_cookie(&headers, &names.session);
    match auth
        .verify_email_ownership(&verify_cookie, &req.code, prev_session.as_deref())
        .await
    {
        Ok(outcome) => {
            let mut resp = login_outcome_response(&auth, outcome);
            resp.headers_mut().append(
                SET_COOKIE,
                build_clear_cookie(&names.email_verify, auth.config().secure()),
            );
            resp
        }
        Err(err @ AuthError::CodeExpired) => {
            let mut resp = map_error(err);
            resp.headers_mut().append(
                SET_COOKIE,
                build_clear_cookie(&names.email_verify, auth.config().secure()),
            );
            resp
        }
        Err(err) => map_error(err),
    }
}

/// Second factor: a TOTP or recovery code. Behind [`require_same_origin`].
pub async fn handle_mfa_totp<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    ClientIp(client_ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<CodeLoginReq>,
) -> Response {
    let names = auth.config().cookie_names();
    let Some(mfa_cookie) = read_cookie(&headers, &names.mfa) else {
        return map_error(AuthError::Unauthenticated);
    };
    let prev_session = read_cookie(&headers, &names.session);
    match auth
        .finish_mfa_totp(&mfa_cookie, &req.code, &client_ip, prev_session.as_deref())
        .await
    {
        Ok(started) => {
            let mut resp = started_session_response(&auth, started);
            resp.headers_mut().append(
                SET_COOKIE,
                build_clear_cookie(&names.mfa, auth.config().secure()),
            );
            resp
        }
        Err(err) => map_error(err),
    }
}

/// Second factor: send a code to the pending user's email. Behind [`require_same_origin`].
pub async fn handle_mfa_email_start<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    ClientIp(client_ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let names = auth.config().cookie_names();
    let Some(mfa_cookie) = read_cookie(&headers, &names.mfa) else {
        return map_error(AuthError::Unauthenticated);
    };
    let locale = locale_of(None, &headers);
    match auth
        .start_mfa_email(&mfa_cookie, &client_ip, locale.as_deref())
        .await
    {
        Ok((email, mfa_email_cookie)) => {
            let mut resp = json_response(StatusCode::OK, &serde_json::json!({ "email": email }));
            resp.headers_mut().append(
                SET_COOKIE,
                build_set_cookie(
                    &names.email_login,
                    &mfa_email_cookie,
                    auth.config().email_code_ttl.as_secs() as i64,
                    auth.config().secure(),
                ),
            );
            resp
        }
        Err(err) => map_error(err),
    }
}

/// Second factor: verify the emailed code. Behind [`require_same_origin`].
pub async fn handle_mfa_email_finish<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    headers: HeaderMap,
    Json(req): Json<CodeLoginReq>,
) -> Response {
    let names = auth.config().cookie_names();
    let Some(mfa_cookie) = read_cookie(&headers, &names.mfa) else {
        return map_error(AuthError::Unauthenticated);
    };
    let Some(mfa_email_cookie) = read_cookie(&headers, &names.email_login) else {
        return map_error(AuthError::CodeExpired);
    };
    let prev_session = read_cookie(&headers, &names.session);
    match auth
        .finish_mfa_email(
            &mfa_cookie,
            &mfa_email_cookie,
            &req.code,
            prev_session.as_deref(),
        )
        .await
    {
        Ok(started) => {
            let mut resp = started_session_response(&auth, started);
            resp.headers_mut().append(
                SET_COOKIE,
                build_clear_cookie(&names.email_login, auth.config().secure()),
            );
            resp.headers_mut().append(
                SET_COOKIE,
                build_clear_cookie(&names.mfa, auth.config().secure()),
            );
            resp
        }
        Err(err @ AuthError::CodeExpired) => {
            let mut resp = map_error(err);
            resp.headers_mut().append(
                SET_COOKIE,
                build_clear_cookie(&names.email_login, auth.config().secure()),
            );
            resp
        }
        Err(err) => map_error(err),
    }
}

/// Second factor: start a passkey ceremony. Behind [`require_same_origin`].
pub async fn handle_mfa_passkey_options<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    headers: HeaderMap,
) -> Response {
    let names = auth.config().cookie_names();
    let Some(mfa_cookie) = read_cookie(&headers, &names.mfa) else {
        return map_error(AuthError::Unauthenticated);
    };
    match auth.begin_mfa_passkey(&mfa_cookie).await {
        Ok((options, ceremony_cookie)) => {
            let mut resp = json_response(StatusCode::OK, &options);
            resp.headers_mut().append(
                SET_COOKIE,
                build_set_cookie(
                    &names.passkey,
                    &ceremony_cookie,
                    auth.config().passkey_ceremony_ttl.as_secs() as i64,
                    auth.config().secure(),
                ),
            );
            resp
        }
        Err(err) => map_error(err),
    }
}

/// Second factor: verify the passkey. Behind [`require_same_origin`].
pub async fn handle_mfa_passkey_finish<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    headers: HeaderMap,
    Json(cred): Json<PublicKeyCredential>,
) -> Response {
    let names = auth.config().cookie_names();
    let Some(mfa_cookie) = read_cookie(&headers, &names.mfa) else {
        return map_error(AuthError::Unauthenticated);
    };
    let Some(ceremony_cookie) = read_cookie(&headers, &names.passkey) else {
        return json_error(StatusCode::BAD_REQUEST, "2FA attempt expired.");
    };
    let prev_session = read_cookie(&headers, &names.session);
    let mut resp = match auth
        .finish_mfa_passkey(
            &mfa_cookie,
            &ceremony_cookie,
            &cred,
            prev_session.as_deref(),
        )
        .await
    {
        Ok(started) => {
            let mut resp = started_session_response(&auth, started);
            resp.headers_mut().append(
                SET_COOKIE,
                build_clear_cookie(&names.mfa, auth.config().secure()),
            );
            resp
        }
        Err(err) => map_error(err),
    };
    resp.headers_mut().append(
        SET_COOKIE,
        build_clear_cookie(&names.passkey, auth.config().secure()),
    );
    resp
}

/// Start a discoverable passkey sign-in. Behind [`require_same_origin`].
pub async fn handle_passkey_login_options<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
) -> Response {
    match auth.begin_passkey_login().await {
        Ok((options, ceremony_cookie)) => {
            let names = auth.config().cookie_names();
            let mut resp = json_response(StatusCode::OK, &options);
            resp.headers_mut().append(
                SET_COOKIE,
                build_set_cookie(
                    &names.passkey,
                    &ceremony_cookie,
                    auth.config().passkey_ceremony_ttl.as_secs() as i64,
                    auth.config().secure(),
                ),
            );
            resp
        }
        Err(err) => map_error(err),
    }
}

/// Verify a passkey sign-in. Behind [`require_same_origin`].
pub async fn handle_passkey_login<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    headers: HeaderMap,
    Json(cred): Json<PublicKeyCredential>,
) -> Response {
    let names = auth.config().cookie_names();
    let Some(ceremony_cookie) = read_cookie(&headers, &names.passkey) else {
        return json_error(StatusCode::BAD_REQUEST, "Sign-in attempt expired.");
    };
    let prev_session = read_cookie(&headers, &names.session);
    let mut resp = match auth
        .finish_passkey_login_outcome(&ceremony_cookie, &cred, prev_session.as_deref())
        .await
    {
        Ok(outcome) => login_outcome_response(&auth, outcome),
        Err(err) => map_error(err),
    };
    resp.headers_mut().append(
        SET_COOKIE,
        build_clear_cookie(&names.passkey, auth.config().secure()),
    );
    resp
}

/// Revoke the session. Behind [`require_user`].
pub async fn handle_logout<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
) -> Response {
    let _ = auth.revoke_session(&authed.session).await;
    let names = auth.config().cookie_names();
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().append(
        SET_COOKIE,
        build_clear_cookie(&names.session, auth.config().secure()),
    );
    resp
}

#[derive(Serialize)]
struct PasskeyView {
    id: i64,
    name: String,
    created_at: i64,
    last_used_at: i64,
}

impl From<PasskeyRecord> for PasskeyView {
    fn from(p: PasskeyRecord) -> Self {
        Self {
            id: p.id,
            name: p.name,
            created_at: p.created_at,
            last_used_at: p.last_used_at,
        }
    }
}

/// The signed-in user, CSRF token, passkeys and step-up methods. Behind [`require_user`].
pub async fn handle_account<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
) -> Response {
    let list = match auth.list_passkeys(&authed.user).await {
        Ok(l) => l,
        Err(err) => return map_error(err),
    };
    let step_up_methods = match auth.available_step_up_factors(&authed.user).await {
        Ok(m) => m,
        Err(err) => return map_error(err),
    };
    let credentials = match auth.credentials_of(&authed.user).await {
        Ok(c) => c,
        Err(err) => return map_error(err),
    };
    let passkeys: Vec<PasskeyView> = list.into_iter().map(PasskeyView::from).collect();
    json_response(
        StatusCode::OK,
        &serde_json::json!({
            "user": authed.user,
            "credentials": credentials,
            "csrf": authed.session.csrf_token,
            "device_bound": authed.session.is_device_bound(),
            "passkeys": passkeys,
            "step_up_methods": step_up_methods,
        }),
    )
}

#[derive(Deserialize)]
/// Body of [`handle_set_password`].
pub struct SetPasswordReq {
    #[serde(default)]
    current_password: Option<String>,
    new_password: String,
}

/// Set or change the password. Behind [`require_user`] and [`require_step_up`].
pub async fn handle_set_password<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
    Json(req): Json<SetPasswordReq>,
) -> Response {
    match auth
        .set_password(
            &authed.session,
            &authed.user,
            req.current_password.as_deref(),
            &req.new_password,
        )
        .await
    {
        Ok((new_cookie, rotated)) => {
            let names = auth.config().cookie_names();
            let mut resp = json_response(
                StatusCode::OK,
                &serde_json::json!({ "ok": true, "csrf": rotated.csrf_token }),
            );
            let max_age = rotated.expires_at - auth.now_unix();
            resp.headers_mut().append(
                SET_COOKIE,
                build_set_cookie(&names.session, &new_cookie, max_age, auth.config().secure()),
            );
            if let Ok(val) = HeaderValue::from_str(&rotated.csrf_token) {
                resp.headers_mut()
                    .insert(HeaderName::from_static("x-csrf-token"), val);
            }
            resp
        }
        Err(err) => map_error(err),
    }
}

/// Request body of [`handle_email_change`].
#[derive(Deserialize)]
pub struct EmailChangeReq {
    /// The address to move the account to.
    pub email: String,
    /// The language for the email; else the request's `Accept-Language`.
    #[serde(default)]
    pub locale: Option<String>,
}

/// Start changing the account's email address: a code goes to the new address. Behind
/// [`require_user`] and [`require_step_up`]. Answers `{ "email" }`, and `409` if another
/// account has the address.
pub async fn handle_email_change<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
    ClientIp(client_ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<EmailChangeReq>,
) -> Response {
    let locale = locale_of(req.locale.as_deref(), &headers);
    match auth
        .start_email_change(&authed.user, &req.email, &client_ip, locale.as_deref())
        .await
    {
        Ok((email, flow_cookie)) => {
            let names = auth.config().cookie_names();
            let mut resp = json_response(StatusCode::OK, &serde_json::json!({ "email": email }));
            resp.headers_mut().append(
                SET_COOKIE,
                build_set_cookie(
                    &names.email_change,
                    &flow_cookie,
                    auth.config().email_code_ttl.as_secs() as i64,
                    auth.config().secure(),
                ),
            );
            resp
        }
        Err(err) => map_error(err),
    }
}

/// Finish an email change with the code sent to the new address; the session rotates. Behind
/// [`require_user`]. Answers `{ "user", "csrf" }`.
pub async fn handle_email_change_verify<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
    headers: HeaderMap,
    Json(req): Json<CodeLoginReq>,
) -> Response {
    let names = auth.config().cookie_names();
    let secure = auth.config().secure();
    let Some(flow_cookie) = read_cookie(&headers, &names.email_change) else {
        return map_error(AuthError::CodeExpired);
    };
    match auth
        .finish_email_change(&authed.session, &authed.user, &flow_cookie, &req.code)
        .await
    {
        Ok((new_cookie, rotated, user)) => {
            let mut resp = json_response(
                StatusCode::OK,
                &serde_json::json!({ "user": user, "csrf": rotated.csrf_token }),
            );
            let max_age = rotated.expires_at - auth.now_unix();
            let h = resp.headers_mut();
            h.append(
                SET_COOKIE,
                build_set_cookie(&names.session, &new_cookie, max_age, secure),
            );
            h.append(SET_COOKIE, build_clear_cookie(&names.email_change, secure));
            if let Ok(val) = HeaderValue::from_str(&rotated.csrf_token) {
                h.insert(HeaderName::from_static("x-csrf-token"), val);
            }
            resp
        }
        Err(err @ (AuthError::CodeExpired | AuthError::Conflict)) => {
            let mut resp = map_error(err);
            resp.headers_mut()
                .append(SET_COOKIE, build_clear_cookie(&names.email_change, secure));
            resp
        }
        Err(err) => map_error(err),
    }
}

/// Generate a TOTP secret to enrol. Behind [`require_user`].
pub async fn handle_totp_setup<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
) -> Response {
    match auth.begin_totp_setup(&authed.user).await {
        Ok(setup) => json_response(StatusCode::OK, &setup),
        Err(err) => map_error(err),
    }
}

/// Confirm TOTP enrolment, returning recovery codes. Behind [`require_user`].
pub async fn handle_totp_confirm<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
    Json(req): Json<CodeLoginReq>,
) -> Response {
    match auth
        .confirm_totp_setup(&authed.session, &authed.user, &req.code)
        .await
    {
        Ok(res) => {
            let names = auth.config().cookie_names();
            let mut resp = json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "totp_enabled": true,
                    "recovery_codes": res.recovery_codes,
                    "csrf": res.session.csrf_token,
                }),
            );
            let max_age = res.session.expires_at - auth.now_unix();
            resp.headers_mut().append(
                SET_COOKIE,
                build_set_cookie(
                    &names.session,
                    &res.cookie_token,
                    max_age,
                    auth.config().secure(),
                ),
            );
            if let Ok(val) = HeaderValue::from_str(&res.session.csrf_token) {
                resp.headers_mut()
                    .insert(HeaderName::from_static("x-csrf-token"), val);
            }
            resp
        }
        Err(err) => map_error(err),
    }
}

/// Disable TOTP. Behind [`require_user`] and [`require_step_up`].
pub async fn handle_delete_totp<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
) -> Response {
    match auth.disable_totp(&authed.user).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => map_error(err),
    }
}

/// Step up with a TOTP code. Behind [`require_user`].
pub async fn handle_step_up_totp<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
    Json(req): Json<CodeLoginReq>,
) -> Response {
    match auth
        .step_up_totp(&authed.session, &authed.user, &req.code)
        .await
    {
        Ok(res) => {
            let names = auth.config().cookie_names();
            let mut resp = json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "step_up_token": res.step_up_token,
                    "csrf": res.session.csrf_token,
                }),
            );
            let max_age = res.session.expires_at - auth.now_unix();
            resp.headers_mut().append(
                SET_COOKIE,
                build_set_cookie(
                    &names.session,
                    &res.cookie_token,
                    max_age,
                    auth.config().secure(),
                ),
            );
            if let Ok(val) = HeaderValue::from_str(&res.session.csrf_token) {
                resp.headers_mut()
                    .insert(HeaderName::from_static("x-csrf-token"), val);
            }
            resp
        }
        Err(err) => map_error(err),
    }
}

/// Step up by email code: send a code to the account's verified address. Behind
/// [`require_user`]. Answers `{ "email" }`.
pub async fn handle_step_up_email_start<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
    ClientIp(client_ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let locale = locale_of(None, &headers);
    match auth
        .start_step_up_email(&authed.session, &authed.user, &client_ip, locale.as_deref())
        .await
    {
        Ok((email, flow_cookie)) => {
            let names = auth.config().cookie_names();
            let mut resp = json_response(StatusCode::OK, &serde_json::json!({ "email": email }));
            resp.headers_mut().append(
                SET_COOKIE,
                build_set_cookie(
                    &names.step_up_email,
                    &flow_cookie,
                    auth.config().email_code_ttl.as_secs() as i64,
                    auth.config().secure(),
                ),
            );
            resp
        }
        Err(err) => map_error(err),
    }
}

/// Step up by email code: verify the code. Behind [`require_user`]. Answers
/// `{ "step_up_token", "csrf" }`; the session rotates.
pub async fn handle_step_up_email<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
    headers: HeaderMap,
    Json(req): Json<CodeLoginReq>,
) -> Response {
    let names = auth.config().cookie_names();
    let secure = auth.config().secure();
    let Some(flow_cookie) = read_cookie(&headers, &names.step_up_email) else {
        return map_error(AuthError::CodeExpired);
    };
    match auth
        .finish_step_up_email(&authed.session, &authed.user, &flow_cookie, &req.code)
        .await
    {
        Ok(res) => {
            let mut resp = json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "step_up_token": res.step_up_token,
                    "csrf": res.session.csrf_token,
                }),
            );
            let max_age = res.session.expires_at - auth.now_unix();
            let h = resp.headers_mut();
            h.append(
                SET_COOKIE,
                build_set_cookie(&names.session, &res.cookie_token, max_age, secure),
            );
            h.append(SET_COOKIE, build_clear_cookie(&names.step_up_email, secure));
            if let Ok(val) = HeaderValue::from_str(&res.session.csrf_token) {
                h.insert(HeaderName::from_static("x-csrf-token"), val);
            }
            resp
        }
        Err(err @ AuthError::CodeExpired) => {
            let mut resp = map_error(err);
            resp.headers_mut()
                .append(SET_COOKIE, build_clear_cookie(&names.step_up_email, secure));
            resp
        }
        Err(err) => map_error(err),
    }
}

/// Start registering a passkey. Behind [`require_user`].
pub async fn handle_passkey_register_options<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
) -> Response {
    match auth.begin_passkey_register(&authed.user).await {
        Ok((options, ceremony_cookie)) => {
            let names = auth.config().cookie_names();
            let mut resp = json_response(StatusCode::OK, &options);
            resp.headers_mut().append(
                SET_COOKIE,
                build_set_cookie(
                    &names.passkey,
                    &ceremony_cookie,
                    auth.config().passkey_ceremony_ttl.as_secs() as i64,
                    auth.config().secure(),
                ),
            );
            resp
        }
        Err(err) => map_error(err),
    }
}

#[derive(Deserialize)]
/// Query of [`handle_passkey_register`]: the passkey's optional `name`.
pub struct PasskeyNameQuery {
    #[serde(default)]
    name: String,
}

/// Save a passkey. Behind [`require_user`] and [`require_step_up`].
pub async fn handle_passkey_register<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
    Query(q): Query<PasskeyNameQuery>,
    headers: HeaderMap,
    Json(cred): Json<RegisterPublicKeyCredential>,
) -> Response {
    let names = auth.config().cookie_names();
    let Some(ceremony_cookie) = read_cookie(&headers, &names.passkey) else {
        return json_error(StatusCode::BAD_REQUEST, "Registration attempt expired.");
    };
    let mut resp = match auth
        .finish_passkey_register(
            &authed.session,
            &authed.user,
            &ceremony_cookie,
            &q.name,
            &cred,
        )
        .await
    {
        Ok((rec, new_cookie, rotated)) => {
            let mut resp = json_response(StatusCode::OK, &PasskeyView::from(rec));
            let max_age = rotated.expires_at - auth.now_unix();
            resp.headers_mut().append(
                SET_COOKIE,
                build_set_cookie(&names.session, &new_cookie, max_age, auth.config().secure()),
            );
            if let Ok(val) = HeaderValue::from_str(&rotated.csrf_token) {
                resp.headers_mut()
                    .insert(HeaderName::from_static("x-csrf-token"), val);
            }
            resp
        }
        Err(err) => map_error(err),
    };
    resp.headers_mut().append(
        SET_COOKIE,
        build_clear_cookie(&names.passkey, auth.config().secure()),
    );
    resp
}

/// Delete a passkey (its ID the route's one path parameter). Behind [`require_user`] and [`require_step_up`].
pub async fn handle_delete_passkey<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
    Path(id): Path<i64>,
) -> Response {
    match auth.delete_passkey(&authed.user, id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => map_error(err),
    }
}

/// The signed-in user's live sessions, newest first, the asking one marked `current`:
/// `{"sessions": [...]}` ([`crate::SessionInfo`]). Behind [`require_user`].
pub async fn handle_sessions<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
) -> Response {
    match auth
        .list_sessions(&authed.user, Some(&authed.session))
        .await
    {
        Ok(sessions) => json_response(StatusCode::OK, &serde_json::json!({ "sessions": sessions })),
        Err(err) => map_error(err),
    }
}

/// Revoke one of the signed-in user's sessions (its ID the route's one path parameter); the
/// asking one too, its cookie then cleared. Behind [`require_user`].
pub async fn handle_revoke_session<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
    Path(id): Path<String>,
) -> Response {
    if let Err(err) = auth.revoke_user_session(&authed.user, &id).await {
        return map_error(err);
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    if id == authed.session.id && !authed.session.bearer {
        resp.headers_mut().append(
            SET_COOKIE,
            build_clear_cookie(
                &auth.config().cookie_names().session,
                auth.config().secure(),
            ),
        );
    }
    resp
}

/// Revoke every session of the signed-in user but the asking one: `{"revoked": n}`. Behind
/// [`require_user`].
pub async fn handle_revoke_other_sessions<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
) -> Response {
    match auth
        .revoke_other_sessions(&authed.user, &authed.session)
        .await
    {
        Ok(n) => json_response(StatusCode::OK, &serde_json::json!({ "revoked": n })),
        Err(err) => map_error(err),
    }
}

/// The signed-in user's API keys, oldest first: `{"api_keys": [...]}` ([`ApiKeyRecord`], never
/// the keys). Behind [`require_user`].
pub async fn handle_api_keys<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
) -> Response {
    match auth.list_api_keys(&authed.user).await {
        Ok(keys) => json_response(StatusCode::OK, &serde_json::json!({ "api_keys": keys })),
        Err(err) => map_error(err),
    }
}

/// Body of `POST /api/account/api-keys`.
#[derive(Debug, Deserialize)]
pub struct CreateApiKeyReq {
    /// What it is for ("backup script").
    pub name: String,
    /// What it may do (the application's names); none: whatever the user may.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Days until it stops working; none: never.
    #[serde(default)]
    pub expires_in_days: Option<u32>,
}

/// Make an API key: `201 {"key", "api_key"}`, the key shown this once. Behind [`require_user`]
/// and [`require_step_up`].
pub async fn handle_create_api_key<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
    Json(req): Json<CreateApiKeyReq>,
) -> Response {
    let ttl = req
        .expires_in_days
        .map(|d| std::time::Duration::from_secs(u64::from(d.max(1)) * 86_400));
    match auth
        .create_api_key(&authed.user, &req.name, &req.scopes, ttl)
        .await
    {
        Ok((key, rec)) => json_response(
            StatusCode::CREATED,
            &serde_json::json!({ "key": key, "api_key": rec }),
        ),
        Err(err) => map_error(err),
    }
}

/// Revoke one of the signed-in user's API keys (its ID the route's one path parameter). Behind
/// [`require_user`].
pub async fn handle_revoke_api_key<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
    Path(id): Path<i64>,
) -> Response {
    match auth.revoke_api_key(&authed.user, id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => map_error(err),
    }
}

/// Start a passkey step-up. Behind [`require_user`].
pub async fn handle_step_up_options<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
) -> Response {
    match auth.begin_step_up(&authed.user).await {
        Ok((options, ceremony_cookie)) => {
            let names = auth.config().cookie_names();
            let mut resp = json_response(StatusCode::OK, &options);
            resp.headers_mut().append(
                SET_COOKIE,
                build_set_cookie(
                    &names.step_up,
                    &ceremony_cookie,
                    auth.config().passkey_ceremony_ttl.as_secs() as i64,
                    auth.config().secure(),
                ),
            );
            resp
        }
        Err(err) => map_error(err),
    }
}

/// Verify a passkey step-up. Behind [`require_user`].
pub async fn handle_step_up<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    Extension(authed): Extension<Authenticated>,
    headers: HeaderMap,
    Json(cred): Json<PublicKeyCredential>,
) -> Response {
    let names = auth.config().cookie_names();
    let Some(ceremony_cookie) = read_cookie(&headers, &names.step_up) else {
        return json_error(StatusCode::BAD_REQUEST, "Step-up attempt expired.");
    };
    let mut resp = match auth
        .finish_step_up(&authed.session, &authed.user, &ceremony_cookie, &cred)
        .await
    {
        Ok(res) => {
            let mut resp = json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "step_up_token": res.step_up_token,
                    "csrf": res.session.csrf_token,
                }),
            );
            let max_age = res.session.expires_at - auth.now_unix();
            resp.headers_mut().append(
                SET_COOKIE,
                build_set_cookie(
                    &names.session,
                    &res.cookie_token,
                    max_age,
                    auth.config().secure(),
                ),
            );
            if let Ok(val) = HeaderValue::from_str(&res.session.csrf_token) {
                resp.headers_mut()
                    .insert(HeaderName::from_static("x-csrf-token"), val);
            }
            resp
        }
        Err(err) => map_error(err),
    };
    resp.headers_mut().append(
        SET_COOKIE,
        build_clear_cookie(&names.step_up, auth.config().secure()),
    );
    resp
}

/// DBSC registration, called by the browser at [`crate::AuthConfig::dbsc_register_path`].
pub async fn handle_dbsc_register<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    headers: HeaderMap,
) -> Response {
    let names = auth.config().cookie_names();
    let Some(session_cookie) = read_cookie(&headers, &names.session) else {
        let mut resp = json_response(StatusCode::UNAUTHORIZED, &DbscInstructions::terminate());
        resp.headers_mut().insert(
            HeaderName::from_lowercase(CORP_HEADER.to_lowercase().as_bytes())
                .expect("valid header"),
            HeaderValue::from_static("same-origin"),
        );
        return resp;
    };
    let proof = headers
        .get("secure-session-response")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    match auth.dbsc_register(&session_cookie, proof).await {
        Ok((new_cookie, sess, instructions)) => {
            let mut resp = json_response(StatusCode::OK, &instructions);
            resp.headers_mut().insert(
                HeaderName::from_static("cross-origin-resource-policy"),
                HeaderValue::from_static("same-origin"),
            );
            let max_age = sess.expires_at - auth.now_unix();
            resp.headers_mut().append(
                SET_COOKIE,
                build_set_cookie(&names.session, &new_cookie, max_age, auth.config().secure()),
            );
            resp
        }
        Err(err) => {
            let mut resp = map_error(err);
            resp.headers_mut().append(
                SET_COOKIE,
                build_clear_cookie(&names.session, auth.config().secure()),
            );
            resp
        }
    }
}

/// DBSC refresh, called by the browser at [`crate::AuthConfig::dbsc_refresh_path`].
pub async fn handle_dbsc_refresh<S: AuthStore, M: Mailer>(
    State(auth): State<Arc<PassGate<S, M>>>,
    headers: HeaderMap,
) -> Response {
    let names = auth.config().cookie_names();
    let raw_id = headers
        .get("sec-secure-session-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let proof = headers
        .get("secure-session-response")
        .and_then(|v| v.to_str().ok());

    match auth.dbsc_refresh(raw_id, proof).await {
        Ok(DbscRefreshOutcome::Challenge { header_value }) => {
            let mut resp = StatusCode::FORBIDDEN.into_response();
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp.headers_mut().insert(
                HeaderName::from_static("cross-origin-resource-policy"),
                HeaderValue::from_static("same-origin"),
            );
            if let Ok(val) = HeaderValue::from_str(&header_value) {
                resp.headers_mut()
                    .insert(HeaderName::from_static("secure-session-challenge"), val);
            }
            resp
        }
        Ok(DbscRefreshOutcome::Refreshed {
            cookie_token,
            session,
            instructions,
        }) => {
            let mut resp = json_response(StatusCode::OK, &instructions);
            resp.headers_mut().insert(
                HeaderName::from_static("cross-origin-resource-policy"),
                HeaderValue::from_static("same-origin"),
            );
            let max_age = session.expires_at - auth.now_unix();
            resp.headers_mut().append(
                SET_COOKIE,
                build_set_cookie(
                    &names.session,
                    &cookie_token,
                    max_age,
                    auth.config().secure(),
                ),
            );
            resp
        }
        Ok(DbscRefreshOutcome::Terminated { instructions }) => {
            let mut resp = json_response(StatusCode::UNAUTHORIZED, &instructions);
            resp.headers_mut().insert(
                HeaderName::from_static("cross-origin-resource-policy"),
                HeaderValue::from_static("same-origin"),
            );
            resp.headers_mut().append(
                SET_COOKIE,
                build_clear_cookie(&names.session, auth.config().secure()),
            );
            resp
        }
        Err(err) => map_error(err),
    }
}
