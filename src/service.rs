use std::sync::{Arc, RwLock};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use webauthn_rs::prelude::{
    CreationChallengeResponse, Passkey, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse,
};

use crate::clock::{Clock, SystemClock};
use crate::config::{AuthConfig, Factor};
use crate::crypto::{NonceSet, Signer, hash_token, random_token, six_digits};
use crate::dbsc::{
    DBSC_MAX_CHALLENGE_RETRIES, DbscInstructions, DbscStore, RefreshProofError,
    format_challenge_header, format_registration_header, unquote_sf_string, verify_refresh_proof,
    verify_registration_proof,
};
use crate::email::{
    CodeCheck, CodePurpose, CodeStore, EmailCode, EmailFlow, Mailer, validate_email,
};
use crate::ephemeral::{EphemeralStore, MemoryEphemeral};
use crate::error::{AuthError, Result};
use crate::events::{AuthEvent, Credential, CredentialChange, EventHook, SessionEnd};
use crate::passkeys::{CeremonyCookie, PasskeyEngine};
use crate::password::{hash_password, validate_password, verify_dummy_password, verify_password};
use crate::stepup::StepUpStore;
use crate::store::{
    ApiKeyRecord, AuthStore, NewApiKey, PasskeyRecord, Session, User, validate_username,
};
use crate::totp::{
    AttemptLimiter, TOTP_PERIOD_SECS, TOTP_RECOVERY_CODE_COUNT, TOTP_SKEW_STEPS, base32_encode,
    decrypt_secret, encrypt_secret, generate_recovery_codes, generate_secret, hash_recovery_code,
    otpauth_uri, verify_totp_code,
};

/// The most API keys one user may keep.
pub const MAX_API_KEYS_PER_USER: usize = 50;
/// The most scopes one API key may list.
pub const MAX_API_KEY_SCOPES: usize = 32;

/// A scope's name: 1 to 64 of `a-z`, `0-9`, `.`, `_`, `:` and `-`.
fn valid_scope(scope: &str) -> bool {
    (1..=64).contains(&scope.len())
        && scope
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".:_-".contains(&b))
}

/// Optional access policy hook deciding whether an email address is allowed to sign in.
pub type EmailPolicy = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Result of establishing or rotating a browser session.
#[derive(Debug, Clone)]
pub struct StartedSession {
    /// Secret session token: the session cookie's value (short-lived), or a bearer session's
    /// token ([`Session::bearer`]).
    pub cookie_token: String,
    /// Persisted session metadata.
    pub session: Session,
    /// Authenticated user.
    pub user: User,
    /// `Secure-Session-Registration` header value to advertise DBSC on initial login (never
    /// for a bearer session).
    pub dbsc_registration_header: Option<String>,
}

/// One of a user's sessions, as a list of them shows it ([`PassGate::list_sessions`]): where and
/// when it started and was last used, never its token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionInfo {
    /// The session's ID, to revoke it with [`PassGate::revoke_user_session`].
    pub id: String,
    pub created_at: i64,
    pub last_used_at: i64,
    /// When it ends at the latest (its absolute ceiling, Unix seconds).
    pub expires_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// Bound to a device key (DBSC).
    pub device_bound: bool,
    /// A native client's bearer session.
    pub bearer: bool,
    /// The session the list was asked from.
    pub current: bool,
}

/// Outcome of completing a primary authentication factor.
#[derive(Debug, Clone)]
pub enum LoginOutcome {
    /// Login finished immediately (no second factor required).
    Authenticated(Box<StartedSession>),
    /// Primary factor succeeded; the client must complete one of `methods`
    /// presenting `mfa_cookie` in the pending-2FA cookie.
    MfaRequired {
        mfa_cookie: String,
        methods: Vec<Factor>,
    },
}

/// Outcome of `POST /api/register/password`.
#[derive(Debug, Clone)]
pub enum PasswordSignupOutcome {
    /// Email ownership must be confirmed with the sent OTP before signing in.
    VerificationRequired {
        email: String,
        verify_cookie: String,
    },
    /// Account created and immediately logged in (or prompted for 2FA).
    Login(LoginOutcome),
}

/// Provisioning payload returned by [`PassGate::begin_totp_setup`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpSetup {
    /// Base32-encoded TOTP secret for manual entry.
    pub secret: String,
    /// `otpauth://totp/...` URI for QR code generation.
    pub otpauth_url: String,
}

/// Result of confirming TOTP enrollment via [`PassGate::confirm_totp_setup`].
#[derive(Debug, Clone)]
pub struct TotpConfirmResult {
    /// Single-use recovery codes shown once to the user.
    pub recovery_codes: Vec<String>,
    /// Rotated short-lived session cookie token.
    pub cookie_token: String,
    /// Rotated session metadata (new `id` and `csrf_token`).
    pub session: Session,
}

/// Outcome of `POST /auth/dbsc/refresh`.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)] // returned once per refresh, matched at once
pub enum DbscRefreshOutcome {
    /// Step 1 (no proof sent yet) or stale cached challenge with valid signature:
    /// return `403 Forbidden` with `Secure-Session-Challenge` (no cookie issued).
    Challenge { header_value: String },
    /// Step 2 (proof verified): return `200 OK` with fresh short-lived cookie and instructions.
    Refreshed {
        cookie_token: String,
        session: Session,
        instructions: DbscInstructions,
    },
    /// Session missing, expired, or proof failed (session revoked): return `401` + `{"continue": false}`.
    Terminated { instructions: DbscInstructions },
}

/// Outcome of completing a passkey or TOTP step-up verification.
#[derive(Debug, Clone)]
pub struct StepUpResult {
    /// Single-use, short-lived `X-Step-Up-Token` bound to the rotated session.
    pub step_up_token: String,
    /// Fresh short-lived cookie token for the rotated session.
    pub cookie_token: String,
    /// Rotated session (new `id`, new `csrf_token`, DBSC binding preserved).
    pub session: Session,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MfaFlow {
    nonce: String,
    user_id: i64,
    primary: Factor,
    methods: Vec<Factor>,
    exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MfaEmailFlow {
    flow_id: String,
    user_id: i64,
    mfa_nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StepUpEmailFlow {
    flow_id: String,
    user_id: i64,
    session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EmailChangeFlow {
    flow_id: String,
    user_id: i64,
    email: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EmailVerifyFlow {
    flow_id: String,
    user_id: i64,
    email: String,
}

/// Which credentials a user has ([`PassGate::credentials_of`]).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserCredentials {
    pub password: bool,
    pub totp: bool,
    pub passkeys: usize,
}

/// Core framework-agnostic authentication service coordinating composable
/// primary and second factors (Email+OTP, Password, TOTP, WebAuthn Passkeys),
/// DBSC device-bound sessions, session rotation, and step-up.
pub struct PassGate<S: AuthStore, M: Mailer> {
    cfg: RwLock<Arc<AuthConfig>>,
    store: Arc<S>,
    mailer: Arc<M>,
    clock: Arc<dyn Clock>,
    signer: Signer,
    codes: CodeStore,
    dbsc: DbscStore,
    step_up: StepUpStore,
    passkeys: RwLock<Option<Arc<PasskeyEngine>>>,
    allow_email: EmailPolicy,
    hook: EventHook,
    mfa_nonces: NonceSet,
    totp_steps: NonceSet,
    eph: Arc<dyn EphemeralStore>,
    password_limiter: AttemptLimiter,
    totp_limiter: AttemptLimiter,
}

impl<S: AuthStore, M: Mailer> PassGate<S, M> {
    /// Create a new [`PassGate`] service with [`SystemClock`] and an open email policy.
    pub fn new(cfg: AuthConfig, store: Arc<S>, mailer: Arc<M>) -> Result<Self> {
        cfg.validate()?;
        let passkeys = if cfg.passkeys_enabled {
            Some(Arc::new(PasskeyEngine::new(&cfg)?))
        } else {
            None
        };
        let signer = Signer::new(cfg.secret.clone());
        let dbsc = DbscStore::new(cfg.dbsc_challenge_ttl);
        let step_up = StepUpStore::new(cfg.step_up_ttl);
        let rate_limits = cfg.rate_limits;
        Ok(Self {
            cfg: RwLock::new(Arc::new(cfg)),
            store,
            mailer,
            clock: Arc::new(SystemClock),
            signer,
            codes: CodeStore::with_limits(&rate_limits),
            dbsc,
            step_up,
            passkeys: RwLock::new(passkeys),
            allow_email: Arc::new(|_| true),
            hook: Arc::new(|_| {}),
            mfa_nonces: NonceSet::new("nonce:mfa:"),
            totp_steps: NonceSet::new("nonce:totp:"),
            eph: Arc::new(MemoryEphemeral::new()),
            password_limiter: AttemptLimiter::new(
                "fail:pw:",
                rate_limits.password_failures.max,
                rate_limits.password_failures.window.as_secs() as i64,
            ),
            totp_limiter: AttemptLimiter::new(
                "fail:totp:",
                rate_limits.totp_failures.max,
                rate_limits.totp_failures.window.as_secs() as i64,
            ),
        })
    }

    /// Override the clock (e.g. with [`crate::MockClock`] in tests).
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Keep short-lived state (pending codes, ceremonies, step-up grants, DBSC challenges,
    /// nonces, attempt counts) in `store` instead of this process's memory: one shared by every
    /// instance behind a load balancer, such as [`crate::SqliteStore`] or the application's own
    /// over Redis. See [`EphemeralStore`].
    pub fn with_ephemeral(mut self, store: Arc<dyn EphemeralStore>) -> Self {
        self.eph = store;
        self
    }

    /// Restrict which email addresses may sign in (anti-enumeration is preserved).
    pub fn with_email_policy<F>(mut self, policy: F) -> Self
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        self.allow_email = Arc::new(policy);
        self
    }

    /// Tell the application what happens, as it happens: every [`AuthEvent`] (sign-ins, failed
    /// attempts, sessions ended, credentials changed, step-ups) goes to `hook`, inline, once the
    /// change is stored. Keep it quick (hand slow work to a task); it cannot fail the call.
    pub fn on_event<F>(mut self, hook: F) -> Self
    where
        F: Fn(&AuthEvent) + Send + Sync + 'static,
    {
        self.hook = Arc::new(hook);
        self
    }

    fn emit(&self, event: AuthEvent) {
        (self.hook)(&event);
    }

    fn credential_changed(
        &self,
        user_id: i64,
        credential: Credential,
        change: CredentialChange,
        credential_id: Option<i64>,
    ) {
        self.emit(AuthEvent::CredentialChanged {
            user_id,
            credential,
            change,
            credential_id,
        });
    }

    fn sign_in_failed(&self, user_id: i64, factor: Factor) {
        self.emit(AuthEvent::SignInFailed { user_id, factor });
    }

    fn stepped_up(&self, result: &StepUpResult, factor: Factor) {
        self.emit(AuthEvent::SteppedUp {
            user_id: result.session.user_id,
            session_id: result.session.id.clone(),
            factor,
        });
    }

    /// Start the session a sign-in ends in, telling of it with the factors that made it.
    async fn sign_in(
        &self,
        user: &User,
        previous_session_token: Option<&str>,
        factors: Vec<Factor>,
    ) -> Result<StartedSession> {
        let started = self.start_session(user, previous_session_token).await?;
        self.emit(AuthEvent::SignedIn {
            user_id: user.id,
            session_id: started.session.id.clone(),
            factors,
            bearer: started.session.bearer,
        });
        Ok(started)
    }

    /// Sign `value` as a short-lived token of the application's own, for `purpose` (an
    /// invitation link, a media URL, a step in a flow of yours), valid for `ttl`. It is
    /// HMAC-signed with the service secret and bound to its purpose, and it lives in a namespace
    /// of its own, so it can never pass for one of passgate's tokens nor theirs for one of yours.
    /// It is readable (base64 JSON): put nothing secret in `value`.
    pub fn sign_token<T: Serialize>(&self, purpose: &str, value: &T, ttl: Duration) -> String {
        self.signer
            .sign(&format!("app:{purpose}"), value, self.now_unix(), ttl)
    }

    /// Check a token from [`sign_token`](Self::sign_token): its signature, its purpose and that
    /// it has not expired. `Err(AuthError::InvalidInput)` otherwise.
    pub fn verify_token<T: DeserializeOwned>(&self, purpose: &str, token: &str) -> Result<T> {
        self.signer
            .verify(&format!("app:{purpose}"), token, self.now_unix())
    }

    /// The configuration in force now (see [`reconfigure`](Self::reconfigure)).
    pub fn config(&self) -> Arc<AuthConfig> {
        self.cfg()
    }

    fn cfg(&self) -> Arc<AuthConfig> {
        self.cfg.read().expect("config lock poisoned").clone()
    }

    /// Apply a new configuration without restarting: factors, identifiers, sign-up, session
    /// lifetimes, rate limits, cookie names, passkey relying party and the rest take effect for
    /// the next request. Requests already running finish under the configuration they started
    /// with; limits keep what they have counted. The `secret` cannot change here (it encrypts
    /// stored TOTP secrets and signs every flow): that needs a restart and a migration. Changing
    /// the relying party (`rp_id` or `public_url`) leaves passkeys registered for the old one
    /// unusable, and changing `cookie_base_name` signs every browser out. Routes are mounted
    /// once: new DBSC paths need the router built again.
    pub fn reconfigure(&self, cfg: AuthConfig) -> Result<()> {
        cfg.validate()?;
        let current = self.cfg();
        if cfg.secret != current.secret {
            return Err(AuthError::InvalidConfig(
                "the secret cannot change while running".into(),
            ));
        }
        let same_relying_party = cfg.passkeys_enabled == current.passkeys_enabled
            && cfg.rp_id() == current.rp_id()
            && cfg.public_url == current.public_url
            && cfg.rp_name == current.rp_name
            && cfg.passkey_ceremony_ttl == current.passkey_ceremony_ttl;
        let passkeys = if same_relying_party {
            None
        } else if cfg.passkeys_enabled {
            Some(Some(Arc::new(PasskeyEngine::new(&cfg)?)))
        } else {
            Some(None)
        };

        let limits = cfg.rate_limits;
        self.codes.set_limits(&limits);
        self.password_limiter.set_limit(
            limits.password_failures.max,
            limits.password_failures.window.as_secs() as i64,
        );
        self.totp_limiter.set_limit(
            limits.totp_failures.max,
            limits.totp_failures.window.as_secs() as i64,
        );
        self.dbsc.set_ttl(cfg.dbsc_challenge_ttl);
        self.step_up.set_ttl(cfg.step_up_ttl);
        if let Some(engine) = passkeys {
            *self.passkeys.write().expect("passkeys lock poisoned") = engine;
        }
        *self.cfg.write().expect("config lock poisoned") = Arc::new(cfg);
        Ok(())
    }

    pub fn store(&self) -> &Arc<S> {
        &self.store
    }

    pub fn now_unix(&self) -> i64 {
        self.clock.now_unix()
    }

    pub fn passkeys_enabled(&self) -> bool {
        self.passkeys
            .read()
            .expect("passkeys lock poisoned")
            .is_some()
    }

    fn email_policy_allows(&self, user: &User) -> bool {
        user.email.is_empty() || (self.allow_email)(&user.email)
    }

    // --- Composable Primary -> 2FA transition ---

    async fn eligible_second_factors(&self, user: &User, primary: Factor) -> Result<Vec<Factor>> {
        let mut out = Vec::new();
        for &f in &self.cfg().second_factors {
            if f == primary || out.contains(&f) {
                continue;
            }
            if !self.cfg().allows_second(f) {
                continue;
            }
            let available = match f {
                Factor::Totp => self.has_confirmed_totp(user.id).await?,
                Factor::Passkey => {
                    self.passkeys_enabled()
                        && !self.store.passkeys_by_user(user.id).await?.is_empty()
                }
                Factor::EmailOtp => !user.email.is_empty(),
                Factor::Password => self.password_of(user.id).await?.is_some(),
            };
            if available {
                out.push(f);
            }
        }
        Ok(out)
    }

    async fn complete_primary_factor(
        &self,
        user: &User,
        primary: Factor,
        previous_session_token: Option<&str>,
    ) -> Result<LoginOutcome> {
        if user.disabled {
            return Err(AuthError::Forbidden("account is disabled".into()));
        }
        if !self.email_policy_allows(user) {
            return Err(AuthError::Forbidden("account is not allowed".into()));
        }
        if self.cfg().second_factors.is_empty() {
            let started = self
                .sign_in(user, previous_session_token, vec![primary])
                .await?;
            return Ok(LoginOutcome::Authenticated(Box::new(started)));
        }
        let methods = self.eligible_second_factors(user, primary).await?;
        if methods.is_empty() {
            if self.cfg().require_second_factor {
                return Err(AuthError::Forbidden(
                    "second factor required; enroll a second factor to sign in".into(),
                ));
            }
            let started = self
                .sign_in(user, previous_session_token, vec![primary])
                .await?;
            return Ok(LoginOutcome::Authenticated(Box::new(started)));
        }
        let now = self.now_unix();
        let exp = now + self.cfg().mfa_flow_ttl.as_secs() as i64;
        let flow = MfaFlow {
            nonce: random_token(16),
            user_id: user.id,
            primary,
            methods: methods.clone(),
            exp,
        };
        let mfa_cookie = self.signer.sign_until("mfa-flow", &flow, exp);
        Ok(LoginOutcome::MfaRequired {
            mfa_cookie,
            methods,
        })
    }

    fn verify_mfa_flow(&self, mfa_cookie: &str, expected_method: Factor) -> Result<MfaFlow> {
        let now = self.now_unix();
        let flow: MfaFlow = self
            .signer
            .verify("mfa-flow", mfa_cookie, now)
            .map_err(|_| AuthError::Unauthenticated)?;
        if !flow.methods.contains(&expected_method) || flow.primary == expected_method {
            return Err(AuthError::Forbidden(
                "that second factor is not permitted for this sign-in".into(),
            ));
        }
        Ok(flow)
    }

    async fn consume_mfa_nonce(&self, flow: &MfaFlow) -> Result<()> {
        let now = self.now_unix();
        if !self
            .mfa_nonces
            .use_once(&*self.eph, &flow.nonce, now, flow.exp)
            .await?
        {
            return Err(AuthError::Unauthenticated);
        }
        Ok(())
    }

    /// The user's password hash (an empty one is none).
    async fn password_of(&self, user_id: i64) -> Result<Option<String>> {
        Ok(self
            .store
            .password_hash(user_id)
            .await?
            .filter(|h| !h.is_empty()))
    }

    /// A code proved an address nobody had: verify it. A password set before then is dropped
    /// with its sessions, as anyone can sign up with an address that is not theirs and wait for
    /// its owner to sign in.
    async fn claim_unverified_account(&self, user: &User, now: i64) -> Result<User> {
        if self.password_of(user.id).await?.is_some() {
            self.store.set_password_hash(user.id, "").await?;
            self.revoke_all_sessions(user.id).await?;
            self.credential_changed(
                user.id,
                Credential::Password,
                CredentialChange::Removed,
                None,
            );
        }
        self.store.mark_email_verified(user.id, now).await
    }

    /// Take a TOTP code's step for this use alone: of two requests with the same code at once,
    /// one gets it.
    async fn use_totp_step(&self, user_id: i64, step: i64, now: i64) -> Result<bool> {
        let past = (step + TOTP_SKEW_STEPS + 1) * TOTP_PERIOD_SECS;
        if !self
            .totp_steps
            .use_once(&*self.eph, &format!("{user_id}:{step}"), now, past)
            .await?
        {
            return Ok(false);
        }
        self.store.update_totp_step(user_id, step).await?;
        Ok(true)
    }

    // --- Email / Username + OTP Primary Login ---

    /// Start an Email+OTP login flow. Accepts an email address (or a username when
    /// `allow_username_identifier` is enabled, resolving its email).
    /// Disallowed or disabled accounts receive no email, but the response is identical
    /// to prevent account enumeration.
    pub async fn start_email_login(
        &self,
        raw_identifier: &str,
        client_ip: &str,
        locale: Option<&str>,
    ) -> Result<(String, String)> {
        if !self.cfg().allows_primary(Factor::EmailOtp) {
            return Err(AuthError::NotFound);
        }
        let now = self.now_unix();
        let (target_email, existing_user) = if let Some(email) = validate_email(raw_identifier) {
            if !self.cfg().allow_email_identifier {
                return Err(AuthError::InvalidInput("enter a valid username".into()));
            }
            let u = match self.store.user_by_email(&email).await {
                Ok(u) => Some(u),
                Err(AuthError::NotFound) => None,
                Err(err) => return Err(err),
            };
            (email, u)
        } else if self.cfg().allow_username_identifier
            && let Some(uname) = validate_username(raw_identifier)
        {
            match self.store.user_by_username(&uname).await {
                Ok(u) if !u.email.is_empty() => (u.email.clone(), Some(u)),
                Ok(_) | Err(AuthError::NotFound) => {
                    // Anti-enumeration: rate-limit by username and return a dummy flow cookie.
                    if !self
                        .codes
                        .allow_request(&*self.eph, &uname, client_ip, now)
                        .await?
                    {
                        return Err(AuthError::RateLimited);
                    }
                    let flow = EmailFlow {
                        id: random_token(16),
                        email: String::new(),
                    };
                    let signed =
                        self.signer
                            .sign("email-login", &flow, now, self.cfg().email_code_ttl);
                    return Ok((uname, signed));
                }
                Err(err) => return Err(err),
            }
        } else {
            let msg = if self.cfg().allow_username_identifier {
                "enter a valid email address or username"
            } else {
                "enter a valid email address"
            };
            return Err(AuthError::InvalidInput(msg.into()));
        };

        if !self
            .codes
            .allow_request(&*self.eph, &target_email, client_ip, now)
            .await?
        {
            return Err(AuthError::RateLimited);
        }
        let flow = EmailFlow {
            id: random_token(16),
            email: target_email.clone(),
        };
        let may_sign_in = (self.allow_email)(&target_email)
            && match existing_user.as_ref() {
                Some(u) => !u.disabled,
                None => self.cfg().auto_create_users,
            };
        if may_sign_in {
            let code = six_digits();
            self.codes
                .add(&*self.eph, &flow.id, &code, now, self.cfg().email_code_ttl)
                .await?;
            self.mailer
                .send_code(EmailCode {
                    to: target_email.clone(),
                    code,
                    ttl: self.cfg().email_code_ttl,
                    purpose: CodePurpose::SignIn,
                    locale: locale.map(str::to_string),
                    user_id: existing_user.as_ref().map(|u| u.id),
                })
                .await?;
        }
        let signed = self
            .signer
            .sign("email-login", &flow, now, self.cfg().email_code_ttl);
        Ok((target_email, signed))
    }

    /// Complete an Email+OTP login flow, returning either a started session or
    /// a pending-2FA challenge when `second_factors` apply.
    pub async fn finish_email_login_outcome(
        &self,
        flow_cookie: &str,
        raw_code: &str,
        previous_session_token: Option<&str>,
    ) -> Result<LoginOutcome> {
        if !self.cfg().allows_primary(Factor::EmailOtp) {
            return Err(AuthError::NotFound);
        }
        let now = self.now_unix();
        let flow: EmailFlow = self
            .signer
            .verify("email-login", flow_cookie, now)
            .map_err(|_| AuthError::CodeExpired)?;
        let code: String = raw_code.split_whitespace().collect();
        match self.codes.check(&*self.eph, &flow.id, &code, now).await? {
            CodeCheck::Wrong => return Err(AuthError::InvalidCode),
            CodeCheck::Expired => return Err(AuthError::CodeExpired),
            CodeCheck::Ok => {}
        }
        if flow.email.is_empty() || !(self.allow_email)(&flow.email) {
            return Err(AuthError::Forbidden("account is not allowed".into()));
        }
        // The code proved the address: an existing account's email is verified by it (losing a
        // password someone set without proving it), and an
        // unknown address gets an account when the application lets passgate make them.
        let user = match self.store.user_by_email(&flow.email).await {
            Ok(u) if u.email_verified_at == 0 => self.claim_unverified_account(&u, now).await?,
            Ok(u) => u,
            Err(AuthError::NotFound) if self.cfg().auto_create_users => {
                self.store
                    .create_user(Some(&flow.email), None, now, now)
                    .await?
            }
            Err(AuthError::NotFound) => {
                return Err(AuthError::Forbidden("account is not allowed".into()));
            }
            Err(err) => return Err(err),
        };
        self.complete_primary_factor(&user, Factor::EmailOtp, previous_session_token)
            .await
    }

    /// Complete an Email+OTP login flow and establish a fresh short-lived session.
    /// Returns `Err(AuthError::Forbidden)` if 2FA is required; use
    /// [`Self::finish_email_login_outcome`] for 2FA-enabled flows.
    pub async fn finish_email_login(
        &self,
        flow_cookie: &str,
        raw_code: &str,
        previous_session_token: Option<&str>,
    ) -> Result<StartedSession> {
        match self
            .finish_email_login_outcome(flow_cookie, raw_code, previous_session_token)
            .await?
        {
            LoginOutcome::Authenticated(s) => Ok(*s),
            LoginOutcome::MfaRequired { .. } => {
                Err(AuthError::Forbidden("second factor required".into()))
            }
        }
    }

    // --- Password Signup, Email Verification, & Password Login ---

    /// Register a new user with email and/or username + password.
    ///
    /// When `email` is provided and `cfg.require_email_verification` is `true`,
    /// an OTP is emailed to verify ownership and `PasswordSignupOutcome::VerificationRequired`
    /// is returned.
    pub async fn register_password(
        &self,
        raw_email: Option<&str>,
        raw_username: Option<&str>,
        password: &str,
        client_ip: &str,
        locale: Option<&str>,
        previous_session_token: Option<&str>,
    ) -> Result<PasswordSignupOutcome> {
        if !self.cfg().allow_password_signup {
            return Err(AuthError::NotFound);
        }
        validate_password(password, self.cfg().min_password_len)?;

        let email = match raw_email.map(str::trim).filter(|s| !s.is_empty()) {
            Some(e) => {
                if !self.cfg().allow_email_identifier {
                    return Err(AuthError::InvalidInput(
                        "email sign-up is not enabled".into(),
                    ));
                }
                let norm = validate_email(e)
                    .ok_or_else(|| AuthError::InvalidInput("enter a valid email address".into()))?;
                if !(self.allow_email)(&norm) {
                    return Err(AuthError::Forbidden("account is not allowed".into()));
                }
                Some(norm)
            }
            None => None,
        };
        let username = match raw_username.map(str::trim).filter(|s| !s.is_empty()) {
            Some(u) => {
                if !self.cfg().allow_username_identifier {
                    return Err(AuthError::InvalidInput(
                        "username sign-up is not enabled".into(),
                    ));
                }
                let norm = validate_username(u).ok_or_else(|| {
                    AuthError::InvalidInput(
                        "username must be 3-32 characters (a-z, 0-9, ., _, -)".into(),
                    )
                })?;
                Some(norm)
            }
            None => None,
        };
        if email.is_none() && username.is_none() {
            return Err(AuthError::InvalidInput(
                "email or username is required".into(),
            ));
        }

        let now = self.now_unix();
        let needs_email_verify = email.is_some() && self.cfg().require_email_verification;
        if let Some(ref e) = email
            && needs_email_verify
            && !self
                .codes
                .allow_request(&*self.eph, e, client_ip, now)
                .await?
        {
            return Err(AuthError::RateLimited);
        }

        let pw_hash = hash_password(password)?;
        let verified_at = if email.is_some() && !needs_email_verify {
            now
        } else {
            0
        };
        let user = self
            .store
            .create_user(email.as_deref(), username.as_deref(), verified_at, now)
            .await?;
        self.store.set_password_hash(user.id, &pw_hash).await?;

        if needs_email_verify {
            let target = email.expect("checked is_some");
            let flow = EmailVerifyFlow {
                flow_id: random_token(16),
                user_id: user.id,
                email: target.clone(),
            };
            let code = six_digits();
            self.codes
                .add(
                    &*self.eph,
                    &flow.flow_id,
                    &code,
                    now,
                    self.cfg().email_code_ttl,
                )
                .await?;
            self.mailer
                .send_code(EmailCode {
                    to: target.clone(),
                    code,
                    ttl: self.cfg().email_code_ttl,
                    purpose: CodePurpose::VerifyEmail,
                    locale: locale.map(str::to_string),
                    user_id: Some(user.id),
                })
                .await?;
            let verify_cookie =
                self.signer
                    .sign("email-verify", &flow, now, self.cfg().email_code_ttl);
            return Ok(PasswordSignupOutcome::VerificationRequired {
                email: target,
                verify_cookie,
            });
        }

        let outcome = self
            .complete_primary_factor(&user, Factor::Password, previous_session_token)
            .await?;
        Ok(PasswordSignupOutcome::Login(outcome))
    }

    /// Complete email ownership verification after password sign-up and sign the user in.
    pub async fn verify_email_ownership(
        &self,
        verify_cookie: &str,
        raw_code: &str,
        previous_session_token: Option<&str>,
    ) -> Result<LoginOutcome> {
        let now = self.now_unix();
        let flow: EmailVerifyFlow = self
            .signer
            .verify("email-verify", verify_cookie, now)
            .map_err(|_| AuthError::CodeExpired)?;
        let code: String = raw_code.split_whitespace().collect();
        match self
            .codes
            .check(&*self.eph, &flow.flow_id, &code, now)
            .await?
        {
            CodeCheck::Wrong => {
                self.sign_in_failed(flow.user_id, Factor::EmailOtp);
                return Err(AuthError::InvalidCode);
            }
            CodeCheck::Expired => return Err(AuthError::CodeExpired),
            CodeCheck::Ok => {}
        }
        let user = self.store.mark_email_verified(flow.user_id, now).await?;
        self.complete_primary_factor(&user, Factor::Password, previous_session_token)
            .await
    }

    /// Authenticate with email or username + Argon2id password.
    pub async fn login_password(
        &self,
        raw_identifier: &str,
        password: &str,
        client_ip: &str,
        previous_session_token: Option<&str>,
    ) -> Result<LoginOutcome> {
        if !self.cfg().allows_primary(Factor::Password) {
            return Err(AuthError::NotFound);
        }
        let ident = raw_identifier.trim();
        if ident.is_empty() || password.is_empty() {
            return Err(AuthError::InvalidInput(
                "identifier and password are required".into(),
            ));
        }
        let now = self.now_unix();
        let ip_key = format!("ip:{client_ip}");
        let id_key = format!("id:{}", ident.to_lowercase());
        // Counted before the password is checked, given back if it was right.
        if !self
            .password_limiter
            .attempt(&*self.eph, &ip_key, now)
            .await?
        {
            return Err(AuthError::RateLimited);
        }
        if !self
            .password_limiter
            .attempt(&*self.eph, &id_key, now)
            .await?
        {
            self.password_limiter.refund(&*self.eph, &ip_key).await?;
            return Err(AuthError::RateLimited);
        }

        let user_opt = if ident.contains('@') {
            if self.cfg().allow_email_identifier {
                self.store.user_by_email(ident).await.ok()
            } else {
                None
            }
        } else if self.cfg().allow_username_identifier {
            self.store.user_by_username(ident).await.ok()
        } else {
            None
        };

        let Some(user) = user_opt else {
            verify_dummy_password(password);
            return Err(AuthError::Unauthenticated);
        };

        let hash_opt = self.password_of(user.id).await?;
        let valid = match hash_opt {
            Some(ref h) => verify_password(password, h),
            None => {
                verify_dummy_password(password);
                false
            }
        };
        if !valid {
            self.sign_in_failed(user.id, Factor::Password);
            return Err(AuthError::Unauthenticated);
        }
        self.password_limiter.refund(&*self.eph, &ip_key).await?;
        self.password_limiter.reset(&*self.eph, &id_key).await?;
        if user.disabled || !self.email_policy_allows(&user) {
            return Err(AuthError::Forbidden("account is not allowed".into()));
        }
        if !user.email.is_empty() && self.cfg().require_email_verification && !user.email_verified()
        {
            return Err(AuthError::Forbidden(
                "email address must be verified before signing in".into(),
            ));
        }
        self.complete_primary_factor(&user, Factor::Password, previous_session_token)
            .await
    }

    // --- TOTP-only Primary Login (without email or username) ---

    /// Authenticate with a standalone 6-digit TOTP code (no email or username).
    ///
    /// Scans all confirmed, non-disabled TOTP enrollments without early exit so
    /// timing stays uniform and collisions (> 1 matching user in the same 30 s step)
    /// are safely rejected. Enforces a strict per-IP rate limit (`rate_limits.totp_failures`) and
    /// anti-replay per 30 s step.
    pub async fn login_totp(
        &self,
        raw_code: &str,
        client_ip: &str,
        previous_session_token: Option<&str>,
    ) -> Result<LoginOutcome> {
        if !self.cfg().allows_primary(Factor::Totp) {
            return Err(AuthError::NotFound);
        }
        let now = self.now_unix();
        let ip_key = format!("totp-ip:{client_ip}");
        if !self.totp_limiter.attempt(&*self.eph, &ip_key, now).await? {
            return Err(AuthError::RateLimited);
        }

        let entries = self.store.list_confirmed_totps().await?;
        let mut matched: Option<(User, i64)> = None;
        let mut match_count: usize = 0;

        for rec in entries {
            let Ok(secret) = decrypt_secret(&self.cfg().secret, &rec.secret_enc) else {
                continue;
            };
            if let Some(step) = verify_totp_code(&secret, raw_code, now, rec.last_step) {
                // The users store keeps who is disabled: their codes do not count.
                let Ok(user) = self.store.user_by_id(rec.user_id).await else {
                    continue;
                };
                if user.disabled {
                    continue;
                }
                match_count += 1;
                if match_count == 1 {
                    matched = Some((user, step));
                }
            }
        }

        if match_count != 1 {
            return Err(AuthError::InvalidCode);
        }
        let (user, step) = matched.expect("match_count == 1");
        if !self.use_totp_step(user.id, step, now).await? {
            return Err(AuthError::InvalidCode);
        }
        self.totp_limiter.reset(&*self.eph, &ip_key).await?;
        self.complete_primary_factor(&user, Factor::Totp, previous_session_token)
            .await
    }

    // --- Unified Second Factor (2FA) Completion ---

    /// Complete 2FA using a 6-digit TOTP code or a single-use recovery code.
    pub async fn finish_mfa_totp(
        &self,
        mfa_cookie: &str,
        raw_code: &str,
        _client_ip: &str,
        previous_session_token: Option<&str>,
    ) -> Result<StartedSession> {
        let flow = self.verify_mfa_flow(mfa_cookie, Factor::Totp)?;
        let now = self.now_unix();
        // By user, not by address: whoever has the password can try from many.
        let key = format!("totp-mfa:{}", flow.user_id);
        if !self.totp_limiter.attempt(&*self.eph, &key, now).await? {
            return Err(AuthError::RateLimited);
        }

        let Some(rec) = self.store.totp_by_user(flow.user_id).await? else {
            return Err(AuthError::Unauthenticated);
        };
        if rec.confirmed_at <= 0 {
            return Err(AuthError::Unauthenticated);
        }
        let secret = decrypt_secret(&self.cfg().secret, &rec.secret_enc)?;

        if let Some(step) = verify_totp_code(&secret, raw_code, now, rec.last_step) {
            self.consume_mfa_nonce(&flow).await?;
            if !self.use_totp_step(flow.user_id, step, now).await? {
                return Err(AuthError::InvalidCode);
            }
            self.totp_limiter.reset(&*self.eph, &key).await?;
            let user = self.store.user_by_id(flow.user_id).await?;
            return self
                .sign_in(
                    &user,
                    previous_session_token,
                    vec![flow.primary, Factor::Totp],
                )
                .await;
        }

        // Fall back to single-use recovery code.
        let rec_hash = hash_recovery_code(raw_code);
        if self
            .store
            .consume_totp_recovery(flow.user_id, &rec_hash)
            .await?
        {
            self.consume_mfa_nonce(&flow).await?;
            self.totp_limiter.reset(&*self.eph, &key).await?;
            self.credential_changed(
                flow.user_id,
                Credential::RecoveryCode,
                CredentialChange::Used,
                None,
            );
            let user = self.store.user_by_id(flow.user_id).await?;
            return self
                .sign_in(
                    &user,
                    previous_session_token,
                    vec![flow.primary, Factor::Totp],
                )
                .await;
        }

        self.sign_in_failed(flow.user_id, Factor::Totp);
        Err(AuthError::InvalidCode)
    }

    /// Start Email-OTP 2FA for a pending 2FA sign-in. Returns `(email, signed_mfa_email_cookie)`.
    pub async fn start_mfa_email(
        &self,
        mfa_cookie: &str,
        client_ip: &str,
        locale: Option<&str>,
    ) -> Result<(String, String)> {
        let flow = self.verify_mfa_flow(mfa_cookie, Factor::EmailOtp)?;
        let user = self.store.user_by_id(flow.user_id).await?;
        if user.email.is_empty() {
            return Err(AuthError::Forbidden("no email address on account".into()));
        }
        let now = self.now_unix();
        if !self
            .codes
            .allow_request(&*self.eph, &user.email, client_ip, now)
            .await?
        {
            return Err(AuthError::RateLimited);
        }
        let ef = MfaEmailFlow {
            flow_id: random_token(16),
            user_id: user.id,
            mfa_nonce: flow.nonce,
        };
        let code = six_digits();
        self.codes
            .add(
                &*self.eph,
                &ef.flow_id,
                &code,
                now,
                self.cfg().email_code_ttl,
            )
            .await?;
        self.mailer
            .send_code(EmailCode {
                to: user.email.clone(),
                code,
                ttl: self.cfg().email_code_ttl,
                purpose: CodePurpose::SecondFactor,
                locale: locale.map(str::to_string),
                user_id: Some(user.id),
            })
            .await?;
        let signed = self
            .signer
            .sign("mfa-email", &ef, now, self.cfg().email_code_ttl);
        Ok((user.email, signed))
    }

    /// Finish Email-OTP 2FA and establish the full session.
    pub async fn finish_mfa_email(
        &self,
        mfa_cookie: &str,
        mfa_email_cookie: &str,
        raw_code: &str,
        previous_session_token: Option<&str>,
    ) -> Result<StartedSession> {
        let flow = self.verify_mfa_flow(mfa_cookie, Factor::EmailOtp)?;
        let now = self.now_unix();
        let ef: MfaEmailFlow = self
            .signer
            .verify("mfa-email", mfa_email_cookie, now)
            .map_err(|_| AuthError::CodeExpired)?;
        if ef.user_id != flow.user_id || ef.mfa_nonce != flow.nonce {
            return Err(AuthError::Unauthenticated);
        }
        let code: String = raw_code.split_whitespace().collect();
        match self
            .codes
            .check(&*self.eph, &ef.flow_id, &code, now)
            .await?
        {
            CodeCheck::Wrong => {
                self.sign_in_failed(flow.user_id, Factor::EmailOtp);
                return Err(AuthError::InvalidCode);
            }
            CodeCheck::Expired => return Err(AuthError::CodeExpired),
            CodeCheck::Ok => {}
        }
        self.consume_mfa_nonce(&flow).await?;
        let user = self.store.mark_email_verified(flow.user_id, now).await?;
        self.sign_in(
            &user,
            previous_session_token,
            vec![flow.primary, Factor::EmailOtp],
        )
        .await
    }

    /// Begin Passkey 2FA ceremony for the user identified by `mfa_cookie`.
    pub async fn begin_mfa_passkey(
        &self,
        mfa_cookie: &str,
    ) -> Result<(RequestChallengeResponse, String)> {
        let flow = self.verify_mfa_flow(mfa_cookie, Factor::Passkey)?;
        let engine = self.passkey_engine()?;
        let now = self.now_unix();
        let passkeys = self.load_user_passkeys(flow.user_id).await?;
        let (rcr, cookie) = engine
            .begin_step_up(&*self.eph, flow.user_id, &passkeys, now)
            .await?;
        let signed = self
            .signer
            .sign("mfa-passkey", &cookie, now, self.cfg().passkey_ceremony_ttl);
        Ok((rcr, signed))
    }

    /// Finish Passkey 2FA ceremony and establish the full session.
    pub async fn finish_mfa_passkey(
        &self,
        mfa_cookie: &str,
        ceremony_cookie: &str,
        credential: &PublicKeyCredential,
        previous_session_token: Option<&str>,
    ) -> Result<StartedSession> {
        let flow = self.verify_mfa_flow(mfa_cookie, Factor::Passkey)?;
        let engine = self.passkey_engine()?;
        let now = self.now_unix();
        let cookie: CeremonyCookie = self
            .signer
            .verify("mfa-passkey", ceremony_cookie, now)
            .map_err(|_| AuthError::WebAuthn("passkey 2FA ceremony expired".into()))?;
        let mut passkeys = self.load_user_passkeys(flow.user_id).await?;
        let (cred_id, updated_json) = engine
            .finish_step_up(
                &*self.eph,
                &cookie,
                flow.user_id,
                credential,
                &mut passkeys,
                now,
            )
            .await?;
        self.consume_mfa_nonce(&flow).await?;
        self.store
            .update_passkey(&cred_id, &updated_json, now)
            .await?;
        let user = self.store.user_by_id(flow.user_id).await?;
        self.sign_in(
            &user,
            previous_session_token,
            vec![flow.primary, Factor::Passkey],
        )
        .await
    }

    // --- Account Password & TOTP Management ---

    /// Set or change the signed-in user's password, end their other sessions and rotate this one.
    /// When `user.has_password` is true, `current_password` must match.
    pub async fn set_password(
        &self,
        sess: &Session,
        user: &User,
        current_password: Option<&str>,
        new_password: &str,
    ) -> Result<(String, Session)> {
        if !self.cfg().password_enabled() {
            return Err(AuthError::NotFound);
        }
        validate_password(new_password, self.cfg().min_password_len)?;
        let existing = self.password_of(user.id).await?;
        if let Some(ref existing_hash) = existing {
            let supplied = current_password.unwrap_or_default();
            let key = format!("change:{}", user.id);
            if !self
                .password_limiter
                .attempt(&*self.eph, &key, self.now_unix())
                .await?
            {
                return Err(AuthError::RateLimited);
            }
            if !verify_password(supplied, existing_hash) {
                return Err(AuthError::Forbidden("current password is incorrect".into()));
            }
            self.password_limiter.reset(&*self.eph, &key).await?;
        }
        let hash = hash_password(new_password)?;
        self.store.set_password_hash(user.id, &hash).await?;
        let change = if existing.is_some() {
            CredentialChange::Changed
        } else {
            CredentialChange::Added
        };
        self.credential_changed(user.id, Credential::Password, change, None);
        self.revoke_other_sessions(user, sess).await?;
        let now = self.now_unix();
        self.rotate_session_inner(sess, now).await
    }

    /// Start changing the signed-in user's email address: send a code to `raw_new_email` and
    /// return the normalized address with a signed flow cookie for
    /// [`finish_email_change`](Self::finish_email_change). The address only changes once the
    /// code comes back, so nobody can move an account to an address they do not read. Serve it
    /// behind step-up (the bundled endpoint is), as it hands the account to another mailbox.
    pub async fn start_email_change(
        &self,
        user: &User,
        raw_new_email: &str,
        client_ip: &str,
        locale: Option<&str>,
    ) -> Result<(String, String)> {
        let email = validate_email(raw_new_email)
            .ok_or_else(|| AuthError::InvalidInput("enter a valid email address".into()))?;
        if email == user.email {
            return Err(AuthError::InvalidInput(
                "that is already the account's address".into(),
            ));
        }
        if !(self.allow_email)(&email) {
            return Err(AuthError::Forbidden("that address is not allowed".into()));
        }
        match self.store.user_by_email(&email).await {
            Ok(other) if other.id != user.id => return Err(AuthError::Conflict),
            Ok(_) | Err(AuthError::NotFound) => {}
            Err(e) => return Err(e),
        }
        let now = self.now_unix();
        if !self
            .codes
            .allow_request(&*self.eph, &email, client_ip, now)
            .await?
        {
            return Err(AuthError::RateLimited);
        }
        let flow = EmailChangeFlow {
            flow_id: random_token(16),
            user_id: user.id,
            email: email.clone(),
        };
        let code = six_digits();
        self.codes
            .add(
                &*self.eph,
                &flow.flow_id,
                &code,
                now,
                self.cfg().email_code_ttl,
            )
            .await?;
        self.mailer
            .send_code(EmailCode {
                to: email.clone(),
                code,
                ttl: self.cfg().email_code_ttl,
                purpose: CodePurpose::ChangeEmail,
                locale: locale.map(str::to_string),
                user_id: Some(user.id),
            })
            .await?;
        let cookie = self
            .signer
            .sign("email-change", &flow, now, self.cfg().email_code_ttl);
        Ok((email, cookie))
    }

    /// Finish an email change with the code sent to the new address: the account takes the
    /// address (verified) and the session rotates. Returns the new session token, the session
    /// and the updated user. `Err(AuthError::Conflict)` if another account took the address
    /// meanwhile.
    pub async fn finish_email_change(
        &self,
        sess: &Session,
        user: &User,
        flow_cookie: &str,
        raw_code: &str,
    ) -> Result<(String, Session, User)> {
        let now = self.now_unix();
        let flow: EmailChangeFlow = self
            .signer
            .verify("email-change", flow_cookie, now)
            .map_err(|_| AuthError::CodeExpired)?;
        if flow.user_id != user.id {
            return Err(AuthError::CodeExpired);
        }
        let code: String = raw_code.split_whitespace().collect();
        match self
            .codes
            .check(&*self.eph, &flow.flow_id, &code, now)
            .await?
        {
            CodeCheck::Wrong => return Err(AuthError::InvalidCode),
            CodeCheck::Expired => return Err(AuthError::CodeExpired),
            CodeCheck::Ok => {}
        }
        let updated = self.store.set_user_email(user.id, &flow.email, now).await?;
        self.credential_changed(user.id, Credential::Email, CredentialChange::Changed, None);
        let (token, sess) = self.rotate_session_inner(sess, now).await?;
        Ok((token, sess, updated))
    }

    /// Generate a fresh TOTP secret for `user`, persist it encrypted as pending,
    /// and return `{ secret, otpauth_url }`. `Err(AuthError::Conflict)` if they have a confirmed
    /// one: it is removed first ([`disable_totp`](Self::disable_totp)). Serve it behind step-up,
    /// as the bundled endpoint is: a TOTP added is a factor to sign in and confirm with.
    pub async fn begin_totp_setup(&self, user: &User) -> Result<TotpSetup> {
        if !self.cfg().totp_enabled() {
            return Err(AuthError::NotFound);
        }
        if self.has_confirmed_totp(user.id).await? {
            return Err(AuthError::Conflict);
        }
        let secret = generate_secret();
        let enc = encrypt_secret(&self.cfg().secret, &secret)?;
        self.store.set_totp_pending(user.id, &enc).await?;
        Ok(TotpSetup {
            secret: base32_encode(&secret),
            otpauth_url: otpauth_uri(self.cfg().totp_issuer(), user.account_label(), &secret),
        })
    }

    /// Confirm a pending TOTP enrollment by verifying the first 6-digit code,
    /// generating single-use recovery codes, and rotating the session.
    pub async fn confirm_totp_setup(
        &self,
        sess: &Session,
        user: &User,
        raw_code: &str,
    ) -> Result<TotpConfirmResult> {
        if !self.cfg().totp_enabled() {
            return Err(AuthError::NotFound);
        }
        let Some(rec) = self.store.totp_by_user(user.id).await? else {
            return Err(AuthError::InvalidInput("no pending TOTP setup".into()));
        };
        if rec.confirmed_at > 0 {
            return Err(AuthError::Conflict);
        }
        let secret = decrypt_secret(&self.cfg().secret, &rec.secret_enc)?;
        let now = self.now_unix();
        let Some(step) = verify_totp_code(&secret, raw_code, now, 0) else {
            return Err(AuthError::InvalidCode);
        };
        let (recovery_codes, hashes) = generate_recovery_codes(TOTP_RECOVERY_CODE_COUNT);
        self.store.confirm_totp(user.id, now, step, &hashes).await?;
        self.credential_changed(user.id, Credential::Totp, CredentialChange::Added, None);
        let (cookie_token, session) = self.rotate_session_inner(sess, now).await?;
        Ok(TotpConfirmResult {
            recovery_codes,
            cookie_token,
            session,
        })
    }

    /// Disable and delete `user`'s TOTP enrollment and recovery codes.
    pub async fn disable_totp(&self, user: &User) -> Result<()> {
        let had = self.has_confirmed_totp(user.id).await?;
        self.store.delete_totp(user.id).await?;
        if had {
            self.credential_changed(user.id, Credential::Totp, CredentialChange::Removed, None);
        }
        Ok(())
    }

    // --- Sessions & DBSC ---

    /// Establish a fresh short-lived session for `user`, revoking any prior session
    /// and emitting a `Secure-Session-Registration` header value.
    pub async fn start_session(
        &self,
        user: &User,
        previous_session_token: Option<&str>,
    ) -> Result<StartedSession> {
        self.open_session(user, previous_session_token, false).await
    }

    /// Establish a bearer session for `user` (a native client's: `Authorization: Bearer`),
    /// revoking the session of `previous_session_token` if given. Its token lives as long as the
    /// idle window, sliding with use up to the absolute ceiling; no cookie, CSRF token or DBSC.
    pub async fn start_bearer_session(
        &self,
        user: &User,
        previous_session_token: Option<&str>,
    ) -> Result<StartedSession> {
        self.open_session(user, previous_session_token, true).await
    }

    /// Trade the session of `token` for a bearer session of the same user (the HTTP layer's,
    /// once a login answered a native client): a cookie session is revoked and a bearer one
    /// started; a bearer session is returned as it is.
    pub async fn exchange_for_bearer(&self, token: &str) -> Result<StartedSession> {
        let now = self.now_unix();
        let sess = self
            .store
            .session_by_token(token, now)
            .await
            .map_err(|e| match e {
                AuthError::NotFound => AuthError::Unauthenticated,
                other => other,
            })?;
        let user = self.session_user(&sess).await?;
        if sess.bearer {
            return Ok(StartedSession {
                cookie_token: token.to_string(),
                session: sess,
                user,
                dbsc_registration_header: None,
            });
        }
        self.drop_session(&sess).await?;
        self.open_session(&user, None, true).await
    }

    async fn open_session(
        &self,
        user: &User,
        previous_session_token: Option<&str>,
        bearer: bool,
    ) -> Result<StartedSession> {
        if user.disabled {
            return Err(AuthError::Forbidden("account is disabled".into()));
        }
        if !self.email_policy_allows(user) {
            return Err(AuthError::Forbidden("account is not allowed".into()));
        }
        let now = self.now_unix();
        if let Some(prev_tok) = previous_session_token
            && let Ok(prev_sess) = self.store.session_by_token(prev_tok, now).await
        {
            self.drop_session(&prev_sess).await?;
        }
        let (cookie_token, session) = self
            .store
            .create_session(
                user.id,
                now,
                self.token_ttl(bearer),
                self.cfg().session_idle_ttl,
                self.cfg().session_max_ttl,
                bearer,
            )
            .await?;
        let dbsc_registration_header = if bearer {
            None
        } else {
            let challenge = self.dbsc.issue(&*self.eph, "reg", &session.id, now).await?;
            Some(format_registration_header(
                &self.cfg().dbsc_register_path,
                &challenge,
            ))
        };
        Ok(StartedSession {
            cookie_token,
            session,
            user: user.clone(),
            dbsc_registration_header,
        })
    }

    /// How long a session's token lives: a cookie's short TTL, or a bearer token's idle window.
    fn token_ttl(&self, bearer: bool) -> Duration {
        if bearer {
            self.cfg().session_idle_ttl
        } else {
            self.cfg().session_cookie_ttl
        }
    }

    /// Authenticate a request by its short-lived session cookie token.
    ///
    /// - For active **non-DBSC** sessions with `< cookie_ttl/2` remaining, slides
    ///   `expires_at` and `idle_expires_at` (capped by `absolute_expires_at`) and
    ///   marks `session.cookie_extended = true` so the HTTP layer re-issues `Set-Cookie`.
    /// - For **DBSC-bound** sessions, only slides `idle_expires_at`; the short
    ///   cookie expiry is never extended without cryptographic proof at `/auth/dbsc/refresh`.
    ///
    /// A bearer session's token is refused here ([`Self::authenticate_bearer`]).
    pub async fn authenticate_cookie(&self, token: &str) -> Result<(Session, User)> {
        let now = self.now_unix();
        let mut sess = self
            .store
            .session_by_token(token, now)
            .await
            .map_err(|e| match e {
                AuthError::NotFound => AuthError::Unauthenticated,
                other => other,
            })?;
        if sess.bearer {
            return Err(AuthError::Unauthenticated);
        }
        let user = self.session_user(&sess).await?;
        let idle_secs = self.cfg().session_idle_ttl.as_secs() as i64;
        let cookie_secs = self.cfg().session_cookie_ttl.as_secs() as i64;
        if !sess.is_device_bound()
            && !sess.prev_token_used
            && sess.expires_at < sess.absolute_expires_at
            && (sess.expires_at - now) < (cookie_secs / 2)
        {
            if let Ok(Some(new_exp)) = self
                .store
                .extend_unbound_session(
                    &sess.id,
                    now,
                    self.cfg().session_cookie_ttl,
                    self.cfg().session_idle_ttl,
                )
                .await
            {
                sess.expires_at = new_exp;
                sess.cookie_extended = true;
            }
        } else if sess.idle_expires_at < sess.absolute_expires_at
            && (sess.idle_expires_at - now) < (idle_secs - 60)
        {
            let _ = self
                .store
                .touch_session_idle(&sess.id, now, self.cfg().session_idle_ttl)
                .await;
        }
        Ok((sess, user))
    }

    /// Authenticate a request by a bearer session's token (`Authorization: Bearer`). The token
    /// slides with use: with less than half the idle window left, its expiry moves a whole
    /// window on (never past `absolute_expires_at`). A cookie session's token is refused.
    pub async fn authenticate_bearer(&self, token: &str) -> Result<(Session, User)> {
        let now = self.now_unix();
        let mut sess = self
            .store
            .session_by_token(token, now)
            .await
            .map_err(|e| match e {
                AuthError::NotFound => AuthError::Unauthenticated,
                other => other,
            })?;
        if !sess.bearer {
            return Err(AuthError::Unauthenticated);
        }
        let user = self.session_user(&sess).await?;
        let idle_secs = self.cfg().session_idle_ttl.as_secs() as i64;
        if sess.expires_at < sess.absolute_expires_at
            && (sess.expires_at - now) < idle_secs / 2
            && let Ok(Some(new_exp)) = self
                .store
                .extend_unbound_session(
                    &sess.id,
                    now,
                    self.cfg().session_idle_ttl,
                    self.cfg().session_idle_ttl,
                )
                .await
        {
            sess.expires_at = new_exp;
            sess.idle_expires_at = new_exp;
        }
        Ok((sess, user))
    }

    /// The signed-in user of a live session: found, enabled and allowed.
    async fn session_user(&self, sess: &Session) -> Result<User> {
        let user = self
            .store
            .user_by_id(sess.user_id)
            .await
            .map_err(|e| match e {
                AuthError::NotFound => AuthError::Unauthenticated,
                other => other,
            })?;
        if user.disabled || !self.email_policy_allows(&user) {
            return Err(AuthError::Unauthenticated);
        }
        Ok(user)
    }

    /// True when `user_id` has a confirmed TOTP enrollment.
    async fn has_confirmed_totp(&self, user_id: i64) -> Result<bool> {
        Ok(self
            .store
            .totp_by_user(user_id)
            .await?
            .is_some_and(|rec| rec.confirmed_at > 0))
    }

    /// Which credentials `user` has, for an account page: a password, TOTP, how many passkeys.
    pub async fn credentials_of(&self, user: &User) -> Result<UserCredentials> {
        Ok(UserCredentials {
            password: self.password_of(user.id).await?.is_some(),
            totp: self.has_confirmed_totp(user.id).await?,
            passkeys: self.store.passkeys_by_user(user.id).await?.len(),
        })
    }

    /// Forget a user the application has deleted: their sessions end and their credentials
    /// (password, TOTP, recovery codes, passkeys) are deleted. To keep someone out without
    /// deleting them, mark them disabled in the application's store: passgate refuses a
    /// disabled user from the next request ([`revoke_all_sessions`](Self::revoke_all_sessions)
    /// ends their sessions at once).
    pub async fn forget_user(&self, user_id: i64) -> Result<()> {
        self.store.delete_user_sessions(user_id).await?;
        self.store.delete_user_credentials(user_id).await
    }

    // --- API keys ---

    /// Make an API key for `user` (with [`AuthConfig::api_keys`]): a long-lived secret for a
    /// script or another app, named `name`, limited to `scopes` (the application's names; none:
    /// whatever the user may), ending after `ttl` (none: never). Returns the key, shown this
    /// once (only its SHA-256 is kept), and its record. Serve it behind step-up (the bundled
    /// endpoint is): a key outlives every session.
    pub async fn create_api_key(
        &self,
        user: &User,
        name: &str,
        scopes: &[String],
        ttl: Option<Duration>,
    ) -> Result<(String, ApiKeyRecord)> {
        let cfg = self.cfg();
        if !cfg.api_keys {
            return Err(AuthError::NotFound);
        }
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 64 {
            return Err(AuthError::InvalidInput(
                "name the key (up to 64 characters)".into(),
            ));
        }
        if scopes.len() > MAX_API_KEY_SCOPES || !scopes.iter().all(|s| valid_scope(s)) {
            return Err(AuthError::InvalidInput(format!(
                "up to {MAX_API_KEY_SCOPES} scopes, each 1 to 64 of a-z, 0-9 and . _ : -"
            )));
        }
        let mut scopes = scopes.to_vec();
        scopes.sort();
        scopes.dedup();
        if self.store.api_keys_by_user(user.id).await?.len() >= MAX_API_KEYS_PER_USER {
            return Err(AuthError::InvalidInput(format!(
                "a user may keep up to {MAX_API_KEYS_PER_USER} API keys"
            )));
        }
        let now = self.now_unix();
        let expires_at = ttl.map_or(0, |t| now + t.as_secs().max(1) as i64);
        let key = format!("{}{}", cfg.api_key_prefix, random_token(32));
        let hint: String = key.chars().take(cfg.api_key_prefix.len() + 6).collect();
        let rec = self
            .store
            .add_api_key(NewApiKey {
                user_id: user.id,
                name,
                hint: &hint,
                key_hash: &hash_token(&key),
                scopes: &scopes,
                created_at: now,
                expires_at,
            })
            .await?;
        self.credential_changed(
            user.id,
            Credential::ApiKey,
            CredentialChange::Added,
            Some(rec.id),
        );
        Ok((key, rec))
    }

    /// The user's API keys, oldest first (never the keys themselves).
    pub async fn list_api_keys(&self, user: &User) -> Result<Vec<ApiKeyRecord>> {
        self.store.api_keys_by_user(user.id).await
    }

    /// Revoke one of the user's API keys; another user's, or one gone, is
    /// `Err(AuthError::NotFound)`.
    pub async fn revoke_api_key(&self, user: &User, id: i64) -> Result<()> {
        self.store.delete_api_key(user.id, id).await?;
        self.credential_changed(
            user.id,
            Credential::ApiKey,
            CredentialChange::Removed,
            Some(id),
        );
        Ok(())
    }

    /// Who an API key acts for: its record (check [`ApiKeyRecord::allows`] for a scope) and
    /// its user. `Err(AuthError::Unauthenticated)` for a key unknown, revoked or expired, or
    /// whose user is disabled or not allowed, and with API keys off. Its use is noted (at most
    /// once a minute).
    pub async fn authenticate_api_key(&self, key: &str) -> Result<(ApiKeyRecord, User)> {
        let cfg = self.cfg();
        if !cfg.api_keys || !key.starts_with(&cfg.api_key_prefix) {
            return Err(AuthError::Unauthenticated);
        }
        let rec = self
            .store
            .api_key_by_hash(&hash_token(key))
            .await
            .map_err(|e| match e {
                AuthError::NotFound => AuthError::Unauthenticated,
                other => other,
            })?;
        let now = self.now_unix();
        if rec.expires_at != 0 && rec.expires_at <= now {
            return Err(AuthError::Unauthenticated);
        }
        let user = self
            .store
            .user_by_id(rec.user_id)
            .await
            .map_err(|_| AuthError::Unauthenticated)?;
        if user.disabled || !self.email_policy_allows(&user) {
            return Err(AuthError::Unauthenticated);
        }
        let mut rec = rec;
        if now - rec.last_used_at >= 60 {
            self.store.touch_api_key(rec.id, now).await?;
            rec.last_used_at = now;
        }
        Ok((rec, user))
    }

    // --- A user's sessions ---

    /// The user's live sessions, newest first; `current` (the session asking) is marked.
    pub async fn list_sessions(
        &self,
        user: &User,
        current: Option<&Session>,
    ) -> Result<Vec<SessionInfo>> {
        let sessions = self
            .store
            .sessions_by_user(user.id, self.now_unix())
            .await?;
        Ok(sessions
            .into_iter()
            .map(|s| SessionInfo {
                current: current.is_some_and(|c| c.id == s.id),
                device_bound: s.is_device_bound(),
                id: s.id,
                created_at: s.created_at,
                last_used_at: s.last_used_at,
                expires_at: s.absolute_expires_at,
                client_ip: s.client_ip,
                user_agent: s.user_agent,
                bearer: s.bearer,
            })
            .collect())
    }

    /// Revoke one of the user's sessions by its ID ("sign out that device"); another user's, or
    /// one already gone, is `Err(AuthError::NotFound)`.
    pub async fn revoke_user_session(&self, user: &User, session_id: &str) -> Result<()> {
        let sess = self
            .store
            .session_by_id(session_id, self.now_unix())
            .await?;
        if sess.user_id != user.id {
            return Err(AuthError::NotFound);
        }
        self.end_session(&sess, SessionEnd::Revoked).await
    }

    /// Revoke every session of the user but `keep` ("sign out everywhere else"); how many.
    pub async fn revoke_other_sessions(&self, user: &User, keep: &Session) -> Result<usize> {
        let mut n = 0;
        for sess in self
            .store
            .sessions_by_user(user.id, self.now_unix())
            .await?
        {
            if sess.id != keep.id {
                self.end_session(&sess, SessionEnd::Revoked).await?;
                n += 1;
            }
        }
        Ok(n)
    }

    /// Revoke every session of the user, the asking one included ("sign out everywhere").
    pub async fn revoke_all_sessions(&self, user_id: i64) -> Result<usize> {
        let sessions = self
            .store
            .sessions_by_user(user_id, self.now_unix())
            .await?;
        for sess in &sessions {
            self.dbsc.revoke(&*self.eph, "reg", &sess.id).await?;
            if let Some(ref dbsc_id) = sess.dbsc_id {
                self.dbsc.revoke(&*self.eph, "ref", dbsc_id).await?;
            }
            self.step_up.revoke_session(&*self.eph, &sess.id).await?;
        }
        let n = self.store.delete_user_sessions(user_id).await?;
        for sess in sessions {
            self.emit(AuthEvent::SessionEnded {
                user_id,
                session_id: sess.id,
                reason: SessionEnd::Revoked,
            });
        }
        Ok(n)
    }

    /// Note where a session started (the HTTP layer's, as it starts one): the client's IP and
    /// `User-Agent`, kept to 64 and 256 characters, shown by [`Self::list_sessions`].
    pub async fn note_session_client(
        &self,
        session_id: &str,
        client_ip: &str,
        user_agent: &str,
    ) -> Result<()> {
        let clip = |v: &str, n: usize| v.trim().chars().take(n).collect::<String>();
        self.store
            .set_session_client(session_id, &clip(client_ip, 64), &clip(user_agent, 256))
            .await
    }

    /// Revoke a session (its user signing out of it), deleting its row and any bound DBSC
    /// public key as well as pending in-memory DBSC challenges and step-up grants.
    pub async fn revoke_session(&self, sess: &Session) -> Result<()> {
        self.end_session(sess, SessionEnd::SignedOut).await
    }

    async fn end_session(&self, sess: &Session, reason: SessionEnd) -> Result<()> {
        self.drop_session(sess).await?;
        self.emit(AuthEvent::SessionEnded {
            user_id: sess.user_id,
            session_id: sess.id.clone(),
            reason,
        });
        Ok(())
    }

    /// End a session silently: one a new sign-in replaces.
    async fn drop_session(&self, sess: &Session) -> Result<()> {
        self.store.delete_session(&sess.id).await?;
        self.dbsc.revoke(&*self.eph, "reg", &sess.id).await?;
        if let Some(ref dbsc_id) = sess.dbsc_id {
            self.dbsc.revoke(&*self.eph, "ref", dbsc_id).await?;
        }
        self.step_up.revoke_session(&*self.eph, &sess.id).await?;
        Ok(())
    }

    /// Handle `POST /auth/dbsc/register`. On any verification failure, the session
    /// and its key are revoked immediately.
    pub async fn dbsc_register(
        &self,
        session_cookie: &str,
        proof_header: &str,
    ) -> Result<(String, Session, DbscInstructions)> {
        let (sess, _user) = self.authenticate_cookie(session_cookie).await?;
        let now = self.now_unix();
        let verified =
            match verify_registration_proof(&self.dbsc, &*self.eph, proof_header, &sess.id, now)
                .await
            {
                Ok(v) => v,
                Err(err) => {
                    let _ = self.end_session(&sess, SessionEnd::DeviceProofFailed).await;
                    return Err(err);
                }
            };
        let (new_token, bound) = match self
            .store
            .bind_session_dbsc(
                &sess.id,
                &verified.alg,
                &verified.canonical_jwk,
                now,
                self.cfg().session_cookie_ttl,
                self.cfg().session_idle_ttl,
            )
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                let _ = self.end_session(&sess, SessionEnd::DeviceProofFailed).await;
                return Err(err);
            }
        };
        let instructions = DbscInstructions::active(&self.cfg(), &bound);
        Ok((new_token, bound, instructions))
    }

    /// Handle `POST /auth/dbsc/refresh`.
    pub async fn dbsc_refresh(
        &self,
        raw_dbsc_id: &str,
        proof_header: Option<&str>,
    ) -> Result<DbscRefreshOutcome> {
        let dbsc_id = unquote_sf_string(raw_dbsc_id);
        if dbsc_id.is_empty() {
            return Ok(DbscRefreshOutcome::Terminated {
                instructions: DbscInstructions::terminate(),
            });
        }
        let now = self.now_unix();
        let found = match self.store.session_by_dbsc_id(&dbsc_id, now).await {
            Ok(sess) => self
                .store
                .user_by_id(sess.user_id)
                .await
                .map(|user| (sess, user)),
            Err(err) => Err(err),
        };
        let (sess, user) = match found {
            Ok(pair) => pair,
            Err(_) => {
                self.dbsc.revoke(&*self.eph, "ref", &dbsc_id).await?;
                return Ok(DbscRefreshOutcome::Terminated {
                    instructions: DbscInstructions::terminate(),
                });
            }
        };
        if user.disabled || !self.email_policy_allows(&user) {
            let _ = self.end_session(&sess, SessionEnd::Revoked).await;
            return Ok(DbscRefreshOutcome::Terminated {
                instructions: DbscInstructions::terminate(),
            });
        }

        let proof = proof_header.map(str::trim).filter(|s| !s.is_empty());
        let Some(proof) = proof else {
            let challenge = self.dbsc.issue(&*self.eph, "ref", &dbsc_id, now).await?;
            return Ok(DbscRefreshOutcome::Challenge {
                header_value: format_challenge_header(&challenge, &dbsc_id),
            });
        };

        let stored_key = sess.dbsc_public_key.as_deref().unwrap_or_default();
        let stored_alg = sess.dbsc_alg.as_deref().unwrap_or_default();
        match verify_refresh_proof(
            &self.dbsc, &*self.eph, proof, &dbsc_id, stored_alg, stored_key, now,
        )
        .await
        {
            Ok(()) => {}
            Err(RefreshProofError::StaleChallenge) => {
                if self
                    .dbsc
                    .record_stale_challenge(&*self.eph, &dbsc_id, now)
                    .await?
                    > DBSC_MAX_CHALLENGE_RETRIES
                {
                    let _ = self.end_session(&sess, SessionEnd::DeviceProofFailed).await;
                    return Ok(DbscRefreshOutcome::Terminated {
                        instructions: DbscInstructions::terminate(),
                    });
                }
                let challenge = self.dbsc.issue(&*self.eph, "ref", &dbsc_id, now).await?;
                return Ok(DbscRefreshOutcome::Challenge {
                    header_value: format_challenge_header(&challenge, &dbsc_id),
                });
            }
            Err(RefreshProofError::Terminal(_)) => {
                let _ = self.end_session(&sess, SessionEnd::DeviceProofFailed).await;
                return Ok(DbscRefreshOutcome::Terminated {
                    instructions: DbscInstructions::terminate(),
                });
            }
        }

        match self
            .store
            .refresh_session_dbsc(
                &sess.id,
                now,
                self.cfg().session_cookie_ttl,
                self.cfg().session_idle_ttl,
            )
            .await
        {
            Ok((cookie_token, refreshed)) => {
                let instructions = DbscInstructions::active(&self.cfg(), &refreshed);
                Ok(DbscRefreshOutcome::Refreshed {
                    cookie_token,
                    session: refreshed,
                    instructions,
                })
            }
            Err(_) => {
                let _ = self.end_session(&sess, SessionEnd::DeviceProofFailed).await;
                Ok(DbscRefreshOutcome::Terminated {
                    instructions: DbscInstructions::terminate(),
                })
            }
        }
    }

    // --- Passkeys & Step-Up ---

    fn passkey_engine(&self) -> Result<Arc<PasskeyEngine>> {
        self.passkeys
            .read()
            .expect("passkeys lock poisoned")
            .clone()
            .ok_or(AuthError::NotFound)
    }

    /// `user_id`'s WebAuthn user handle, given now if they had none.
    async fn webauthn_handle_for(&self, user_id: i64) -> Result<uuid::Uuid> {
        if let Some(h) = self.store.webauthn_handle(user_id).await? {
            return Ok(h);
        }
        self.store
            .set_webauthn_handle(user_id, uuid::Uuid::new_v4())
            .await?;
        self.store
            .webauthn_handle(user_id)
            .await?
            .ok_or(AuthError::NotFound)
    }

    async fn load_user_passkeys(&self, user_id: i64) -> Result<Vec<Passkey>> {
        let records = self.store.passkeys_by_user(user_id).await?;
        let mut out = Vec::with_capacity(records.len());
        for rec in records {
            let pk: Passkey = serde_json::from_str(&rec.credential_json)
                .map_err(|e| AuthError::Store(format!("decode passkey {}: {e}", rec.id)))?;
            out.push(pk);
        }
        Ok(out)
    }

    /// Begin a discoverable passkey login ceremony. Returns `(options, signed_ceremony_cookie)`.
    pub async fn begin_passkey_login(&self) -> Result<(RequestChallengeResponse, String)> {
        if !self.cfg().allows_primary(Factor::Passkey) {
            return Err(AuthError::NotFound);
        }
        let engine = self.passkey_engine()?;
        let now = self.now_unix();
        let (rcr, cookie) = engine.begin_login(&*self.eph, now).await?;
        let signed = self.signer.sign(
            "passkey-login",
            &cookie,
            now,
            self.cfg().passkey_ceremony_ttl,
        );
        Ok((rcr, signed))
    }

    /// Finish discoverable passkey login, returning either a started session or
    /// a pending-2FA challenge when `second_factors` apply.
    pub async fn finish_passkey_login_outcome(
        &self,
        ceremony_cookie: &str,
        credential: &PublicKeyCredential,
        previous_session_token: Option<&str>,
    ) -> Result<LoginOutcome> {
        if !self.cfg().allows_primary(Factor::Passkey) {
            return Err(AuthError::NotFound);
        }
        let engine = self.passkey_engine()?;
        let now = self.now_unix();
        let cookie: CeremonyCookie = self
            .signer
            .verify("passkey-login", ceremony_cookie, now)
            .map_err(|_| AuthError::WebAuthn("passkey login ceremony expired".into()))?;
        let (user_handle, _) = engine.identify_login(credential)?;
        let user_id = self
            .store
            .user_id_by_webauthn_handle(user_handle)
            .await
            .map_err(|_| AuthError::Unauthenticated)?;
        let user = self
            .store
            .user_by_id(user_id)
            .await
            .map_err(|_| AuthError::Unauthenticated)?;
        if user.disabled || !self.email_policy_allows(&user) {
            return Err(AuthError::Unauthenticated);
        }
        let mut passkeys = self.load_user_passkeys(user.id).await?;
        let (cred_id, updated_json) = engine
            .finish_login(&*self.eph, &cookie, credential, &mut passkeys, now)
            .await?;
        self.store
            .update_passkey(&cred_id, &updated_json, now)
            .await?;
        self.complete_primary_factor(&user, Factor::Passkey, previous_session_token)
            .await
    }

    /// Finish discoverable passkey login, verifying UV and signature counter, and start a session.
    /// Returns `Err(AuthError::Forbidden)` if 2FA is required; use
    /// [`Self::finish_passkey_login_outcome`] for 2FA-enabled flows.
    pub async fn finish_passkey_login(
        &self,
        ceremony_cookie: &str,
        credential: &PublicKeyCredential,
        previous_session_token: Option<&str>,
    ) -> Result<StartedSession> {
        match self
            .finish_passkey_login_outcome(ceremony_cookie, credential, previous_session_token)
            .await?
        {
            LoginOutcome::Authenticated(s) => Ok(*s),
            LoginOutcome::MfaRequired { .. } => {
                Err(AuthError::Forbidden("second factor required".into()))
            }
        }
    }

    /// Begin passkey registration for the signed-in user.
    pub async fn begin_passkey_register(
        &self,
        user: &User,
    ) -> Result<(CreationChallengeResponse, String)> {
        let engine = self.passkey_engine()?;
        let now = self.now_unix();
        let existing = self.load_user_passkeys(user.id).await?;
        let handle = self.webauthn_handle_for(user.id).await?;
        let (ccr, cookie) = engine
            .begin_register(
                &*self.eph,
                user.id,
                handle,
                user.account_label(),
                &existing,
                now,
            )
            .await?;
        let signed = self.signer.sign(
            "passkey-register",
            &cookie,
            now,
            self.cfg().passkey_ceremony_ttl,
        );
        Ok((ccr, signed))
    }

    /// Finish passkey registration, persist the credential, and rotate the session ID,
    /// cookie token, and CSRF token.
    pub async fn finish_passkey_register(
        &self,
        sess: &Session,
        user: &User,
        ceremony_cookie: &str,
        name: &str,
        credential: &RegisterPublicKeyCredential,
    ) -> Result<(PasskeyRecord, String, Session)> {
        let engine = self.passkey_engine()?;
        let now = self.now_unix();
        let cookie: CeremonyCookie = self
            .signer
            .verify("passkey-register", ceremony_cookie, now)
            .map_err(|_| AuthError::WebAuthn("passkey registration ceremony expired".into()))?;
        let pk = engine
            .finish_register(&*self.eph, &cookie, user.id, credential, now)
            .await?;
        let json = serde_json::to_string(&pk)
            .map_err(|e| AuthError::WebAuthn(format!("serialize passkey: {e}")))?;
        let label = sanitize_passkey_name(name);
        let rec = self
            .store
            .add_passkey(user.id, &label, pk.cred_id().as_ref(), &json, now)
            .await?;
        self.credential_changed(
            user.id,
            Credential::Passkey,
            CredentialChange::Added,
            Some(rec.id),
        );
        let (new_cookie, rotated) = self.rotate_session_inner(sess, now).await?;
        Ok((rec, new_cookie, rotated))
    }

    /// Begin a user-verified passkey step-up ceremony for the signed-in user.
    pub async fn begin_step_up(&self, user: &User) -> Result<(RequestChallengeResponse, String)> {
        if !self.cfg().allows_step_up(Factor::Passkey) {
            return Err(AuthError::NotFound);
        }
        let engine = self.passkey_engine()?;
        let now = self.now_unix();
        let passkeys = self.load_user_passkeys(user.id).await?;
        let (rcr, cookie) = engine
            .begin_step_up(&*self.eph, user.id, &passkeys, now)
            .await?;
        let signed = self.signer.sign(
            "passkey-step-up",
            &cookie,
            now,
            self.cfg().passkey_ceremony_ttl,
        );
        Ok((rcr, signed))
    }

    /// Finish a passkey step-up assertion, rotate the session ID/cookie/CSRF,
    /// and issue a single-use short-lived `X-Step-Up-Token`.
    pub async fn finish_step_up(
        &self,
        sess: &Session,
        user: &User,
        ceremony_cookie: &str,
        credential: &PublicKeyCredential,
    ) -> Result<StepUpResult> {
        if !self.cfg().allows_step_up(Factor::Passkey) {
            return Err(AuthError::NotFound);
        }
        let engine = self.passkey_engine()?;
        let now = self.now_unix();
        let cookie: CeremonyCookie = self
            .signer
            .verify("passkey-step-up", ceremony_cookie, now)
            .map_err(|_| AuthError::WebAuthn("step-up ceremony expired".into()))?;
        let mut passkeys = self.load_user_passkeys(user.id).await?;
        let (cred_id, updated_json) = engine
            .finish_step_up(&*self.eph, &cookie, user.id, credential, &mut passkeys, now)
            .await?;
        self.store
            .update_passkey(&cred_id, &updated_json, now)
            .await?;
        let (cookie_token, rotated) = self.rotate_session_inner(sess, now).await?;
        let step_up_token = self
            .step_up
            .issue(&*self.eph, &rotated.id, user.id, now)
            .await?;
        let result = StepUpResult {
            step_up_token,
            cookie_token,
            session: rotated,
        };
        self.stepped_up(&result, Factor::Passkey);
        Ok(result)
    }

    /// Complete step-up verification using a 6-digit TOTP code (when `Factor::Totp`
    /// is enabled in `cfg.step_up_factors`), rotating the session and issuing a
    /// single-use `X-Step-Up-Token`.
    pub async fn step_up_totp(
        &self,
        sess: &Session,
        user: &User,
        raw_code: &str,
    ) -> Result<StepUpResult> {
        if !self.cfg().allows_step_up(Factor::Totp) {
            return Err(AuthError::NotFound);
        }
        let now = self.now_unix();
        let key = format!("totp-stepup:{}", user.id);
        if !self.totp_limiter.attempt(&*self.eph, &key, now).await? {
            return Err(AuthError::RateLimited);
        }
        let Some(rec) = self.store.totp_by_user(user.id).await? else {
            return Err(AuthError::Forbidden(
                "TOTP is not enabled on this account".into(),
            ));
        };
        if rec.confirmed_at <= 0 {
            return Err(AuthError::Forbidden(
                "TOTP is not enabled on this account".into(),
            ));
        }
        let secret = decrypt_secret(&self.cfg().secret, &rec.secret_enc)?;
        let Some(step) = verify_totp_code(&secret, raw_code, now, rec.last_step) else {
            return Err(AuthError::InvalidCode);
        };
        if !self.use_totp_step(user.id, step, now).await? {
            return Err(AuthError::InvalidCode);
        }
        self.totp_limiter.reset(&*self.eph, &key).await?;
        let (cookie_token, rotated) = self.rotate_session_inner(sess, now).await?;
        let step_up_token = self
            .step_up
            .issue(&*self.eph, &rotated.id, user.id, now)
            .await?;
        let result = StepUpResult {
            step_up_token,
            cookie_token,
            session: rotated,
        };
        self.stepped_up(&result, Factor::Totp);
        Ok(result)
    }

    /// Start step-up by email code (when `Factor::EmailOtp` is in `cfg.step_up_factors`): a
    /// code goes to the account's verified address. Returns `(email, signed_flow_cookie)`; the
    /// flow is bound to this session.
    pub async fn start_step_up_email(
        &self,
        sess: &Session,
        user: &User,
        client_ip: &str,
        locale: Option<&str>,
    ) -> Result<(String, String)> {
        if !self.cfg().allows_step_up(Factor::EmailOtp) {
            return Err(AuthError::NotFound);
        }
        if !user.email_verified() {
            return Err(AuthError::Forbidden(
                "no verified email address on account".into(),
            ));
        }
        let now = self.now_unix();
        if !self
            .codes
            .allow_request(&*self.eph, &user.email, client_ip, now)
            .await?
        {
            return Err(AuthError::RateLimited);
        }
        let flow = StepUpEmailFlow {
            flow_id: random_token(16),
            user_id: user.id,
            session_id: sess.id.clone(),
        };
        let code = six_digits();
        self.codes
            .add(
                &*self.eph,
                &flow.flow_id,
                &code,
                now,
                self.cfg().email_code_ttl,
            )
            .await?;
        self.mailer
            .send_code(EmailCode {
                to: user.email.clone(),
                code,
                ttl: self.cfg().email_code_ttl,
                purpose: CodePurpose::StepUp,
                locale: locale.map(str::to_string),
                user_id: Some(user.id),
            })
            .await?;
        let signed = self
            .signer
            .sign("step-up-email", &flow, now, self.cfg().email_code_ttl);
        Ok((user.email.clone(), signed))
    }

    /// Finish step-up by email code: rotates the session and issues a single-use
    /// `X-Step-Up-Token`, as the other step-up factors do.
    pub async fn finish_step_up_email(
        &self,
        sess: &Session,
        user: &User,
        flow_cookie: &str,
        raw_code: &str,
    ) -> Result<StepUpResult> {
        if !self.cfg().allows_step_up(Factor::EmailOtp) {
            return Err(AuthError::NotFound);
        }
        let now = self.now_unix();
        let flow: StepUpEmailFlow = self
            .signer
            .verify("step-up-email", flow_cookie, now)
            .map_err(|_| AuthError::CodeExpired)?;
        if flow.user_id != user.id || flow.session_id != sess.id {
            return Err(AuthError::Unauthenticated);
        }
        let code: String = raw_code.split_whitespace().collect();
        match self
            .codes
            .check(&*self.eph, &flow.flow_id, &code, now)
            .await?
        {
            CodeCheck::Wrong => return Err(AuthError::InvalidCode),
            CodeCheck::Expired => return Err(AuthError::CodeExpired),
            CodeCheck::Ok => {}
        }
        let (cookie_token, rotated) = self.rotate_session_inner(sess, now).await?;
        let step_up_token = self
            .step_up
            .issue(&*self.eph, &rotated.id, user.id, now)
            .await?;
        let result = StepUpResult {
            step_up_token,
            cookie_token,
            session: rotated,
        };
        self.stepped_up(&result, Factor::EmailOtp);
        Ok(result)
    }

    /// Return the step-up factors currently enrolled for `user` and permitted by config. A
    /// verified email address counts as enrolled for `Factor::EmailOtp`.
    pub async fn available_step_up_factors(&self, user: &User) -> Result<Vec<Factor>> {
        let mut out = Vec::new();
        if self.cfg().allows_step_up(Factor::Passkey)
            && !self.store.passkeys_by_user(user.id).await?.is_empty()
        {
            out.push(Factor::Passkey);
        }
        if self.cfg().allows_step_up(Factor::Totp) && self.has_confirmed_totp(user.id).await? {
            out.push(Factor::Totp);
        }
        if self.cfg().allows_step_up(Factor::EmailOtp) && user.email_verified() {
            out.push(Factor::EmailOtp);
        }
        Ok(out)
    }

    /// Verify and consume a single-use step-up token when the user has at least one
    /// enrolled factor permitted by `cfg.step_up_factors`.
    pub async fn verify_step_up(
        &self,
        sess: &Session,
        user: &User,
        token: Option<&str>,
    ) -> Result<()> {
        let methods = self.available_step_up_factors(user).await?;
        if methods.is_empty() {
            return Ok(());
        }
        let now = self.now_unix();
        let ok = match token {
            Some(t) => {
                self.step_up
                    .consume(&*self.eph, t, &sess.id, user.id, now)
                    .await?
            }
            None => false,
        };
        if !ok {
            return Err(AuthError::StepUpRequired);
        }
        Ok(())
    }

    /// Delete one of the signed-in user's passkeys.
    pub async fn delete_passkey(&self, user: &User, passkey_id: i64) -> Result<()> {
        self.store.delete_passkey(user.id, passkey_id).await?;
        self.credential_changed(
            user.id,
            Credential::Passkey,
            CredentialChange::Removed,
            Some(passkey_id),
        );
        Ok(())
    }

    /// List all passkeys owned by `user`.
    pub async fn list_passkeys(&self, user: &User) -> Result<Vec<PasskeyRecord>> {
        self.store.passkeys_by_user(user.id).await
    }

    async fn rotate_session_inner(&self, sess: &Session, now: i64) -> Result<(String, Session)> {
        let (new_token, rotated) = self
            .store
            .rotate_session(
                &sess.id,
                now,
                self.token_ttl(sess.bearer),
                self.cfg().session_idle_ttl,
            )
            .await?;
        self.step_up.revoke_session(&*self.eph, &sess.id).await?;
        self.dbsc.revoke(&*self.eph, "reg", &sess.id).await?;
        Ok((new_token, rotated))
    }
}

fn sanitize_passkey_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "Passkey".to_string();
    }
    trimmed.chars().take(64).collect()
}
