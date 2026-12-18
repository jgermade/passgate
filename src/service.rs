use std::sync::Arc;

use webauthn_rs::prelude::{
    CreationChallengeResponse, Passkey, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse,
};

use crate::clock::{Clock, SystemClock};
use crate::config::AuthConfig;
use crate::crypto::{Signer, random_token, six_digits};
use crate::dbsc::{
    DBSC_MAX_CHALLENGE_RETRIES, DbscInstructions, DbscStore, RefreshProofError,
    format_challenge_header, format_registration_header, unquote_sf_string, verify_refresh_proof,
    verify_registration_proof,
};
use crate::email::{CodeCheck, CodeStore, EmailCode, EmailFlow, Mailer, validate_email};
use crate::error::{AuthError, Result};
use crate::passkeys::{CeremonyCookie, PasskeyEngine};
use crate::stepup::StepUpStore;
use crate::store::{AuthStore, PasskeyRecord, Session, User};

/// Optional access policy hook deciding whether an email address is allowed to sign in.
pub type EmailPolicy = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Result of establishing or rotating a browser session.
#[derive(Debug, Clone)]
pub struct StartedSession {
    /// Secret session cookie value (short-lived).
    pub cookie_token: String,
    /// Persisted session metadata.
    pub session: Session,
    /// Authenticated user.
    pub user: User,
    /// `Secure-Session-Registration` header value to advertise DBSC on initial login.
    pub dbsc_registration_header: Option<String>,
}

/// Outcome of `POST /auth/dbsc/refresh`.
#[derive(Debug, Clone)]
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

/// Outcome of completing a passkey step-up ceremony.
#[derive(Debug, Clone)]
pub struct StepUpResult {
    /// Single-use, short-lived `X-Step-Up-Token` bound to the rotated session.
    pub step_up_token: String,
    /// Fresh short-lived cookie token for the rotated session.
    pub cookie_token: String,
    /// Rotated session (new `id`, new `csrf_token`, DBSC binding preserved).
    pub session: Session,
}

/// Core framework-agnostic authentication service coordinating Email+OTP,
/// WebAuthn passkeys, DBSC device-bound sessions, session rotation, and step-up.
pub struct PassGate<S: AuthStore, M: Mailer> {
    cfg: AuthConfig,
    store: Arc<S>,
    mailer: Arc<M>,
    clock: Arc<dyn Clock>,
    signer: Signer,
    codes: CodeStore,
    dbsc: DbscStore,
    step_up: StepUpStore,
    passkeys: Option<PasskeyEngine>,
    allow_email: EmailPolicy,
}

impl<S: AuthStore, M: Mailer> PassGate<S, M> {
    /// Create a new [`PassGate`] service with [`SystemClock`] and an open email policy.
    pub fn new(cfg: AuthConfig, store: Arc<S>, mailer: Arc<M>) -> Result<Self> {
        cfg.validate()?;
        let passkeys = if cfg.passkeys_enabled {
            Some(PasskeyEngine::new(&cfg)?)
        } else {
            None
        };
        let signer = Signer::new(cfg.secret.clone());
        let dbsc = DbscStore::new(cfg.dbsc_challenge_ttl);
        let step_up = StepUpStore::new(cfg.step_up_ttl);
        Ok(Self {
            cfg,
            store,
            mailer,
            clock: Arc::new(SystemClock),
            signer,
            codes: CodeStore::new(),
            dbsc,
            step_up,
            passkeys,
            allow_email: Arc::new(|_| true),
        })
    }

    /// Override the clock (e.g. with [`crate::MockClock`] in tests).
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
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

    pub fn config(&self) -> &AuthConfig {
        &self.cfg
    }

    pub fn store(&self) -> &Arc<S> {
        &self.store
    }

    pub fn now_unix(&self) -> i64 {
        self.clock.now_unix()
    }

    pub fn passkeys_enabled(&self) -> bool {
        self.passkeys.is_some()
    }

    /// Start an Email+OTP login flow. Returns `(normalized_email, signed_flow_cookie_value)`.
    /// Disallowed or disabled accounts receive no email, but the response is identical
    /// to prevent account enumeration.
    pub async fn start_email_login(
        &self,
        raw_email: &str,
        client_ip: &str,
    ) -> Result<(String, String)> {
        let email = validate_email(raw_email)
            .ok_or_else(|| AuthError::InvalidInput("enter a valid email address".into()))?;
        let now = self.now_unix();
        if !self.codes.allow_request(&email, client_ip, now) {
            return Err(AuthError::RateLimited);
        }
        let flow = EmailFlow {
            id: random_token(16),
            email: email.clone(),
        };
        let may_sign_in = (self.allow_email)(&email)
            && match self.store.user_by_email(&email).await {
                Ok(u) => !u.disabled,
                Err(AuthError::NotFound) => true,
                Err(err) => return Err(err),
            };
        if may_sign_in {
            let code = six_digits();
            self.codes
                .add(&flow.id, &code, now, self.cfg.email_code_ttl);
            self.mailer
                .send_code(EmailCode {
                    to: email.clone(),
                    code,
                    ttl: self.cfg.email_code_ttl,
                })
                .await?;
        }
        let signed = self
            .signer
            .sign("email-login", &flow, now, self.cfg.email_code_ttl);
        Ok((email, signed))
    }

    /// Complete an Email+OTP login flow and establish a fresh short-lived session.
    /// If `previous_session_token` is supplied, any prior session is revoked.
    pub async fn finish_email_login(
        &self,
        flow_cookie: &str,
        raw_code: &str,
        previous_session_token: Option<&str>,
    ) -> Result<StartedSession> {
        let now = self.now_unix();
        let flow: EmailFlow = self
            .signer
            .verify("email-login", flow_cookie, now)
            .map_err(|_| AuthError::CodeExpired)?;
        let code: String = raw_code.split_whitespace().collect();
        match self.codes.check(&flow.id, &code, now) {
            CodeCheck::Wrong => return Err(AuthError::InvalidCode),
            CodeCheck::Expired => return Err(AuthError::CodeExpired),
            CodeCheck::Ok => {}
        }
        if !(self.allow_email)(&flow.email) {
            return Err(AuthError::Forbidden("account is not allowed".into()));
        }
        let user = self.store.ensure_user(&flow.email, now).await?;
        self.start_session(&user, previous_session_token).await
    }

    /// Establish a fresh short-lived session for `user`, revoking any prior session
    /// and emitting a `Secure-Session-Registration` header value.
    pub async fn start_session(
        &self,
        user: &User,
        previous_session_token: Option<&str>,
    ) -> Result<StartedSession> {
        if user.disabled {
            return Err(AuthError::Forbidden("account is disabled".into()));
        }
        if !(self.allow_email)(&user.email) {
            return Err(AuthError::Forbidden("account is not allowed".into()));
        }
        let now = self.now_unix();
        if let Some(prev_tok) = previous_session_token
            && let Ok((prev_sess, _)) = self.store.session_by_token(prev_tok, now).await
        {
            self.revoke_session(&prev_sess).await?;
        }
        let (cookie_token, session) = self
            .store
            .create_session(
                user.id,
                now,
                self.cfg.session_cookie_ttl,
                self.cfg.session_idle_ttl,
                self.cfg.session_max_ttl,
            )
            .await?;
        let challenge = self.dbsc.issue("reg", &session.id, now);
        let reg_hdr = format_registration_header(&self.cfg.dbsc_register_path, &challenge);
        Ok(StartedSession {
            cookie_token,
            session,
            user: user.clone(),
            dbsc_registration_header: Some(reg_hdr),
        })
    }

    /// Authenticate a request by its short-lived session cookie token.
    ///
    /// - For active **non-DBSC** sessions with `< cookie_ttl/2` remaining, slides
    ///   `expires_at` and `idle_expires_at` (capped by `absolute_expires_at`) and
    ///   marks `session.cookie_extended = true` so the HTTP layer re-issues `Set-Cookie`.
    /// - For **DBSC-bound** sessions, only slides `idle_expires_at`; the short
    ///   cookie expiry is never extended without cryptographic proof at `/auth/dbsc/refresh`.
    pub async fn authenticate_cookie(&self, token: &str) -> Result<(Session, User)> {
        let now = self.now_unix();
        let (mut sess, user) =
            self.store
                .session_by_token(token, now)
                .await
                .map_err(|e| match e {
                    AuthError::NotFound => AuthError::Unauthenticated,
                    other => other,
                })?;
        if user.disabled || !(self.allow_email)(&user.email) {
            return Err(AuthError::Unauthenticated);
        }
        let idle_secs = self.cfg.session_idle_ttl.as_secs() as i64;
        let cookie_secs = self.cfg.session_cookie_ttl.as_secs() as i64;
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
                    self.cfg.session_cookie_ttl,
                    self.cfg.session_idle_ttl,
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
                .touch_session_idle(&sess.id, now, self.cfg.session_idle_ttl)
                .await;
        }
        Ok((sess, user))
    }

    /// Revoke a session, deleting its row and any bound DBSC public key as well as
    /// pending in-memory DBSC challenges and step-up grants.
    pub async fn revoke_session(&self, sess: &Session) -> Result<()> {
        self.store.delete_session(&sess.id).await?;
        self.dbsc.revoke("reg", &sess.id);
        if let Some(ref dbsc_id) = sess.dbsc_id {
            self.dbsc.revoke("ref", dbsc_id);
        }
        self.step_up.revoke_session(&sess.id);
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
        let verified = match verify_registration_proof(&self.dbsc, proof_header, &sess.id, now) {
            Ok(v) => v,
            Err(err) => {
                let _ = self.revoke_session(&sess).await;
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
                self.cfg.session_cookie_ttl,
                self.cfg.session_idle_ttl,
            )
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                let _ = self.revoke_session(&sess).await;
                return Err(err);
            }
        };
        let instructions = DbscInstructions::active(&self.cfg, &bound);
        Ok((new_token, bound, instructions))
    }

    /// Handle `POST /auth/dbsc/refresh`.
    /// - Missing `Secure-Session-Response` -> issues single-use challenge (`403` + `Secure-Session-Challenge`).
    /// - Valid signature with stale/expired cached challenge -> rejects without issuing a cookie
    ///   and issues a fresh `403` + `Secure-Session-Challenge` (revoking if repeated > 3 times).
    /// - Valid `Secure-Session-Response` -> rotates short-lived cookie and returns `200 OK` + instructions.
    /// - Invalid cryptographic proof -> immediately revokes session and deletes its public key (`401`).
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
        let (sess, user) = match self.store.session_by_dbsc_id(&dbsc_id, now).await {
            Ok(pair) => pair,
            Err(_) => {
                self.dbsc.revoke("ref", &dbsc_id);
                return Ok(DbscRefreshOutcome::Terminated {
                    instructions: DbscInstructions::terminate(),
                });
            }
        };
        if user.disabled || !(self.allow_email)(&user.email) {
            let _ = self.revoke_session(&sess).await;
            return Ok(DbscRefreshOutcome::Terminated {
                instructions: DbscInstructions::terminate(),
            });
        }

        let proof = proof_header.map(str::trim).filter(|s| !s.is_empty());
        let Some(proof) = proof else {
            let challenge = self.dbsc.issue("ref", &dbsc_id, now);
            return Ok(DbscRefreshOutcome::Challenge {
                header_value: format_challenge_header(&challenge, &dbsc_id),
            });
        };

        let stored_key = sess.dbsc_public_key.as_deref().unwrap_or_default();
        let stored_alg = sess.dbsc_alg.as_deref().unwrap_or_default();
        match verify_refresh_proof(&self.dbsc, proof, &dbsc_id, stored_alg, stored_key, now) {
            Ok(()) => {}
            Err(RefreshProofError::StaleChallenge) => {
                if self.dbsc.record_stale_challenge(&dbsc_id) > DBSC_MAX_CHALLENGE_RETRIES {
                    let _ = self.revoke_session(&sess).await;
                    return Ok(DbscRefreshOutcome::Terminated {
                        instructions: DbscInstructions::terminate(),
                    });
                }
                let challenge = self.dbsc.issue("ref", &dbsc_id, now);
                return Ok(DbscRefreshOutcome::Challenge {
                    header_value: format_challenge_header(&challenge, &dbsc_id),
                });
            }
            Err(RefreshProofError::Terminal(_)) => {
                let _ = self.revoke_session(&sess).await;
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
                self.cfg.session_cookie_ttl,
                self.cfg.session_idle_ttl,
            )
            .await
        {
            Ok((cookie_token, refreshed)) => {
                let instructions = DbscInstructions::active(&self.cfg, &refreshed);
                Ok(DbscRefreshOutcome::Refreshed {
                    cookie_token,
                    session: refreshed,
                    instructions,
                })
            }
            Err(_) => {
                let _ = self.revoke_session(&sess).await;
                Ok(DbscRefreshOutcome::Terminated {
                    instructions: DbscInstructions::terminate(),
                })
            }
        }
    }

    // --- Passkeys & Step-Up ---

    fn passkey_engine(&self) -> Result<&PasskeyEngine> {
        self.passkeys.as_ref().ok_or(AuthError::NotFound)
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
    pub fn begin_passkey_login(&self) -> Result<(RequestChallengeResponse, String)> {
        let engine = self.passkey_engine()?;
        let now = self.now_unix();
        let (rcr, cookie) = engine.begin_login(now)?;
        let signed = self
            .signer
            .sign("passkey-login", &cookie, now, self.cfg.passkey_ceremony_ttl);
        Ok((rcr, signed))
    }

    /// Finish discoverable passkey login, verifying UV and signature counter, and start a session.
    pub async fn finish_passkey_login(
        &self,
        ceremony_cookie: &str,
        credential: &PublicKeyCredential,
        previous_session_token: Option<&str>,
    ) -> Result<StartedSession> {
        let engine = self.passkey_engine()?;
        let now = self.now_unix();
        let cookie: CeremonyCookie = self
            .signer
            .verify("passkey-login", ceremony_cookie, now)
            .map_err(|_| AuthError::WebAuthn("passkey login ceremony expired".into()))?;
        let (user_handle, _) = engine.identify_login(credential)?;
        let user = self
            .store
            .user_by_webauthn_id(user_handle)
            .await
            .map_err(|_| AuthError::Unauthenticated)?;
        let mut passkeys = self.load_user_passkeys(user.id).await?;
        let (cred_id, updated_json) =
            engine.finish_login(&cookie, credential, &mut passkeys, now)?;
        self.store
            .update_passkey(&cred_id, &updated_json, now)
            .await?;
        self.start_session(&user, previous_session_token).await
    }

    /// Begin passkey registration for the signed-in user.
    pub async fn begin_passkey_register(
        &self,
        user: &User,
    ) -> Result<(CreationChallengeResponse, String)> {
        let engine = self.passkey_engine()?;
        let now = self.now_unix();
        let existing = self.load_user_passkeys(user.id).await?;
        let (ccr, cookie) =
            engine.begin_register(user.id, user.webauthn_id, &user.email, &existing, now)?;
        let signed = self.signer.sign(
            "passkey-register",
            &cookie,
            now,
            self.cfg.passkey_ceremony_ttl,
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
        let pk = engine.finish_register(&cookie, user.id, credential, now)?;
        let json = serde_json::to_string(&pk)
            .map_err(|e| AuthError::WebAuthn(format!("serialize passkey: {e}")))?;
        let label = sanitize_passkey_name(name);
        let rec = self
            .store
            .add_passkey(user.id, &label, pk.cred_id().as_ref(), &json, now)
            .await?;
        let (new_cookie, rotated) = self.rotate_session_inner(sess, now).await?;
        Ok((rec, new_cookie, rotated))
    }

    /// Begin a user-verified passkey step-up ceremony for the signed-in user.
    pub async fn begin_step_up(&self, user: &User) -> Result<(RequestChallengeResponse, String)> {
        let engine = self.passkey_engine()?;
        let now = self.now_unix();
        let passkeys = self.load_user_passkeys(user.id).await?;
        let (rcr, cookie) = engine.begin_step_up(user.id, &passkeys, now)?;
        let signed = self.signer.sign(
            "passkey-step-up",
            &cookie,
            now,
            self.cfg.passkey_ceremony_ttl,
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
        let engine = self.passkey_engine()?;
        let now = self.now_unix();
        let cookie: CeremonyCookie = self
            .signer
            .verify("passkey-step-up", ceremony_cookie, now)
            .map_err(|_| AuthError::WebAuthn("step-up ceremony expired".into()))?;
        let mut passkeys = self.load_user_passkeys(user.id).await?;
        let (cred_id, updated_json) =
            engine.finish_step_up(&cookie, user.id, credential, &mut passkeys, now)?;
        self.store
            .update_passkey(&cred_id, &updated_json, now)
            .await?;
        let (cookie_token, rotated) = self.rotate_session_inner(sess, now).await?;
        let step_up_token = self.step_up.issue(&rotated.id, user.id, now);
        Ok(StepUpResult {
            step_up_token,
            cookie_token,
            session: rotated,
        })
    }

    /// Verify and consume a single-use passkey step-up token when passkeys are enabled
    /// and the user has at least one passkey registered.
    pub async fn verify_step_up(
        &self,
        sess: &Session,
        user: &User,
        token: Option<&str>,
    ) -> Result<()> {
        if self.passkeys.is_none() {
            return Ok(());
        }
        let keys = self.store.passkeys_by_user(user.id).await?;
        if keys.is_empty() {
            return Ok(());
        }
        let now = self.now_unix();
        let ok = token.is_some_and(|t| self.step_up.consume(t, &sess.id, user.id, now));
        if !ok {
            return Err(AuthError::StepUpRequired);
        }
        Ok(())
    }

    /// Delete one of the signed-in user's passkeys.
    pub async fn delete_passkey(&self, user: &User, passkey_id: i64) -> Result<()> {
        self.store.delete_passkey(user.id, passkey_id).await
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
                self.cfg.session_cookie_ttl,
                self.cfg.session_idle_ttl,
            )
            .await?;
        self.step_up.revoke_session(&sess.id);
        self.dbsc.revoke("reg", &sess.id);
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
