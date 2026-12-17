use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use webauthn_rs::prelude::{
    CreationChallengeResponse, DiscoverableAuthentication, Passkey, PasskeyAuthentication,
    PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse, Webauthn, WebauthnBuilder,
};

use crate::config::AuthConfig;
use crate::crypto::random_token;
use crate::error::{AuthError, Result};

/// Signed cookie binding a WebAuthn ceremony to the browser that started it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CeremonyCookie {
    #[serde(rename = "i")]
    pub id: String,
    #[serde(rename = "u", skip_serializing_if = "Option::is_none")]
    pub user_id: Option<i64>,
}

enum CeremonyState {
    Register {
        user_id: i64,
        state: PasskeyRegistration,
        expires_unix: i64,
    },
    DiscoverableLogin {
        state: DiscoverableAuthentication,
        expires_unix: i64,
    },
    StepUp {
        user_id: i64,
        state: PasskeyAuthentication,
        expires_unix: i64,
    },
}

/// WebAuthn engine handling resident passkey registration, discoverable login,
/// and user-verified passkey step-up with single-use ceremonies.
pub struct PasskeyEngine {
    webauthn: Webauthn,
    ceremonies: Mutex<HashMap<String, CeremonyState>>,
    ttl: Duration,
}

impl PasskeyEngine {
    pub fn new(cfg: &AuthConfig) -> Result<Self> {
        let rp_id = cfg.rp_id();
        let builder = WebauthnBuilder::new(&rp_id, &cfg.public_url)
            .map_err(|e| AuthError::InvalidConfig(format!("webauthn: {e}")))?
            .rp_name(&cfg.rp_name);
        let webauthn = builder
            .build()
            .map_err(|e| AuthError::InvalidConfig(format!("webauthn: {e}")))?;
        Ok(Self {
            webauthn,
            ceremonies: Mutex::new(HashMap::new()),
            ttl: cfg.passkey_ceremony_ttl,
        })
    }

    fn insert(&self, state: CeremonyState, now_unix: i64) -> String {
        let mut map = self.ceremonies.lock().expect("ceremony lock poisoned");
        if map.len() > 1024 {
            map.retain(|_, s| match s {
                CeremonyState::Register { expires_unix, .. }
                | CeremonyState::DiscoverableLogin { expires_unix, .. }
                | CeremonyState::StepUp { expires_unix, .. } => now_unix < *expires_unix,
            });
        }
        let id = random_token(24);
        map.insert(id.clone(), state);
        id
    }

    /// Start a resident-key, user-verified passkey registration ceremony.
    pub fn begin_register(
        &self,
        user_id: i64,
        webauthn_id: Uuid,
        email: &str,
        existing: &[Passkey],
        now_unix: i64,
    ) -> Result<(CreationChallengeResponse, CeremonyCookie)> {
        let exclude = if existing.is_empty() {
            None
        } else {
            Some(existing.iter().map(|p| p.cred_id().clone()).collect())
        };
        let (ccr, reg_state) = self
            .webauthn
            .start_passkey_registration(webauthn_id, email, email, exclude)
            .map_err(|e| AuthError::WebAuthn(e.to_string()))?;
        let id = self.insert(
            CeremonyState::Register {
                user_id,
                state: reg_state,
                expires_unix: now_unix + self.ttl.as_secs() as i64,
            },
            now_unix,
        );
        Ok((
            ccr,
            CeremonyCookie {
                id,
                user_id: Some(user_id),
            },
        ))
    }

    /// Finish registration and return the verified [`Passkey`] (single-use ceremony).
    pub fn finish_register(
        &self,
        cookie: &CeremonyCookie,
        user_id: i64,
        reg: &RegisterPublicKeyCredential,
        now_unix: i64,
    ) -> Result<Passkey> {
        let entry = self
            .ceremonies
            .lock()
            .expect("ceremony lock poisoned")
            .remove(&cookie.id);
        let Some(CeremonyState::Register {
            user_id: expected_uid,
            state,
            expires_unix,
        }) = entry
        else {
            return Err(AuthError::WebAuthn("ceremony expired or unknown".into()));
        };
        if expected_uid != user_id || cookie.user_id != Some(user_id) || now_unix >= expires_unix {
            return Err(AuthError::WebAuthn("ceremony expired or mismatched".into()));
        }
        self.webauthn
            .finish_passkey_registration(reg, &state)
            .map_err(|e| AuthError::WebAuthn(e.to_string()))
    }

    /// Start a discoverable (usernameless) passkey login ceremony with `UserVerificationPolicy::Required`.
    pub fn begin_login(&self, now_unix: i64) -> Result<(RequestChallengeResponse, CeremonyCookie)> {
        let (rcr, auth_state) = self
            .webauthn
            .start_discoverable_authentication()
            .map_err(|e| AuthError::WebAuthn(e.to_string()))?;
        let id = self.insert(
            CeremonyState::DiscoverableLogin {
                state: auth_state,
                expires_unix: now_unix + self.ttl.as_secs() as i64,
            },
            now_unix,
        );
        Ok((rcr, CeremonyCookie { id, user_id: None }))
    }

    /// Identify the user handle & credential ID from a discoverable login assertion.
    pub fn identify_login(&self, auth: &PublicKeyCredential) -> Result<(Uuid, Vec<u8>)> {
        let (user_handle, cred_id) = self
            .webauthn
            .identify_discoverable_authentication(auth)
            .map_err(|e| AuthError::WebAuthn(e.to_string()))?;
        Ok((user_handle, cred_id.to_vec()))
    }

    /// Finish discoverable login against the user's passkeys (enforcing UV & clone counter checks).
    pub fn finish_login(
        &self,
        cookie: &CeremonyCookie,
        auth: &PublicKeyCredential,
        user_passkeys: &mut [Passkey],
        now_unix: i64,
    ) -> Result<(Vec<u8>, String)> {
        let entry = self
            .ceremonies
            .lock()
            .expect("ceremony lock poisoned")
            .remove(&cookie.id);
        let Some(CeremonyState::DiscoverableLogin {
            state,
            expires_unix,
        }) = entry
        else {
            return Err(AuthError::WebAuthn("ceremony expired or unknown".into()));
        };
        if now_unix >= expires_unix {
            return Err(AuthError::WebAuthn("ceremony expired".into()));
        }
        let (_, cred_id) = self.identify_login(auth)?;
        let matched = user_passkeys
            .iter()
            .find(|pk| pk.cred_id().as_slice() == cred_id.as_slice())
            .ok_or_else(|| AuthError::WebAuthn("unknown passkey credential".into()))?;
        let result = self
            .webauthn
            .finish_discoverable_authentication_v2(auth, state, matched)
            .map_err(|e| AuthError::WebAuthn(e.to_string()))?;
        if !result.user_verified() {
            return Err(AuthError::WebAuthn("user verification required".into()));
        }
        update_matched_passkey(user_passkeys, &result)
    }

    /// Start a passkey step-up ceremony scoped to the signed-in user's credentials with UV required.
    pub fn begin_step_up(
        &self,
        user_id: i64,
        user_passkeys: &[Passkey],
        now_unix: i64,
    ) -> Result<(RequestChallengeResponse, CeremonyCookie)> {
        if user_passkeys.is_empty() {
            return Err(AuthError::InvalidInput(
                "no passkeys registered for this account".into(),
            ));
        }
        let (rcr, auth_state) = self
            .webauthn
            .start_passkey_authentication(user_passkeys)
            .map_err(|e| AuthError::WebAuthn(e.to_string()))?;
        let id = self.insert(
            CeremonyState::StepUp {
                user_id,
                state: auth_state,
                expires_unix: now_unix + self.ttl.as_secs() as i64,
            },
            now_unix,
        );
        Ok((
            rcr,
            CeremonyCookie {
                id,
                user_id: Some(user_id),
            },
        ))
    }

    /// Finish a step-up assertion, strictly enforcing user verification and clone counter checks.
    pub fn finish_step_up(
        &self,
        cookie: &CeremonyCookie,
        user_id: i64,
        auth: &PublicKeyCredential,
        user_passkeys: &mut [Passkey],
        now_unix: i64,
    ) -> Result<(Vec<u8>, String)> {
        let entry = self
            .ceremonies
            .lock()
            .expect("ceremony lock poisoned")
            .remove(&cookie.id);
        let Some(CeremonyState::StepUp {
            user_id: expected_uid,
            state,
            expires_unix,
        }) = entry
        else {
            return Err(AuthError::WebAuthn(
                "step-up ceremony expired or unknown".into(),
            ));
        };
        if expected_uid != user_id || cookie.user_id != Some(user_id) || now_unix >= expires_unix {
            return Err(AuthError::WebAuthn(
                "step-up ceremony expired or mismatched".into(),
            ));
        }
        let result = self
            .webauthn
            .finish_passkey_authentication(auth, &state)
            .map_err(|e| AuthError::WebAuthn(e.to_string()))?;
        if !result.user_verified() {
            return Err(AuthError::WebAuthn("user verification required".into()));
        }
        update_matched_passkey(user_passkeys, &result)
    }
}

fn update_matched_passkey(
    user_passkeys: &mut [Passkey],
    result: &webauthn_rs::prelude::AuthenticationResult,
) -> Result<(Vec<u8>, String)> {
    for pk in user_passkeys.iter_mut() {
        if pk.cred_id() == result.cred_id() {
            if pk.update_credential(result).is_none() {
                return Err(AuthError::WebAuthn(
                    "passkey signature counter check failed (possible cloned authenticator)".into(),
                ));
            }
            let json = serde_json::to_string(pk)
                .map_err(|e| AuthError::WebAuthn(format!("serialize passkey: {e}")))?;
            return Ok((pk.cred_id().to_vec(), json));
        }
    }
    Err(AuthError::WebAuthn("unknown passkey credential".into()))
}
