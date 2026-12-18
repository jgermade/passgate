package authgate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Option customizes a Service created by New.
type Option func(*Service)

// WithClock overrides the clock used for expiry, challenges, and cookies (for tests).
func WithClock(now func() time.Time) Option {
	return func(s *Service) {
		if now != nil {
			s.now = now
		}
	}
}

// WithEmailPolicy restricts which normalized email addresses may sign in
// (anti-enumeration is preserved on email login start).
func WithEmailPolicy(allow func(email string) bool) Option {
	return func(s *Service) {
		if allow != nil {
			s.allowEmail = allow
		}
	}
}

// WithLogger sets the structured logger used by Service and its HTTP handlers.
func WithLogger(log *slog.Logger) Option {
	return func(s *Service) {
		if log != nil {
			s.log = log
		}
	}
}

// StartedSession is returned when a new browser session is created.
type StartedSession struct {
	CookieToken            string
	Session                *Session
	User                   *User
	DBSCRegistrationHeader string
}

// StepUpResult is returned when a user-verified passkey step-up succeeds.
type StepUpResult struct {
	StepUpToken string
	CookieToken string
	Session     *Session
}

// Service coordinates Email+OTP login, WebAuthn passkeys, DBSC device binding,
// short-lived sessions, session rotation, and single-use passkey step-up.
type Service struct {
	cfg        Config
	store      Store
	mailer     Mailer
	now        func() time.Time
	allowEmail func(string) bool
	log        *slog.Logger
	signer     signer
	nonces     *nonceSet
	codes      *codeStore
	dbsc       *dbscStore
	stepUp     *stepUpStore
	webauthn   *webauthn.WebAuthn
}

// New validates cfg and creates a ready-to-use Service.
func New(cfg Config, store Store, mailer Mailer, opts ...Option) (*Service, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: store is required", ErrInvalidConfig)
	}
	if mailer == nil {
		mailer = LogMailer{}
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	s := &Service{
		cfg:        cfg,
		store:      store,
		mailer:     mailer,
		now:        time.Now,
		allowEmail: func(string) bool { return true },
		log:        slog.Default(),
		signer:     signer{key: append([]byte(nil), cfg.Secret...)},
		nonces:     newNonceSet(),
		codes:      newCodeStore(),
		dbsc:       newDBSCStore(cfg.DBSCChallengeTTL),
		stepUp:     newStepUpStore(cfg.StepUpTTL),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if !cfg.DisablePasskeys {
		wa, err := webauthn.New(&webauthn.Config{
			RPID:          cfg.EffectiveRPID(),
			RPDisplayName: cfg.RPName,
			RPOrigins:     []string{cfg.Origin()},
		})
		if err != nil {
			return nil, fmt.Errorf("%w: webauthn: %v", ErrInvalidConfig, err)
		}
		s.webauthn = wa
	}
	return s, nil
}

// Config returns a copy of the service configuration.
func (s *Service) Config() Config { return s.cfg }

// Store returns the backing Store.
func (s *Service) Store() Store { return s.store }

// Now returns the current time from the service clock.
func (s *Service) Now() time.Time { return s.now() }

// PasskeysEnabled reports whether WebAuthn passkeys and step-up are enabled.
func (s *Service) PasskeysEnabled() bool { return s.webauthn != nil }

// StartEmailLogin initiates an Email+OTP sign-in flow and returns
// (normalizedEmail, signedFlowCookieValue). Disallowed or disabled accounts
// receive no email, but return the same response shape to prevent enumeration.
func (s *Service) StartEmailLogin(ctx context.Context, rawEmail, clientIP string) (string, string, error) {
	email, ok := ValidateEmail(rawEmail)
	if !ok {
		return "", "", fmt.Errorf("%w: enter a valid email address", ErrInvalidInput)
	}
	now := s.now()
	if !s.codes.allowRequest(email, clientIP, now) {
		return "", "", ErrRateLimited
	}
	flow := emailFlow{ID: RandomToken(16), Email: email}
	maySignIn := s.allowEmail(email)
	if maySignIn {
		u, err := s.store.UserByEmail(ctx, email)
		switch {
		case err == nil:
			maySignIn = !u.Disabled
		case errors.Is(err, ErrNotFound):
			maySignIn = true
		default:
			return "", "", err
		}
	}
	if maySignIn {
		code := sixDigits()
		s.codes.add(flow.ID, code, now, s.cfg.EmailCodeTTL)
		if err := s.mailer.SendCode(ctx, EmailCode{To: email, Code: code, TTL: s.cfg.EmailCodeTTL}); err != nil {
			return "", "", err
		}
	}
	signed := s.signer.sign("email-login", flow, now, s.cfg.EmailCodeTTL)
	return email, signed, nil
}

// FinishEmailLogin validates the OTP code and flow cookie and starts a fresh session.
// If prevSessionToken is non-empty and valid, the prior session is revoked.
func (s *Service) FinishEmailLogin(ctx context.Context, flowCookie, rawCode, prevSessionToken string) (*StartedSession, error) {
	now := s.now()
	var flow emailFlow
	if err := s.signer.verify("email-login", flowCookie, now, &flow); err != nil {
		return nil, ErrCodeExpired
	}
	code := strings.Join(strings.Fields(rawCode), "")
	switch s.codes.check(flow.ID, code, now) {
	case codeWrong:
		return nil, ErrInvalidCode
	case codeExpired:
		return nil, ErrCodeExpired
	}
	if !s.allowEmail(flow.Email) {
		return nil, ErrForbidden
	}
	u, err := s.store.EnsureUser(ctx, flow.Email, now)
	if err != nil {
		return nil, err
	}
	return s.StartSession(ctx, u, prevSessionToken)
}

// StartSession creates a short-lived session for user, revoking any previous
// session identified by prevSessionToken, and prepares a DBSC registration header.
func (s *Service) StartSession(ctx context.Context, user *User, prevSessionToken string) (*StartedSession, error) {
	if user.Disabled || !s.allowEmail(user.Email) {
		return nil, ErrForbidden
	}
	now := s.now()
	if prevSessionToken != "" {
		if prevSess, _, err := s.store.SessionByToken(ctx, prevSessionToken, now); err == nil {
			_ = s.RevokeSession(ctx, prevSess)
		}
	}
	token, sess, err := s.store.CreateSession(
		ctx,
		user.ID,
		now,
		s.cfg.SessionCookieTTL,
		s.cfg.SessionIdleTTL,
		s.cfg.SessionMaxTTL,
	)
	if err != nil {
		return nil, err
	}
	ch := s.dbsc.issue("reg", sess.ID, now)
	return &StartedSession{
		CookieToken:            token,
		Session:                sess,
		User:                   user,
		DBSCRegistrationHeader: FormatDBSCRegistrationHeader(s.cfg.DBSCRegisterPath, ch),
	}, nil
}

// AuthenticateCookie validates a session cookie token.
//
//   - For active non-DBSC sessions with < SessionCookieTTL/2 remaining, slides
//     ExpiresAt and IdleExpiresAt (capped by AbsoluteExpiresAt) and sets
//     sess.CookieExtended = true so the HTTP layer re-emits Set-Cookie.
//   - For DBSC-bound sessions, only slides IdleExpiresAt; the short cookie
//     never extends without cryptographic proof at /auth/dbsc/refresh.
func (s *Service) AuthenticateCookie(ctx context.Context, token string) (*Session, *User, error) {
	now := s.now()
	sess, user, err := s.store.SessionByToken(ctx, token, now)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil, ErrUnauthenticated
		}
		return nil, nil, err
	}
	if user.Disabled || !s.allowEmail(user.Email) {
		return nil, nil, ErrUnauthenticated
	}
	if !sess.DeviceBound() && !sess.PrevTokenUsed && sess.ExpiresAt.Before(sess.AbsoluteExpiresAt) && sess.ExpiresAt.Sub(now) < s.cfg.SessionCookieTTL/2 {
		if newExp, updated, err := s.store.ExtendUnboundSession(ctx, sess.ID, now, s.cfg.SessionCookieTTL, s.cfg.SessionIdleTTL); err != nil {
			s.log.Warn("authgate: extend unbound session", "err", err)
		} else if updated {
			sess.ExpiresAt = newExp
			sess.CookieExtended = true
		}
	} else if sess.IdleExpiresAt.Before(sess.AbsoluteExpiresAt) && sess.IdleExpiresAt.Sub(now) < s.cfg.SessionIdleTTL-time.Minute {
		if err := s.store.TouchSessionIdle(ctx, sess.ID, now, s.cfg.SessionIdleTTL); err != nil {
			s.log.Warn("authgate: touch session idle", "err", err)
		}
	}
	return sess, user, nil
}

// RevokeSession deletes the session row (including any bound DBSC public key)
// and forgets in-memory challenges and step-up grants tied to it.
func (s *Service) RevokeSession(ctx context.Context, sess *Session) error {
	if sess == nil {
		return nil
	}
	err := s.store.DeleteSession(ctx, sess.ID)
	s.dbsc.revoke("reg", sess.ID)
	if sess.DBSCID != "" {
		s.dbsc.revoke("ref", sess.DBSCID)
	}
	s.stepUp.revokeSession(sess.ID)
	return err
}

// DBSCRegister handles POST /auth/dbsc/register. On any verification failure
// the session and its bound key are revoked immediately.
func (s *Service) DBSCRegister(ctx context.Context, sessionCookie, proofHeader string) (string, *Session, DBSCInstructions, error) {
	sess, _, err := s.AuthenticateCookie(ctx, sessionCookie)
	if err != nil {
		return "", nil, TerminateDBSCInstructions(), err
	}
	now := s.now()
	alg, pubJWK, err := s.verifyDBSCProof(proofHeader, "reg", sess.ID, nil, "", now)
	if err != nil {
		_ = s.RevokeSession(ctx, sess)
		return "", nil, TerminateDBSCInstructions(), fmt.Errorf("%w: %v", ErrDBSCFailed, err)
	}
	newToken, bound, err := s.store.BindSessionDBSC(ctx, sess.ID, alg, pubJWK, now, s.cfg.SessionCookieTTL, s.cfg.SessionIdleTTL)
	if err != nil {
		_ = s.RevokeSession(ctx, sess)
		return "", nil, TerminateDBSCInstructions(), fmt.Errorf("%w: %v", ErrDBSCFailed, err)
	}
	return newToken, bound, ActiveDBSCInstructions(s.cfg, bound), nil
}

// DBSCRefresh handles POST /auth/dbsc/refresh.
//
//   - Empty proofHeader -> DBSCRefreshChallenge (403 + Secure-Session-Challenge).
//   - Valid device signature with stale/expired cached challenge -> rejects without
//     issuing a cookie and returns DBSCRefreshChallenge with a fresh nonce
//     (revoking if consecutive stale retries exceed DBSCMaxChallengeRetries).
//   - Valid proof -> rotates short cookie and returns DBSCRefreshRefreshed (200).
//   - Cryptographic verification failure -> revokes session & key (401 + {"continue":false}).
func (s *Service) DBSCRefresh(ctx context.Context, rawDBSCID, proofHeader string) DBSCRefreshOutcome {
	dbscID := UnquoteSFString(rawDBSCID)
	if dbscID == "" {
		return DBSCRefreshOutcome{Kind: DBSCRefreshTerminated, Instructions: TerminateDBSCInstructions()}
	}
	now := s.now()
	sess, user, err := s.store.SessionByDBSCID(ctx, dbscID, now)
	if err != nil || user.Disabled || !s.allowEmail(user.Email) {
		if sess != nil {
			_ = s.RevokeSession(ctx, sess)
		} else {
			s.dbsc.revoke("ref", dbscID)
		}
		return DBSCRefreshOutcome{Kind: DBSCRefreshTerminated, Instructions: TerminateDBSCInstructions()}
	}

	if strings.TrimSpace(proofHeader) == "" {
		ch := s.dbsc.issue("ref", sess.DBSCID, now)
		return DBSCRefreshOutcome{
			Kind:            DBSCRefreshChallenge,
			ChallengeHeader: FormatDBSCChallengeHeader(ch, sess.DBSCID),
		}
	}

	if _, _, err := s.verifyDBSCProof(proofHeader, "ref", sess.DBSCID, sess.DBSCPublicKey, sess.DBSCAlg, now); err != nil {
		if errors.Is(err, errDBSCChallenge) {
			if s.dbsc.recordStaleChallenge(sess.DBSCID) > DBSCMaxChallengeRetries {
				_ = s.RevokeSession(ctx, sess)
				return DBSCRefreshOutcome{Kind: DBSCRefreshTerminated, Instructions: TerminateDBSCInstructions()}
			}
			ch := s.dbsc.issue("ref", sess.DBSCID, now)
			return DBSCRefreshOutcome{
				Kind:            DBSCRefreshChallenge,
				ChallengeHeader: FormatDBSCChallengeHeader(ch, sess.DBSCID),
			}
		}
		_ = s.RevokeSession(ctx, sess)
		return DBSCRefreshOutcome{Kind: DBSCRefreshTerminated, Instructions: TerminateDBSCInstructions()}
	}

	token, refreshed, err := s.store.RefreshSessionDBSC(ctx, sess.ID, now, s.cfg.SessionCookieTTL, s.cfg.SessionIdleTTL)
	if err != nil {
		_ = s.RevokeSession(ctx, sess)
		return DBSCRefreshOutcome{Kind: DBSCRefreshTerminated, Instructions: TerminateDBSCInstructions()}
	}
	return DBSCRefreshOutcome{
		Kind:         DBSCRefreshRefreshed,
		CookieToken:  token,
		Session:      refreshed,
		Instructions: ActiveDBSCInstructions(s.cfg, refreshed),
	}
}

// BeginPasskeyLogin starts a discoverable WebAuthn login ceremony.
func (s *Service) BeginPasskeyLogin() (*protocol.CredentialAssertion, string, error) {
	if s.webauthn == nil {
		return nil, "", ErrNotFound
	}
	assertion, sessData, err := s.webauthn.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrWebAuthn, err)
	}
	cookie := s.signer.sign("passkey-login", passkeyCeremony{Session: *sessData}, s.now(), s.cfg.PasskeyCeremonyTTL)
	return assertion, cookie, nil
}

// FinishPasskeyLogin completes discoverable passkey login from raw JSON body
// and starts a fresh session.
func (s *Service) FinishPasskeyLogin(ctx context.Context, ceremonyCookie string, assertionJSON []byte, prevSessionToken string) (*StartedSession, error) {
	if s.webauthn == nil {
		return nil, ErrNotFound
	}
	now := s.now()
	var pc passkeyCeremony
	if err := s.signer.verify("passkey-login", ceremonyCookie, now, &pc); err != nil ||
		!s.nonces.use("passkey-login:"+pc.Session.Challenge, now, now.Add(s.cfg.PasskeyCeremonyTTL)) {
		return nil, fmt.Errorf("%w: passkey login ceremony expired", ErrWebAuthn)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.Origin(), bytes.NewReader(assertionJSON))
	if err != nil {
		return nil, err
	}
	findUser := func(_, userHandle []byte) (webauthn.User, error) {
		u, err := s.store.UserByWebAuthnID(ctx, userHandle)
		if err != nil {
			return nil, err
		}
		return s.loadPasskeyUser(ctx, u)
	}
	wu, cred, err := s.webauthn.FinishPasskeyLogin(findUser, pc.Session, req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWebAuthn, err)
	}
	if cred.Authenticator.CloneWarning {
		return nil, fmt.Errorf("%w: cloned authenticator detected", ErrWebAuthn)
	}
	if !cred.Flags.UserVerified {
		return nil, fmt.Errorf("%w: user verification required", ErrWebAuthn)
	}
	if data, err := json.Marshal(cred); err == nil {
		_ = s.store.UpdatePasskey(ctx, cred.ID, data, now)
	}
	return s.StartSession(ctx, wu.(*passkeyUser).user, prevSessionToken)
}

// BeginPasskeyRegister starts a passkey registration ceremony for user.
func (s *Service) BeginPasskeyRegister(ctx context.Context, user *User) (*protocol.CredentialCreation, string, error) {
	if s.webauthn == nil {
		return nil, "", ErrNotFound
	}
	pu, err := s.loadPasskeyUser(ctx, user)
	if err != nil {
		return nil, "", err
	}
	exclude := make([]protocol.CredentialDescriptor, len(pu.creds))
	for i, c := range pu.creds {
		exclude[i] = c.Descriptor()
	}
	creation, sessData, err := s.webauthn.BeginRegistration(pu,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		}),
		webauthn.WithExclusions(exclude),
	)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrWebAuthn, err)
	}
	cookie := s.signer.sign("passkey-register", passkeyCeremony{Session: *sessData, UserID: user.ID}, s.now(), s.cfg.PasskeyCeremonyTTL)
	return creation, cookie, nil
}

// FinishPasskeyRegister completes passkey registration, persists the credential,
// and rotates the session ID, cookie token, and CSRF token.
func (s *Service) FinishPasskeyRegister(ctx context.Context, sess *Session, user *User, ceremonyCookie, name string, attestationJSON []byte) (*PasskeyRecord, string, *Session, error) {
	if s.webauthn == nil {
		return nil, "", nil, ErrNotFound
	}
	now := s.now()
	var pc passkeyCeremony
	if err := s.signer.verify("passkey-register", ceremonyCookie, now, &pc); err != nil ||
		pc.UserID != user.ID ||
		!s.nonces.use("passkey-register:"+pc.Session.Challenge, now, now.Add(s.cfg.PasskeyCeremonyTTL)) {
		return nil, "", nil, fmt.Errorf("%w: passkey registration ceremony expired", ErrWebAuthn)
	}
	pu, err := s.loadPasskeyUser(ctx, user)
	if err != nil {
		return nil, "", nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.Origin(), bytes.NewReader(attestationJSON))
	if err != nil {
		return nil, "", nil, err
	}
	cred, err := s.webauthn.FinishRegistration(pu, pc.Session, req)
	if err != nil {
		return nil, "", nil, fmt.Errorf("%w: %v", ErrWebAuthn, err)
	}
	data, err := json.Marshal(cred)
	if err != nil {
		return nil, "", nil, err
	}
	rec, err := s.store.AddPasskey(ctx, user.ID, sanitizePasskeyName(name), cred.ID, data, now)
	if err != nil {
		return nil, "", nil, err
	}
	newToken, rotated, err := s.rotateSession(ctx, sess, now)
	if err != nil {
		return nil, "", nil, err
	}
	return rec, newToken, rotated, nil
}

// BeginStepUp starts a user-verified passkey step-up ceremony for user.
func (s *Service) BeginStepUp(ctx context.Context, user *User) (*protocol.CredentialAssertion, string, error) {
	if s.webauthn == nil {
		return nil, "", ErrNotFound
	}
	pu, err := s.loadPasskeyUser(ctx, user)
	if err != nil {
		return nil, "", err
	}
	if len(pu.creds) == 0 {
		return nil, "", fmt.Errorf("%w: no passkeys registered", ErrInvalidInput)
	}
	assertion, sessData, err := s.webauthn.BeginLogin(pu, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrWebAuthn, err)
	}
	cookie := s.signer.sign("passkey-step-up", passkeyCeremony{Session: *sessData, UserID: user.ID}, s.now(), s.cfg.PasskeyCeremonyTTL)
	return assertion, cookie, nil
}

// FinishStepUp verifies a user-verified passkey assertion, rotates the session
// ID/cookie/CSRF, and issues a single-use short-lived X-Step-Up-Token.
func (s *Service) FinishStepUp(ctx context.Context, sess *Session, user *User, ceremonyCookie string, assertionJSON []byte) (*StepUpResult, error) {
	if s.webauthn == nil {
		return nil, ErrNotFound
	}
	now := s.now()
	var pc passkeyCeremony
	if err := s.signer.verify("passkey-step-up", ceremonyCookie, now, &pc); err != nil ||
		pc.UserID != user.ID ||
		!s.nonces.use("passkey-step-up:"+pc.Session.Challenge, now, now.Add(s.cfg.PasskeyCeremonyTTL)) {
		return nil, fmt.Errorf("%w: step-up ceremony expired", ErrWebAuthn)
	}
	pu, err := s.loadPasskeyUser(ctx, user)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.Origin(), bytes.NewReader(assertionJSON))
	if err != nil {
		return nil, err
	}
	cred, err := s.webauthn.FinishLogin(pu, pc.Session, req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWebAuthn, err)
	}
	if cred.Authenticator.CloneWarning {
		return nil, fmt.Errorf("%w: cloned authenticator detected", ErrWebAuthn)
	}
	if !cred.Flags.UserVerified {
		return nil, fmt.Errorf("%w: user verification required", ErrWebAuthn)
	}
	if data, err := json.Marshal(cred); err == nil {
		_ = s.store.UpdatePasskey(ctx, cred.ID, data, now)
	}
	newToken, rotated, err := s.rotateSession(ctx, sess, now)
	if err != nil {
		return nil, err
	}
	grant := s.stepUp.issue(rotated.ID, user.ID, now)
	return &StepUpResult{
		StepUpToken: grant,
		CookieToken: newToken,
		Session:     rotated,
	}, nil
}

// VerifyStepUp consumes a single-use step-up token when passkeys are enabled
// and the user has at least one passkey registered.
func (s *Service) VerifyStepUp(ctx context.Context, sess *Session, user *User, token string) error {
	if s.webauthn == nil {
		return nil
	}
	keys, err := s.store.PasskeysByUser(ctx, user.ID)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return nil
	}
	if !s.stepUp.consume(strings.TrimSpace(token), sess.ID, user.ID, s.now()) {
		return ErrStepUpRequired
	}
	return nil
}

// ListPasskeys returns all passkeys owned by user.
func (s *Service) ListPasskeys(ctx context.Context, user *User) ([]*PasskeyRecord, error) {
	return s.store.PasskeysByUser(ctx, user.ID)
}

// DeletePasskey removes one passkey owned by user.
func (s *Service) DeletePasskey(ctx context.Context, user *User, passkeyID int64) error {
	return s.store.DeletePasskey(ctx, user.ID, passkeyID)
}

func (s *Service) rotateSession(ctx context.Context, sess *Session, now time.Time) (string, *Session, error) {
	newToken, rotated, err := s.store.RotateSession(ctx, sess.ID, now, s.cfg.SessionCookieTTL, s.cfg.SessionIdleTTL)
	if err != nil {
		return "", nil, err
	}
	s.stepUp.revokeSession(sess.ID)
	s.dbsc.revoke("reg", sess.ID)
	return newToken, rotated, nil
}
