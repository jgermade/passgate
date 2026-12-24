package passgate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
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
	// CookieToken is the secret session token: the session cookie's value, or a bearer
	// session's token (Session.Bearer).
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
	live            atomic.Pointer[liveConfig]
	store           Store
	mailer          Mailer
	now             func() time.Time
	allowEmail      func(string) bool
	hook            func(context.Context, Event)
	log             *slog.Logger
	signer          signer
	eph             EphemeralStore
	nonces          *nonceSet
	codes           *codeStore
	dbsc            *dbscStore
	stepUp          *stepUpStore
	passwordLimiter *attemptLimiter
	totpLimiter     *attemptLimiter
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
		store:           store,
		mailer:          mailer,
		now:             time.Now,
		allowEmail:      func(string) bool { return true },
		log:             slog.Default(),
		signer:          signer{key: append([]byte(nil), cfg.Secret...)},
		eph:             NewMemoryEphemeral(),
		nonces:          newNonceSet(),
		codes:           newCodeStore(cfg.RateLimits),
		dbsc:            newDBSCStore(cfg.DBSCChallengeTTL),
		stepUp:          newStepUpStore(cfg.StepUpTTL),
		passwordLimiter: newAttemptLimiter("fail:pw:", cfg.RateLimits.PasswordFailures.Max, int64(cfg.RateLimits.PasswordFailures.Window/time.Second)),
		totpLimiter:     newAttemptLimiter("fail:totp:", cfg.RateLimits.TOTPFailures.Max, int64(cfg.RateLimits.TOTPFailures.Window/time.Second)),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	for _, use := range []*ephemeralUse{
		&s.nonces.ephemeralUse, &s.codes.ephemeralUse, &s.dbsc.ephemeralUse,
		&s.stepUp.ephemeralUse, &s.passwordLimiter.ephemeralUse, &s.totpLimiter.ephemeralUse,
	} {
		use.store, use.log = s.eph, s.log
	}
	wa, err := newWebAuthn(&cfg)
	if err != nil {
		return nil, err
	}
	s.live.Store(&liveConfig{cfg: cfg, webauthn: wa})
	return s, nil
}

// liveConfig is the configuration in force and what is built from it; Reconfigure
// swaps it whole.
type liveConfig struct {
	cfg      Config
	webauthn *webauthn.WebAuthn
}

func newWebAuthn(cfg *Config) (*webauthn.WebAuthn, error) {
	if cfg.DisablePasskeys {
		return nil, nil
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          cfg.EffectiveRPID(),
		RPDisplayName: cfg.RPName,
		RPOrigins:     []string{cfg.Origin()},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: webauthn: %v", ErrInvalidConfig, err)
	}
	return wa, nil
}

// conf is the configuration in force (shared: never modify it).
func (s *Service) conf() *Config { return &s.live.Load().cfg }

// wa is the WebAuthn relying party in force, nil with passkeys off.
func (s *Service) wa() *webauthn.WebAuthn { return s.live.Load().webauthn }

// Config returns a copy of the configuration in force.
func (s *Service) Config() Config { return *s.conf() }

// Reconfigure applies a new configuration without restarting: factors,
// identifiers, sign-up, session lifetimes, rate limits, cookie names, the passkey
// relying party and the rest take effect for the next request. Requests already
// running finish under the configuration they started with; limits keep what
// they have counted. The Secret cannot change here (it encrypts stored TOTP
// secrets and signs every flow): that needs a restart and a migration. Changing
// the relying party (RPID or PublicURL) leaves passkeys registered for the old
// one unusable, and changing CookieBaseName signs every browser out.
func (s *Service) Reconfigure(cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	current := s.live.Load()
	if !bytes.Equal(cfg.Secret, current.cfg.Secret) {
		return fmt.Errorf("%w: the secret cannot change while running", ErrInvalidConfig)
	}
	wa := current.webauthn
	if cfg.DisablePasskeys != current.cfg.DisablePasskeys ||
		cfg.EffectiveRPID() != current.cfg.EffectiveRPID() ||
		cfg.Origin() != current.cfg.Origin() ||
		cfg.RPName != current.cfg.RPName {
		var err error
		if wa, err = newWebAuthn(&cfg); err != nil {
			return err
		}
	}
	s.codes.setLimits(cfg.RateLimits)
	s.passwordLimiter.setLimit(cfg.RateLimits.PasswordFailures.Max, int64(cfg.RateLimits.PasswordFailures.Window/time.Second))
	s.totpLimiter.setLimit(cfg.RateLimits.TOTPFailures.Max, int64(cfg.RateLimits.TOTPFailures.Window/time.Second))
	s.dbsc.setTTL(cfg.DBSCChallengeTTL)
	s.stepUp.setTTL(cfg.StepUpTTL)
	s.live.Store(&liveConfig{cfg: cfg, webauthn: wa})
	return nil
}

// Store returns the backing Store.
func (s *Service) Store() Store { return s.store }

// Now returns the current time from the service clock.
func (s *Service) Now() time.Time { return s.now() }

// PasskeysEnabled reports whether WebAuthn passkeys and step-up are enabled.
func (s *Service) PasskeysEnabled() bool { return s.wa() != nil }

// StartEmailLogin initiates an Email+OTP sign-in flow and returns
// (normalizedEmail, signedFlowCookieValue). Accepts an email address (or a
// username when AllowUsernameIdentifier is enabled, resolving its email).
// Disallowed or disabled accounts receive no email, but return the same
// response shape to prevent enumeration.
func (s *Service) StartEmailLogin(ctx context.Context, rawIdentifier, clientIP, locale string) (string, string, error) {
	if !s.conf().AllowsPrimary(FactorEmailOTP) {
		return "", "", ErrNotFound
	}
	now := s.now()
	var targetEmail string
	var existingUser *User

	if email, ok := ValidateEmail(rawIdentifier); ok {
		if !s.conf().AllowEmailIdentifier {
			return "", "", fmt.Errorf("%w: enter a valid username", ErrInvalidInput)
		}
		targetEmail = email
		u, err := s.store.UserByEmail(ctx, email)
		switch {
		case err == nil:
			existingUser = u
		case errors.Is(err, ErrNotFound):
		default:
			return "", "", err
		}
	} else if s.conf().AllowUsernameIdentifier {
		uname, ok := ValidateUsername(rawIdentifier)
		if !ok {
			return "", "", fmt.Errorf("%w: enter a valid email address or username", ErrInvalidInput)
		}
		u, err := s.store.UserByUsername(ctx, uname)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				if !s.codes.allowRequest(ctx, uname, clientIP, now) {
					return "", "", ErrRateLimited
				}
				flow := emailFlow{ID: RandomToken(16), Email: ""}
				return uname, s.signer.sign("email-login", flow, now, s.conf().EmailCodeTTL), nil
			}
			return "", "", err
		}
		if u.Email == "" {
			if !s.codes.allowRequest(ctx, uname, clientIP, now) {
				return "", "", ErrRateLimited
			}
			flow := emailFlow{ID: RandomToken(16), Email: ""}
			return uname, s.signer.sign("email-login", flow, now, s.conf().EmailCodeTTL), nil
		}
		targetEmail = u.Email
		existingUser = u
	} else {
		return "", "", fmt.Errorf("%w: enter a valid email address", ErrInvalidInput)
	}

	if !s.codes.allowRequest(ctx, targetEmail, clientIP, now) {
		return "", "", ErrRateLimited
	}
	flow := emailFlow{ID: RandomToken(16), Email: targetEmail}
	maySignIn := s.allowEmail(targetEmail) &&
		(existingUser != nil && !existingUser.Disabled || existingUser == nil && !s.conf().DisableAutoCreateUsers)
	if maySignIn {
		code := sixDigits()
		s.codes.add(ctx, flow.ID, code, now, s.conf().EmailCodeTTL)
		if err := s.mailer.SendCode(ctx, EmailCode{To: targetEmail, Code: code, TTL: s.conf().EmailCodeTTL, Purpose: PurposeSignIn, Locale: locale, UserID: userIDOf(existingUser)}); err != nil {
			return "", "", err
		}
	}
	signed := s.signer.sign("email-login", flow, now, s.conf().EmailCodeTTL)
	return targetEmail, signed, nil
}

// FinishEmailLoginOutcome validates the OTP code and flow cookie, returning
// either a started session or a pending-2FA challenge when SecondFactors apply.
func (s *Service) FinishEmailLoginOutcome(ctx context.Context, flowCookie, rawCode, prevSessionToken string) (*LoginOutcome, error) {
	if !s.conf().AllowsPrimary(FactorEmailOTP) {
		return nil, ErrNotFound
	}
	now := s.now()
	var flow emailFlow
	if err := s.signer.verify("email-login", flowCookie, now, &flow); err != nil {
		return nil, ErrCodeExpired
	}
	code := strings.Join(strings.Fields(rawCode), "")
	switch s.codes.check(ctx, flow.ID, code, now) {
	case codeWrong:
		return nil, ErrInvalidCode
	case codeExpired:
		return nil, ErrCodeExpired
	}
	if flow.Email == "" || !s.allowEmail(flow.Email) {
		return nil, ErrForbidden
	}
	// The code proved the address: an existing account's email is verified by it,
	// and an unknown address gets an account when the application lets passgate
	// make them.
	u, err := s.store.UserByEmail(ctx, flow.Email)
	switch {
	case err == nil && u.EmailVerifiedAt == 0:
		u, err = s.store.MarkEmailVerified(ctx, u.ID, now)
	case errors.Is(err, ErrNotFound) && !s.conf().DisableAutoCreateUsers:
		u, err = s.store.CreateUser(ctx, flow.Email, "", now.Unix(), now)
	case errors.Is(err, ErrNotFound):
		return nil, ErrForbidden
	}
	if err != nil {
		return nil, err
	}
	return s.completePrimaryFactor(ctx, u, FactorEmailOTP, prevSessionToken)
}

// FinishEmailLogin validates the OTP code and flow cookie and starts a fresh session.
// Returns ErrForbidden if 2FA is required; use FinishEmailLoginOutcome for 2FA-enabled flows.
func (s *Service) FinishEmailLogin(ctx context.Context, flowCookie, rawCode, prevSessionToken string) (*StartedSession, error) {
	outcome, err := s.FinishEmailLoginOutcome(ctx, flowCookie, rawCode, prevSessionToken)
	if err != nil {
		return nil, err
	}
	if outcome.MFARequired {
		return nil, fmt.Errorf("%w: second factor required", ErrForbidden)
	}
	return outcome.Session, nil
}

// StartSession creates a short-lived session for user, revoking any previous
// session identified by prevSessionToken, and prepares a DBSC registration header.
func (s *Service) StartSession(ctx context.Context, user *User, prevSessionToken string) (*StartedSession, error) {
	return s.openSession(ctx, user, prevSessionToken, false)
}

// StartBearerSession creates a bearer session for user (a native client's: Authorization:
// Bearer), revoking any previous session identified by prevSessionToken. Its token lives as
// long as the idle window, sliding with use up to the absolute ceiling; no cookie, CSRF or DBSC.
func (s *Service) StartBearerSession(ctx context.Context, user *User, prevSessionToken string) (*StartedSession, error) {
	return s.openSession(ctx, user, prevSessionToken, true)
}

// ExchangeForBearer trades the session of token for a bearer session of the same user (the
// HTTP layer's, once a login answered a native client): a cookie session is revoked and a
// bearer one started; a bearer session is returned as it is.
func (s *Service) ExchangeForBearer(ctx context.Context, token string) (*StartedSession, error) {
	now := s.now()
	sess, err := s.store.SessionByToken(ctx, token, now)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrUnauthenticated
		}
		return nil, err
	}
	user, err := s.sessionUser(ctx, sess)
	if err != nil {
		return nil, err
	}
	if sess.Bearer {
		return &StartedSession{CookieToken: token, Session: sess, User: user}, nil
	}
	if err := s.dropSession(ctx, sess); err != nil {
		return nil, err
	}
	return s.openSession(ctx, user, "", true)
}

// tokenTTL is how long a session's token lives: a cookie's short TTL, or a bearer token's idle window.
func (s *Service) tokenTTL(bearer bool) time.Duration {
	if bearer {
		return s.conf().SessionIdleTTL
	}
	return s.conf().SessionCookieTTL
}

func (s *Service) openSession(ctx context.Context, user *User, prevSessionToken string, bearer bool) (*StartedSession, error) {
	if user.Disabled || !s.emailPolicyAllows(user) {
		return nil, ErrForbidden
	}
	now := s.now()
	if prevSessionToken != "" {
		if prevSess, err := s.store.SessionByToken(ctx, prevSessionToken, now); err == nil {
			_ = s.dropSession(ctx, prevSess)
		}
	}
	token, sess, err := s.store.CreateSession(
		ctx,
		user.ID,
		now,
		s.tokenTTL(bearer),
		s.conf().SessionIdleTTL,
		s.conf().SessionMaxTTL,
		bearer,
	)
	if err != nil {
		return nil, err
	}
	started := &StartedSession{CookieToken: token, Session: sess, User: user}
	if !bearer {
		ch := s.dbsc.issue(ctx, "reg", sess.ID, now)
		started.DBSCRegistrationHeader = FormatDBSCRegistrationHeader(s.conf().DBSCRegisterPath, ch)
	}
	return started, nil
}

// AuthenticateCookie validates a session cookie token.
//
//   - For active non-DBSC sessions with < SessionCookieTTL/2 remaining, slides
//     ExpiresAt and IdleExpiresAt (capped by AbsoluteExpiresAt) and sets
//     sess.CookieExtended = true so the HTTP layer re-emits Set-Cookie.
//   - For DBSC-bound sessions, only slides IdleExpiresAt; the short cookie
//     never extends without cryptographic proof at /auth/dbsc/refresh.
//
// A bearer session's token is refused here (see AuthenticateBearer).
func (s *Service) AuthenticateCookie(ctx context.Context, token string) (*Session, *User, error) {
	now := s.now()
	sess, err := s.store.SessionByToken(ctx, token, now)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil, ErrUnauthenticated
		}
		return nil, nil, err
	}
	if sess.Bearer {
		return nil, nil, ErrUnauthenticated
	}
	user, err := s.sessionUser(ctx, sess)
	if err != nil {
		return nil, nil, err
	}
	if !sess.DeviceBound() && !sess.PrevTokenUsed && sess.ExpiresAt.Before(sess.AbsoluteExpiresAt) && sess.ExpiresAt.Sub(now) < s.conf().SessionCookieTTL/2 {
		if newExp, updated, err := s.store.ExtendUnboundSession(ctx, sess.ID, now, s.conf().SessionCookieTTL, s.conf().SessionIdleTTL); err != nil {
			s.log.Warn("passgate: extend unbound session", "err", err)
		} else if updated {
			sess.ExpiresAt = newExp
			sess.CookieExtended = true
		}
	} else if sess.IdleExpiresAt.Before(sess.AbsoluteExpiresAt) && sess.IdleExpiresAt.Sub(now) < s.conf().SessionIdleTTL-time.Minute {
		if err := s.store.TouchSessionIdle(ctx, sess.ID, now, s.conf().SessionIdleTTL); err != nil {
			s.log.Warn("passgate: touch session idle", "err", err)
		}
	}
	return sess, user, nil
}

// AuthenticateBearer validates a bearer session's token (Authorization: Bearer). The token
// slides with use: with less than half the idle window left, its expiry moves a whole window on
// (never past AbsoluteExpiresAt). A cookie session's token is refused.
func (s *Service) AuthenticateBearer(ctx context.Context, token string) (*Session, *User, error) {
	now := s.now()
	sess, err := s.store.SessionByToken(ctx, token, now)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil, ErrUnauthenticated
		}
		return nil, nil, err
	}
	if !sess.Bearer {
		return nil, nil, ErrUnauthenticated
	}
	user, err := s.sessionUser(ctx, sess)
	if err != nil {
		return nil, nil, err
	}
	if sess.ExpiresAt.Before(sess.AbsoluteExpiresAt) && sess.ExpiresAt.Sub(now) < s.conf().SessionIdleTTL/2 {
		if newExp, updated, err := s.store.ExtendUnboundSession(ctx, sess.ID, now, s.conf().SessionIdleTTL, s.conf().SessionIdleTTL); err != nil {
			s.log.Warn("passgate: extend bearer session", "err", err)
		} else if updated {
			sess.ExpiresAt = newExp
			sess.IdleExpiresAt = newExp
		}
	}
	return sess, user, nil
}

// sessionUser is the signed-in user of a live session: found, enabled and allowed.
func (s *Service) sessionUser(ctx context.Context, sess *Session) (*User, error) {
	user, err := s.store.UserByID(ctx, sess.UserID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrUnauthenticated
		}
		return nil, err
	}
	if user.Disabled || !s.emailPolicyAllows(user) {
		return nil, ErrUnauthenticated
	}
	return user, nil
}

// hasConfirmedTOTP reports whether userID has a confirmed TOTP enrollment.
func (s *Service) hasConfirmedTOTP(ctx context.Context, userID int64) (bool, error) {
	rec, err := s.store.TOTPByUser(ctx, userID)
	if err != nil {
		return false, err
	}
	return rec != nil && rec.ConfirmedAt > 0, nil
}

// UserCredentials says which credentials a user has (Service.CredentialsOf).
type UserCredentials struct {
	Password bool `json:"password"`
	TOTP     bool `json:"totp"`
	Passkeys int  `json:"passkeys"`
}

// CredentialsOf says which credentials user has, for an account page.
func (s *Service) CredentialsOf(ctx context.Context, user *User) (UserCredentials, error) {
	var out UserCredentials
	hash, err := s.store.PasswordHash(ctx, user.ID)
	if err != nil {
		return out, err
	}
	if out.TOTP, err = s.hasConfirmedTOTP(ctx, user.ID); err != nil {
		return out, err
	}
	keys, err := s.store.PasskeysByUser(ctx, user.ID)
	if err != nil {
		return out, err
	}
	out.Password, out.Passkeys = hash != "", len(keys)
	return out, nil
}

// ForgetUser forgets a user the application has deleted: their sessions end and
// their credentials (password, TOTP, recovery codes, passkeys) are deleted. To
// keep someone out without deleting them, mark them disabled in the
// application's store: passgate refuses a disabled user from the next request
// (RevokeAllSessions ends their sessions at once).
func (s *Service) ForgetUser(ctx context.Context, userID int64) error {
	if _, err := s.store.DeleteUserSessions(ctx, userID); err != nil {
		return err
	}
	return s.store.DeleteUserCredentials(ctx, userID)
}

// RevokeSession (its user signing out of it) deletes the session row (including
// any bound DBSC public key) and forgets in-memory challenges and step-up grants
// tied to it.
func (s *Service) RevokeSession(ctx context.Context, sess *Session) error {
	return s.endSession(ctx, sess, SessionSignedOut)
}

// dropSession ends a session silently: one a new sign-in replaces.
func (s *Service) dropSession(ctx context.Context, sess *Session) error {
	if sess == nil {
		return nil
	}
	err := s.store.DeleteSession(ctx, sess.ID)
	s.dbsc.revoke(ctx, "reg", sess.ID)
	if sess.DBSCID != "" {
		s.dbsc.revoke(ctx, "ref", sess.DBSCID)
	}
	s.stepUp.revokeSession(ctx, sess.ID)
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
	alg, pubJWK, err := s.verifyDBSCProof(ctx, proofHeader, "reg", sess.ID, nil, "", now)
	if err != nil {
		_ = s.endSession(ctx, sess, SessionDeviceProofFailed)
		return "", nil, TerminateDBSCInstructions(), fmt.Errorf("%w: %v", ErrDBSCFailed, err)
	}
	newToken, bound, err := s.store.BindSessionDBSC(ctx, sess.ID, alg, pubJWK, now, s.conf().SessionCookieTTL, s.conf().SessionIdleTTL)
	if err != nil {
		_ = s.endSession(ctx, sess, SessionDeviceProofFailed)
		return "", nil, TerminateDBSCInstructions(), fmt.Errorf("%w: %v", ErrDBSCFailed, err)
	}
	return newToken, bound, ActiveDBSCInstructions(*s.conf(), bound), nil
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
	sess, err := s.store.SessionByDBSCID(ctx, dbscID, now)
	if err == nil {
		_, err = s.sessionUser(ctx, sess)
	}
	if err != nil {
		if sess != nil {
			_ = s.endSession(ctx, sess, SessionRevoked)
		} else {
			s.dbsc.revoke(ctx, "ref", dbscID)
		}
		return DBSCRefreshOutcome{Kind: DBSCRefreshTerminated, Instructions: TerminateDBSCInstructions()}
	}

	if strings.TrimSpace(proofHeader) == "" {
		ch := s.dbsc.issue(ctx, "ref", sess.DBSCID, now)
		return DBSCRefreshOutcome{
			Kind:            DBSCRefreshChallenge,
			ChallengeHeader: FormatDBSCChallengeHeader(ch, sess.DBSCID),
		}
	}

	if _, _, err := s.verifyDBSCProof(ctx, proofHeader, "ref", sess.DBSCID, sess.DBSCPublicKey, sess.DBSCAlg, now); err != nil {
		if errors.Is(err, errDBSCChallenge) {
			if s.dbsc.recordStaleChallenge(ctx, sess.DBSCID, now) > DBSCMaxChallengeRetries {
				_ = s.endSession(ctx, sess, SessionDeviceProofFailed)
				return DBSCRefreshOutcome{Kind: DBSCRefreshTerminated, Instructions: TerminateDBSCInstructions()}
			}
			ch := s.dbsc.issue(ctx, "ref", sess.DBSCID, now)
			return DBSCRefreshOutcome{
				Kind:            DBSCRefreshChallenge,
				ChallengeHeader: FormatDBSCChallengeHeader(ch, sess.DBSCID),
			}
		}
		_ = s.endSession(ctx, sess, SessionDeviceProofFailed)
		return DBSCRefreshOutcome{Kind: DBSCRefreshTerminated, Instructions: TerminateDBSCInstructions()}
	}

	token, refreshed, err := s.store.RefreshSessionDBSC(ctx, sess.ID, now, s.conf().SessionCookieTTL, s.conf().SessionIdleTTL)
	if err != nil {
		_ = s.endSession(ctx, sess, SessionDeviceProofFailed)
		return DBSCRefreshOutcome{Kind: DBSCRefreshTerminated, Instructions: TerminateDBSCInstructions()}
	}
	return DBSCRefreshOutcome{
		Kind:         DBSCRefreshRefreshed,
		CookieToken:  token,
		Session:      refreshed,
		Instructions: ActiveDBSCInstructions(*s.conf(), refreshed),
	}
}

// BeginPasskeyLogin starts a discoverable WebAuthn login ceremony.
func (s *Service) BeginPasskeyLogin() (*protocol.CredentialAssertion, string, error) {
	wa := s.wa()
	if !s.conf().AllowsPrimary(FactorPasskey) || wa == nil {
		return nil, "", ErrNotFound
	}
	assertion, sessData, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrWebAuthn, err)
	}
	cookie := s.signer.sign("passkey-login", passkeyCeremony{Session: *sessData}, s.now(), s.conf().PasskeyCeremonyTTL)
	return assertion, cookie, nil
}

// FinishPasskeyLoginOutcome completes discoverable passkey login, returning either
// a started session or a pending-2FA challenge when SecondFactors apply.
func (s *Service) FinishPasskeyLoginOutcome(ctx context.Context, ceremonyCookie string, assertionJSON []byte, prevSessionToken string) (*LoginOutcome, error) {
	wa := s.wa()
	if !s.conf().AllowsPrimary(FactorPasskey) || wa == nil {
		return nil, ErrNotFound
	}
	now := s.now()
	var pc passkeyCeremony
	if err := s.signer.verify("passkey-login", ceremonyCookie, now, &pc); err != nil {
		return nil, fmt.Errorf("%w: passkey login ceremony expired", ErrWebAuthn)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.conf().Origin(), bytes.NewReader(assertionJSON))
	if err != nil {
		return nil, err
	}
	findUser := func(_, userHandle []byte) (webauthn.User, error) {
		id, err := s.store.UserIDByWebAuthnHandle(ctx, userHandle)
		if err != nil {
			return nil, err
		}
		u, err := s.store.UserByID(ctx, id)
		if err != nil {
			return nil, err
		}
		return s.loadPasskeyUser(ctx, u)
	}
	wu, cred, err := wa.FinishPasskeyLogin(findUser, pc.Session, req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWebAuthn, err)
	}
	if cred.Authenticator.CloneWarning {
		return nil, fmt.Errorf("%w: cloned authenticator detected", ErrWebAuthn)
	}
	if !cred.Flags.UserVerified {
		return nil, fmt.Errorf("%w: user verification required", ErrWebAuthn)
	}
	// Only now, so that strangers cannot fill the store with nonces.
	if !s.nonces.use(ctx, "passkey-login:"+pc.Session.Challenge, now, now.Add(s.conf().PasskeyCeremonyTTL)) {
		return nil, fmt.Errorf("%w: passkey login ceremony expired", ErrWebAuthn)
	}
	if data, err := json.Marshal(cred); err == nil {
		_ = s.store.UpdatePasskey(ctx, cred.ID, data, now)
	}
	return s.completePrimaryFactor(ctx, wu.(*passkeyUser).user, FactorPasskey, prevSessionToken)
}

// FinishPasskeyLogin completes discoverable passkey login from raw JSON body
// and starts a fresh session. Returns ErrForbidden if 2FA is required.
func (s *Service) FinishPasskeyLogin(ctx context.Context, ceremonyCookie string, assertionJSON []byte, prevSessionToken string) (*StartedSession, error) {
	outcome, err := s.FinishPasskeyLoginOutcome(ctx, ceremonyCookie, assertionJSON, prevSessionToken)
	if err != nil {
		return nil, err
	}
	if outcome.MFARequired {
		return nil, fmt.Errorf("%w: second factor required", ErrForbidden)
	}
	return outcome.Session, nil
}

// BeginPasskeyRegister starts a passkey registration ceremony for user.
func (s *Service) BeginPasskeyRegister(ctx context.Context, user *User) (*protocol.CredentialCreation, string, error) {
	wa := s.wa()
	if wa == nil {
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
	creation, sessData, err := wa.BeginRegistration(pu,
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
	cookie := s.signer.sign("passkey-register", passkeyCeremony{Session: *sessData, UserID: user.ID}, s.now(), s.conf().PasskeyCeremonyTTL)
	return creation, cookie, nil
}

// FinishPasskeyRegister completes passkey registration, persists the credential,
// and rotates the session ID, cookie token, and CSRF token.
func (s *Service) FinishPasskeyRegister(ctx context.Context, sess *Session, user *User, ceremonyCookie, name string, attestationJSON []byte) (*PasskeyRecord, string, *Session, error) {
	wa := s.wa()
	if wa == nil {
		return nil, "", nil, ErrNotFound
	}
	now := s.now()
	var pc passkeyCeremony
	if err := s.signer.verify("passkey-register", ceremonyCookie, now, &pc); err != nil ||
		pc.UserID != user.ID ||
		!s.nonces.use(ctx, "passkey-register:"+pc.Session.Challenge, now, now.Add(s.conf().PasskeyCeremonyTTL)) {
		return nil, "", nil, fmt.Errorf("%w: passkey registration ceremony expired", ErrWebAuthn)
	}
	pu, err := s.loadPasskeyUser(ctx, user)
	if err != nil {
		return nil, "", nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.conf().Origin(), bytes.NewReader(attestationJSON))
	if err != nil {
		return nil, "", nil, err
	}
	cred, err := wa.FinishRegistration(pu, pc.Session, req)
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
	s.credentialChanged(ctx, user.ID, CredentialPasskey, CredentialAdded, rec.ID)
	return rec, newToken, rotated, nil
}

// BeginStepUp starts a user-verified passkey step-up ceremony for user.
func (s *Service) BeginStepUp(ctx context.Context, user *User) (*protocol.CredentialAssertion, string, error) {
	wa := s.wa()
	if !s.conf().AllowsStepUp(FactorPasskey) || wa == nil {
		return nil, "", ErrNotFound
	}
	pu, err := s.loadPasskeyUser(ctx, user)
	if err != nil {
		return nil, "", err
	}
	if len(pu.creds) == 0 {
		return nil, "", fmt.Errorf("%w: no passkeys registered", ErrInvalidInput)
	}
	assertion, sessData, err := wa.BeginLogin(pu, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrWebAuthn, err)
	}
	cookie := s.signer.sign("passkey-step-up", passkeyCeremony{Session: *sessData, UserID: user.ID}, s.now(), s.conf().PasskeyCeremonyTTL)
	return assertion, cookie, nil
}

// FinishStepUp verifies a user-verified passkey assertion, rotates the session
// ID/cookie/CSRF, and issues a single-use short-lived X-Step-Up-Token.
func (s *Service) FinishStepUp(ctx context.Context, sess *Session, user *User, ceremonyCookie string, assertionJSON []byte) (*StepUpResult, error) {
	wa := s.wa()
	if !s.conf().AllowsStepUp(FactorPasskey) || wa == nil {
		return nil, ErrNotFound
	}
	now := s.now()
	var pc passkeyCeremony
	if err := s.signer.verify("passkey-step-up", ceremonyCookie, now, &pc); err != nil ||
		pc.UserID != user.ID ||
		!s.nonces.use(ctx, "passkey-step-up:"+pc.Session.Challenge, now, now.Add(s.conf().PasskeyCeremonyTTL)) {
		return nil, fmt.Errorf("%w: step-up ceremony expired", ErrWebAuthn)
	}
	pu, err := s.loadPasskeyUser(ctx, user)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.conf().Origin(), bytes.NewReader(assertionJSON))
	if err != nil {
		return nil, err
	}
	cred, err := wa.FinishLogin(pu, pc.Session, req)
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
	grant := s.stepUp.issue(ctx, rotated.ID, user.ID, now)
	res := &StepUpResult{
		StepUpToken: grant,
		CookieToken: newToken,
		Session:     rotated,
	}
	s.steppedUp(ctx, res, FactorPasskey)
	return res, nil
}

// VerifyStepUp consumes a single-use step-up token when user has at least one
// enrolled factor permitted by Config.StepUpFactors.
func (s *Service) VerifyStepUp(ctx context.Context, sess *Session, user *User, token string) error {
	methods, err := s.AvailableStepUpFactors(ctx, user)
	if err != nil {
		return err
	}
	if len(methods) == 0 {
		return nil
	}
	if !s.stepUp.consume(ctx, strings.TrimSpace(token), sess.ID, user.ID, s.now()) {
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
	if err := s.store.DeletePasskey(ctx, user.ID, passkeyID); err != nil {
		return err
	}
	s.credentialChanged(ctx, user.ID, CredentialPasskey, CredentialRemoved, passkeyID)
	return nil
}

func (s *Service) rotateSession(ctx context.Context, sess *Session, now time.Time) (string, *Session, error) {
	newToken, rotated, err := s.store.RotateSession(ctx, sess.ID, now, s.tokenTTL(sess.Bearer), s.conf().SessionIdleTTL)
	if err != nil {
		return "", nil, err
	}
	s.stepUp.revokeSession(ctx, sess.ID)
	s.dbsc.revoke(ctx, "reg", sess.ID)
	return newToken, rotated, nil
}

func userIDOf(u *User) int64 {
	if u == nil {
		return 0
	}
	return u.ID
}

// SignToken signs body as a short-lived token of the application's own, for
// purpose (an invitation link, a media URL, a step in a flow of yours), valid for
// ttl. It is HMAC-signed with the service secret and bound to its purpose, in a
// namespace of its own, so it can never pass for one of passgate's tokens nor
// theirs for one of yours. It is readable (base64 JSON): put nothing secret in body.
func (s *Service) SignToken(purpose string, body any, ttl time.Duration) string {
	return s.signer.sign("app:"+purpose, body, s.now(), ttl)
}

// VerifyToken checks a token from SignToken (signature, purpose, expiry) and
// decodes its body into dst. ErrInvalidInput otherwise.
func (s *Service) VerifyToken(purpose, token string, dst any) error {
	if err := s.signer.verify("app:"+purpose, token, s.now(), dst); err != nil {
		return fmt.Errorf("%w: invalid or expired token", ErrInvalidInput)
	}
	return nil
}
