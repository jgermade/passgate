package passgate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// LoginOutcome is returned when a primary authentication factor completes.
// Either Session is non-nil (authenticated immediately) or MFARequired is true
// with MFACookie and Methods populated.
type LoginOutcome struct {
	Session     *StartedSession
	MFARequired bool
	MFACookie   string
	Methods     []Factor
}

// PasswordSignupOutcome is returned by Service.RegisterPassword.
type PasswordSignupOutcome struct {
	VerificationRequired bool
	Email                string
	VerifyCookie         string
	Login                *LoginOutcome
}

// TOTPSetup is returned by Service.BeginTOTPSetup.
type TOTPSetup struct {
	Secret     string `json:"secret"`
	OTPAuthURL string `json:"otpauth_url"`
}

// TOTPConfirmResult is returned by Service.ConfirmTOTPSetup.
type TOTPConfirmResult struct {
	RecoveryCodes []string
	CookieToken   string
	Session       *Session
}

type mfaFlow struct {
	Nonce   string   `json:"n"`
	UserID  int64    `json:"u"`
	Primary Factor   `json:"p"`
	Methods []Factor `json:"m"`
	Exp     int64    `json:"e"`
}

type mfaEmailFlow struct {
	FlowID   string `json:"i"`
	UserID   int64  `json:"u"`
	MFANonce string `json:"n"`
}

type emailVerifyFlow struct {
	FlowID string `json:"i"`
	UserID int64  `json:"u"`
	Email  string `json:"e"`
}

func (s *Service) emailPolicyAllows(u *User) bool {
	return u.Email == "" || s.allowEmail(u.Email)
}

func (s *Service) eligibleSecondFactors(ctx context.Context, user *User, primary Factor) ([]Factor, error) {
	var out []Factor
	for _, f := range s.conf().SecondFactors {
		if f == primary || slices.Contains(out, f) {
			continue
		}
		if !s.conf().AllowsSecond(f) {
			continue
		}
		var available bool
		switch f {
		case FactorTOTP:
			has, err := s.hasConfirmedTOTP(ctx, user.ID)
			if err != nil {
				return nil, err
			}
			available = has
		case FactorPasskey:
			if s.PasskeysEnabled() {
				keys, err := s.store.PasskeysByUser(ctx, user.ID)
				if err != nil {
					return nil, err
				}
				available = len(keys) > 0
			}
		case FactorEmailOTP:
			available = user.Email != ""
		case FactorPassword:
			hash, err := s.store.PasswordHash(ctx, user.ID)
			if err != nil {
				return nil, err
			}
			available = hash != ""
		}
		if available {
			out = append(out, f)
		}
	}
	return out, nil
}

func (s *Service) completePrimaryFactor(ctx context.Context, user *User, primary Factor, prevSessionToken string) (*LoginOutcome, error) {
	if user.Disabled {
		return nil, fmt.Errorf("%w: account is disabled", ErrForbidden)
	}
	if !s.emailPolicyAllows(user) {
		return nil, fmt.Errorf("%w: account is not allowed", ErrForbidden)
	}
	if len(s.conf().SecondFactors) == 0 {
		started, err := s.signIn(ctx, user, prevSessionToken, primary)
		if err != nil {
			return nil, err
		}
		return &LoginOutcome{Session: started}, nil
	}
	methods, err := s.eligibleSecondFactors(ctx, user, primary)
	if err != nil {
		return nil, err
	}
	if len(methods) == 0 {
		if s.conf().RequireSecondFactor {
			return nil, fmt.Errorf("%w: second factor required; enroll a second factor to sign in", ErrForbidden)
		}
		started, err := s.signIn(ctx, user, prevSessionToken, primary)
		if err != nil {
			return nil, err
		}
		return &LoginOutcome{Session: started}, nil
	}
	now := s.now()
	exp := now.Add(s.conf().MFAFlowTTL)
	flow := mfaFlow{
		Nonce:   RandomToken(16),
		UserID:  user.ID,
		Primary: primary,
		Methods: methods,
		Exp:     exp.Unix(),
	}
	mfaCookie := s.signer.sign("mfa-flow", flow, now, s.conf().MFAFlowTTL)
	return &LoginOutcome{
		MFARequired: true,
		MFACookie:   mfaCookie,
		Methods:     methods,
	}, nil
}

func (s *Service) verifyMFAFlow(mfaCookie string, expected Factor) (mfaFlow, error) {
	var flow mfaFlow
	if err := s.signer.verify("mfa-flow", mfaCookie, s.now(), &flow); err != nil {
		return mfaFlow{}, ErrUnauthenticated
	}
	if !slices.Contains(flow.Methods, expected) || flow.Primary == expected {
		return mfaFlow{}, fmt.Errorf("%w: that second factor is not permitted for this sign-in", ErrForbidden)
	}
	return flow, nil
}

func (s *Service) consumeMFANonce(ctx context.Context, flow mfaFlow) error {
	if !s.nonces.use(ctx, "mfa:"+flow.Nonce, s.now(), time.Unix(flow.Exp, 0)) {
		return ErrUnauthenticated
	}
	return nil
}

// RegisterPassword creates a new account with email and/or username + Argon2id password.
// When email is provided and Config.RequireEmailVerification is true, an OTP is emailed
// to verify ownership and VerificationRequired is returned.
func (s *Service) RegisterPassword(ctx context.Context, rawEmail, rawUsername, password, clientIP, locale, prevSessionToken string) (*PasswordSignupOutcome, error) {
	if !s.conf().AllowPasswordSignup {
		return nil, ErrNotFound
	}
	if err := ValidatePassword(password, s.conf().MinPasswordLen); err != nil {
		return nil, err
	}

	var email, username string
	if trimmed := strings.TrimSpace(rawEmail); trimmed != "" {
		if !s.conf().AllowEmailIdentifier {
			return nil, fmt.Errorf("%w: email sign-up is not enabled", ErrInvalidInput)
		}
		norm, ok := ValidateEmail(trimmed)
		if !ok {
			return nil, fmt.Errorf("%w: enter a valid email address", ErrInvalidInput)
		}
		if !s.allowEmail(norm) {
			return nil, fmt.Errorf("%w: account is not allowed", ErrForbidden)
		}
		email = norm
	}
	if trimmed := strings.TrimSpace(rawUsername); trimmed != "" {
		if !s.conf().AllowUsernameIdentifier {
			return nil, fmt.Errorf("%w: username sign-up is not enabled", ErrInvalidInput)
		}
		norm, ok := ValidateUsername(trimmed)
		if !ok {
			return nil, fmt.Errorf("%w: username must be 3-32 characters (a-z, 0-9, ., _, -)", ErrInvalidInput)
		}
		username = norm
	}
	if email == "" && username == "" {
		return nil, fmt.Errorf("%w: email or username is required", ErrInvalidInput)
	}

	now := s.now()
	needsVerify := email != "" && s.conf().RequireEmailVerification
	if needsVerify && !s.codes.allowRequest(ctx, email, clientIP, now) {
		return nil, ErrRateLimited
	}

	pwHash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	var verifiedAt int64
	if email != "" && !needsVerify {
		verifiedAt = now.Unix()
	}
	user, err := s.store.CreateUser(ctx, email, username, verifiedAt, now)
	if err != nil {
		return nil, err
	}
	if err := s.store.SetPasswordHash(ctx, user.ID, pwHash); err != nil {
		return nil, err
	}

	if needsVerify {
		flow := emailVerifyFlow{
			FlowID: RandomToken(16),
			UserID: user.ID,
			Email:  email,
		}
		code := sixDigits()
		s.codes.add(ctx, flow.FlowID, code, now, s.conf().EmailCodeTTL)
		if err := s.mailer.SendCode(ctx, EmailCode{To: email, Code: code, TTL: s.conf().EmailCodeTTL, Purpose: PurposeVerifyEmail, Locale: locale, UserID: user.ID}); err != nil {
			return nil, err
		}
		verifyCookie := s.signer.sign("email-verify", flow, now, s.conf().EmailCodeTTL)
		return &PasswordSignupOutcome{
			VerificationRequired: true,
			Email:                email,
			VerifyCookie:         verifyCookie,
		}, nil
	}

	outcome, err := s.completePrimaryFactor(ctx, user, FactorPassword, prevSessionToken)
	if err != nil {
		return nil, err
	}
	return &PasswordSignupOutcome{Login: outcome}, nil
}

// VerifyEmailOwnership completes email ownership verification after password sign-up
// and signs the user in (or prompts for 2FA if configured).
func (s *Service) VerifyEmailOwnership(ctx context.Context, verifyCookie, rawCode, prevSessionToken string) (*LoginOutcome, error) {
	now := s.now()
	var flow emailVerifyFlow
	if err := s.signer.verify("email-verify", verifyCookie, now, &flow); err != nil {
		return nil, ErrCodeExpired
	}
	code := strings.Join(strings.Fields(rawCode), "")
	switch s.codes.check(ctx, flow.FlowID, code, now) {
	case codeWrong:
		s.signInFailed(ctx, flow.UserID, FactorEmailOTP)
		return nil, ErrInvalidCode
	case codeExpired:
		return nil, ErrCodeExpired
	}
	user, err := s.store.MarkEmailVerified(ctx, flow.UserID, now)
	if err != nil {
		return nil, err
	}
	return s.completePrimaryFactor(ctx, user, FactorPassword, prevSessionToken)
}

// useTOTPStep takes a TOTP code's step for this use alone: of two requests with the same code at
// once, one gets it and the other ErrInvalidCode.
func (s *Service) useTOTPStep(ctx context.Context, userID, step int64) error {
	past := time.Unix((step+TOTPSkewSteps+1)*TOTPPeriodSecs, 0)
	if !s.nonces.use(ctx, fmt.Sprintf("totp:%d:%d", userID, step), s.now(), past) {
		return ErrInvalidCode
	}
	return s.store.UpdateTOTPStep(ctx, userID, step)
}

// claimUnverifiedAccount verifies an address nobody had proved, once a code proved it. A password
// set before then is dropped with its sessions, as anyone can sign up with an address that is not
// theirs and wait for its owner to sign in.
func (s *Service) claimUnverifiedAccount(ctx context.Context, user *User, now time.Time) (*User, error) {
	hash, err := s.store.PasswordHash(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	if hash != "" {
		if err := s.store.SetPasswordHash(ctx, user.ID, ""); err != nil {
			return nil, err
		}
		if _, err := s.RevokeAllSessions(ctx, user.ID); err != nil {
			return nil, err
		}
		s.credentialChanged(ctx, user.ID, CredentialPassword, CredentialRemoved, 0)
	}
	return s.store.MarkEmailVerified(ctx, user.ID, now)
}

// LoginPassword authenticates with email or username + Argon2id password.
func (s *Service) LoginPassword(ctx context.Context, rawIdentifier, password, clientIP, prevSessionToken string) (*LoginOutcome, error) {
	if !s.conf().AllowsPrimary(FactorPassword) {
		return nil, ErrNotFound
	}
	ident := strings.TrimSpace(rawIdentifier)
	if ident == "" || password == "" {
		return nil, fmt.Errorf("%w: identifier and password are required", ErrInvalidInput)
	}
	now := s.now()
	nowUnix := now.Unix()
	ipKey := "ip:" + clientIP
	idKey := "id:" + strings.ToLower(ident)
	// Counted before the password is checked, given back if it was right.
	if !s.passwordLimiter.attempt(ctx, ipKey, nowUnix) {
		return nil, ErrRateLimited
	}
	if !s.passwordLimiter.attempt(ctx, idKey, nowUnix) {
		s.passwordLimiter.refund(ctx, ipKey)
		return nil, ErrRateLimited
	}

	var user *User
	var err error
	if strings.Contains(ident, "@") {
		if s.conf().AllowEmailIdentifier {
			user, err = s.store.UserByEmail(ctx, ident)
		} else {
			err = ErrNotFound
		}
	} else if s.conf().AllowUsernameIdentifier {
		user, err = s.store.UserByUsername(ctx, ident)
	} else {
		err = ErrNotFound
	}
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			VerifyDummyPassword(password)
			return nil, ErrUnauthenticated
		}
		return nil, err
	}

	hash, err := s.store.PasswordHash(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	var valid bool
	if hash != "" {
		valid = VerifyPassword(password, hash)
	} else {
		VerifyDummyPassword(password)
	}
	if !valid {
		s.signInFailed(ctx, user.ID, FactorPassword)
		return nil, ErrUnauthenticated
	}
	s.passwordLimiter.refund(ctx, ipKey)
	s.passwordLimiter.reset(ctx, idKey)
	if user.Disabled || !s.emailPolicyAllows(user) {
		return nil, fmt.Errorf("%w: account is not allowed", ErrForbidden)
	}
	if user.Email != "" && s.conf().RequireEmailVerification && !user.EmailVerified() {
		return nil, fmt.Errorf("%w: email address must be verified before signing in", ErrForbidden)
	}
	return s.completePrimaryFactor(ctx, user, FactorPassword, prevSessionToken)
}

// LoginTOTP authenticates with a standalone 6-digit TOTP code (no email or username).
// Scans all confirmed TOTP enrollments without early exit so collisions (> 1 match in
// the same 30 s step) are safely rejected. Enforces a strict per-IP rate limit (5 / 15 min).
func (s *Service) LoginTOTP(ctx context.Context, rawCode, clientIP, prevSessionToken string) (*LoginOutcome, error) {
	if !s.conf().AllowsPrimary(FactorTOTP) {
		return nil, ErrNotFound
	}
	nowUnix := s.now().Unix()
	ipKey := "totp-ip:" + clientIP
	if !s.totpLimiter.attempt(ctx, ipKey, nowUnix) {
		return nil, ErrRateLimited
	}

	entries, err := s.store.ListConfirmedTOTPs(ctx)
	if err != nil {
		return nil, err
	}
	var matchedUser *User
	var matchedStep int64
	matchCount := 0
	for _, rec := range entries {
		secret, err := DecryptTOTPSecret(s.conf().Secret, rec.SecretEnc)
		if err != nil {
			continue
		}
		step, ok := VerifyTOTPCode(secret, rawCode, nowUnix, rec.LastStep)
		if !ok {
			continue
		}
		// The enrollments are the credentials store's: their users are looked up, a disabled
		// one (or one gone) skipped.
		user, err := s.store.UserByID(ctx, rec.UserID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				continue
			}
			return nil, err
		}
		if user.Disabled {
			continue
		}
		matchCount++
		if matchCount == 1 {
			matchedUser = user
			matchedStep = step
		}
	}
	if matchCount != 1 {
		return nil, ErrInvalidCode
	}
	if err := s.useTOTPStep(ctx, matchedUser.ID, matchedStep); err != nil {
		return nil, err
	}
	s.totpLimiter.reset(ctx, ipKey)
	return s.completePrimaryFactor(ctx, matchedUser, FactorTOTP, prevSessionToken)
}

// FinishMFATOTP completes 2FA using a 6-digit TOTP code or a single-use recovery code.
func (s *Service) FinishMFATOTP(ctx context.Context, mfaCookie, rawCode, clientIP, prevSessionToken string) (*StartedSession, error) {
	flow, err := s.verifyMFAFlow(mfaCookie, FactorTOTP)
	if err != nil {
		return nil, err
	}
	nowUnix := s.now().Unix()
	// By user, not by address: whoever has the password can try from many.
	key := fmt.Sprintf("totp-mfa:%d", flow.UserID)
	if !s.totpLimiter.attempt(ctx, key, nowUnix) {
		return nil, ErrRateLimited
	}
	rec, err := s.store.TOTPByUser(ctx, flow.UserID)
	if err != nil {
		return nil, err
	}
	if rec == nil || rec.ConfirmedAt <= 0 {
		return nil, ErrUnauthenticated
	}
	secret, err := DecryptTOTPSecret(s.conf().Secret, rec.SecretEnc)
	if err != nil {
		return nil, err
	}
	if step, ok := VerifyTOTPCode(secret, rawCode, nowUnix, rec.LastStep); ok {
		if err := s.consumeMFANonce(ctx, flow); err != nil {
			return nil, err
		}
		if err := s.useTOTPStep(ctx, flow.UserID, step); err != nil {
			return nil, err
		}
		s.totpLimiter.reset(ctx, key)
		user, err := s.store.UserByID(ctx, flow.UserID)
		if err != nil {
			return nil, err
		}
		return s.signIn(ctx, user, prevSessionToken, flow.Primary, FactorTOTP)
	}
	recHash := HashRecoveryCode(rawCode)
	consumed, err := s.store.ConsumeTOTPRecovery(ctx, flow.UserID, recHash)
	if err != nil {
		return nil, err
	}
	if consumed {
		if err := s.consumeMFANonce(ctx, flow); err != nil {
			return nil, err
		}
		s.totpLimiter.reset(ctx, key)
		s.credentialChanged(ctx, flow.UserID, CredentialRecoveryCode, CredentialUsed, 0)
		user, err := s.store.UserByID(ctx, flow.UserID)
		if err != nil {
			return nil, err
		}
		return s.signIn(ctx, user, prevSessionToken, flow.Primary, FactorTOTP)
	}
	s.signInFailed(ctx, flow.UserID, FactorTOTP)
	return nil, ErrInvalidCode
}

// StartMFAEmail sends a 6-digit OTP to the pending 2FA user's email address.
func (s *Service) StartMFAEmail(ctx context.Context, mfaCookie, clientIP, locale string) (string, string, error) {
	flow, err := s.verifyMFAFlow(mfaCookie, FactorEmailOTP)
	if err != nil {
		return "", "", err
	}
	user, err := s.store.UserByID(ctx, flow.UserID)
	if err != nil {
		return "", "", err
	}
	if user.Email == "" {
		return "", "", fmt.Errorf("%w: no email address on account", ErrForbidden)
	}
	now := s.now()
	if !s.codes.allowRequest(ctx, user.Email, clientIP, now) {
		return "", "", ErrRateLimited
	}
	ef := mfaEmailFlow{
		FlowID:   RandomToken(16),
		UserID:   user.ID,
		MFANonce: flow.Nonce,
	}
	code := sixDigits()
	s.codes.add(ctx, ef.FlowID, code, now, s.conf().EmailCodeTTL)
	if err := s.mailer.SendCode(ctx, EmailCode{To: user.Email, Code: code, TTL: s.conf().EmailCodeTTL, Purpose: PurposeSecondFactor, Locale: locale, UserID: user.ID}); err != nil {
		return "", "", err
	}
	signed := s.signer.sign("mfa-email", ef, now, s.conf().EmailCodeTTL)
	return user.Email, signed, nil
}

// FinishMFAEmail completes Email-OTP 2FA and establishes the full session.
func (s *Service) FinishMFAEmail(ctx context.Context, mfaCookie, mfaEmailCookie, rawCode, prevSessionToken string) (*StartedSession, error) {
	flow, err := s.verifyMFAFlow(mfaCookie, FactorEmailOTP)
	if err != nil {
		return nil, err
	}
	now := s.now()
	var ef mfaEmailFlow
	if err := s.signer.verify("mfa-email", mfaEmailCookie, now, &ef); err != nil {
		return nil, ErrCodeExpired
	}
	if ef.UserID != flow.UserID || ef.MFANonce != flow.Nonce {
		return nil, ErrUnauthenticated
	}
	code := strings.Join(strings.Fields(rawCode), "")
	switch s.codes.check(ctx, ef.FlowID, code, now) {
	case codeWrong:
		s.signInFailed(ctx, flow.UserID, FactorEmailOTP)
		return nil, ErrInvalidCode
	case codeExpired:
		return nil, ErrCodeExpired
	}
	if err := s.consumeMFANonce(ctx, flow); err != nil {
		return nil, err
	}
	user, err := s.store.MarkEmailVerified(ctx, flow.UserID, now)
	if err != nil {
		return nil, err
	}
	return s.signIn(ctx, user, prevSessionToken, flow.Primary, FactorEmailOTP)
}

// BeginMFAPasskey starts a passkey 2FA ceremony for the user in mfaCookie.
func (s *Service) BeginMFAPasskey(ctx context.Context, mfaCookie string) (*protocol.CredentialAssertion, string, error) {
	wa := s.wa()
	flow, err := s.verifyMFAFlow(mfaCookie, FactorPasskey)
	if err != nil {
		return nil, "", err
	}
	if wa == nil {
		return nil, "", ErrNotFound
	}
	user, err := s.store.UserByID(ctx, flow.UserID)
	if err != nil {
		return nil, "", err
	}
	pu, err := s.loadPasskeyUser(ctx, user)
	if err != nil {
		return nil, "", err
	}
	if len(pu.creds) == 0 {
		return nil, "", fmt.Errorf("%w: no passkeys registered", ErrForbidden)
	}
	options, sessionData, err := wa.BeginLogin(pu, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrWebAuthn, err)
	}
	signed := s.signer.sign("mfa-passkey", passkeyCeremony{Session: *sessionData, UserID: user.ID}, s.now(), s.conf().PasskeyCeremonyTTL)
	return options, signed, nil
}

// FinishMFAPasskey completes a passkey 2FA ceremony and establishes the full session.
func (s *Service) FinishMFAPasskey(ctx context.Context, mfaCookie, ceremonyCookie string, r *http.Request, prevSessionToken string) (*StartedSession, error) {
	wa := s.wa()
	flow, err := s.verifyMFAFlow(mfaCookie, FactorPasskey)
	if err != nil {
		return nil, err
	}
	if wa == nil {
		return nil, ErrNotFound
	}
	now := s.now()
	var c passkeyCeremony
	if err := s.signer.verify("mfa-passkey", ceremonyCookie, now, &c); err != nil {
		return nil, fmt.Errorf("%w: passkey 2FA ceremony expired", ErrWebAuthn)
	}
	if c.UserID != flow.UserID || !s.nonces.use(ctx, "mfa-pk:"+c.Session.Challenge, now, now.Add(s.conf().PasskeyCeremonyTTL)) {
		return nil, fmt.Errorf("%w: passkey 2FA ceremony expired", ErrWebAuthn)
	}
	user, err := s.store.UserByID(ctx, flow.UserID)
	if err != nil {
		return nil, err
	}
	pu, err := s.loadPasskeyUser(ctx, user)
	if err != nil {
		return nil, err
	}
	cred, err := wa.FinishLogin(pu, c.Session, r)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWebAuthn, err)
	}
	if cred.Authenticator.CloneWarning {
		return nil, fmt.Errorf("%w: passkey signature counter anomaly", ErrWebAuthn)
	}
	if err := s.consumeMFANonce(ctx, flow); err != nil {
		return nil, err
	}
	if raw, err := json.Marshal(cred); err == nil {
		_ = s.store.UpdatePasskey(ctx, cred.ID, raw, now)
	}
	return s.signIn(ctx, user, prevSessionToken, flow.Primary, FactorPasskey)
}

// SetPassword sets or changes user's Argon2id password, ends their other sessions and rotates this one.
// If user already has a password, currentPassword must match.
func (s *Service) SetPassword(ctx context.Context, sess *Session, user *User, currentPassword, newPassword string) (string, *Session, error) {
	if !s.conf().PasswordEnabled() {
		return "", nil, ErrNotFound
	}
	if err := ValidatePassword(newPassword, s.conf().MinPasswordLen); err != nil {
		return "", nil, err
	}
	existing, err := s.store.PasswordHash(ctx, user.ID)
	if err != nil {
		return "", nil, err
	}
	if existing != "" {
		key := fmt.Sprintf("change:%d", user.ID)
		if !s.passwordLimiter.attempt(ctx, key, s.now().Unix()) {
			return "", nil, ErrRateLimited
		}
		if !VerifyPassword(currentPassword, existing) {
			return "", nil, fmt.Errorf("%w: current password is incorrect", ErrForbidden)
		}
		s.passwordLimiter.reset(ctx, key)
	}
	hash, err := HashPassword(newPassword)
	if err != nil {
		return "", nil, err
	}
	if err := s.store.SetPasswordHash(ctx, user.ID, hash); err != nil {
		return "", nil, err
	}
	change := CredentialAdded
	if existing != "" {
		change = CredentialChanged
	}
	s.credentialChanged(ctx, user.ID, CredentialPassword, change, 0)
	if _, err := s.RevokeOtherSessions(ctx, user, sess); err != nil {
		return "", nil, err
	}
	return s.rotateSession(ctx, sess, s.now())
}

type emailChangeFlow struct {
	FlowID string `json:"flow_id"`
	UserID int64  `json:"user_id"`
	Email  string `json:"email"`
}

// StartEmailChange starts changing the signed-in user's email address: it sends a
// code to rawNewEmail and returns the normalized address with a signed flow cookie
// for FinishEmailChange. The address only changes once the code comes back, so
// nobody can move an account to an address they do not read. Serve it behind
// step-up (the bundled endpoint is), as it hands the account to another mailbox.
func (s *Service) StartEmailChange(ctx context.Context, user *User, rawNewEmail, clientIP, locale string) (string, string, error) {
	email, ok := ValidateEmail(rawNewEmail)
	if !ok {
		return "", "", fmt.Errorf("%w: enter a valid email address", ErrInvalidInput)
	}
	if email == user.Email {
		return "", "", fmt.Errorf("%w: that is already the account's address", ErrInvalidInput)
	}
	if !s.allowEmail(email) {
		return "", "", fmt.Errorf("%w: that address is not allowed", ErrForbidden)
	}
	other, err := s.store.UserByEmail(ctx, email)
	switch {
	case err == nil && other.ID != user.ID:
		return "", "", ErrConflict
	case err != nil && !errors.Is(err, ErrNotFound):
		return "", "", err
	}
	now := s.now()
	if !s.codes.allowRequest(ctx, email, clientIP, now) {
		return "", "", ErrRateLimited
	}
	flow := emailChangeFlow{FlowID: RandomToken(16), UserID: user.ID, Email: email}
	code := sixDigits()
	s.codes.add(ctx, flow.FlowID, code, now, s.conf().EmailCodeTTL)
	if err := s.mailer.SendCode(ctx, EmailCode{To: email, Code: code, TTL: s.conf().EmailCodeTTL, Purpose: PurposeChangeEmail, Locale: locale, UserID: user.ID}); err != nil {
		return "", "", err
	}
	return email, s.signer.sign("email-change", flow, now, s.conf().EmailCodeTTL), nil
}

// FinishEmailChange finishes an email change with the code sent to the new
// address: the account takes the address (verified) and the session rotates. It
// returns the new session token, the session and the updated user; ErrConflict if
// another account took the address meanwhile.
func (s *Service) FinishEmailChange(ctx context.Context, sess *Session, user *User, flowCookie, rawCode string) (string, *Session, *User, error) {
	now := s.now()
	var flow emailChangeFlow
	if err := s.signer.verify("email-change", flowCookie, now, &flow); err != nil || flow.UserID != user.ID {
		return "", nil, nil, ErrCodeExpired
	}
	code := strings.Join(strings.Fields(rawCode), "")
	switch s.codes.check(ctx, flow.FlowID, code, now) {
	case codeWrong:
		return "", nil, nil, ErrInvalidCode
	case codeExpired:
		return "", nil, nil, ErrCodeExpired
	}
	updated, err := s.store.SetUserEmail(ctx, user.ID, flow.Email, now.Unix())
	if err != nil {
		return "", nil, nil, err
	}
	s.credentialChanged(ctx, user.ID, CredentialEmail, CredentialChanged, 0)
	token, rotated, err := s.rotateSession(ctx, sess, now)
	if err != nil {
		return "", nil, nil, err
	}
	return token, rotated, updated, nil
}

// BeginTOTPSetup generates a fresh TOTP secret, stores it encrypted as pending,
// and returns the Base32 secret and otpauth:// URI. ErrConflict if they have a confirmed one: it
// is removed first (DisableTOTP). Serve it behind step-up, as the bundled endpoint is: a TOTP
// added is a factor to sign in and confirm with.
func (s *Service) BeginTOTPSetup(ctx context.Context, user *User) (*TOTPSetup, error) {
	if !s.conf().TOTPEnabled() {
		return nil, ErrNotFound
	}
	if has, err := s.hasConfirmedTOTP(ctx, user.ID); err != nil {
		return nil, err
	} else if has {
		return nil, ErrConflict
	}
	secret := GenerateTOTPSecret()
	enc, err := EncryptTOTPSecret(s.conf().Secret, secret)
	if err != nil {
		return nil, err
	}
	if err := s.store.SetTOTPPending(ctx, user.ID, enc); err != nil {
		return nil, err
	}
	return &TOTPSetup{
		Secret:     Base32Encode(secret),
		OTPAuthURL: OTPAuthURI(s.conf().EffectiveTOTPIssuer(), user.AccountLabel(), secret),
	}, nil
}

// ConfirmTOTPSetup verifies the first 6-digit TOTP code, activates TOTP,
// generates single-use recovery codes, and rotates the session.
func (s *Service) ConfirmTOTPSetup(ctx context.Context, sess *Session, user *User, rawCode string) (*TOTPConfirmResult, error) {
	if !s.conf().TOTPEnabled() {
		return nil, ErrNotFound
	}
	rec, err := s.store.TOTPByUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, fmt.Errorf("%w: no pending TOTP setup", ErrInvalidInput)
	}
	if rec.ConfirmedAt > 0 {
		return nil, ErrConflict
	}
	secret, err := DecryptTOTPSecret(s.conf().Secret, rec.SecretEnc)
	if err != nil {
		return nil, err
	}
	now := s.now()
	step, ok := VerifyTOTPCode(secret, rawCode, now.Unix(), 0)
	if !ok {
		return nil, ErrInvalidCode
	}
	plainCodes, hashes := GenerateRecoveryCodes(TOTPRecoveryCodeCount)
	if err := s.store.ConfirmTOTP(ctx, user.ID, now.Unix(), step, hashes); err != nil {
		return nil, err
	}
	s.credentialChanged(ctx, user.ID, CredentialTOTP, CredentialAdded, 0)
	cookieTok, rotated, err := s.rotateSession(ctx, sess, now)
	if err != nil {
		return nil, err
	}
	return &TOTPConfirmResult{
		RecoveryCodes: plainCodes,
		CookieToken:   cookieTok,
		Session:       rotated,
	}, nil
}

// DisableTOTP removes user's TOTP enrollment and recovery codes.
func (s *Service) DisableTOTP(ctx context.Context, user *User) error {
	had, err := s.hasConfirmedTOTP(ctx, user.ID)
	if err != nil {
		return err
	}
	if err := s.store.DeleteTOTP(ctx, user.ID); err != nil {
		return err
	}
	if had {
		s.credentialChanged(ctx, user.ID, CredentialTOTP, CredentialRemoved, 0)
	}
	return nil
}

// StepUpTOTP completes step-up verification using a 6-digit TOTP code, rotating
// the session and issuing a single-use X-Step-Up-Token.
func (s *Service) StepUpTOTP(ctx context.Context, sess *Session, user *User, rawCode string) (*StepUpResult, error) {
	if !s.conf().AllowsStepUp(FactorTOTP) {
		return nil, ErrNotFound
	}
	now := s.now()
	nowUnix := now.Unix()
	key := fmt.Sprintf("totp-stepup:%d", user.ID)
	if !s.totpLimiter.attempt(ctx, key, nowUnix) {
		return nil, ErrRateLimited
	}
	rec, err := s.store.TOTPByUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	if rec == nil || rec.ConfirmedAt <= 0 {
		return nil, fmt.Errorf("%w: TOTP is not enabled on this account", ErrForbidden)
	}
	secret, err := DecryptTOTPSecret(s.conf().Secret, rec.SecretEnc)
	if err != nil {
		return nil, err
	}
	step, ok := VerifyTOTPCode(secret, rawCode, nowUnix, rec.LastStep)
	if !ok {
		return nil, ErrInvalidCode
	}
	if err := s.useTOTPStep(ctx, user.ID, step); err != nil {
		return nil, err
	}
	s.totpLimiter.reset(ctx, key)
	cookieTok, rotated, err := s.rotateSession(ctx, sess, now)
	if err != nil {
		return nil, err
	}
	stepUpTok := s.stepUp.issue(ctx, rotated.ID, user.ID, now)
	res := &StepUpResult{
		StepUpToken: stepUpTok,
		CookieToken: cookieTok,
		Session:     rotated,
	}
	s.steppedUp(ctx, res, FactorTOTP)
	return res, nil
}

type stepUpEmailFlow struct {
	FlowID    string `json:"flow_id"`
	UserID    int64  `json:"user_id"`
	SessionID string `json:"session_id"`
}

// StartStepUpEmail starts step-up by email code (when FactorEmailOTP is in
// Config.StepUpFactors): a code goes to the account's verified address. It
// returns the address and a signed flow cookie, bound to this session, for
// FinishStepUpEmail.
func (s *Service) StartStepUpEmail(ctx context.Context, sess *Session, user *User, clientIP, locale string) (string, string, error) {
	if !s.conf().AllowsStepUp(FactorEmailOTP) {
		return "", "", ErrNotFound
	}
	if !user.EmailVerified() {
		return "", "", fmt.Errorf("%w: no verified email address on account", ErrForbidden)
	}
	now := s.now()
	if !s.codes.allowRequest(ctx, user.Email, clientIP, now) {
		return "", "", ErrRateLimited
	}
	flow := stepUpEmailFlow{FlowID: RandomToken(16), UserID: user.ID, SessionID: sess.ID}
	code := sixDigits()
	s.codes.add(ctx, flow.FlowID, code, now, s.conf().EmailCodeTTL)
	if err := s.mailer.SendCode(ctx, EmailCode{To: user.Email, Code: code, TTL: s.conf().EmailCodeTTL, Purpose: PurposeStepUp, Locale: locale, UserID: user.ID}); err != nil {
		return "", "", err
	}
	return user.Email, s.signer.sign("step-up-email", flow, now, s.conf().EmailCodeTTL), nil
}

// FinishStepUpEmail finishes step-up by email code: it rotates the session and
// issues a single-use X-Step-Up-Token, as the other step-up factors do.
func (s *Service) FinishStepUpEmail(ctx context.Context, sess *Session, user *User, flowCookie, rawCode string) (*StepUpResult, error) {
	if !s.conf().AllowsStepUp(FactorEmailOTP) {
		return nil, ErrNotFound
	}
	now := s.now()
	var flow stepUpEmailFlow
	if err := s.signer.verify("step-up-email", flowCookie, now, &flow); err != nil {
		return nil, ErrCodeExpired
	}
	if flow.UserID != user.ID || flow.SessionID != sess.ID {
		return nil, ErrUnauthenticated
	}
	code := strings.Join(strings.Fields(rawCode), "")
	switch s.codes.check(ctx, flow.FlowID, code, now) {
	case codeWrong:
		return nil, ErrInvalidCode
	case codeExpired:
		return nil, ErrCodeExpired
	}
	cookieTok, rotated, err := s.rotateSession(ctx, sess, now)
	if err != nil {
		return nil, err
	}
	res := &StepUpResult{
		StepUpToken: s.stepUp.issue(ctx, rotated.ID, user.ID, now),
		CookieToken: cookieTok,
		Session:     rotated,
	}
	s.steppedUp(ctx, res, FactorEmailOTP)
	return res, nil
}

// AvailableStepUpFactors returns the step-up factors enrolled for user and
// permitted by Config. A verified email address counts as enrolled for
// FactorEmailOTP.
func (s *Service) AvailableStepUpFactors(ctx context.Context, user *User) ([]Factor, error) {
	var out []Factor
	if s.conf().AllowsStepUp(FactorPasskey) && s.PasskeysEnabled() {
		keys, err := s.store.PasskeysByUser(ctx, user.ID)
		if err != nil {
			return nil, err
		}
		if len(keys) > 0 {
			out = append(out, FactorPasskey)
		}
	}
	if s.conf().AllowsStepUp(FactorTOTP) {
		has, err := s.hasConfirmedTOTP(ctx, user.ID)
		if err != nil {
			return nil, err
		}
		if has {
			out = append(out, FactorTOTP)
		}
	}
	if s.conf().AllowsStepUp(FactorEmailOTP) && user.EmailVerified() {
		out = append(out, FactorEmailOTP)
	}
	return out, nil
}
