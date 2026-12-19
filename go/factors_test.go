package passgate_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	passgate "github.com/jgermade/passgate/go"
	"github.com/jgermade/passgate/go/sqlite"
)

func TestPasswordSignupEmailVerificationAndUsernameLogin(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	store := passgate.NewMemoryStore()
	mailer := &passgate.MemoryMailer{}

	cfg := passgate.DefaultConfig("https://app.example.com", "PassGate Test", bytes.Repeat([]byte{0xCD}, 32))
	cfg.PrimaryFactors = []passgate.Factor{passgate.FactorPassword, passgate.FactorEmailOTP}
	cfg.AllowEmailIdentifier = true
	cfg.AllowUsernameIdentifier = true
	cfg.AllowPasswordSignup = true
	cfg.RequireEmailVerification = true

	svc, err := passgate.New(cfg, store, mailer, passgate.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}

	// Weak password rejected.
	if _, err := svc.RegisterPassword(ctx, "alice@example.com", "alice", "short", "1.2.3.4", "", ""); !errors.Is(err, passgate.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for weak password, got %v", err)
	}

	// Sign up with email + username + password -> requires email ownership OTP.
	signup, err := svc.RegisterPassword(ctx, "Alice@Example.com", "Alice_01", "correct-horse-battery-staple", "1.2.3.4", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !signup.VerificationRequired || signup.Email != "alice@example.com" || signup.VerifyCookie == "" {
		t.Fatalf("expected verification required, got %+v", signup)
	}

	// Password login before email ownership verification is blocked.
	if _, err := svc.LoginPassword(ctx, "alice@example.com", "correct-horse-battery-staple", "1.2.3.4", ""); !errors.Is(err, passgate.ErrForbidden) {
		t.Fatalf("expected ErrForbidden before email verification, got %v", err)
	}

	// Verify ownership via sent OTP -> authenticated.
	sent := mailer.All()
	if len(sent) != 1 {
		t.Fatalf("expected 1 verification email, got %d", len(sent))
	}
	outcome, err := svc.VerifyEmailOwnership(ctx, signup.VerifyCookie, sent[0].Code, "")
	if err != nil {
		t.Fatal(err)
	}
	if outcome.MFARequired || outcome.Session == nil {
		t.Fatalf("expected immediate authenticated session, got %+v", outcome)
	}
	if outcome.Session.User.Email != "alice@example.com" || outcome.Session.User.Username != "alice_01" || !outcome.Session.User.EmailVerified() {
		t.Fatalf("unexpected user: %+v", outcome.Session.User)
	}

	// Login with email OR username both succeed.
	if out, err := svc.LoginPassword(ctx, "alice@example.com", "correct-horse-battery-staple", "1.2.3.4", ""); err != nil || out.Session == nil {
		t.Fatalf("email password login failed: %v", err)
	}
	if out, err := svc.LoginPassword(ctx, "ALICE_01", "correct-horse-battery-staple", "1.2.3.4", ""); err != nil || out.Session == nil {
		t.Fatalf("username password login failed: %v", err)
	}

	// Wrong password and unknown user both return ErrUnauthenticated.
	if _, err := svc.LoginPassword(ctx, "alice_01", "wrong-password-1234", "1.2.3.4", ""); !errors.Is(err, passgate.ErrUnauthenticated) {
		t.Fatalf("expected ErrUnauthenticated, got %v", err)
	}
	if _, err := svc.LoginPassword(ctx, "nobody", "wrong-password-1234", "1.2.3.4", ""); !errors.Is(err, passgate.ErrUnauthenticated) {
		t.Fatalf("expected ErrUnauthenticated, got %v", err)
	}

	// Username-only signup (no email) works immediately without email verification.
	unameOnly, err := svc.RegisterPassword(ctx, "", "bob_ops", "another-strong-password-42", "1.2.3.4", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if unameOnly.VerificationRequired || unameOnly.Login == nil || unameOnly.Login.Session == nil {
		t.Fatalf("expected immediate login for username-only signup, got %+v", unameOnly)
	}
	if unameOnly.Login.Session.User.Email != "" || unameOnly.Login.Session.User.Username != "bob_ops" {
		t.Fatalf("unexpected username-only user: %+v", unameOnly.Login.Session.User)
	}

	// Email OTP login using username resolves the user's email and sends OTP there.
	targetEmail, flowCookie, err := svc.StartEmailLogin(ctx, "alice_01", "9.9.9.9", "")
	if err != nil {
		t.Fatal(err)
	}
	if targetEmail != "alice@example.com" {
		t.Fatalf("expected resolved email alice@example.com, got %q", targetEmail)
	}
	lastCode := mailer.All()[len(mailer.All())-1].Code
	started, err := svc.FinishEmailLogin(ctx, flowCookie, lastCode, "")
	if err != nil {
		t.Fatal(err)
	}
	if started.User.Username != "alice_01" {
		t.Fatalf("unexpected user: %+v", started.User)
	}
}

func TestPasswordPlusTOTP2FARecoveryAndStepUp(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_100, 0)
	store := passgate.NewMemoryStore()
	mailer := &passgate.MemoryMailer{}

	cfg := passgate.DefaultConfig("https://app.example.com", "PassGate Test", bytes.Repeat([]byte{0xCD}, 32))
	cfg.PrimaryFactors = []passgate.Factor{passgate.FactorPassword}
	cfg.SecondFactors = []passgate.Factor{passgate.FactorTOTP, passgate.FactorPasskey}
	cfg.RequireSecondFactor = false
	cfg.StepUpFactors = []passgate.Factor{passgate.FactorPasskey, passgate.FactorTOTP}
	cfg.AllowPasswordSignup = true
	cfg.RequireEmailVerification = false

	svc, err := passgate.New(cfg, store, mailer, passgate.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}

	signup, err := svc.RegisterPassword(ctx, "carol@example.com", "", "super-secure-passphrase-1", "1.1.1.1", "", "")
	if err != nil || signup.Login == nil || signup.Login.Session == nil {
		t.Fatalf("signup failed: %v %+v", err, signup)
	}
	started := signup.Login.Session

	// Enroll TOTP.
	setup, err := svc.BeginTOTPSetup(ctx, started.User)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(setup.OTPAuthURL, "otpauth://totp/") {
		t.Fatalf("unexpected otpauth URL: %s", setup.OTPAuthURL)
	}
	secret, err := passgate.Base32Decode(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	step0 := now.Unix() / passgate.TOTPPeriodSecs
	code0 := passgate.TOTPAtStep(secret, step0)
	confirmed, err := svc.ConfirmTOTPSetup(ctx, started.Session, started.User, code0)
	if err != nil {
		t.Fatal(err)
	}
	if len(confirmed.RecoveryCodes) != passgate.TOTPRecoveryCodeCount || confirmed.Session.ID == started.Session.ID {
		t.Fatalf("unexpected confirm result: %+v", confirmed)
	}

	// Next password login must now prompt for TOTP 2FA.
	mfaOut, err := svc.LoginPassword(ctx, "carol@example.com", "super-secure-passphrase-1", "1.1.1.1", "")
	if err != nil {
		t.Fatal(err)
	}
	if !mfaOut.MFARequired || len(mfaOut.Methods) != 1 || mfaOut.Methods[0] != passgate.FactorTOTP {
		t.Fatalf("expected TOTP MFA, got %+v", mfaOut)
	}

	// Replaying code0 from the same 30s step is rejected (anti-replay).
	if _, err := svc.FinishMFATOTP(ctx, mfaOut.MFACookie, code0, "1.1.1.1", ""); !errors.Is(err, passgate.ErrInvalidCode) {
		t.Fatalf("expected ErrInvalidCode on replay, got %v", err)
	}

	// Advance 30s -> next step succeeds and burns MFA cookie nonce.
	now = now.Add(30 * time.Second)
	code1 := passgate.TOTPAtStep(secret, now.Unix()/passgate.TOTPPeriodSecs)
	authed, err := svc.FinishMFATOTP(ctx, mfaOut.MFACookie, code1, "1.1.1.1", "")
	if err != nil {
		t.Fatal(err)
	}
	if authed.User.Email != "carol@example.com" {
		t.Fatalf("unexpected user: %+v", authed.User)
	}

	// Reusing the same MFA cookie is rejected.
	now = now.Add(30 * time.Second)
	code2 := passgate.TOTPAtStep(secret, now.Unix()/passgate.TOTPPeriodSecs)
	if _, err := svc.FinishMFATOTP(ctx, mfaOut.MFACookie, code2, "1.1.1.1", ""); !errors.Is(err, passgate.ErrUnauthenticated) {
		t.Fatalf("expected ErrUnauthenticated on MFA cookie reuse, got %v", err)
	}

	// Step-up via TOTP.
	if err := svc.VerifyStepUp(ctx, authed.Session, authed.User, ""); !errors.Is(err, passgate.ErrStepUpRequired) {
		t.Fatalf("expected ErrStepUpRequired, got %v", err)
	}
	su, err := svc.StepUpTOTP(ctx, authed.Session, authed.User, code2)
	if err != nil {
		t.Fatal(err)
	}
	if su.Session.ID == authed.Session.ID {
		t.Fatal("expected session rotation on TOTP step-up")
	}
	if err := svc.VerifyStepUp(ctx, su.Session, authed.User, su.StepUpToken); err != nil {
		t.Fatalf("expected step-up verification to succeed, got %v", err)
	}
	if err := svc.VerifyStepUp(ctx, su.Session, authed.User, su.StepUpToken); !errors.Is(err, passgate.ErrStepUpRequired) {
		t.Fatalf("expected single-use step-up replay to fail, got %v", err)
	}

	// Recovery code works once for 2FA and is then burned.
	mfa2, err := svc.LoginPassword(ctx, "carol@example.com", "super-secure-passphrase-1", "1.1.1.1", "")
	if err != nil || !mfa2.MFARequired {
		t.Fatalf("expected MFA, got %v %+v", err, mfa2)
	}
	rec := confirmed.RecoveryCodes[0]
	if _, err := svc.FinishMFATOTP(ctx, mfa2.MFACookie, rec, "1.1.1.1", ""); err != nil {
		t.Fatalf("recovery code failed: %v", err)
	}
	mfa3, _ := svc.LoginPassword(ctx, "carol@example.com", "super-secure-passphrase-1", "1.1.1.1", "")
	if _, err := svc.FinishMFATOTP(ctx, mfa3.MFACookie, rec, "1.1.1.1", ""); !errors.Is(err, passgate.ErrInvalidCode) {
		t.Fatalf("expected burned recovery code to fail, got %v", err)
	}
}

func TestStandaloneTOTPWithoutUserPlusEmail2FAAndCollision(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_200, 0)
	store := passgate.NewMemoryStore()
	mailer := &passgate.MemoryMailer{}

	cfg := passgate.DefaultConfig("https://app.example.com", "PassGate Test", bytes.Repeat([]byte{0xCD}, 32))
	cfg.PrimaryFactors = []passgate.Factor{passgate.FactorTOTP}
	cfg.SecondFactors = []passgate.Factor{passgate.FactorEmailOTP, passgate.FactorPasskey}
	cfg.RequireSecondFactor = true

	svc, err := passgate.New(cfg, store, mailer, passgate.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}

	user, err := store.CreateUser(ctx, "dave@example.com", "", now.Unix(), now)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := svc.StartSession(ctx, user, "")
	if err != nil {
		t.Fatal(err)
	}
	setup, err := svc.BeginTOTPSetup(ctx, user)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := passgate.Base32Decode(setup.Secret)
	step0 := now.Unix() / passgate.TOTPPeriodSecs
	if _, err := svc.ConfirmTOTPSetup(ctx, sess.Session, user, passgate.TOTPAtStep(secret, step0)); err != nil {
		t.Fatal(err)
	}

	// Sign in using ONLY the 6-digit TOTP code (no email/username).
	now = now.Add(30 * time.Second)
	step1 := now.Unix() / passgate.TOTPPeriodSecs
	out, err := svc.LoginTOTP(ctx, passgate.TOTPAtStep(secret, step1), "2.2.2.2", "")
	if err != nil {
		t.Fatal(err)
	}
	if !out.MFARequired || len(out.Methods) != 1 || out.Methods[0] != passgate.FactorEmailOTP {
		t.Fatalf("expected EmailOTP 2FA, got %+v", out)
	}

	email, mfaEmailCookie, err := svc.StartMFAEmail(ctx, out.MFACookie, "2.2.2.2", "")
	if err != nil || email != "dave@example.com" {
		t.Fatalf("StartMFAEmail failed: %v %q", err, email)
	}
	emailCode := mailer.All()[len(mailer.All())-1].Code
	authed, err := svc.FinishMFAEmail(ctx, out.MFACookie, mfaEmailCookie, emailCode, "")
	if err != nil || authed.User.Email != "dave@example.com" {
		t.Fatalf("FinishMFAEmail failed: %v %+v", err, authed)
	}

	// Collision test: two users with the same TOTP secret -> standalone TOTP rejects safely.
	user2, _ := store.CreateUser(ctx, "eve@example.com", "", now.Unix(), now)
	rec1, _ := store.TOTPByUser(ctx, user.ID)
	_ = store.SetTOTPPending(ctx, user2.ID, rec1.SecretEnc)
	_ = store.ConfirmTOTP(ctx, user2.ID, now.Unix(), step1, nil)

	now = now.Add(30 * time.Second)
	step2 := now.Unix() / passgate.TOTPPeriodSecs
	if _, err := svc.LoginTOTP(ctx, passgate.TOTPAtStep(secret, step2), "3.3.3.3", ""); !errors.Is(err, passgate.ErrInvalidCode) {
		t.Fatalf("expected ErrInvalidCode on TOTP collision, got %v", err)
	}

	// Strict per-IP rate limit (5 failures -> 6th returns ErrRateLimited).
	for i := 0; i < 4; i++ {
		if _, err := svc.LoginTOTP(ctx, "000000", "3.3.3.3", ""); !errors.Is(err, passgate.ErrInvalidCode) {
			t.Fatalf("expected ErrInvalidCode on failure %d, got %v", i, err)
		}
	}
	if _, err := svc.LoginTOTP(ctx, "000000", "3.3.3.3", ""); !errors.Is(err, passgate.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}
}

func TestHTTPSQLitePasswordAndTOTP2FAFlow(t *testing.T) {
	now := time.Unix(1_700_000_500, 0)
	sq, err := sqlite.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sq.Close() }()
	store := passgate.Stores{UserStore: passgate.NewMemoryStore(), CredentialStore: sq, SessionStore: sq}
	mailer := &passgate.MemoryMailer{}

	cfg := passgate.DefaultConfig("https://app.example.com", "PassGate Test", bytes.Repeat([]byte{0xCD}, 32))
	cfg.PrimaryFactors = []passgate.Factor{passgate.FactorPassword, passgate.FactorTOTP}
	cfg.SecondFactors = []passgate.Factor{passgate.FactorTOTP}
	cfg.StepUpFactors = []passgate.Factor{passgate.FactorTOTP}
	cfg.AllowUsernameIdentifier = true
	cfg.AllowPasswordSignup = true
	cfg.RequireEmailVerification = true

	svc, err := passgate.New(cfg, store, mailer, passgate.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	h := svc.Handler()

	jar := map[string]*http.Cookie{}
	do := func(method, path, body string, extra map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Origin", "https://app.example.com")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for _, c := range jar {
			req.AddCookie(c)
		}
		for k, v := range extra {
			req.Header.Set(k, v)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		for _, c := range rr.Result().Cookies() {
			if c.MaxAge < 0 || c.Value == "" {
				delete(jar, c.Name)
			} else {
				jar[c.Name] = c
			}
		}
		return rr
	}

	// 1. Register with email + username + password -> 201 verification_required.
	rr := do("POST", "/api/register/password", `{"email":"frank@example.com","username":"frank","password":"very-strong-password-99"}`, nil)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
	}

	// 2. Verify email ownership with sent OTP -> 200 + session cookie.
	code := mailer.All()[len(mailer.All())-1].Code
	rr = do("POST", "/api/verify-email", `{"code":"`+code+`"}`, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var verifyBody struct {
		CSRF string `json:"csrf"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &verifyBody)
	csrf := verifyBody.CSRF

	// 3. Setup + confirm TOTP.
	rr = do("POST", "/api/account/totp/setup", "", map[string]string{"X-CSRF-Token": csrf})
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on totp setup, got %d: %s", rr.Code, rr.Body.String())
	}
	var setup passgate.TOTPSetup
	_ = json.Unmarshal(rr.Body.Bytes(), &setup)
	secret, _ := passgate.Base32Decode(setup.Secret)

	totp0 := passgate.TOTPAtStep(secret, now.Unix()/passgate.TOTPPeriodSecs)
	rr = do("POST", "/api/account/totp/confirm", `{"code":"`+totp0+`"}`, map[string]string{"X-CSRF-Token": csrf})
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on totp confirm, got %d: %s", rr.Code, rr.Body.String())
	}

	// 4. Sign in with username + password -> 200 mfa_required: true, methods: ["totp"].
	jar = map[string]*http.Cookie{}
	rr = do("POST", "/api/login/password", `{"identifier":"frank","password":"very-strong-password-99"}`, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on password login, got %d: %s", rr.Code, rr.Body.String())
	}
	var mfaBody struct {
		MFARequired bool              `json:"mfa_required"`
		Methods     []passgate.Factor `json:"methods"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &mfaBody)
	if !mfaBody.MFARequired || len(mfaBody.Methods) != 1 || mfaBody.Methods[0] != passgate.FactorTOTP {
		t.Fatalf("unexpected MFA body: %+v", mfaBody)
	}

	// 5. Complete 2FA with TOTP -> 200 + session cookie + DBSC registration header.
	now = now.Add(30 * time.Second)
	totp1 := passgate.TOTPAtStep(secret, now.Unix()/passgate.TOTPPeriodSecs)
	rr = do("POST", "/api/login/2fa/totp", `{"code":"`+totp1+`"}`, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on 2FA totp, got %d: %s", rr.Code, rr.Body.String())
	}
	if rr.Header().Get("Secure-Session-Registration") == "" {
		t.Fatal("expected Secure-Session-Registration header after 2FA")
	}
	var loginBody struct {
		CSRF string `json:"csrf"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &loginBody)
	csrf = loginBody.CSRF

	// 6. DELETE /api/account/totp without step-up -> 403.
	rr = do("DELETE", "/api/account/totp", "", map[string]string{"X-CSRF-Token": csrf})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without step-up, got %d", rr.Code)
	}

	// 7. Step-up via TOTP -> 200 step_up_token, then DELETE /api/account/totp -> 204.
	now = now.Add(30 * time.Second)
	totp2 := passgate.TOTPAtStep(secret, now.Unix()/passgate.TOTPPeriodSecs)
	rr = do("POST", "/api/auth/step-up/totp", `{"code":"`+totp2+`"}`, map[string]string{"X-CSRF-Token": csrf})
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on step-up totp, got %d: %s", rr.Code, rr.Body.String())
	}
	var suBody struct {
		StepUpToken string `json:"step_up_token"`
		CSRF        string `json:"csrf"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &suBody)

	rr = do("DELETE", "/api/account/totp", "", map[string]string{
		"X-CSRF-Token":        suBody.CSRF,
		passgate.StepUpHeader: suBody.StepUpToken,
	})
	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on DELETE /api/account/totp with step-up, got %d: %s", rr.Code, rr.Body.String())
	}
}
