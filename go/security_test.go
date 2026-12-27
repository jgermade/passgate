package passgate_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	passgate "github.com/jgermade/passgate/go"
	"github.com/jgermade/passgate/go/sqlite"
)

// What an attacker must not manage: each test is an attack that once worked.

const (
	secURL = "https://app.example.com"
	secPW  = "correct-horse-battery-staple"
	secPW2 = "another-strong-password-42"
)

// secGate runs on the sqlite store, its short-lived state included.
func secGate(t *testing.T, change func(*passgate.Config)) (*passgate.Service, *passgate.MemoryMailer, *atomic.Int64) {
	t.Helper()
	clock := &atomic.Int64{}
	clock.Store(1_700_000_000)
	mailer := &passgate.MemoryMailer{}
	db, err := sqlite.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cfg := passgate.DefaultConfig(secURL, "Test", bytes.Repeat([]byte{0xCD}, 32))
	cfg.PrimaryFactors = []passgate.Factor{passgate.FactorPassword, passgate.FactorEmailOTP}
	cfg.AllowUsernameIdentifier = true
	cfg.AllowPasswordSignup = true
	if change != nil {
		change(&cfg)
	}
	svc, err := passgate.New(cfg, passgate.Stores{UserStore: passgate.NewMemoryStore(), CredentialStore: db, SessionStore: db}, mailer,
		passgate.WithClock(func() time.Time { return time.Unix(clock.Load(), 0) }), passgate.WithEphemeralStore(db))
	if err != nil {
		t.Fatal(err)
	}
	return svc, mailer, clock
}

func secSignUp(t *testing.T, svc *passgate.Service, name string) *passgate.StartedSession {
	t.Helper()
	out, err := svc.RegisterPassword(context.Background(), "", name, secPW, "1.1.1.1", "", "")
	if err != nil || out.Login == nil || out.Login.Session == nil {
		t.Fatalf("sign-up: %+v, %v", out, err)
	}
	return out.Login.Session
}

func secTOTP(t *testing.T, secret string, clock *atomic.Int64) string {
	t.Helper()
	raw, err := passgate.Base32Decode(secret)
	if err != nil {
		t.Fatal(err)
	}
	return passgate.TOTPAtStep(raw, clock.Load()/30)
}

func secEnroll(t *testing.T, svc *passgate.Service, s *passgate.StartedSession, clock *atomic.Int64) (string, *passgate.TOTPConfirmResult) {
	t.Helper()
	setup, err := svc.BeginTOTPSetup(context.Background(), s.User)
	if err != nil {
		t.Fatal(err)
	}
	done, err := svc.ConfirmTOTPSetup(context.Background(), s.Session, s.User, secTOTP(t, setup.Secret, clock))
	if err != nil {
		t.Fatal(err)
	}
	return setup.Secret, done
}

func secPost(svc *passgate.Service, path, token, csrf string, body any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", secURL+path, bytes.NewReader(raw))
	r.Header.Set("Origin", secURL)
	r.Header.Set("X-CSRF-Token", csrf)
	r.AddCookie(&http.Cookie{Name: "__Host-passgate", Value: token})
	w := httptest.NewRecorder()
	svc.Handler().ServeHTTP(w, r)
	return w
}

// atOnce runs f n times at once and counts the times it says true.
func atOnce(n int, f func() bool) int {
	var wg sync.WaitGroup
	var yes atomic.Int64
	start := make(chan struct{})
	for range n {
		wg.Go(func() {
			<-start
			if f() {
				yes.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	return int(yes.Load())
}

func TestPasswordPlantedOnSomeoneElsesAddressIsDropped(t *testing.T) {
	ctx := context.Background()
	svc, mailer, _ := secGate(t, nil)
	if _, err := svc.RegisterPassword(ctx, "victim@x.com", "", secPW, "6.6.6.6", "", ""); err != nil {
		t.Fatal(err)
	}
	byCode := func() *passgate.StartedSession {
		t.Helper()
		_, flow, err := svc.StartEmailLogin(ctx, "victim@x.com", "2.2.2.2", "")
		if err != nil {
			t.Fatal(err)
		}
		sent := mailer.All()
		s, err := svc.FinishEmailLogin(ctx, flow, sent[len(sent)-1].Code, "")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	victim := byCode()
	if !victim.User.EmailVerified() {
		t.Fatal("the address was proved")
	}
	if _, err := svc.LoginPassword(ctx, "victim@x.com", secPW, "6.6.6.6", ""); !errors.Is(err, passgate.ErrUnauthenticated) {
		t.Fatalf("the planted password must not work, got %v", err)
	}
	// Once verified, a password stays through sign-ins by code.
	if _, _, err := svc.SetPassword(ctx, victim.Session, victim.User, "", secPW2); err != nil {
		t.Fatal(err)
	}
	byCode()
	if _, err := svc.LoginPassword(ctx, "victim@x.com", secPW2, "2.2.2.2", ""); err != nil {
		t.Fatal(err)
	}
}

func TestTOTPIsNotReplacedNorAddedWithoutStepUp(t *testing.T) {
	ctx := context.Background()
	svc, _, clock := secGate(t, func(c *passgate.Config) {
		c.SecondFactors = []passgate.Factor{passgate.FactorTOTP}
		c.StepUpFactors = []passgate.Factor{passgate.FactorPasskey, passgate.FactorTOTP}
	})
	s := secSignUp(t, svc, "alice")
	_, done := secEnroll(t, svc, s, clock)
	if w := secPost(svc, "/api/account/totp/setup", done.CookieToken, done.Session.CSRFToken, nil); w.Code != http.StatusForbidden {
		t.Fatalf("setup without step-up: %d %s", w.Code, w.Body)
	}
	// Nor by an application's own route: the confirmed one is removed first.
	if _, err := svc.BeginTOTPSetup(ctx, s.User); !errors.Is(err, passgate.ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
	if out, err := svc.LoginPassword(ctx, "alice", secPW, "9.9.9.9", ""); err != nil || !out.MFARequired {
		t.Fatalf("the second factor must still be asked for: %+v, %v", out, err)
	}
}

func TestSecondFactorGuessesCountByUser(t *testing.T) {
	ctx := context.Background()
	svc, _, clock := secGate(t, func(c *passgate.Config) { c.SecondFactors = []passgate.Factor{passgate.FactorTOTP} })
	secEnroll(t, svc, secSignUp(t, svc, "carl"), clock)
	out, err := svc.LoginPassword(ctx, "carl", secPW, "6.6.6.6", "")
	if err != nil {
		t.Fatal(err)
	}
	var ip atomic.Int64
	checked := atOnce(40, func() bool {
		_, err := svc.FinishMFATOTP(ctx, out.MFACookie, "not-it", fmt.Sprintf("10.0.0.%d", ip.Add(1)), "")
		return errors.Is(err, passgate.ErrInvalidCode)
	})
	if checked != 5 {
		t.Fatalf("%d guesses checked, want 5", checked)
	}
}

func TestPasswordAttemptsAtOnceDoNotPassTheLimit(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := secGate(t, nil)
	secSignUp(t, svc, "bob")
	for range 12 { // right ones do not use it up
		if _, err := svc.LoginPassword(ctx, "bob", secPW, "6.6.6.6", ""); err != nil {
			t.Fatal(err)
		}
	}
	checked := atOnce(60, func() bool {
		_, err := svc.LoginPassword(ctx, "bob", "wrong-password-xx", "6.6.6.6", "")
		return errors.Is(err, passgate.ErrUnauthenticated)
	})
	if checked != 10 {
		t.Fatalf("%d guesses checked, want 10", checked)
	}
}

func TestTOTPCodeWorksOnceEvenAtOnce(t *testing.T) {
	ctx := context.Background()
	svc, _, clock := secGate(t, func(c *passgate.Config) {
		c.PrimaryFactors = []passgate.Factor{passgate.FactorPassword, passgate.FactorTOTP}
		c.RateLimits.TOTPFailures.Max = 100
	})
	secret, _ := secEnroll(t, svc, secSignUp(t, svc, "dora"), clock)
	clock.Add(60)
	code := secTOTP(t, secret, clock)
	entered := atOnce(50, func() bool {
		_, err := svc.LoginTOTP(ctx, code, "1.1.1.1", "")
		return err == nil
	})
	if entered != 1 {
		t.Fatalf("one code entered %d times", entered)
	}
}

func TestPasswordChangeEndsOtherSessionsAndIsLimited(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := secGate(t, nil)
	s := secSignUp(t, svc, "bob")
	other, err := svc.LoginPassword(ctx, "bob", secPW, "6.6.6.6", "")
	if err != nil {
		t.Fatal(err)
	}
	token, rotated, err := svc.SetPassword(ctx, s.Session, s.User, secPW, secPW2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.AuthenticateCookie(ctx, token); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.AuthenticateCookie(ctx, other.Session.CookieToken); err == nil {
		t.Fatal("the other session must have ended")
	}
	checked := atOnce(30, func() bool {
		_, _, err := svc.SetPassword(ctx, rotated, s.User, "wrong-password-xx", secPW)
		return errors.Is(err, passgate.ErrForbidden)
	})
	if checked != 10 {
		t.Fatalf("%d guesses checked, want 10", checked)
	}
}

func TestClientIPIsReadPastTrustedProxiesOnly(t *testing.T) {
	for _, c := range []struct {
		proxies int
		lines   []string
		want    string
	}{
		{0, []string{"6.6.6.6, 10.0.0.1"}, "10.0.0.1"}, // the default: one
		{1, []string{"6.6.6.6", "10.0.0.1"}, "10.0.0.1"},
		{2, []string{"6.6.6.6, 10.0.0.1, 10.0.0.2"}, "10.0.0.1"},
		{2, []string{"6.6.6.6"}, "192.0.2.9"},
		{passgate.NoProxies, []string{"6.6.6.6"}, "192.0.2.9"},
		{1, nil, "192.0.2.9"},
	} {
		svc, _, _ := secGate(t, func(cfg *passgate.Config) { cfg.TrustedProxies = c.proxies })
		r := httptest.NewRequest("POST", secURL+"/api/register/password", bytes.NewReader([]byte(`{"username":"erin","password":"`+secPW+`"}`)))
		r.Header.Set("Origin", secURL)
		r.RemoteAddr = "192.0.2.9:4000"
		for _, line := range c.lines {
			r.Header.Add("X-Forwarded-For", line)
		}
		w := httptest.NewRecorder()
		svc.Handler().ServeHTTP(w, r)
		cookies := w.Result().Cookies()
		if len(cookies) == 0 {
			t.Fatalf("no session: %d %s", w.Code, w.Body)
		}
		sess, _, err := svc.AuthenticateCookie(r.Context(), cookies[0].Value)
		if err != nil || sess.ClientIP != c.want {
			t.Errorf("%d proxies, %q: got %v (%v), want %s", c.proxies, c.lines, sess, err, c.want)
		}
	}
}
