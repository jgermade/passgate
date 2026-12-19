package passgate_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	passgate "github.com/jgermade/passgate/go"
)

func TestStepUpByEmailCode(t *testing.T) {
	ctx := context.Background()
	store := passgate.NewMemoryStore()
	mailer := passgate.NewMemoryMailer()
	cfg := testConfig("https://app.example.com")
	cfg.StepUpFactors = []passgate.Factor{passgate.FactorEmailOTP}
	svc, err := passgate.New(cfg, store, mailer)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	user, _ := store.CreateUser(ctx, "ana@example.com", "", 1, now)
	other, _ := store.CreateUser(ctx, "bo@example.com", "", 1, now)
	unverified, _ := store.CreateUser(ctx, "cy@example.com", "", 0, now)
	started, _ := svc.StartSession(ctx, user, "")
	sess := started.Session
	second, _ := svc.StartSession(ctx, user, "")

	// A verified address counts as enrolled; an unverified one does not.
	if f, _ := svc.AvailableStepUpFactors(ctx, user); len(f) != 1 || f[0] != passgate.FactorEmailOTP {
		t.Fatalf("factors = %v", f)
	}
	if err := svc.VerifyStepUp(ctx, sess, user, ""); !errors.Is(err, passgate.ErrStepUpRequired) {
		t.Fatalf("no step-up asked: %v", err)
	}
	if f, _ := svc.AvailableStepUpFactors(ctx, unverified); len(f) != 0 {
		t.Fatalf("unverified factors = %v", f)
	}
	us, _ := svc.StartSession(ctx, unverified, "")
	if _, _, err := svc.StartStepUpEmail(ctx, us.Session, unverified, "1.1.1.1", ""); !errors.Is(err, passgate.ErrForbidden) {
		t.Fatalf("unverified address: %v", err)
	}

	email, flow, err := svc.StartStepUpEmail(ctx, sess, user, "1.1.1.1", "es")
	if err != nil || email != "ana@example.com" {
		t.Fatalf("start: %q %v", email, err)
	}
	sent, _ := mailer.Last()
	if sent.To != "ana@example.com" || sent.Purpose != passgate.PurposeStepUp || sent.Locale != "es" {
		t.Fatalf("code: %+v", sent)
	}

	// The flow belongs to this user and this session.
	if _, err := svc.FinishStepUpEmail(ctx, sess, other, flow, sent.Code); !errors.Is(err, passgate.ErrUnauthenticated) {
		t.Fatalf("other user: %v", err)
	}
	if _, err := svc.FinishStepUpEmail(ctx, second.Session, user, flow, sent.Code); !errors.Is(err, passgate.ErrUnauthenticated) {
		t.Fatalf("other session: %v", err)
	}
	if _, err := svc.FinishStepUpEmail(ctx, sess, user, flow, "000000"); !errors.Is(err, passgate.ErrInvalidCode) {
		t.Fatalf("wrong code: %v", err)
	}
	res, err := svc.FinishStepUpEmail(ctx, sess, user, flow, sent.Code)
	if err != nil || res.Session.ID == sess.ID {
		t.Fatalf("finish: %+v %v", res, err)
	}
	if err := svc.VerifyStepUp(ctx, res.Session, user, res.StepUpToken); err != nil {
		t.Fatalf("token refused: %v", err)
	}
	if err := svc.VerifyStepUp(ctx, res.Session, user, res.StepUpToken); !errors.Is(err, passgate.ErrStepUpRequired) {
		t.Fatalf("token reused: %v", err)
	}

	// Not configured, it is not offered.
	plain, _ := passgate.New(testConfig("https://app.example.com"), store, mailer)
	if _, _, err := plain.StartStepUpEmail(ctx, sess, user, "1.1.1.1", ""); !errors.Is(err, passgate.ErrNotFound) {
		t.Fatalf("not configured: %v", err)
	}
}

func TestStepUpByEmailOverHTTP(t *testing.T) {
	const origin = "https://app.example.com"
	mailer := passgate.NewMemoryMailer()
	cfg := testConfig(origin)
	cfg.StepUpFactors = []passgate.Factor{passgate.FactorEmailOTP}
	svc, err := passgate.New(cfg, passgate.NewMemoryStore(), mailer)
	if err != nil {
		t.Fatal(err)
	}
	h := svc.Handler()
	jar := map[string]string{}
	csrf, stepUp := "", ""
	do := func(path, body string) (*httptest.ResponseRecorder, map[string]any) {
		t.Helper()
		req := httptest.NewRequest("POST", origin+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		if stepUp != "" {
			req.Header.Set("X-Step-Up-Token", stepUp)
		}
		for k, v := range jar {
			req.AddCookie(&http.Cookie{Name: k, Value: v})
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		for _, c := range rec.Result().Cookies() {
			if c.MaxAge < 0 || c.Value == "" {
				delete(jar, c.Name)
			} else {
				jar[c.Name] = c.Value
			}
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec, out
	}
	do("/api/login/email", `{"email":"ana@example.com"}`)
	code, _ := mailer.Last()
	rec, body := do("/api/login/code", `{"code":"`+code.Code+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign in: %d %s", rec.Code, rec.Body)
	}
	csrf = body["csrf"].(string)

	change := `{"email":"ana@new.example"}`
	if rec, _ := do("/api/account/email", change); rec.Code == http.StatusOK {
		t.Fatal("a sensitive action went without step-up")
	}
	rec, body = do("/api/auth/step-up/email", `{}`)
	if rec.Code != http.StatusOK || body["email"] != "ana@example.com" {
		t.Fatalf("start: %d %s", rec.Code, rec.Body)
	}
	if _, ok := jar["__Host-passgate-stepup-email"]; !ok {
		t.Fatalf("no flow cookie: %v", jar)
	}
	sent, _ := mailer.Last()
	rec, body = do("/api/auth/step-up/email/verify", `{"code":"`+sent.Code+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify: %d %s", rec.Code, rec.Body)
	}
	if _, ok := jar["__Host-passgate-stepup-email"]; ok {
		t.Fatal("flow cookie kept")
	}
	csrf, stepUp = body["csrf"].(string), body["step_up_token"].(string)
	if rec, _ := do("/api/account/email", change); rec.Code != http.StatusOK {
		t.Fatalf("after step-up: %d %s", rec.Code, rec.Body)
	}
}
