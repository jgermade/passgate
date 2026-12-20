package passgate_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	passgate "github.com/jgermade/passgate/go"
)

func TestCodesCarryPurposeAndLocaleAndTheMailerSwaps(t *testing.T) {
	ctx := context.Background()
	first := passgate.NewMemoryMailer()
	second := passgate.NewMemoryMailer()
	mailer := passgate.NewSwappableMailer(first)
	cfg := testConfig("https://app.example.com")
	cfg.PrimaryFactors = []passgate.Factor{passgate.FactorPassword, passgate.FactorEmailOTP}
	cfg.AllowPasswordSignup = true
	cfg.RequireEmailVerification = true
	svc, err := passgate.New(cfg, passgate.NewMemoryStore(), mailer)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.StartEmailLogin(ctx, "new@example.com", "1.1.1.1", "es"); err != nil {
		t.Fatal(err)
	}
	got, ok := first.Last()
	if !ok || got.Purpose != passgate.PurposeSignIn || got.Locale != "es" || got.UserID != 0 {
		t.Fatalf("sign-in code: %+v", got)
	}

	mailer.Set(second)
	if mailer.Get() != passgate.Mailer(second) {
		t.Fatal("Get does not return the mailer set last")
	}
	_, err = svc.RegisterPassword(ctx, "pw@example.com", "", "correct-horse-battery-staple", "1.1.1.1", "pt-BR", "")
	if err != nil {
		t.Fatal(err)
	}
	got, ok = second.Last()
	if !ok || got.Purpose != passgate.PurposeVerifyEmail || got.Locale != "pt-BR" || got.UserID == 0 {
		t.Fatalf("verify code: %+v", got)
	}
	if len(first.All()) != 1 {
		t.Fatal("the swapped-out mailer still receives codes")
	}
}

func TestLocaleFromBodyOrAcceptLanguage(t *testing.T) {
	mailer := passgate.NewMemoryMailer()
	svc, err := passgate.New(testConfig("https://app.example.com"), passgate.NewMemoryStore(), mailer)
	if err != nil {
		t.Fatal(err)
	}
	h := svc.Handler()
	send := func(body map[string]string, acceptLanguage string) string {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/login/email", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://app.example.com")
		if acceptLanguage != "" {
			req.Header.Set("Accept-Language", acceptLanguage)
		}
		req.RemoteAddr = "10.0.0.1:1234"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body)
		}
		got, _ := mailer.Last()
		return got.Locale
	}
	if got := send(map[string]string{"email": "a@example.com", "locale": "ca"}, "de-DE,de;q=0.9"); got != "ca" {
		t.Fatalf("body locale: %q", got)
	}
	if got := send(map[string]string{"email": "b@example.com"}, "fr-CA,fr;q=0.8"); got != "fr-CA" {
		t.Fatalf("Accept-Language: %q", got)
	}
	if got := send(map[string]string{"email": "c@example.com", "locale": "<script>"}, "es"); got != "" {
		t.Fatalf("malformed locale passed on: %q", got)
	}
	if got := send(map[string]string{"email": "d@example.com"}, ""); got != "" {
		t.Fatalf("no locale: %q", got)
	}
}
