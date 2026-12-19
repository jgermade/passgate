package passgate_test

import (
	"context"
	"errors"
	"testing"
	"time"

	passgate "github.com/jgermade/passgate/go"
)

func TestReconfigureTakesEffectWithoutARestart(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig("https://app.example.com")
	svc, err := passgate.New(cfg, passgate.NewMemoryStore(), passgate.NewMemoryMailer())
	if err != nil {
		t.Fatal(err)
	}
	if !svc.PasskeysEnabled() {
		t.Fatal("passkeys start on")
	}

	next := cfg
	next.RateLimits.CodesPerEmail = passgate.Limit{Max: 1, Window: time.Minute}
	next.DisablePasskeys = true
	next.CookieBaseName = "acct"
	if err := svc.Reconfigure(next); err != nil {
		t.Fatal(err)
	}
	if svc.PasskeysEnabled() || svc.Config().CookieNames().Session != "__Host-acct" {
		t.Fatalf("not applied: %+v", svc.Config().CookieNames())
	}
	if _, _, err := svc.StartEmailLogin(ctx, "a@example.com", "1.1.1.1", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.StartEmailLogin(ctx, "a@example.com", "2.2.2.2", ""); !errors.Is(err, passgate.ErrRateLimited) {
		t.Fatalf("new limit: %v", err)
	}

	otherSecret := next
	otherSecret.Secret = make([]byte, 32)
	if err := svc.Reconfigure(otherSecret); !errors.Is(err, passgate.ErrInvalidConfig) {
		t.Fatalf("secret change: %v", err)
	}
	invalid := next
	invalid.PublicURL = "not a url"
	if err := svc.Reconfigure(invalid); err == nil {
		t.Fatal("invalid config accepted")
	}
	if svc.Config().CookieNames().Session != "__Host-acct" {
		t.Fatal("a refused config changed something")
	}

	if err := svc.Reconfigure(cfg); err != nil || !svc.PasskeysEnabled() {
		t.Fatalf("back: %v", err)
	}
}
