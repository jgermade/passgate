package passgate_test

import (
	"context"
	"errors"
	"testing"
	"time"

	passgate "github.com/jgermade/passgate/go"
)

func TestBearerSessionsForNativeClients(t *testing.T) {
	ctx := context.Background()
	clk := newTestClock()
	store := passgate.NewMemoryStore()
	cfg := testConfig("https://app.example.com")
	svc, err := passgate.New(cfg, store, passgate.NewMemoryMailer(), passgate.WithClock(clk.Now))
	if err != nil {
		t.Fatal(err)
	}
	user, err := store.EnsureUser(ctx, "native@example.com", clk.Now())
	if err != nil {
		t.Fatal(err)
	}

	started, err := svc.StartBearerSession(ctx, user, "")
	if err != nil {
		t.Fatal(err)
	}
	if !started.Session.Bearer || started.DBSCRegistrationHeader != "" {
		t.Fatalf("bearer session = %+v, dbsc %q", started.Session, started.DBSCRegistrationHeader)
	}
	if _, _, err := svc.AuthenticateBearer(ctx, started.CookieToken); err != nil {
		t.Fatalf("bearer token refused: %v", err)
	}
	if _, _, err := svc.AuthenticateCookie(ctx, started.CookieToken); err == nil {
		t.Fatal("a bearer token served as a cookie")
	}
	// It outlives a cookie's short TTL, sliding within the idle window.
	clk.Advance(cfg.SessionCookieTTL + time.Minute)
	if _, _, err := svc.AuthenticateBearer(ctx, started.CookieToken); err != nil {
		t.Fatalf("bearer token expired with the cookie TTL: %v", err)
	}

	// A cookie session is traded for a bearer one, and stops working.
	cookie, err := svc.StartSession(ctx, user, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.AuthenticateBearer(ctx, cookie.CookieToken); err == nil {
		t.Fatal("a cookie token served as a bearer")
	}
	traded, err := svc.ExchangeForBearer(ctx, cookie.CookieToken)
	if err != nil || !traded.Session.Bearer {
		t.Fatalf("exchange = %+v, %v", traded, err)
	}
	if _, _, err := svc.AuthenticateCookie(ctx, cookie.CookieToken); err == nil {
		t.Fatal("the traded cookie session still works")
	}

	// Disabling the user revokes every session.
	if err := svc.SetUserDisabled(ctx, user.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.AuthenticateBearer(ctx, traded.CookieToken); err == nil {
		t.Fatal("bearer session survived disabling")
	}
}

func TestStoresJoinUsersWithSessionsKeptElsewhere(t *testing.T) {
	ctx := context.Background()
	clk := newTestClock()
	users := passgate.NewMemoryStore()
	elsewhere := passgate.NewMemoryStore()
	store := passgate.Stores{UserStore: users, CredentialStore: elsewhere, SessionStore: elsewhere}
	svc, err := passgate.New(testConfig("https://app.example.com"), store, passgate.NewMemoryMailer(), passgate.WithClock(clk.Now))
	if err != nil {
		t.Fatal(err)
	}
	user, err := users.EnsureUser(ctx, "split@example.com", clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	started, err := svc.StartSession(ctx, user, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, got, err := svc.AuthenticateCookie(ctx, started.CookieToken); err != nil || got.ID != user.ID {
		t.Fatalf("authenticate = %+v, %v", got, err)
	}
	if u, _ := users.UserByID(ctx, user.ID); u.LastLoginAt.IsZero() {
		t.Fatal("the sign-in was not recorded on the user store")
	}
	if err := svc.DeleteUser(ctx, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := elsewhere.SessionByToken(ctx, started.CookieToken, clk.Now()); !errors.Is(err, passgate.ErrNotFound) {
		t.Fatalf("session survived the user's deletion: %v", err)
	}
}
