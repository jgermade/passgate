package passgate_test

import (
	"context"
	"errors"
	"testing"
	"time"

	passgate "github.com/jgermade/passgate/go"
)

func TestTokensOfTheApplicationsOwn(t *testing.T) {
	clock := newTestClock()
	svc, err := passgate.New(testConfig("https://app.example.com"), passgate.NewMemoryStore(), nil, passgate.WithClock(clock.Now))
	if err != nil {
		t.Fatal(err)
	}
	type invite struct {
		Email string `json:"email"`
	}
	tok := svc.SignToken("invite", invite{Email: "a@example.com"}, time.Minute)
	var got invite
	if err := svc.VerifyToken("invite", tok, &got); err != nil || got.Email != "a@example.com" {
		t.Fatalf("verify: %+v %v", got, err)
	}
	if err := svc.VerifyToken("media", tok, &got); !errors.Is(err, passgate.ErrInvalidInput) {
		t.Fatalf("other purpose: %v", err)
	}
	if err := svc.VerifyToken("invite", tok[:len(tok)-2]+"xx", &got); err == nil {
		t.Fatal("tampered token accepted")
	}
	// A token the app signs under one of passgate's purposes is not passgate's.
	forged := svc.SignToken("email-login", map[string]string{"flow_id": "x", "email": "a@example.com"}, time.Minute)
	if _, err := svc.FinishEmailLogin(context.Background(), forged, "123456", ""); err == nil {
		t.Fatal("an app token passed for a passgate flow")
	}
	clock.Advance(2 * time.Minute)
	if err := svc.VerifyToken("invite", tok, &got); err == nil {
		t.Fatal("expired token accepted")
	}
}
