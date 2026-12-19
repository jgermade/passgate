package passgate_test

import (
	"context"
	"errors"
	"testing"
	"time"

	passgate "github.com/jgermade/passgate/go"
)

func TestRateLimitsFromConfig(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig("https://app.example.com")
	cfg.RateLimits.CodesPerEmail = passgate.Limit{Max: 2, Window: time.Minute}
	cfg.RateLimits.CodeAttempts = 2
	mailer := passgate.NewMemoryMailer()
	svc, err := passgate.New(cfg, passgate.NewMemoryStore(), mailer)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.StartEmailLogin(ctx, "a@example.com", "1.1.1.1", ""); err != nil {
		t.Fatal(err)
	}
	_, flow, err := svc.StartEmailLogin(ctx, "a@example.com", "2.2.2.2", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.StartEmailLogin(ctx, "a@example.com", "3.3.3.3", ""); !errors.Is(err, passgate.ErrRateLimited) {
		t.Fatalf("third code for the address: %v", err)
	}
	code, _ := mailer.Last()
	if _, err := svc.FinishEmailLogin(ctx, flow, "000000", ""); !errors.Is(err, passgate.ErrInvalidCode) {
		t.Fatalf("first wrong guess: %v", err)
	}
	if _, err := svc.FinishEmailLogin(ctx, flow, "000001", ""); !errors.Is(err, passgate.ErrCodeExpired) {
		t.Fatalf("second wrong guess burns it: %v", err)
	}
	if _, err := svc.FinishEmailLogin(ctx, flow, code.Code, ""); !errors.Is(err, passgate.ErrCodeExpired) {
		t.Fatalf("burned code still works: %v", err)
	}

	bad := testConfig("https://app.example.com")
	bad.RateLimits.TOTPFailures.Max = -1
	if err := bad.Validate(); !errors.Is(err, passgate.ErrInvalidConfig) {
		t.Fatalf("negative limit accepted: %v", err)
	}
}

func TestOnlyAccountsTheApplicationCreated(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig("https://app.example.com")
	cfg.DisableAutoCreateUsers = true
	store := passgate.NewMemoryStore()
	mailer := passgate.NewMemoryMailer()
	svc, err := passgate.New(cfg, store, mailer)
	if err != nil {
		t.Fatal(err)
	}

	email, flow, err := svc.StartEmailLogin(ctx, "stranger@example.com", "1.1.1.1", "")
	if err != nil || email != "stranger@example.com" {
		t.Fatalf("unknown address: %q %v", email, err)
	}
	if _, ok := mailer.Last(); ok {
		t.Fatal("a code was sent to an unknown address")
	}
	if _, err := svc.FinishEmailLogin(ctx, flow, "123456", ""); err == nil {
		t.Fatal("unknown address signed in")
	}
	if _, err := store.UserByEmail(ctx, "stranger@example.com"); !errors.Is(err, passgate.ErrNotFound) {
		t.Fatalf("account created: %v", err)
	}

	user, err := svc.CreateUser(ctx, " Invited@Example.com ", "", true)
	if err != nil || user.Email != "invited@example.com" || user.EmailVerifiedAt == 0 {
		t.Fatalf("create: %+v %v", user, err)
	}
	_, flow, err = svc.StartEmailLogin(ctx, "invited@example.com", "1.1.1.1", "")
	if err != nil {
		t.Fatal(err)
	}
	code, ok := mailer.Last()
	if !ok {
		t.Fatal("no code for the invited address")
	}
	started, err := svc.FinishEmailLogin(ctx, flow, code.Code, "")
	if err != nil || started.User.ID != user.ID {
		t.Fatalf("invited sign-in: %v", err)
	}

	owner, err := svc.CreateUser(ctx, "", "Owner", false)
	if err != nil || owner.Username != "owner" || owner.Email != "" {
		t.Fatalf("username-only: %+v %v", owner, err)
	}
	if _, err := svc.CreateUser(ctx, "", "", false); !errors.Is(err, passgate.ErrInvalidInput) {
		t.Fatalf("no identifier: %v", err)
	}
	if _, err := svc.CreateUser(ctx, "nope", "", false); !errors.Is(err, passgate.ErrInvalidInput) {
		t.Fatalf("bad email: %v", err)
	}
	if _, err := svc.CreateUser(ctx, "invited@example.com", "", false); !errors.Is(err, passgate.ErrConflict) {
		t.Fatalf("taken email: %v", err)
	}
}
