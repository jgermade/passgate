package passgate_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	passgate "github.com/jgermade/passgate/go"
)

type countingStore struct {
	*passgate.MemoryEphemeral
	kept atomic.Int64
}

func (c *countingStore) PutNew(ctx context.Context, key string, value []byte, now, expires time.Time) (bool, error) {
	c.kept.Add(1)
	return c.MemoryEphemeral.PutNew(ctx, key, value, now, expires)
}

// Anyone can start a passkey sign-in; only one that is verified leaves anything in the store.
func TestUnverifiedPasskeySignInsKeepNothing(t *testing.T) {
	eph := &countingStore{MemoryEphemeral: passgate.NewMemoryEphemeral()}
	svc, err := passgate.New(testConfig("https://app.example.com"), passgate.NewMemoryStore(),
		passgate.NewMemoryMailer(), passgate.WithEphemeralStore(eph))
	if err != nil {
		t.Fatal(err)
	}
	_, cookie, err := svc.BeginPasskeyLogin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.FinishPasskeyLogin(t.Context(), cookie, []byte(`{}`), ""); err == nil {
		t.Fatal("signed in without a passkey")
	}
	if n := eph.kept.Load(); n != 0 {
		t.Fatalf("%d nonces kept", n)
	}
}

// A verified sign-in works once.
func TestPasskeySignInCannotBeReplayed(t *testing.T) {
	const origin = "https://app.example.com"
	ctx := t.Context()
	mailer := passgate.NewMemoryMailer()
	svc, err := passgate.New(testConfig(origin), passgate.NewMemoryStore(), mailer)
	if err != nil {
		t.Fatal(err)
	}
	_, flow, err := svc.StartEmailLogin(ctx, "alice@example.com", "203.0.113.9", "")
	if err != nil {
		t.Fatal(err)
	}
	mail, _ := mailer.Last()
	started, err := svc.FinishEmailLogin(ctx, flow, mail.Code, "")
	if err != nil {
		t.Fatal(err)
	}
	soft := newSoftAuthenticator(t)
	creation, cookie, err := svc.BeginPasskeyRegister(ctx, started.User)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := svc.FinishPasskeyRegister(ctx, started.Session, started.User, cookie, "key",
		soft.create(t, creation, origin)); err != nil {
		t.Fatal(err)
	}
	assertion, cookie, err := svc.BeginPasskeyLogin()
	if err != nil {
		t.Fatal(err)
	}
	answer := soft.get(t, assertion, origin, 0x05)
	if _, err := svc.FinishPasskeyLogin(ctx, cookie, answer, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.FinishPasskeyLogin(ctx, cookie, answer, ""); err == nil {
		t.Fatal("the same answer signed in twice")
	}
}
