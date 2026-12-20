package passgate_test

import (
	"context"
	"errors"
	"testing"
	"time"

	passgate "github.com/jgermade/passgate/go"
	"github.com/jgermade/passgate/go/sqlite"
)

func ephemeralBehaves(t *testing.T, e passgate.EphemeralStore) {
	t.Helper()
	ctx := context.Background()
	at := func(s int64) time.Time { return time.Unix(1_700_000_000+s, 0) }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	take := func(key string, now int64) (string, bool) {
		t.Helper()
		v, ok, err := e.Take(ctx, key, at(now))
		must(err)
		return string(v), ok
	}

	// Values: replaced by Put, kept once by PutNew, taken once, gone when expired.
	must(e.Put(ctx, "a", []byte("1"), at(0), at(100)))
	must(e.Put(ctx, "a", []byte("2"), at(0), at(100)))
	if kept, err := e.PutNew(ctx, "a", []byte("3"), at(50), at(100)); err != nil || kept {
		t.Fatalf("PutNew over a live value: %v %v", kept, err)
	}
	if v, ok := take("a", 50); !ok || v != "2" {
		t.Fatalf("take: %q %v", v, ok)
	}
	if _, ok := take("a", 50); ok {
		t.Fatal("taken twice")
	}
	must(e.Put(ctx, "b", []byte("1"), at(0), at(100)))
	if _, ok := take("b", 100); ok {
		t.Fatal("expired value taken")
	}
	must(e.Put(ctx, "c", []byte("1"), at(0), at(100)))
	if kept, err := e.PutNew(ctx, "c", []byte("2"), at(100), at(200)); err != nil || !kept {
		t.Fatalf("an expired key is free: %v %v", kept, err)
	}

	// Hits: counted up to max over a sliding window, cleared.
	hit := func(now int64) bool {
		t.Helper()
		ok, err := e.Hit(ctx, "h", at(now), time.Minute, 2)
		must(err)
		return ok
	}
	hits := func(now int64) int {
		t.Helper()
		n, err := e.Hits(ctx, "h", at(now), time.Minute)
		must(err)
		return n
	}
	if !hit(10) || !hit(20) || hit(30) {
		t.Fatal("two hits a minute")
	}
	if hits(30) != 2 || hits(75) != 1 {
		t.Fatalf("hits: %d then %d", hits(30), hits(75))
	}
	if !hit(75) {
		t.Fatal("the first slid out")
	}
	must(e.Put(ctx, "h", []byte("v"), at(0), at(1000)))
	must(e.Clear(ctx, "h"))
	if _, ok := take("h", 75); ok || hits(75) != 0 {
		t.Fatal("not cleared")
	}
}

func TestEphemeralMemoryAndSQLiteBehaveAlike(t *testing.T) {
	ephemeralBehaves(t, passgate.NewMemoryEphemeral())
	sq, err := sqlite.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	ephemeralBehaves(t, sq)
}

func TestTwoInstancesShareCodesLimitsAndStepUps(t *testing.T) {
	ctx := context.Background()
	sq, err := sqlite.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	// Users are the application's (in memory here); sessions and the short-lived state in one
	// SQLite database both instances use.
	users := passgate.NewMemoryStore()
	store := passgate.Stores{UserStore: users, CredentialStore: sq, SessionStore: sq}
	mailer := passgate.NewMemoryMailer()
	clk := newTestClock()
	cfg := testConfig("https://app.example.com")
	cfg.StepUpFactors = []passgate.Factor{passgate.FactorEmailOTP}
	cfg.RateLimits.CodesPerEmail = passgate.Limit{Max: 2, Window: time.Minute}
	instance := func() *passgate.Service {
		svc, err := passgate.New(cfg, store, mailer, passgate.WithClock(clk.Now), passgate.WithEphemeralStore(sq))
		if err != nil {
			t.Fatal(err)
		}
		return svc
	}
	a, b := instance(), instance()
	if _, err := users.CreateUser(ctx, "ana@example.com", "", 1, clk.Now()); err != nil {
		t.Fatal(err)
	}

	// A code asked of one instance is checked by the other, once.
	_, flow, err := a.StartEmailLogin(ctx, "ana@example.com", "1.1.1.1", "")
	if err != nil {
		t.Fatal(err)
	}
	sent, _ := mailer.Last()
	if _, err := b.FinishEmailLogin(ctx, flow, "000000", ""); !errors.Is(err, passgate.ErrInvalidCode) {
		t.Fatalf("wrong code: %v", err)
	}
	started, err := b.FinishEmailLogin(ctx, flow, sent.Code, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.FinishEmailLogin(ctx, flow, sent.Code, ""); err == nil {
		t.Fatal("a code used twice")
	}

	// The limit on codes per address is counted across both: two, then none.
	if _, _, err := b.StartEmailLogin(ctx, "ana@example.com", "2.2.2.2", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.StartEmailLogin(ctx, "ana@example.com", "3.3.3.3", ""); !errors.Is(err, passgate.ErrRateLimited) {
		t.Fatalf("third code in a minute: %v", err)
	}

	// A step-up granted by one instance is accepted by the other, once.
	clk.Advance(61 * time.Second)
	_, stepFlow, err := a.StartStepUpEmail(ctx, started.Session, started.User, "4.4.4.4", "")
	if err != nil {
		t.Fatal(err)
	}
	sent, _ = mailer.Last()
	res, err := b.FinishStepUpEmail(ctx, started.Session, started.User, stepFlow, sent.Code)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.VerifyStepUp(ctx, res.Session, started.User, res.StepUpToken); err != nil {
		t.Fatalf("token refused: %v", err)
	}
	if err := b.VerifyStepUp(ctx, res.Session, started.User, res.StepUpToken); err == nil {
		t.Fatal("token used twice")
	}
}
