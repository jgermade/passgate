package passgate_test

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	passgate "github.com/jgermade/passgate/go"
)

func TestTheApplicationHearsOfSignInsFailuresSessionsAndCredentials(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_100, 0)
	store := passgate.NewMemoryStore()
	cfg := passgate.DefaultConfig("https://app.example.com", "PassGate Test", bytes.Repeat([]byte{0xCD}, 32))
	cfg.PrimaryFactors = []passgate.Factor{passgate.FactorPassword}
	cfg.SecondFactors = []passgate.Factor{passgate.FactorTOTP}
	cfg.StepUpFactors = []passgate.Factor{passgate.FactorTOTP}
	cfg.AllowPasswordSignup = true
	cfg.RequireEmailVerification = false

	var heard []passgate.Event
	svc, err := passgate.New(cfg, store, &passgate.MemoryMailer{},
		passgate.WithClock(func() time.Time { return now }),
		passgate.WithEventHook(func(_ context.Context, e passgate.Event) { heard = append(heard, e) }))
	if err != nil {
		t.Fatal(err)
	}
	take := func() []passgate.Event { out := heard; heard = nil; return out }
	expect := func(what string, want ...passgate.Event) {
		t.Helper()
		if got := take(); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s:\n got %+v\nwant %+v", what, got, want)
		}
	}

	signup, err := svc.RegisterPassword(ctx, "dee@example.com", "", "a-long-enough-passphrase", "1.1.1.1", "", "")
	if err != nil || signup.Login == nil || signup.Login.Session == nil {
		t.Fatalf("signup: %v %+v", err, signup)
	}
	started := signup.Login.Session
	id := started.User.ID
	expect("a sign-up that signs in", passgate.Event{Kind: passgate.EventSignedIn, UserID: id, SessionID: started.Session.ID, Factors: []passgate.Factor{passgate.FactorPassword}})

	setup, _ := svc.BeginTOTPSetup(ctx, started.User)
	secret, _ := passgate.Base32Decode(setup.Secret)
	code := func() string { return passgate.TOTPAtStep(secret, now.Unix()/passgate.TOTPPeriodSecs) }
	confirmed, err := svc.ConfirmTOTPSetup(ctx, started.Session, started.User, code())
	if err != nil {
		t.Fatal(err)
	}
	_, sess, err := svc.SetPassword(ctx, confirmed.Session, started.User, "a-long-enough-passphrase", "another-long-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	changed := func(c passgate.Credential, ch passgate.CredentialChange) passgate.Event {
		return passgate.Event{Kind: passgate.EventCredentialChanged, UserID: id, Credential: c, Change: ch}
	}
	expect("TOTP added, the password changed",
		changed(passgate.CredentialTOTP, passgate.CredentialAdded),
		changed(passgate.CredentialPassword, passgate.CredentialChanged))

	_, _ = svc.LoginPassword(ctx, "dee@example.com", "wrong-passphrase-123", "1.1.1.1", "")
	_, _ = svc.LoginPassword(ctx, "nobody@example.com", "wrong-passphrase-123", "1.1.1.1", "")
	expect("a wrong password; nobody's account tells nothing", passgate.Event{Kind: passgate.EventSignInFailed, UserID: id, Factor: passgate.FactorPassword})

	out, err := svc.LoginPassword(ctx, "dee@example.com", "another-long-passphrase", "1.1.1.1", "")
	if err != nil || !out.MFARequired {
		t.Fatalf("expected a second factor: %v %+v", err, out)
	}
	if _, err := svc.FinishMFATOTP(ctx, out.MFACookie, "000000", "1.1.1.1", ""); err == nil {
		t.Fatal("a wrong code passed")
	}
	second, err := svc.FinishMFATOTP(ctx, out.MFACookie, confirmed.RecoveryCodes[0], "1.1.1.1", "")
	if err != nil {
		t.Fatal(err)
	}
	expect("a wrong code, then a recovery code",
		passgate.Event{Kind: passgate.EventSignInFailed, UserID: id, Factor: passgate.FactorTOTP},
		changed(passgate.CredentialRecoveryCode, passgate.CredentialUsed),
		passgate.Event{Kind: passgate.EventSignedIn, UserID: id, SessionID: second.Session.ID, Factors: []passgate.Factor{passgate.FactorPassword, passgate.FactorTOTP}})

	now = now.Add(30 * time.Second)
	stepped, err := svc.StepUpTOTP(ctx, second.Session, second.User, code())
	if err != nil {
		t.Fatal(err)
	}
	expect("a step-up", passgate.Event{Kind: passgate.EventSteppedUp, UserID: id, SessionID: stepped.Session.ID, Factor: passgate.FactorTOTP})

	if err := svc.RevokeSession(ctx, stepped.Session); err != nil {
		t.Fatal(err)
	}
	if n, err := svc.RevokeAllSessions(ctx, id); err != nil || n != 1 {
		t.Fatalf("revoke all: %d %v", n, err)
	}
	_ = svc.DisableTOTP(ctx, second.User)
	_ = svc.DisableTOTP(ctx, second.User) // none left: nothing to tell
	expect("signed out, the rest revoked, TOTP removed",
		passgate.Event{Kind: passgate.EventSessionEnded, UserID: id, SessionID: stepped.Session.ID, Reason: passgate.SessionSignedOut},
		passgate.Event{Kind: passgate.EventSessionEnded, UserID: id, SessionID: sess.ID, Reason: passgate.SessionRevoked},
		changed(passgate.CredentialTOTP, passgate.CredentialRemoved))

	raw, _ := json.Marshal(changed(passgate.CredentialTOTP, passgate.CredentialRemoved))
	var got map[string]any
	_ = json.Unmarshal(raw, &got)
	want := map[string]any{"event": "credential_changed", "user_id": float64(id), "credential": "totp", "change": "removed"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("json = %s", raw)
	}
}
