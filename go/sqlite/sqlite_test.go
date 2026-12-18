package sqlite_test

import (
	"context"
	"errors"
	"testing"
	"time"

	passgate "github.com/jgermade/passgate/go"
	"github.com/jgermade/passgate/go/sqlite"
)

func TestSQLiteStoreSessionLifecycleAndGraceWindow(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Now().Truncate(time.Second)
	u, err := st.EnsureUser(ctx, "Alice@Example.com", now)
	if err != nil || u.Email != "alice@example.com" || len(u.WebAuthnID) != 32 {
		t.Fatalf("EnsureUser = %+v, %v", u, err)
	}

	// Unbound session extends on activity and expires on inactivity.
	tok, sess, err := st.CreateSession(ctx, u.ID, now, 10*time.Minute, time.Hour, 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(6 * time.Minute)
	newExp, updated, err := st.ExtendUnboundSession(ctx, sess.ID, now, 10*time.Minute, time.Hour)
	if err != nil || !updated || !newExp.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("ExtendUnboundSession = %v, %v, %v", newExp, updated, err)
	}
	now = now.Add(11 * time.Minute)
	if _, _, err := st.SessionByToken(ctx, tok, now); !errors.Is(err, passgate.ErrNotFound) {
		t.Fatalf("idle unbound session survived: %v", err)
	}

	// DBSC bind + 30s grace window + proactive refresh + privilege rotation + disable cascade.
	tok2, sess2, err := st.CreateSession(ctx, u.ID, now, 10*time.Minute, time.Hour, 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pub := []byte(`{"kty":"EC","crv":"P-256","x":"AA","y":"BB"}`)
	boundTok, bound, err := st.BindSessionDBSC(ctx, sess2.ID, "ES256", pub, now, 10*time.Minute, time.Hour)
	if err != nil || !bound.DeviceBound() {
		t.Fatalf("BindSessionDBSC = %+v, %v", bound, err)
	}
	if prev, _, err := st.SessionByToken(ctx, tok2, now); err != nil || !prev.PrevTokenUsed {
		t.Fatalf("pre-bind grace failed: %+v, %v", prev, err)
	}
	now = now.Add(31 * time.Second)
	if _, _, err := st.SessionByToken(ctx, tok2, now); !errors.Is(err, passgate.ErrNotFound) {
		t.Fatalf("pre-bind token survived grace window: %v", err)
	}
	if _, updated, err := st.ExtendUnboundSession(ctx, bound.ID, now, 10*time.Minute, time.Hour); err != nil || updated {
		t.Fatalf("ExtendUnboundSession modified DBSC session: updated=%v err=%v", updated, err)
	}

	rotTok, rotated, err := st.RotateSession(ctx, bound.ID, now, 10*time.Minute, time.Hour)
	if err != nil || rotated.ID == bound.ID || rotated.DBSCID != bound.DBSCID {
		t.Fatalf("RotateSession = %+v, %v", rotated, err)
	}
	if _, _, err := st.SessionByToken(ctx, boundTok, now); !errors.Is(err, passgate.ErrNotFound) {
		t.Fatalf("pre-rotation token survived privilege elevation: %v", err)
	}

	now = now.Add(8 * time.Minute)
	refTok, _, err := st.RefreshSessionDBSC(ctx, rotated.ID, now, 10*time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if prev, _, err := st.SessionByToken(ctx, rotTok, now); err != nil || !prev.PrevTokenUsed {
		t.Fatalf("proactive refresh grace failed: %+v, %v", prev, err)
	}
	if _, _, err := st.SessionByToken(ctx, refTok, now); err != nil {
		t.Fatalf("refreshed token invalid: %v", err)
	}

	// Disabling user immediately deletes sessions & DBSC keys.
	if err := st.SetUserDisabled(ctx, u.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.SessionByDBSCID(ctx, bound.DBSCID, now); !errors.Is(err, passgate.ErrNotFound) {
		t.Fatalf("DBSC session survived user disable: %v", err)
	}
}
