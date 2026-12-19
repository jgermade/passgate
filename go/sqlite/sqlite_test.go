package sqlite_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	passgate "github.com/jgermade/passgate/go"
	"github.com/jgermade/passgate/go/sqlite"
	_ "modernc.org/sqlite"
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
	tok, sess, err := st.CreateSession(ctx, u.ID, now, 10*time.Minute, time.Hour, 12*time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(6 * time.Minute)
	newExp, updated, err := st.ExtendUnboundSession(ctx, sess.ID, now, 10*time.Minute, time.Hour)
	if err != nil || !updated || !newExp.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("ExtendUnboundSession = %v, %v, %v", newExp, updated, err)
	}
	now = now.Add(11 * time.Minute)
	if _, err := st.SessionByToken(ctx, tok, now); !errors.Is(err, passgate.ErrNotFound) {
		t.Fatalf("idle unbound session survived: %v", err)
	}

	// DBSC bind + 30s grace window + proactive refresh + privilege rotation + disable cascade.
	tok2, sess2, err := st.CreateSession(ctx, u.ID, now, 10*time.Minute, time.Hour, 12*time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	pub := []byte(`{"kty":"EC","crv":"P-256","x":"AA","y":"BB"}`)
	boundTok, bound, err := st.BindSessionDBSC(ctx, sess2.ID, "ES256", pub, now, 10*time.Minute, time.Hour)
	if err != nil || !bound.DeviceBound() {
		t.Fatalf("BindSessionDBSC = %+v, %v", bound, err)
	}
	if prev, err := st.SessionByToken(ctx, tok2, now); err != nil || !prev.PrevTokenUsed {
		t.Fatalf("pre-bind grace failed: %+v, %v", prev, err)
	}
	now = now.Add(31 * time.Second)
	if _, err := st.SessionByToken(ctx, tok2, now); !errors.Is(err, passgate.ErrNotFound) {
		t.Fatalf("pre-bind token survived grace window: %v", err)
	}
	if _, updated, err := st.ExtendUnboundSession(ctx, bound.ID, now, 10*time.Minute, time.Hour); err != nil || updated {
		t.Fatalf("ExtendUnboundSession modified DBSC session: updated=%v err=%v", updated, err)
	}

	rotTok, rotated, err := st.RotateSession(ctx, bound.ID, now, 10*time.Minute, time.Hour)
	if err != nil || rotated.ID == bound.ID || rotated.DBSCID != bound.DBSCID {
		t.Fatalf("RotateSession = %+v, %v", rotated, err)
	}
	if _, err := st.SessionByToken(ctx, boundTok, now); !errors.Is(err, passgate.ErrNotFound) {
		t.Fatalf("pre-rotation token survived privilege elevation: %v", err)
	}

	now = now.Add(8 * time.Minute)
	refTok, _, err := st.RefreshSessionDBSC(ctx, rotated.ID, now, 10*time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if prev, err := st.SessionByToken(ctx, rotTok, now); err != nil || !prev.PrevTokenUsed {
		t.Fatalf("proactive refresh grace failed: %+v, %v", prev, err)
	}
	if _, err := st.SessionByToken(ctx, refTok, now); err != nil {
		t.Fatalf("refreshed token invalid: %v", err)
	}

	// Revoking a user's sessions (Service.SetUserDisabled does) deletes DBSC keys too.
	if n, err := st.DeleteUserSessions(ctx, u.ID); err != nil || n == 0 {
		t.Fatalf("delete user sessions: %d, %v", n, err)
	}
	if _, err := st.SessionByDBSCID(ctx, bound.DBSCID, now); !errors.Is(err, passgate.ErrNotFound) {
		t.Fatalf("DBSC session survived revocation: %v", err)
	}
}

func TestSQLiteInTheApplicationsDatabase(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", "file::memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlite.New(ctx, db, "auth-"); err == nil {
		t.Fatal("a prefix with a dash was taken")
	}
	st, err := sqlite.New(ctx, db, "auth_")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	u, err := st.EnsureUser(ctx, "host@example.com", now)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateSession(ctx, u.ID, now, 10*time.Minute, time.Hour, 12*time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	if sess, err := st.SessionByToken(ctx, tok, now); err != nil || !sess.Bearer {
		t.Fatalf("session = %+v, %v", sess, err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("the application's users table was touched: %d, %v", n, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM auth_migrations`).Scan(&n); err != nil || n != 6 {
		t.Fatalf("migrations recorded = %d, %v", n, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.Ping(); err != nil {
		t.Fatalf("Close closed the application's database: %v", err)
	}
	// Opened again, nothing is migrated twice.
	if _, err := sqlite.New(ctx, db, "auth_"); err != nil {
		t.Fatal(err)
	}
}

func TestSQLiteLegacyDatabaseTakenUp(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", "file::memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	// A database from before the migrations table, its schema counted by PRAGMA user_version.
	st, err := sqlite.New(ctx, db, "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	u, err := st.EnsureUser(ctx, "old@example.com", now)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`DROP TABLE migrations`,
		`PRAGMA user_version = 6`, // the schema it holds: every migration
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	st, err = sqlite.New(ctx, db, "")
	if err != nil {
		t.Fatalf("legacy take-up: %v", err)
	}
	if got, err := st.UserByID(ctx, u.ID); err != nil || got.Email != "old@example.com" {
		t.Fatalf("user after take-up = %+v, %v", got, err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM migrations`).Scan(&n); err != nil || n != 6 {
		t.Fatalf("migrations recorded = %d, %v", n, err)
	}
}

func TestSQLiteSessionsByUser(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", "file::memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	st, err := sqlite.New(ctx, db, "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	u, err := st.EnsureUser(ctx, "a@example.com", now)
	if err != nil {
		t.Fatal(err)
	}
	_, first, _ := st.CreateSession(ctx, u.ID, now, 10*time.Minute, time.Hour, 24*time.Hour, false)
	_, second, _ := st.CreateSession(ctx, u.ID, now.Add(time.Second), 10*time.Minute, time.Hour, 24*time.Hour, false)
	if err := st.SetSessionClient(ctx, first.ID, "203.0.113.9", "Laptop/1.0"); err != nil {
		t.Fatal(err)
	}
	if err := st.TouchSessionIdle(ctx, first.ID, now.Add(2*time.Minute), time.Hour); err != nil {
		t.Fatal(err)
	}
	list, err := st.SessionsByUser(ctx, u.ID, now.Add(2*time.Minute))
	if err != nil || len(list) != 2 || list[0].ID != second.ID || list[1].ID != first.ID {
		t.Fatalf("sessions = %+v, %v", list, err)
	}
	if got := list[1]; got.ClientIP != "203.0.113.9" || got.UserAgent != "Laptop/1.0" || !got.LastUsedAt.Equal(now.Add(2*time.Minute)) {
		t.Fatalf("first session = %+v", got)
	}
	if list, _ := st.SessionsByUser(ctx, u.ID, now.Add(11*time.Minute)); len(list) != 0 {
		t.Fatalf("expired sessions listed: %d", len(list))
	}
}
