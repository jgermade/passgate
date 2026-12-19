package passgate_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	passgate "github.com/jgermade/passgate/go"
	"github.com/jgermade/passgate/go/sqlite"
)

func TestEmailChangesOnlyOnceTheNewAddressConfirms(t *testing.T) {
	ctx := context.Background()
	store := passgate.NewMemoryStore()
	mailer := passgate.NewMemoryMailer()
	svc, err := passgate.New(testConfig("https://app.example.com"), store, mailer)
	if err != nil {
		t.Fatal(err)
	}
	user, err := svc.CreateUser(ctx, "old@example.com", "", true)
	if err != nil {
		t.Fatal(err)
	}
	taken, err := svc.CreateUser(ctx, "taken@example.com", "", true)
	if err != nil {
		t.Fatal(err)
	}
	started, err := svc.StartSession(ctx, user, "")
	if err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"nope", "Old@Example.com"} {
		if _, _, err := svc.StartEmailChange(ctx, user, bad, "1.1.1.1", ""); !errors.Is(err, passgate.ErrInvalidInput) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	if _, _, err := svc.StartEmailChange(ctx, user, "taken@example.com", "1.1.1.1", ""); !errors.Is(err, passgate.ErrConflict) {
		t.Fatalf("taken: %v", err)
	}
	if _, ok := mailer.Last(); ok {
		t.Fatal("a code went out for a refused address")
	}

	email, flow, err := svc.StartEmailChange(ctx, user, " New@Example.com ", "1.1.1.1", "es")
	if err != nil || email != "new@example.com" {
		t.Fatalf("start: %q %v", email, err)
	}
	sent, _ := mailer.Last()
	if sent.To != "new@example.com" || sent.Purpose != passgate.PurposeChangeEmail || sent.Locale != "es" || sent.UserID != user.ID {
		t.Fatalf("code: %+v", sent)
	}
	if u, _ := store.UserByID(ctx, user.ID); u.Email != "old@example.com" {
		t.Fatal("the address changed before the code came back")
	}
	if _, _, _, err := svc.FinishEmailChange(ctx, started.Session, taken, flow, sent.Code); !errors.Is(err, passgate.ErrCodeExpired) {
		t.Fatalf("another account's flow: %v", err)
	}
	if _, _, _, err := svc.FinishEmailChange(ctx, started.Session, user, flow, "000000"); !errors.Is(err, passgate.ErrInvalidCode) {
		t.Fatalf("wrong code: %v", err)
	}
	token, rotated, updated, err := svc.FinishEmailChange(ctx, started.Session, user, flow, sent.Code)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Email != "new@example.com" || updated.EmailVerifiedAt == 0 || rotated.ID == started.Session.ID {
		t.Fatalf("finish: %+v %+v", updated, rotated)
	}
	if _, _, err := svc.AuthenticateCookie(ctx, token); err != nil {
		t.Fatalf("new session: %v", err)
	}
	if _, _, err := svc.AuthenticateCookie(ctx, started.CookieToken); err == nil {
		t.Fatal("the old session still works")
	}
	if _, err := store.SetUserEmail(ctx, user.ID, "taken@example.com", 1); !errors.Is(err, passgate.ErrConflict) {
		t.Fatalf("store conflict: %v", err)
	}
}

func TestSQLiteSetUserEmail(t *testing.T) {
	ctx := context.Background()
	store, err := sqlite.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	a, _ := store.CreateUser(ctx, "ana@example.com", "", "", 1, time.Now())
	b, _ := store.CreateUser(ctx, "bo@example.com", "", "", 1, time.Now())
	moved, err := store.SetUserEmail(ctx, a.ID, "Ana@New.example", 5)
	if err != nil || moved.Email != "ana@new.example" || moved.EmailVerifiedAt != 5 {
		t.Fatalf("moved: %+v %v", moved, err)
	}
	if _, err := store.SetUserEmail(ctx, b.ID, "ana@new.example", 6); !errors.Is(err, passgate.ErrConflict) {
		t.Fatalf("conflict: %v", err)
	}
}

func TestEmailChangeOverHTTP(t *testing.T) {
	const origin = "https://app.example.com"
	mailer := passgate.NewMemoryMailer()
	svc, err := passgate.New(testConfig(origin), passgate.NewMemoryStore(), mailer)
	if err != nil {
		t.Fatal(err)
	}
	h := svc.Handler()
	jar := map[string]string{}
	csrf := ""
	do := func(path, body string) (*httptest.ResponseRecorder, map[string]any) {
		t.Helper()
		req := httptest.NewRequest("POST", origin+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.Header.Set("Accept-Language", "ca-ES,ca;q=0.9")
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		for k, v := range jar {
			req.AddCookie(&http.Cookie{Name: k, Value: v})
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		for _, c := range rec.Result().Cookies() {
			if c.MaxAge < 0 || c.Value == "" {
				delete(jar, c.Name)
			} else {
				jar[c.Name] = c.Value
			}
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec, out
	}
	do("/api/login/email", `{"email":"ana@example.com"}`)
	code, _ := mailer.Last()
	rec, body := do("/api/login/code", `{"code":"`+code.Code+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign in: %d %s", rec.Code, rec.Body)
	}
	csrf = body["csrf"].(string)

	// No passkey or TOTP yet, so step-up has nothing to ask for.
	rec, body = do("/api/account/email", `{"email":"ana@new.example"}`)
	if rec.Code != http.StatusOK || body["email"] != "ana@new.example" {
		t.Fatalf("start: %d %s", rec.Code, rec.Body)
	}
	if _, ok := jar["__Host-passgate-newemail"]; !ok {
		t.Fatalf("no flow cookie: %v", jar)
	}
	sent, _ := mailer.Last()
	if sent.Purpose != passgate.PurposeChangeEmail || sent.Locale != "ca-ES" {
		t.Fatalf("code: %+v", sent)
	}
	rec, body = do("/api/account/email/verify", `{"code":"`+sent.Code+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify: %d %s", rec.Code, rec.Body)
	}
	if u, _ := body["user"].(map[string]any); u["email"] != "ana@new.example" || body["csrf"] == csrf {
		t.Fatalf("verify body: %s", rec.Body)
	}
	if _, ok := jar["__Host-passgate-newemail"]; ok {
		t.Fatal("flow cookie kept")
	}
}
