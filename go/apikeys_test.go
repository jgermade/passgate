package passgate_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	passgate "github.com/jgermade/passgate/go"
	"github.com/jgermade/passgate/go/sqlite"
)

func TestAPIKeysMadeUsedAndRevoked(t *testing.T) {
	sq, err := sqlite.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer sq.Close()
	for name, store := range map[string]passgate.Store{
		"memory": passgate.NewMemoryStore(),
		"sqlite": passgate.Stores{UserStore: passgate.NewMemoryStore(), CredentialStore: sq, SessionStore: sq},
	} {
		t.Run(name, func(t *testing.T) { apiKeysOn(t, store) })
	}
}

func apiKeysOn(t *testing.T, store passgate.Store) {
	ctx := context.Background()
	clk := newTestClock()
	cfg := testConfig("https://app.example.com")
	cfg.APIKeys = true
	cfg.APIKeyPrefix = "jbk_"
	var heard []passgate.Event
	svc, err := passgate.New(cfg, store, passgate.NewMemoryMailer(), passgate.WithClock(clk.Now),
		passgate.WithEventHook(func(_ context.Context, e passgate.Event) { heard = append(heard, e) }))
	if err != nil {
		t.Fatal(err)
	}
	ana, _ := store.CreateUser(ctx, "ana@example.com", "", 1, clk.Now())
	bo, _ := store.CreateUser(ctx, "bo@example.com", "", 1, clk.Now())

	key, rec, err := svc.CreateAPIKey(ctx, ana, " backup script ", []string{"library:write", "library:read"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(key, "jbk_") || len(key) < 40 || !strings.HasPrefix(key, rec.Hint) || len(rec.Hint) != 10 {
		t.Fatalf("key %q, hint %q", key, rec.Hint)
	}
	if rec.Name != "backup script" || strings.Join(rec.Scopes, ",") != "library:read,library:write" || !rec.ExpiresAt.IsZero() {
		t.Fatalf("record: %+v", rec)
	}
	if len(heard) != 1 || heard[0].Credential != passgate.CredentialAPIKey || heard[0].Change != passgate.CredentialAdded || heard[0].CredentialID != rec.ID {
		t.Fatalf("events: %+v", heard)
	}

	found, user, err := svc.AuthenticateAPIKey(ctx, key)
	if err != nil || found.ID != rec.ID || user.ID != ana.ID {
		t.Fatalf("authenticate: %+v %+v %v", found, user, err)
	}
	if !found.Allows("library:read") || found.Allows("people:write") || !found.LastUsedAt.Equal(clk.Now()) {
		t.Fatalf("scopes / use: %+v", found)
	}
	clk.Advance(30 * time.Second)
	_, _, _ = svc.AuthenticateAPIKey(ctx, key)
	if keys, _ := svc.ListAPIKeys(ctx, ana); !keys[0].LastUsedAt.Equal(clk.Now().Add(-30 * time.Second)) {
		t.Fatalf("use noted more than once a minute: %v", keys[0].LastUsedAt)
	}

	for _, bad := range []string{"jbk_nope", strings.Replace(key, "jbk_", "pgk_", 1), key + "x"} {
		if _, _, err := svc.AuthenticateAPIKey(ctx, bad); !errors.Is(err, passgate.ErrUnauthenticated) {
			t.Fatalf("%q: %v", bad, err)
		}
	}

	full, fullRec, err := svc.CreateAPIKey(ctx, ana, "phone", nil, time.Hour)
	if err != nil || !fullRec.Allows("anything") || !fullRec.ExpiresAt.Equal(clk.Now().Add(time.Hour)) {
		t.Fatalf("full: %+v %v", fullRec, err)
	}
	clk.Advance(time.Hour + time.Second)
	if _, _, err := svc.AuthenticateAPIKey(ctx, full); !errors.Is(err, passgate.ErrUnauthenticated) {
		t.Fatalf("expired: %v", err)
	}

	for _, c := range []struct {
		name   string
		scopes []string
	}{{"", nil}, {"x", []string{"Library"}}, {"x", []string{"a b"}}} {
		if _, _, err := svc.CreateAPIKey(ctx, ana, c.name, c.scopes, 0); !errors.Is(err, passgate.ErrInvalidInput) {
			t.Fatalf("%+v: %v", c, err)
		}
	}

	if err := svc.RevokeAPIKey(ctx, bo, rec.ID); !errors.Is(err, passgate.ErrNotFound) {
		t.Fatalf("another's: %v", err)
	}
	if err := svc.RevokeAPIKey(ctx, ana, rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.AuthenticateAPIKey(ctx, key); !errors.Is(err, passgate.ErrUnauthenticated) {
		t.Fatalf("revoked: %v", err)
	}
	if keys, _ := svc.ListAPIKeys(ctx, ana); len(keys) != 1 {
		t.Fatalf("left: %d", len(keys))
	}

	boKey, _, _ := svc.CreateAPIKey(ctx, bo, "cli", nil, 0)
	if err := svc.ForgetUser(ctx, bo.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.AuthenticateAPIKey(ctx, boKey); err == nil {
		t.Fatal("a forgotten user's key still works")
	}

	off := testConfig("https://app.example.com")
	off.APIKeyPrefix = "jbk_"
	plain, _ := passgate.New(off, store, passgate.NewMemoryMailer())
	if _, _, err := plain.CreateAPIKey(ctx, ana, "x", nil, 0); !errors.Is(err, passgate.ErrNotFound) {
		t.Fatalf("off: %v", err)
	}
	live, _, _ := svc.CreateAPIKey(ctx, ana, "live", nil, 0)
	if _, _, err := plain.AuthenticateAPIKey(ctx, live); err == nil {
		t.Fatal("a key works with API keys off")
	}
}

func TestAPIKeyPrefixIsChecked(t *testing.T) {
	for _, bad := range []string{"Bad_", "a-b", "seventeen_chars__"} {
		cfg := testConfig("https://app.example.com")
		cfg.APIKeyPrefix = bad
		if err := cfg.Validate(); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	cfg := testConfig("https://app.example.com")
	if err := cfg.Validate(); err != nil || cfg.APIKeyPrefix != "pgk_" {
		t.Fatalf("default: %q %v", cfg.APIKeyPrefix, err)
	}
}

func TestAPIKeysOverHTTP(t *testing.T) {
	const origin = "https://app.example.com"
	mailer := passgate.NewMemoryMailer()
	cfg := testConfig(origin)
	cfg.APIKeys = true
	svc, err := passgate.New(cfg, passgate.NewMemoryStore(), mailer)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/", svc.Handler())
	mux.Handle("GET /v1/songs", svc.RequireAPIKey(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k := passgate.CurrentAPIKey(r)
		if !k.Key.Allows("songs:read") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"for": k.User.Email, "key": k.Key.Name})
	})))
	var cookies []*http.Cookie
	csrf := ""
	do := func(method, path, body string, headers map[string]string, jar bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		if jar {
			if csrf != "" {
				req.Header.Set("X-CSRF-Token", csrf)
			}
			for _, c := range cookies {
				req.AddCookie(c)
			}
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if jar {
			cookies = append(cookies, rec.Result().Cookies()...)
		}
		return rec
	}
	do("POST", "/api/login/email", `{"email":"ana@example.com"}`, nil, true)
	code, _ := mailer.Last()
	rec := do("POST", "/api/login/code", `{"code":"`+code.Code+`"}`, nil, true)
	var login struct {
		CSRF string `json:"csrf"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &login)
	csrf = login.CSRF

	var made struct {
		Key    string                `json:"key"`
		APIKey passgate.APIKeyRecord `json:"api_key"`
	}
	rec = do("POST", "/api/account/api-keys", `{"name":"backup","scopes":["songs:read"]}`, nil, true)
	if rec.Code != http.StatusCreated || json.Unmarshal(rec.Body.Bytes(), &made) != nil || !strings.HasPrefix(made.Key, "pgk_") {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	key, id := made.Key, made.APIKey.ID
	rec = do("POST", "/api/account/api-keys", `{"name":"other","scopes":["people:read"],"expires_in_days":30}`, nil, true)
	_ = json.Unmarshal(rec.Body.Bytes(), &made)
	other := made.Key
	if rec.Code != http.StatusCreated || made.APIKey.ExpiresAt.IsZero() {
		t.Fatalf("create other: %d %s", rec.Code, rec.Body)
	}

	rec = do("GET", "/api/account/api-keys", "", nil, true)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), key) || strings.Count(rec.Body.String(), `"hint"`) != 2 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}

	check := func(what string, headers map[string]string, want int) {
		t.Helper()
		if rec := do("GET", "/v1/songs", "", headers, false); rec.Code != want {
			t.Fatalf("%s: %d %s", what, rec.Code, rec.Body)
		}
	}
	check("X-API-Key", map[string]string{"X-API-Key": key}, http.StatusOK)
	check("bearer", map[string]string{"Authorization": "Bearer " + key}, http.StatusOK)
	check("out of its scopes", map[string]string{"X-API-Key": other}, http.StatusForbidden)
	check("none", nil, http.StatusUnauthorized)
	check("wrong", map[string]string{"X-API-Key": "pgk_wrong"}, http.StatusUnauthorized)
	if rec := do("GET", "/api/account", "", map[string]string{"X-API-Key": key}, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a key opened the account: %d", rec.Code)
	}

	if rec := do("DELETE", "/api/account/api-keys/"+strconv.FormatInt(id, 10), "", nil, true); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	check("revoked", map[string]string{"X-API-Key": key}, http.StatusUnauthorized)
}
