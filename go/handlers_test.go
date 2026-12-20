package passgate_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	passgate "github.com/jgermade/passgate/go"
)

// The endpoints mounted by hand, at paths of the application's own, on a mux
// without method patterns or path values (as another router would): guards
// still in place, the flow working, the passkey ID read from the last segment.
func TestHandlersOnAnyRouter(t *testing.T) {
	const origin = "https://app.example.com"
	mailer := passgate.NewMemoryMailer()
	svc, err := passgate.New(testConfig(origin), passgate.NewMemoryStore(), mailer, passgate.WithClock(newTestClock().Now))
	if err != nil {
		t.Fatal(err)
	}

	h := svc.Handlers()
	v := reflect.ValueOf(h)
	for i := 0; i < v.NumField(); i++ {
		if v.Field(i).IsNil() {
			t.Fatalf("Handlers.%s is nil", v.Type().Field(i).Name)
		}
	}
	if got, want := len(svc.Routes()), v.NumField(); got != want {
		t.Fatalf("Routes lists %d endpoints, Handlers has %d", got, want)
	}

	mux := http.NewServeMux()
	mux.Handle("/auth/email", h.EmailLogin)
	mux.Handle("/auth/code", h.CodeLogin)
	mux.Handle("/auth/me", h.Account)
	mux.Handle("/auth/passkeys/", h.DeletePasskey)

	var cookies []*http.Cookie
	do := func(method, path, from string, body []byte, csrf string) (*http.Response, []byte) {
		t.Helper()
		req := httptest.NewRequest(method, origin+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", from)
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		resp := rec.Result()
		cookies = append(cookies, resp.Cookies()...)
		return resp, rec.Body.Bytes()
	}

	if resp, _ := do("POST", "/auth/email", "https://evil.example", []byte(`{"email":"a@example.com"}`), ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin sign-in not blocked: %d", resp.StatusCode)
	}
	if resp, _ := do("GET", "/auth/me", origin, nil, ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("account without a session: %d", resp.StatusCode)
	}

	if resp, body := do("POST", "/auth/email", origin, []byte(`{"email":"a@example.com"}`), ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("email login: %d %s", resp.StatusCode, body)
	}
	code, _ := mailer.Last()
	resp, body := do("POST", "/auth/code", origin, []byte(`{"code":"`+code.Code+`"}`), "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("code login: %d %s", resp.StatusCode, body)
	}
	var started struct {
		CSRF string `json:"csrf"`
	}
	_ = json.Unmarshal(body, &started)
	if resp, body := do("GET", "/auth/me", origin, nil, ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("account: %d %s", resp.StatusCode, body)
	}

	if resp, body := do("DELETE", "/auth/passkeys/abc", origin, nil, started.CSRF); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad passkey ID: %d %s", resp.StatusCode, body)
	}
	if resp, body := do("DELETE", "/auth/passkeys/42", origin, nil, started.CSRF); resp.StatusCode == http.StatusBadRequest || resp.StatusCode < 400 {
		t.Fatalf("unknown passkey 42 from the last segment: %d %s", resp.StatusCode, body)
	}
}
