package passgate_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	passgate "github.com/jgermade/passgate/go"
)

// A native client signs in by email code without cookies or Origin, gets a bearer
// token, uses it on protected routes without CSRF, and signs out; tokens are not
// taken across transports, and without BearerSessions nothing changes.
func TestBearerTransport(t *testing.T) {
	const origin = "https://app.example.com"
	newService := func(bearer bool) (*passgate.Service, *passgate.MemoryMailer) {
		cfg := testConfig(origin)
		cfg.BearerSessions = bearer
		mailer := passgate.NewMemoryMailer()
		svc, err := passgate.New(cfg, passgate.NewMemoryStore(), mailer, passgate.WithClock(newTestClock().Now))
		if err != nil {
			t.Fatal(err)
		}
		return svc, mailer
	}
	do := func(h http.Handler, method, path string, body string, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	native := map[string]string{passgate.TransportHeader: "bearer"}

	// Off: the header claims nothing; a cross-origin sign-in is still blocked.
	off, _ := newService(false)
	if rec := do(off.Handler(), "POST", "/api/login/email", `{"email":"a@example.com"}`, native); rec.Code != http.StatusForbidden {
		t.Fatalf("bearer off, no Origin: %d", rec.Code)
	}

	svc, mailer := newService(true)
	h := svc.Handler()

	// The flow's state comes back as a header, not a cookie.
	rec := do(h, "POST", "/api/login/email", `{"email":"a@example.com"}`, native)
	if rec.Code != http.StatusOK {
		t.Fatalf("email login: %d %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Values("Set-Cookie"); len(got) > 0 {
		t.Fatalf("cookies set for a native client: %v", got)
	}
	flow := rec.Header().Get(passgate.FlowHeader)
	if !strings.Contains(flow, "-email=") {
		t.Fatalf("no flow header: %q", flow)
	}

	// The code completes it: a bearer token in the body, no csrf, no cookie, no DBSC.
	code, _ := mailer.Last()
	rec = do(h, "POST", "/api/login/code", `{"code":"`+code.Code+`"}`, map[string]string{passgate.TransportHeader: "bearer", passgate.FlowHeader: flow})
	if rec.Code != http.StatusOK {
		t.Fatalf("code login: %d %s", rec.Code, rec.Body)
	}
	var started map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &started); err != nil {
		t.Fatal(err)
	}
	token, _ := started["token"].(string)
	if token == "" || started["expires_at"] == nil || started["csrf"] != nil || started["user"] == nil {
		t.Fatalf("bearer body: %v", started)
	}
	if len(rec.Header().Values("Set-Cookie")) > 0 || rec.Header().Get("Secure-Session-Registration") != "" || rec.Header().Get("X-CSRF-Token") != "" {
		t.Fatalf("browser headers on a bearer login: %v", rec.Header())
	}
	if !strings.HasSuffix(rec.Header().Get(passgate.FlowHeader), "-email=") {
		t.Fatalf("the email flow not cleared: %q", rec.Header().Get(passgate.FlowHeader))
	}

	bearer := map[string]string{"Authorization": "Bearer " + token}
	if rec := do(h, "GET", "/api/account", "", bearer); rec.Code != http.StatusOK {
		t.Fatalf("account with the token: %d %s", rec.Code, rec.Body)
	}
	if rec := do(h, "POST", "/api/account/passkeys/options", "", bearer); rec.Code != http.StatusOK {
		t.Fatalf("state change with the token, no CSRF or Origin: %d %s", rec.Code, rec.Body)
	}

	// The token is not a cookie.
	names := testConfig(origin).CookieNames()
	if rec := do(h, "GET", "/api/account", "", map[string]string{"Cookie": names.Session + "=" + token}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bearer token taken as a cookie: %d", rec.Code)
	}

	// A browser's session token is not a bearer token.
	rec = do(h, "POST", "/api/login/email", `{"email":"b@example.com"}`, map[string]string{"Origin": origin})
	var emailCookie string
	for _, c := range rec.Result().Cookies() {
		emailCookie = c.Name + "=" + c.Value
	}
	code, _ = mailer.Last()
	rec = do(h, "POST", "/api/login/code", `{"code":"`+code.Code+`"}`, map[string]string{"Origin": origin, "Cookie": emailCookie})
	var cookieToken string
	for _, c := range rec.Result().Cookies() {
		if c.Name == names.Session {
			cookieToken = c.Value
		}
	}
	if cookieToken == "" {
		t.Fatalf("browser login: %d %s", rec.Code, rec.Body)
	}
	if rec := do(h, "GET", "/api/account", "", map[string]string{"Authorization": "Bearer " + cookieToken}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("cookie token taken as bearer: %d", rec.Code)
	}

	// Signing out revokes the token.
	if rec := do(h, "POST", "/api/logout", "", bearer); rec.Code != http.StatusNoContent {
		t.Fatalf("logout: %d %s", rec.Code, rec.Body)
	}
	if rec := do(h, "GET", "/api/account", "", bearer); rec.Code != http.StatusUnauthorized {
		t.Fatalf("token after logout: %d", rec.Code)
	}
}
