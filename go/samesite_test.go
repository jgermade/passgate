package passgate_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	passgate "github.com/jgermade/passgate/go"
)

// SameSiteStrict covers the cookies and DBSC's instructions, which have to describe the session
// cookie exactly.
func TestStrictCookies(t *testing.T) {
	for _, strict := range []bool{false, true} {
		want := "SameSite=Lax"
		if strict {
			want = "SameSite=Strict"
		}
		cfg := testConfig("https://app.example.com")
		cfg.SameSiteStrict = strict
		svc, err := passgate.New(cfg, passgate.NewMemoryStore(), passgate.NewMemoryMailer())
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/login/email", strings.NewReader(`{"email":"alice@example.com"}`))
		req.Header.Set("Origin", "https://app.example.com")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		svc.Handler().ServeHTTP(rec, req)
		cookies := rec.Header().Values("Set-Cookie")
		if len(cookies) == 0 {
			t.Fatalf("no cookie: %d %s", rec.Code, rec.Body)
		}
		for _, cookie := range cookies {
			if !strings.Contains(cookie, want) {
				t.Errorf("strict=%v: %s", strict, cookie)
			}
		}
		got := passgate.ActiveDBSCInstructions(cfg, &passgate.Session{}).Credentials[0].Attributes
		if got != "HttpOnly; Secure; "+want+"; Path=/" {
			t.Errorf("strict=%v: DBSC attributes %q", strict, got)
		}
	}
}
