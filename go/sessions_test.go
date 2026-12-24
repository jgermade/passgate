package passgate_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	passgate "github.com/jgermade/passgate/go"
)

// A user signed in on two devices lists both (where from, which is this one),
// signs the other out, and cannot touch another user's session.
func TestSessionsListedAndRevoked(t *testing.T) {
	const origin = "https://app.example.com"
	mailer := passgate.NewMemoryMailer()
	svc, err := passgate.New(testConfig(origin), passgate.NewMemoryStore(), mailer)
	if err != nil {
		t.Fatal(err)
	}
	h := svc.Handler()
	type device struct {
		cookies []*http.Cookie
		csrf    string
		ua      string
	}
	do := func(d *device, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.Header.Set("User-Agent", d.ua)
		req.RemoteAddr = "127.0.0.1:4711"
		req.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.9")
		if d.csrf != "" {
			req.Header.Set("X-CSRF-Token", d.csrf)
		}
		for _, c := range d.cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		d.cookies = append(d.cookies, rec.Result().Cookies()...)
		return rec
	}
	signIn := func(email, ua string) *device {
		d := &device{ua: ua}
		do(d, "POST", "/api/login/email", `{"email":"`+email+`"}`)
		code, _ := mailer.Last()
		rec := do(d, "POST", "/api/login/code", `{"code":"`+code.Code+`"}`)
		var body struct {
			CSRF string `json:"csrf"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if rec.Code != http.StatusOK || body.CSRF == "" {
			t.Fatalf("sign in %s: %d %s", email, rec.Code, rec.Body)
		}
		d.csrf = body.CSRF
		return d
	}

	laptop := signIn("alice@example.com", "Laptop/1.0")
	phone := signIn("alice@example.com", "Phone/2.0")
	mallory := signIn("mallory@example.com", "Evil/0.1")

	rec := do(laptop, "GET", "/api/account/sessions", "")
	var list struct {
		Sessions []passgate.SessionInfo `json:"sessions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Sessions) != 2 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	var other string
	for _, s := range list.Sessions {
		if s.Current {
			if s.UserAgent != "Laptop/1.0" || s.ClientIP != "203.0.113.9" {
				t.Fatalf("this session: %+v", s)
			}
		} else {
			if s.UserAgent != "Phone/2.0" {
				t.Fatalf("other session: %+v", s)
			}
			other = s.ID
		}
	}

	if rec := do(mallory, "DELETE", "/api/account/sessions/"+other, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("another user's revoke: %d", rec.Code)
	}
	rec = do(laptop, "POST", "/api/account/sessions/revoke-others", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"revoked":1`) {
		t.Fatalf("revoke others: %d %s", rec.Code, rec.Body)
	}
	if rec := do(phone, "GET", "/api/account", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("phone after revoke: %d", rec.Code)
	}
	if rec := do(laptop, "GET", "/api/account", ""); rec.Code != http.StatusOK {
		t.Fatalf("laptop after revoke: %d", rec.Code)
	}
}
