package passgate_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	passgate "github.com/jgermade/passgate/go"
)

func clientIPService(t *testing.T, trusted []string) *passgate.Service {
	t.Helper()
	cfg := testConfig("https://app.example.com")
	cfg.PrimaryFactors = []passgate.Factor{passgate.FactorTOTP}
	cfg.TrustedProxies = trusted
	svc, err := passgate.New(cfg, passgate.NewMemoryStore(), passgate.NewMemoryMailer())
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func TestOnlyTrustedProxiesNameTheClient(t *testing.T) {
	trusted := []string{"127.0.0.0/8", "::1", "10.1.0.0/16"}
	for _, c := range []struct {
		trusted   []string
		peer      string
		forwarded []string
		want      string
	}{
		// Straight from the Internet: the header is the client's own.
		{trusted, "203.0.113.9:1", []string{"1.1.1.1"}, "203.0.113.9"},
		{trusted, "10.2.0.1:1", []string{"1.1.1.1"}, "10.2.0.1"},
		// Through a proxy, whatever the client wrote before.
		{trusted, "127.0.0.1:1", []string{"1.1.1.1, 203.0.113.9"}, "203.0.113.9"},
		{trusted, "[::1]:1", []string{"2001:db8::7"}, "2001:db8::7"},
		{trusted, "[::ffff:127.0.0.1]:1", []string{"203.0.113.9"}, "203.0.113.9"},
		{trusted, "@", []string{"203.0.113.9"}, "203.0.113.9"},
		// Through two, and as a header of its own.
		{trusted, "127.0.0.1:1", []string{"1.1.1.1, 203.0.113.9, 10.1.2.3"}, "203.0.113.9"},
		{trusted, "127.0.0.1:1", []string{"1.1.1.1", "203.0.113.9"}, "203.0.113.9"},
		// With a port.
		{trusted, "127.0.0.1:1", []string{"203.0.113.9:4711"}, "203.0.113.9"},
		{trusted, "127.0.0.1:1", []string{"[2001:db8::7]:4711"}, "2001:db8::7"},
		// Nothing usable from the proxy: the proxy itself, never the rest.
		{trusted, "127.0.0.1:1", nil, "127.0.0.1"},
		{trusted, "127.0.0.1:1", []string{"1.1.1.1, unknown"}, "127.0.0.1"},
		// Loopback unless told otherwise; an empty list trusts none.
		{nil, "127.0.0.1:1", []string{"203.0.113.9"}, "203.0.113.9"},
		{nil, "10.1.0.1:1", []string{"203.0.113.9"}, "10.1.0.1"},
		{[]string{}, "127.0.0.1:1", []string{"203.0.113.9"}, "127.0.0.1"},
	} {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = c.peer
		for _, v := range c.forwarded {
			req.Header.Add("X-Forwarded-For", v)
		}
		if got := clientIPService(t, c.trusted).ClientIP(req); got != c.want {
			t.Errorf("%s %q: got %s, want %s", c.peer, c.forwarded, got, c.want)
		}
	}
}

func TestTrustedProxiesAreValidated(t *testing.T) {
	cfg := testConfig("https://app.example.com")
	cfg.TrustedProxies = []string{"10.0.0.0/8", "proxy"}
	if cfg.Validate() == nil {
		t.Fatal("a name is not an address")
	}
}

func TestTheLimitPerIPCannotBeEscapedWithAHeader(t *testing.T) {
	h := clientIPService(t, nil).Handler()
	var codes []int
	for i := range 6 {
		req := httptest.NewRequest("POST", "/api/login/totp", strings.NewReader(`{"code":"000000"}`))
		req.Header.Set("Origin", "https://app.example.com")
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		codes = append(codes, rec.Code)
	}
	if codes[4] != http.StatusUnauthorized || codes[5] != http.StatusTooManyRequests {
		t.Fatalf("answers: %v", codes)
	}
}
