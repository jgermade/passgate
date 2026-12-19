package passgate_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-jose/go-jose/v4"

	passgate "github.com/jgermade/passgate/go"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock { return &testClock{now: time.Now().Truncate(time.Second)} }

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type dbscTestKey struct {
	alg jose.SignatureAlgorithm
	key any
}

func newDBSCES256(t *testing.T) *dbscTestKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &dbscTestKey{alg: jose.ES256, key: k}
}

func newDBSCRS256(t *testing.T) *dbscTestKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &dbscTestKey{alg: jose.RS256, key: k}
}

func (d *dbscTestKey) signProof(t *testing.T, challenge string, includeJWK bool, now time.Time) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType("dbsc+jwt")
	opts.EmbedJWK = includeJWK
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: d.alg, Key: d.key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{"jti": challenge, "iat": now.Unix()})
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

var (
	reRegChallenge     = regexp.MustCompile(`challenge="([^"]+)"`)
	reRefreshChallenge = regexp.MustCompile(`"([^"]+)";\s*id="([^"]+)"`)
)

func extractRegChallenge(t *testing.T, hdr string) string {
	t.Helper()
	m := reRegChallenge.FindStringSubmatch(hdr)
	if m == nil {
		t.Fatalf("unexpected registration header: %q", hdr)
	}
	return m[1]
}

func extractRefreshChallenge(t *testing.T, hdr string) string {
	t.Helper()
	m := reRefreshChallenge.FindStringSubmatch(hdr)
	if m == nil {
		t.Fatalf("unexpected challenge header: %q", hdr)
	}
	return m[1]
}

// softAuthenticator simulates a WebAuthn passkey authenticator (ES256, "none" attestation).
type softAuthenticator struct {
	key        *ecdsa.PrivateKey
	credID     []byte
	userHandle []byte
	rpID       string
	counter    uint32
}

func newSoftAuthenticator(t *testing.T) *softAuthenticator {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &softAuthenticator{key: k, credID: id}
}

func (a *softAuthenticator) authData(flags byte, attested []byte) []byte {
	rpHash := sha256.Sum256([]byte(a.rpID))
	var buf bytes.Buffer
	buf.Write(rpHash[:])
	buf.WriteByte(flags)
	_ = binary.Write(&buf, binary.BigEndian, a.counter)
	buf.Write(attested)
	return buf.Bytes()
}

func (a *softAuthenticator) create(t *testing.T, options any, origin string) []byte {
	t.Helper()
	raw, _ := json.Marshal(options)
	var opts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			RP        struct {
				ID string `json:"id"`
			} `json:"rp"`
			User struct {
				ID string `json:"id"`
			} `json:"user"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(raw, &opts); err != nil {
		t.Fatal(err)
	}
	a.rpID = opts.PublicKey.RP.ID
	uh, err := base64.RawURLEncoding.DecodeString(opts.PublicKey.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	a.userHandle = uh

	x := a.key.PublicKey.X.FillBytes(make([]byte, 32))
	y := a.key.PublicKey.Y.FillBytes(make([]byte, 32))
	coseKey, _ := cbor.Marshal(map[int]any{
		1:  2,
		3:  -7,
		-1: 1,
		-2: x,
		-3: y,
	})
	var attested bytes.Buffer
	attested.Write(make([]byte, 16)) // AAGUID
	_ = binary.Write(&attested, binary.BigEndian, uint16(len(a.credID)))
	attested.Write(a.credID)
	attested.Write(coseKey)

	attObj, _ := cbor.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": a.authData(0x45, attested.Bytes()),
	})
	cd, _ := json.Marshal(map[string]any{
		"type":        "webauthn.create",
		"challenge":   opts.PublicKey.Challenge,
		"origin":      origin,
		"crossOrigin": false,
	})
	idB64 := base64.RawURLEncoding.EncodeToString(a.credID)
	out, _ := json.Marshal(map[string]any{
		"id":    idB64,
		"rawId": idB64,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cd),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
		},
		"clientExtensionResults": map[string]any{},
	})
	return out
}

func (a *softAuthenticator) get(t *testing.T, options any, origin string, flags byte) []byte {
	t.Helper()
	a.counter++
	raw, _ := json.Marshal(options)
	var opts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(raw, &opts); err != nil {
		t.Fatal(err)
	}
	cd, _ := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   opts.PublicKey.Challenge,
		"origin":      origin,
		"crossOrigin": false,
	})
	ad := a.authData(flags, nil)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	idB64 := base64.RawURLEncoding.EncodeToString(a.credID)
	out, _ := json.Marshal(map[string]any{
		"id":    idB64,
		"rawId": idB64,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cd),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(ad),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
			"userHandle":        base64.RawURLEncoding.EncodeToString(a.userHandle),
		},
		"clientExtensionResults": map[string]any{},
	})
	return out
}

func testConfig(rawURL string) passgate.Config {
	cfg := passgate.DefaultConfig(rawURL, "PassGate Test", bytes.Repeat([]byte{0xAB}, 32))
	cfg.DBSCAllowedRefreshInitiators = []string{"*.example.com"}
	return cfg
}

func TestConfigValidationAndHostPrefix(t *testing.T) {
	https := testConfig("https://app.example.com")
	if err := https.Validate(); err != nil {
		t.Fatal(err)
	}
	if !https.Secure() || https.CookieNames().Session != "__Host-passgate" || https.CookieNames().StepUp != "__Host-passgate-stepup" {
		t.Fatalf("unexpected https cookie names: %+v", https.CookieNames())
	}

	httpCfg := testConfig("http://localhost:8080")
	if err := httpCfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if httpCfg.Secure() || httpCfg.CookieNames().Session != "passgate" {
		t.Fatalf("unexpected http cookie names: %+v", httpCfg.CookieNames())
	}

	badShort := testConfig("https://app.example.com")
	badShort.SessionCookieTTL = time.Minute
	if err := badShort.Validate(); !errors.Is(err, passgate.ErrInvalidConfig) {
		t.Fatalf("expected invalid config for 1m cookie ttl, got %v", err)
	}

	badLong := testConfig("https://app.example.com")
	badLong.SessionCookieTTL = 15 * time.Minute
	if err := badLong.Validate(); !errors.Is(err, passgate.ErrInvalidConfig) {
		t.Fatalf("expected invalid config for 15m cookie ttl, got %v", err)
	}

	badSecret := testConfig("https://app.example.com")
	badSecret.Secret = []byte("too-short")
	if err := badSecret.Validate(); !errors.Is(err, passgate.ErrInvalidConfig) {
		t.Fatalf("expected invalid config for short secret, got %v", err)
	}
}

func TestEmailOTPLoginAndAntiEnumeration(t *testing.T) {
	ctx := context.Background()
	clk := newTestClock()
	store := passgate.NewMemoryStore()
	mailer := passgate.NewMemoryMailer()
	svc, err := passgate.New(
		testConfig("https://app.example.com"),
		store,
		mailer,
		passgate.WithClock(clk.Now),
		passgate.WithEmailPolicy(func(email string) bool { return strings.HasSuffix(email, "@example.com") }),
	)
	if err != nil {
		t.Fatal(err)
	}

	// Disallowed email returns identical shape without sending an email.
	email, flowDenied, err := svc.StartEmailLogin(ctx, "intruder@evil.org", "1.2.3.4", "")
	if err != nil || email != "intruder@evil.org" {
		t.Fatalf("disallowed start = %q, %v", email, err)
	}
	if _, ok := mailer.Last(); ok {
		t.Fatal("email sent to disallowed address")
	}
	if _, err := svc.FinishEmailLogin(ctx, flowDenied, "123456", ""); !errors.Is(err, passgate.ErrCodeExpired) {
		t.Fatalf("expected ErrCodeExpired, got %v", err)
	}

	// Allowed address receives a 6-digit OTP; wrong code fails; right code works once.
	_, flow, err := svc.StartEmailLogin(ctx, "Alice@Example.com", "1.2.3.4", "")
	if err != nil {
		t.Fatal(err)
	}
	sent, ok := mailer.Last()
	if !ok || len(sent.Code) != 6 {
		t.Fatalf("unexpected sent code: %+v", sent)
	}
	if _, err := svc.FinishEmailLogin(ctx, flow, "000000", ""); !errors.Is(err, passgate.ErrInvalidCode) {
		t.Fatalf("wrong code: %v", err)
	}
	started, err := svc.FinishEmailLogin(ctx, flow, sent.Code, "")
	if err != nil || started.User.Email != "alice@example.com" || started.DBSCRegistrationHeader == "" {
		t.Fatalf("finish login: %+v, %v", started, err)
	}
	// Single-use replay fails.
	if _, err := svc.FinishEmailLogin(ctx, flow, sent.Code, ""); !errors.Is(err, passgate.ErrCodeExpired) {
		t.Fatalf("replayed OTP accepted: %v", err)
	}
}

func TestDBSCLifecycleGraceWindowCachedChallengeAndRevocation(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		gen  func(*testing.T) *dbscTestKey
	}{
		{"ES256", newDBSCES256},
		{"RS256", newDBSCRS256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clk := newTestClock()
			store := passgate.NewMemoryStore()
			svc, err := passgate.New(testConfig("https://app.example.com"), store, passgate.NewMemoryMailer(), passgate.WithClock(clk.Now))
			if err != nil {
				t.Fatal(err)
			}
			u, _ := store.CreateUser(ctx, "alice@example.com", "", clk.Now().Unix(), clk.Now())
			started, err := svc.StartSession(ctx, u, "")
			if err != nil {
				t.Fatal(err)
			}
			regCh := extractRegChallenge(t, started.DBSCRegistrationHeader)

			dev := tc.gen(t)
			cookieAfterReg, bound, inst, err := svc.DBSCRegister(ctx, started.CookieToken, dev.signProof(t, regCh, true, clk.Now()))
			if err != nil || !bound.DeviceBound() || inst.SessionIdentifier == "" {
				t.Fatalf("DBSCRegister: %+v, %v", inst, err)
			}
			if len(inst.AllowedRefreshInitiators) != 1 || inst.AllowedRefreshInitiators[0] != "*.example.com" {
				t.Fatalf("unexpected allowed_refresh_initiators: %+v", inst.AllowedRefreshInitiators)
			}
			dbscID := inst.SessionIdentifier

			// Pre-bind token remains accepted during the 30s overlap grace window.
			if graceSess, _, err := svc.AuthenticateCookie(ctx, started.CookieToken); err != nil || !graceSess.PrevTokenUsed || graceSess.CookieExtended {
				t.Fatalf("pre-bind grace: sess=%+v err=%v", graceSess, err)
			}

			// Active requests on a DBSC-bound session do NOT slide the short cookie.
			clk.Advance(7 * time.Minute)
			if _, _, err := svc.AuthenticateCookie(ctx, started.CookieToken); !errors.Is(err, passgate.ErrUnauthenticated) {
				t.Fatalf("pre-bind token survived grace window: %v", err)
			}
			if midSess, _, err := svc.AuthenticateCookie(ctx, cookieAfterReg); err != nil || midSess.CookieExtended {
				t.Fatalf("bound session slid on normal request: sess=%+v err=%v", midSess, err)
			}

			// Past 10m short cookie TTL, cookie stops working.
			clk.Advance(4 * time.Minute)
			if _, _, err := svc.AuthenticateCookie(ctx, cookieAfterReg); !errors.Is(err, passgate.ErrUnauthenticated) {
				t.Fatalf("expired short cookie accepted: %v", err)
			}

			// Step 1: refresh without proof -> challenge.
			out1 := svc.DBSCRefresh(ctx, dbscID, "")
			if out1.Kind != passgate.DBSCRefreshChallenge {
				t.Fatalf("expected challenge, got %+v", out1)
			}
			ch := extractRefreshChallenge(t, out1.ChallengeHeader)

			// Step 2: refresh with valid signed proof -> fresh short cookie.
			out2 := svc.DBSCRefresh(ctx, dbscID, dev.signProof(t, ch, false, clk.Now()))
			if out2.Kind != passgate.DBSCRefreshRefreshed {
				t.Fatalf("expected refreshed, got %+v", out2)
			}
			if _, _, err := svc.AuthenticateCookie(ctx, out2.CookieToken); err != nil {
				t.Fatalf("refreshed cookie rejected: %v", err)
			}

			// Proactive 2nd refresh at t=8m: Chrome sends stale cached challenge first ->
			// server rejects with fresh challenge (no cookie), then accepts fresh proof
			// and keeps previous token alive for 30s grace window.
			clk.Advance(8 * time.Minute)
			staleOut := svc.DBSCRefresh(ctx, dbscID, dev.signProof(t, ch, false, clk.Now()))
			if staleOut.Kind != passgate.DBSCRefreshChallenge || staleOut.CookieToken != "" {
				t.Fatalf("stale cached challenge: %+v", staleOut)
			}
			freshCh := extractRefreshChallenge(t, staleOut.ChallengeHeader)
			out3 := svc.DBSCRefresh(ctx, dbscID, dev.signProof(t, freshCh, false, clk.Now()))
			if out3.Kind != passgate.DBSCRefreshRefreshed {
				t.Fatalf("2nd refresh failed: %+v", out3)
			}
			if prevSess, _, err := svc.AuthenticateCookie(ctx, out2.CookieToken); err != nil || !prevSess.PrevTokenUsed {
				t.Fatalf("pre-refresh grace failed: sess=%+v err=%v", prevSess, err)
			}

			// Replaying stale challenges past retry bound (> 3) revokes session + public key.
			replayProof := dev.signProof(t, freshCh, false, clk.Now())
			for i := 0; i < passgate.DBSCMaxChallengeRetries; i++ {
				if r := svc.DBSCRefresh(ctx, dbscID, replayProof); r.Kind != passgate.DBSCRefreshChallenge {
					t.Fatalf("replay attempt %d: %+v", i+1, r)
				}
			}
			if term := svc.DBSCRefresh(ctx, dbscID, replayProof); term.Kind != passgate.DBSCRefreshTerminated {
				t.Fatalf("excessive stale retries not terminated: %+v", term)
			}
			if _, err := store.SessionByDBSCID(ctx, dbscID, clk.Now()); !errors.Is(err, passgate.ErrNotFound) {
				t.Fatalf("session survived revocation: %v", err)
			}
		})
	}
}

func TestNonDBSCSlidingAbsoluteCapAndStolenCookieRevocation(t *testing.T) {
	ctx := context.Background()
	clk := newTestClock()
	store := passgate.NewMemoryStore()
	cfg := testConfig("https://app.example.com")
	if cfg.SessionIdleTTL != 24*time.Hour || cfg.SessionMaxTTL != 7*24*time.Hour {
		t.Fatalf("unexpected default TTLs: idle=%v max=%v", cfg.SessionIdleTTL, cfg.SessionMaxTTL)
	}
	svc, err := passgate.New(cfg, store, passgate.NewMemoryMailer(), passgate.WithClock(clk.Now))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := store.CreateUser(ctx, "alice@example.com", "", clk.Now().Unix(), clk.Now())

	// Idle non-DBSC session expires after 10m of inactivity.
	idle, _ := svc.StartSession(ctx, u, "")
	if _, _, err := svc.AuthenticateCookie(ctx, idle.CookieToken); err != nil {
		t.Fatal(err)
	}
	clk.Advance(11 * time.Minute)
	if _, _, err := svc.AuthenticateCookie(ctx, idle.CookieToken); !errors.Is(err, passgate.ErrUnauthenticated) {
		t.Fatalf("idle non-DBSC survived 10m: %v", err)
	}

	// Active non-DBSC session slides past 10m while active, but hard-expires at 7d.
	active, _ := svc.StartSession(ctx, u, "")
	for step := 1; step <= 1679; step++ {
		clk.Advance(6 * time.Minute)
		sess, _, err := svc.AuthenticateCookie(ctx, active.CookieToken)
		if err != nil || !sess.CookieExtended {
			t.Fatalf("active non-DBSC failed at step %d: sess=%+v err=%v", step, sess, err)
		}
	}
	clk.Advance(7 * time.Minute)
	if _, _, err := svc.AuthenticateCookie(ctx, active.CookieToken); !errors.Is(err, passgate.ErrUnauthenticated) {
		t.Fatalf("active non-DBSC survived 7d absolute cap: %v", err)
	}

	// Wrong key immediately revokes DBSC session and deletes stored key.
	s1, _ := svc.StartSession(ctx, u, "")
	victim := newDBSCES256(t)
	_, _, inst, err := svc.DBSCRegister(ctx, s1.CookieToken, victim.signProof(t, extractRegChallenge(t, s1.DBSCRegistrationHeader), true, clk.Now()))
	if err != nil {
		t.Fatal(err)
	}
	chOut := svc.DBSCRefresh(ctx, inst.SessionIdentifier, "")
	attacker := newDBSCES256(t)
	badOut := svc.DBSCRefresh(ctx, inst.SessionIdentifier, attacker.signProof(t, extractRefreshChallenge(t, chOut.ChallengeHeader), false, clk.Now()))
	if badOut.Kind != passgate.DBSCRefreshTerminated {
		t.Fatalf("wrong key not terminated: %+v", badOut)
	}
	if _, err := store.SessionByDBSCID(ctx, inst.SessionIdentifier, clk.Now()); !errors.Is(err, passgate.ErrNotFound) {
		t.Fatalf("DBSC key survived wrong-key attempt: %v", err)
	}
}

func TestPasskeyStepUpRotationAndHTTPFlow(t *testing.T) {
	clk := newTestClock()
	store := passgate.NewMemoryStore()
	mailer := passgate.NewMemoryMailer()
	const origin = "https://app.example.com"
	svc, err := passgate.New(testConfig(origin), store, mailer, passgate.WithClock(clk.Now))
	if err != nil {
		t.Fatal(err)
	}

	// Mount passgate + a custom app sensitive route protected by RequireUser + RequireStepUp.
	mux := http.NewServeMux()
	mux.Handle("/", svc.Handler())
	mux.Handle("POST /api/app/secret", svc.RequireUser(svc.RequireStepUp(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := passgate.CurrentAuth(r)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "email": a.User.Email})
	}))))

	jar, _ := cookiejar.New(nil)
	doReq := func(method, path string, body []byte, headers map[string]string) (*http.Response, []byte) {
		t.Helper()
		req := httptest.NewRequest(method, origin+path, bytes.NewReader(body))
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Origin", origin)
		u, _ := url.Parse(origin + path)
		for _, c := range jar.Cookies(u) {
			req.AddCookie(c)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		resp := rec.Result()
		jar.SetCookies(u, resp.Cookies())
		var out bytes.Buffer
		_, _ = out.ReadFrom(resp.Body)
		return resp, out.Bytes()
	}

	// 1) Email+OTP login over HTTPS emits __Host- short-lived cookie + DBSC registration header.
	resp, _ := doReq("POST", "/api/login/email", []byte(`{"email":"alice@example.com"}`), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("email login: %d", resp.StatusCode)
	}
	code, _ := mailer.Last()
	resp, body := doReq("POST", "/api/login/code", []byte(`{"code":"`+code.Code+`"}`), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("code login: %d %s", resp.StatusCode, body)
	}
	regHdr := resp.Header.Get("Secure-Session-Registration")
	if regHdr == "" {
		t.Fatal("missing Secure-Session-Registration header")
	}
	var loginRes struct {
		CSRF string `json:"csrf"`
	}
	_ = json.Unmarshal(body, &loginRes)
	csrf := loginRes.CSRF

	// 2) Register DBSC key.
	dev := newDBSCES256(t)
	resp, body = doReq("POST", "/auth/dbsc/register", nil, map[string]string{
		"Secure-Session-Response": dev.signProof(t, extractRegChallenge(t, regHdr), true, clk.Now()),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dbsc register: %d %s", resp.StatusCode, body)
	}
	var inst passgate.DBSCInstructions
	_ = json.Unmarshal(body, &inst)
	dbscID := inst.SessionIdentifier

	// 3) Register passkey -> rotates session & X-CSRF-Token.
	resp, optsBody := doReq("POST", "/api/account/passkeys/options", nil, map[string]string{"X-CSRF-Token": csrf})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("passkey reg options: %d %s", resp.StatusCode, optsBody)
	}
	var regOpts any
	_ = json.Unmarshal(optsBody, &regOpts)
	soft := newSoftAuthenticator(t)
	att := soft.create(t, regOpts, origin)
	resp, body = doReq("POST", "/api/account/passkeys?name=Laptop", att, map[string]string{"X-CSRF-Token": csrf})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("passkey register: %d %s", resp.StatusCode, body)
	}
	rotatedCSRF := resp.Header.Get("X-CSRF-Token")
	if rotatedCSRF == "" || rotatedCSRF == csrf {
		t.Fatalf("CSRF did not rotate on passkey registration")
	}
	csrf = rotatedCSRF

	// 4) Custom sensitive route requires step-up now.
	resp, body = doReq("POST", "/api/app/secret", nil, map[string]string{"X-CSRF-Token": csrf})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), `"step_up_required":true`) {
		t.Fatalf("expected 403 step_up_required, got %d %s", resp.StatusCode, body)
	}

	// Step-up without UV (UP only 0x01) is rejected.
	resp, suOptsBody := doReq("POST", "/api/auth/step-up/options", nil, map[string]string{"X-CSRF-Token": csrf})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("step-up options: %d %s", resp.StatusCode, suOptsBody)
	}
	var suOpts any
	_ = json.Unmarshal(suOptsBody, &suOpts)
	resp, _ = doReq("POST", "/api/auth/step-up", soft.get(t, suOpts, origin, 0x01), map[string]string{"X-CSRF-Token": csrf})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("step-up without UV accepted: %d", resp.StatusCode)
	}

	// Valid UV step-up (0x05) rotates CSRF and authorizes one sensitive request.
	resp, suOptsBody = doReq("POST", "/api/auth/step-up/options", nil, map[string]string{"X-CSRF-Token": csrf})
	_ = json.Unmarshal(suOptsBody, &suOpts)
	resp, body = doReq("POST", "/api/auth/step-up", soft.get(t, suOpts, origin, 0x05), map[string]string{"X-CSRF-Token": csrf})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("step-up verify: %d %s", resp.StatusCode, body)
	}
	var suRes struct {
		Token string `json:"step_up_token"`
		CSRF  string `json:"csrf"`
	}
	_ = json.Unmarshal(body, &suRes)
	csrf = suRes.CSRF

	resp, body = doReq("POST", "/api/app/secret", nil, map[string]string{
		"X-CSRF-Token":        csrf,
		passgate.StepUpHeader: suRes.Token,
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("secret action with step-up: %d %s", resp.StatusCode, body)
	}
	// Replay of single-use step-up token fails.
	resp, _ = doReq("POST", "/api/app/secret", nil, map[string]string{
		"X-CSRF-Token":        csrf,
		passgate.StepUpHeader: suRes.Token,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("replayed step-up token accepted: %d", resp.StatusCode)
	}

	// 5) Logout revokes session & DBSC key; subsequent DBSC refresh returns 401.
	resp, _ = doReq("POST", "/api/logout", nil, map[string]string{"X-CSRF-Token": csrf})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	resp, body = doReq("POST", "/auth/dbsc/refresh", nil, map[string]string{"Sec-Secure-Session-Id": dbscID})
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), `"continue":false`) {
		t.Fatalf("revoked dbsc refresh: %d %s", resp.StatusCode, body)
	}
}
