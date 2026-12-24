package passgate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	dbscClockSkew = 5 * time.Minute
	// DBSCMaxChallengeRetries bounds consecutive stale/expired-challenge refresh
	// proofs signed by the valid device key before revoking the session.
	DBSCMaxChallengeRetries = 3
)

// errDBSCChallenge is returned ONLY after the JWS signature matched the bound key,
// when the signed challenge (jti) is expired or already consumed.
var errDBSCChallenge = errors.New("invalid or expired challenge")

// DBSCScopeRule describes a scope specification rule per W3C DBSC.
type DBSCScopeRule struct {
	Type   string `json:"type"`
	Domain string `json:"domain"`
	Path   string `json:"path"`
}

// DBSCScope defines the URLs covered by a DBSC session.
type DBSCScope struct {
	Origin             string          `json:"origin"`
	IncludeSite        bool            `json:"include_site"`
	ScopeSpecification []DBSCScopeRule `json:"scope_specification"`
}

// DBSCCredential identifies the cookie managed by a DBSC session.
type DBSCCredential struct {
	Type       string `json:"type"`
	Name       string `json:"name"`
	Attributes string `json:"attributes"`
}

// DBSCInstructions is the JSON body returned by DBSC register and refresh endpoints.
type DBSCInstructions struct {
	SessionIdentifier        string           `json:"session_identifier,omitempty"`
	RefreshURL               string           `json:"refresh_url,omitempty"`
	Scope                    *DBSCScope       `json:"scope,omitempty"`
	Credentials              []DBSCCredential `json:"credentials,omitempty"`
	AllowedRefreshInitiators []string         `json:"allowed_refresh_initiators,omitempty"`
	Continue                 *bool            `json:"continue,omitempty"`
}

// ActiveDBSCInstructions builds active W3C DBSC instructions for sess.
func ActiveDBSCInstructions(cfg Config, sess *Session) DBSCInstructions {
	// They must match the session cookie's own attributes.
	sameSite := "Lax"
	if cfg.SameSiteStrict {
		sameSite = "Strict"
	}
	attrs := "HttpOnly; SameSite=" + sameSite + "; Path=/"
	if cfg.Secure() {
		attrs = "HttpOnly; Secure; SameSite=" + sameSite + "; Path=/"
	}
	var initiators []string
	if len(cfg.DBSCAllowedRefreshInitiators) > 0 {
		initiators = append([]string(nil), cfg.DBSCAllowedRefreshInitiators...)
	}
	return DBSCInstructions{
		SessionIdentifier: sess.DBSCID,
		RefreshURL:        cfg.DBSCRefreshPath,
		Scope: &DBSCScope{
			Origin:             cfg.Origin(),
			IncludeSite:        cfg.DBSCIncludeSite,
			ScopeSpecification: []DBSCScopeRule{},
		},
		Credentials: []DBSCCredential{{
			Type:       "cookie",
			Name:       cfg.CookieNames().Session,
			Attributes: attrs,
		}},
		AllowedRefreshInitiators: initiators,
	}
}

// TerminateDBSCInstructions builds `{"continue": false}`.
func TerminateDBSCInstructions() DBSCInstructions {
	cont := false
	return DBSCInstructions{Continue: &cont}
}

// FormatDBSCRegistrationHeader formats `Secure-Session-Registration`.
func FormatDBSCRegistrationHeader(registerPath, challenge string) string {
	return fmt.Sprintf("(ES256 RS256);path=%q;challenge=%q", registerPath, challenge)
}

// FormatDBSCChallengeHeader formats `Secure-Session-Challenge`.
func FormatDBSCChallengeHeader(challenge, dbscID string) string {
	return fmt.Sprintf("%q;id=%q", challenge, dbscID)
}

// UnquoteSFString parses an RFC 9651 structured-field string ("...") while
// also accepting unquoted values.
func UnquoteSFString(raw string) string {
	v := strings.TrimSpace(raw)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		var b strings.Builder
		b.Grow(len(v) - 2)
		for i := 1; i < len(v)-1; i++ {
			if v[i] == '\\' && i+1 < len(v)-1 {
				i++
			}
			b.WriteByte(v[i])
		}
		return b.String()
	}
	return v
}

// DBSCRefreshKind classifies the outcome of Service.DBSCRefresh.
type DBSCRefreshKind int

const (
	// DBSCRefreshChallenge -> respond 403 + Secure-Session-Challenge (no cookie issued).
	DBSCRefreshChallenge DBSCRefreshKind = iota
	// DBSCRefreshRefreshed -> respond 200 + Set-Cookie + JSON instructions.
	DBSCRefreshRefreshed
	// DBSCRefreshTerminated -> respond 401 + {"continue": false} + clear cookie.
	DBSCRefreshTerminated
)

// DBSCRefreshOutcome is the structured result of Service.DBSCRefresh.
type DBSCRefreshOutcome struct {
	Kind            DBSCRefreshKind
	ChallengeHeader string
	CookieToken     string
	Session         *Session
	Instructions    DBSCInstructions
}

// dbscStore keeps single-use, expiring DBSC challenges in the EphemeralStore, one per
// (kind, target), with the count of stale ones answered in a row.
type dbscStore struct {
	ephemeralUse
	mu  sync.Mutex
	ttl time.Duration
}

// dbscStaleWindow is how long a run of stale challenges is remembered.
const dbscStaleWindow = time.Hour

func (d *dbscStore) setTTL(ttl time.Duration) {
	d.mu.Lock()
	d.ttl = ttl
	d.mu.Unlock()
}

func newDBSCStore(ttl time.Duration) *dbscStore {
	return &dbscStore{ttl: ttl}
}

func (d *dbscStore) issue(ctx context.Context, kind, target string, now time.Time) string {
	d.mu.Lock()
	expires := now.Add(d.ttl)
	d.mu.Unlock()
	nonce := RandomToken(32)
	value := []byte(strconv.FormatInt(expires.Unix(), 10) + ":" + nonce)
	if err := d.store.Put(ctx, "dbsc:"+kind+":"+target, value, now, expires); err != nil {
		d.failed("dbsc challenge", err)
	}
	return nonce
}

// consume verifies and burns the challenge of (kind, target) if nonce is it; another nonce
// leaves it as it is.
func (d *dbscStore) consume(ctx context.Context, kind, target, nonce string, now time.Time) bool {
	if nonce == "" {
		return false
	}
	key := "dbsc:" + kind + ":" + target
	raw, ok, err := d.store.Take(ctx, key, now)
	if err != nil {
		d.failed("dbsc challenge", err)
		return false
	}
	if !ok {
		return false
	}
	exp, held, found := strings.Cut(string(raw), ":")
	expUnix, perr := strconv.ParseInt(exp, 10, 64)
	if !found || perr != nil {
		return false
	}
	if !constantTimeEq(held, nonce) {
		if err := d.store.Put(ctx, key, raw, now, time.Unix(expUnix, 0)); err != nil {
			d.failed("dbsc challenge", err)
		}
		return false
	}
	if kind == "ref" {
		if err := d.store.Clear(ctx, "dbsc-stale:"+target); err != nil {
			d.failed("dbsc challenge", err)
		}
	}
	return true
}

func (d *dbscStore) recordStaleChallenge(ctx context.Context, dbscID string, now time.Time) int {
	key := "dbsc-stale:" + dbscID
	if _, err := d.store.Hit(ctx, key, now, dbscStaleWindow, noLimit); err != nil {
		d.failed("dbsc stale", err)
		return noLimit
	}
	n, err := d.store.Hits(ctx, key, now, dbscStaleWindow)
	if err != nil {
		d.failed("dbsc stale", err)
		return noLimit
	}
	return n
}

func (d *dbscStore) revoke(ctx context.Context, kind, target string) {
	if err := d.store.Clear(ctx, "dbsc:"+kind+":"+target); err != nil {
		d.failed("dbsc challenge", err)
	}
	if kind == "ref" {
		if err := d.store.Clear(ctx, "dbsc-stale:"+target); err != nil {
			d.failed("dbsc challenge", err)
		}
	}
}

type dbscClaims struct {
	JTI string `json:"jti"`
	IAT *int64 `json:"iat,omitempty"`
}

func validateDBSCKey(alg string, jwk *jose.JSONWebKey) error {
	if jwk == nil || !jwk.Valid() || !jwk.IsPublic() {
		return errors.New("invalid public key")
	}
	switch alg {
	case string(jose.ES256):
		pub, ok := jwk.Key.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() {
			return errors.New("ES256 requires a P-256 public key")
		}
	case string(jose.RS256):
		pub, ok := jwk.Key.(*rsa.PublicKey)
		if !ok || pub.N.BitLen() < 2048 {
			return errors.New("RS256 requires an RSA key of at least 2048 bits")
		}
	default:
		return errors.New("unsupported algorithm")
	}
	return nil
}

func (s *Service) verifyDBSCProof(ctx context.Context, raw, kind, target string, storedKey []byte, storedAlg string, now time.Time) (alg string, pubJWK []byte, err error) {
	token := UnquoteSFString(raw)
	if token == "" {
		return "", nil, errors.New("missing proof")
	}
	sig, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256, jose.RS256})
	if err != nil || len(sig.Signatures) != 1 {
		return "", nil, errors.New("malformed proof")
	}
	hdr := sig.Signatures[0].Header
	typ, _ := hdr.ExtraHeaders[jose.HeaderType].(string)
	if !strings.EqualFold(typ, "dbsc+jwt") {
		return "", nil, errors.New("unexpected jwt typ")
	}

	var verifyKey *jose.JSONWebKey
	if len(storedKey) == 0 {
		if err := validateDBSCKey(hdr.Algorithm, hdr.JSONWebKey); err != nil {
			return "", nil, err
		}
		pub := hdr.JSONWebKey.Public()
		verifyKey = &pub
	} else {
		if hdr.JSONWebKey != nil {
			return "", nil, errors.New("unexpected jwk in refresh proof")
		}
		if storedAlg != "" && hdr.Algorithm != storedAlg {
			return "", nil, errors.New("algorithm mismatch")
		}
		var pub jose.JSONWebKey
		if err := json.Unmarshal(storedKey, &pub); err != nil {
			return "", nil, err
		}
		if err := validateDBSCKey(hdr.Algorithm, &pub); err != nil {
			return "", nil, err
		}
		verifyKey = &pub
	}

	payload, err := sig.Verify(verifyKey)
	if err != nil {
		return "", nil, errors.New("invalid signature")
	}
	var claims dbscClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", nil, errors.New("invalid claims")
	}
	if claims.IAT != nil {
		iat := time.Unix(*claims.IAT, 0)
		if iat.After(now.Add(dbscClockSkew)) || iat.Before(now.Add(-dbscClockSkew)) {
			return "", nil, errors.New("iat out of range")
		}
	}
	if !s.dbsc.consume(ctx, kind, target, claims.JTI, now) {
		return "", nil, errDBSCChallenge
	}
	if len(storedKey) == 0 {
		pubJWK, err = json.Marshal(verifyKey)
		if err != nil {
			return "", nil, err
		}
	}
	return hdr.Algorithm, pubJWK, nil
}
