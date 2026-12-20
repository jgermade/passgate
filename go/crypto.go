package passgate

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// RandomToken returns n cryptographically random bytes encoded as unpadded base64url.
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("passgate: crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashToken returns the SHA-256 digest of a secret session cookie token.
func HashToken(token string) [32]byte {
	return sha256.Sum256([]byte(token))
}

func sixDigits() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic("passgate: crypto/rand failed: " + err.Error())
	}
	return fmt.Sprintf("%06d", n.Int64())
}

func constantTimeEq(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

type signer struct {
	key []byte
}

type signedEnvelope struct {
	Purpose string          `json:"p"`
	Exp     int64           `json:"e"`
	Body    json.RawMessage `json:"b"`
}

func (s signer) sign(purpose string, body any, now time.Time, ttl time.Duration) string {
	rawBody, err := json.Marshal(body)
	if err != nil {
		panic("passgate: marshal envelope body: " + err.Error())
	}
	env, err := json.Marshal(signedEnvelope{
		Purpose: purpose,
		Exp:     now.Add(ttl).Unix(),
		Body:    rawBody,
	})
	if err != nil {
		panic("passgate: marshal envelope: " + err.Error())
	}
	payload := base64.RawURLEncoding.EncodeToString(env)
	mac := s.mac(payload)
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac)
}

func (s signer) verify(purpose, token string, now time.Time, dst any) error {
	payload, sigB64, ok := strings.Cut(token, ".")
	if !ok || payload == "" || sigB64 == "" {
		return errors.New("malformed token")
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return errors.New("invalid token signature")
	}
	if !hmac.Equal(sig, s.mac(payload)) {
		return errors.New("invalid token signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return errors.New("invalid token encoding")
	}
	var env signedEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return errors.New("invalid token envelope")
	}
	if env.Purpose != purpose {
		return errors.New("token purpose mismatch")
	}
	if now.Unix() >= env.Exp {
		return errors.New("token expired")
	}
	return json.Unmarshal(env.Body, dst)
}

func (s signer) mac(payload string) []byte {
	h := hmac.New(sha256.New, s.key)
	h.Write([]byte(payload))
	return h.Sum(nil)
}

// nonceSet remembers single-use nonces in the EphemeralStore until they expire.
type nonceSet struct {
	ephemeralUse
}

func newNonceSet() *nonceSet {
	return &nonceSet{}
}

// use marks key as used until until; true only the first time.
func (n *nonceSet) use(ctx context.Context, key string, now, until time.Time) bool {
	if !until.After(now) {
		until = now.Add(time.Second)
	}
	fresh, err := n.store.PutNew(ctx, "nonce:"+key, nil, now, until)
	if err != nil {
		n.failed("nonce", err)
		return false
	}
	return fresh
}
