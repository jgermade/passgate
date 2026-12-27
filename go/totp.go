package passgate

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// TOTPPeriodSecs is the RFC 6238 TOTP time-step interval (30 seconds).
	TOTPPeriodSecs int64 = 30
	// TOTPDigits is the number of decimal digits in TOTP codes.
	TOTPDigits = 6
	// TOTPSkewSteps is the allowed clock skew in steps (±1 = ±30 s).
	TOTPSkewSteps int64 = 1
	// TOTPRecoveryCodeCount is the number of single-use recovery codes issued on enrollment.
	TOTPRecoveryCodeCount = 8

	totpEncVersionV1 byte = 1
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret generates a fresh 20-byte (160-bit) CSPRNG TOTP secret.
func GenerateTOTPSecret() []byte {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic("passgate: crypto/rand failed: " + err.Error())
	}
	return b
}

// Base32Encode encodes raw bytes as uppercase RFC 4648 Base32 without padding.
func Base32Encode(data []byte) string {
	return base32NoPad.EncodeToString(data)
}

// Base32Decode decodes RFC 4648 Base32 (case-insensitive, ignoring spaces/hyphens/padding).
func Base32Decode(s string) ([]byte, error) {
	cleaned := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(s))
	out, err := base32NoPad.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base32 TOTP secret", ErrInvalidInput)
	}
	return out, nil
}

// TOTPAtStep computes the 6-digit RFC 6238 TOTP code for secret at step (unixSecs / 30).
func TOTPAtStep(secret []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(counter[:])
	digest := mac.Sum(nil)
	offset := digest[19] & 0x0f
	binCode := (uint32(digest[offset])&0x7f)<<24 |
		uint32(digest[offset+1])<<16 |
		uint32(digest[offset+2])<<8 |
		uint32(digest[offset+3])
	return fmt.Sprintf("%06d", binCode%1_000_000)
}

// NormalizeTOTPCode strips whitespace/hyphens and validates a 6-digit numeric code.
func NormalizeTOTPCode(raw string) (string, bool) {
	var b strings.Builder
	for _, r := range raw {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '-' {
			continue
		}
		if r < '0' || r > '9' {
			return "", false
		}
		b.WriteRune(r)
	}
	s := b.String()
	return s, len(s) == TOTPDigits
}

// VerifyTOTPCode verifies a 6-digit TOTP code at nowUnix within ±TOTPSkewSteps,
// rejecting any step <= lastStep to prevent replay within the 30-second window.
func VerifyTOTPCode(secret []byte, rawCode string, nowUnix, lastStep int64) (int64, bool) {
	code, ok := NormalizeTOTPCode(rawCode)
	if !ok {
		return 0, false
	}
	currentStep := floorDiv(nowUnix, TOTPPeriodSecs)
	var matchedStep int64
	matched := false
	for delta := -TOTPSkewSteps; delta <= TOTPSkewSteps; delta++ {
		step := currentStep + delta
		if step <= lastStep {
			continue
		}
		expected := TOTPAtStep(secret, step)
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 && !matched {
			matchedStep = step
			matched = true
		}
	}
	return matchedStep, matched
}

func floorDiv(a, b int64) int64 {
	q := a / b
	if a < 0 && a%b != 0 {
		q--
	}
	return q
}

// OTPAuthURI builds an otpauth://totp/... provisioning URI for authenticator apps.
func OTPAuthURI(issuer, account string, secret []byte) string {
	b32 := Base32Encode(secret)
	encIssuer := url.PathEscape(issuer)
	encAccount := url.PathEscape(account)
	return fmt.Sprintf(
		"otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
		encIssuer, encAccount, b32, url.QueryEscape(issuer), TOTPDigits, TOTPPeriodSecs,
	)
}

// GenerateRecoveryCodes generates count human-friendly single-use recovery codes
// (XXXX-XXXX-XXXX-XXXX) and their SHA-256 hex digests for storage.
func GenerateRecoveryCodes(count int) (plain, hashes []string) {
	plain = make([]string, 0, count)
	hashes = make([]string, 0, count)
	for i := 0; i < count; i++ {
		var raw [10]byte // 80 bits: 16 base32 characters
		if _, err := rand.Read(raw[:]); err != nil {
			panic("passgate: crypto/rand failed: " + err.Error())
		}
		b32 := Base32Encode(raw[:])
		code := b32[:4] + "-" + b32[4:8] + "-" + b32[8:12] + "-" + b32[12:]
		plain = append(plain, code)
		hashes = append(hashes, HashRecoveryCode(code))
	}
	return plain, hashes
}

// HashRecoveryCode returns the canonical SHA-256 hex digest of a recovery code.
func HashRecoveryCode(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '-' {
			continue
		}
		b.WriteString(strings.ToUpper(string(r)))
	}
	sum := HashToken(b.String())
	return hex.EncodeToString(sum[:])
}

func deriveTOTPKey(appSecret []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("passgate-totp-key-v1\x00"))
	h.Write(appSecret)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// EncryptTOTPSecret encrypts plaintext using AES-256-GCM (v1 || 12-byte nonce || ciphertext+tag),
// wire-compatible with the Rust passgate crate.
func EncryptTOTPSecret(appSecret, plaintext []byte) ([]byte, error) {
	key := deriveTOTPKey(appSecret)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	out := make([]byte, 0, 1+len(nonce)+len(ct))
	out = append(out, totpEncVersionV1)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// DecryptTOTPSecret decrypts a blob produced by EncryptTOTPSecret.
func DecryptTOTPSecret(appSecret, blob []byte) ([]byte, error) {
	if len(blob) < 1+12+16 || blob[0] != totpEncVersionV1 {
		return nil, errors.New("corrupted encrypted TOTP secret")
	}
	key := deriveTOTPKey(appSecret)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, blob[1:13], blob[13:], nil)
}

// attemptLimiter is a sliding-window limit on failed password and TOTP attempts, counted in
// the EphemeralStore under its own prefix.
type attemptLimiter struct {
	ephemeralUse
	prefix      string
	mu          sync.Mutex
	windowSecs  int64
	maxAttempts int
}

func newAttemptLimiter(prefix string, maxAttempts int, windowSecs int64) *attemptLimiter {
	return &attemptLimiter{prefix: prefix, windowSecs: windowSecs, maxAttempts: maxAttempts}
}

func (l *attemptLimiter) setLimit(maxAttempts int, windowSecs int64) {
	l.mu.Lock()
	l.maxAttempts, l.windowSecs = maxAttempts, windowSecs
	l.mu.Unlock()
}

func (l *attemptLimiter) limit() (int, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.maxAttempts, time.Duration(l.windowSecs) * time.Second
}

// attempt counts an attempt for key, before its secret is checked: attempts made at once cannot
// all pass on the same count. false if there were too many already.
func (l *attemptLimiter) attempt(ctx context.Context, key string, nowUnix int64) bool {
	max, window := l.limit()
	ok, err := l.store.Hit(ctx, l.prefix+key, time.Unix(nowUnix, 0), window, max)
	if err != nil {
		l.failed("attempts", err)
		return false
	}
	return ok
}

// refund gives back an attempt that was right (or was not made in the end).
func (l *attemptLimiter) refund(ctx context.Context, key string) {
	if r, ok := l.store.(HitReleaser); ok {
		if err := r.Unhit(ctx, l.prefix+key); err != nil {
			l.failed("attempts", err)
		}
	}
}

func (l *attemptLimiter) reset(ctx context.Context, key string) {
	if err := l.store.Clear(ctx, l.prefix+key); err != nil {
		l.failed("attempts", err)
	}
}
