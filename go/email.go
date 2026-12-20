package passgate

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"log/slog"
	"net/mail"
	"strings"
	"sync"
	"time"
)

// CodePurpose is what a code sent by email is for, so a Mailer can word each
// kind of email.
type CodePurpose string

const (
	// PurposeSignIn: signing in by email code (also the zero value's meaning).
	PurposeSignIn CodePurpose = "sign_in"
	// PurposeSecondFactor: a second factor after the first.
	PurposeSecondFactor CodePurpose = "second_factor"
	// PurposeVerifyEmail: proving a new account's address (password sign-up).
	PurposeVerifyEmail CodePurpose = "verify_email"
	// PurposeChangeEmail: proving the address an account is changing to.
	PurposeChangeEmail CodePurpose = "change_email"
	// PurposeStepUp: confirming a sensitive action (step-up) by the account's address.
	PurposeStepUp CodePurpose = "step_up"
)

// EmailCode is a one-time code delivered by a Mailer: to whom, what for, and in
// which language the person asked for it (so each application words and
// translates its own emails).
type EmailCode struct {
	To   string
	Code string
	TTL  time.Duration
	// Purpose is what the code is for.
	Purpose CodePurpose
	// Locale is the language the request asked in (a BCP 47 tag such as "es"),
	// when it said: the request body's "locale", or else its Accept-Language.
	Locale string
	// UserID is the account the code is for, when there is one already (0 for a
	// new address signing in), to look up the person's own preferences.
	UserID int64
}

// Mailer delivers the one-time codes passgate sends by email. passgate neither
// writes nor sends emails itself: the application implements this, wording each
// email for its Purpose and Locale and sending it however it sends mail.
//
// Included: LogMailer (development), MemoryMailer (tests) and SwappableMailer (to
// change mailers while running). examples/demo has a small mailer of its own.
type Mailer interface {
	SendCode(ctx context.Context, msg EmailCode) error
}

// ValidateEmail normalizes and validates an email address for login.
func ValidateEmail(raw string) (string, bool) {
	email := NormalizeEmail(raw)
	if email == "" || len(email) > 254 || strings.ContainsAny(email, "\r\n<>\"\\") {
		return "", false
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || NormalizeEmail(addr.Address) != email {
		return "", false
	}
	local, host, ok := strings.Cut(email, "@")
	if !ok || local == "" || host == "" || !strings.Contains(host, ".") || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return "", false
	}
	return email, true
}

// SwappableMailer is a Mailer that can be replaced while the service runs (an
// application whose mail settings change from its own settings page): every code
// goes to the mailer set last.
type SwappableMailer struct {
	mu      sync.RWMutex
	current Mailer
}

// NewSwappableMailer starts with m.
func NewSwappableMailer(m Mailer) *SwappableMailer { return &SwappableMailer{current: m} }

// Set sends every code from now on with m.
func (s *SwappableMailer) Set(m Mailer) {
	s.mu.Lock()
	s.current = m
	s.mu.Unlock()
}

// Get returns the mailer codes go to now.
func (s *SwappableMailer) Get() Mailer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.current
}

// SendCode sends msg with the current mailer.
func (s *SwappableMailer) SendCode(ctx context.Context, msg EmailCode) error {
	return s.Get().SendCode(ctx, msg)
}

// MemoryMailer captures sent codes in memory (useful in tests).
type MemoryMailer struct {
	mu   sync.Mutex
	sent []EmailCode
}

// NewMemoryMailer creates an empty MemoryMailer.
func NewMemoryMailer() *MemoryMailer { return &MemoryMailer{} }

func (m *MemoryMailer) SendCode(_ context.Context, msg EmailCode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, msg)
	return nil
}

// Last returns the most recently sent EmailCode, if any.
func (m *MemoryMailer) Last() (EmailCode, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sent) == 0 {
		return EmailCode{}, false
	}
	return m.sent[len(m.sent)-1], true
}

// All returns a copy of every sent EmailCode.
func (m *MemoryMailer) All() []EmailCode {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]EmailCode(nil), m.sent...)
}

// LogMailer writes each code to a logger instead of sending it (local
// development only).
type LogMailer struct {
	Log *slog.Logger
}

func (l LogMailer) SendCode(_ context.Context, msg EmailCode) error {
	log := l.Log
	if log == nil {
		log = slog.Default()
	}
	log.Info("passgate code (log-only mailer)", "to", msg.To, "purpose", string(msg.Purpose), "locale", msg.Locale, "code", msg.Code, "ttl", msg.TTL.String())
	return nil
}

type emailFlow struct {
	ID    string `json:"id"`
	Email string `json:"e"`
}

type codeCheck int

const (
	codeOK codeCheck = iota
	codeWrong
	codeExpired
)

// codeStore keeps one-time codes in the EphemeralStore, hashed with their flow: single-use,
// burned after the configured wrong guesses, and limited per address and per IP.
type codeStore struct {
	ephemeralUse
	mu     sync.Mutex
	limits RateLimits
}

func (c *codeStore) setLimits(limits RateLimits) {
	c.mu.Lock()
	c.limits = limits
	c.mu.Unlock()
}

func (c *codeStore) currentLimits() RateLimits {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.limits
}

func newCodeStore(limits RateLimits) *codeStore {
	return &codeStore{limits: limits}
}

func (c *codeStore) allowRequest(ctx context.Context, email, clientIP string, now time.Time) bool {
	limits := c.currentLimits()
	ok, err := c.store.Hit(ctx, "codes:ip:"+clientIP, now, limits.CodesPerIP.Window, limits.CodesPerIP.Max)
	if err != nil {
		c.failed("codes per ip", err)
		return false
	}
	if !ok {
		return false
	}
	ok, err = c.store.Hit(ctx, "codes:email:"+email, now, limits.CodesPerEmail.Window, limits.CodesPerEmail.Max)
	if err != nil {
		c.failed("codes per email", err)
		return false
	}
	return ok
}

// A pending code as kept: the hash of flow and code, the wrong guesses so far, its expiry.
func encodeCode(hash [32]byte, attempts uint32, expires time.Time) []byte {
	out := make([]byte, 0, 44)
	out = append(out, hash[:]...)
	out = binary.BigEndian.AppendUint32(out, attempts)
	return binary.BigEndian.AppendUint64(out, uint64(expires.Unix()))
}

func decodeCode(raw []byte) (hash [32]byte, attempts uint32, expires time.Time, ok bool) {
	if len(raw) != 44 {
		return hash, 0, time.Time{}, false
	}
	copy(hash[:], raw[:32])
	attempts = binary.BigEndian.Uint32(raw[32:36])
	expires = time.Unix(int64(binary.BigEndian.Uint64(raw[36:44])), 0)
	return hash, attempts, expires, true
}

func hashCode(flowID, code string) [32]byte {
	return sha256.Sum256([]byte(flowID + ":" + code))
}

func (c *codeStore) add(ctx context.Context, flowID, code string, now time.Time, ttl time.Duration) {
	expires := now.Add(ttl)
	if err := c.store.Put(ctx, "code:"+flowID, encodeCode(hashCode(flowID, code), 0, expires), now, expires); err != nil {
		c.failed("code", err)
	}
}

func (c *codeStore) check(ctx context.Context, flowID, candidate string, now time.Time) codeCheck {
	key := "code:" + flowID
	raw, ok, err := c.store.Take(ctx, key, now)
	if err != nil {
		c.failed("code", err)
		return codeExpired
	}
	if !ok {
		return codeExpired
	}
	hash, attempts, expires, ok := decodeCode(raw)
	if !ok {
		return codeExpired
	}
	want := hashCode(flowID, candidate)
	if subtle.ConstantTimeCompare(hash[:], want[:]) == 1 {
		return codeOK
	}
	attempts++
	if int(attempts) >= c.currentLimits().CodeAttempts {
		return codeExpired
	}
	if err := c.store.Put(ctx, key, encodeCode(hash, attempts, expires), now, expires); err != nil {
		c.failed("code", err)
		return codeExpired
	}
	return codeWrong
}
