package authgate

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// MinSessionCookieTTL is the minimum allowed short-lived session cookie lifetime (5 minutes).
	MinSessionCookieTTL = 5 * time.Minute
	// MaxSessionCookieTTL is the maximum allowed short-lived session cookie lifetime (10 minutes).
	MaxSessionCookieTTL = 10 * time.Minute
	// DBSCRotationGrace is how long a just-rotated session cookie token stays
	// accepted across asynchronous DBSC bind/refresh rotations so concurrent
	// SPA requests do not trigger spurious 401s or clear the new cookie.
	DBSCRotationGrace = 30 * time.Second
)

// Config configures an authgate Service.
type Config struct {
	// PublicURL is the bare public origin where auth endpoints are hosted,
	// e.g. "https://app.example.com".
	PublicURL string
	// RPName is the display name shown to WebAuthn authenticators.
	RPName string
	// RPID optionally overrides the WebAuthn RP ID (defaults to PublicURL's host).
	RPID string
	// Secret (at least 32 bytes) signs short-lived flow and ceremony cookies (HMAC-SHA256).
	Secret []byte
	// CookieBaseName is the base cookie name (default "authgate"). Over HTTPS,
	// "__Host-" is prepended automatically.
	CookieBaseName string

	// SessionCookieTTL is the short-lived cookie lifetime (5m to 10m; default 10m).
	SessionCookieTTL time.Duration
	// SessionIdleTTL is the inactivity timeout (>= SessionCookieTTL; default 1h).
	SessionIdleTTL time.Duration
	// SessionMaxTTL is the absolute session lifetime from sign-in (>= SessionIdleTTL; default 12h).
	SessionMaxTTL time.Duration

	// EmailCodeTTL is how long an email OTP code remains valid (1m to 1h; default 10m).
	EmailCodeTTL time.Duration
	// DBSCChallengeTTL is how long a single-use DBSC challenge stays valid (default 2m).
	DBSCChallengeTTL time.Duration
	// StepUpTTL is how long a single-use passkey step-up token stays valid (default 2m).
	StepUpTTL time.Duration
	// PasskeyCeremonyTTL is how long a WebAuthn ceremony cookie stays valid (default 5m).
	PasskeyCeremonyTTL time.Duration

	// DisablePasskeys disables WebAuthn passkeys and step-up when true.
	DisablePasskeys bool
	// DBSCIncludeSite controls DBSC scope.include_site (default false — host-only origin).
	DBSCIncludeSite bool
	// DBSCAllowedRefreshInitiators lists host patterns permitted to trigger
	// cross-origin DBSC refreshes (e.g. ["*.example.com"] or ["*"]), per W3C DBSC §8.4.
	DBSCAllowedRefreshInitiators []string
	// DBSCRegisterPath is the DBSC registration endpoint path (default "/auth/dbsc/register").
	DBSCRegisterPath string
	// DBSCRefreshPath is the DBSC refresh endpoint path (default "/auth/dbsc/refresh").
	DBSCRefreshPath string

	parsedURL *url.URL
}

// CookieNames holds the resolved names for all authgate cookies.
type CookieNames struct {
	Session    string
	EmailLogin string
	Passkey    string
	StepUp     string
}

// DefaultConfig builds a Config with secure defaults for publicURL, rpName, and secret.
func DefaultConfig(publicURL, rpName string, secret []byte) Config {
	return Config{
		PublicURL:          publicURL,
		RPName:             rpName,
		Secret:             append([]byte(nil), secret...),
		CookieBaseName:     "authgate",
		SessionCookieTTL:   10 * time.Minute,
		SessionIdleTTL:     time.Hour,
		SessionMaxTTL:      12 * time.Hour,
		EmailCodeTTL:       10 * time.Minute,
		DBSCChallengeTTL:   2 * time.Minute,
		StepUpTTL:          2 * time.Minute,
		PasskeyCeremonyTTL: 5 * time.Minute,
		DBSCRegisterPath:   "/auth/dbsc/register",
		DBSCRefreshPath:    "/auth/dbsc/refresh",
	}
}

func (c *Config) applyDefaults() {
	if c.CookieBaseName == "" {
		c.CookieBaseName = "authgate"
	}
	if c.SessionCookieTTL == 0 {
		c.SessionCookieTTL = 10 * time.Minute
	}
	if c.SessionIdleTTL == 0 {
		c.SessionIdleTTL = time.Hour
	}
	if c.SessionMaxTTL == 0 {
		c.SessionMaxTTL = 12 * time.Hour
	}
	if c.EmailCodeTTL == 0 {
		c.EmailCodeTTL = 10 * time.Minute
	}
	if c.DBSCChallengeTTL == 0 {
		c.DBSCChallengeTTL = 2 * time.Minute
	}
	if c.StepUpTTL == 0 {
		c.StepUpTTL = 2 * time.Minute
	}
	if c.PasskeyCeremonyTTL == 0 {
		c.PasskeyCeremonyTTL = 5 * time.Minute
	}
	if c.DBSCRegisterPath == "" {
		c.DBSCRegisterPath = "/auth/dbsc/register"
	}
	if c.DBSCRefreshPath == "" {
		c.DBSCRefreshPath = "/auth/dbsc/refresh"
	}
	if c.RPName == "" {
		c.RPName = "authgate"
	}
}

// Validate checks all configuration invariants and parses PublicURL.
func (c *Config) Validate() error {
	c.applyDefaults()
	u, err := url.Parse(strings.TrimSpace(c.PublicURL))
	if err != nil {
		return fmt.Errorf("%w: invalid public_url: %v", ErrInvalidConfig, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: public_url must use http:// or https://", ErrInvalidConfig)
	}
	if u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("%w: public_url must be a bare origin like https://app.example.com", ErrInvalidConfig)
	}
	u.Path = ""
	u.Host = strings.ToLower(u.Host)
	c.parsedURL = u

	if len(c.Secret) < 32 {
		return fmt.Errorf("%w: secret must be at least 32 bytes", ErrInvalidConfig)
	}
	if strings.TrimSpace(c.CookieBaseName) == "" {
		return fmt.Errorf("%w: cookie_base_name cannot be empty", ErrInvalidConfig)
	}
	if c.SessionCookieTTL < MinSessionCookieTTL || c.SessionCookieTTL > MaxSessionCookieTTL {
		return fmt.Errorf("%w: session_cookie_ttl must be between 5m and 10m", ErrInvalidConfig)
	}
	if c.SessionIdleTTL < c.SessionCookieTTL {
		return fmt.Errorf("%w: session_idle_ttl must be at least session_cookie_ttl", ErrInvalidConfig)
	}
	if c.SessionMaxTTL < c.SessionIdleTTL {
		return fmt.Errorf("%w: session_max_ttl must be at least session_idle_ttl", ErrInvalidConfig)
	}
	if c.EmailCodeTTL < time.Minute || c.EmailCodeTTL > time.Hour {
		return fmt.Errorf("%w: email_code_ttl must be between 1m and 1h", ErrInvalidConfig)
	}
	if c.DBSCChallengeTTL <= 0 || c.StepUpTTL <= 0 || c.PasskeyCeremonyTTL <= 0 {
		return fmt.Errorf("%w: challenge, step-up and ceremony TTLs must be positive", ErrInvalidConfig)
	}
	return nil
}

// Secure reports whether PublicURL uses https:// (enables Secure and __Host- cookies).
func (c Config) Secure() bool {
	if c.parsedURL != nil {
		return c.parsedURL.Scheme == "https"
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.PublicURL)), "https://")
}

// Origin returns the canonical bare origin without trailing slash.
func (c Config) Origin() string {
	if c.parsedURL != nil {
		return c.parsedURL.Scheme + "://" + c.parsedURL.Host
	}
	return strings.TrimSuffix(strings.TrimSpace(c.PublicURL), "/")
}

// RPID returns the effective WebAuthn RP ID.
func (c Config) EffectiveRPID() string {
	if strings.TrimSpace(c.RPID) != "" {
		return strings.ToLower(strings.TrimSpace(c.RPID))
	}
	if c.parsedURL != nil {
		return strings.ToLower(c.parsedURL.Hostname())
	}
	if u, err := url.Parse(c.PublicURL); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

// CookieNames returns the resolved cookie names, automatically prefixed with
// "__Host-" over HTTPS.
func (c Config) CookieNames() CookieNames {
	base := c.CookieBaseName
	if base == "" {
		base = "authgate"
	}
	prefix := ""
	if c.Secure() {
		prefix = "__Host-"
	}
	return CookieNames{
		Session:    prefix + base,
		EmailLogin: prefix + base + "-email",
		Passkey:    prefix + base + "-passkey",
		StepUp:     prefix + base + "-stepup",
	}
}
