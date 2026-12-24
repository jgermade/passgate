package passgate

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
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

// Factor identifies an authentication factor that an integration may enable as
// a primary login method, a second factor (2FA), or a step-up verification factor.
type Factor string

const (
	// FactorEmailOTP is a 6-digit OTP sent to the user's email address.
	FactorEmailOTP Factor = "email_otp"
	// FactorPassword is email and/or username + Argon2id password.
	FactorPassword Factor = "password"
	// FactorTOTP is an RFC 6238 6-digit Time-based OTP (authenticator app).
	// Usable standalone without email/username as a primary factor, as 2FA, or for step-up.
	FactorTOTP Factor = "totp"
	// FactorPasskey is a WebAuthn resident passkey (UserVerificationRequired).
	FactorPasskey Factor = "passkey"
)

// Config configures a passgate Service.
type Config struct {
	// PublicURL is the bare public origin where auth endpoints are hosted,
	// e.g. "https://app.example.com".
	PublicURL string
	// RPName is the display name shown to WebAuthn authenticators.
	RPName string
	// RPID optionally overrides the WebAuthn RP ID (defaults to PublicURL's host).
	RPID string
	// Secret (at least 32 bytes) signs short-lived flow and ceremony cookies (HMAC-SHA256)
	// and derives the AES-256-GCM key used to encrypt TOTP secrets at rest.
	Secret []byte
	// CookieBaseName is the base cookie name (default "passgate"). Over HTTPS,
	// "__Host-" is prepended automatically.
	CookieBaseName string

	// SessionCookieTTL is the short-lived cookie lifetime (5m to 10m; default 10m).
	SessionCookieTTL time.Duration
	// SessionIdleTTL is the inactivity timeout (>= SessionCookieTTL; default 24h).
	SessionIdleTTL time.Duration
	// SessionMaxTTL is the absolute session lifetime from sign-in (>= SessionIdleTTL; default 7d).
	SessionMaxTTL time.Duration

	// EmailCodeTTL is how long an email OTP code remains valid (1m to 1h; default 10m).
	EmailCodeTTL time.Duration
	// DBSCChallengeTTL is how long a single-use DBSC challenge stays valid (default 2m).
	DBSCChallengeTTL time.Duration
	// StepUpTTL is how long a single-use step-up token stays valid (default 2m).
	StepUpTTL time.Duration
	// PasskeyCeremonyTTL is how long a WebAuthn ceremony cookie stays valid (default 5m).
	PasskeyCeremonyTTL time.Duration
	// MFAFlowTTL is how long a pending-2FA signed cookie stays valid (default 5m).
	MFAFlowTTL time.Duration

	// DisablePasskeys disables WebAuthn passkeys and step-up when true.
	DisablePasskeys bool

	// BearerSessions accepts bearer sessions for native clients (default false):
	// Authorization: Bearer on protected routes, and logins sent with
	// X-Session-Transport: bearer answered with a token in place of cookies (see
	// Service.BearerTransport).
	BearerSessions bool

	// DisableAutoCreateUsers stops an unknown email address that confirms a
	// sign-in code from getting an account: only accounts the application created
	// (Service.CreateUser, or password sign-up when allowed) sign in. An unknown
	// address is answered as a known one (anti-enumeration) but gets no code.
	DisableAutoCreateUsers bool

	// APIKeys lets users make API keys for their scripts and other apps (default
	// false): long-lived, named, revocable, optionally limited to scopes
	// (Service.CreateAPIKey).
	APIKeys bool
	// APIKeyPrefix is what every API key starts with (default "pgk_"), so one is
	// told at a glance and found by secret scanners: 1 to 16 of a-z, 0-9 and _.
	APIKeyPrefix string

	// RateLimits are the attempt limits; a zero field takes its default.
	RateLimits RateLimits

	// PrimaryFactors lists allowed primary login factors (default [FactorEmailOTP, FactorPasskey]).
	PrimaryFactors []Factor
	// SecondFactors lists allowed second factors (2FA) after a primary factor succeeds (default none).
	// The factor already used in step 1 is excluded automatically.
	SecondFactors []Factor
	// RequireSecondFactor makes 2FA mandatory when SecondFactors is non-empty:
	// users without an eligible second factor cannot sign in. When false (default),
	// 2FA is prompted whenever the user has at least one eligible second factor enrolled.
	RequireSecondFactor bool
	// StepUpFactors lists factors accepted for sensitive-action step-up verification
	// (default [FactorPasskey]; supported: FactorPasskey, FactorTOTP).
	StepUpFactors []Factor

	// AllowEmailIdentifier allows identifying users by email address (default true).
	AllowEmailIdentifier bool
	// AllowUsernameIdentifier allows identifying users by unique username (default false).
	AllowUsernameIdentifier bool
	// AllowPasswordSignup enables public registration via POST /api/register/password (default false).
	AllowPasswordSignup bool
	// RequireEmailVerification requires verifying email ownership via sent OTP when
	// signing up with email + password (default true in DefaultConfig).
	RequireEmailVerification bool
	// MinPasswordLen is the minimum password length in runes (8..=128; default 12).
	MinPasswordLen int
	// TOTPIssuer optionally overrides the issuer label in otpauth:// URIs (defaults to RPName).
	TOTPIssuer string

	// SameSiteStrict sends every cookie with SameSite=Strict instead of SameSite=Lax
	// (default false). The browser then leaves them out of navigations that start on
	// another site: someone who follows a link to the application looks signed out until
	// its own page makes a request.
	SameSiteStrict bool
	// TrustedProxies are the proxies whose X-Forwarded-For tells the client's address: IPs or
	// CIDR ranges. Nil is loopback ("127.0.0.0/8", "::1/128"); empty trusts none. From any
	// other peer the header is ignored, since a client can write it to escape the limits per
	// IP (see Service.ClientIP).
	TrustedProxies []string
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

// Limit is at most Max events per sliding Window.
type Limit struct {
	Max    int
	Window time.Duration
}

// RateLimits are the attempt limits the Service enforces (Config.RateLimits).
type RateLimits struct {
	// CodesPerEmail: sign-in codes sent to one address (default 5 per 15m).
	CodesPerEmail Limit
	// CodesPerIP: sign-in codes requested from one IP (default 20 per hour).
	CodesPerIP Limit
	// CodeAttempts: wrong guesses before a code is burned (default 5).
	CodeAttempts int
	// PasswordFailures: failed passwords per identifier and per IP (default 10 per 15m).
	PasswordFailures Limit
	// TOTPFailures: failed TOTP codes per IP and per user (default 5 per 15m).
	TOTPFailures Limit
}

func (l *Limit) orDefault(max int, window time.Duration) {
	if l.Max == 0 {
		l.Max = max
	}
	if l.Window == 0 {
		l.Window = window
	}
}

// CookieNames holds the resolved names for all passgate cookies.
type CookieNames struct {
	Session     string
	EmailLogin  string
	Passkey     string
	StepUp      string
	MFA         string
	EmailVerify string
	EmailChange string
	StepUpEmail string
}

// DefaultConfig builds a Config with secure defaults for publicURL, rpName, and secret.
func DefaultConfig(publicURL, rpName string, secret []byte) Config {
	return Config{
		PublicURL:                publicURL,
		RPName:                   rpName,
		Secret:                   append([]byte(nil), secret...),
		CookieBaseName:           "passgate",
		SessionCookieTTL:         10 * time.Minute,
		SessionIdleTTL:           24 * time.Hour,
		SessionMaxTTL:            7 * 24 * time.Hour,
		EmailCodeTTL:             10 * time.Minute,
		DBSCChallengeTTL:         2 * time.Minute,
		StepUpTTL:                2 * time.Minute,
		PasskeyCeremonyTTL:       5 * time.Minute,
		MFAFlowTTL:               5 * time.Minute,
		PrimaryFactors:           []Factor{FactorEmailOTP, FactorPasskey},
		StepUpFactors:            []Factor{FactorPasskey},
		AllowEmailIdentifier:     true,
		RequireEmailVerification: true,
		MinPasswordLen:           12,
		DBSCRegisterPath:         "/auth/dbsc/register",
		DBSCRefreshPath:          "/auth/dbsc/refresh",
	}
}

func (c *Config) applyDefaults() {
	if c.CookieBaseName == "" {
		c.CookieBaseName = "passgate"
	}
	if c.SessionCookieTTL == 0 {
		c.SessionCookieTTL = 10 * time.Minute
	}
	if c.SessionIdleTTL == 0 {
		c.SessionIdleTTL = 24 * time.Hour
	}
	if c.SessionMaxTTL == 0 {
		c.SessionMaxTTL = 7 * 24 * time.Hour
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
	if c.MFAFlowTTL == 0 {
		c.MFAFlowTTL = 5 * time.Minute
	}
	if c.APIKeyPrefix == "" {
		c.APIKeyPrefix = "pgk_"
	}
	if len(c.PrimaryFactors) == 0 {
		c.PrimaryFactors = []Factor{FactorEmailOTP, FactorPasskey}
	}
	if c.StepUpFactors == nil {
		c.StepUpFactors = []Factor{FactorPasskey}
	}
	if !c.AllowEmailIdentifier && !c.AllowUsernameIdentifier {
		c.AllowEmailIdentifier = true
	}
	if c.MinPasswordLen == 0 {
		c.MinPasswordLen = 12
	}
	r := &c.RateLimits
	r.CodesPerEmail.orDefault(5, 15*time.Minute)
	r.CodesPerIP.orDefault(20, time.Hour)
	if r.CodeAttempts == 0 {
		r.CodeAttempts = 5
	}
	r.PasswordFailures.orDefault(10, 15*time.Minute)
	r.TOTPFailures.orDefault(5, 15*time.Minute)
	if c.DBSCRegisterPath == "" {
		c.DBSCRegisterPath = "/auth/dbsc/register"
	}
	if c.DBSCRefreshPath == "" {
		c.DBSCRefreshPath = "/auth/dbsc/refresh"
	}
	if c.RPName == "" {
		c.RPName = "passgate"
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

	for _, entry := range c.TrustedProxies {
		if _, err := parseNetwork(entry); err != nil {
			return fmt.Errorf("%w: TrustedProxies: %q is not an IP or a CIDR range", ErrInvalidConfig, entry)
		}
	}
	if len(c.Secret) < 32 {
		return fmt.Errorf("%w: secret must be at least 32 bytes", ErrInvalidConfig)
	}
	if !validAPIKeyPrefix(c.APIKeyPrefix) {
		return fmt.Errorf("%w: api_key_prefix must be 1 to 16 of a-z, 0-9 and _", ErrInvalidConfig)
	}
	if strings.TrimSpace(c.CookieBaseName) == "" {
		return fmt.Errorf("%w: cookie_base_name cannot be empty", ErrInvalidConfig)
	}
	if c.SessionCookieTTL < MinSessionCookieTTL || c.SessionCookieTTL > MaxSessionCookieTTL {
		return fmt.Errorf("%w: session_cookie_ttl must be between 5m and 10m", ErrInvalidConfig)
	}
	for name, l := range map[string]Limit{
		"codes_per_email": c.RateLimits.CodesPerEmail, "codes_per_ip": c.RateLimits.CodesPerIP,
		"password_failures": c.RateLimits.PasswordFailures, "totp_failures": c.RateLimits.TOTPFailures,
	} {
		if l.Max < 0 || l.Window < 0 {
			return fmt.Errorf("%w: rate_limits.%s cannot be negative", ErrInvalidConfig, name)
		}
	}
	if c.RateLimits.CodeAttempts < 0 {
		return fmt.Errorf("%w: rate_limits.code_attempts cannot be negative", ErrInvalidConfig)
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
	if c.DBSCChallengeTTL <= 0 || c.StepUpTTL <= 0 || c.PasskeyCeremonyTTL <= 0 || c.MFAFlowTTL <= 0 {
		return fmt.Errorf("%w: challenge, step-up, ceremony and mfa TTLs must be positive", ErrInvalidConfig)
	}
	if c.MinPasswordLen < MinAllowedPasswordLen || c.MinPasswordLen > MaxPasswordLen {
		return fmt.Errorf("%w: min_password_len must be between %d and %d", ErrInvalidConfig, MinAllowedPasswordLen, MaxPasswordLen)
	}
	for _, f := range c.StepUpFactors {
		if f != FactorPasskey && f != FactorTOTP && f != FactorEmailOTP {
			return fmt.Errorf("%w: unsupported step_up factor %q", ErrInvalidConfig, f)
		}
	}
	return nil
}

var loopback = []string{"127.0.0.0/8", "::1/128"}

// trustedNetworks are TrustedProxies, already validated.
func (c Config) trustedNetworks() []netip.Prefix {
	entries := c.TrustedProxies
	if entries == nil {
		entries = loopback
	}
	networks := make([]netip.Prefix, 0, len(entries))
	for _, entry := range entries {
		if network, err := parseNetwork(entry); err == nil {
			networks = append(networks, network)
		}
	}
	return networks
}

func parseNetwork(entry string) (netip.Prefix, error) {
	if strings.Contains(entry, "/") {
		return netip.ParsePrefix(entry)
	}
	ip, err := netip.ParseAddr(entry)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}

// AllowsPrimary reports whether f is enabled as a primary login factor.
func (c Config) AllowsPrimary(f Factor) bool {
	if f == FactorPasskey && c.DisablePasskeys {
		return false
	}
	return slices.Contains(c.PrimaryFactors, f)
}

// AllowsSecond reports whether f is enabled as a second factor (2FA).
func (c Config) AllowsSecond(f Factor) bool {
	if f == FactorPasskey && c.DisablePasskeys {
		return false
	}
	return slices.Contains(c.SecondFactors, f)
}

// AllowsStepUp reports whether f is enabled for sensitive-action step-up.
func (c Config) AllowsStepUp(f Factor) bool {
	if f == FactorPasskey && c.DisablePasskeys {
		return false
	}
	return slices.Contains(c.StepUpFactors, f)
}

// TOTPEnabled reports whether FactorTOTP is enabled in any role (primary, 2FA, or step-up).
func (c Config) TOTPEnabled() bool {
	return slices.Contains(c.PrimaryFactors, FactorTOTP) ||
		slices.Contains(c.SecondFactors, FactorTOTP) ||
		slices.Contains(c.StepUpFactors, FactorTOTP)
}

// PasswordEnabled reports whether FactorPassword is enabled in any role.
func (c Config) PasswordEnabled() bool {
	return slices.Contains(c.PrimaryFactors, FactorPassword) ||
		slices.Contains(c.SecondFactors, FactorPassword) ||
		c.AllowPasswordSignup
}

// EffectiveTOTPIssuer returns TOTPIssuer or RPName.
func (c Config) EffectiveTOTPIssuer() string {
	if s := strings.TrimSpace(c.TOTPIssuer); s != "" {
		return s
	}
	return c.RPName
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

// EffectiveRPID returns the effective WebAuthn RP ID.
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
		base = "passgate"
	}
	prefix := ""
	if c.Secure() {
		prefix = "__Host-"
	}
	return CookieNames{
		Session:     prefix + base,
		EmailLogin:  prefix + base + "-email",
		Passkey:     prefix + base + "-passkey",
		StepUp:      prefix + base + "-stepup",
		MFA:         prefix + base + "-2fa",
		EmailVerify: prefix + base + "-verify",
		EmailChange: prefix + base + "-newemail",
		StepUpEmail: prefix + base + "-stepup-email",
	}
}
