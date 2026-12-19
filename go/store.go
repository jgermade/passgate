package passgate

import (
	"bytes"
	"context"
	"crypto/rand"
	"sort"
	"strings"
	"sync"
	"time"
)

// NormalizeEmail lowercases and trims an email address.
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// NormalizeUsername lowercases and trims a username.
func NormalizeUsername(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}

// ValidateUsername validates and normalizes a username (3..=32 chars, [a-z0-9._-],
// no @, cannot start or end with '.' or contain "..").
func ValidateUsername(raw string) (string, bool) {
	s := NormalizeUsername(raw)
	if len(s) < 3 || len(s) > 32 {
		return "", false
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		ok := (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-'
		if !ok {
			return "", false
		}
	}
	return s, true
}

// User is an account identified by email and/or username.
type User struct {
	ID              int64     `json:"id"`
	Email           string    `json:"email"`
	Username        string    `json:"username,omitempty"`
	WebAuthnID      []byte    `json:"-"`
	Disabled        bool      `json:"disabled"`
	CreatedAt       time.Time `json:"created_at"`
	LastLoginAt     time.Time `json:"last_login_at"`
	EmailVerifiedAt int64     `json:"email_verified_at"`
	HasPassword     bool      `json:"has_password"`
	TOTPEnabled     bool      `json:"totp_enabled"`
}

// AccountLabel returns a human-readable identifier for WebAuthn and otpauth:// URIs.
func (u *User) AccountLabel() string {
	if u.Email != "" {
		return u.Email
	}
	if u.Username != "" {
		return u.Username
	}
	return "user"
}

// EmailVerified reports whether the user has an email address whose ownership has been verified.
func (u *User) EmailVerified() bool {
	return u.Email != "" && u.EmailVerifiedAt > 0
}

// TOTPRecord is a persisted TOTP enrollment (pending or confirmed).
type TOTPRecord struct {
	UserID         int64
	SecretEnc      []byte
	ConfirmedAt    int64
	LastStep       int64
	RecoveryHashes []string
}

// PasskeyRecord is a persisted WebAuthn credential belonging to a User.
type PasskeyRecord struct {
	ID             int64     `json:"id"`
	UserID         int64     `json:"user_id"`
	CredentialID   []byte    `json:"-"`
	Name           string    `json:"name"`
	CredentialJSON []byte    `json:"-"`
	CreatedAt      time.Time `json:"created_at"`
	LastUsedAt     time.Time `json:"last_used_at"`
}

// Session is a server-side browser session with short-lived cookie expiry,
// sliding inactivity timeout, hard absolute ceiling, and optional DBSC binding.
type Session struct {
	ID                string    `json:"id"`
	UserID            int64     `json:"user_id"`
	CSRFToken         string    `json:"csrf_token"`
	CreatedAt         time.Time `json:"created_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	IdleExpiresAt     time.Time `json:"idle_expires_at"`
	AbsoluteExpiresAt time.Time `json:"absolute_expires_at"`
	DBSCID            string    `json:"dbsc_id,omitempty"`
	DBSCPublicKey     []byte    `json:"-"`
	DBSCAlg           string    `json:"dbsc_alg,omitempty"`
	// PrevTokenUsed is true when SessionByToken matched the brief DBSC
	// rotation grace window rather than the current token.
	PrevTokenUsed bool `json:"-"`
	// Bearer marks a bearer session (Authorization: Bearer, for native clients): no cookie,
	// no CSRF, no DBSC; its token lives as long as the idle window, sliding with use.
	Bearer bool `json:"bearer,omitempty"`
	// CookieExtended is true when AuthenticateCookie slid an active unbound
	// session's expiry and the HTTP layer should re-emit Set-Cookie.
	CookieExtended bool `json:"-"`
	// LastUsedAt is when it was last used: its start, then each time its expiry
	// slides or its token rotates (so to within a minute or so).
	LastUsedAt time.Time `json:"last_used_at"`
	// ClientIP and UserAgent are where it started, as the HTTP layer saw it
	// (SessionStore.SetSessionClient).
	ClientIP  string `json:"client_ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

// DeviceBound reports whether this session is cryptographically bound to a DBSC device key.
func (s *Session) DeviceBound() bool {
	return s.DBSCID != "" && len(s.DBSCPublicKey) > 0
}

// UserStore persists accounts. An application with its own users implements this alone and
// joins it to passgate's credentials and sessions with Stores.
type UserStore interface {
	EnsureUser(ctx context.Context, email string, now time.Time) (*User, error)
	CreateUser(ctx context.Context, email, username, passwordHash string, emailVerifiedAt int64, now time.Time) (*User, error)
	UserByID(ctx context.Context, id int64) (*User, error)
	UserByEmail(ctx context.Context, email string) (*User, error)
	UserByUsername(ctx context.Context, username string) (*User, error)
	UserByWebAuthnID(ctx context.Context, webAuthnID []byte) (*User, error)
	UserPasswordHash(ctx context.Context, userID int64) (string, error)
	SetUserPassword(ctx context.Context, userID int64, passwordHash string) error
	MarkEmailVerified(ctx context.Context, userID int64, now time.Time) (*User, error)
	// SetUserEmail replaces a user's email address (normalized), verified at
	// verifiedAt (Unix seconds). ErrConflict if another account has the address.
	SetUserEmail(ctx context.Context, userID int64, email string, verifiedAt int64) (*User, error)
	// SetUserDisabled enables or disables a user (Service.SetUserDisabled also revokes their sessions).
	SetUserDisabled(ctx context.Context, userID int64, disabled bool) error
	// DeleteUser deletes a user (Service.DeleteUser first removes their sessions and credentials).
	DeleteUser(ctx context.Context, userID int64) error
	// RecordLogin notes a sign-in (last_login_at); a store that keeps none may do nothing.
	RecordLogin(ctx context.Context, userID int64, now time.Time) error
}

// CredentialStore persists TOTP enrollments and passkeys. It never looks users up: it can hold
// credentials for users kept elsewhere.
type CredentialStore interface {
	SetTOTPPending(ctx context.Context, userID int64, secretEnc []byte) error
	ConfirmTOTP(ctx context.Context, userID int64, confirmedAt, lastStep int64, recoveryHashes []string) error
	TOTPByUser(ctx context.Context, userID int64) (*TOTPRecord, error)
	// ListConfirmedTOTPs lists every confirmed enrollment (the Service skips disabled users).
	ListConfirmedTOTPs(ctx context.Context) ([]*TOTPRecord, error)
	UpdateTOTPStep(ctx context.Context, userID int64, lastStep int64) error
	ConsumeTOTPRecovery(ctx context.Context, userID int64, codeHash string) (bool, error)
	DeleteTOTP(ctx context.Context, userID int64) error

	AddPasskey(ctx context.Context, userID int64, name string, credentialID, credentialJSON []byte, now time.Time) (*PasskeyRecord, error)
	PasskeysByUser(ctx context.Context, userID int64) ([]*PasskeyRecord, error)
	UpdatePasskey(ctx context.Context, credentialID, credentialJSON []byte, now time.Time) error
	DeletePasskey(ctx context.Context, userID, passkeyID int64) error
	// DeleteUserCredentials removes a user's TOTP enrollment and passkeys.
	DeleteUserCredentials(ctx context.Context, userID int64) error
}

// SessionStore persists sessions: short-lived tokens, idle and absolute ceilings, rotation and
// DBSC binding. It never looks users up: the Service checks the session's user itself.
type SessionStore interface {
	// CreateSession starts a session and returns (secretToken, session); bearer marks a bearer
	// session (Session.Bearer), kept across rotations.
	// Implementations MUST store only a SHA-256 hash of the token.
	CreateSession(ctx context.Context, userID int64, now time.Time, cookieTTL, idleTTL, maxTTL time.Duration, bearer bool) (string, *Session, error)
	// SessionByToken looks up a live session by its token
	// (also accepting the previous token within DBSCRotationGrace).
	SessionByToken(ctx context.Context, token string, now time.Time) (*Session, error)
	SessionByID(ctx context.Context, id string, now time.Time) (*Session, error)
	// SessionByDBSCID looks up a DBSC-bound session by dbsc_id even after its
	// short cookie expired, while within idle and absolute limits.
	SessionByDBSCID(ctx context.Context, dbscID string, now time.Time) (*Session, error)
	// BindSessionDBSC binds a public key to an unbound live session and rotates
	// its cookie token while keeping the prior token valid for DBSCRotationGrace.
	BindSessionDBSC(ctx context.Context, sessionID, alg string, pubKeyJWK []byte, now time.Time, cookieTTL, idleTTL time.Duration) (string, *Session, error)
	// RefreshSessionDBSC rotates the short-lived cookie token of a DBSC-bound
	// session. When refreshing proactively, keeps the previous token valid for DBSCRotationGrace.
	RefreshSessionDBSC(ctx context.Context, sessionID string, now time.Time, cookieTTL, idleTTL time.Duration) (string, *Session, error)
	// RotateSession replaces session ID, token, and CSRF token on
	// privilege elevation, immediately clearing any prior token overlap.
	RotateSession(ctx context.Context, oldSessionID string, now time.Time, cookieTTL, idleTTL time.Duration) (string, *Session, error)
	// ExtendUnboundSession slides expires_at and idle_expires_at of an active
	// non-DBSC session (never past absolute_expires_at). Must be a no-op for DBSC sessions.
	ExtendUnboundSession(ctx context.Context, sessionID string, now time.Time, cookieTTL, idleTTL time.Duration) (time.Time, bool, error)
	// TouchSessionIdle slides idle_expires_at without extending expires_at.
	TouchSessionIdle(ctx context.Context, sessionID string, now time.Time, idleTTL time.Duration) error
	// DeleteSession revokes a session and removes any bound DBSC public key.
	DeleteSession(ctx context.Context, sessionID string) error
	// DeleteExpiredSessions purges sessions past absolute/idle expiry and expired unbound sessions.
	DeleteExpiredSessions(ctx context.Context, now time.Time) (int, error)
	// DeleteUserSessions revokes every session of a user; returns how many there were.
	DeleteUserSessions(ctx context.Context, userID int64) (int, error)
	// SessionsByUser lists the live sessions of a user, newest first.
	SessionsByUser(ctx context.Context, userID int64, now time.Time) ([]*Session, error)
	// SetSessionClient notes where a session started: the client's IP and
	// User-Agent (either may be empty).
	SetSessionClient(ctx context.Context, sessionID, clientIP, userAgent string) error
}

// Store is everything passgate keeps: a UserStore, a CredentialStore and a SessionStore. The
// built-in MemoryStore and github.com/jgermade/passgate/go/sqlite.Store implement all three;
// Stores joins three different ones.
type Store interface {
	UserStore
	CredentialStore
	SessionStore
}

// Stores joins a UserStore, a CredentialStore and a SessionStore into a Store: for example an
// application's own users beside passgate's credentials and sessions in SQLite.
type Stores struct {
	UserStore
	CredentialStore
	SessionStore
}

func clampTime(t, limit time.Time) time.Time {
	if t.After(limit) {
		return limit
	}
	return t
}

func newWebAuthnID() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("passgate: crypto/rand failed: " + err.Error())
	}
	return b
}

// MemoryStore is a thread-safe in-memory Store for tests and prototypes.
type MemoryStore struct {
	mu             sync.Mutex
	nextUserID     int64
	nextPasskeyID  int64
	users          map[int64]*User
	passwordHashes map[int64]string
	totps          map[int64]*TOTPRecord
	passkeys       map[int64]*PasskeyRecord
	sessions       map[string]*memSessionEntry
}

type memSessionEntry struct {
	tokenHash     [32]byte
	hasPrevToken  bool
	prevTokenHash [32]byte
	prevExpiresAt time.Time
	session       Session
}

// NewMemoryStore creates an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		users:          map[int64]*User{},
		passwordHashes: map[int64]string{},
		totps:          map[int64]*TOTPRecord{},
		passkeys:       map[int64]*PasskeyRecord{},
		sessions:       map[string]*memSessionEntry{},
	}
}

func cloneUser(u *User) *User {
	cp := *u
	cp.WebAuthnID = append([]byte(nil), u.WebAuthnID...)
	return &cp
}

func cloneTOTP(t *TOTPRecord) *TOTPRecord {
	cp := *t
	cp.SecretEnc = append([]byte(nil), t.SecretEnc...)
	cp.RecoveryHashes = append([]string(nil), t.RecoveryHashes...)
	return &cp
}

func clonePasskey(p *PasskeyRecord) *PasskeyRecord {
	cp := *p
	cp.CredentialID = append([]byte(nil), p.CredentialID...)
	cp.CredentialJSON = append([]byte(nil), p.CredentialJSON...)
	return &cp
}

func cloneSession(s Session) *Session {
	cp := s
	cp.DBSCPublicKey = append([]byte(nil), s.DBSCPublicKey...)
	return &cp
}

func (m *MemoryStore) EnsureUser(_ context.Context, rawEmail string, now time.Time) (*User, error) {
	email := NormalizeEmail(rawEmail)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Email != "" && u.Email == email {
			if u.EmailVerifiedAt == 0 {
				u.EmailVerifiedAt = now.Unix()
			}
			return cloneUser(u), nil
		}
	}
	m.nextUserID++
	u := &User{
		ID:              m.nextUserID,
		Email:           email,
		WebAuthnID:      newWebAuthnID(),
		CreatedAt:       now.Truncate(time.Second),
		EmailVerifiedAt: now.Unix(),
	}
	m.users[u.ID] = u
	return cloneUser(u), nil
}

func (m *MemoryStore) CreateUser(_ context.Context, rawEmail, rawUsername, passwordHash string, emailVerifiedAt int64, now time.Time) (*User, error) {
	email := NormalizeEmail(rawEmail)
	username := NormalizeUsername(rawUsername)
	if email == "" && username == "" {
		return nil, ErrInvalidInput
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if email != "" && u.Email == email {
			return nil, ErrConflict
		}
		if username != "" && u.Username == username {
			return nil, ErrConflict
		}
	}
	m.nextUserID++
	u := &User{
		ID:              m.nextUserID,
		Email:           email,
		Username:        username,
		WebAuthnID:      newWebAuthnID(),
		CreatedAt:       now.Truncate(time.Second),
		EmailVerifiedAt: emailVerifiedAt,
		HasPassword:     passwordHash != "",
	}
	m.users[u.ID] = u
	if passwordHash != "" {
		m.passwordHashes[u.ID] = passwordHash
	}
	return cloneUser(u), nil
}

func (m *MemoryStore) UserByID(_ context.Context, id int64) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneUser(u), nil
}

func (m *MemoryStore) UserByEmail(_ context.Context, rawEmail string) (*User, error) {
	email := NormalizeEmail(rawEmail)
	if email == "" {
		return nil, ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Email == email {
			return cloneUser(u), nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) UserByUsername(_ context.Context, rawUsername string) (*User, error) {
	username := NormalizeUsername(rawUsername)
	if username == "" {
		return nil, ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Username == username {
			return cloneUser(u), nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) UserByWebAuthnID(_ context.Context, webAuthnID []byte) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if bytes.Equal(u.WebAuthnID, webAuthnID) {
			return cloneUser(u), nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) UserPasswordHash(_ context.Context, userID int64) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[userID]; !ok {
		return "", ErrNotFound
	}
	return m.passwordHashes[userID], nil
}

func (m *MemoryStore) SetUserPassword(_ context.Context, userID int64, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return ErrNotFound
	}
	u.HasPassword = passwordHash != ""
	if passwordHash == "" {
		delete(m.passwordHashes, userID)
	} else {
		m.passwordHashes[userID] = passwordHash
	}
	return nil
}

func (m *MemoryStore) MarkEmailVerified(_ context.Context, userID int64, now time.Time) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return nil, ErrNotFound
	}
	if u.EmailVerifiedAt == 0 {
		u.EmailVerifiedAt = now.Unix()
	}
	return cloneUser(u), nil
}

func (m *MemoryStore) SetUserEmail(_ context.Context, userID int64, rawEmail string, verifiedAt int64) (*User, error) {
	email := NormalizeEmail(rawEmail)
	if email == "" {
		return nil, ErrInvalidInput
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.ID != userID && u.Email == email {
			return nil, ErrConflict
		}
	}
	u, ok := m.users[userID]
	if !ok {
		return nil, ErrNotFound
	}
	u.Email = email
	u.EmailVerifiedAt = verifiedAt
	return cloneUser(u), nil
}

func (m *MemoryStore) SetUserDisabled(_ context.Context, userID int64, disabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return ErrNotFound
	}
	u.Disabled = disabled
	return nil
}

func (m *MemoryStore) DeleteUser(_ context.Context, userID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[userID]; !ok {
		return ErrNotFound
	}
	delete(m.users, userID)
	delete(m.passwordHashes, userID)
	return nil
}

func (m *MemoryStore) RecordLogin(_ context.Context, userID int64, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.users[userID]; ok {
		u.LastLoginAt = now.Truncate(time.Second)
	}
	return nil
}

func (m *MemoryStore) SetTOTPPending(_ context.Context, userID int64, secretEnc []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.users[userID]; ok {
		u.TOTPEnabled = false
	}
	m.totps[userID] = &TOTPRecord{
		UserID:    userID,
		SecretEnc: append([]byte(nil), secretEnc...),
	}
	return nil
}

func (m *MemoryStore) ConfirmTOTP(_ context.Context, userID int64, confirmedAt, lastStep int64, recoveryHashes []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.totps[userID]
	if !ok {
		return ErrNotFound
	}
	rec.ConfirmedAt = confirmedAt
	rec.LastStep = lastStep
	rec.RecoveryHashes = append([]string(nil), recoveryHashes...)
	if u, ok := m.users[userID]; ok {
		u.TOTPEnabled = true
	}
	return nil
}

func (m *MemoryStore) TOTPByUser(_ context.Context, userID int64) (*TOTPRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.totps[userID]
	if !ok {
		return nil, nil
	}
	return cloneTOTP(rec), nil
}

func (m *MemoryStore) ListConfirmedTOTPs(_ context.Context) ([]*TOTPRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*TOTPRecord
	for _, rec := range m.totps {
		if rec.ConfirmedAt > 0 {
			out = append(out, cloneTOTP(rec))
		}
	}
	return out, nil
}

func (m *MemoryStore) UpdateTOTPStep(_ context.Context, userID int64, lastStep int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.totps[userID]
	if !ok {
		return ErrNotFound
	}
	if lastStep > rec.LastStep {
		rec.LastStep = lastStep
	}
	return nil
}

func (m *MemoryStore) ConsumeTOTPRecovery(_ context.Context, userID int64, codeHash string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.totps[userID]
	if !ok || rec.ConfirmedAt <= 0 {
		return false, nil
	}
	kept := rec.RecoveryHashes[:0]
	found := false
	for _, h := range rec.RecoveryHashes {
		if h == codeHash && !found {
			found = true
			continue
		}
		kept = append(kept, h)
	}
	rec.RecoveryHashes = kept
	return found, nil
}

func (m *MemoryStore) DeleteTOTP(_ context.Context, userID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.users[userID]; ok {
		u.TOTPEnabled = false
	}
	delete(m.totps, userID)
	return nil
}

func (m *MemoryStore) AddPasskey(_ context.Context, userID int64, name string, credentialID, credentialJSON []byte, now time.Time) (*PasskeyRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.passkeys {
		if bytes.Equal(p.CredentialID, credentialID) {
			return nil, ErrConflict
		}
	}
	m.nextPasskeyID++
	rec := &PasskeyRecord{
		ID:             m.nextPasskeyID,
		UserID:         userID,
		CredentialID:   append([]byte(nil), credentialID...),
		Name:           name,
		CredentialJSON: append([]byte(nil), credentialJSON...),
		CreatedAt:      now.Truncate(time.Second),
	}
	m.passkeys[rec.ID] = rec
	return clonePasskey(rec), nil
}

func (m *MemoryStore) PasskeysByUser(_ context.Context, userID int64) ([]*PasskeyRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*PasskeyRecord
	for _, p := range m.passkeys {
		if p.UserID == userID {
			out = append(out, clonePasskey(p))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *MemoryStore) UpdatePasskey(_ context.Context, credentialID, credentialJSON []byte, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.passkeys {
		if bytes.Equal(p.CredentialID, credentialID) {
			p.CredentialJSON = append([]byte(nil), credentialJSON...)
			p.LastUsedAt = now.Truncate(time.Second)
			return nil
		}
	}
	return ErrNotFound
}

func (m *MemoryStore) DeletePasskey(_ context.Context, userID, passkeyID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.passkeys[passkeyID]
	if !ok || p.UserID != userID {
		return ErrNotFound
	}
	delete(m.passkeys, passkeyID)
	return nil
}

func (m *MemoryStore) CreateSession(_ context.Context, userID int64, now time.Time, cookieTTL, idleTTL, maxTTL time.Duration, bearer bool) (string, *Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now = now.Truncate(time.Second)

	absExp := now.Add(maxTTL)
	idleExp := clampTime(now.Add(idleTTL), absExp)
	cookieExp := clampTime(now.Add(cookieTTL), idleExp)

	token := RandomToken(32)
	sess := Session{
		ID:                RandomToken(16),
		UserID:            userID,
		CSRFToken:         RandomToken(32),
		CreatedAt:         now,
		ExpiresAt:         cookieExp,
		IdleExpiresAt:     idleExp,
		AbsoluteExpiresAt: absExp,
		Bearer:            bearer,
		LastUsedAt:        now,
	}
	m.sessions[sess.ID] = &memSessionEntry{
		tokenHash: HashToken(token),
		session:   sess,
	}
	return token, cloneSession(sess), nil
}

func (m *MemoryStore) SessionByToken(_ context.Context, token string, now time.Time) (*Session, error) {
	target := HashToken(token)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.sessions {
		if e.tokenHash == target {
			if !now.Before(e.session.ExpiresAt) || !now.Before(e.session.IdleExpiresAt) || !now.Before(e.session.AbsoluteExpiresAt) {
				return nil, ErrNotFound
			}
			return cloneSession(e.session), nil
		}
	}
	for _, e := range m.sessions {
		if e.hasPrevToken && e.prevTokenHash == target && now.Before(e.prevExpiresAt) {
			if !now.Before(e.session.IdleExpiresAt) || !now.Before(e.session.AbsoluteExpiresAt) {
				return nil, ErrNotFound
			}
			sess := cloneSession(e.session)
			sess.PrevTokenUsed = true
			return sess, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) SessionByID(_ context.Context, id string, now time.Time) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.sessions[id]
	if !ok {
		return nil, ErrNotFound
	}
	if !now.Before(e.session.IdleExpiresAt) || !now.Before(e.session.AbsoluteExpiresAt) {
		return nil, ErrNotFound
	}
	if !e.session.DeviceBound() && !now.Before(e.session.ExpiresAt) {
		return nil, ErrNotFound
	}
	return cloneSession(e.session), nil
}

func (m *MemoryStore) SessionByDBSCID(_ context.Context, dbscID string, now time.Time) (*Session, error) {
	if dbscID == "" {
		return nil, ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.sessions {
		if e.session.DBSCID == dbscID {
			if !e.session.DeviceBound() || !now.Before(e.session.IdleExpiresAt) || !now.Before(e.session.AbsoluteExpiresAt) {
				return nil, ErrNotFound
			}
			return cloneSession(e.session), nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) BindSessionDBSC(_ context.Context, sessionID, alg string, pubKeyJWK []byte, now time.Time, cookieTTL, idleTTL time.Duration) (string, *Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.sessions[sessionID]
	if !ok {
		return "", nil, ErrNotFound
	}
	now = now.Truncate(time.Second)
	if !now.Before(e.session.ExpiresAt) || !now.Before(e.session.IdleExpiresAt) || !now.Before(e.session.AbsoluteExpiresAt) {
		return "", nil, ErrNotFound
	}
	if e.session.DeviceBound() {
		return "", nil, ErrConflict
	}
	newToken := RandomToken(32)
	idleExp := clampTime(now.Add(idleTTL), e.session.AbsoluteExpiresAt)
	cookieExp := clampTime(now.Add(cookieTTL), idleExp)
	prevExp := clampTime(now.Add(DBSCRotationGrace), clampTime(e.session.ExpiresAt, idleExp))

	e.hasPrevToken = true
	e.prevTokenHash = e.tokenHash
	e.prevExpiresAt = prevExp
	e.tokenHash = HashToken(newToken)
	e.session.ExpiresAt = cookieExp
	e.session.IdleExpiresAt = idleExp
	e.session.LastUsedAt = now
	e.session.DBSCID = RandomToken(16)
	e.session.DBSCPublicKey = append([]byte(nil), pubKeyJWK...)
	e.session.DBSCAlg = alg
	return newToken, cloneSession(e.session), nil
}

func (m *MemoryStore) RefreshSessionDBSC(_ context.Context, sessionID string, now time.Time, cookieTTL, idleTTL time.Duration) (string, *Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.sessions[sessionID]
	if !ok {
		return "", nil, ErrNotFound
	}
	now = now.Truncate(time.Second)
	if !e.session.DeviceBound() || !now.Before(e.session.IdleExpiresAt) || !now.Before(e.session.AbsoluteExpiresAt) {
		return "", nil, ErrNotFound
	}
	newToken := RandomToken(32)
	idleExp := clampTime(now.Add(idleTTL), e.session.AbsoluteExpiresAt)
	cookieExp := clampTime(now.Add(cookieTTL), idleExp)

	if now.Before(e.session.ExpiresAt) {
		e.hasPrevToken = true
		e.prevTokenHash = e.tokenHash
		e.prevExpiresAt = clampTime(now.Add(DBSCRotationGrace), clampTime(e.session.ExpiresAt, idleExp))
	} else {
		e.hasPrevToken = false
		e.prevTokenHash = [32]byte{}
		e.prevExpiresAt = time.Time{}
	}
	e.tokenHash = HashToken(newToken)
	e.session.ExpiresAt = cookieExp
	e.session.IdleExpiresAt = idleExp
	e.session.LastUsedAt = now
	return newToken, cloneSession(e.session), nil
}

func (m *MemoryStore) RotateSession(_ context.Context, oldSessionID string, now time.Time, cookieTTL, idleTTL time.Duration) (string, *Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.sessions[oldSessionID]
	if !ok {
		return "", nil, ErrNotFound
	}
	now = now.Truncate(time.Second)
	if !now.Before(e.session.ExpiresAt) || !now.Before(e.session.IdleExpiresAt) || !now.Before(e.session.AbsoluteExpiresAt) {
		return "", nil, ErrNotFound
	}
	delete(m.sessions, oldSessionID)

	newToken := RandomToken(32)
	idleExp := clampTime(now.Add(idleTTL), e.session.AbsoluteExpiresAt)
	cookieExp := clampTime(now.Add(cookieTTL), idleExp)
	sess := e.session
	sess.ID = RandomToken(16)
	sess.CSRFToken = RandomToken(32)
	sess.ExpiresAt = cookieExp
	sess.IdleExpiresAt = idleExp
	sess.LastUsedAt = now
	m.sessions[sess.ID] = &memSessionEntry{
		tokenHash: HashToken(newToken),
		session:   sess,
	}
	return newToken, cloneSession(sess), nil
}

func (m *MemoryStore) ExtendUnboundSession(_ context.Context, sessionID string, now time.Time, cookieTTL, idleTTL time.Duration) (time.Time, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.sessions[sessionID]
	if !ok {
		return time.Time{}, false, nil
	}
	now = now.Truncate(time.Second)
	if e.session.DeviceBound() || !now.Before(e.session.ExpiresAt) || !now.Before(e.session.IdleExpiresAt) || !now.Before(e.session.AbsoluteExpiresAt) {
		return time.Time{}, false, nil
	}
	newIdle := clampTime(now.Add(idleTTL), e.session.AbsoluteExpiresAt)
	newCookie := clampTime(now.Add(cookieTTL), newIdle)
	e.session.IdleExpiresAt = newIdle
	e.session.ExpiresAt = newCookie
	e.session.LastUsedAt = now
	return newCookie, true, nil
}

func (m *MemoryStore) TouchSessionIdle(_ context.Context, sessionID string, now time.Time, idleTTL time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.sessions[sessionID]
	if !ok {
		return nil
	}
	now = now.Truncate(time.Second)
	if now.Before(e.session.IdleExpiresAt) && now.Before(e.session.AbsoluteExpiresAt) {
		e.session.IdleExpiresAt = clampTime(now.Add(idleTTL), e.session.AbsoluteExpiresAt)
		e.session.LastUsedAt = now
	}
	return nil
}

func (m *MemoryStore) DeleteSession(_ context.Context, sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, sessionID)
	return nil
}

func (m *MemoryStore) DeleteExpiredSessions(_ context.Context, now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	removed := 0
	for id, e := range m.sessions {
		s := &e.session
		if !now.Before(s.AbsoluteExpiresAt) || !now.Before(s.IdleExpiresAt) || (!s.DeviceBound() && !now.Before(s.ExpiresAt)) {
			delete(m.sessions, id)
			removed++
		}
	}
	return removed, nil
}

func (m *MemoryStore) DeleteUserSessions(_ context.Context, userID int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	removed := 0
	for id, e := range m.sessions {
		if e.session.UserID == userID {
			delete(m.sessions, id)
			removed++
		}
	}
	return removed, nil
}

func (m *MemoryStore) SessionsByUser(_ context.Context, userID int64, now time.Time) ([]*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*Session
	for _, e := range m.sessions {
		s := &e.session
		if s.UserID != userID || !now.Before(s.AbsoluteExpiresAt) || !now.Before(s.IdleExpiresAt) || (!s.DeviceBound() && !now.Before(s.ExpiresAt)) {
			continue
		}
		out = append(out, cloneSession(*s))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *MemoryStore) SetSessionClient(_ context.Context, sessionID, clientIP, userAgent string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.sessions[sessionID]; ok {
		e.session.ClientIP = clientIP
		e.session.UserAgent = userAgent
	}
	return nil
}

func (m *MemoryStore) DeleteUserCredentials(_ context.Context, userID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.totps, userID)
	for id, p := range m.passkeys {
		if p.UserID == userID {
			delete(m.passkeys, id)
		}
	}
	if u, ok := m.users[userID]; ok {
		u.TOTPEnabled = false
	}
	return nil
}
