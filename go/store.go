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

// User is an account identified by a verified email address.
type User struct {
	ID          int64     `json:"id"`
	Email       string    `json:"email"`
	WebAuthnID  []byte    `json:"-"`
	Disabled    bool      `json:"disabled"`
	CreatedAt   time.Time `json:"created_at"`
	LastLoginAt time.Time `json:"last_login_at"`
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
	// CookieExtended is true when AuthenticateCookie slid an active unbound
	// session's expiry and the HTTP layer should re-emit Set-Cookie.
	CookieExtended bool `json:"-"`
}

// DeviceBound reports whether this session is cryptographically bound to a DBSC device key.
func (s *Session) DeviceBound() bool {
	return s.DBSCID != "" && len(s.DBSCPublicKey) > 0
}

// Store persists users, passkeys, and sessions. Built-in MemoryStore and
// github.com/jgermade/passgate/go/sqlite.Store implement this interface.
type Store interface {
	EnsureUser(ctx context.Context, email string, now time.Time) (*User, error)
	UserByID(ctx context.Context, id int64) (*User, error)
	UserByEmail(ctx context.Context, email string) (*User, error)
	UserByWebAuthnID(ctx context.Context, webAuthnID []byte) (*User, error)
	// SetUserDisabled enables or disables a user. Disabling MUST revoke all of the user's sessions and DBSC keys.
	SetUserDisabled(ctx context.Context, userID int64, disabled bool) error
	// DeleteUser deletes a user and cascade-deletes their passkeys, sessions, and DBSC keys.
	DeleteUser(ctx context.Context, userID int64) error

	AddPasskey(ctx context.Context, userID int64, name string, credentialID, credentialJSON []byte, now time.Time) (*PasskeyRecord, error)
	PasskeysByUser(ctx context.Context, userID int64) ([]*PasskeyRecord, error)
	UpdatePasskey(ctx context.Context, credentialID, credentialJSON []byte, now time.Time) error
	DeletePasskey(ctx context.Context, userID, passkeyID int64) error

	// CreateSession starts a session and returns (secretCookieToken, session).
	// Implementations MUST store only a SHA-256 hash of the token.
	CreateSession(ctx context.Context, userID int64, now time.Time, cookieTTL, idleTTL, maxTTL time.Duration) (string, *Session, error)
	// SessionByToken looks up a live session by its short-lived cookie token
	// (also accepting the previous token within DBSCRotationGrace).
	SessionByToken(ctx context.Context, token string, now time.Time) (*Session, *User, error)
	SessionByID(ctx context.Context, id string, now time.Time) (*Session, *User, error)
	// SessionByDBSCID looks up a DBSC-bound session by dbsc_id even after its
	// short cookie expired, while within idle and absolute limits.
	SessionByDBSCID(ctx context.Context, dbscID string, now time.Time) (*Session, *User, error)
	// BindSessionDBSC binds a public key to an unbound live session and rotates
	// its cookie token while keeping the prior token valid for DBSCRotationGrace.
	BindSessionDBSC(ctx context.Context, sessionID, alg string, pubKeyJWK []byte, now time.Time, cookieTTL, idleTTL time.Duration) (string, *Session, error)
	// RefreshSessionDBSC rotates the short-lived cookie token of a DBSC-bound
	// session. When refreshing proactively, keeps the previous token valid for DBSCRotationGrace.
	RefreshSessionDBSC(ctx context.Context, sessionID string, now time.Time, cookieTTL, idleTTL time.Duration) (string, *Session, error)
	// RotateSession replaces session ID, cookie token, and CSRF token on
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
	mu            sync.Mutex
	nextUserID    int64
	nextPasskeyID int64
	users         map[int64]*User
	passkeys      map[int64]*PasskeyRecord
	sessions      map[string]*memSessionEntry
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
		users:    map[int64]*User{},
		passkeys: map[int64]*PasskeyRecord{},
		sessions: map[string]*memSessionEntry{},
	}
}

func cloneUser(u *User) *User {
	cp := *u
	cp.WebAuthnID = append([]byte(nil), u.WebAuthnID...)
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
		if u.Email == email {
			return cloneUser(u), nil
		}
	}
	m.nextUserID++
	u := &User{
		ID:         m.nextUserID,
		Email:      email,
		WebAuthnID: newWebAuthnID(),
		CreatedAt:  now.Truncate(time.Second),
	}
	m.users[u.ID] = u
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
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Email == email {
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

func (m *MemoryStore) SetUserDisabled(_ context.Context, userID int64, disabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return ErrNotFound
	}
	u.Disabled = disabled
	if disabled {
		for id, e := range m.sessions {
			if e.session.UserID == userID {
				delete(m.sessions, id)
			}
		}
	}
	return nil
}

func (m *MemoryStore) DeleteUser(_ context.Context, userID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[userID]; !ok {
		return ErrNotFound
	}
	delete(m.users, userID)
	for id, p := range m.passkeys {
		if p.UserID == userID {
			delete(m.passkeys, id)
		}
	}
	for id, e := range m.sessions {
		if e.session.UserID == userID {
			delete(m.sessions, id)
		}
	}
	return nil
}

func (m *MemoryStore) AddPasskey(_ context.Context, userID int64, name string, credentialID, credentialJSON []byte, now time.Time) (*PasskeyRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[userID]; !ok {
		return nil, ErrNotFound
	}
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

func (m *MemoryStore) CreateSession(_ context.Context, userID int64, now time.Time, cookieTTL, idleTTL, maxTTL time.Duration) (string, *Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return "", nil, ErrNotFound
	}
	now = now.Truncate(time.Second)
	u.LastLoginAt = now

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
	}
	m.sessions[sess.ID] = &memSessionEntry{
		tokenHash: HashToken(token),
		session:   sess,
	}
	return token, cloneSession(sess), nil
}

func (m *MemoryStore) SessionByToken(_ context.Context, token string, now time.Time) (*Session, *User, error) {
	target := HashToken(token)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.sessions {
		if e.tokenHash == target {
			u, ok := m.users[e.session.UserID]
			if !ok || u.Disabled || !now.Before(e.session.ExpiresAt) || !now.Before(e.session.IdleExpiresAt) || !now.Before(e.session.AbsoluteExpiresAt) {
				return nil, nil, ErrNotFound
			}
			return cloneSession(e.session), cloneUser(u), nil
		}
	}
	for _, e := range m.sessions {
		if e.hasPrevToken && e.prevTokenHash == target && now.Before(e.prevExpiresAt) {
			u, ok := m.users[e.session.UserID]
			if !ok || u.Disabled || !now.Before(e.session.IdleExpiresAt) || !now.Before(e.session.AbsoluteExpiresAt) {
				return nil, nil, ErrNotFound
			}
			sess := cloneSession(e.session)
			sess.PrevTokenUsed = true
			return sess, cloneUser(u), nil
		}
	}
	return nil, nil, ErrNotFound
}

func (m *MemoryStore) SessionByID(_ context.Context, id string, now time.Time) (*Session, *User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.sessions[id]
	if !ok {
		return nil, nil, ErrNotFound
	}
	u, ok := m.users[e.session.UserID]
	if !ok || u.Disabled || !now.Before(e.session.IdleExpiresAt) || !now.Before(e.session.AbsoluteExpiresAt) {
		return nil, nil, ErrNotFound
	}
	if !e.session.DeviceBound() && !now.Before(e.session.ExpiresAt) {
		return nil, nil, ErrNotFound
	}
	return cloneSession(e.session), cloneUser(u), nil
}

func (m *MemoryStore) SessionByDBSCID(_ context.Context, dbscID string, now time.Time) (*Session, *User, error) {
	if dbscID == "" {
		return nil, nil, ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.sessions {
		if e.session.DBSCID == dbscID {
			u, ok := m.users[e.session.UserID]
			if !ok || u.Disabled || !e.session.DeviceBound() || !now.Before(e.session.IdleExpiresAt) || !now.Before(e.session.AbsoluteExpiresAt) {
				return nil, nil, ErrNotFound
			}
			return cloneSession(e.session), cloneUser(u), nil
		}
	}
	return nil, nil, ErrNotFound
}

func (m *MemoryStore) BindSessionDBSC(_ context.Context, sessionID, alg string, pubKeyJWK []byte, now time.Time, cookieTTL, idleTTL time.Duration) (string, *Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.sessions[sessionID]
	if !ok {
		return "", nil, ErrNotFound
	}
	u, ok := m.users[e.session.UserID]
	now = now.Truncate(time.Second)
	if !ok || u.Disabled || !now.Before(e.session.ExpiresAt) || !now.Before(e.session.IdleExpiresAt) || !now.Before(e.session.AbsoluteExpiresAt) {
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
	u, ok := m.users[e.session.UserID]
	now = now.Truncate(time.Second)
	if !ok || u.Disabled || !e.session.DeviceBound() || !now.Before(e.session.IdleExpiresAt) || !now.Before(e.session.AbsoluteExpiresAt) {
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
	return newToken, cloneSession(e.session), nil
}

func (m *MemoryStore) RotateSession(_ context.Context, oldSessionID string, now time.Time, cookieTTL, idleTTL time.Duration) (string, *Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.sessions[oldSessionID]
	if !ok {
		return "", nil, ErrNotFound
	}
	u, ok := m.users[e.session.UserID]
	now = now.Truncate(time.Second)
	if !ok || u.Disabled || !now.Before(e.session.ExpiresAt) || !now.Before(e.session.IdleExpiresAt) || !now.Before(e.session.AbsoluteExpiresAt) {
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
