package passgate

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// StepUpHeader is the HTTP header carrying a single-use passkey step-up token.
const StepUpHeader = "X-Step-Up-Token"

type passkeyUser struct {
	user   *User
	handle []byte
	creds  []webauthn.Credential
}

func (p *passkeyUser) WebAuthnID() []byte                         { return p.handle }
func (p *passkeyUser) WebAuthnName() string                       { return p.user.AccountLabel() }
func (p *passkeyUser) WebAuthnDisplayName() string                { return p.user.AccountLabel() }
func (p *passkeyUser) WebAuthnCredentials() []webauthn.Credential { return p.creds }

type passkeyCeremony struct {
	Session webauthn.SessionData `json:"s"`
	UserID  int64                `json:"u,omitempty"`
}

// webAuthnHandleFor is the user's WebAuthn user handle, given now if they had none.
func (s *Service) webAuthnHandleFor(ctx context.Context, userID int64) ([]byte, error) {
	h, err := s.store.WebAuthnHandle(ctx, userID)
	if err != nil || len(h) > 0 {
		return h, err
	}
	if err := s.store.SetWebAuthnHandle(ctx, userID, newWebAuthnID()); err != nil {
		return nil, err
	}
	return s.store.WebAuthnHandle(ctx, userID)
}

func (s *Service) loadPasskeyUser(ctx context.Context, u *User) (*passkeyUser, error) {
	handle, err := s.webAuthnHandleFor(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	records, err := s.store.PasskeysByUser(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	pu := &passkeyUser{user: u, handle: handle, creds: make([]webauthn.Credential, 0, len(records))}
	for _, r := range records {
		var c webauthn.Credential
		if err := json.Unmarshal(r.CredentialJSON, &c); err != nil {
			return nil, fmt.Errorf("decode passkey %d: %w", r.ID, err)
		}
		pu.creds = append(pu.creds, c)
	}
	return pu, nil
}

func sanitizePasskeyName(raw string) string {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "Passkey"
	}
	runes := []rune(name)
	if len(runes) > 64 {
		return string(runes[:64])
	}
	return name
}

type stepUpGrant struct {
	sessionID string
	userID    int64
	expires   time.Time
}

type stepUpStore struct {
	mu     sync.Mutex
	ttl    time.Duration
	grants map[string]stepUpGrant
}

func newStepUpStore(ttl time.Duration) *stepUpStore {
	return &stepUpStore{ttl: ttl, grants: map[string]stepUpGrant{}}
}

func (st *stepUpStore) setTTL(ttl time.Duration) {
	st.mu.Lock()
	st.ttl = ttl
	st.mu.Unlock()
}

func (st *stepUpStore) issue(sessionID string, userID int64, now time.Time) string {
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.grants) > 1024 {
		for tok, g := range st.grants {
			if !now.Before(g.expires) {
				delete(st.grants, tok)
			}
		}
	}
	tok := RandomToken(32)
	st.grants[tok] = stepUpGrant{sessionID: sessionID, userID: userID, expires: now.Add(st.ttl)}
	return tok
}

func (st *stepUpStore) consume(token, sessionID string, userID int64, now time.Time) bool {
	if token == "" {
		return false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	g, ok := st.grants[token]
	if !ok {
		return false
	}
	delete(st.grants, token)
	return g.sessionID == sessionID && g.userID == userID && now.Before(g.expires)
}

func (st *stepUpStore) revokeSession(sessionID string) {
	if sessionID == "" {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	for tok, g := range st.grants {
		if g.sessionID == sessionID {
			delete(st.grants, tok)
		}
	}
}
