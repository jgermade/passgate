package passgate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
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

// stepUpStore keeps short-lived, single-use step-up tokens in the EphemeralStore, each bound
// to a rotated session and its user (one per session: a session rotates on each step-up).
type stepUpStore struct {
	ephemeralUse
	mu  sync.Mutex
	ttl time.Duration
}

func newStepUpStore(ttl time.Duration) *stepUpStore {
	return &stepUpStore{ttl: ttl}
}

func (st *stepUpStore) setTTL(ttl time.Duration) {
	st.mu.Lock()
	st.ttl = ttl
	st.mu.Unlock()
}

func grantOf(sessionID string, userID int64) []byte {
	return []byte(strconv.FormatInt(userID, 10) + ":" + sessionID)
}

func (st *stepUpStore) issue(ctx context.Context, sessionID string, userID int64, now time.Time) string {
	st.mu.Lock()
	expires := now.Add(st.ttl)
	st.mu.Unlock()
	tok := RandomToken(32)
	if err := st.store.Put(ctx, "stepup:"+tok, grantOf(sessionID, userID), now, expires); err != nil {
		st.failed("step-up", err)
	}
	if err := st.store.Put(ctx, "stepup-of:"+sessionID, []byte(tok), now, expires); err != nil {
		st.failed("step-up", err)
	}
	return tok
}

func (st *stepUpStore) consume(ctx context.Context, token, sessionID string, userID int64, now time.Time) bool {
	if token == "" {
		return false
	}
	grant, ok, err := st.store.Take(ctx, "stepup:"+token, now)
	if err != nil {
		st.failed("step-up", err)
		return false
	}
	if !ok || !bytes.Equal(grant, grantOf(sessionID, userID)) {
		return false
	}
	if err := st.store.Clear(ctx, "stepup-of:"+sessionID); err != nil {
		st.failed("step-up", err)
	}
	return true
}

func (st *stepUpStore) revokeSession(ctx context.Context, sessionID string) {
	if sessionID == "" {
		return
	}
	tok, ok, err := st.store.Take(ctx, "stepup-of:"+sessionID, time.Unix(0, 0))
	if err != nil {
		st.failed("step-up", err)
		return
	}
	if ok {
		if err := st.store.Clear(ctx, "stepup:"+string(tok)); err != nil {
			st.failed("step-up", err)
		}
	}
}
