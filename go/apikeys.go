package passgate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// MaxAPIKeysPerUser is the most API keys one user may keep.
	MaxAPIKeysPerUser = 50
	// MaxAPIKeyScopes is the most scopes one API key may list.
	MaxAPIKeyScopes = 32
	// APIKeyHeader carries an API key (RequireAPIKey); Authorization: Bearer <key> works too.
	APIKeyHeader = "X-API-Key"
)

func validAPIKeyPrefix(p string) bool {
	if p == "" || len(p) > 16 {
		return false
	}
	for _, c := range []byte(p) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// validScope: 1 to 64 of a-z, 0-9, '.', '_', ':' and '-'.
func validScope(scope string) bool {
	if scope == "" || len(scope) > 64 {
		return false
	}
	for _, c := range []byte(scope) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte(".:_-", c) >= 0) {
			return false
		}
	}
	return true
}

// CreateAPIKey makes an API key for user (with Config.APIKeys): a long-lived
// secret for a script or another app, named name, limited to scopes (the
// application's names; none: whatever the user may), ending after ttl (zero:
// never). It returns the key, shown this once (only its SHA-256 is kept), and its
// record. Serve it behind step-up (the bundled endpoint is): a key outlives every
// session.
func (s *Service) CreateAPIKey(ctx context.Context, user *User, name string, scopes []string, ttl time.Duration) (string, *APIKeyRecord, error) {
	cfg := s.conf()
	if !cfg.APIKeys {
		return "", nil, ErrNotFound
	}
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 64 {
		return "", nil, fmt.Errorf("%w: name the key (up to 64 characters)", ErrInvalidInput)
	}
	if len(scopes) > MaxAPIKeyScopes || !all(scopes, validScope) {
		return "", nil, fmt.Errorf("%w: up to %d scopes, each 1 to 64 of a-z, 0-9 and . _ : -", ErrInvalidInput, MaxAPIKeyScopes)
	}
	scopes = slices.Compact(slices.Sorted(slices.Values(scopes)))
	existing, err := s.store.APIKeysByUser(ctx, user.ID)
	if err != nil {
		return "", nil, err
	}
	if len(existing) >= MaxAPIKeysPerUser {
		return "", nil, fmt.Errorf("%w: a user may keep up to %d API keys", ErrInvalidInput, MaxAPIKeysPerUser)
	}
	now := s.now()
	var expires time.Time
	if ttl > 0 {
		expires = now.Add(max(ttl, time.Second))
	}
	key := cfg.APIKeyPrefix + RandomToken(32)
	rec, err := s.store.AddAPIKey(ctx, NewAPIKey{
		UserID:    user.ID,
		Name:      name,
		Hint:      key[:len(cfg.APIKeyPrefix)+6],
		KeyHash:   HashToken(key),
		Scopes:    scopes,
		CreatedAt: now,
		ExpiresAt: expires,
	})
	if err != nil {
		return "", nil, err
	}
	s.credentialChanged(ctx, user.ID, CredentialAPIKey, CredentialAdded, rec.ID)
	return key, rec, nil
}

func all[T any](xs []T, ok func(T) bool) bool {
	for _, x := range xs {
		if !ok(x) {
			return false
		}
	}
	return true
}

// ListAPIKeys lists the user's API keys, oldest first (never the keys themselves).
func (s *Service) ListAPIKeys(ctx context.Context, user *User) ([]*APIKeyRecord, error) {
	return s.store.APIKeysByUser(ctx, user.ID)
}

// RevokeAPIKey revokes one of the user's API keys; another user's, or one gone,
// is ErrNotFound.
func (s *Service) RevokeAPIKey(ctx context.Context, user *User, id int64) error {
	if err := s.store.DeleteAPIKey(ctx, user.ID, id); err != nil {
		return err
	}
	s.credentialChanged(ctx, user.ID, CredentialAPIKey, CredentialRemoved, id)
	return nil
}

// AuthenticateAPIKey says whom an API key acts for: its record (check Allows for
// a scope) and its user. ErrUnauthenticated for a key unknown, revoked or
// expired, or whose user is disabled or not allowed, and with API keys off. Its
// use is noted (at most once a minute).
func (s *Service) AuthenticateAPIKey(ctx context.Context, key string) (*APIKeyRecord, *User, error) {
	cfg := s.conf()
	if !cfg.APIKeys || !strings.HasPrefix(key, cfg.APIKeyPrefix) {
		return nil, nil, ErrUnauthenticated
	}
	rec, err := s.store.APIKeyByHash(ctx, HashToken(key))
	if errors.Is(err, ErrNotFound) {
		return nil, nil, ErrUnauthenticated
	}
	if err != nil {
		return nil, nil, err
	}
	now := s.now()
	if !rec.ExpiresAt.IsZero() && !rec.ExpiresAt.After(now) {
		return nil, nil, ErrUnauthenticated
	}
	user, err := s.store.UserByID(ctx, rec.UserID)
	if err != nil || user.Disabled || !s.emailPolicyAllows(user) {
		return nil, nil, ErrUnauthenticated
	}
	if now.Sub(rec.LastUsedAt) >= time.Minute {
		if err := s.store.TouchAPIKey(ctx, rec.ID, now); err != nil {
			return nil, nil, err
		}
		rec.LastUsedAt = now.Truncate(time.Second)
	}
	return rec, user, nil
}

type apiKeyCtxKey struct{}

// APIKeyAuthenticated is the API key a request came with and the user it acts
// for, attached to request context by Service.RequireAPIKey.
type APIKeyAuthenticated struct {
	Key  *APIKeyRecord
	User *User
}

// CurrentAPIKey extracts the APIKeyAuthenticated set by RequireAPIKey, or nil.
func CurrentAPIKey(r *http.Request) *APIKeyAuthenticated {
	a, _ := r.Context().Value(apiKeyCtxKey{}).(*APIKeyAuthenticated)
	return a
}

// RequireAPIKey guards the application's own routes that scripts and other apps
// call with an API key (X-API-Key: <key>, or Authorization: Bearer <key>): the
// key and its user go into the request's context (CurrentAPIKey); with no key, or
// one that does not work, 401. No cookie, CSRF token or step-up: a key is its own
// credential. Check its scopes in the handler.
//
//	mux.Handle("GET /api/v1/songs", svc.RequireAPIKey(http.HandlerFunc(listSongs)))
func (s *Service) RequireAPIKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimSpace(r.Header.Get(APIKeyHeader))
		if key == "" {
			key = bearerToken(r)
		}
		if key == "" {
			writeError(w, http.StatusUnauthorized, "An API key is required.")
			return
		}
		rec, user, err := s.AuthenticateAPIKey(r.Context(), key)
		if errors.Is(err, ErrUnauthenticated) {
			writeError(w, http.StatusUnauthorized, "That API key does not work.")
			return
		}
		if err != nil {
			s.writeAuthError(w, err)
			return
		}
		ctx := context.WithValue(r.Context(), apiKeyCtxKey{}, &APIKeyAuthenticated{Key: rec, User: user})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Service) handleAPIKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.ListAPIKeys(r.Context(), CurrentAuth(r).User)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	if keys == nil {
		keys = []*APIKeyRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"api_keys": keys})
}

func (s *Service) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name          string   `json:"name"`
		Scopes        []string `json:"scopes"`
		ExpiresInDays int      `json:"expires_in_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body.")
		return
	}
	var ttl time.Duration
	if req.ExpiresInDays > 0 {
		ttl = time.Duration(req.ExpiresInDays) * 24 * time.Hour
	}
	key, rec, err := s.CreateAPIKey(r.Context(), CurrentAuth(r).User, req.Name, req.Scopes, ttl)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"key": key, "api_key": rec})
}

func (s *Service) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(pathID(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Invalid API key ID.")
		return
	}
	if err := s.RevokeAPIKey(r.Context(), CurrentAuth(r).User, id); err != nil {
		s.writeAuthError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
