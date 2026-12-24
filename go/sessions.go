package passgate

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// SessionInfo is one of a user's sessions as a list of them shows it
// (Service.ListSessions): where and when it started and was last used, never its
// token.
type SessionInfo struct {
	// ID revokes it with Service.RevokeUserSession.
	ID         string    `json:"id"`
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at"`
	// ExpiresAt is when it ends at the latest (its absolute ceiling).
	ExpiresAt time.Time `json:"expires_at"`
	ClientIP  string    `json:"client_ip,omitempty"`
	UserAgent string    `json:"user_agent,omitempty"`
	// DeviceBound: bound to a device key (DBSC). Bearer: a native client's.
	DeviceBound bool `json:"device_bound"`
	Bearer      bool `json:"bearer"`
	// Current: the session the list was asked from.
	Current bool `json:"current"`
}

// ListSessions returns the user's live sessions, newest first; current (the
// session asking, or nil) is marked.
func (s *Service) ListSessions(ctx context.Context, user *User, current *Session) ([]SessionInfo, error) {
	sessions, err := s.store.SessionsByUser(ctx, user.ID, s.now())
	if err != nil {
		return nil, err
	}
	out := make([]SessionInfo, 0, len(sessions))
	for _, sess := range sessions {
		out = append(out, SessionInfo{
			ID:          sess.ID,
			CreatedAt:   sess.CreatedAt,
			LastUsedAt:  sess.LastUsedAt,
			ExpiresAt:   sess.AbsoluteExpiresAt,
			ClientIP:    sess.ClientIP,
			UserAgent:   sess.UserAgent,
			DeviceBound: sess.DeviceBound(),
			Bearer:      sess.Bearer,
			Current:     current != nil && current.ID == sess.ID,
		})
	}
	return out, nil
}

// RevokeUserSession revokes one of the user's sessions by its ID ("sign out that
// device"); another user's, or one already gone, is ErrNotFound.
func (s *Service) RevokeUserSession(ctx context.Context, user *User, sessionID string) error {
	sess, err := s.store.SessionByID(ctx, sessionID, s.now())
	if err != nil {
		return err
	}
	if sess.UserID != user.ID {
		return ErrNotFound
	}
	return s.endSession(ctx, sess, SessionRevoked)
}

// RevokeOtherSessions revokes every session of the user but keep ("sign out
// everywhere else"); it returns how many.
func (s *Service) RevokeOtherSessions(ctx context.Context, user *User, keep *Session) (int, error) {
	sessions, err := s.store.SessionsByUser(ctx, user.ID, s.now())
	if err != nil {
		return 0, err
	}
	n := 0
	for _, sess := range sessions {
		if keep != nil && sess.ID == keep.ID {
			continue
		}
		if err := s.endSession(ctx, sess, SessionRevoked); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// RevokeAllSessions revokes every session of the user, the asking one included
// ("sign out everywhere"); it returns how many there were.
func (s *Service) RevokeAllSessions(ctx context.Context, userID int64) (int, error) {
	sessions, _ := s.store.SessionsByUser(ctx, userID, s.now())
	for _, sess := range sessions {
		s.dbsc.revoke(ctx, "reg", sess.ID)
		if sess.DBSCID != "" {
			s.dbsc.revoke(ctx, "ref", sess.DBSCID)
		}
		s.stepUp.revokeSession(ctx, sess.ID)
	}
	n, err := s.store.DeleteUserSessions(ctx, userID)
	if err != nil {
		return n, err
	}
	for _, sess := range sessions {
		s.emit(ctx, Event{Kind: EventSessionEnded, UserID: userID, SessionID: sess.ID, Reason: SessionRevoked})
	}
	return n, nil
}

// NoteSessionClient notes where a session started (the HTTP layer's, as it
// starts one): the client's IP and User-Agent, kept to 64 and 256 characters,
// shown by ListSessions.
func (s *Service) NoteSessionClient(ctx context.Context, sessionID, clientIP, userAgent string) error {
	clip := func(v string, n int) string {
		v = strings.TrimSpace(v)
		if r := []rune(v); len(r) > n {
			return string(r[:n])
		}
		return v
	}
	return s.store.SetSessionClient(ctx, sessionID, clip(clientIP, 64), clip(userAgent, 256))
}

// SessionClient notes the client's IP and User-Agent on each session a response
// starts or rotates (Service.NoteSessionClient), for ListSessions. Every handler
// of Handlers is wrapped in it, inside BearerTransport.
func (s *Service) SessionClient(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(&clientNoter{ResponseWriter: w, s: s, r: r}, r)
	})
}

// clientNoter looks, as the headers are written, for a session cookie set.
type clientNoter struct {
	http.ResponseWriter
	s     *Service
	r     *http.Request
	wrote bool
}

func (c *clientNoter) WriteHeader(status int) {
	if c.wrote {
		return
	}
	c.wrote = true
	name := c.s.conf().CookieNames().Session
	for _, ck := range (&http.Response{Header: c.Header()}).Cookies() {
		if ck.Name != name || ck.Value == "" || ck.MaxAge < 0 {
			continue
		}
		if sess, err := c.s.store.SessionByToken(c.r.Context(), ck.Value, c.s.now()); err == nil {
			_ = c.s.NoteSessionClient(c.r.Context(), sess.ID, c.s.ClientIP(c.r), c.r.UserAgent())
		}
	}
	c.ResponseWriter.WriteHeader(status)
}

func (c *clientNoter) Write(p []byte) (int, error) {
	if !c.wrote {
		c.WriteHeader(http.StatusOK)
	}
	return c.ResponseWriter.Write(p)
}

func (s *Service) handleSessions(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	sessions, err := s.ListSessions(r.Context(), a.User, a.Session)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (s *Service) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	id := pathID(r, "id")
	if err := s.RevokeUserSession(r.Context(), a.User, id); err != nil {
		s.writeAuthError(w, err)
		return
	}
	if id == a.Session.ID && !a.Session.Bearer {
		s.clearCookie(w, s.conf().CookieNames().Session)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	n, err := s.RevokeOtherSessions(r.Context(), a.User, a.Session)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": n})
}
