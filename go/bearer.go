package passgate

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

const (
	// TransportHeader asks a login for a bearer session ("bearer") in place of cookies.
	TransportHeader = "X-Session-Transport"
	// FlowHeader carries a flow's state ("name=value") for a native client in place
	// of a cookie: sent by the server where it would set the cookie (an empty value
	// clears it), echoed by the client on the flow's next request.
	FlowHeader = "X-PassGate-Flow"
)

// bearerToken is the token of an Authorization: Bearer header, or "".
func bearerToken(r *http.Request) string {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

// wantsBearer is whether a request is a native client's, answered with bearer
// tokens and flow headers in place of cookies: BearerSessions on, and a bearer
// token or X-Session-Transport: bearer. (A browser never sends either header by
// itself, so a cross-site request cannot claim it.)
func (s *Service) wantsBearer(r *http.Request) bool {
	return s.conf().BearerSessions &&
		(bearerToken(r) != "" || strings.EqualFold(strings.TrimSpace(r.Header.Get(TransportHeader)), "bearer"))
}

func (s *Service) flowCookieNames() []string {
	n := s.conf().CookieNames()
	return []string{n.EmailLogin, n.Passkey, n.StepUp, n.MFA, n.EmailVerify, n.EmailChange, n.StepUpEmail}
}

// BearerTransport serves native clients with bearer sessions (Config.BearerSessions)
// for requests carrying Authorization: Bearer or X-Session-Transport: bearer; others
// pass untouched. Every handler of Handlers is wrapped in it. The same flows as a
// browser's, cookies swapped for headers:
//
//   - Coming in, the request's cookies are dropped (nothing ambient: no CSRF to
//     guard against), and each X-PassGate-Flow: name=value header becomes a cookie
//     for the flow's handler.
//   - Going out, each flow cookie set becomes an X-PassGate-Flow header; a session
//     started becomes a bearer session, its token in the JSON body ("token",
//     "expires_at" in Unix seconds) in place of "csrf"; DBSC's registration header
//     is dropped.
func (s *Service) BearerTransport(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.wantsBearer(r) {
			next.ServeHTTP(w, r)
			return
		}
		flowNames := s.flowCookieNames()
		isFlow := func(name string) bool {
			for _, n := range flowNames {
				if n == name {
					return true
				}
			}
			return false
		}
		var flows []string
		for _, header := range r.Header.Values(FlowHeader) {
			for _, pair := range strings.Split(header, ";") {
				name, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
				name, value = strings.TrimSpace(name), strings.TrimSpace(value)
				if ok && value != "" && isFlow(name) {
					flows = append(flows, name+"="+value)
				}
			}
		}
		r = r.Clone(r.Context())
		r.Header.Del("Cookie")
		if len(flows) > 0 {
			r.Header.Set("Cookie", strings.Join(flows, "; "))
		}

		rec := &recordedResponse{header: http.Header{}, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		out := w.Header()
		for k, v := range rec.header {
			if k == "Set-Cookie" || k == "Secure-Session-Registration" {
				continue
			}
			out[k] = v
		}
		sessionName := s.conf().CookieNames().Session
		sessionToken := ""
		for _, c := range (&http.Response{Header: rec.header}).Cookies() {
			switch {
			case c.Name == sessionName:
				if c.Value != "" && c.MaxAge >= 0 {
					sessionToken = c.Value
				}
			case isFlow(c.Name):
				value := c.Value
				if c.MaxAge < 0 {
					value = ""
				}
				out.Add(FlowHeader, c.Name+"="+value)
			}
		}
		if sessionToken == "" {
			w.WriteHeader(rec.status)
			_, _ = w.Write(rec.body.Bytes())
			return
		}
		s.writeBearerSession(w, r, sessionToken, rec)
	})
}

// writeBearerSession answers a login that started a session with a bearer session
// for the same user, its token in the body in place of the CSRF token.
func (s *Service) writeBearerSession(w http.ResponseWriter, r *http.Request, token string, rec *recordedResponse) {
	started, err := s.ExchangeForBearer(r.Context(), token)
	if err != nil {
		w.Header().Del("Content-Length")
		s.writeAuthError(w, err)
		return
	}
	_ = s.NoteSessionClient(r.Context(), started.Session.ID, s.ClientIP(r), r.UserAgent())
	body := map[string]any{}
	if err := json.Unmarshal(rec.body.Bytes(), &body); err != nil {
		body = map[string]any{}
	}
	delete(body, "csrf")
	body["token"] = started.CookieToken
	body["expires_at"] = started.Session.ExpiresAt.Unix()
	h := w.Header()
	h.Del(csrfHeader)
	h.Del("Content-Length")
	encoded, _ := json.Marshal(body)
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(encoded)+1))
	w.WriteHeader(rec.status)
	_, _ = w.Write(append(encoded, '\n'))
}

// recordedResponse holds a handler's answer for BearerTransport to rewrite.
type recordedResponse struct {
	header      http.Header
	status      int
	wroteHeader bool
	body        bytes.Buffer
}

func (r *recordedResponse) Header() http.Header { return r.header }

func (r *recordedResponse) WriteHeader(status int) {
	if !r.wroteHeader {
		r.status, r.wroteHeader = status, true
	}
}

func (r *recordedResponse) Write(p []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	return r.body.Write(p)
}
