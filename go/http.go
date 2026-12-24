package passgate

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const csrfHeader = "X-CSRF-Token"

type ctxKey struct{}

// Authenticated is the signed-in session and user attached to request context
// by Service.RequireUser.
type Authenticated struct {
	Session *Session
	User    *User
}

// CurrentAuth extracts the Authenticated context value set by RequireUser, or nil.
func CurrentAuth(r *http.Request) *Authenticated {
	a, _ := r.Context().Value(ctxKey{}).(*Authenticated)
	return a
}

type apiErrorBody struct {
	Error          string `json:"error"`
	Expired        bool   `json:"expired,omitempty"`
	StepUpRequired bool   `json:"step_up_required,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, apiErrorBody{Error: msg})
}

func (s *Service) writeAuthError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalidInput):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, ErrUnauthenticated):
		writeError(w, http.StatusUnauthorized, "Your session has ended. Please sign in again.")
	case errors.Is(err, ErrStepUpRequired):
		writeJSON(w, http.StatusForbidden, apiErrorBody{
			Error:          "Confirm with your passkey to continue.",
			StepUpRequired: true,
		})
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrWebAuthn):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "Not found.")
	case errors.Is(err, ErrConflict):
		writeError(w, http.StatusConflict, "Already exists.")
	case errors.Is(err, ErrRateLimited):
		writeError(w, http.StatusTooManyRequests, "Too many codes requested. Wait a few minutes and try again.")
	case errors.Is(err, ErrCodeExpired):
		writeJSON(w, http.StatusUnauthorized, apiErrorBody{
			Error:   "That code has expired or was tried too many times. Ask for a new one.",
			Expired: true,
		})
	case errors.Is(err, ErrInvalidCode):
		writeError(w, http.StatusUnauthorized, "That code is not right. Check the email and try again.")
	case errors.Is(err, ErrDBSCFailed):
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		writeJSON(w, http.StatusUnauthorized, TerminateDBSCInstructions())
	default:
		s.log.Error("passgate internal error", "err", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong.")
	}
}

func (s *Service) sameSite() http.SameSite {
	if s.conf().SameSiteStrict {
		return http.SameSiteStrictMode
	}
	return http.SameSiteLaxMode
}

func (s *Service) setCookie(w http.ResponseWriter, name, value string, expires time.Time) {
	c := &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		Secure:   s.conf().Secure(),
		SameSite: s.sameSite(),
	}
	if !expires.IsZero() {
		d := expires.Sub(s.now())
		if d <= 0 {
			c.MaxAge = -1
		} else {
			c.MaxAge = int((d + time.Second - 1) / time.Second)
		}
	}
	http.SetCookie(w, c)
}

func (s *Service) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.conf().Secure(),
		SameSite: s.sameSite(),
	})
}

func (s *Service) sameOrigin(r *http.Request) bool {
	origin := s.conf().Origin()
	if o := r.Header.Get("Origin"); o != "" {
		return o == origin
	}
	ref := r.Header.Get("Referer")
	return ref == origin || strings.HasPrefix(ref, origin+"/")
}

// ClientIP is the client's address, for the limits per IP and the list of sessions: what
// passgate's handlers use, and yours can pass to the Service's methods. It is where the
// connection comes from (r.RemoteAddr) unless that is one of Config.TrustedProxies: each proxy
// adds to X-Forwarded-For, at the end, the address it saw, so the client is the last one that is
// not a trusted proxy. What is before it, the client wrote. A Unix socket counts as loopback.
func (s *Service) ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if host == "" || host == "@" {
		host = "127.0.0.1"
	}
	client, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	client = client.Unmap().WithZone("")
	networks := s.conf().trustedNetworks()
	trusted := func(ip netip.Addr) bool {
		return slices.ContainsFunc(networks, func(n netip.Prefix) bool { return n.Contains(ip) })
	}
	if !trusted(client) {
		return client.String()
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for _, hop := range slices.Backward(hops) {
		ip, ok := parseHop(strings.TrimSpace(hop))
		if !ok {
			break
		}
		client = ip
		if !trusted(ip) {
			break
		}
	}
	return client.String()
}

// parseHop reads an address in X-Forwarded-For; some proxies add the port.
func parseHop(hop string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(hop)
	if err != nil {
		withPort, err := netip.ParseAddrPort(hop)
		if err != nil {
			return netip.Addr{}, false
		}
		ip = withPort.Addr()
	}
	return ip.Unmap().WithZone(""), true
}

// RequireSameOrigin rejects cross-origin unauthenticated POST/DELETE requests
// (a native client's, with Config.BearerSessions, carries no ambient cookie and
// is let through: see BearerTransport).
func (s *Service) RequireSameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if !s.wantsBearer(r) && !s.sameOrigin(r) {
			writeError(w, http.StatusForbidden, "Cross-origin request blocked.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireUser authenticates the short-lived session cookie, slides active
// unbound sessions (re-emitting Set-Cookie), checks Origin + X-CSRF-Token on
// state-changing methods, and attaches *Authenticated to request context.
//
// With Config.BearerSessions, an Authorization: Bearer header is taken instead:
// a bearer session's token, no cookie read, no Origin or CSRF check (a header the
// browser never sends by itself).
func (s *Service) RequireUser(next http.Handler) http.Handler {
	names := s.conf().CookieNames()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token := bearerToken(r); s.conf().BearerSessions && token != "" {
			sess, user, err := s.AuthenticateBearer(r.Context(), token)
			if err != nil {
				s.writeAuthError(w, err)
				return
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
			}
			ctx := context.WithValue(r.Context(), ctxKey{}, &Authenticated{Session: sess, User: user})
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		if skipped := r.Header.Get("Secure-Session-Skipped"); skipped != "" {
			s.log.Warn("passgate: dbsc refresh skipped by browser", "reason", skipped, "path", r.URL.Path, "ip", s.ClientIP(r))
		}
		c, err := r.Cookie(names.Session)
		if err != nil || c.Value == "" {
			s.writeAuthError(w, ErrUnauthenticated)
			return
		}
		sess, user, err := s.AuthenticateCookie(r.Context(), c.Value)
		if err != nil {
			s.clearCookie(w, names.Session)
			s.writeAuthError(w, err)
			return
		}
		if sess.CookieExtended {
			s.setCookie(w, names.Session, c.Value, sess.ExpiresAt)
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
			if !s.sameOrigin(r) {
				writeError(w, http.StatusForbidden, "Cross-origin request blocked.")
				return
			}
			if !constantTimeEq(r.Header.Get(csrfHeader), sess.CSRFToken) {
				writeError(w, http.StatusForbidden, "Invalid request token. Reload the page and try again.")
				return
			}
		}
		ctx := context.WithValue(r.Context(), ctxKey{}, &Authenticated{Session: sess, User: user})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireStepUp enforces a recent, single-use, user-verified passkey step-up
// (X-Step-Up-Token) whenever passkeys are enabled and the user has at least
// one passkey registered. Layer inside RequireUser.
func (s *Service) RequireStepUp(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := CurrentAuth(r)
		if a == nil {
			s.writeAuthError(w, ErrUnauthenticated)
			return
		}
		if err := s.VerifyStepUp(r.Context(), a.Session, a.User, r.Header.Get(StepUpHeader)); err != nil {
			s.writeAuthError(w, err)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Handlers are passgate's HTTP endpoints, each a plain http.Handler with its
// guards already in place (same-origin, the signed-in user and CSRF, step-up,
// BearerTransport for native clients, SessionClient noting where sessions start),
// to mount on whatever router the application uses, at the paths it wants:
//
//	h := svc.Handlers()
//	r.Post("/auth/login/email", h.EmailLogin.ServeHTTP) // chi
//	g.POST("/auth/login/email", gin.WrapH(h.EmailLogin)) // gin
//
// Routes lists them with passgate's default paths, and Handler mounts those on
// a net/http mux. Two paths are not free: DBSCRegister and DBSCRefresh must be
// served at Config's DBSCRegisterPath and DBSCRefreshPath (the browser is told
// those), and DeletePasskey, RevokeSession and RevokeAPIKey read the ID from the path value "id"
// where the router sets it (net/http's patterns, chi), otherwise from the
// path's last segment.
type Handlers struct {
	// Same-origin, no session: sign-in, sign-up, email verification.
	EmailLogin, EmailCancel, CodeLogin, PasswordLogin, TOTPLogin          http.Handler
	PasskeyLoginOptions, PasskeyLogin                                     http.Handler
	PasswordRegister, VerifyEmail                                         http.Handler
	MFATOTP, MFAEmailStart, MFAEmailFinish, MFAPasskeyOptions, MFAPasskey http.Handler

	// The signed-in user (CSRF on state-changing methods).
	Logout, Account, PasskeyRegisterOptions, TOTPSetup, TOTPConfirm  http.Handler
	StepUpOptions, StepUp, StepUpTOTP, StepUpEmailStart, StepUpEmail http.Handler
	Sessions, RevokeSession, RevokeOtherSessions, EmailChangeVerify  http.Handler
	APIKeys, RevokeAPIKey                                            http.Handler

	// The signed-in user and a recent step-up.
	PasskeyRegister, DeletePasskey, SetPassword, DeleteTOTP, EmailChange http.Handler
	CreateAPIKey                                                         http.Handler

	// Device Bound Session Credentials, called by the browser itself.
	DBSCRegister, DBSCRefresh http.Handler
}

// Handlers returns passgate's endpoints, guarded, for any router (see Handlers).
func (s *Service) Handlers() Handlers {
	t := func(h http.Handler) http.Handler { return s.BearerTransport(s.SessionClient(h)) }
	sameOrigin := func(fn http.HandlerFunc) http.Handler { return t(s.RequireSameOrigin(fn)) }
	user := func(fn http.HandlerFunc) http.Handler { return t(s.RequireUser(fn)) }
	sensitive := func(fn http.HandlerFunc) http.Handler { return t(s.RequireUser(s.RequireStepUp(fn))) }
	return Handlers{
		EmailLogin:          sameOrigin(s.handleEmailLogin),
		EmailCancel:         sameOrigin(s.handleEmailCancel),
		CodeLogin:           sameOrigin(s.handleCodeLogin),
		PasswordLogin:       sameOrigin(s.handlePasswordLogin),
		TOTPLogin:           sameOrigin(s.handleTOTPLogin),
		PasskeyLoginOptions: sameOrigin(s.handlePasskeyLoginOptions),
		PasskeyLogin:        sameOrigin(s.handlePasskeyLogin),
		PasswordRegister:    sameOrigin(s.handlePasswordRegister),
		VerifyEmail:         sameOrigin(s.handleVerifyEmail),
		MFATOTP:             sameOrigin(s.handleMFATOTP),
		MFAEmailStart:       sameOrigin(s.handleMFAEmailStart),
		MFAEmailFinish:      sameOrigin(s.handleMFAEmailFinish),
		MFAPasskeyOptions:   sameOrigin(s.handleMFAPasskeyOptions),
		MFAPasskey:          sameOrigin(s.handleMFAPasskeyFinish),

		Logout:                 user(s.handleLogout),
		Account:                user(s.handleAccount),
		PasskeyRegisterOptions: user(s.handlePasskeyRegisterOptions),
		TOTPSetup:              user(s.handleTOTPSetup),
		TOTPConfirm:            user(s.handleTOTPConfirm),
		StepUpOptions:          user(s.handleStepUpOptions),
		StepUp:                 user(s.handleStepUp),
		StepUpTOTP:             user(s.handleStepUpTOTP),
		StepUpEmailStart:       user(s.handleStepUpEmailStart),
		StepUpEmail:            user(s.handleStepUpEmail),
		Sessions:               user(s.handleSessions),
		RevokeSession:          user(s.handleRevokeSession),
		RevokeOtherSessions:    user(s.handleRevokeOtherSessions),
		EmailChangeVerify:      user(s.handleEmailChangeVerify),
		APIKeys:                user(s.handleAPIKeys),
		RevokeAPIKey:           user(s.handleRevokeAPIKey),

		PasskeyRegister: sensitive(s.handlePasskeyRegister),
		DeletePasskey:   sensitive(s.handleDeletePasskey),
		SetPassword:     sensitive(s.handleSetPassword),
		DeleteTOTP:      sensitive(s.handleDeleteTOTP),
		EmailChange:     sensitive(s.handleEmailChange),
		CreateAPIKey:    sensitive(s.handleCreateAPIKey),

		DBSCRegister: t(http.HandlerFunc(s.handleDBSCRegister)),
		DBSCRefresh:  t(http.HandlerFunc(s.handleDBSCRefresh)),
	}
}

// Route is one endpoint at passgate's default path: Method and Path (with
// "{id}" for a path parameter) and its guarded Handler.
type Route struct {
	Method  string
	Path    string
	Handler http.Handler
}

// Routes lists every endpoint at passgate's default paths (the README's
// "HTTP Endpoints"), to register on any router in a loop:
//
//	for _, rt := range svc.Routes() {
//		r.Method(rt.Method, rt.Path, rt.Handler) // chi
//	}
func (s *Service) Routes() []Route {
	h := s.Handlers()
	return []Route{
		{http.MethodPost, "/api/login/email", h.EmailLogin},
		{http.MethodDelete, "/api/login/email", h.EmailCancel},
		{http.MethodPost, "/api/login/code", h.CodeLogin},
		{http.MethodPost, "/api/login/password", h.PasswordLogin},
		{http.MethodPost, "/api/login/totp", h.TOTPLogin},
		{http.MethodPost, "/api/login/passkey/options", h.PasskeyLoginOptions},
		{http.MethodPost, "/api/login/passkey", h.PasskeyLogin},

		{http.MethodPost, "/api/login/2fa/totp", h.MFATOTP},
		{http.MethodPost, "/api/login/2fa/email", h.MFAEmailStart},
		{http.MethodPost, "/api/login/2fa/email/verify", h.MFAEmailFinish},
		{http.MethodPost, "/api/login/2fa/passkey/options", h.MFAPasskeyOptions},
		{http.MethodPost, "/api/login/2fa/passkey", h.MFAPasskey},

		{http.MethodPost, "/api/register/password", h.PasswordRegister},
		{http.MethodPost, "/api/verify-email", h.VerifyEmail},

		{http.MethodPost, "/api/logout", h.Logout},
		{http.MethodGet, "/api/account", h.Account},
		{http.MethodPost, "/api/account/passkeys/options", h.PasskeyRegisterOptions},
		{http.MethodPost, "/api/account/passkeys", h.PasskeyRegister},
		{http.MethodDelete, "/api/account/passkeys/{id}", h.DeletePasskey},
		{http.MethodPost, "/api/account/password", h.SetPassword},
		{http.MethodPost, "/api/account/email", h.EmailChange},
		{http.MethodPost, "/api/account/email/verify", h.EmailChangeVerify},
		{http.MethodPost, "/api/account/totp/setup", h.TOTPSetup},
		{http.MethodPost, "/api/account/totp/confirm", h.TOTPConfirm},
		{http.MethodDelete, "/api/account/totp", h.DeleteTOTP},

		{http.MethodGet, "/api/account/sessions", h.Sessions},
		{http.MethodDelete, "/api/account/sessions/{id}", h.RevokeSession},
		{http.MethodPost, "/api/account/sessions/revoke-others", h.RevokeOtherSessions},

		{http.MethodGet, "/api/account/api-keys", h.APIKeys},
		{http.MethodPost, "/api/account/api-keys", h.CreateAPIKey},
		{http.MethodDelete, "/api/account/api-keys/{id}", h.RevokeAPIKey},

		{http.MethodPost, "/api/auth/step-up/options", h.StepUpOptions},
		{http.MethodPost, "/api/auth/step-up", h.StepUp},
		{http.MethodPost, "/api/auth/step-up/totp", h.StepUpTOTP},
		{http.MethodPost, "/api/auth/step-up/email", h.StepUpEmailStart},
		{http.MethodPost, "/api/auth/step-up/email/verify", h.StepUpEmail},

		{http.MethodPost, s.conf().DBSCRegisterPath, h.DBSCRegister},
		{http.MethodPost, s.conf().DBSCRefreshPath, h.DBSCRefresh},
	}
}

// Handler is a shortcut: every Route mounted on a net/http mux, ready to serve.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range s.Routes() {
		mux.Handle(rt.Method+" "+rt.Path, rt.Handler)
	}
	return mux
}

// pathID is a path parameter: the router's path value where it sets one
// (net/http patterns, chi), else the path's last segment.
func pathID(r *http.Request, name string) string {
	if v := r.PathValue(name); v != "" {
		return v
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	return path[strings.LastIndex(path, "/")+1:]
}

func (s *Service) writeStartedSession(w http.ResponseWriter, started *StartedSession) {
	names := s.conf().CookieNames()
	if started.DBSCRegistrationHeader != "" {
		w.Header().Set("Secure-Session-Registration", started.DBSCRegistrationHeader)
	}
	s.setCookie(w, names.Session, started.CookieToken, started.Session.ExpiresAt)
	writeJSON(w, http.StatusOK, map[string]any{
		"user": started.User,
		"csrf": started.Session.CSRFToken,
	})
}

func (s *Service) writeLoginOutcome(w http.ResponseWriter, outcome *LoginOutcome) {
	if outcome.MFARequired {
		s.setCookie(w, s.conf().CookieNames().MFA, outcome.MFACookie, s.now().Add(s.conf().MFAFlowTTL))
		writeJSON(w, http.StatusOK, map[string]any{
			"mfa_required": true,
			"methods":      outcome.Methods,
		})
		return
	}
	s.writeStartedSession(w, outcome.Session)
}

func (s *Service) handleEmailLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email      string `json:"email"`
		Identifier string `json:"identifier"`
		Username   string `json:"username"`
		Locale     string `json:"locale"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body.")
		return
	}
	ident := strings.TrimSpace(req.Identifier)
	if ident == "" {
		ident = strings.TrimSpace(req.Email)
	}
	if ident == "" {
		ident = strings.TrimSpace(req.Username)
	}
	email, flowCookie, err := s.StartEmailLogin(r.Context(), ident, s.ClientIP(r), localeOf(req.Locale, r))
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.setCookie(w, s.conf().CookieNames().EmailLogin, flowCookie, s.now().Add(s.conf().EmailCodeTTL))
	writeJSON(w, http.StatusOK, map[string]string{"email": email})
}

func (s *Service) handleEmailCancel(w http.ResponseWriter, _ *http.Request) {
	s.clearCookie(w, s.conf().CookieNames().EmailLogin)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleCodeLogin(w http.ResponseWriter, r *http.Request) {
	names := s.conf().CookieNames()
	fc, err := r.Cookie(names.EmailLogin)
	if err != nil || fc.Value == "" {
		s.writeAuthError(w, ErrCodeExpired)
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body.")
		return
	}
	prevTok := ""
	if sc, err := r.Cookie(names.Session); err == nil {
		prevTok = sc.Value
	}
	outcome, err := s.FinishEmailLoginOutcome(r.Context(), fc.Value, req.Code, prevTok)
	if err != nil {
		if errors.Is(err, ErrCodeExpired) {
			s.clearCookie(w, names.EmailLogin)
		}
		s.writeAuthError(w, err)
		return
	}
	s.clearCookie(w, names.EmailLogin)
	s.writeLoginOutcome(w, outcome)
}

func (s *Service) handlePasswordLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Identifier string `json:"identifier"`
		Email      string `json:"email"`
		Username   string `json:"username"`
		Password   string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body.")
		return
	}
	ident := strings.TrimSpace(req.Identifier)
	if ident == "" {
		ident = strings.TrimSpace(req.Email)
	}
	if ident == "" {
		ident = strings.TrimSpace(req.Username)
	}
	prevTok := ""
	if sc, err := r.Cookie(s.conf().CookieNames().Session); err == nil {
		prevTok = sc.Value
	}
	outcome, err := s.LoginPassword(r.Context(), ident, req.Password, s.ClientIP(r), prevTok)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.writeLoginOutcome(w, outcome)
}

func (s *Service) handleTOTPLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body.")
		return
	}
	prevTok := ""
	if sc, err := r.Cookie(s.conf().CookieNames().Session); err == nil {
		prevTok = sc.Value
	}
	outcome, err := s.LoginTOTP(r.Context(), req.Code, s.ClientIP(r), prevTok)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.writeLoginOutcome(w, outcome)
}

func (s *Service) handlePasswordRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Username string `json:"username"`
		Password string `json:"password"`
		Locale   string `json:"locale"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body.")
		return
	}
	prevTok := ""
	if sc, err := r.Cookie(s.conf().CookieNames().Session); err == nil {
		prevTok = sc.Value
	}
	out, err := s.RegisterPassword(r.Context(), req.Email, req.Username, req.Password, s.ClientIP(r), localeOf(req.Locale, r), prevTok)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	if out.VerificationRequired {
		s.setCookie(w, s.conf().CookieNames().EmailVerify, out.VerifyCookie, s.now().Add(s.conf().EmailCodeTTL))
		writeJSON(w, http.StatusCreated, map[string]any{
			"verification_required": true,
			"email":                 out.Email,
		})
		return
	}
	s.writeLoginOutcome(w, out.Login)
}

func (s *Service) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	names := s.conf().CookieNames()
	vc, err := r.Cookie(names.EmailVerify)
	if err != nil || vc.Value == "" {
		s.writeAuthError(w, ErrCodeExpired)
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body.")
		return
	}
	prevTok := ""
	if sc, err := r.Cookie(names.Session); err == nil {
		prevTok = sc.Value
	}
	outcome, err := s.VerifyEmailOwnership(r.Context(), vc.Value, req.Code, prevTok)
	if err != nil {
		if errors.Is(err, ErrCodeExpired) {
			s.clearCookie(w, names.EmailVerify)
		}
		s.writeAuthError(w, err)
		return
	}
	s.clearCookie(w, names.EmailVerify)
	s.writeLoginOutcome(w, outcome)
}

func (s *Service) handleMFATOTP(w http.ResponseWriter, r *http.Request) {
	names := s.conf().CookieNames()
	mc, err := r.Cookie(names.MFA)
	if err != nil || mc.Value == "" {
		s.writeAuthError(w, ErrUnauthenticated)
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body.")
		return
	}
	prevTok := ""
	if sc, err := r.Cookie(names.Session); err == nil {
		prevTok = sc.Value
	}
	started, err := s.FinishMFATOTP(r.Context(), mc.Value, req.Code, s.ClientIP(r), prevTok)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.clearCookie(w, names.MFA)
	s.writeStartedSession(w, started)
}

func (s *Service) handleMFAEmailStart(w http.ResponseWriter, r *http.Request) {
	names := s.conf().CookieNames()
	mc, err := r.Cookie(names.MFA)
	if err != nil || mc.Value == "" {
		s.writeAuthError(w, ErrUnauthenticated)
		return
	}
	email, flowCookie, err := s.StartMFAEmail(r.Context(), mc.Value, s.ClientIP(r), localeOf("", r))
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.setCookie(w, names.EmailLogin, flowCookie, s.now().Add(s.conf().EmailCodeTTL))
	writeJSON(w, http.StatusOK, map[string]string{"email": email})
}

func (s *Service) handleMFAEmailFinish(w http.ResponseWriter, r *http.Request) {
	names := s.conf().CookieNames()
	mc, err := r.Cookie(names.MFA)
	if err != nil || mc.Value == "" {
		s.writeAuthError(w, ErrUnauthenticated)
		return
	}
	ec, err := r.Cookie(names.EmailLogin)
	if err != nil || ec.Value == "" {
		s.writeAuthError(w, ErrCodeExpired)
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body.")
		return
	}
	prevTok := ""
	if sc, err := r.Cookie(names.Session); err == nil {
		prevTok = sc.Value
	}
	started, err := s.FinishMFAEmail(r.Context(), mc.Value, ec.Value, req.Code, prevTok)
	if err != nil {
		if errors.Is(err, ErrCodeExpired) {
			s.clearCookie(w, names.EmailLogin)
		}
		s.writeAuthError(w, err)
		return
	}
	s.clearCookie(w, names.EmailLogin)
	s.clearCookie(w, names.MFA)
	s.writeStartedSession(w, started)
}

func (s *Service) handleMFAPasskeyOptions(w http.ResponseWriter, r *http.Request) {
	names := s.conf().CookieNames()
	mc, err := r.Cookie(names.MFA)
	if err != nil || mc.Value == "" {
		s.writeAuthError(w, ErrUnauthenticated)
		return
	}
	opts, cookie, err := s.BeginMFAPasskey(r.Context(), mc.Value)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.setCookie(w, names.Passkey, cookie, s.now().Add(s.conf().PasskeyCeremonyTTL))
	writeJSON(w, http.StatusOK, opts)
}

func (s *Service) handleMFAPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	names := s.conf().CookieNames()
	mc, err := r.Cookie(names.MFA)
	if err != nil || mc.Value == "" {
		s.writeAuthError(w, ErrUnauthenticated)
		return
	}
	pc, err := r.Cookie(names.Passkey)
	s.clearCookie(w, names.Passkey)
	if err != nil || pc.Value == "" {
		writeError(w, http.StatusBadRequest, "2FA attempt expired.")
		return
	}
	prevTok := ""
	if sc, err := r.Cookie(names.Session); err == nil {
		prevTok = sc.Value
	}
	started, err := s.FinishMFAPasskey(r.Context(), mc.Value, pc.Value, r, prevTok)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.clearCookie(w, names.MFA)
	s.writeStartedSession(w, started)
}

func (s *Service) handlePasskeyLoginOptions(w http.ResponseWriter, _ *http.Request) {
	opts, cookie, err := s.BeginPasskeyLogin()
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.setCookie(w, s.conf().CookieNames().Passkey, cookie, s.now().Add(s.conf().PasskeyCeremonyTTL))
	writeJSON(w, http.StatusOK, opts)
}

func (s *Service) handlePasskeyLogin(w http.ResponseWriter, r *http.Request) {
	names := s.conf().CookieNames()
	pc, err := r.Cookie(names.Passkey)
	s.clearCookie(w, names.Passkey)
	if err != nil || pc.Value == "" {
		writeError(w, http.StatusBadRequest, "Sign-in attempt expired.")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Failed to read request body.")
		return
	}
	prevTok := ""
	if sc, err := r.Cookie(names.Session); err == nil {
		prevTok = sc.Value
	}
	outcome, err := s.FinishPasskeyLoginOutcome(r.Context(), pc.Value, body, prevTok)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.writeLoginOutcome(w, outcome)
}

func (s *Service) handleLogout(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	_ = s.RevokeSession(r.Context(), a.Session)
	s.clearCookie(w, s.conf().CookieNames().Session)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleAccount(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	passkeys, err := s.ListPasskeys(r.Context(), a.User)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	if passkeys == nil {
		passkeys = []*PasskeyRecord{}
	}
	stepUpMethods, err := s.AvailableStepUpFactors(r.Context(), a.User)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	if stepUpMethods == nil {
		stepUpMethods = []Factor{}
	}
	creds, err := s.CredentialsOf(r.Context(), a.User)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":            a.User,
		"credentials":     creds,
		"csrf":            a.Session.CSRFToken,
		"device_bound":    a.Session.DeviceBound(),
		"passkeys":        passkeys,
		"step_up_methods": stepUpMethods,
	})
}

func (s *Service) handleSetPassword(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body.")
		return
	}
	newTok, rotated, err := s.SetPassword(r.Context(), a.Session, a.User, req.CurrentPassword, req.NewPassword)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.setCookie(w, s.conf().CookieNames().Session, newTok, rotated.ExpiresAt)
	w.Header().Set(csrfHeader, rotated.CSRFToken)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "csrf": rotated.CSRFToken})
}

func (s *Service) handleEmailChange(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	var req struct {
		Email  string `json:"email"`
		Locale string `json:"locale"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body.")
		return
	}
	email, flowCookie, err := s.StartEmailChange(r.Context(), a.User, req.Email, s.ClientIP(r), localeOf(req.Locale, r))
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.setCookie(w, s.conf().CookieNames().EmailChange, flowCookie, s.now().Add(s.conf().EmailCodeTTL))
	writeJSON(w, http.StatusOK, map[string]any{"email": email})
}

func (s *Service) handleEmailChangeVerify(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	names := s.conf().CookieNames()
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body.")
		return
	}
	fc, err := r.Cookie(names.EmailChange)
	if err != nil || fc.Value == "" {
		s.writeAuthError(w, ErrCodeExpired)
		return
	}
	newTok, rotated, user, err := s.FinishEmailChange(r.Context(), a.Session, a.User, fc.Value, req.Code)
	if err != nil {
		if errors.Is(err, ErrCodeExpired) || errors.Is(err, ErrConflict) {
			s.clearCookie(w, names.EmailChange)
		}
		s.writeAuthError(w, err)
		return
	}
	s.clearCookie(w, names.EmailChange)
	s.setCookie(w, names.Session, newTok, rotated.ExpiresAt)
	w.Header().Set(csrfHeader, rotated.CSRFToken)
	writeJSON(w, http.StatusOK, map[string]any{"user": user, "csrf": rotated.CSRFToken})
}

func (s *Service) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	setup, err := s.BeginTOTPSetup(r.Context(), a.User)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, setup)
}

func (s *Service) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body.")
		return
	}
	res, err := s.ConfirmTOTPSetup(r.Context(), a.Session, a.User, req.Code)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.setCookie(w, s.conf().CookieNames().Session, res.CookieToken, res.Session.ExpiresAt)
	w.Header().Set(csrfHeader, res.Session.CSRFToken)
	writeJSON(w, http.StatusOK, map[string]any{
		"totp_enabled":   true,
		"recovery_codes": res.RecoveryCodes,
		"csrf":           res.Session.CSRFToken,
	})
}

func (s *Service) handleDeleteTOTP(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	if err := s.DisableTOTP(r.Context(), a.User); err != nil {
		s.writeAuthError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleStepUpTOTP(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body.")
		return
	}
	res, err := s.StepUpTOTP(r.Context(), a.Session, a.User, req.Code)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.setCookie(w, s.conf().CookieNames().Session, res.CookieToken, res.Session.ExpiresAt)
	w.Header().Set(csrfHeader, res.Session.CSRFToken)
	writeJSON(w, http.StatusOK, map[string]any{
		"step_up_token": res.StepUpToken,
		"csrf":          res.Session.CSRFToken,
	})
}

func (s *Service) handleStepUpEmailStart(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	email, flowCookie, err := s.StartStepUpEmail(r.Context(), a.Session, a.User, s.ClientIP(r), localeOf("", r))
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.setCookie(w, s.conf().CookieNames().StepUpEmail, flowCookie, s.now().Add(s.conf().EmailCodeTTL))
	writeJSON(w, http.StatusOK, map[string]any{"email": email})
}

func (s *Service) handleStepUpEmail(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	names := s.conf().CookieNames()
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body.")
		return
	}
	fc, err := r.Cookie(names.StepUpEmail)
	if err != nil || fc.Value == "" {
		s.writeAuthError(w, ErrCodeExpired)
		return
	}
	res, err := s.FinishStepUpEmail(r.Context(), a.Session, a.User, fc.Value, req.Code)
	if err != nil {
		if errors.Is(err, ErrCodeExpired) {
			s.clearCookie(w, names.StepUpEmail)
		}
		s.writeAuthError(w, err)
		return
	}
	s.clearCookie(w, names.StepUpEmail)
	s.setCookie(w, names.Session, res.CookieToken, res.Session.ExpiresAt)
	w.Header().Set(csrfHeader, res.Session.CSRFToken)
	writeJSON(w, http.StatusOK, map[string]any{
		"step_up_token": res.StepUpToken,
		"csrf":          res.Session.CSRFToken,
	})
}

func (s *Service) handlePasskeyRegisterOptions(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	opts, cookie, err := s.BeginPasskeyRegister(r.Context(), a.User)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.setCookie(w, s.conf().CookieNames().Passkey, cookie, s.now().Add(s.conf().PasskeyCeremonyTTL))
	writeJSON(w, http.StatusOK, opts)
}

func (s *Service) handlePasskeyRegister(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	names := s.conf().CookieNames()
	pc, err := r.Cookie(names.Passkey)
	s.clearCookie(w, names.Passkey)
	if err != nil || pc.Value == "" {
		writeError(w, http.StatusBadRequest, "Registration attempt expired.")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Failed to read request body.")
		return
	}
	rec, newTok, rotated, err := s.FinishPasskeyRegister(r.Context(), a.Session, a.User, pc.Value, r.URL.Query().Get("name"), body)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.setCookie(w, names.Session, newTok, rotated.ExpiresAt)
	w.Header().Set(csrfHeader, rotated.CSRFToken)
	writeJSON(w, http.StatusOK, rec)
}

func (s *Service) handleDeletePasskey(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	id, err := strconv.ParseInt(pathID(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Invalid passkey ID.")
		return
	}
	if err := s.DeletePasskey(r.Context(), a.User, id); err != nil {
		s.writeAuthError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleStepUpOptions(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	opts, cookie, err := s.BeginStepUp(r.Context(), a.User)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.setCookie(w, s.conf().CookieNames().StepUp, cookie, s.now().Add(s.conf().PasskeyCeremonyTTL))
	writeJSON(w, http.StatusOK, opts)
}

func (s *Service) handleStepUp(w http.ResponseWriter, r *http.Request) {
	a := CurrentAuth(r)
	names := s.conf().CookieNames()
	sc, err := r.Cookie(names.StepUp)
	s.clearCookie(w, names.StepUp)
	if err != nil || sc.Value == "" {
		writeError(w, http.StatusBadRequest, "Step-up attempt expired.")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Failed to read request body.")
		return
	}
	res, err := s.FinishStepUp(r.Context(), a.Session, a.User, sc.Value, body)
	if err != nil {
		s.writeAuthError(w, err)
		return
	}
	s.setCookie(w, names.Session, res.CookieToken, res.Session.ExpiresAt)
	w.Header().Set(csrfHeader, res.Session.CSRFToken)
	writeJSON(w, http.StatusOK, map[string]string{
		"step_up_token": res.StepUpToken,
		"csrf":          res.Session.CSRFToken,
	})
}

func (s *Service) handleDBSCRegister(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	names := s.conf().CookieNames()
	c, err := r.Cookie(names.Session)
	if err != nil || c.Value == "" {
		writeJSON(w, http.StatusUnauthorized, TerminateDBSCInstructions())
		return
	}
	newToken, sess, inst, err := s.DBSCRegister(r.Context(), c.Value, r.Header.Get("Secure-Session-Response"))
	if err != nil {
		s.clearCookie(w, names.Session)
		writeJSON(w, http.StatusUnauthorized, inst)
		return
	}
	s.setCookie(w, names.Session, newToken, sess.ExpiresAt)
	writeJSON(w, http.StatusOK, inst)
}

func (s *Service) handleDBSCRefresh(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	names := s.conf().CookieNames()
	outcome := s.DBSCRefresh(r.Context(), r.Header.Get("Sec-Secure-Session-Id"), r.Header.Get("Secure-Session-Response"))
	switch outcome.Kind {
	case DBSCRefreshChallenge:
		w.Header().Set("Secure-Session-Challenge", outcome.ChallengeHeader)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusForbidden)
	case DBSCRefreshRefreshed:
		s.setCookie(w, names.Session, outcome.CookieToken, outcome.Session.ExpiresAt)
		writeJSON(w, http.StatusOK, outcome.Instructions)
	default:
		s.clearCookie(w, names.Session)
		writeJSON(w, http.StatusUnauthorized, outcome.Instructions)
	}
}

// localeOf is the language a request asked in: the body's "locale" when it gave
// one, else the first tag of Accept-Language. Only a well-formed tag (letters,
// digits and hyphens, at most 35 characters) is passed on to the Mailer.
func localeOf(fromBody string, r *http.Request) string {
	if tag := strings.TrimSpace(fromBody); tag != "" {
		if validLocale(tag) {
			return tag
		}
		return ""
	}
	header := r.Header.Get("Accept-Language")
	first, _, _ := strings.Cut(header, ",")
	tag, _, _ := strings.Cut(first, ";")
	tag = strings.TrimSpace(tag)
	if tag == "*" || !validLocale(tag) {
		return ""
	}
	return tag
}

func validLocale(tag string) bool {
	if tag == "" || len(tag) > 35 {
		return false
	}
	for _, c := range tag {
		if !(c == '-' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
