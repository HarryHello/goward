// Package web serves the management site: login, the friend page 「我的转发」
// and the administrator pages.
//
// The package only records intent through internal/store. It never talks to
// GOST: after a mutation that can change what should be listening it wakes the
// reconciler through Config.Waker and lets that converge.
package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"goward/internal/store"
)

//go:embed templates/*.html static/*
var assets embed.FS

// Waker is implemented by the reconciler. Wake asks it to converge recorded
// intent against GOST as soon as it can; it must not block.
type Waker interface{ Wake() }

// Config configures the management site.
type Config struct {
	// PublicHost is the address players connect to, for example
	// "relay.example.com". It only renders the copyable entry address of a rule
	// and is never resolved or contacted.
	PublicHost string

	// CookieSecure marks the session cookie Secure. It is true in production
	// and may only be false for local loopback development without HTTPS.
	CookieSecure bool

	// TrustedProxies lists the CIDRs or IPs of the reverse proxies whose
	// X-Forwarded-For header may be believed. An empty list trusts nobody.
	TrustedProxies []string

	// SessionTTL bounds one login session. Zero means 12 hours.
	SessionTTL time.Duration

	// Waker is told to converge after a mutation that can change recorded
	// intent. It may be nil.
	Waker Waker

	// InitialAdminFinished removes the local password file after setup commits.
	InitialAdminFinished func()
}

const (
	sessionCookieName = "goward_session"
	csrfField         = "csrf_token"
	defaultSessionTTL = 12 * time.Hour
	maxFormBytes      = 64 << 10
	auditLimit        = 200
	initialSetupPath  = "/setup"
)

// Server serves the management site.
type Server struct {
	st      *store.Store
	cfg     Config
	tmpl    map[string]*template.Template
	trusted []*net.IPNet
	mux     *http.ServeMux
	logf    func(format string, args ...any)
}

// New builds the server. It refuses a configuration that cannot be used
// safely, so a misconfigured deployment stops at start-up instead of serving
// entry addresses without a host or believing the wrong proxies.
func New(st *store.Store, cfg Config) (*Server, error) {
	if st == nil {
		return nil, errors.New("web: a store is required")
	}
	host := strings.TrimSpace(cfg.PublicHost)
	if host == "" {
		return nil, errors.New("web: Config.PublicHost is required to render the entry address")
	}
	trusted, err := parseTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = defaultSessionTTL
	}
	cfg.PublicHost = host

	tmpl, err := parseTemplates()
	if err != nil {
		return nil, fmt.Errorf("web: templates: %w", err)
	}
	s := &Server{st: st, cfg: cfg, tmpl: tmpl, trusted: trusted, logf: log.Printf}
	s.mux = s.routes()
	return s, nil
}

// Handler returns the HTTP handler of the management site.
func (s *Server) Handler() http.Handler {
	var h http.Handler = s.mux
	h = s.withSession(h)
	h = s.withSecurityHeaders(h)
	h = s.withAccessLog(h)
	return h
}

func (s *Server) routes() *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /", s.handleRoot)
	mux.HandleFunc("GET /login", s.handleLoginForm)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.HandleFunc("GET "+initialSetupPath, s.handleInitialSetup)
	mux.HandleFunc("POST "+initialSetupPath, s.handleCompleteInitialSetup)

	mux.HandleFunc("GET /rules", s.handleRules)
	mux.HandleFunc("GET /rules/new", s.handleNewChannel)
	mux.HandleFunc("POST /rules", s.handleCreateRule)
	for _, scope := range []ruleScope{personalRules, adminRules} {
		rule := scope.path + "/{id}"
		mux.HandleFunc("GET "+rule, s.handleRule(scope))
		mux.HandleFunc("GET "+rule+"/target", s.handleEditTarget(scope))
		mux.HandleFunc("POST "+rule+"/retarget", s.handleRetarget(scope))
		for _, action := range []string{"enable", "pause", "delete", "rename"} {
			mux.HandleFunc("POST "+rule+"/"+action, s.handleRuleAction(scope, action))
		}
	}

	mux.HandleFunc("GET /admin/accounts", s.handleAdminAccounts)
	mux.HandleFunc("POST /admin/accounts", s.handleAdminCreateAccount)
	mux.HandleFunc("POST /admin/accounts/{id}/quotas", s.handleAdminQuotas)
	mux.HandleFunc("POST /admin/accounts/{id}/enable", s.handleAdminEnableAccount)
	mux.HandleFunc("POST /admin/accounts/{id}/disable", s.handleAdminDisableAccount)
	mux.HandleFunc("POST /admin/ports", s.handleAdminPorts)
	mux.HandleFunc("GET /admin/rules", s.handleAdminRules)
	mux.HandleFunc("GET /admin/rules/new", s.handleAdminNewChannel)
	mux.HandleFunc("POST /admin/rules", s.handleAdminCreateChannel)
	mux.HandleFunc("GET /admin/audit", s.handleAdminAudit)

	mux.HandleFunc("GET /static/app.css", s.handleAsset("app.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /static/app.js", s.handleAsset("app.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /static/plane.svg", s.handleAsset("plane.svg", "image/svg+xml"))
	mux.HandleFunc("GET /static/icons.svg", s.handleAsset("icons.svg", "image/svg+xml"))
	mux.HandleFunc("GET /static/relay-day.webp", s.handleAsset("relay-day.webp", "image/webp"))
	mux.HandleFunc("GET /static/relay-night.webp", s.handleAsset("relay-night.webp", "image/webp"))
	return mux
}

type ctxKey int

const (
	ctxSession ctxKey = iota
	ctxClientIP
)

func sessionFrom(r *http.Request) *store.Session {
	sess, _ := r.Context().Value(ctxSession).(*store.Session)
	return sess
}

func clientIPFrom(r *http.Request) string {
	ip, _ := r.Context().Value(ctxClientIP).(string)
	return ip
}

// actorOf is the identity every store call is made with. The store re-checks
// ownership and role against it, so a hidden button is never the only
// protection.
func actorOf(sess *store.Session) store.Actor {
	return store.Actor{UserID: sess.User.ID, Name: sess.User.Username}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (w *statusRecorder) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusRecorder) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// withAccessLog records method, path, status and the resolved client address.
// It never records the query string, a cookie, a password or a token.
func (s *Server) withAccessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := s.clientIP(r)
		r = r.WithContext(context.WithValue(r.Context(), ctxClientIP, ip))
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		s.logf("web: %s %s %d ip=%s", r.Method, r.URL.Path, status, ipOrUnknown(ip))
	})
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// The pages carry no inline script or style, so the policy can stay
		// this tight.
		h.Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// withSession resolves the session cookie once per request. A cookie the
// store no longer accepts (expired, revoked, account disabled) is dropped and
// the request is treated as anonymous.
func (s *Server) withSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/static/") {
			next.ServeHTTP(w, r)
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		}
		if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
			sess, err := s.st.Session(r.Context(), c.Value)
			switch {
			case err == nil:
				if sess.User.RequiresSetup && r.URL.Path != initialSetupPath && r.URL.Path != "/logout" {
					http.Redirect(w, r, initialSetupPath, http.StatusSeeOther)
					return
				}
				r = r.WithContext(context.WithValue(r.Context(), ctxSession, sess))
			case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrForbidden):
				s.clearSessionCookie(w)
			default:
				s.internalError(w, r, err)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// setSessionCookie writes a host-only cookie: no Domain attribute, HttpOnly,
// SameSite=Lax, Path=/ and Secure exactly when the configuration says so.
func (s *Server) setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(s.cfg.SessionTTL.Seconds()),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// requireUser returns the session of a signed-in account. A page request is
// sent to the login form; a state-changing request without a session has no
// CSRF token to offer and is refused.
func (s *Server) requireUser(w http.ResponseWriter, r *http.Request) (*store.Session, bool) {
	if sess := sessionFrom(r); sess != nil {
		return sess, true
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return nil, false
	}
	s.renderError(w, r, http.StatusForbidden, msgCSRF)
	return nil, false
}

// requireAdmin refuses a friend. Every administrator store call re-checks the
// role as well, so this is the first of two gates.
func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (*store.Session, bool) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return nil, false
	}
	if sess.User.Role != store.RoleAdmin {
		s.renderError(w, r, http.StatusForbidden, msgForbidden)
		return nil, false
	}
	return sess, true
}

// parseForm reads a urlencoded form body.
func (s *Server) parseForm(w http.ResponseWriter, r *http.Request) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" {
		s.renderError(w, r, http.StatusBadRequest, msgValidation)
		return false
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, msgValidation)
		return false
	}
	return true
}

// checkCSRF compares the token in the form body with the session's in
// constant time. A token in the query string never counts.
func (s *Server) checkCSRF(w http.ResponseWriter, r *http.Request, sess *store.Session) bool {
	if !s.parseForm(w, r) {
		return false
	}
	got := r.PostFormValue(csrfField)
	if subtle.ConstantTimeCompare([]byte(got), []byte(sess.CSRFToken)) != 1 {
		s.renderError(w, r, http.StatusForbidden, msgCSRF)
		return false
	}
	return true
}

// pathID reads the {id} path value.
func (s *Server) pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderError(w, r, http.StatusBadRequest, msgValidation)
		return 0, false
	}
	return id, true
}

// formID reads a positive identifier from the form body.
func formID(r *http.Request, key string) (int64, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PostFormValue(key)), 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// formPort reads a TCP or UDP port from the form body.
func formPort(r *http.Request, key string) (int, bool) {
	port, err := strconv.ParseInt(strings.TrimSpace(r.PostFormValue(key)), 10, 64)
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return int(port), true
}

// formCount reads a quota from the form body.
func formCount(r *http.Request, key string) (int, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(r.PostFormValue(key)), 10, 64)
	if err != nil || n < 0 || n > 1<<20 {
		return 0, false
	}
	return int(n), true
}

// clientIP resolves the visitor's address.
//
// The forwarding header is only believed when the direct peer is one of the
// configured proxies, and then only as far as the right-most hop that is not
// itself a trusted proxy: everything to the left of that hop was supplied by
// somebody further out. A loopback address is this host's own reverse proxy or
// a developer, never the visitor, so it is never returned.
func (s *Server) clientIP(r *http.Request) string {
	peer := parseAddr(r.RemoteAddr)
	if peer == nil {
		return ""
	}
	if !s.trusts(peer) {
		if peer.IsLoopback() {
			return ""
		}
		return peer.String()
	}

	var hops []string
	for _, header := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(header, ",") {
			if part = strings.TrimSpace(part); part != "" {
				hops = append(hops, part)
			}
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		ip := parseAddr(hops[i])
		if ip == nil {
			// A malformed chain says nothing about the hops to its left.
			return ""
		}
		if s.trusts(ip) {
			continue
		}
		if ip.IsLoopback() {
			return ""
		}
		return ip.String()
	}
	return ""
}

func (s *Server) trusts(ip net.IP) bool {
	for _, n := range s.trusted {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// parseAddr accepts "1.2.3.4", "1.2.3.4:80", "[::1]:80" and "::1".
func parseAddr(s string) net.IP {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return net.ParseIP(host)
	}
	return nil
}

func parseTrustedProxies(entries []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(entries))
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if _, n, err := net.ParseCIDR(entry); err == nil {
			out = append(out, n)
			continue
		}
		ip := net.ParseIP(entry)
		if ip == nil {
			return nil, fmt.Errorf("web: TrustedProxies entry %q is neither an IP nor a CIDR", raw)
		}
		suffix := "/32"
		if ip.To4() == nil {
			suffix = "/128"
		}
		if _, n, err := net.ParseCIDR(entry + suffix); err != nil {
			return nil, fmt.Errorf("web: TrustedProxies entry %q: %w", raw, err)
		} else {
			out = append(out, n)
		}
	}
	return out, nil
}

func ipOrUnknown(ip string) string {
	if ip == "" {
		return "unknown"
	}
	return ip
}

func (s *Server) wake() {
	if s.cfg.Waker != nil {
		s.cfg.Waker.Wake()
	}
}

func (s *Server) base(r *http.Request, title string) base {
	b := base{Title: title}
	if sess := sessionFrom(r); sess != nil {
		b.User = sess.User
		b.CSRF = sess.CSRFToken
		b.IsAdmin = sess.User.Role == store.RoleAdmin && !sess.User.RequiresSetup
	}
	return b
}

// render buffers the page so a template failure never leaves half a document
// on the wire.
func (s *Server) render(w http.ResponseWriter, page string, status int, data any) {
	t, ok := s.tmpl[page]
	if !ok {
		s.logf("web: no template %q", page)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		s.logf("web: render %s: %v", page, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// renderError shows a message and nothing else: no store error text, no
// internal identifiers.
func (s *Server) renderError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	b := s.base(r, "出错了")
	b.Error = msg
	s.render(w, "error", status, b)
}

func (s *Server) internalError(w http.ResponseWriter, r *http.Request, err error) {
	s.logf("web: %s %s: %v", r.Method, r.URL.Path, err)
	s.renderError(w, r, http.StatusInternalServerError, msgInternal)
}

func (s *Server) handleAsset(name, contentType string) http.HandlerFunc {
	body, err := assets.ReadFile("static/" + name)
	if err != nil {
		return http.NotFound
	}
	etag := fmt.Sprintf(`"%x"`, sha256.Sum256(body))
	return func(w http.ResponseWriter, r *http.Request) {
		// Only embedded assets can be reused after revalidation. Pages
		// containing session data keep the default no-store policy.
		w.Header().Set("Cache-Control", "private, no-cache")
		w.Header().Set("ETag", etag)
		w.Header().Set("Content-Type", contentType)
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(body))
	}
}

var templateFuncs = template.FuncMap{
	"card": func(rule ruleRow, csrf string, detail bool) ruleCard {
		return ruleCard{Rule: rule, CSRF: csrf, Detail: detail}
	},
}

var pages = []string{
	"login", "setup", "rules", "rule", "channel", "error",
	"admin_accounts", "admin_rules", "admin_audit",
}

func parseTemplates() (map[string]*template.Template, error) {
	out := make(map[string]*template.Template, len(pages))
	for _, page := range pages {
		// The root template must carry the first file's base name, otherwise
		// ParseFS files its content under "layout.html" and leaves "layout"
		// empty.
		t, err := template.New("layout.html").Funcs(templateFuncs).ParseFS(assets,
			"templates/layout.html", "templates/rulecard.html", "templates/"+page+".html")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", page, err)
		}
		out[page] = t
	}
	return out, nil
}
