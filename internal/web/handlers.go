package web

import (
	"errors"
	"net/http"
	"strings"

	"goward/internal/store"
)

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		s.renderError(w, r, http.StatusNotFound, msgNoPage)
		return
	}
	if sessionFrom(r) != nil {
		http.Redirect(w, r, "/rules", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleLoginForm(w http.ResponseWriter, r *http.Request) {
	if sessionFrom(r) != nil {
		http.Redirect(w, r, "/rules", http.StatusSeeOther)
		return
	}
	s.render(w, "login", http.StatusOK, s.base(r, "登录"))
}

// handleLogin is the one state-changing request without a CSRF token: there
// is no session yet to carry one.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.parseForm(w, r) {
		return
	}
	ip := clientIPFrom(r)
	user, err := s.st.Authenticate(r.Context(),
		strings.TrimSpace(r.PostFormValue("username")), r.PostFormValue("password"))
	if err != nil {
		if !errors.Is(err, store.ErrForbidden) {
			s.internalError(w, r, err)
			return
		}
		s.renderLoginFailure(w, r)
		return
	}

	token, err := s.st.CreateSession(r.Context(), *user, s.cfg.SessionTTL)
	if err != nil {
		if errors.Is(err, store.ErrForbidden) {
			s.renderLoginFailure(w, r)
			return
		}
		s.internalError(w, r, err)
		return
	}
	// A session that existed before the login is replaced, so a cookie
	// somebody else planted cannot survive it.
	if c, cerr := r.Cookie(sessionCookieName); cerr == nil && c.Value != "" && c.Value != token {
		if derr := s.st.DeleteSession(r.Context(), c.Value); derr != nil {
			s.logf("web: replace session: %v", derr)
		}
	}
	s.setSessionCookie(w, token)
	s.logf("web: login ok user=%s ip=%s", user.Username, ipOrUnknown(ip))
	if user.RequiresSetup {
		http.Redirect(w, r, initialSetupPath, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/rules", http.StatusSeeOther)
}

func (s *Server) renderLoginFailure(w http.ResponseWriter, r *http.Request) {
	// A mistyped login can put a password into the username field.
	s.logf("web: login refused ip=%s", ipOrUnknown(clientIPFrom(r)))
	b := s.base(r, "登录")
	b.Notice = msgLoginFailed
	b.NoticeKind = "error"
	s.render(w, "login", http.StatusUnauthorized, b)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(w, r, sess) {
		return
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		if err := s.st.DeleteSession(r.Context(), c.Value); err != nil {
			s.logf("web: logout: %v", err)
		}
	}
	s.clearSessionCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	page, err := s.buildRulesPage(r, sess)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.render(w, "rules", http.StatusOK, page)
}

func (s *Server) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(w, r, sess) {
		return
	}
	if r.PostForm.Has("target_id") && !r.PostForm.Has("destination") {
		// A form opened before the upgrade may still submit an approved target.
		targetID, ok := formID(r, "target_id")
		if !ok {
			s.renderError(w, r, http.StatusBadRequest, msgValidation)
			return
		}
		if _, err := s.st.CreateRule(r.Context(), actorOf(sess), sess.User.ID, targetID, r.PostFormValue("name")); err != nil {
			s.failRules(w, r, sess, err)
			return
		}
		http.Redirect(w, r, "/rules", http.StatusSeeOther)
		return
	}
	input := channelInput(r)
	rule, err := s.st.CreateChannel(r.Context(), actorOf(sess), input)
	if err != nil {
		s.renderNewChannel(w, r, sess, input, err)
		return
	}
	if input.Start {
		s.wake()
	}
	http.Redirect(w, r, personalRules.rulePath(rule.ID), http.StatusSeeOther)
}
