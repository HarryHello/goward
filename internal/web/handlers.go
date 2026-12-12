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
		// The attempted username is deliberately not logged: a mistyped login
		// can put a password into that field.
		s.logf("web: login refused ip=%s", ipOrUnknown(ip))
		b := s.base(r, "登录")
		b.Notice = msgLoginFailed
		b.NoticeKind = "error"
		s.render(w, "login", http.StatusUnauthorized, b)
		return
	}

	token, err := s.st.CreateSession(r.Context(), user.ID, s.cfg.SessionTTL)
	if err != nil {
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
	http.Redirect(w, r, "/rules", http.StatusSeeOther)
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

// handleRule shows one rule. The store refuses a rule of another account, so
// this read is authorised on the server like every mutation.
func (s *Server) handleRule(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	actor := actorOf(sess)
	view, err := s.st.GetRuleView(ctx, actor, id)
	if err != nil {
		status, msg := storeMessage(err)
		s.renderError(w, r, status, msg)
		return
	}
	targets, err := s.st.ListTargetsForUser(ctx, actor, sess.User.ID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	page := rulePage{
		base: s.base(r, view.Name),
		Rule: s.ruleRow(view, targetOptions(targets, view.TargetID)),
	}
	page.Nav = "rules"
	s.render(w, "rule", http.StatusOK, page)
}

func (s *Server) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(w, r, sess) {
		return
	}
	targetID, ok := formID(r, "target_id")
	if !ok {
		s.renderError(w, r, http.StatusBadRequest, msgValidation)
		return
	}
	// A new rule is recorded paused and holds a port; nothing should be
	// listening yet, so the reconciler is not woken.
	if _, err := s.st.CreateRule(r.Context(), actorOf(sess), sess.User.ID, targetID, r.PostFormValue("name")); err != nil {
		s.failRules(w, r, sess, err)
		return
	}
	http.Redirect(w, r, "/rules", http.StatusSeeOther)
}

// ruleAction runs one mutation on a rule and returns to the friend page. The
// store re-checks ownership, quota and state inside its own transaction.
func (s *Server) ruleAction(w http.ResponseWriter, r *http.Request, mutate func(store.Actor, int64) error) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(w, r, sess) {
		return
	}
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	if err := mutate(actorOf(sess), id); err != nil {
		s.failRules(w, r, sess, err)
		return
	}
	s.wake()
	http.Redirect(w, r, "/rules", http.StatusSeeOther)
}

func (s *Server) handleEnable(w http.ResponseWriter, r *http.Request) {
	s.ruleAction(w, r, func(actor store.Actor, id int64) error {
		return s.st.EnableRule(r.Context(), actor, id)
	})
}

func (s *Server) handlePause(w http.ResponseWriter, r *http.Request) {
	s.ruleAction(w, r, func(actor store.Actor, id int64) error {
		return s.st.PauseRule(r.Context(), actor, id)
	})
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	s.ruleAction(w, r, func(actor store.Actor, id int64) error {
		return s.st.DeleteRule(r.Context(), actor, id)
	})
}

func (s *Server) handleRename(w http.ResponseWriter, r *http.Request) {
	s.ruleAction(w, r, func(actor store.Actor, id int64) error {
		return s.st.RenameRule(r.Context(), actor, id, r.PostFormValue("name"))
	})
}

// handleRetarget repoints a rule at another approved target. The store only
// accepts it while the rule is paused and confirmed stopped, which is the
// 「暂停 → 修改 → 用原端口重新启用」 flow; the page offers the form only then.
func (s *Server) handleRetarget(w http.ResponseWriter, r *http.Request) {
	s.ruleAction(w, r, func(actor store.Actor, id int64) error {
		targetID, ok := formID(r, "target_id")
		if !ok {
			return store.ErrValidation
		}
		return s.st.ChangeRuleTarget(r.Context(), actor, id, targetID)
	})
}

// handleCreateRequest only stores what the friend asked for. Nothing is
// resolved, probed or connected, and no rule intent changes.
func (s *Server) handleCreateRequest(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(w, r, sess) {
		return
	}
	port, ok := formPort(r, "port")
	if !ok {
		s.renderError(w, r, http.StatusBadRequest, msgValidation)
		return
	}
	request := store.NewTargetRequest{
		Name:     r.PostFormValue("name"),
		Protocol: r.PostFormValue("protocol"),
		Host:     r.PostFormValue("host"),
		Port:     port,
		Note:     r.PostFormValue("note"),
	}
	if _, err := s.st.CreateTargetRequest(r.Context(), actorOf(sess), sess.User.ID, request); err != nil {
		s.failRules(w, r, sess, err)
		return
	}
	http.Redirect(w, r, "/rules", http.StatusSeeOther)
}
