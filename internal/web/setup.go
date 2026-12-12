package web

import (
	"errors"
	"net/http"
	"strings"

	"goward/internal/store"
)

type setupPage struct {
	base
	Username string
}

func (s *Server) requireInitialAdmin(w http.ResponseWriter, r *http.Request) (*store.Session, bool) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return nil, false
	}
	if !sess.User.RequiresSetup {
		http.Redirect(w, r, "/rules", http.StatusSeeOther)
		return nil, false
	}
	return sess, true
}

func (s *Server) handleInitialSetup(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireInitialAdmin(w, r); ok {
		s.renderInitialSetup(w, r, http.StatusOK, "", "")
	}
}

func (s *Server) handleCompleteInitialSetup(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireInitialAdmin(w, r)
	if !ok || !s.checkCSRF(w, r, sess) {
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	if password != r.PostFormValue("confirm_password") {
		s.renderInitialSetup(w, r, http.StatusBadRequest, username, "两次输入的密码不一致。")
		return
	}
	err := s.st.CompleteInitialAdminSetup(r.Context(), sess.User.ID, username, password)
	switch {
	case err == nil:
		if s.cfg.InitialAdminFinished != nil {
			s.cfg.InitialAdminFinished()
		}
	case errors.Is(err, store.ErrInitialCredentials):
		s.renderInitialSetup(w, r, http.StatusBadRequest, username, "请同时更换初始用户名和密码。")
		return
	case errors.Is(err, store.ErrConflict):
		s.renderInitialSetup(w, r, http.StatusConflict, username, "这个用户名已被使用。")
		return
	case errors.Is(err, store.ErrValidation):
		s.renderInitialSetup(w, r, http.StatusBadRequest, username, "请检查用户名和密码的长度与格式。")
		return
	case errors.Is(err, store.ErrForbidden), errors.Is(err, store.ErrNotFound):
		// Another setup session may have already completed the change.
	default:
		s.internalError(w, r, err)
		return
	}
	s.clearSessionCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) renderInitialSetup(w http.ResponseWriter, r *http.Request, status int, username, message string) {
	page := setupPage{base: s.base(r, "设置管理员账号"), Username: username}
	page.Notice = message
	page.NoticeKind = "error"
	s.render(w, "setup", status, page)
}
