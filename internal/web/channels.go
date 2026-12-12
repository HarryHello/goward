package web

import (
	"net/http"
	"strings"

	"goward/internal/store"
)

func channelInput(r *http.Request) store.NewChannel {
	return store.NewChannel{
		Name:        r.PostFormValue("name"),
		Destination: strings.TrimSpace(r.PostFormValue("destination")),
		Protocol:    r.PostFormValue("protocol"),
		Start:       r.PostFormValue("start") != "0",
	}
}

func (s *Server) handleNewChannel(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	s.renderNewChannel(w, r, sess, store.NewChannel{Protocol: "tcp", Start: true}, nil)
}

func (s *Server) renderNewChannel(w http.ResponseWriter, r *http.Request, sess *store.Session, input store.NewChannel, cause error) {
	usage, err := s.st.UsageFor(r.Context(), actorOf(sess), sess.User.ID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	page := channelPage{
		base:     s.base(r, "新建通道"),
		Usage:    usage,
		Input:    input,
		BackPath: personalRules.path,
		FormPath: personalRules.path,
	}
	page.Nav = personalRules.nav
	s.renderChannel(w, r, page, cause)
}

func (s *Server) handleAdminNewChannel(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	s.renderAdminNewChannel(w, r, sess, 0, store.NewChannel{Protocol: "tcp", Start: true}, nil)
}

func (s *Server) handleAdminCreateChannel(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok || !s.checkCSRF(w, r, sess) {
		return
	}
	input := channelInput(r)
	owner, ok := formID(r, "user_id")
	if !ok {
		s.renderAdminNewChannel(w, r, sess, 0, input, store.ErrValidation)
		return
	}
	rule, err := s.st.CreateChannelForUser(r.Context(), actorOf(sess), owner, input)
	if err != nil {
		s.renderAdminNewChannel(w, r, sess, owner, input, err)
		return
	}
	if input.Start {
		s.wake()
	}
	http.Redirect(w, r, adminRules.rulePath(rule.ID), http.StatusSeeOther)
}

func (s *Server) renderAdminNewChannel(w http.ResponseWriter, r *http.Request, sess *store.Session, owner int64, input store.NewChannel, cause error) {
	accounts, err := s.st.ListUsers(r.Context(), actorOf(sess))
	if err != nil {
		s.failAdmin(w, r, err)
		return
	}
	page := channelPage{
		base:          s.base(r, "为用户新建通道"),
		Input:         input,
		BackPath:      adminRules.path,
		FormPath:      adminRules.path,
		Accounts:      accounts,
		SelectedOwner: owner,
	}
	page.Nav = adminRules.nav
	s.renderChannel(w, r, page, cause)
}

func (s *Server) handleEditTarget(scope ruleScope) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := scope.requireSession(s, w, r)
		if !ok {
			return
		}
		id, ok := s.pathID(w, r)
		if !ok {
			return
		}
		s.renderEditTarget(w, r, sess, scope, id, nil, nil)
	}
}

func (s *Server) renderEditTarget(w http.ResponseWriter, r *http.Request, sess *store.Session, scope ruleScope, id int64, input *store.NewChannel, cause error) {
	view, err := s.st.GetRuleView(r.Context(), actorOf(sess), id)
	if err != nil {
		status, msg := storeMessage(err)
		s.renderError(w, r, status, msg)
		return
	}
	if !canChangeTarget(view) {
		s.renderError(w, r, http.StatusConflict, "请先暂停通道，等监听停止后再修改目标。")
		return
	}
	if input == nil {
		input = &store.NewChannel{Destination: view.Destination, Protocol: view.Protocol}
	}
	path := scope.rulePath(id)
	page := channelPage{
		base:     s.base(r, "更换转发目标"),
		RuleID:   view.ID,
		Entry:    s.entry(view.PublicPort),
		Input:    *input,
		BackPath: path,
		FormPath: path + "/retarget",
	}
	page.Nav = scope.nav
	s.renderChannel(w, r, page, cause)
}

func (s *Server) renderChannel(w http.ResponseWriter, r *http.Request, page channelPage, cause error) {
	status := http.StatusOK
	if cause != nil {
		status, page.Notice = storeMessage(cause)
		page.NoticeKind = "error"
	}
	if status == http.StatusInternalServerError {
		s.internalError(w, r, cause)
		return
	}
	s.render(w, "channel", status, page)
}
