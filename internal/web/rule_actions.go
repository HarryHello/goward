package web

import (
	"net/http"
	"strconv"

	"goward/internal/store"
)

type ruleScope struct {
	path string
	nav  string
}

var (
	personalRules = ruleScope{path: "/rules", nav: "rules"}
	adminRules    = ruleScope{path: "/admin/rules", nav: "allrules"}
)

func (scope ruleScope) rulePath(id int64) string {
	return scope.path + "/" + strconv.FormatInt(id, 10)
}

func (scope ruleScope) requireSession(s *Server, w http.ResponseWriter, r *http.Request) (*store.Session, bool) {
	if scope == adminRules {
		return s.requireAdmin(w, r)
	}
	return s.requireUser(w, r)
}

func (s *Server) handleRule(scope ruleScope) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := scope.requireSession(s, w, r)
		if !ok {
			return
		}
		id, ok := s.pathID(w, r)
		if !ok {
			return
		}
		view, err := s.st.GetRuleView(r.Context(), actorOf(sess), id)
		if err != nil {
			status, msg := storeMessage(err)
			s.renderError(w, r, status, msg)
			return
		}
		page := rulePage{base: s.base(r, view.Name), Rule: s.ruleRow(view, scope), ListPath: scope.path}
		page.Nav = scope.nav
		page.RefreshURL = page.Rule.URL
		s.render(w, "rule", http.StatusOK, page)
	}
}

func (s *Server) handleRuleAction(scope ruleScope, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := scope.requireSession(s, w, r)
		if !ok || !s.checkCSRF(w, r, sess) {
			return
		}
		id, ok := s.pathID(w, r)
		if !ok {
			return
		}

		ctx, actor := r.Context(), actorOf(sess)
		var err error
		switch action {
		case "enable":
			err = s.st.EnableRule(ctx, actor, id)
		case "pause":
			err = s.st.PauseRule(ctx, actor, id)
		case "delete":
			err = s.st.DeleteRule(ctx, actor, id)
		case "rename":
			err = s.st.RenameRule(ctx, actor, id, r.PostFormValue("name"))
		}
		if err != nil {
			s.failRuleAction(w, r, sess, scope, err)
			return
		}

		s.wake()
		next := scope.path
		if action != "delete" && r.PostFormValue("return_to") == "detail" {
			next = scope.rulePath(id)
		}
		http.Redirect(w, r, next, http.StatusSeeOther)
	}
}

func (s *Server) failRuleAction(w http.ResponseWriter, r *http.Request, sess *store.Session, scope ruleScope, err error) {
	if scope == adminRules {
		s.renderAdminRules(w, r, sess, err)
		return
	}
	s.failRules(w, r, sess, err)
}

// handleRetarget keeps the public port while replacing a stopped rule's target.
func (s *Server) handleRetarget(scope ruleScope) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := scope.requireSession(s, w, r)
		if !ok || !s.checkCSRF(w, r, sess) {
			return
		}
		id, ok := s.pathID(w, r)
		if !ok {
			return
		}
		if r.PostForm.Has("target_id") && !r.PostForm.Has("destination") {
			targetID, ok := formID(r, "target_id")
			if !ok {
				s.renderError(w, r, http.StatusBadRequest, msgValidation)
				return
			}
			if err := s.st.ChangeRuleTarget(r.Context(), actorOf(sess), id, targetID); err != nil {
				s.failRuleAction(w, r, sess, scope, err)
				return
			}
			s.wake()
			http.Redirect(w, r, scope.path, http.StatusSeeOther)
			return
		}

		input := channelInput(r)
		if err := s.st.ChangeChannelTarget(r.Context(), actorOf(sess), id, input.Protocol, input.Destination); err != nil {
			s.renderEditTarget(w, r, sess, scope, id, &input, err)
			return
		}
		http.Redirect(w, r, scope.rulePath(id), http.StatusSeeOther)
	}
}
