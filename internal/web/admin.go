package web

import (
	"errors"
	"net/http"
	"strings"

	"goward/internal/store"
)

func (s *Server) failAdmin(w http.ResponseWriter, r *http.Request, err error) {
	status, msg := storeMessage(err)
	if status == http.StatusInternalServerError {
		s.logf("web: %s %s: %v", r.Method, r.URL.Path, err)
	}
	s.renderError(w, r, status, msg)
}

func (s *Server) handleAdminAccounts(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	actor := actorOf(sess)
	users, err := s.st.ListUsers(ctx, actor)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	rows := make([]accountRow, 0, len(users))
	for _, u := range users {
		usage, err := s.st.UsageFor(ctx, actor, u.ID)
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		// The store cannot list grants per account including disabled
		// targets, so this shows the granted targets that are still enabled.
		granted, err := s.st.ListTargetsForUser(ctx, actor, u.ID)
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		names := make([]string, 0, len(granted))
		for _, t := range granted {
			names = append(names, targetLabel(t))
		}
		rows = append(rows, accountRow{
			User:      u,
			RoleLabel: roleLabel(u.Role),
			Usage:     usage,
			Granted:   names,
		})
	}
	page := accountsPage{base: s.base(r, "账号"), Accounts: rows}
	page.Nav = "accounts"
	s.render(w, "admin_accounts", http.StatusOK, page)
}

func (s *Server) handleAdminCreateAccount(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(w, r, sess) {
		return
	}
	maxEnabled, okEnabled := formCount(r, "max_enabled")
	maxSaved, okSaved := formCount(r, "max_saved")
	if !okEnabled || !okSaved {
		s.renderError(w, r, http.StatusBadRequest, msgValidation)
		return
	}
	nu := store.NewUser{
		Username:   strings.TrimSpace(r.PostFormValue("username")),
		Password:   r.PostFormValue("password"),
		Role:       store.Role(r.PostFormValue("role")),
		MaxEnabled: maxEnabled,
		MaxSaved:   maxSaved,
	}
	if _, err := s.st.CreateUser(r.Context(), actorOf(sess), nu); err != nil {
		s.failAdmin(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/accounts", http.StatusSeeOther)
}

func (s *Server) handleAdminQuotas(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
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
	maxEnabled, okEnabled := formCount(r, "max_enabled")
	maxSaved, okSaved := formCount(r, "max_saved")
	if !okEnabled || !okSaved {
		s.renderError(w, r, http.StatusBadRequest, msgValidation)
		return
	}
	if err := s.st.SetUserQuotas(r.Context(), actorOf(sess), id, maxEnabled, maxSaved); err != nil {
		if errors.Is(err, store.ErrQuota) {
			// Lowering a limit below current usage is refused rather than
			// silently over-committing.
			s.renderError(w, r, http.StatusConflict, msgQuotaLower)
			return
		}
		s.failAdmin(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/accounts", http.StatusSeeOther)
}

func (s *Server) setAccountEnabled(w http.ResponseWriter, r *http.Request, enabled bool) {
	sess, ok := s.requireAdmin(w, r)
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
	if err := s.st.SetUserEnabled(r.Context(), actorOf(sess), id, enabled); err != nil {
		s.failAdmin(w, r, err)
		return
	}
	if !enabled {
		// Disabling an account queues its live rules for shutdown.
		s.wake()
	}
	http.Redirect(w, r, "/admin/accounts", http.StatusSeeOther)
}

func (s *Server) handleAdminEnableAccount(w http.ResponseWriter, r *http.Request) {
	s.setAccountEnabled(w, r, true)
}

func (s *Server) handleAdminDisableAccount(w http.ResponseWriter, r *http.Request) {
	s.setAccountEnabled(w, r, false)
}

func (s *Server) handleAdminTargets(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	actor := actorOf(sess)
	targets, err := s.st.ListTargets(ctx, actor)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	users, err := s.st.ListUsers(ctx, actor)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	rows := make([]targetRow, 0, len(targets))
	for _, t := range targets {
		rows = append(rows, targetRow{Target: t, Protocol: strings.ToUpper(t.Protocol)})
	}
	accounts := make([]accountOption, 0, len(users))
	for _, u := range users {
		accounts = append(accounts, accountOption{ID: u.ID, Username: u.Username})
	}
	page := targetsPage{base: s.base(r, "可转发目标"), Targets: rows, Accounts: accounts}
	page.Nav = "targets"
	s.render(w, "admin_targets", http.StatusOK, page)
}

func (s *Server) handleAdminCreateTarget(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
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
	nt := store.NewTarget{
		Name:     r.PostFormValue("name"),
		Protocol: r.PostFormValue("protocol"),
		IP:       strings.TrimSpace(r.PostFormValue("ip")),
		Port:     port,
		Note:     r.PostFormValue("note"),
	}
	if _, err := s.st.CreateTarget(r.Context(), actorOf(sess), nt); err != nil {
		s.failAdmin(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/targets", http.StatusSeeOther)
}

func (s *Server) setTargetEnabled(w http.ResponseWriter, r *http.Request, enabled bool) {
	sess, ok := s.requireAdmin(w, r)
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
	if err := s.st.SetTargetEnabled(r.Context(), actorOf(sess), id, enabled); err != nil {
		s.failAdmin(w, r, err)
		return
	}
	if !enabled {
		// Disabling a target pauses every rule that points at it.
		s.wake()
	}
	http.Redirect(w, r, "/admin/targets", http.StatusSeeOther)
}

func (s *Server) handleAdminEnableTarget(w http.ResponseWriter, r *http.Request) {
	s.setTargetEnabled(w, r, true)
}

func (s *Server) handleAdminDisableTarget(w http.ResponseWriter, r *http.Request) {
	s.setTargetEnabled(w, r, false)
}

func (s *Server) handleAdminGrant(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(w, r, sess) {
		return
	}
	targetID, ok := s.pathID(w, r)
	if !ok {
		return
	}
	userID, ok := formID(r, "user_id")
	if !ok {
		s.renderError(w, r, http.StatusBadRequest, msgValidation)
		return
	}
	if err := s.st.GrantTarget(r.Context(), actorOf(sess), userID, targetID); err != nil {
		s.failAdmin(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/targets", http.StatusSeeOther)
}

func (s *Server) handleAdminRevoke(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(w, r, sess) {
		return
	}
	targetID, ok := s.pathID(w, r)
	if !ok {
		return
	}
	userID, ok := formID(r, "user_id")
	if !ok {
		s.renderError(w, r, http.StatusBadRequest, msgValidation)
		return
	}
	if err := s.st.RevokeTarget(r.Context(), actorOf(sess), userID, targetID); err != nil {
		s.failAdmin(w, r, err)
		return
	}
	// Revoking a grant queues that account's affected rules for shutdown.
	s.wake()
	http.Redirect(w, r, "/admin/targets", http.StatusSeeOther)
}

func (s *Server) handleAdminRules(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	views, err := s.st.ListRules(r.Context(), actorOf(sess))
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	rows := make([]ruleRow, 0, len(views))
	for _, v := range views {
		rows = append(rows, s.ruleRow(v, nil))
	}
	page := allRulesPage{base: s.base(r, "全部规则"), Rules: rows}
	page.Nav = "allrules"
	s.render(w, "admin_rules", http.StatusOK, page)
}

func (s *Server) handleAdminPauseRule(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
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
	if err := s.st.PauseRule(r.Context(), actorOf(sess), id); err != nil {
		s.failAdmin(w, r, err)
		return
	}
	s.wake()
	http.Redirect(w, r, "/admin/rules", http.StatusSeeOther)
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	events, err := s.st.ListAudit(r.Context(), actorOf(sess), auditLimit)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	rows := make([]auditRow, 0, len(events))
	for _, ev := range events {
		actor := ev.ActorName
		if actor == "" {
			actor = "—"
		}
		rows = append(rows, auditRow{
			At:       formatTime(ev.At),
			Actor:    actor,
			Action:   ev.Action,
			Result:   ev.Result,
			RuleID:   ev.RuleID,
			TargetID: ev.TargetID,
			Name:     ev.SnapshotName,
			Protocol: strings.ToUpper(ev.SnapshotProtocol),
			Port:     ev.SnapshotPort,
			Detail:   ev.Detail,
		})
	}
	page := auditPage{base: s.base(r, "审计"), Events: rows}
	page.Nav = "audit"
	s.render(w, "admin_audit", http.StatusOK, page)
}

func (s *Server) handleAdminRequests(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	requests, err := s.st.ListTargetRequests(r.Context(), actorOf(sess))
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	page := requestsPage{base: s.base(r, "目标申请"), Requests: requestRows(requests)}
	page.Nav = "requests"
	s.render(w, "admin_requests", http.StatusOK, page)
}

// resolveRequest records the decision only. Creating the target and granting
// it stay separate administrator actions, so nothing is listening afterwards.
func (s *Server) resolveRequest(w http.ResponseWriter, r *http.Request, approve bool) {
	sess, ok := s.requireAdmin(w, r)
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
	if err := s.st.ResolveTargetRequest(r.Context(), actorOf(sess), id, approve); err != nil {
		s.failAdmin(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/requests", http.StatusSeeOther)
}

func (s *Server) handleAdminApproveRequest(w http.ResponseWriter, r *http.Request) {
	s.resolveRequest(w, r, true)
}

func (s *Server) handleAdminRejectRequest(w http.ResponseWriter, r *http.Request) {
	s.resolveRequest(w, r, false)
}
