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
		rows = append(rows, accountRow{
			User:      u,
			RoleLabel: roleLabel(u.Role),
			Usage:     usage,
		})
	}
	ports, err := s.st.PortRange(ctx, actor)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	page := accountsPage{base: s.base(r, "账号"), Accounts: rows, PortRange: ports}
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
	bandwidth, okBandwidth := 0, true
	if r.PostForm.Has("bandwidth_mbps") {
		bandwidth, okBandwidth = formCount(r, "bandwidth_mbps")
	}
	if !okEnabled || !okSaved || !okBandwidth || bandwidth > store.MaxBandwidthMbps {
		s.renderError(w, r, http.StatusBadRequest, msgValidation)
		return
	}
	nu := store.NewUser{
		Username:      strings.TrimSpace(r.PostFormValue("username")),
		Password:      r.PostFormValue("password"),
		Role:          store.Role(r.PostFormValue("role")),
		MaxEnabled:    maxEnabled,
		MaxSaved:      maxSaved,
		BandwidthMbps: bandwidth,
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
	ctx, actor := r.Context(), actorOf(sess)
	var err error
	if r.PostForm.Has("bandwidth_mbps") {
		bandwidth, valid := formCount(r, "bandwidth_mbps")
		if !valid || bandwidth > store.MaxBandwidthMbps {
			s.renderError(w, r, http.StatusBadRequest, msgValidation)
			return
		}
		err = s.st.SetUserLimits(ctx, actor, id, maxEnabled, maxSaved, bandwidth)
	} else {
		err = s.st.SetUserQuotas(ctx, actor, id, maxEnabled, maxSaved)
	}
	if err != nil {
		if errors.Is(err, store.ErrQuota) {
			// Lowering a limit below current usage is refused rather than
			// silently over-committing.
			s.renderError(w, r, http.StatusConflict, msgQuotaLower)
			return
		}
		s.failAdmin(w, r, err)
		return
	}
	if r.PostForm.Has("bandwidth_mbps") {
		s.wake()
	}
	http.Redirect(w, r, "/admin/accounts", http.StatusSeeOther)
}

func (s *Server) handleAdminPorts(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok || !s.checkCSRF(w, r, sess) {
		return
	}
	minPort, minOK := formPort(r, "port_min")
	maxPort, maxOK := formPort(r, "port_max")
	if !minOK || !maxOK || minPort > maxPort {
		s.renderError(w, r, http.StatusBadRequest, "请输入有效的端口范围。起始端口不能大于结束端口。")
		return
	}
	if err := s.st.SetPortRange(r.Context(), actorOf(sess), store.PortRange{Min: minPort, Max: maxPort}); err != nil {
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

func (s *Server) handleAdminRules(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	s.renderAdminRules(w, r, sess, nil)
}

func (s *Server) renderAdminRules(w http.ResponseWriter, r *http.Request, sess *store.Session, cause error) {
	views, err := s.st.ListRules(r.Context(), actorOf(sess))
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	page := allRulesPage{base: s.base(r, "全部通道"), Rules: s.ruleRows(views, adminRules)}
	page.Nav = adminRules.nav
	page.RefreshURL = adminRules.path
	status := http.StatusOK
	if cause != nil {
		status, page.Notice = storeMessage(cause)
		page.NoticeKind = "error"
		if status == http.StatusInternalServerError {
			s.internalError(w, r, cause)
			return
		}
	}
	s.render(w, "admin_rules", status, page)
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
