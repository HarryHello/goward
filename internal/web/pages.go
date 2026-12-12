package web

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"goward/internal/store"
)

// base carries what every page needs: the signed-in account, its CSRF token
// and an optional notice.
type base struct {
	Title      string
	Nav        string
	User       store.User
	CSRF       string
	IsAdmin    bool
	Notice     string
	NoticeKind string
	Error      string
}

type rulesPage struct {
	base
	Usage    store.Usage
	Rules    []ruleRow
	Targets  []targetOption
	Requests []requestRow
}

type rulePage struct {
	base
	Rule ruleRow
}

// ruleCard is what the shared card partial is rendered with.
type ruleCard struct {
	Rule ruleRow
	CSRF string
}

// ruleRow is one rule as the pages show it. Entry is the address a player
// connects to; the internal identifiers and the target address stay out of it.
type ruleRow struct {
	ID              int64
	Name            string
	Owner           string
	Protocol        string
	Entry           string
	TargetName      string
	Status          statusView
	LastError       string
	Reachability    string
	CanEnable       bool
	CanPause        bool
	CanDelete       bool
	CanRename       bool
	CanRetarget     bool
	RetargetOptions []targetOption
}

type targetOption struct {
	ID    int64
	Label string
}

type requestRow struct {
	ID          int64
	Name        string
	Username    string
	Protocol    string
	Host        string
	Port        int
	Note        string
	StatusLabel string
	Pending     bool
	CreatedAt   string
}

type accountsPage struct {
	base
	Accounts []accountRow
}

type accountRow struct {
	User      store.User
	RoleLabel string
	Usage     store.Usage
	Granted   []string
}

type targetsPage struct {
	base
	Targets  []targetRow
	Accounts []accountOption
}

type targetRow struct {
	Target   store.Target
	Protocol string
}

type accountOption struct {
	ID       int64
	Username string
}

type allRulesPage struct {
	base
	Rules []ruleRow
}

type auditPage struct {
	base
	Events []auditRow
}

type auditRow struct {
	At       string
	Actor    string
	Action   string
	Result   string
	RuleID   int64
	TargetID int64
	Name     string
	Protocol string
	Port     int
	Detail   string
}

type requestsPage struct {
	base
	Requests []requestRow
}

// entry is the copyable address a player connects to.
func (s *Server) entry(port int) string {
	return net.JoinHostPort(s.cfg.PublicHost, strconv.Itoa(port))
}

// ruleRow turns a stored rule into what a page shows. The retarget options
// are only attached when the rule may actually be repointed: paused and
// confirmed stopped.
func (s *Server) ruleRow(v store.RuleView, options []targetOption) ruleRow {
	retargetable := v.Desired == store.DesiredPaused &&
		v.Actual == store.ActualStopped &&
		len(options) > 0
	row := ruleRow{
		ID:           v.ID,
		Name:         v.Name,
		Owner:        v.Username,
		Protocol:     strings.ToUpper(v.Protocol),
		Entry:        s.entry(v.PublicPort),
		TargetName:   v.TargetName,
		Status:       statusOf(v.Rule),
		LastError:    v.LastError,
		Reachability: unverifiedReach,
		CanEnable:    v.Desired == store.DesiredPaused,
		CanPause:     v.Desired == store.DesiredEnabled,
		CanDelete:    v.Desired != store.DesiredDeleting,
		CanRename:    v.Desired != store.DesiredDeleting,
		CanRetarget:  retargetable,
	}
	if retargetable {
		row.RetargetOptions = options
	}
	return row
}

func (s *Server) ruleRows(views []store.RuleView, options func(store.RuleView) []targetOption) []ruleRow {
	rows := make([]ruleRow, 0, len(views))
	for _, v := range views {
		rows = append(rows, s.ruleRow(v, options(v)))
	}
	return rows
}

// buildRulesPage collects everything the friend page shows.
func (s *Server) buildRulesPage(r *http.Request, sess *store.Session) (rulesPage, error) {
	ctx := r.Context()
	actor := actorOf(sess)
	usage, err := s.st.UsageFor(ctx, actor, sess.User.ID)
	if err != nil {
		return rulesPage{}, err
	}
	views, err := s.st.ListRulesForUser(ctx, actor, sess.User.ID)
	if err != nil {
		return rulesPage{}, err
	}
	targets, err := s.st.ListTargetsForUser(ctx, actor, sess.User.ID)
	if err != nil {
		return rulesPage{}, err
	}
	requests, err := s.st.ListTargetRequestsForUser(ctx, actor, sess.User.ID)
	if err != nil {
		return rulesPage{}, err
	}

	page := rulesPage{
		base:     s.base(r, "我的转发"),
		Usage:    usage,
		Rules:    s.ruleRows(views, func(v store.RuleView) []targetOption { return targetOptions(targets, v.TargetID) }),
		Targets:  targetOptions(targets, 0),
		Requests: requestRows(requests),
	}
	page.Nav = "rules"
	return page, nil
}

// failRules answers a refused friend mutation with the friend page again, so
// the message is read next to the rules it is about.
func (s *Server) failRules(w http.ResponseWriter, r *http.Request, sess *store.Session, err error) {
	status, msg := storeMessage(err)
	if status == http.StatusInternalServerError {
		s.logf("web: %s %s: %v", r.Method, r.URL.Path, err)
	}
	page, perr := s.buildRulesPage(r, sess)
	if perr != nil {
		s.internalError(w, r, perr)
		return
	}
	page.Notice = msg
	page.NoticeKind = "error"
	s.render(w, "rules", status, page)
}

func targetOptions(targets []store.Target, exclude int64) []targetOption {
	out := make([]targetOption, 0, len(targets))
	for _, t := range targets {
		if t.ID == exclude {
			continue
		}
		out = append(out, targetOption{ID: t.ID, Label: targetLabel(t)})
	}
	return out
}

func targetLabel(t store.Target) string {
	return fmt.Sprintf("%s · %s", t.Name, strings.ToUpper(t.Protocol))
}

func requestRows(requests []store.TargetRequest) []requestRow {
	out := make([]requestRow, 0, len(requests))
	for _, rq := range requests {
		out = append(out, requestRow{
			ID:          rq.ID,
			Name:        rq.Name,
			Username:    rq.Username,
			Protocol:    strings.ToUpper(rq.Protocol),
			Host:        rq.Host,
			Port:        rq.Port,
			Note:        rq.Note,
			StatusLabel: requestStatusLabel(rq.Status),
			Pending:     rq.Status == store.RequestPending,
			CreatedAt:   formatTime(rq.CreatedAt),
		})
	}
	return out
}

func requestStatusLabel(status store.RequestStatus) string {
	switch status {
	case store.RequestPending:
		return "待审核"
	case store.RequestApproved:
		return "已批准"
	case store.RequestRejected:
		return "已拒绝"
	default:
		return "未知"
	}
}

func roleLabel(role store.Role) string {
	switch role {
	case store.RoleAdmin:
		return "管理员"
	case store.RoleFriend:
		return "好友"
	default:
		return "未知"
	}
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Local().Format("2006-01-02 15:04")
}
