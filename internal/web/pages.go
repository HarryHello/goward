package web

import (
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
	RefreshURL string
}

type rulesPage struct {
	base
	Usage store.Usage
	Rules []ruleRow
}

type rulePage struct {
	base
	Rule     ruleRow
	ListPath string
}

type channelPage struct {
	base
	Input         store.NewChannel
	Usage         store.Usage
	RuleID        int64
	Entry         string
	BackPath      string
	FormPath      string
	Accounts      []store.User
	SelectedOwner int64
}

// ruleCard is what the shared card partial is rendered with.
type ruleCard struct {
	Rule   ruleRow
	CSRF   string
	Detail bool
}

// ruleRow is one rule as the pages show it. Entry is the address a player
// connects to, and Destination is only shown for self-service rules.
type ruleRow struct {
	ID           int64
	URL          string
	Name         string
	Owner        string
	Protocol     string
	Entry        string
	TargetName   string
	Status       statusView
	LastError    string
	Reachability string
	CanEnable    bool
	CanPause     bool
	CanDelete    bool
	CanRename    bool
	CanRetarget  bool
	Destination  string
	Updating     bool
}

type accountsPage struct {
	base
	Accounts  []accountRow
	PortRange store.PortRange
}

type accountRow struct {
	User      store.User
	RoleLabel string
	Usage     store.Usage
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

// entry is the copyable address a player connects to.
func (s *Server) entry(port int) string {
	return net.JoinHostPort(s.cfg.PublicHost, strconv.Itoa(port))
}

func (s *Server) ruleRow(v store.RuleView, scope ruleScope) ruleRow {
	status := statusOf(v.Rule)
	return ruleRow{
		ID:           v.ID,
		URL:          scope.rulePath(v.ID),
		Name:         v.Name,
		Owner:        v.Username,
		Protocol:     strings.ToUpper(v.Protocol),
		Entry:        s.entry(v.PublicPort),
		TargetName:   v.TargetName,
		Destination:  v.Destination,
		Status:       status,
		LastError:    v.LastError,
		Reachability: unverifiedReach,
		CanEnable:    v.Desired == store.DesiredPaused,
		CanPause:     v.Desired == store.DesiredEnabled,
		CanDelete:    v.Desired != store.DesiredDeleting,
		CanRename:    v.Desired != store.DesiredDeleting,
		CanRetarget:  canChangeTarget(v),
		Updating:     status.Class == "pending" || status.Class == "bad",
	}
}

func canChangeTarget(v store.RuleView) bool {
	return v.Desired == store.DesiredPaused && v.Actual == store.ActualStopped
}

func (s *Server) ruleRows(views []store.RuleView, scope ruleScope) []ruleRow {
	rows := make([]ruleRow, 0, len(views))
	for _, v := range views {
		rows = append(rows, s.ruleRow(v, scope))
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
	page := rulesPage{
		base:  s.base(r, "我的转发"),
		Usage: usage,
		Rules: s.ruleRows(views, personalRules),
	}
	page.Nav = "rules"
	page.RefreshURL = personalRules.path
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
