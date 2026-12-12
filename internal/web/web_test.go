package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"goward/internal/store"
)

const (
	adminPass = "admin-password"
	alicePass = "alice-password"
	bobPass   = "bob-password"
)

type countingWaker struct{ n int }

func (w *countingWaker) Wake() { w.n++ }

type envOpts struct {
	portMin, portMax     int
	maxEnabled, maxSaved int
	cookieSecure         bool
}

type env struct {
	t     *testing.T
	st    *store.Store
	srv   *Server
	h     http.Handler
	waker *countingWaker
	admin store.User
	alice store.User
	bob   store.User
	tcp   store.Target
	udp   store.Target
	logs  []string
}

func newEnv(t *testing.T, o envOpts) *env {
	t.Helper()
	if o.portMin == 0 {
		o.portMin = 30000
	}
	if o.portMax == 0 {
		o.portMax = 30019
	}
	if o.maxEnabled == 0 {
		o.maxEnabled = 1
	}
	if o.maxSaved == 0 {
		o.maxSaved = 2
	}

	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "goward.db"), store.Config{
		PortMin:             o.portMin,
		PortMax:             o.portMax,
		AllowPrivateTargets: true,
		BcryptCost:          4,
		LookupNetIP: func(_ context.Context, _, host string) ([]netip.Addr, error) {
			if host == "target.example." {
				return []netip.Addr{netip.MustParseAddr("192.0.2.91")}, nil
			}
			return nil, fmt.Errorf("unexpected test host %q", host)
		},
	})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	admin, err := st.BootstrapAdmin(ctx, "admin", adminPass)
	if err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	adminActor := store.Actor{UserID: admin.ID, Name: admin.Username}

	friend := func(name, password string) store.User {
		u, err := st.CreateUser(ctx, adminActor, store.NewUser{
			Username:   name,
			Password:   password,
			Role:       store.RoleFriend,
			MaxEnabled: o.maxEnabled,
			MaxSaved:   o.maxSaved,
		})
		if err != nil {
			t.Fatalf("CreateUser %s: %v", name, err)
		}
		return u
	}
	alice, bob := friend("alice", alicePass), friend("bob", bobPass)

	target := func(nt store.NewTarget) store.Target {
		tg, err := st.CreateTarget(ctx, adminActor, nt)
		if err != nil {
			t.Fatalf("CreateTarget %s: %v", nt.Name, err)
		}
		return tg
	}
	tcp := target(store.NewTarget{Name: "生存服", Protocol: "tcp", IP: "127.0.0.1", Port: 25565})
	udp := target(store.NewTarget{Name: "基岩服", Protocol: "udp", IP: "127.0.0.1", Port: 19132})

	// alice may pick either target; bob only the TCP one.
	for _, g := range []struct{ user, targetID int64 }{
		{alice.ID, tcp.ID},
		{alice.ID, udp.ID},
		{bob.ID, tcp.ID},
	} {
		if err := st.GrantTarget(ctx, adminActor, g.user, g.targetID); err != nil {
			t.Fatalf("GrantTarget: %v", err)
		}
	}

	e := &env{
		t:     t,
		st:    st,
		waker: &countingWaker{},
		admin: admin,
		alice: alice,
		bob:   bob,
		tcp:   tcp,
		udp:   udp,
	}
	srv, err := New(st, Config{
		PublicHost:   "relay.example",
		CookieSecure: o.cookieSecure,
		Waker:        e.waker,
	})
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}
	srv.logf = func(format string, args ...any) {
		e.logs = append(e.logs, fmt.Sprintf(format, args...))
	}
	e.srv, e.h = srv, srv.Handler()
	return e
}

// session is a logged-in browser: the cookie it holds and the CSRF token the
// store issued with it.
type session struct {
	cookie *http.Cookie
	csrf   string
}

func (s *session) form(extra url.Values) url.Values {
	out := url.Values{}
	for k, v := range extra {
		out[k] = v
	}
	out.Set("csrf_token", s.csrf)
	return out
}

func (e *env) do(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func (e *env) get(path string, s *session) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if s != nil {
		req.AddCookie(s.cookie)
	}
	return e.do(req)
}

func (e *env) post(path string, form url.Values, s *session) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if s != nil {
		req.AddCookie(s.cookie)
	}
	return e.do(req)
}

func (e *env) login(username, password string) (*session, *httptest.ResponseRecorder) {
	e.t.Helper()
	rec := e.post("/login", url.Values{"username": {username}, "password": {password}}, nil)
	if rec.Code != http.StatusSeeOther {
		return nil, rec
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		e.t.Fatalf("login: want exactly one cookie, got %d", len(cookies))
	}
	// Resolving the cookie value through the store proves it is the raw token
	// CreateSession issued and not something derived from it.
	resolved, err := e.st.Session(context.Background(), cookies[0].Value)
	if err != nil {
		e.t.Fatalf("store.Session(cookie): %v", err)
	}
	return &session{cookie: cookies[0], csrf: resolved.CSRFToken}, rec
}

func (e *env) mustLogin(username, password string) *session {
	e.t.Helper()
	s, rec := e.login(username, password)
	if s == nil {
		e.t.Fatalf("login %s: got %d, body %s", username, rec.Code, rec.Body.String())
	}
	return s
}

func (e *env) createRule(s *session, target store.Target, name string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.post("/rules", s.form(url.Values{
		"name":      {name},
		"target_id": {idStr(target.ID)},
	}), s)
}

func (e *env) rules(u store.User) []store.RuleView {
	e.t.Helper()
	rs, err := e.st.ListRulesForUser(context.Background(),
		store.Actor{UserID: u.ID, Name: u.Username}, u.ID)
	if err != nil {
		e.t.Fatalf("ListRulesForUser: %v", err)
	}
	return rs
}

func (e *env) onlyRule(u store.User) store.RuleView {
	e.t.Helper()
	rs := e.rules(u)
	if len(rs) != 1 {
		e.t.Fatalf("want exactly one rule for %s, got %d", u.Username, len(rs))
	}
	return rs[0]
}

func (e *env) version(ruleID int64) int64 {
	e.t.Helper()
	v, err := e.st.GetRuleView(context.Background(),
		store.Actor{UserID: e.admin.ID, Name: e.admin.Username}, ruleID)
	if err != nil {
		e.t.Fatalf("GetRuleView: %v", err)
	}
	return v.Version
}

func (e *env) body(path string, s *session) string {
	e.t.Helper()
	rec := e.get(path, s)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("GET %s: got %d, body %s", path, rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

func idStr(v int64) string { return strconv.FormatInt(v, 10) }

func wantStatus(t *testing.T, rec *httptest.ResponseRecorder, want int, what string) {
	t.Helper()
	if rec.Code != want {
		t.Errorf("%s: got %d, want %d (body: %s)", what, rec.Code, want, rec.Body.String())
	}
}

func TestUnauthenticatedAccess(t *testing.T) {
	e := newEnv(t, envOpts{})
	for _, path := range []string{
		"/", "/rules", "/rules/new", "/rules/1", "/rules/1/target",
		"/admin/accounts", "/admin/rules", "/admin/audit",
	} {
		rec := e.get(path, nil)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
			t.Errorf("GET %s without a session: got %d %q, want 303 /login",
				path, rec.Code, rec.Header().Get("Location"))
		}
	}
	// A state-changing request without a session has no CSRF token to offer.
	rec := e.post("/rules/1/enable", url.Values{}, nil)
	wantStatus(t, rec, http.StatusForbidden, "POST without a session")
}

func TestLoginBadPassword(t *testing.T) {
	e := newEnv(t, envOpts{})
	for _, tc := range []struct{ user, password string }{
		{"alice", "wrong-password"},
		{"nobody", alicePass},
	} {
		rec := e.post("/login", url.Values{"username": {tc.user}, "password": {tc.password}}, nil)
		wantStatus(t, rec, http.StatusUnauthorized, "login "+tc.user)
		if got := rec.Header().Get("Set-Cookie"); got != "" {
			t.Errorf("a refused login must not set a cookie, got %q", got)
		}
		if !strings.Contains(rec.Body.String(), "用户名或密码不正确") {
			t.Errorf("refused login page lacks the message: %s", rec.Body.String())
		}
	}
}

func TestSessionReachesRulesPage(t *testing.T) {
	e := newEnv(t, envOpts{})
	s, rec := e.login("alice", alicePass)
	if s == nil {
		t.Fatalf("login: got %d, body %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != "/rules" {
		t.Errorf("login redirect: got %q, want /rules", got)
	}

	body := e.body("/rules", s)
	for _, want := range []string{"我的转发", "已启用 0 / 1", "已保存 0 / 2", "新建通道", `href="/rules/new"`} {
		if !strings.Contains(body, want) {
			t.Errorf("friend page lacks %q", want)
		}
	}

	// Nothing secret reaches the log.
	joined := strings.Join(e.logs, "\n")
	for _, secret := range []string{alicePass, s.cookie.Value, s.csrf} {
		if strings.Contains(joined, secret) {
			t.Errorf("the log contains a secret: %s", joined)
		}
	}
}

func TestCSRFTokenRequired(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.mustLogin("alice", alicePass)
	wantStatus(t, e.createRule(alice, e.tcp, "生存服"), http.StatusSeeOther, "create with a token")
	rule := e.onlyRule(e.alice)
	path := "/rules/" + idStr(rule.ID) + "/enable"

	wantStatus(t, e.post(path, url.Values{}, alice), http.StatusForbidden, "no token")
	wantStatus(t, e.post(path, url.Values{"csrf_token": {"not-the-token"}}, alice),
		http.StatusForbidden, "wrong token")

	// A token in the query string is not a form field and must not count.
	req := httptest.NewRequest(http.MethodPost, path+"?csrf_token="+url.QueryEscape(alice.csrf),
		strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(alice.cookie)
	wantStatus(t, e.do(req), http.StatusForbidden, "token in the query string")

	wantStatus(t, e.post(path, alice.form(nil), alice), http.StatusSeeOther, "correct token")

	// Logging out changes state too.
	wantStatus(t, e.post("/logout", url.Values{}, alice), http.StatusForbidden, "logout without a token")

	if e.waker.n != 1 {
		t.Errorf("waker called %d times, want 1 (only the accepted enable)", e.waker.n)
	}
}

func TestFriendCannotTouchAnotherAccount(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.mustLogin("alice", alicePass)
	bob := e.mustLogin("bob", bobPass)

	wantStatus(t, e.createRule(alice, e.tcp, "alice 的转发"), http.StatusSeeOther, "alice creates")
	rule := e.onlyRule(e.alice)
	id := idStr(rule.ID)

	rec := e.get("/rules/"+id, bob)
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Errorf("bob reading alice's rule: got %d, want 403 or 404", rec.Code)
	}

	for _, action := range []string{"enable", "pause", "delete", "rename", "retarget"} {
		form := url.Values{}
		switch action {
		case "rename":
			form.Set("name", "bob 的转发")
		case "retarget":
			form.Set("target_id", idStr(e.tcp.ID))
		}
		rec := e.post("/rules/"+id+"/"+action, bob.form(form), bob)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Errorf("bob %s alice's rule: got %d, want 403 or 404", action, rec.Code)
		}
	}

	if body := e.body("/rules", bob); strings.Contains(body, "alice 的转发") {
		t.Error("bob's page shows alice's rule")
	}
	if got := e.onlyRule(e.alice); got.Name != "alice 的转发" || got.Desired != store.DesiredPaused {
		t.Errorf("alice's rule changed: %+v", got)
	}
	if e.waker.n != 0 {
		t.Errorf("a refused mutation woke the reconciler %d times", e.waker.n)
	}
}

func TestAdminPagesRefusedToFriend(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.mustLogin("alice", alicePass)

	for _, path := range []string{
		"/admin/accounts", "/admin/rules", "/admin/audit",
	} {
		wantStatus(t, e.get(path, alice), http.StatusForbidden, "GET "+path+" as a friend")
	}

	wantStatus(t, e.post("/admin/accounts", alice.form(url.Values{
		"username":    {"mallory"},
		"password":    {"mallory-password"},
		"role":        {"admin"},
		"max_enabled": {"9"},
		"max_saved":   {"9"},
	}), alice), http.StatusForbidden, "create account as a friend")

	wantStatus(t, e.post("/admin/rules/1/pause", alice.form(nil), alice),
		http.StatusForbidden, "admin pause as a friend")
}

func TestSavedQuotaMessage(t *testing.T) {
	e := newEnv(t, envOpts{maxSaved: 2})
	alice := e.mustLogin("alice", alicePass)

	for i := 0; i < 2; i++ {
		wantStatus(t, e.createRule(alice, e.tcp, "转发"+strconv.Itoa(i)),
			http.StatusSeeOther, "create within the saved quota")
	}
	rec := e.createRule(alice, e.tcp, "第三条")
	wantStatus(t, rec, http.StatusConflict, "create beyond the saved quota")
	if !strings.Contains(rec.Body.String(), "超配额") {
		t.Errorf("the page lacks the quota message: %s", rec.Body.String())
	}
	if len(e.rules(e.alice)) != 2 {
		t.Error("a refused create still added a rule")
	}
}

func TestPortPoolExhaustedMessage(t *testing.T) {
	e := newEnv(t, envOpts{portMin: 30000, portMax: 30001, maxSaved: 5})
	alice := e.mustLogin("alice", alicePass)

	for i := 0; i < 2; i++ {
		wantStatus(t, e.createRule(alice, e.tcp, "转发"+strconv.Itoa(i)),
			http.StatusSeeOther, "create within the pool")
	}
	rec := e.createRule(alice, e.tcp, "第三条")
	wantStatus(t, rec, http.StatusConflict, "create with an empty pool")
	if !strings.Contains(rec.Body.String(), "端口池耗尽") {
		t.Errorf("the page lacks the pool message: %s", rec.Body.String())
	}
}

func TestUngrantedTargetRefused(t *testing.T) {
	e := newEnv(t, envOpts{})
	bob := e.mustLogin("bob", bobPass)

	if body := e.body("/rules", bob); strings.Contains(body, "基岩服") {
		t.Error("bob's page offers a target he was not granted")
	}
	rec := e.createRule(bob, e.udp, "bob 的转发")
	wantStatus(t, rec, http.StatusForbidden, "create on an ungranted target")
	if len(e.rules(e.bob)) != 0 {
		t.Error("a refused create still added a rule")
	}
}

func TestEnablePauseDelete(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.mustLogin("alice", alicePass)

	wantStatus(t, e.createRule(alice, e.tcp, "生存服"), http.StatusSeeOther, "create")
	if e.waker.n != 0 {
		t.Fatalf("recording a paused rule woke the reconciler %d times", e.waker.n)
	}
	rule := e.onlyRule(e.alice)
	id := idStr(rule.ID)

	wantStatus(t, e.post("/rules/"+id+"/enable", alice.form(nil), alice), http.StatusSeeOther, "enable")
	if e.waker.n != 1 {
		t.Errorf("enable: waker called %d times, want 1", e.waker.n)
	}
	if body := e.body("/rules", alice); !strings.Contains(body, "启用中") {
		t.Error("after enable the page does not show 启用中")
	}

	wantStatus(t, e.post("/rules/"+id+"/pause", alice.form(nil), alice), http.StatusSeeOther, "pause")
	if e.waker.n != 2 {
		t.Errorf("pause: waker called %d times, want 2", e.waker.n)
	}
	if body := e.body("/rules", alice); !strings.Contains(body, "已暂停") {
		t.Error("after pause the page does not show 已暂停")
	}

	wantStatus(t, e.post("/rules/"+id+"/delete", alice.form(nil), alice), http.StatusSeeOther, "delete")
	if e.waker.n != 3 {
		t.Errorf("delete: waker called %d times, want 3", e.waker.n)
	}
	if body := e.body("/rules", alice); !strings.Contains(body, "删除中") {
		t.Error("after delete the page does not show 删除中")
	}

	// A refused mutation must not wake the reconciler.
	rec := e.post("/rules/"+id+"/enable", alice.form(nil), alice)
	wantStatus(t, rec, http.StatusConflict, "enable a rule that is being deleted")
	if !strings.Contains(rec.Body.String(), "状态冲突") {
		t.Errorf("the page lacks the conflict message: %s", rec.Body.String())
	}
	if e.waker.n != 3 {
		t.Errorf("a refused mutation woke the reconciler: %d", e.waker.n)
	}
}

func TestStatusLabels(t *testing.T) {
	cases := []struct {
		name    string
		desired store.DesiredState
		actual  store.ActualState
		lastErr string
		want    string
	}{
		{"deleting wins", store.DesiredDeleting, store.ActualListening, "", "删除中"},
		{"deleting with an error", store.DesiredDeleting, store.ActualFailed, "boom", "删除中"},
		{"failed", store.DesiredEnabled, store.ActualFailed, "bind conflict", "失败／状态未知"},
		{"error while not listening", store.DesiredEnabled, store.ActualStopped, "timeout", "失败／状态未知"},
		{"unknown", store.DesiredEnabled, store.ActualUnknown, "", "失败／状态未知"},
		{"listening", store.DesiredEnabled, store.ActualListening, "", "已监听"},
		{"listening with a stale error", store.DesiredEnabled, store.ActualListening, "old", "已监听"},
		{"enabling", store.DesiredEnabled, store.ActualStopped, "", "启用中"},
		{"paused", store.DesiredPaused, store.ActualStopped, "", "已暂停"},
		{"stopping", store.DesiredPaused, store.ActualListening, "", "停用中"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := statusOf(store.Rule{Desired: tc.desired, Actual: tc.actual, LastError: tc.lastErr})
			if got.Label != tc.want {
				t.Errorf("got %q, want %q", got.Label, tc.want)
			}
		})
	}
}

func TestStatusLabelsOnPage(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.mustLogin("alice", alicePass)
	wantStatus(t, e.createRule(alice, e.tcp, "生存服"), http.StatusSeeOther, "create")
	rule := e.onlyRule(e.alice)
	id := idStr(rule.ID)
	ctx := context.Background()

	record := func(actual store.ActualState, lastError string) {
		t.Helper()
		ok, err := e.st.RecordActual(ctx, rule.ID, e.version(rule.ID), actual, lastError)
		if err != nil || !ok {
			t.Fatalf("RecordActual(%s): ok=%v err=%v", actual, ok, err)
		}
	}

	if body := e.body("/rules", alice); !strings.Contains(body, "已暂停") {
		t.Error("a new rule is not shown as 已暂停")
	}
	wantStatus(t, e.post("/rules/"+id+"/enable", alice.form(nil), alice), http.StatusSeeOther, "enable")
	if body := e.body("/rules", alice); !strings.Contains(body, "启用中") {
		t.Error("an unconfirmed enable is not shown as 启用中")
	}
	record(store.ActualListening, "")
	if body := e.body("/rules", alice); !strings.Contains(body, "已监听") {
		t.Error("a confirmed listener is not shown as 已监听")
	}
	wantStatus(t, e.post("/rules/"+id+"/pause", alice.form(nil), alice), http.StatusSeeOther, "pause")
	if body := e.body("/rules", alice); !strings.Contains(body, "停用中") {
		t.Error("a pause that is not yet confirmed is not shown as 停用中")
	}
	record(store.ActualStopped, "")
	if body := e.body("/rules", alice); !strings.Contains(body, "已暂停") {
		t.Error("a confirmed stop is not shown as 已暂停")
	}
	record(store.ActualFailed, "端口被占用")
	body := e.body("/rules", alice)
	if !strings.Contains(body, "失败／状态未知") || !strings.Contains(body, "端口被占用") {
		t.Errorf("a failed rule does not show its label and last error: %s", body)
	}
	if !strings.Contains(body, "未验证") {
		t.Error("target reachability is not shown as 未验证")
	}
}

func TestEntryAddress(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.mustLogin("alice", alicePass)
	wantStatus(t, e.createRule(alice, e.tcp, "生存服"), http.StatusSeeOther, "create")
	rule := e.onlyRule(e.alice)

	want := "relay.example:" + strconv.Itoa(rule.PublicPort)
	body := e.body("/rules", alice)
	if !strings.Contains(body, `<code class="entry">`+want+`</code>`) {
		t.Errorf("the page does not show the entry %q: %s", want, body)
	}
	if !strings.Contains(body, `data-copy="`+want+`"`) {
		t.Errorf("the entry is not copyable: %s", body)
	}
	if strings.Contains(body, "relay.example:"+idStr(rule.ID)) {
		t.Error("the internal rule id is used as the entry address")
	}
	if strings.Contains(body, "127.0.0.1") {
		t.Error("the friend page leaks the target address")
	}
}

func TestSessionCookieAttributes(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run("secure="+strconv.FormatBool(secure), func(t *testing.T) {
			e := newEnv(t, envOpts{cookieSecure: secure})
			s, rec := e.login("alice", alicePass)
			if s == nil {
				t.Fatalf("login: got %d, body %s", rec.Code, rec.Body.String())
			}
			c := s.cookie
			if !c.HttpOnly {
				t.Error("the session cookie must be HttpOnly")
			}
			if c.SameSite != http.SameSiteLaxMode {
				t.Errorf("SameSite = %v, want Lax", c.SameSite)
			}
			if c.Path != "/" {
				t.Errorf("Path = %q, want /", c.Path)
			}
			if c.Domain != "" {
				t.Errorf("the cookie must be host-only, got Domain %q", c.Domain)
			}
			if c.Secure != secure {
				t.Errorf("Secure = %v, want %v", c.Secure, secure)
			}
			if c.MaxAge <= 0 {
				t.Errorf("MaxAge = %d, want a positive lifetime", c.MaxAge)
			}
			wantStatus(t, e.get("/rules", s), http.StatusOK, "page with the cookie")
		})
	}
}

func TestClientIP(t *testing.T) {
	trusted := newEnv(t, envOpts{})
	strict, err := New(trusted.st, Config{PublicHost: "relay.example"})
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}
	proxy, err := New(trusted.st, Config{
		PublicHost:     "relay.example",
		TrustedProxies: []string{"127.0.0.1", "10.0.0.0/8"},
	})
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}

	cases := []struct {
		name       string
		srv        *Server
		remoteAddr string
		forwarded  string
		want       string
	}{
		{"untrusted peer", strict, "203.0.113.9:1234", "1.2.3.4", "203.0.113.9"},
		{"untrusted loopback peer", strict, "127.0.0.1:1234", "1.2.3.4", ""},
		{"untrusted IPv6 loopback peer", strict, "[::1]:1234", "1.2.3.4", ""},
		{"unparseable peer", strict, "not-an-address", "1.2.3.4", ""},
		{"trusted proxy", proxy, "127.0.0.1:1234", "203.0.113.7", "203.0.113.7"},
		{"trusted proxy behind another", proxy, "127.0.0.1:1234", "203.0.113.7, 10.0.0.5", "203.0.113.7"},
		{"client-supplied prefix is ignored", proxy, "127.0.0.1:1234", "9.9.9.9, 203.0.113.7", "203.0.113.7"},
		{"trusted proxy without a header", proxy, "127.0.0.1:1234", "", ""},
		{"every hop trusted", proxy, "127.0.0.1:1234", "10.0.0.5", ""},
		{"malformed chain", proxy, "127.0.0.1:1234", "garbage", ""},
		{"loopback claimed as the client", proxy, "127.0.0.1:1234", "127.0.0.1", ""},
		{"trusted private proxy", proxy, "10.0.0.9:1234", "203.0.113.7", "203.0.113.7"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/login", nil)
			req.RemoteAddr = tc.remoteAddr
			if tc.forwarded != "" {
				req.Header.Set("X-Forwarded-For", tc.forwarded)
			}
			if got := tc.srv.clientIP(req); got != tc.want {
				t.Errorf("clientIP = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestForwardedHeaderIgnoredFromUntrustedPeer(t *testing.T) {
	e := newEnv(t, envOpts{})
	req := httptest.NewRequest(http.MethodPost, "/login",
		strings.NewReader(url.Values{"username": {"alice"}, "password": {alicePass}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "203.0.113.9:1234"
	req.Header.Set("X-Forwarded-For", "1.2.3.4")

	wantStatus(t, e.do(req), http.StatusSeeOther, "login")

	joined := strings.Join(e.logs, "\n")
	if !strings.Contains(joined, "ip=203.0.113.9") {
		t.Errorf("the peer address is not logged: %s", joined)
	}
	if strings.Contains(joined, "1.2.3.4") {
		t.Errorf("the forwarded address was believed: %s", joined)
	}
	if strings.Contains(joined, alicePass) {
		t.Errorf("the password was logged: %s", joined)
	}
}

func TestRename(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.mustLogin("alice", alicePass)
	wantStatus(t, e.createRule(alice, e.tcp, "旧名字"), http.StatusSeeOther, "create")
	id := idStr(e.onlyRule(e.alice).ID)

	wantStatus(t, e.post("/rules/"+id+"/rename", alice.form(url.Values{"name": {"新名字"}}), alice),
		http.StatusSeeOther, "rename")
	if got := e.onlyRule(e.alice).Name; got != "新名字" {
		t.Errorf("name = %q, want 新名字", got)
	}
	if e.waker.n != 1 {
		t.Errorf("rename: waker called %d times, want 1", e.waker.n)
	}

	rec := e.post("/rules/"+id+"/rename", alice.form(url.Values{"name": {"   "}}), alice)
	wantStatus(t, rec, http.StatusBadRequest, "rename to nothing")
	if e.waker.n != 1 {
		t.Errorf("a refused rename woke the reconciler: %d", e.waker.n)
	}
}

func TestRetargetFlow(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.mustLogin("alice", alicePass)
	wantStatus(t, e.createRule(alice, e.tcp, "生存服"), http.StatusSeeOther, "create")
	rule := e.onlyRule(e.alice)
	id := idStr(rule.ID)

	// Paused and confirmed stopped: the change is offered.
	if body := e.body("/rules", alice); !strings.Contains(body, "/rules/"+id+"/target") {
		t.Error("retarget is not offered on a paused, stopped rule")
	}
	wantStatus(t, e.post("/rules/"+id+"/retarget",
		alice.form(url.Values{"protocol": {"udp"}, "destination": {"target.example:19132"}}), alice),
		http.StatusSeeOther, "retarget")
	if e.waker.n != 0 {
		t.Errorf("a change to a paused rule should not wake the reconciler")
	}
	got := e.onlyRule(e.alice)
	if got.Protocol != "udp" {
		t.Errorf("protocol = %q, want udp", got.Protocol)
	}
	if got.Destination != "target.example:19132" || got.TargetAddr != "192.0.2.91:19132" {
		t.Fatalf("retarget did not store the requested destination and pinned IP: %+v", got)
	}
	if got.PublicPort != rule.PublicPort {
		t.Errorf("port changed: %d -> %d", rule.PublicPort, got.PublicPort)
	}

	// Enabled: not offered, and refused by the server.
	wantStatus(t, e.post("/rules/"+id+"/enable", alice.form(nil), alice), http.StatusSeeOther, "enable")
	if body := e.body("/rules", alice); strings.Contains(body, "/rules/"+id+"/target") {
		t.Error("retarget is offered while the rule is enabled")
	}
	before := e.waker.n
	rec := e.post("/rules/"+id+"/retarget",
		alice.form(url.Values{"protocol": {"tcp"}, "destination": {"target.example:25565"}}), alice)
	wantStatus(t, rec, http.StatusConflict, "retarget while enabled")
	if !strings.Contains(rec.Body.String(), "请先暂停通道") {
		t.Errorf("the page lacks the conflict message: %s", rec.Body.String())
	}
	if e.waker.n != before {
		t.Errorf("a refused retarget woke the reconciler: %d", e.waker.n)
	}
}

func TestSelfServiceChannel(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.mustLogin("alice", alicePass)
	form := url.Values{"destination": {"target.example"}, "protocol": {"tcp"}}
	bad := e.post("/rules", alice.form(form), alice)
	wantStatus(t, bad, http.StatusBadRequest, "port is required")
	if !strings.Contains(bad.Body.String(), msgTargetAddress) || len(e.rules(e.alice)) != 0 {
		t.Fatal("invalid destination did not return a form error without creating a channel")
	}
	form.Set("destination", "target.example:25565")
	wantStatus(t, e.post("/rules", form, alice), http.StatusForbidden, "self-service needs CSRF")
	rec := e.post("/rules", alice.form(form), alice)
	wantStatus(t, rec, http.StatusSeeOther, "start a channel without a prior grant")
	rule := e.onlyRule(e.alice)
	if rule.Desired != store.DesiredEnabled || e.waker.n != 1 {
		t.Fatalf("creation did not schedule activation: rule=%+v, wake calls=%d", rule, e.waker.n)
	}
	path := "/rules/" + idStr(rule.ID)
	if rec.Header().Get("Location") != path {
		t.Fatalf("creation did not redirect to the assigned entry: %q", rec.Header().Get("Location"))
	}
	detail := e.body(path, alice)
	for _, want := range []string{"target.example:25565", "relay.example:30000"} {
		if !strings.Contains(detail, want) {
			t.Errorf("entry page is missing %q", want)
		}
	}
	if strings.Contains(detail, "192.0.2.91") {
		t.Error("entry page exposed the resolved IP")
	}

	wantStatus(t, e.post("/rules", alice.form(form), alice), http.StatusConflict, "enabled quota")
	form.Set("start", "0")
	wantStatus(t, e.post("/rules", alice.form(form), alice), http.StatusSeeOther, "save a paused channel")
	wantStatus(t, e.post("/rules", alice.form(form), alice), http.StatusConflict, "saved quota")
	if got := e.rules(e.alice); len(got) != 2 || got[0].Desired != store.DesiredPaused || e.waker.n != 1 {
		t.Fatalf("unexpected result after save and quota checks: rules=%+v, wake calls=%d", got, e.waker.n)
	}
}

func TestAdministratorPortRangeAndBandwidth(t *testing.T) {
	e := newEnv(t, envOpts{})
	admin := e.mustLogin("admin", adminPass)
	alice := e.mustLogin("alice", alicePass)
	wantStatus(t, e.createRule(alice, e.tcp, "旧通道"), http.StatusSeeOther, "create legacy rule")
	ports := url.Values{"port_min": {"34001"}, "port_max": {"34002"}}
	wantStatus(t, e.post("/admin/ports", alice.form(ports), alice), http.StatusForbidden, "friend cannot update port pool")
	wantStatus(t, e.post("/admin/ports", ports, admin), http.StatusForbidden, "port range update needs CSRF")
	wantStatus(t, e.post("/admin/ports", admin.form(ports), admin), http.StatusSeeOther, "admin updates port pool")

	limits := url.Values{
		"max_enabled": {"1"}, "max_saved": {"3"}, "bandwidth_mbps": {"12"},
	}
	path := "/admin/accounts/" + idStr(e.alice.ID) + "/quotas"
	wantStatus(t, e.post(path, alice.form(limits), alice), http.StatusForbidden, "friend cannot change limits")
	wantStatus(t, e.post(path, admin.form(limits), admin), http.StatusSeeOther, "admin sets the account rate")
	if e.waker.n != 1 || !strings.Contains(e.body("/rules", alice), "12 Mbps") {
		t.Fatal("the new bandwidth was not exposed and scheduled for application")
	}
	wantStatus(t, e.post("/rules", alice.form(url.Values{
		"destination": {"target.example:443"}, "protocol": {"tcp"}, "start": {"0"},
	}), alice), http.StatusSeeOther, "create in updated pool")
	rules := e.rules(e.alice)
	if len(rules) != 2 || rules[0].PublicPort != 34001 || rules[1].PublicPort != 30000 {
		t.Fatalf("a change in range must apply only to new channels: %+v", rules)
	}
}

func TestAdministratorManagesUserChannel(t *testing.T) {
	e := newEnv(t, envOpts{maxSaved: 1})
	ctx := context.Background()
	admin := e.mustLogin("admin", adminPass)
	alice := e.mustLogin("alice", alicePass)
	form := url.Values{
		"user_id": {idStr(e.alice.ID)}, "destination": {"target.example:25565"},
		"protocol": {"tcp"}, "start": {"0"},
	}
	const list = "/admin/rules"
	wantStatus(t, e.get(list+"/new", alice), http.StatusForbidden, "friend opens admin channel form")
	wantStatus(t, e.post(list, alice.form(form), alice), http.StatusForbidden, "friend creates as admin")
	wantStatus(t, e.post(list, form, admin), http.StatusForbidden, "admin create requires CSRF")
	created := e.post(list, admin.form(form), admin)
	wantStatus(t, created, http.StatusSeeOther, "admin creates for alice")
	rule := e.onlyRule(e.alice)
	path := list + "/" + idStr(rule.ID)
	if created.Header().Get("Location") != path || rule.Desired != store.DesiredPaused || len(e.rules(e.admin)) != 0 {
		t.Fatalf("channel was not saved for the selected owner: %+v", rule)
	}
	wantStatus(t, e.post(list, admin.form(form), admin), http.StatusConflict, "admin creation uses owner's quota")
	wantStatus(t, e.get(path, alice), http.StatusForbidden, "friend opens admin channel detail")
	for _, action := range []string{"enable", "pause", "rename", "retarget", "delete"} {
		wantStatus(t, e.post(path+"/"+action, alice.form(nil), alice), http.StatusForbidden, "friend uses admin "+action)
	}

	wantStatus(t, e.post(path+"/enable", admin.form(nil), admin), http.StatusSeeOther, "admin enables")
	for _, body := range []string{e.body(list, admin), e.body(path, admin), e.body("/rules", alice)} {
		if !strings.Contains(body, "data-rule-refresh") || !strings.Contains(body, "data-awaiting-rule>启用中") {
			t.Fatal("page does not request updates for an enabling channel")
		}
	}
	observe := func(actual store.ActualState) {
		t.Helper()
		ok, err := e.st.RecordActual(ctx, rule.ID, e.version(rule.ID), actual, "")
		if err != nil || !ok {
			t.Fatalf("record %s: %t, %v", actual, ok, err)
		}
	}
	observe(store.ActualListening)
	if body := e.body(path, admin); !strings.Contains(body, "已监听") || strings.Contains(body, "data-awaiting-rule") {
		t.Fatal("confirmed channel still requests updates")
	}
	wantStatus(t, e.post(path+"/pause", admin.form(nil), admin), http.StatusSeeOther, "admin pauses")
	observe(store.ActualStopped)
	form.Set("destination", "target.example:19132")
	form.Set("protocol", "udp")
	wantStatus(t, e.get(path+"/target", admin), http.StatusOK, "admin opens target form")
	wantStatus(t, e.post(path+"/retarget", admin.form(form), admin), http.StatusSeeOther, "admin changes target")
	wantStatus(t, e.post(path+"/rename", admin.form(url.Values{"name": {"新通道"}}), admin), http.StatusSeeOther, "admin renames")
	if got := e.onlyRule(e.alice); got.Protocol != "udp" || got.Destination != "target.example:19132" || got.Name != "新通道" || got.PublicPort != rule.PublicPort {
		t.Fatalf("admin edits were not applied to the owner's existing entry: %+v", got)
	}
	wantStatus(t, e.post(path+"/delete", admin.form(nil), admin), http.StatusSeeOther, "admin deletes")
	if got := e.onlyRule(e.alice); got.Desired != store.DesiredDeleting || e.waker.n != 4 {
		t.Fatalf("admin deletion was not scheduled: %+v, wake calls=%d", got, e.waker.n)
	}
}

func TestAdminCascadeWakesReconciler(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.mustLogin("alice", alicePass)
	admin := e.mustLogin("admin", adminPass)

	wantStatus(t, e.createRule(alice, e.tcp, "生存服"), http.StatusSeeOther, "create")
	id := idStr(e.onlyRule(e.alice).ID)
	wantStatus(t, e.post("/rules/"+id+"/enable", alice.form(nil), alice), http.StatusSeeOther, "enable")

	before := e.waker.n
	wantStatus(t, e.post("/admin/rules/"+id+"/pause", admin.form(nil), admin),
		http.StatusSeeOther, "admin pause")
	if e.waker.n != before+1 {
		t.Errorf("admin pause: waker called %d times, want %d", e.waker.n, before+1)
	}
	if got := e.onlyRule(e.alice).Desired; got != store.DesiredPaused {
		t.Errorf("desired = %q after an admin pause, want paused", got)
	}

	wantStatus(t, e.post("/rules/"+id+"/enable", alice.form(nil), alice), http.StatusSeeOther, "re-enable")

	before = e.waker.n
	wantStatus(t, e.post("/admin/accounts/"+idStr(e.alice.ID)+"/disable", admin.form(nil), admin),
		http.StatusSeeOther, "disable account")
	if e.waker.n != before+1 {
		t.Errorf("disable account: waker called %d times, want %d", e.waker.n, before+1)
	}
	// The account's sessions are revoked with it.
	rec := e.get("/rules", alice)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Errorf("a disabled account kept its session: got %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestAdminQuotasAndAccountCreation(t *testing.T) {
	e := newEnv(t, envOpts{})
	admin := e.mustLogin("admin", adminPass)

	wantStatus(t, e.post("/admin/accounts", admin.form(url.Values{
		"username":    {"carol"},
		"password":    {"carol-password"},
		"role":        {"friend"},
		"max_enabled": {"2"},
		"max_saved":   {"4"},
	}), admin), http.StatusSeeOther, "create account")

	if body := e.body("/admin/accounts", admin); !strings.Contains(body, "carol") {
		t.Error("the new account is not listed")
	}

	wantStatus(t, e.post("/admin/accounts/"+idStr(e.alice.ID)+"/quotas",
		admin.form(url.Values{"max_enabled": {"1"}, "max_saved": {"1"}}), admin),
		http.StatusSeeOther, "quota with no usage")

	// A quota change records nothing that should be listening, so no wake.
	if e.waker.n != 0 {
		t.Errorf("a quota change woke the reconciler %d times", e.waker.n)
	}
}

func TestAdminAuditPage(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.mustLogin("alice", alicePass)
	admin := e.mustLogin("admin", adminPass)
	wantStatus(t, e.createRule(alice, e.tcp, "生存服"), http.StatusSeeOther, "create")

	body := e.body("/admin/audit", admin)
	if !strings.Contains(body, "rule.create") || !strings.Contains(body, "alice") {
		t.Errorf("the audit page lacks the creation event: %s", body)
	}
	if strings.Contains(body, alicePass) || strings.Contains(body, alice.cookie.Value) {
		t.Error("the audit page leaks a secret")
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	e := newEnv(t, envOpts{})
	if _, err := New(e.st, Config{}); err == nil {
		t.Error("an empty PublicHost must be refused")
	}
	if _, err := New(e.st, Config{PublicHost: "relay.example", TrustedProxies: []string{"nonsense"}}); err == nil {
		t.Error("an unparseable TrustedProxies entry must be refused")
	}
	if _, err := New(nil, Config{PublicHost: "relay.example"}); err == nil {
		t.Error("a nil store must be refused")
	}
	if _, err := New(e.st, Config{PublicHost: "relay.example", TrustedProxies: []string{"10.0.0.0/8", "::1"}}); err != nil {
		t.Errorf("a valid configuration was refused: %v", err)
	}
}

func TestSingleRulePage(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.mustLogin("alice", alicePass)
	wantStatus(t, e.createRule(alice, e.tcp, "生存服"), http.StatusSeeOther, "create")
	rule := e.onlyRule(e.alice)

	body := e.body("/rules/"+idStr(rule.ID), alice)
	for _, want := range []string{
		"生存服",
		"relay.example:" + strconv.Itoa(rule.PublicPort),
		"未验证",
		"已暂停",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the rule page lacks %q: %s", want, body)
		}
	}

	// An id that does not exist is a plain 404.
	wantStatus(t, e.get("/rules/9999", alice), http.StatusNotFound, "unknown rule")
}

func TestAdminPagesRender(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.mustLogin("alice", alicePass)
	admin := e.mustLogin("admin", adminPass)

	wantStatus(t, e.createRule(alice, e.tcp, "生存服"), http.StatusSeeOther, "create")
	rule := e.onlyRule(e.alice)
	wantStatus(t, e.post("/rules/"+idStr(rule.ID)+"/enable", alice.form(nil), alice),
		http.StatusSeeOther, "enable")
	for _, path := range []string{
		"/admin/accounts", "/admin/rules", "/admin/audit",
	} {
		wantStatus(t, e.get(path, admin), http.StatusOK, "admin GET "+path)
	}

	rules := e.body("/admin/rules", admin)
	for _, want := range []string{
		"alice", "生存服", "relay.example:" + strconv.Itoa(rule.PublicPort),
		"未验证", "/admin/rules/" + idStr(rule.ID) + "/pause",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("the all-rules page lacks %q: %s", want, rules)
		}
	}

}

func TestStaticAssets(t *testing.T) {
	e := newEnv(t, envOpts{})
	for _, tc := range []struct{ path, contentType, want string }{
		{"/static/app.css", "text/css", "body"},
		{"/static/app.js", "text/javascript", "data-copy"},
		{"/static/plane.svg", "image/svg+xml", "<svg"},
		{"/static/icons.svg", "image/svg+xml", "<symbol"},
		{"/static/relay-day.webp", "image/webp", "WEBP"},
		{"/static/relay-night.webp", "image/webp", "WEBP"},
	} {
		rec := e.get(tc.path, nil)
		wantStatus(t, rec, http.StatusOK, "GET "+tc.path)
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, tc.contentType) {
			t.Errorf("%s: Content-Type = %q, want a %s type", tc.path, ct, tc.contentType)
		}
		if !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("%s does not look like the asset", tc.path)
		}
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Header.Set("If-None-Match", rec.Header().Get("ETag"))
		wantStatus(t, e.do(req), http.StatusNotModified, "revalidate "+tc.path)
	}
	s := e.mustLogin("alice", alicePass)
	if got := e.get("/rules", s).Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("session page cache policy = %q, want no-store", got)
	}
}
