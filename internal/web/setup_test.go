package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"goward/internal/store"
)

func TestInitialAdministratorMustReplaceCredentials(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "relay.db"), store.Config{
		PortMin: 30000, PortMax: 30019, BcryptCost: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const initialPassword = "test-installation-password"
	issued := 0
	password := func() (string, error) {
		issued++
		return initialPassword, nil
	}
	for range 2 {
		if pending, err := st.EnsureInitialAdmin(ctx, password); err != nil || !pending || issued != 1 {
			t.Fatalf("initial setup should persist across starts: pending=%t, issued=%d, err=%v", pending, issued, err)
		}
	}
	completed := 0
	site, err := New(st, Config{
		PublicHost: "relay.example", InitialAdminFinished: func() { completed++ },
	})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, st: st, h: site.Handler()}
	user, err := st.Authenticate(ctx, store.InitialAdminUsername, initialPassword)
	if err != nil {
		t.Fatal(err)
	}
	first, login := e.login(store.InitialAdminUsername, initialPassword)
	if first == nil || login.Header().Get("Location") != initialSetupPath {
		t.Fatal("initial login must redirect to setup")
	}
	second := e.mustLogin(store.InitialAdminUsername, initialPassword)
	for _, path := range []string{"/rules", "/rules/new", "/admin/accounts", "/admin/rules/new", "/admin/audit"} {
		response := e.get(path, first)
		wantStatus(t, response, http.StatusSeeOther, "setup blocks GET "+path)
		if response.Header().Get("Location") != initialSetupPath {
			t.Fatalf("GET %s was not redirected to setup", path)
		}
	}
	response := e.post("/admin/ports", first.form(url.Values{"port_min": {"31000"}, "port_max": {"31005"}}), first)
	if response.Header().Get("Location") != initialSetupPath {
		t.Fatal("setup must block administrator mutations even with a valid CSRF token")
	}
	if page := e.body(initialSetupPath, first); strings.Contains(page, "主导航") || !strings.Contains(page, "设置管理员账号") {
		t.Fatal("setup page should only present the account setup form")
	}

	form := url.Values{"username": {"owner"}, "password": {"replacement-password"}, "confirm_password": {"replacement-password"}}
	wantStatus(t, e.post(initialSetupPath, form, first), http.StatusForbidden, "setup requires CSRF")
	form.Set("confirm_password", "mistyped-password")
	wantStatus(t, e.post(initialSetupPath, first.form(form), first), http.StatusBadRequest, "password confirmation must match")
	form.Set("confirm_password", form.Get("password"))
	form.Set("username", store.InitialAdminUsername)
	wantStatus(t, e.post(initialSetupPath, first.form(form), first), http.StatusBadRequest, "initial username must change")
	form.Set("username", "owner")
	form.Set("password", initialPassword)
	form.Set("confirm_password", initialPassword)
	wantStatus(t, e.post(initialSetupPath, first.form(form), first), http.StatusBadRequest, "initial password must change")
	form.Set("password", "replacement-password")
	form.Set("confirm_password", form.Get("password"))
	response = e.post(initialSetupPath, first.form(form), first)
	wantStatus(t, response, http.StatusSeeOther, "finish setup")
	if response.Header().Get("Location") != "/login" || completed != 1 {
		t.Fatal("setup must clean up the initial password and ask for a fresh login")
	}
	for _, s := range []*session{first, second} {
		if got := e.get("/admin/accounts", s).Header().Get("Location"); got != "/login" {
			t.Fatalf("an initial session survived rotation: redirect %q", got)
		}
	}
	if _, err := st.CreateSession(ctx, *user, 0); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("a stale authentication can issue a new session: %v", err)
	}
	_, oldLogin := e.login(store.InitialAdminUsername, initialPassword)
	wantStatus(t, oldLogin, http.StatusUnauthorized, "old credentials are invalid")
	owner := e.mustLogin("owner", form.Get("password"))
	wantStatus(t, e.get("/admin/accounts", owner), http.StatusOK, "new credentials get administrator access")
	if pending, err := st.EnsureInitialAdmin(ctx, password); err != nil || pending || issued != 1 {
		t.Fatalf("startup should preserve the updated account: pending=%t, issued=%d, err=%v", pending, issued, err)
	}
}
