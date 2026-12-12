package store

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func newStore(t *testing.T, cfg Config) *Store {
	t.Helper()
	if cfg.PortMin == 0 {
		cfg.PortMin = 40000
		cfg.PortMax = 40009
	}
	if cfg.BcryptCost == 0 {
		cfg.BcryptCost = bcrypt.MinCost
	}
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "relay.db"), cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// world is a small fixture: one admin, two friends, one approved target
// granted to the first friend only.
type world struct {
	t        *testing.T
	s        *Store
	admin    Actor
	friend   Actor
	other    Actor
	targetID int64
}

func newWorld(t *testing.T) *world {
	t.Helper()
	ctx := context.Background()
	s := newStore(t, Config{AllowPrivateTargets: true})

	adminUser, err := s.BootstrapAdmin(ctx, "admin", "admin-password")
	if err != nil {
		t.Fatalf("bootstrap admin: %v", err)
	}
	w := &world{t: t, s: s, admin: Actor{UserID: adminUser.ID, Name: adminUser.Username}}

	friend, err := s.CreateUser(ctx, w.admin, NewUser{
		Username: "friend", Password: "friend-password", Role: RoleFriend,
		MaxEnabled: 2, MaxSaved: 3,
	})
	if err != nil {
		t.Fatalf("create friend: %v", err)
	}
	w.friend = Actor{UserID: friend.ID, Name: friend.Username}

	other, err := s.CreateUser(ctx, w.admin, NewUser{
		Username: "other", Password: "other-password", Role: RoleFriend,
		MaxEnabled: 2, MaxSaved: 3,
	})
	if err != nil {
		t.Fatalf("create other: %v", err)
	}
	w.other = Actor{UserID: other.ID, Name: other.Username}

	target, err := s.CreateTarget(ctx, w.admin, NewTarget{
		Name: "survival", Protocol: "tcp", IP: "127.0.0.1", Port: 9000,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	w.targetID = target.ID
	if err := s.GrantTarget(ctx, w.admin, friend.ID, target.ID); err != nil {
		t.Fatalf("grant target: %v", err)
	}
	return w
}

func (w *world) rule(actor Actor, name string) Rule {
	w.t.Helper()
	r, err := w.s.CreateRule(context.Background(), actor, actor.UserID, w.targetID, name)
	if err != nil {
		w.t.Fatalf("create rule %q: %v", name, err)
	}
	return r
}

func (w *world) view(actor Actor, id int64) RuleView {
	w.t.Helper()
	v, err := w.s.GetRuleView(context.Background(), actor, id)
	if err != nil {
		w.t.Fatalf("get rule %d: %v", id, err)
	}
	return v
}

func TestCrossAccountIsolation(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	r := w.rule(w.friend, "mine")

	if _, err := w.s.GetRuleView(ctx, w.other, r.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("other reading my rule: want ErrForbidden, got %v", err)
	}
	if err := w.s.EnableRule(ctx, w.other, r.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("other enabling my rule: want ErrForbidden, got %v", err)
	}
	if err := w.s.DeleteRule(ctx, w.other, r.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("other deleting my rule: want ErrForbidden, got %v", err)
	}
	if _, err := w.s.ListRulesForUser(ctx, w.other, w.friend.UserID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("other listing my rules: want ErrForbidden, got %v", err)
	}
	if err := w.s.EnableRule(ctx, w.admin, r.ID); err != nil {
		t.Fatalf("admin enabling my rule: %v", err)
	}
}

func TestUnapprovedTargetRejected(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)

	// The target is granted to friend, not to other.
	if _, err := w.s.CreateRule(ctx, w.other, w.other.UserID, w.targetID, "nope"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("create with ungranted target: want ErrForbidden, got %v", err)
	}
	// A target that does not exist at all.
	if _, err := w.s.CreateRule(ctx, w.friend, w.friend.UserID, w.targetID+999, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("create with unknown target: want ErrNotFound, got %v", err)
	}
}

func TestConcurrentEnableDoesNotExceedQuota(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t) // friend: MaxEnabled 2, MaxSaved 3

	ids := make([]int64, 0, 3)
	for _, name := range []string{"a", "b", "c"} {
		ids = append(ids, w.rule(w.friend, name).ID)
	}

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		ok      int
		quotaEr int
	)
	for _, id := range ids {
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			err := w.s.EnableRule(ctx, w.friend, id)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrQuota):
				quotaEr++
			default:
				t.Errorf("enable %d: unexpected error %v", id, err)
			}
		}(id)
	}
	wg.Wait()

	if ok != 2 || quotaEr != 1 {
		t.Fatalf("want 2 enabled and 1 quota error, got ok=%d quota=%d", ok, quotaEr)
	}
	usage, err := w.s.UsageFor(ctx, w.friend, w.friend.UserID)
	if err != nil {
		t.Fatalf("usage: %v", err)
	}
	if usage.Enabled != 2 {
		t.Fatalf("want 2 enabled slots in use, got %d", usage.Enabled)
	}
}

func TestPortPoolExhausted(t *testing.T) {
	ctx := context.Background()
	w := &world{}
	s := newStore(t, Config{PortMin: 41000, PortMax: 41001, AllowPrivateTargets: true})

	adminUser, err := s.BootstrapAdmin(ctx, "admin", "admin-password")
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	w.t, w.s, w.admin = t, s, Actor{UserID: adminUser.ID, Name: adminUser.Username}
	friend, err := s.CreateUser(ctx, w.admin, NewUser{
		Username: "friend", Password: "friend-password", Role: RoleFriend,
		MaxEnabled: 5, MaxSaved: 5,
	})
	if err != nil {
		t.Fatalf("create friend: %v", err)
	}
	w.friend = Actor{UserID: friend.ID, Name: friend.Username}
	target, err := s.CreateTarget(ctx, w.admin, NewTarget{Name: "t", Protocol: "tcp", IP: "127.0.0.1", Port: 9000})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	w.targetID = target.ID
	if err := s.GrantTarget(ctx, w.admin, friend.ID, target.ID); err != nil {
		t.Fatalf("grant: %v", err)
	}

	w.rule(w.friend, "one")
	w.rule(w.friend, "two")
	_, err = s.CreateRule(ctx, w.friend, w.friend.UserID, w.targetID, "three")
	if !errors.Is(err, ErrPortPoolExhausted) {
		t.Fatalf("want ErrPortPoolExhausted, got %v", err)
	}
}

func TestPortHeldUntilRemovalConfirmed(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)

	first := w.rule(w.friend, "first")
	port := first.PublicPort

	if err := w.s.DeleteRule(ctx, w.friend, first.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	deleting := w.view(w.friend, first.ID)
	if deleting.Desired != DesiredDeleting {
		t.Fatalf("want desired=deleting, got %s", deleting.Desired)
	}
	// A deleting rule cannot be enabled again.
	if err := w.s.EnableRule(ctx, w.friend, first.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("enable deleting rule: want ErrConflict, got %v", err)
	}
	// The port is still held, so the next rule must take another one.
	second := w.rule(w.friend, "second")
	if second.PublicPort == port {
		t.Fatalf("port %d was reused while the rule was still deleting", port)
	}

	// Only a confirmed removal hard-deletes the row.
	deleted, err := w.s.HardDeleteRule(ctx, first.ID, deleting.Version)
	if err != nil {
		t.Fatalf("hard delete: %v", err)
	}
	if !deleted {
		t.Fatal("hard delete reported no row removed")
	}
	if _, err := w.s.GetRuleView(ctx, w.friend, first.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rule should be gone, got %v", err)
	}

	third := w.rule(w.friend, "third")
	if third.PublicPort != port {
		t.Fatalf("want freed port %d to be reused, got %d", port, third.PublicPort)
	}

	// The audit trail survives the deleted row.
	events, err := w.s.ListAudit(ctx, w.admin, 200)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	found := false
	for _, ev := range events {
		if ev.Action == "rule.deleted" && ev.RuleID == first.ID {
			found = true
			if ev.SnapshotPort != port {
				t.Fatalf("audit snapshot port = %d, want %d", ev.SnapshotPort, port)
			}
		}
	}
	if !found {
		t.Fatal("no rule.deleted audit row for the hard-deleted rule")
	}
}

func TestStaleWritebackIsRejected(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	created := w.rule(w.friend, "r")
	if err := w.s.EnableRule(ctx, w.friend, created.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	r := w.view(w.friend, created.ID).Rule

	stale, err := w.s.RecordActual(ctx, r.ID, r.Version-1, ActualListening, "")
	if err != nil {
		t.Fatalf("stale writeback: %v", err)
	}
	if stale {
		t.Fatal("stale writeback was accepted")
	}
	if v := w.view(w.friend, r.ID); v.Actual != ActualStopped {
		t.Fatalf("stale writeback changed state to %s", v.Actual)
	}

	fresh, err := w.s.RecordActual(ctx, r.ID, r.Version, ActualListening, "")
	if err != nil {
		t.Fatalf("fresh writeback: %v", err)
	}
	if !fresh {
		t.Fatal("fresh writeback was rejected")
	}
	if v := w.view(w.friend, r.ID); v.Actual != ActualListening {
		t.Fatalf("fresh writeback did not apply, state is %s", v.Actual)
	}

	// A version bump invalidates an in-flight observation.
	if err := w.s.PauseRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("pause: %v", err)
	}
	again, err := w.s.RecordActual(ctx, r.ID, r.Version, ActualListening, "")
	if err != nil {
		t.Fatalf("writeback after bump: %v", err)
	}
	if again {
		t.Fatal("writeback with the pre-pause version was accepted")
	}
}

func TestRevokeGrantCascades(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	r := w.rule(w.friend, "r")
	if err := w.s.EnableRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	before := w.view(w.friend, r.ID)

	if err := w.s.RevokeTarget(ctx, w.admin, w.friend.UserID, w.targetID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	after := w.view(w.friend, r.ID)
	if after.Desired != DesiredPaused {
		t.Fatalf("want desired=paused after revoke, got %s", after.Desired)
	}
	if after.Version <= before.Version {
		t.Fatalf("version did not advance: %d -> %d", before.Version, after.Version)
	}
	if err := w.s.EnableRule(ctx, w.friend, r.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("re-enable after revoke: want ErrForbidden, got %v", err)
	}
	if !hasAudit(ctx, t, w, "grant.revoke.pause", r.ID) {
		t.Fatal("no cascade audit row")
	}
}

func TestDisableTargetCascades(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	r := w.rule(w.friend, "r")
	if err := w.s.EnableRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if err := w.s.SetTargetEnabled(ctx, w.admin, w.targetID, false); err != nil {
		t.Fatalf("disable target: %v", err)
	}
	if v := w.view(w.friend, r.ID); v.Desired != DesiredPaused {
		t.Fatalf("want paused, got %s", v.Desired)
	}
	if err := w.s.EnableRule(ctx, w.friend, r.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("re-enable on disabled target: want ErrForbidden, got %v", err)
	}
}

func TestDisableUserCascadesAndRevokesSessions(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	r := w.rule(w.friend, "r")
	if err := w.s.EnableRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	friend, err := w.s.Authenticate(ctx, "friend", "friend-password")
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	token, err := w.s.CreateSession(ctx, *friend, 0)
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	if _, err := w.s.Session(ctx, token); err != nil {
		t.Fatalf("resolve session: %v", err)
	}

	if err := w.s.SetUserEnabled(ctx, w.admin, w.friend.UserID, false); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	if _, err := w.s.Session(ctx, token); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session after disable: want ErrNotFound, got %v", err)
	}
	if v := w.view(w.admin, r.ID); v.Desired != DesiredPaused {
		t.Fatalf("want paused, got %s", v.Desired)
	}
	if _, err := w.s.Authenticate(ctx, "friend", "friend-password"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("disabled login: want ErrForbidden, got %v", err)
	}
}

func TestDeletingRuleStillCountsTowardsSaved(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t) // MaxSaved 3

	ids := make([]int64, 0, 3)
	for _, name := range []string{"a", "b", "c"} {
		ids = append(ids, w.rule(w.friend, name).ID)
	}
	if err := w.s.DeleteRule(ctx, w.friend, ids[0]); err != nil {
		t.Fatalf("delete: %v", err)
	}
	usage, err := w.s.UsageFor(ctx, w.friend, w.friend.UserID)
	if err != nil {
		t.Fatalf("usage: %v", err)
	}
	if usage.Saved != 3 {
		t.Fatalf("deleting rule should still hold a saved slot, got %d", usage.Saved)
	}
	_, err = w.s.CreateRule(ctx, w.friend, w.friend.UserID, w.targetID, "d")
	if !errors.Is(err, ErrQuota) {
		t.Fatalf("want ErrQuota, got %v", err)
	}
}

func TestLoweringQuotaBelowUsageIsRefused(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	r := w.rule(w.friend, "r")
	if err := w.s.EnableRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if err := w.s.SetUserQuotas(ctx, w.admin, w.friend.UserID, 0, 3); !errors.Is(err, ErrQuota) {
		t.Fatalf("lowering enabled quota: want ErrQuota, got %v", err)
	}
	if err := w.s.SetUserQuotas(ctx, w.admin, w.friend.UserID, 2, 0); !errors.Is(err, ErrQuota) {
		t.Fatalf("lowering saved quota: want ErrQuota, got %v", err)
	}
	if err := w.s.SetUserQuotas(ctx, w.admin, w.friend.UserID, 2, 3); err != nil {
		t.Fatalf("raising quota: %v", err)
	}
}

func TestRetargetRequiresPausedAndStopped(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	second, err := w.s.CreateTarget(ctx, w.admin, NewTarget{
		Name: "bedrock", Protocol: "udp", IP: "127.0.0.1", Port: 19132,
	})
	if err != nil {
		t.Fatalf("second target: %v", err)
	}
	if err := w.s.GrantTarget(ctx, w.admin, w.friend.UserID, second.ID); err != nil {
		t.Fatalf("grant second: %v", err)
	}

	r := w.rule(w.friend, "r")
	if err := w.s.EnableRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	// The reconciler has confirmed the listener is up.
	enabled := w.view(w.friend, r.ID)
	if _, err := w.s.RecordActual(ctx, r.ID, enabled.Version, ActualListening, ""); err != nil {
		t.Fatalf("record listening: %v", err)
	}
	if err := w.s.ChangeRuleTarget(ctx, w.friend, r.ID, second.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("retarget while enabled: want ErrConflict, got %v", err)
	}

	if err := w.s.PauseRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("pause: %v", err)
	}
	// Still listening: the reconciler has not confirmed the stop yet.
	if err := w.s.ChangeRuleTarget(ctx, w.friend, r.ID, second.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("retarget while still listening: want ErrConflict, got %v", err)
	}

	v := w.view(w.friend, r.ID)
	if _, err := w.s.RecordActual(ctx, r.ID, v.Version, ActualStopped, ""); err != nil {
		t.Fatalf("record stopped: %v", err)
	}
	if err := w.s.ChangeRuleTarget(ctx, w.friend, r.ID, second.ID); err != nil {
		t.Fatalf("retarget after stop: %v", err)
	}
	if got := w.view(w.friend, r.ID); got.Protocol != "udp" {
		t.Fatalf("want protocol udp after retarget, got %s", got.Protocol)
	}
}

func TestTargetAddressPolicy(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, Config{AllowPrivateTargets: false, SelfIPs: []string{"203.0.113.10"}})
	adminUser, err := s.BootstrapAdmin(ctx, "admin", "admin-password")
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	admin := Actor{UserID: adminUser.ID, Name: adminUser.Username}

	cases := []struct {
		name string
		ip   string
	}{
		{"hostname", "example.com"},
		{"loopback", "127.0.0.1"},
		{"private", "10.0.0.5"},
		{"link local metadata", "169.254.169.254"},
		{"unspecified", "0.0.0.0"},
		{"self", "203.0.113.10"},
	}
	for _, tc := range cases {
		_, err := s.CreateTarget(ctx, admin, NewTarget{Name: tc.name, Protocol: "tcp", IP: tc.ip, Port: 25565})
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("%s: want ErrValidation, got %v", tc.name, err)
		}
	}
	if _, err := s.CreateTarget(ctx, admin, NewTarget{
		Name: "public", Protocol: "tcp", IP: "198.51.100.7", Port: 25565,
	}); err != nil {
		t.Fatalf("public target rejected: %v", err)
	}
}

func TestSessionsAndAuthentication(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)

	if _, err := w.s.Authenticate(ctx, "friend", "wrong-password"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("bad password: want ErrForbidden, got %v", err)
	}
	if _, err := w.s.Authenticate(ctx, "nobody", "whatever"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unknown user: want ErrForbidden, got %v", err)
	}
	u, err := w.s.Authenticate(ctx, "friend", "friend-password")
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	token, err := w.s.CreateSession(ctx, *u, 0)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	sess, err := w.s.Session(ctx, token)
	if err != nil {
		t.Fatalf("resolve session: %v", err)
	}
	if sess.User.ID != u.ID || sess.CSRFToken == "" {
		t.Fatalf("session resolved to %+v", sess)
	}
	if err := w.s.DeleteSession(ctx, token); err != nil {
		t.Fatalf("delete session: %v", err)
	}
	if _, err := w.s.Session(ctx, token); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session after delete: want ErrNotFound, got %v", err)
	}
}

func TestBootstrapOnlyOnce(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	if _, err := w.s.BootstrapAdmin(ctx, "second", "second-password"); !errors.Is(err, ErrConflict) {
		t.Fatalf("second bootstrap: want ErrConflict, got %v", err)
	}
}

func hasAudit(ctx context.Context, t *testing.T, w *world, action string, ruleID int64) bool {
	t.Helper()
	events, err := w.s.ListAudit(ctx, w.admin, 200)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	for _, ev := range events {
		if ev.Action == action && ev.RuleID == ruleID {
			return true
		}
	}
	return false
}
