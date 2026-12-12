// Package integration holds the acceptance tests that run against a real GOST
// process on loopback. They prove what the unit tests can only simulate: that
// traffic really flows, that a revoked rule really stops listening, and that a
// restarted GOST is really rebuilt from SQLite.
package integration

import (
	"context"
	"errors"
	"io"
	"math/rand"
	"net"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"goward/internal/gost"
	"goward/internal/reconciler"
	"goward/internal/store"
	"goward/internal/testfixture"
)

type env struct {
	t   *testing.T
	ctx context.Context

	st     *store.Store
	g      *testfixture.Gost
	client gost.Client
	rec    *reconciler.Reconciler

	admin  store.Actor
	friend store.Actor

	tcpTarget store.Target
	udpTarget store.Target
}

func newEnv(t *testing.T) *env {
	t.Helper()

	bin := testfixture.RequireGost(t)

	ctx := context.Background()
	g := testfixture.StartGost(t, testfixture.GostOptions{BinPath: bin})

	minPort, maxPort := freeBlock(t, 6)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "relay.db"), store.Config{
		PortMin:             minPort,
		PortMax:             maxPort,
		AllowPrivateTargets: true,
		BcryptCost:          bcrypt.MinCost,
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	client, err := gost.NewHTTPClient(gost.HTTPConfig{
		BaseURL:  g.BaseURL(),
		Username: g.Username(),
		Password: g.Password(),
		Timeout:  5 * time.Second,
	})
	if err != nil {
		t.Fatalf("gost client: %v", err)
	}

	e := &env{t: t, ctx: ctx, st: st, g: g, client: client}
	e.rec = e.newReconciler(client)

	adminUser, err := st.BootstrapAdmin(ctx, "admin", "admin-password")
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	e.admin = store.Actor{UserID: adminUser.ID, Name: adminUser.Username}

	friend, err := st.CreateUser(ctx, e.admin, store.NewUser{
		Username: "friend", Password: "friend-password", Role: store.RoleFriend,
		MaxEnabled: 5, MaxSaved: 10,
	})
	if err != nil {
		t.Fatalf("create friend: %v", err)
	}
	e.friend = store.Actor{UserID: friend.ID, Name: friend.Username}

	tcpEcho := testfixture.StartTCPEcho(t)
	udpEcho := testfixture.StartUDPEcho(t)

	tcpHost, tcpPort := splitAddr(t, tcpEcho.Addr())
	udpHost, udpPort := splitAddr(t, udpEcho.Addr())

	if e.tcpTarget, err = st.CreateTarget(ctx, e.admin, store.NewTarget{
		Name: "survival", Protocol: "tcp", IP: tcpHost, Port: tcpPort,
	}); err != nil {
		t.Fatalf("create tcp target: %v", err)
	}
	if e.udpTarget, err = st.CreateTarget(ctx, e.admin, store.NewTarget{
		Name: "bedrock", Protocol: "udp", IP: udpHost, Port: udpPort,
	}); err != nil {
		t.Fatalf("create udp target: %v", err)
	}
	for _, id := range []int64{e.tcpTarget.ID, e.udpTarget.ID} {
		if err := st.GrantTarget(ctx, e.admin, friend.ID, id); err != nil {
			t.Fatalf("grant: %v", err)
		}
	}
	return e
}

func (e *env) newReconciler(c gost.Client) *reconciler.Reconciler {
	return reconciler.New(e.st, c, reconciler.Config{
		Interval:     time.Second,
		ListenHost:   "127.0.0.1",
		UDPKeepalive: true,
		UDPIdleTTL:   time.Second,
	})
}

func (e *env) rule(target store.Target, name string) store.Rule {
	e.t.Helper()
	r, err := e.st.CreateRule(e.ctx, e.friend, e.friend.UserID, target.ID, name)
	if err != nil {
		e.t.Fatalf("create rule: %v", err)
	}
	return r
}

func (e *env) view(id int64) store.RuleView {
	e.t.Helper()
	v, err := e.st.GetRuleView(e.ctx, e.friend, id)
	if err != nil {
		e.t.Fatalf("get rule: %v", err)
	}
	return v
}

func (e *env) reconcile() {
	e.t.Helper()
	if err := e.rec.ReconcileOnce(e.ctx); err != nil {
		e.t.Fatalf("reconcile: %v", err)
	}
}

func entry(r store.Rule) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(r.PublicPort))
}

func splitAddr(t *testing.T, addr string) (string, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split %q: %v", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port %q: %v", portStr, err)
	}
	return host, port
}

// freeBlock returns a contiguous range of loopback ports that were free for
// both TCP and UDP, outside the production pool.
func freeBlock(t *testing.T, n int) (int, int) {
	t.Helper()
	for attempt := 0; attempt < 400; attempt++ {
		start := 20000 + rand.Intn(20000)
		end := start + n - 1
		if start <= 30019 && end >= 30000 {
			continue
		}
		if blockFree(start, n) {
			return start, end
		}
	}
	t.Fatal("no free contiguous port block outside the production pool")
	return 0, 0
}

func blockFree(start, n int) bool {
	var closers []io.Closer
	defer func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}()
	for i := 0; i < n; i++ {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(start+i))
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return false
		}
		closers = append(closers, l)
		u, err := net.ListenPacket("udp", addr)
		if err != nil {
			return false
		}
		closers = append(closers, u)
	}
	return true
}

func roundTripTCP(t *testing.T, addr, payload string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != payload {
		t.Fatalf("echo = %q, want %q", buf, payload)
	}
}

func tcpRefused(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		return true
	}
	_ = conn.Close()
	return false
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestTCPForwarding(t *testing.T) {
	e := newEnv(t)
	r := e.rule(e.tcpTarget, "tcp rule")
	if err := e.st.EnableRule(e.ctx, e.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	e.reconcile()

	if v := e.view(r.ID); v.Actual != store.ActualListening {
		t.Fatalf("actual = %s, want listening", v.Actual)
	}
	roundTripTCP(t, entry(r), "hello relay")
	roundTripTCP(t, entry(r), "second connection")
}

func TestUDPForwardingMultiplePacketsAndIdleReconnect(t *testing.T) {
	e := newEnv(t)
	r := e.rule(e.udpTarget, "udp rule")
	if err := e.st.EnableRule(e.ctx, e.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	e.reconcile()

	conn, err := net.Dial("udp", entry(r))
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer conn.Close()

	for i, payload := range []string{"one", "two", "three"} {
		if _, err := conn.Write([]byte(payload)); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		buf := make([]byte, 1024)
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if string(buf[:n]) != payload {
			t.Fatalf("datagram %d = %q, want %q", i, buf[:n], payload)
		}
	}

	// The idle TTL is one second: after a pause the next datagram must still
	// get through, from the same socket and from a fresh one.
	time.Sleep(2 * time.Second)

	if _, err := conn.Write([]byte("after idle")); err != nil {
		t.Fatalf("write after idle: %v", err)
	}
	buf := make([]byte, 1024)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read after idle: %v", err)
	}
	if string(buf[:n]) != "after idle" {
		t.Fatalf("after idle = %q", buf[:n])
	}

	fresh, err := net.Dial("udp", entry(r))
	if err != nil {
		t.Fatalf("dial fresh udp: %v", err)
	}
	defer fresh.Close()
	if _, err := fresh.Write([]byte("new client")); err != nil {
		t.Fatalf("write fresh: %v", err)
	}
	_ = fresh.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err = fresh.Read(buf)
	if err != nil {
		t.Fatalf("read fresh: %v", err)
	}
	if string(buf[:n]) != "new client" {
		t.Fatalf("fresh = %q", buf[:n])
	}
}

func TestSamePortStopsAndStarts(t *testing.T) {
	e := newEnv(t)
	r := e.rule(e.tcpTarget, "tcp rule")
	port := r.PublicPort

	if err := e.st.EnableRule(e.ctx, e.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	e.reconcile()
	roundTripTCP(t, entry(r), "up")

	if err := e.st.PauseRule(e.ctx, e.friend, r.ID); err != nil {
		t.Fatalf("pause: %v", err)
	}
	e.reconcile()
	waitFor(t, "the listener to close", func() bool { return tcpRefused(entry(r)) })

	// The port stays reserved while paused, so the same rule comes back on it.
	if err := e.st.EnableRule(e.ctx, e.friend, r.ID); err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	e.reconcile()
	if got := e.view(r.ID); got.PublicPort != port {
		t.Fatalf("port changed to %d, want %d", got.PublicPort, port)
	}
	waitFor(t, "the listener to come back", func() bool { return !tcpRefused(entry(r)) })
	roundTripTCP(t, entry(r), "back up")
}

func TestOccupiedPortIsReportedAsFailure(t *testing.T) {
	e := newEnv(t)
	r := e.rule(e.tcpTarget, "tcp rule")

	squatter, err := net.Listen("tcp", entry(r))
	if err != nil {
		t.Fatalf("occupy port: %v", err)
	}
	defer squatter.Close()

	if err := e.st.EnableRule(e.ctx, e.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	e.reconcile()

	v := e.view(r.ID)
	if v.Actual != store.ActualFailed {
		t.Fatalf("actual = %s, want failed", v.Actual)
	}
	if v.LastError == "" {
		t.Fatal("the bind conflict was not reported")
	}
}

func TestGostRestartRebuildsListeners(t *testing.T) {
	e := newEnv(t)
	r := e.rule(e.tcpTarget, "tcp rule")
	if err := e.st.EnableRule(e.ctx, e.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	e.reconcile()
	roundTripTCP(t, entry(r), "before restart")

	// Services created through the API do not survive a GOST restart.
	e.g.Restart()
	if !tcpRefused(entry(r)) {
		t.Fatal("test setup: the listener should be gone after the restart")
	}

	e.reconcile()
	waitFor(t, "the listener to be rebuilt", func() bool { return !tcpRefused(entry(r)) })
	roundTripTCP(t, entry(r), "after restart")
	if v := e.view(r.ID); v.Actual != store.ActualListening {
		t.Fatalf("actual = %s, want listening", v.Actual)
	}
}

func TestRevokeGrantClosesTheListener(t *testing.T) {
	e := newEnv(t)
	r := e.rule(e.tcpTarget, "tcp rule")
	if err := e.st.EnableRule(e.ctx, e.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	e.reconcile()
	roundTripTCP(t, entry(r), "before revoke")

	if err := e.st.RevokeTarget(e.ctx, e.admin, e.friend.UserID, e.tcpTarget.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	e.reconcile()
	waitFor(t, "the listener to close", func() bool { return tcpRefused(entry(r)) })

	if v := e.view(r.ID); v.Desired != store.DesiredPaused {
		t.Fatalf("desired = %s, want paused", v.Desired)
	}
	// Nothing may bring it back.
	e.reconcile()
	if !tcpRefused(entry(r)) {
		t.Fatal("a revoked rule was rebuilt")
	}
}

func TestDisableTargetClosesTheListener(t *testing.T) {
	e := newEnv(t)
	r := e.rule(e.tcpTarget, "tcp rule")
	if err := e.st.EnableRule(e.ctx, e.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	e.reconcile()
	roundTripTCP(t, entry(r), "before disable")

	if err := e.st.SetTargetEnabled(e.ctx, e.admin, e.tcpTarget.ID, false); err != nil {
		t.Fatalf("disable target: %v", err)
	}
	e.reconcile()
	waitFor(t, "the listener to close", func() bool { return tcpRefused(entry(r)) })
}

func TestDisableAccountClosesTheListener(t *testing.T) {
	e := newEnv(t)
	r := e.rule(e.tcpTarget, "tcp rule")
	if err := e.st.EnableRule(e.ctx, e.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	e.reconcile()
	roundTripTCP(t, entry(r), "before disable")

	if err := e.st.SetUserEnabled(e.ctx, e.admin, e.friend.UserID, false); err != nil {
		t.Fatalf("disable account: %v", err)
	}
	e.reconcile()
	waitFor(t, "the listener to close", func() bool { return tcpRefused(entry(r)) })
}

// flakyClient fails a bounded number of DeleteService calls, so a test can
// prove that an unconfirmed removal keeps the port reserved.
type flakyClient struct {
	gost.Client
	mu         sync.Mutex
	failDelete int
}

func (f *flakyClient) DeleteService(ctx context.Context, name string) error {
	f.mu.Lock()
	if f.failDelete > 0 {
		f.failDelete--
		f.mu.Unlock()
		return gost.ErrUnavailable
	}
	f.mu.Unlock()
	return f.Client.DeleteService(ctx, name)
}

func TestPortStaysReservedUntilRemovalIsConfirmed(t *testing.T) {
	e := newEnv(t)
	r := e.rule(e.tcpTarget, "first")
	port := r.PublicPort
	if err := e.st.EnableRule(e.ctx, e.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	e.reconcile()
	if err := e.st.DeleteRule(e.ctx, e.friend, r.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}

	flaky := &flakyClient{Client: e.client, failDelete: 1}
	e.rec = e.newReconciler(flaky)
	e.reconcile()

	if v := e.view(r.ID); v.Desired != store.DesiredDeleting {
		t.Fatalf("desired = %s, want deleting", v.Desired)
	}
	// Removal was not confirmed, so the row, the port and the listener stay.
	if tcpRefused(entry(r)) {
		t.Fatal("the listener was dropped even though the removal was not confirmed")
	}

	// The port is still held, so a new rule must take another one.
	second := e.rule(e.tcpTarget, "second")
	if second.PublicPort == port {
		t.Fatal("a port was reused before the removal was confirmed")
	}

	// Once removal is confirmed the row goes away and the port is reusable.
	e.rec = e.newReconciler(e.client)
	e.reconcile()
	if _, err := e.st.GetRuleView(e.ctx, e.friend, r.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rule should be gone, got %v", err)
	}
	third := e.rule(e.tcpTarget, "third")
	if third.PublicPort != port {
		t.Fatalf("freed port %d was not reused, got %d", port, third.PublicPort)
	}

	events, err := e.st.ListAudit(e.ctx, e.admin, 200)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	found := false
	for _, ev := range events {
		if ev.Action == "rule.deleted" && ev.RuleID == r.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("the audit trail lost the deleted rule")
	}
}

func TestAlreadyGoneServiceCountsAsRemoved(t *testing.T) {
	e := newEnv(t)
	r := e.rule(e.tcpTarget, "tcp rule")
	if err := e.st.EnableRule(e.ctx, e.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	e.reconcile()

	// The service disappears behind our back; deleting it now makes GOST
	// answer with business code 40004, which is the only "already gone" proof.
	e.g.Restart()
	if err := e.st.DeleteRule(e.ctx, e.friend, r.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	e.reconcile()

	if _, err := e.st.GetRuleView(e.ctx, e.friend, r.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rule should be gone, got %v", err)
	}
}

// hookClient changes recorded intent right after a listener is created.
type hookClient struct {
	gost.Client
	afterCreate func()
}

func (h hookClient) CreateService(ctx context.Context, spec gost.ServiceSpec) error {
	err := h.Client.CreateService(ctx, spec)
	if h.afterCreate != nil {
		h.afterCreate()
	}
	return err
}

func TestStaleEnableWithdrawsTheListener(t *testing.T) {
	e := newEnv(t)
	r := e.rule(e.tcpTarget, "tcp rule")
	if err := e.st.EnableRule(e.ctx, e.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}

	e.rec = e.newReconciler(hookClient{
		Client: e.client,
		afterCreate: func() {
			if err := e.st.PauseRule(e.ctx, e.friend, r.ID); err != nil {
				t.Errorf("pause during apply: %v", err)
			}
		},
	})
	e.reconcile()

	waitFor(t, "the stale listener to be withdrawn", func() bool { return tcpRefused(entry(r)) })
	if v := e.view(r.ID); v.Desired != store.DesiredPaused || v.Actual != store.ActualStopped {
		t.Fatalf("rule = desired %s actual %s", v.Desired, v.Actual)
	}
}
