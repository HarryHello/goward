package reconciler

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"goward/internal/gost"
	"goward/internal/store"
)

type world struct {
	t      *testing.T
	st     *store.Store
	fake   *gost.Fake
	rec    *Reconciler
	admin  store.Actor
	friend store.Actor
	tcpID  int64
	udpID  int64
}

func newWorld(t *testing.T) *world {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "relay.db"), store.Config{
		PortMin: 40000, PortMax: 40019,
		AllowPrivateTargets: true,
		BcryptCost:          bcrypt.MinCost,
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	adminUser, err := st.BootstrapAdmin(ctx, "admin", "admin-password")
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	w := &world{t: t, st: st, admin: store.Actor{UserID: adminUser.ID, Name: adminUser.Username}}

	friend, err := st.CreateUser(ctx, w.admin, store.NewUser{
		Username: "friend", Password: "friend-password", Role: store.RoleFriend,
		MaxEnabled: 5, MaxSaved: 10,
	})
	if err != nil {
		t.Fatalf("create friend: %v", err)
	}
	w.friend = store.Actor{UserID: friend.ID, Name: friend.Username}

	tcp, err := st.CreateTarget(ctx, w.admin, store.NewTarget{
		Name: "survival", Protocol: "tcp", IP: "127.0.0.1", Port: 9000,
	})
	if err != nil {
		t.Fatalf("create tcp target: %v", err)
	}
	w.tcpID = tcp.ID
	udp, err := st.CreateTarget(ctx, w.admin, store.NewTarget{
		Name: "bedrock", Protocol: "udp", IP: "127.0.0.1", Port: 19132,
	})
	if err != nil {
		t.Fatalf("create udp target: %v", err)
	}
	w.udpID = udp.ID
	for _, id := range []int64{tcp.ID, udp.ID} {
		if err := st.GrantTarget(ctx, w.admin, friend.ID, id); err != nil {
			t.Fatalf("grant: %v", err)
		}
	}

	w.fake = gost.NewFake()
	w.rec = New(st, w.fake, Config{
		Interval:     time.Second,
		UDPKeepalive: true,
		UDPIdleTTL:   60 * time.Second,
	})
	return w
}

func (w *world) rule(targetID int64, name string) store.Rule {
	w.t.Helper()
	r, err := w.st.CreateRule(context.Background(), w.friend, w.friend.UserID, targetID, name)
	if err != nil {
		w.t.Fatalf("create rule: %v", err)
	}
	return r
}

func (w *world) view(id int64) store.RuleView {
	w.t.Helper()
	v, err := w.st.GetRuleView(context.Background(), w.friend, id)
	if err != nil {
		w.t.Fatalf("get rule: %v", err)
	}
	return v
}

func (w *world) reconcile() {
	w.t.Helper()
	if err := w.rec.ReconcileOnce(context.Background()); err != nil {
		w.t.Fatalf("reconcile: %v", err)
	}
}

func (w *world) hasService(name string) bool {
	_, ok := w.fake.Service(name)
	return ok
}

func TestEnableCreatesAndConfirmsListener(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	r := w.rule(w.tcpID, "r")
	if err := w.st.EnableRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}

	w.reconcile()

	name := gost.ServiceName(r.ID)
	if !w.hasService(name) {
		t.Fatalf("no gost service %s", name)
	}
	if got := w.fake.Listening(); len(got) != 1 || got[0] != name {
		t.Fatalf("listening = %v, want [%s]", got, name)
	}
	v := w.view(r.ID)
	if v.Actual != store.ActualListening {
		t.Fatalf("actual = %s, want listening", v.Actual)
	}
	if v.LastError != "" {
		t.Fatalf("unexpected last error %q", v.LastError)
	}
	spec, _ := w.fake.Service(name)
	if spec.Target != "127.0.0.1:9000" || spec.Protocol != gost.ProtocolTCP {
		t.Fatalf("unexpected spec %+v", spec)
	}
}

func TestUDPSpecCarriesKeepalive(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	r := w.rule(w.udpID, "udp rule")
	if err := w.st.EnableRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	w.reconcile()

	spec, ok := w.fake.Service(gost.ServiceName(r.ID))
	if !ok {
		t.Fatal("no service created")
	}
	if spec.Protocol != gost.ProtocolUDP {
		t.Fatalf("protocol = %s", spec.Protocol)
	}
	if !spec.UDPKeepalive || spec.UDPIdleTTL != 60*time.Second {
		t.Fatalf("udp metadata missing: %+v", spec)
	}
}

func TestPauseRemovesListener(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	r := w.rule(w.tcpID, "r")
	if err := w.st.EnableRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	w.reconcile()

	if err := w.st.PauseRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("pause: %v", err)
	}
	w.reconcile()

	if w.hasService(gost.ServiceName(r.ID)) {
		t.Fatal("listener still present after pause")
	}
	if v := w.view(r.ID); v.Actual != store.ActualStopped {
		t.Fatalf("actual = %s, want stopped", v.Actual)
	}
}

func TestDeleteWaitsForConfirmedRemoval(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	r := w.rule(w.tcpID, "r")
	if err := w.st.EnableRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	w.reconcile()
	if err := w.st.DeleteRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}

	// Removal cannot be confirmed: the row and the port must survive.
	w.fake.SetDeleteError(gost.ErrUnavailable)
	if err := w.rec.ReconcileOnce(ctx); err != nil {
		t.Fatalf("reconcile with unconfirmed removal: %v", err)
	}
	if !w.hasService(gost.ServiceName(r.ID)) {
		t.Fatal("listener was dropped without confirmation")
	}
	if v := w.view(r.ID); v.Desired != store.DesiredDeleting {
		t.Fatalf("rule should still be deleting, got %s", v.Desired)
	}

	// A confirmed "already gone" (business code 40004) is enough to finish.
	w.fake.ClearErrors()
	w.fake.DropService(gost.ServiceName(r.ID))
	w.reconcile()

	if _, err := w.st.GetRuleView(ctx, w.friend, r.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rule should be gone, got %v", err)
	}
	events, err := w.st.ListAudit(ctx, w.admin, 100)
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
		t.Fatal("audit trail lost the deleted rule")
	}
}

func TestNotFoundIsTheOnlyProofOfRemoval(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	r := w.rule(w.tcpID, "r")
	if err := w.st.EnableRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	w.reconcile()
	if err := w.st.DeleteRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}

	// A plain 400, an auth failure and a timeout must not be read as "gone".
	for _, injected := range []error{gost.ErrInvalid, gost.ErrUnauthorized, gost.ErrUnavailable} {
		w.fake.SetDeleteError(injected)
		if err := w.rec.ReconcileOnce(ctx); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if !w.hasService(gost.ServiceName(r.ID)) {
			t.Fatalf("listener released on %v", injected)
		}
		if _, err := w.st.GetRuleView(ctx, w.friend, r.ID); err != nil {
			t.Fatalf("row released on %v: %v", injected, err)
		}
	}
}

func TestRestartRebuildsListeners(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	r := w.rule(w.tcpID, "r")
	if err := w.st.EnableRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	w.reconcile()

	// GOST restarted: API-created services do not survive.
	w.fake.ResetServices()
	if w.hasService(gost.ServiceName(r.ID)) {
		t.Fatal("test setup: service should be gone")
	}

	w.reconcile()
	if !w.hasService(gost.ServiceName(r.ID)) {
		t.Fatal("listener was not rebuilt after the restart")
	}
	if v := w.view(r.ID); v.Actual != store.ActualListening {
		t.Fatalf("actual = %s, want listening", v.Actual)
	}
}

func TestOrphansAreRemovedAndForeignServicesUntouched(t *testing.T) {
	w := newWorld(t)
	orphan := gost.ServiceSpec{
		Name:     "relay-999",
		Listen:   ":40099",
		Protocol: gost.ProtocolTCP,
		Target:   "127.0.0.1:9000",
	}
	if err := w.fake.Seed(orphan); err != nil {
		t.Fatalf("seed orphan: %v", err)
	}
	w.fake.AddForeign("someone-elses-service")

	w.reconcile()

	if w.hasService("relay-999") {
		t.Fatal("orphan listener was not removed")
	}
	if !w.hasService("someone-elses-service") {
		t.Fatal("a foreign service was removed")
	}
}

func TestRevokedRuleIsTornDownAndNeverRebuilt(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	r := w.rule(w.tcpID, "r")
	if err := w.st.EnableRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	w.reconcile()

	if err := w.st.RevokeTarget(ctx, w.admin, w.friend.UserID, w.tcpID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	w.reconcile()

	if w.hasService(gost.ServiceName(r.ID)) {
		t.Fatal("listener survived the revocation")
	}
	v := w.view(r.ID)
	if v.Desired != store.DesiredPaused || v.Actual != store.ActualStopped {
		t.Fatalf("rule = desired %s actual %s", v.Desired, v.Actual)
	}

	// And nothing may bring it back on the next pass.
	w.reconcile()
	if w.hasService(gost.ServiceName(r.ID)) {
		t.Fatal("revoked rule was rebuilt")
	}
}

func TestBindFailureIsReported(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	r := w.rule(w.tcpID, "r")
	if err := w.st.EnableRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	w.fake.SetCreateError(gost.ErrBind)

	w.reconcile()

	v := w.view(r.ID)
	if v.Actual != store.ActualFailed {
		t.Fatalf("actual = %s, want failed", v.Actual)
	}
	if v.LastError == "" {
		t.Fatal("bind failure was not reported")
	}
	if w.hasService(gost.ServiceName(r.ID)) {
		t.Fatal("a service exists despite the bind failure")
	}
}

func TestUnavailableAPIChangesNothing(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	r := w.rule(w.tcpID, "r")
	if err := w.st.EnableRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	w.reconcile()
	before := w.view(r.ID)

	w.fake.SetAllError(gost.ErrUnavailable)
	w.fake.ResetCalls()
	err := w.rec.ReconcileOnce(ctx)
	if err == nil {
		t.Fatal("want an error while the management api is down")
	}
	if calls := w.fake.Calls(); len(calls) != 1 || calls[0].Op != gost.OpList {
		t.Fatalf("expected exactly one list call, got %+v", calls)
	}
	if !w.hasService(gost.ServiceName(r.ID)) {
		t.Fatal("listener was removed while the api was down")
	}
	after := w.view(r.ID)
	if after.Actual != before.Actual || after.LastError != before.LastError {
		t.Fatalf("state changed while the api was down: %s/%q -> %s/%q",
			before.Actual, before.LastError, after.Actual, after.LastError)
	}

	// Recovery rebuilds in the same pass, without waiting for a tick.
	w.fake.ClearErrors()
	w.reconcile()
	if v := w.view(r.ID); v.Actual != store.ActualListening {
		t.Fatalf("actual after recovery = %s", v.Actual)
	}
}

func TestDatabaseDownForbidsChanges(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	r := w.rule(w.tcpID, "r")
	if err := w.st.EnableRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	w.reconcile()

	if err := w.st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	w.fake.ResetCalls()

	if err := w.rec.ReconcileOnce(ctx); err == nil {
		t.Fatal("want an error when the database is unavailable")
	}
	if calls := w.fake.Calls(); len(calls) != 0 {
		t.Fatalf("gost was called %+v while the database was down", calls)
	}
	if !w.hasService(gost.ServiceName(r.ID)) {
		t.Fatal("an existing listener was dropped while the database was down")
	}
}

// hookClient lets a test change recorded intent while the reconciler is in the
// middle of applying it.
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

func TestStaleEnableWithdrawsTheListenerItOpened(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	r := w.rule(w.tcpID, "r")
	if err := w.st.EnableRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}

	// The intent changes right after the listener is created, so the writeback
	// is stale. The reconciler must withdraw the listener it just opened.
	w.rec = New(w.st, hookClient{
		Client: w.fake,
		afterCreate: func() {
			if err := w.st.PauseRule(ctx, w.friend, r.ID); err != nil {
				t.Errorf("pause during apply: %v", err)
			}
		},
	}, Config{Interval: time.Second})

	w.reconcile()

	if w.hasService(gost.ServiceName(r.ID)) {
		t.Fatal("stale enable left a listener behind")
	}
	v := w.view(r.ID)
	if v.Desired != store.DesiredPaused || v.Actual != store.ActualStopped {
		t.Fatalf("rule = desired %s actual %s", v.Desired, v.Actual)
	}
}

func TestCreatedButNotListeningIsNotShownAsListening(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	r := w.rule(w.tcpID, "r")
	if err := w.st.EnableRule(ctx, w.friend, r.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	w.reconcile()

	// The service exists but is not confirmed listening.
	w.fake.SetListening(gost.ServiceName(r.ID), false)
	w.reconcile()

	v := w.view(r.ID)
	if v.Actual == store.ActualListening {
		t.Fatal("a service that is not listening was reported as listening")
	}
	if v.Actual != store.ActualUnknown {
		t.Fatalf("actual = %s, want unknown", v.Actual)
	}
	if !w.hasService(gost.ServiceName(r.ID)) {
		t.Fatal("an unconfirmed listener was torn down on a guess")
	}
}
