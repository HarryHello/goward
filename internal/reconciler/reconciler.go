// Package reconciler applies the intent recorded in SQLite to a dedicated GOST
// instance and writes back what GOST actually did.
//
// SQLite is the only source of truth. GOST is brought in line with it: every
// pass lists what GOST really has, rebuilds what should be listening, removes
// what should not, and cleans up listeners in this project's namespace that no
// rule owns. Observations are written back under the rule version they were
// started from, so a result that arrives after the intent changed is discarded
// and the listener it opened is actually withdrawn.
package reconciler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"goward/internal/gost"
	"goward/internal/store"
)

// Config tunes the reconciler.
type Config struct {
	// Interval is the full-alignment period. It is a check interval, not a
	// recovery SLA.
	Interval time.Duration
	// ListenHost is the address GOST binds for public ports. Empty means all
	// interfaces.
	ListenHost string
	// UDPKeepalive and UDPIdleTTL become the UDP listener metadata.
	UDPKeepalive bool
	UDPIdleTTL   time.Duration
	// MaxPasses bounds how often one call re-converges after a stale
	// observation.
	MaxPasses int
	Logger    *slog.Logger
}

// Reconciler drives one dedicated GOST instance from the recorded intent.
type Reconciler struct {
	st   *store.Store
	gost gost.Client
	cfg  Config
	log  *slog.Logger

	wake chan struct{}

	// mu serialises passes, which also keeps API operations on the same rule
	// strictly sequential.
	mu      sync.Mutex
	apiDown bool
}

// New builds a reconciler.
func New(st *store.Store, c gost.Client, cfg Config) *Reconciler {
	if cfg.Interval <= 0 {
		cfg.Interval = 15 * time.Second
	}
	if cfg.UDPIdleTTL <= 0 {
		cfg.UDPIdleTTL = 60 * time.Second
	}
	if cfg.MaxPasses <= 0 {
		cfg.MaxPasses = 3
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Reconciler{
		st:   st,
		gost: c,
		cfg:  cfg,
		log:  log,
		wake: make(chan struct{}, 1),
	}
}

// Wake asks for an alignment pass as soon as possible. It never blocks.
func (r *Reconciler) Wake() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// Run aligns once at startup, then on every tick and every wake, until ctx is
// done.
func (r *Reconciler) Run(ctx context.Context) {
	if err := r.ReconcileOnce(ctx); err != nil && ctx.Err() == nil {
		r.log.Error("startup alignment failed", "err", err)
	}
	ticker := time.NewTicker(r.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.runOnce(ctx)
		case <-r.wake:
			r.runOnce(ctx)
		}
	}
}

func (r *Reconciler) runOnce(ctx context.Context) {
	if err := r.ReconcileOnce(ctx); err != nil && ctx.Err() == nil {
		r.log.Error("alignment failed", "err", err)
	}
}

// ReconcileOnce runs alignment passes until nothing stale is left, or until
// MaxPasses is reached. It returns an error when a pass could not run at all,
// which is the case when the database or the management API is unavailable.
func (r *Reconciler) ReconcileOnce(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	for pass := 0; pass < r.cfg.MaxPasses; pass++ {
		realign, err := r.pass(ctx)
		if err != nil {
			return err
		}
		if !realign {
			return nil
		}
	}
	r.log.Warn("alignment still unsettled after the pass limit", "passes", r.cfg.MaxPasses)
	return nil
}

func (r *Reconciler) pass(ctx context.Context) (bool, error) {
	rules, err := r.st.ListRulesForConvergence(ctx)
	if err != nil {
		// Without the database we must not create, rebuild or remove anything,
		// and listeners that already exist must not be reported as closed.
		return false, fmt.Errorf("reconciler: read rules: %w", err)
	}

	services, err := r.gost.ListServices(ctx)
	if err != nil {
		r.noteAPIDown(err)
		return false, fmt.Errorf("reconciler: list gost services: %w", err)
	}
	r.noteAPIUp()

	present := make(map[string]gost.ServiceState, len(services))
	for _, s := range services {
		if gost.OwnsName(s.Name) {
			present[s.Name] = s
		}
	}

	realign := false
	known := make(map[string]bool, len(rules))
	bandwidth := make(map[int64]error)
	for _, rule := range rules {
		name := gost.ServiceName(rule.RuleID)
		known[name] = true

		var cur *gost.ServiceState
		if state, ok := present[name]; ok {
			state := state
			cur = &state
		}
		var changed bool
		var err error
		if rule.Desired == store.DesiredEnabled && rule.Authorized {
			bandwidthErr, ready := bandwidth[rule.UserID]
			if !ready {
				bandwidthErr = r.gost.EnsureBandwidth(ctx, rule.UserID, rule.BandwidthMbps)
				bandwidth[rule.UserID] = bandwidthErr
				if bandwidthErr != nil {
					r.log.Warn("could not configure account bandwidth", "user", rule.UserID, "err", bandwidthErr)
				}
			}
			changed, err = r.ensureListening(ctx, rule, name, cur, bandwidthErr)
		} else {
			changed, err = r.ensureGone(ctx, rule, name, cur)
		}
		if err != nil {
			return false, err
		}
		if changed {
			realign = true
		}
	}

	// Listeners in our namespace that no rule owns.
	for name := range present {
		if known[name] {
			continue
		}
		if err := r.removeService(ctx, name); err != nil {
			r.log.Warn("orphan listener not confirmed removed", "service", name, "err", err)
			continue
		}
		r.log.Info("removed orphan listener", "service", name)
	}
	return realign, nil
}

func (r *Reconciler) noteAPIDown(err error) {
	if !r.apiDown {
		r.apiDown = true
		r.log.Warn("gost management api unavailable; listeners left untouched", "err", err)
	}
}

func (r *Reconciler) noteAPIUp() {
	if r.apiDown {
		r.apiDown = false
		r.log.Info("gost management api recovered; rebuilding in this pass")
	}
}

func (r *Reconciler) ensureListening(ctx context.Context, rule store.RuleSpec, name string, cur *gost.ServiceState, bandwidthErr error) (bool, error) {
	spec := r.spec(rule)
	if cur != nil && (bandwidthErr != nil || !bandwidthMatches(cur, spec)) {
		// The cap must be in place before we accept new connections. GOST
		// also keeps a service's cached limiter when the registry returns
		// nil, so rebind its listener when switching to unlimited.
		if err := r.removeService(ctx, name); err != nil {
			return r.record(ctx, rule, store.ActualUnknown, "无法应用账号带宽设置，监听状态未知")
		}
		cur = nil
	}
	if bandwidthErr != nil {
		return r.record(ctx, rule, store.ActualFailed, "账号带宽设置暂未生效，系统将重试")
	}
	if cur != nil {
		if cur.Listening {
			return r.record(ctx, rule, store.ActualListening, "")
		}
		// Present but not confirmed listening. GOST may simply be behind, so
		// the listener is left alone and the rule is reported as unknown
		// rather than torn down on a guess.
		return r.record(ctx, rule, store.ActualUnknown, "service present but not confirmed listening")
	}

	if err := r.gost.CreateService(ctx, spec); err != nil {
		switch {
		case errors.Is(err, gost.ErrBind), errors.Is(err, gost.ErrInvalid):
			// GOST confirmed that nothing is listening.
			return r.record(ctx, rule, store.ActualFailed, err.Error())
		case errors.Is(err, gost.ErrConflict):
			// Something created it behind our back; look again next pass.
			return r.record(ctx, rule, store.ActualUnknown, "service already exists")
		default:
			// Unavailable, unauthorized or unknown: never assume it is down.
			return r.record(ctx, rule, store.ActualUnknown, err.Error())
		}
	}

	// A successful create is not proof. Confirm the listener before showing it.
	state, err := r.gost.GetService(ctx, name)
	if err != nil {
		return r.record(ctx, rule, store.ActualUnknown, err.Error())
	}
	if state == nil || !state.Listening {
		// The create API returns just before its serving goroutine may set
		// ready. A second pass can confirm it without waiting a full tick.
		_, err := r.record(ctx, rule, store.ActualUnknown, "created but not confirmed listening")
		return true, err
	}
	if !bandwidthMatches(state, spec) {
		if err := r.removeService(ctx, name); err != nil {
			return r.record(ctx, rule, store.ActualUnknown, "无法应用账号带宽设置，监听状态未知")
		}
		return r.record(ctx, rule, store.ActualFailed, "账号带宽设置暂未生效，系统将重试")
	}
	return r.record(ctx, rule, store.ActualListening, "")
}

func bandwidthMatches(state *gost.ServiceState, spec gost.ServiceSpec) bool {
	return state.BandwidthLimiter == spec.BandwidthLimiter && state.BandwidthUnlimited == spec.BandwidthUnlimited
}

func (r *Reconciler) ensureGone(ctx context.Context, rule store.RuleSpec, name string, cur *gost.ServiceState) (bool, error) {
	if cur != nil {
		if err := r.removeService(ctx, name); err != nil {
			// Removal is not confirmed, so the row and the port stay.
			return r.record(ctx, rule, store.ActualUnknown, err.Error())
		}
	}

	if rule.Desired == store.DesiredDeleting {
		deleted, err := r.st.HardDeleteRule(ctx, rule.RuleID, rule.Version)
		if err != nil {
			return false, fmt.Errorf("reconciler: hard delete rule %d: %w", rule.RuleID, err)
		}
		if !deleted {
			// The row changed underneath us; converge again.
			return true, nil
		}
		r.log.Info("rule removed after gost confirmed it", "rule", rule.RuleID)
		return false, nil
	}

	lastErr := ""
	if rule.Desired == store.DesiredEnabled && !rule.Authorized {
		lastErr = "账号或目标不符合启用条件，已停止监听"
	}
	return r.record(ctx, rule, store.ActualStopped, lastErr)
}

// record writes an observation back under the version the caller started from.
// A false result means the intent changed meanwhile: the observation is
// discarded and the caller must converge again, which also withdraws a
// listener that a stale enable may have opened.
func (r *Reconciler) record(ctx context.Context, rule store.RuleSpec, actual store.ActualState, lastErr string) (bool, error) {
	if rule.Actual == actual && rule.LastError == lastErr {
		return false, nil
	}
	applied, err := r.st.RecordActual(ctx, rule.RuleID, rule.Version, actual, lastErr)
	if err != nil {
		return false, fmt.Errorf("reconciler: record rule %d: %w", rule.RuleID, err)
	}
	if applied {
		return false, nil
	}
	r.log.Debug("discarded stale observation", "rule", rule.RuleID, "version", rule.Version)
	return true, nil
}

// removeService deletes a service and reports an error only when the removal is
// NOT confirmed. Only a GOST business code 40004 counts as "already gone"; a
// route 404, any other 400, a timeout or an auth failure never does.
func (r *Reconciler) removeService(ctx context.Context, name string) error {
	err := r.gost.DeleteService(ctx, name)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, gost.ErrNotFound):
		return nil
	default:
		return err
	}
}

func (r *Reconciler) spec(rule store.RuleSpec) gost.ServiceSpec {
	spec := gost.ServiceSpec{
		Name:               gost.ServiceName(rule.RuleID),
		Listen:             net.JoinHostPort(r.cfg.ListenHost, strconv.Itoa(rule.PublicPort)),
		Protocol:           gost.Protocol(rule.Protocol),
		Target:             rule.TargetAddr,
		BandwidthLimiter:   gost.BandwidthName(rule.UserID),
		BandwidthUnlimited: rule.BandwidthMbps == 0,
	}
	if rule.Protocol == string(gost.ProtocolUDP) {
		spec.UDPKeepalive = r.cfg.UDPKeepalive
		spec.UDPIdleTTL = r.cfg.UDPIdleTTL
	}
	return spec
}
