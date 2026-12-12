package gost

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// Operation names accepted by Fake.SetError and reported by Fake.Calls.
const (
	OpCreate = "create"
	OpDelete = "delete"
	OpGet    = "get"
	OpList   = "list"
	OpPing   = "ping"
)

// FakeCall is one call made against a Fake, in the order it arrived.
type FakeCall struct {
	Op   string
	Name string
}

// Fake is an in-memory Client for tests. It enforces the same namespace and
// spec rules as HTTPClient and can inject failures per operation.
//
// A created service reports ready and listening immediately, like GOST does once
// a listener is bound; SetListening is how a test takes that back. The zero
// value is usable, and every method is safe for concurrent use.
type Fake struct {
	mu       sync.Mutex
	services map[string]fakeService
	calls    []FakeCall

	// allErr simulates an API that cannot be reached at all; the per-operation
	// errors simulate one failing call shape; the next* errors fail once and are
	// consumed, which is what retry tests need.
	allErr    error
	createErr error
	deleteErr error
	getErr    error
	listErr   error
	pingErr   error

	nextCreateErr error
	nextDeleteErr error
}

var _ Client = (*Fake)(nil)

// NewFake returns an empty Fake. It is sugar for new(Fake).
func NewFake() *Fake { return new(Fake) }

// CreateService implements Client.
func (f *Fake) CreateService(ctx context.Context, spec ServiceSpec) error {
	if err := ctxDone(ctx); err != nil {
		return err
	}
	if err := ValidateSpec(spec); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.record(OpCreate, spec.Name)
	if err := f.failure(OpCreate); err != nil {
		return err
	}
	if _, exists := f.services[spec.Name]; exists {
		return fmt.Errorf("%w: service %s already exists", ErrConflict, spec.Name)
	}
	f.insert(spec)
	return nil
}

// DeleteService implements Client.
func (f *Fake) DeleteService(ctx context.Context, name string) error {
	if err := ctxDone(ctx); err != nil {
		return err
	}
	if err := ValidateName(name); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.record(OpDelete, name)
	if err := f.failure(OpDelete); err != nil {
		return err
	}
	if _, exists := f.services[name]; !exists {
		return fmt.Errorf("%w: service %s not found", ErrNotFound, name)
	}
	delete(f.services, name)
	return nil
}

// GetService implements Client.
func (f *Fake) GetService(ctx context.Context, name string) (*ServiceState, error) {
	if err := ctxDone(ctx); err != nil {
		return nil, err
	}
	if err := ValidateName(name); err != nil {
		return nil, err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.record(OpGet, name)
	if err := f.failure(OpGet); err != nil {
		return nil, err
	}
	svc, exists := f.services[name]
	if !exists {
		return nil, nil
	}
	state := svc.snapshot(name)
	return &state, nil
}

// ListServices implements Client. It returns every seeded service, including
// names outside this project's namespace.
func (f *Fake) ListServices(ctx context.Context) ([]ServiceState, error) {
	if err := ctxDone(ctx); err != nil {
		return nil, err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.record(OpList, "")
	if err := f.failure(OpList); err != nil {
		return nil, err
	}
	return f.statesLocked(), nil
}

// Ping implements Client.
func (f *Fake) Ping(ctx context.Context) error {
	if err := ctxDone(ctx); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.record(OpPing, "")
	return f.failure(OpPing)
}

// EnsureBandwidth implements Client. The fake has no data plane to limit.
func (f *Fake) EnsureBandwidth(ctx context.Context, userID int64, mbps int) error {
	if userID <= 0 || mbps < 0 {
		return ErrInvalid
	}
	return ctxDone(ctx)
}

// Services returns the spec of every service that currently exists, sorted by
// name.
func (f *Fake) Services() []ServiceSpec {
	f.mu.Lock()
	defer f.mu.Unlock()

	specs := make([]ServiceSpec, 0, len(f.services))
	for _, name := range f.sortedNamesLocked() {
		specs = append(specs, f.services[name].spec)
	}
	return specs
}

// Service returns the stored spec for name.
func (f *Fake) Service(name string) (ServiceSpec, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	svc, exists := f.services[name]
	return svc.spec, exists
}

// Listening returns the names reported as listening, sorted. It is the direct
// answer to "what is actually up in GOST right now".
func (f *Fake) Listening() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	names := make([]string, 0, len(f.services))
	for name, svc := range f.services {
		if svc.snapshot(name).Listening {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// States returns the current state of every service as ListServices would
// report it, ignoring error injection. Sorted by name.
func (f *Fake) States() []ServiceState {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.statesLocked()
}

// Calls returns every client call made so far, in order. It lets a test prove
// the reconciler did not retry or touch a foreign service.
func (f *Fake) Calls() []FakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.calls)
}

// ResetCalls clears the call log.
func (f *Fake) ResetCalls() {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = nil
}

// Seed inserts a service as if GOST already had it, which is how orphan cleanup
// is tested: the listener exists in GOST but not in the database. The spec is
// validated exactly like CreateService, so its name must be in the relay-
// namespace, and injected errors do not apply.
func (f *Fake) Seed(spec ServiceSpec) error {
	if err := ValidateSpec(spec); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if _, exists := f.services[spec.Name]; exists {
		return fmt.Errorf("%w: service %s already exists", ErrConflict, spec.Name)
	}
	f.insert(spec)
	return nil
}

// AddForeign inserts a listening service outside the relay- namespace, as if
// another program shared the GOST instance. Reconcilers must leave it alone.
func (f *Fake) AddForeign(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if _, exists := f.services[name]; exists {
		return
	}
	f.insert(ServiceSpec{
		Name:     name,
		Listen:   "127.0.0.1:1",
		Protocol: ProtocolTCP,
		Target:   "127.0.0.1:1",
	})
}

// ResetServices drops every service without recording a client call, as if GOST
// had restarted: services created through the API do not survive a restart and
// GOST never writes them back to its configuration file. Injected errors and the
// call log are left alone, so this is the primitive for the restart-recovery
// test: wipe the listeners, then let the reconciler prove it rebuilds them.
func (f *Fake) ResetServices() {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.services = nil
}

// DropService removes one service without recording a client call, for a
// listener that vanished while the database still expects it.
func (f *Fake) DropService(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	delete(f.services, name)
}

// SetListening changes whether a stored service reports itself as listening. A
// false value models a service that exists but never bound (or stopped
// serving); unknown names are ignored.
func (f *Fake) SetListening(name string, listening bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	svc, exists := f.services[name]
	if !exists {
		return
	}
	if listening {
		svc.event = listeningEventFor(name, svc.spec.Listen)
	} else {
		svc.event = ""
	}
	f.services[name] = svc
}

// SetError injects err for one operation (OpCreate, OpDelete, OpGet, OpList,
// OpPing), or for every operation when op is empty, which models a GOST API that
// cannot be reached. A nil err clears the injection. An unknown op panics: an
// injection that silently does nothing would turn a failing test into a passing
// one for the wrong reason.
func (f *Fake) SetError(op string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	switch op {
	case "":
		f.allErr = err
	case OpCreate:
		f.createErr = err
	case OpDelete:
		f.deleteErr = err
	case OpGet:
		f.getErr = err
	case OpList:
		f.listErr = err
	case OpPing:
		f.pingErr = err
	default:
		panic(fmt.Sprintf("gost.Fake.SetError: unknown operation %q", op))
	}
}

// SetAllError makes every call fail with err, modelling a down management API.
func (f *Fake) SetAllError(err error) { f.SetError("", err) }

// SetCreateError makes every CreateService call fail with err.
func (f *Fake) SetCreateError(err error) { f.SetError(OpCreate, err) }

// SetDeleteError makes every DeleteService call fail with err.
func (f *Fake) SetDeleteError(err error) { f.SetError(OpDelete, err) }

// SetGetError makes every GetService call fail with err.
func (f *Fake) SetGetError(err error) { f.SetError(OpGet, err) }

// SetListError makes every ListServices call fail with err.
func (f *Fake) SetListError(err error) { f.SetError(OpList, err) }

// SetPingError makes every Ping call fail with err.
func (f *Fake) SetPingError(err error) { f.SetError(OpPing, err) }

// FailNextCreate fails the next CreateService call only, then returns to normal.
// A persistent injected error takes precedence and leaves the one-shot queued.
func (f *Fake) FailNextCreate(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.nextCreateErr = err
}

// FailNextDelete fails the next DeleteService call only, then returns to normal.
func (f *Fake) FailNextDelete(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.nextDeleteErr = err
}

// ClearErrors removes every injected error, including queued one-shots.
func (f *Fake) ClearErrors() {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.allErr = nil
	f.createErr = nil
	f.deleteErr = nil
	f.getErr = nil
	f.listErr = nil
	f.pingErr = nil
	f.nextCreateErr = nil
	f.nextDeleteErr = nil
}

// fakeService is one service stored by a Fake.
type fakeService struct {
	spec  ServiceSpec
	state string
	event string
}

func (s fakeService) snapshot(name string) ServiceState {
	state := ServiceState{
		Name:               name,
		Addr:               s.spec.Listen,
		Protocol:           s.spec.Protocol,
		State:              s.state,
		LastEvent:          s.event,
		BandwidthLimiter:   s.spec.BandwidthLimiter,
		BandwidthUnlimited: s.spec.BandwidthUnlimited,
	}
	state.Listening = state.State == stateReady && strings.Contains(s.event, listeningMessage)
	return state
}

func listeningEventFor(name, addr string) string {
	return "service " + name + " is listening on " + addr
}

// insert adds a ready, listening service. The caller holds the lock.
func (f *Fake) insert(spec ServiceSpec) {
	if f.services == nil {
		f.services = make(map[string]fakeService)
	}
	f.services[spec.Name] = fakeService{
		spec:  spec,
		state: stateReady,
		event: listeningEventFor(spec.Name, spec.Listen),
	}
}

// record appends a call to the log. The caller holds the lock.
func (f *Fake) record(op, name string) {
	f.calls = append(f.calls, FakeCall{Op: op, Name: name})
}

// failure returns the injected error for op, consuming a one-shot only when it
// is the error being returned. The caller holds the lock.
func (f *Fake) failure(op string) error {
	if f.allErr != nil {
		return f.allErr
	}
	switch op {
	case OpCreate:
		if f.createErr != nil {
			return f.createErr
		}
		if f.nextCreateErr != nil {
			err := f.nextCreateErr
			f.nextCreateErr = nil
			return err
		}
	case OpDelete:
		if f.deleteErr != nil {
			return f.deleteErr
		}
		if f.nextDeleteErr != nil {
			err := f.nextDeleteErr
			f.nextDeleteErr = nil
			return err
		}
	case OpGet:
		return f.getErr
	case OpList:
		return f.listErr
	case OpPing:
		return f.pingErr
	}
	return nil
}

// statesLocked snapshots every service sorted by name. The caller holds the
// lock.
func (f *Fake) statesLocked() []ServiceState {
	states := make([]ServiceState, 0, len(f.services))
	for _, name := range f.sortedNamesLocked() {
		states = append(states, f.services[name].snapshot(name))
	}
	return states
}

// sortedNamesLocked returns the stored names in a stable order. The caller holds
// the lock.
func (f *Fake) sortedNamesLocked() []string {
	names := make([]string, 0, len(f.services))
	for name := range f.services {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// ctxDone reports a finished context as an API failure, so a test can prove a
// reconciler stops calling GOST during shutdown.
func ctxDone(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return nil
}
