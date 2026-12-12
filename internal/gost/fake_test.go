package gost

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
)

func TestFakeCreateAndGet(t *testing.T) {
	fake := NewFake()
	ctx := context.Background()
	spec := tcpSpec()

	if err := fake.CreateService(ctx, spec); err != nil {
		t.Fatalf("CreateService: %v", err)
	}

	stored, ok := fake.Service(spec.Name)
	if !ok {
		t.Fatalf("Service(%q) not found", spec.Name)
	}
	if stored != spec {
		t.Errorf("stored spec = %+v, want %+v", stored, spec)
	}

	if got, want := fake.Listening(), []string{spec.Name}; len(got) != 1 || got[0] != want[0] {
		t.Errorf("Listening() = %v, want %v", got, want)
	}

	state, err := fake.GetService(ctx, spec.Name)
	if err != nil {
		t.Fatalf("GetService: %v", err)
	}
	if state == nil {
		t.Fatal("GetService = nil, want a state")
	}
	if !state.Listening || state.State != stateReady {
		t.Errorf("state = %+v, want ready and listening", state)
	}
	if state.Addr != spec.Listen || state.Protocol != spec.Protocol {
		t.Errorf("state = %+v, want addr %q protocol %q", state, spec.Listen, spec.Protocol)
	}

	calls := fake.Calls()
	if len(calls) != 2 {
		t.Fatalf("calls = %+v, want create and get", calls)
	}
	if calls[0] != (FakeCall{Op: OpCreate, Name: spec.Name}) {
		t.Errorf("first call = %+v, want a create", calls[0])
	}
}

func TestFakeCreateConflictsAndValidates(t *testing.T) {
	fake := NewFake()
	ctx := context.Background()
	spec := tcpSpec()

	if err := fake.CreateService(ctx, spec); err != nil {
		t.Fatalf("CreateService: %v", err)
	}
	assertErr(t, fake.CreateService(ctx, spec), ErrConflict)

	hostname := spec
	hostname.Name = "relay-8"
	hostname.Target = "mc.example.com:25565"
	assertErr(t, fake.CreateService(ctx, hostname), ErrInvalid)

	foreign := spec
	foreign.Name = "my-service"
	assertErr(t, fake.CreateService(ctx, foreign), ErrInvalid)
	assertErr(t, fake.DeleteService(ctx, "my-service"), ErrInvalid)
	_, err := fake.GetService(ctx, "my-service")
	assertErr(t, err, ErrInvalid)

	if got := fake.Services(); len(got) != 1 {
		t.Fatalf("Services() = %+v, want only the valid service", got)
	}
}

func TestFakeDelete(t *testing.T) {
	fake := NewFake()
	ctx := context.Background()
	spec := tcpSpec()

	if err := fake.CreateService(ctx, spec); err != nil {
		t.Fatalf("CreateService: %v", err)
	}

	// A failed delete must leave the service in place: that is what keeps the
	// caller's port reserved in production.
	fake.SetDeleteError(ErrUnavailable)
	assertErr(t, fake.DeleteService(ctx, spec.Name), ErrUnavailable)
	if _, ok := fake.Service(spec.Name); !ok {
		t.Fatal("service disappeared after a failed delete")
	}

	fake.ClearErrors()
	if err := fake.DeleteService(ctx, spec.Name); err != nil {
		t.Fatalf("DeleteService: %v", err)
	}
	if _, ok := fake.Service(spec.Name); ok {
		t.Fatal("service still exists after delete")
	}

	assertErr(t, fake.DeleteService(ctx, spec.Name), ErrNotFound)

	state, err := fake.GetService(ctx, spec.Name)
	if err != nil {
		t.Fatalf("GetService: %v", err)
	}
	if state != nil {
		t.Fatalf("GetService = %+v, want nil", state)
	}
}

func TestFakeDownAPI(t *testing.T) {
	fake := NewFake()
	ctx := context.Background()
	fake.SetAllError(ErrUnavailable)

	assertErr(t, fake.CreateService(ctx, tcpSpec()), ErrUnavailable)
	assertErr(t, fake.DeleteService(ctx, "relay-7"), ErrUnavailable)
	assertErr(t, fake.Ping(ctx), ErrUnavailable)
	if _, err := fake.GetService(ctx, "relay-7"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("GetService error = %v, want ErrUnavailable", err)
	}
	if _, err := fake.ListServices(ctx); !errors.Is(err, ErrUnavailable) {
		t.Errorf("ListServices error = %v, want ErrUnavailable", err)
	}

	fake.ClearErrors()
	if err := fake.Ping(ctx); err != nil {
		t.Fatalf("Ping after ClearErrors: %v", err)
	}
}

func TestFakeFailNext(t *testing.T) {
	fake := NewFake()
	ctx := context.Background()
	spec := tcpSpec()

	fake.FailNextCreate(ErrBind)
	assertErr(t, fake.CreateService(ctx, spec), ErrBind)
	if err := fake.CreateService(ctx, spec); err != nil {
		t.Fatalf("second CreateService: %v", err)
	}

	fake.FailNextDelete(ErrUnavailable)
	assertErr(t, fake.DeleteService(ctx, spec.Name), ErrUnavailable)
	if err := fake.DeleteService(ctx, spec.Name); err != nil {
		t.Fatalf("second DeleteService: %v", err)
	}

	// A persistent error wins and leaves the one-shot queued.
	fake.SetCreateError(ErrUnavailable)
	fake.FailNextCreate(ErrBind)
	assertErr(t, fake.CreateService(ctx, spec), ErrUnavailable)
	fake.SetCreateError(nil)
	assertErr(t, fake.CreateService(ctx, spec), ErrBind)
}

func TestFakeSeedAndForeignServices(t *testing.T) {
	fake := NewFake()
	ctx := context.Background()

	orphan := tcpSpec()
	orphan.Name = ServiceName(42)
	if err := fake.Seed(orphan); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	if err := fake.Seed(orphan); !errors.Is(err, ErrConflict) {
		t.Errorf("second Seed error = %v, want ErrConflict", err)
	}

	foreign := tcpSpec()
	foreign.Name = "someone-elses"
	assertErr(t, fake.Seed(foreign), ErrInvalid)
	fake.AddForeign("someone-elses")

	states, err := fake.ListServices(ctx)
	if err != nil {
		t.Fatalf("ListServices: %v", err)
	}
	if len(states) != 2 {
		t.Fatalf("got %d services, want 2", len(states))
	}

	owned := 0
	for _, state := range states {
		if OwnsName(state.Name) {
			owned++
		}
	}
	if owned != 1 {
		t.Errorf("OwnsName counted %d services, want 1 (the foreign one must stay out)", owned)
	}
}

func TestFakeSetListening(t *testing.T) {
	fake := NewFake()
	ctx := context.Background()
	spec := tcpSpec()

	if err := fake.CreateService(ctx, spec); err != nil {
		t.Fatalf("CreateService: %v", err)
	}

	fake.SetListening(spec.Name, false)
	state, err := fake.GetService(ctx, spec.Name)
	if err != nil {
		t.Fatalf("GetService: %v", err)
	}
	if state.Listening {
		t.Error("Listening = true after SetListening(false)")
	}
	if got := fake.Listening(); len(got) != 0 {
		t.Errorf("Listening() = %v, want none", got)
	}

	fake.SetListening(spec.Name, true)
	if got := fake.Listening(); len(got) != 1 {
		t.Errorf("Listening() = %v, want the service back", got)
	}

	fake.SetListening("relay-unknown", true) // must be ignored
}

func TestFakeResetCalls(t *testing.T) {
	fake := NewFake()
	ctx := context.Background()

	if err := fake.CreateService(ctx, tcpSpec()); err != nil {
		t.Fatalf("CreateService: %v", err)
	}
	fake.ResetCalls()
	if got := fake.Calls(); len(got) != 0 {
		t.Fatalf("Calls() = %+v after reset, want none", got)
	}

	if _, err := fake.GetService(ctx, "relay-7"); err != nil {
		t.Fatalf("GetService: %v", err)
	}
	if got := fake.Calls(); len(got) != 1 || got[0].Op != OpGet {
		t.Fatalf("Calls() = %+v, want one get", got)
	}
}

func TestFakeResetServicesAndDrop(t *testing.T) {
	fake := NewFake()
	ctx := context.Background()
	spec := tcpSpec()

	if err := fake.CreateService(ctx, spec); err != nil {
		t.Fatalf("CreateService: %v", err)
	}
	fake.ResetCalls()

	// A GOST restart leaves no listeners behind but must not look like a client
	// call, so the reconciler cannot mistake it for its own delete.
	fake.ResetServices()
	if got := fake.Services(); len(got) != 0 {
		t.Fatalf("Services() = %+v after ResetServices, want none", got)
	}
	if got := fake.Listening(); len(got) != 0 {
		t.Fatalf("Listening() = %v after ResetServices, want none", got)
	}
	if got := fake.Calls(); len(got) != 0 {
		t.Fatalf("Calls() = %+v, want none: an out-of-band change is not a client call", got)
	}

	// The reconciler can rebuild what the restart dropped.
	if err := fake.CreateService(ctx, spec); err != nil {
		t.Fatalf("CreateService after ResetServices: %v", err)
	}

	fake.ResetCalls()
	fake.DropService(spec.Name)
	if _, ok := fake.Service(spec.Name); ok {
		t.Fatal("service still exists after DropService")
	}
	if got := fake.Calls(); len(got) != 0 {
		t.Fatalf("Calls() = %+v, want none: DropService is out of band", got)
	}
}

func TestFakeZeroValue(t *testing.T) {
	var fake Fake
	ctx := context.Background()

	if err := fake.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if err := fake.CreateService(ctx, tcpSpec()); err != nil {
		t.Fatalf("CreateService: %v", err)
	}
	if got := fake.Listening(); len(got) != 1 {
		t.Errorf("Listening() = %v, want one service", got)
	}
}

func TestFakeConcurrentUse(t *testing.T) {
	fake := NewFake()
	ctx := context.Background()

	const workers = 16
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()

			spec := tcpSpec()
			spec.Name = ServiceName(int64(i))
			if err := fake.CreateService(ctx, spec); err != nil {
				t.Errorf("CreateService(%s): %v", spec.Name, err)
				return
			}
			if _, err := fake.ListServices(ctx); err != nil {
				t.Errorf("ListServices: %v", err)
			}
			if _, err := fake.GetService(ctx, spec.Name); err != nil {
				t.Errorf("GetService(%s): %v", spec.Name, err)
			}
			fake.SetListening(spec.Name, false)
			_ = fake.Listening()
			if err := fake.DeleteService(ctx, spec.Name); err != nil {
				t.Errorf("DeleteService(%s): %v", spec.Name, err)
			}
		}(i)
	}
	wg.Wait()

	if got := fake.Services(); len(got) != 0 {
		t.Errorf("Services() = %+v, want none after create/delete pairs", got)
	}
}

func TestFakeSetErrorPanicsOnUnknownOperation(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("SetError with an unknown operation must panic, not silently do nothing")
		}
	}()
	NewFake().SetError("nope", fmt.Errorf("boom"))
}
