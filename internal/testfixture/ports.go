package testfixture

import (
	"fmt"
	"net"
	"testing"
)

// The production forwarding pool. Fixtures must never bind these ports, so a
// local test run can neither collide with nor impersonate a real relay.
const (
	productionPoolMin = 30000
	productionPoolMax = 30019

	// maxPortAttempts bounds the search for free ports before the test fails.
	maxPortAttempts = 512
)

// FreePort returns a loopback port that was free for both TCP and UDP when it
// was checked and that lies outside the production pool.
func FreePort(t testing.TB) int {
	t.Helper()
	return FreePorts(t, 1)[0]
}

// FreePorts returns n distinct ports that were free for both TCP and UDP on
// loopback when they were checked, none of them inside the production pool.
//
// A port is verified by binding it for TCP and for UDP and closing both again,
// so it is only known to be free at that instant: bind it promptly.
func FreePorts(t testing.TB, n int) []int {
	t.Helper()
	if n < 0 {
		t.Fatalf("testfixture: FreePorts(%d): negative count", n)
	}
	if n == 0 {
		return nil
	}

	ports := make([]int, 0, n)
	seen := make(map[int]struct{}, n)
	for attempts := 0; len(ports) < n; attempts++ {
		if attempts >= maxPortAttempts {
			t.Fatalf("testfixture: FreePorts(%d): found only %d free loopback ports outside %d-%d after %d attempts",
				n, len(ports), productionPoolMin, productionPoolMax, attempts)
		}
		port, ok := freePortQuiet()
		if !ok {
			continue
		}
		if _, dup := seen[port]; dup {
			continue
		}
		seen[port] = struct{}{}
		ports = append(ports, port)
	}
	return ports
}

// reserved reports whether port belongs to the production forwarding pool.
func reserved(port int) bool {
	return port >= productionPoolMin && port <= productionPoolMax
}

// freePortQuiet returns a loopback port that is free for both TCP and UDP and
// outside the production pool, without needing a testing.TB.
func freePortQuiet() (int, bool) {
	for attempt := 0; attempt < maxPortAttempts; attempt++ {
		port, err := candidatePort()
		if err != nil || reserved(port) || !portFree(port) {
			continue
		}
		return port, true
	}
	return 0, false
}

// candidatePort asks the OS for an ephemeral loopback TCP port.
func candidatePort() (int, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// portFree reports whether port can be bound on loopback for both TCP and UDP.
func portFree(port int) bool {
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return false
	}
	defer func() { _ = ln.Close() }()

	pc, err := net.ListenPacket("udp4", addr)
	if err != nil {
		return false
	}
	_ = pc.Close()
	return true
}
