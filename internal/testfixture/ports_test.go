package testfixture

import (
	"fmt"
	"net"
	"testing"
)

func TestFreePortIsBindableForTCPAndUDP(t *testing.T) {
	port := FreePort(t)

	if port <= 0 || port > 65535 {
		t.Fatalf("FreePort returned out-of-range port %d", port)
	}
	if reserved(port) {
		t.Fatalf("FreePort returned production pool port %d", port)
	}
	assertBindable(t, port)
}

func TestFreePortsAreDistinctBindableAndOutsidePool(t *testing.T) {
	const n = 8

	ports := FreePorts(t, n)
	if len(ports) != n {
		t.Fatalf("FreePorts(%d) returned %d ports: %v", n, len(ports), ports)
	}

	seen := make(map[int]bool, n)
	for _, port := range ports {
		if seen[port] {
			t.Errorf("FreePorts returned duplicate port %d", port)
		}
		seen[port] = true
		if reserved(port) {
			t.Errorf("FreePorts returned production pool port %d", port)
		}
		assertBindable(t, port)
	}
}

func TestFreePortsZeroReturnsNoPorts(t *testing.T) {
	if got := FreePorts(t, 0); len(got) != 0 {
		t.Errorf("FreePorts(0) = %v, want no ports", got)
	}
}

func TestReservedCoversTheProductionPoolOnly(t *testing.T) {
	for port := productionPoolMin; port <= productionPoolMax; port++ {
		if !reserved(port) {
			t.Errorf("port %d must be reserved", port)
		}
	}
	for _, port := range []int{1, 29999, productionPoolMin - 1, productionPoolMax + 1, 30021, 65535} {
		if reserved(port) {
			t.Errorf("port %d must not be reserved", port)
		}
	}
}

func assertBindable(t *testing.T, port int) {
	t.Helper()

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatalf("tcp bind %s: %v", addr, err)
	}
	defer func() { _ = ln.Close() }()

	pc, err := net.ListenPacket("udp4", addr)
	if err != nil {
		t.Fatalf("udp bind %s: %v", addr, err)
	}
	defer func() { _ = pc.Close() }()
}
