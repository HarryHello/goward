package testfixture_test

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"goward/internal/testfixture"
)

// ioTimeout bounds every blocking read or write in these tests.
const ioTimeout = 5 * time.Second

func dialTCP(t *testing.T, addr string) net.Conn {
	t.Helper()

	conn, err := net.DialTimeout("tcp4", addr, ioTimeout)
	if err != nil {
		t.Fatalf("dial tcp %s: %v", addr, err)
	}
	return conn
}

// dialTCPEventually retries until the listener accepts, which covers the short
// window between creating a GOST service and its listener being bound.
func dialTCPEventually(t *testing.T, addr string) net.Conn {
	t.Helper()

	deadline := time.Now().Add(ioTimeout)
	var lastErr error
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp4", addr, time.Second)
		if err == nil {
			return conn
		}
		lastErr = err
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("dial tcp %s: %v", addr, lastErr)
	return nil
}

func dialUDP(t *testing.T, addr string) *net.UDPConn {
	t.Helper()

	conn, err := net.Dial("udp4", addr)
	if err != nil {
		t.Fatalf("dial udp %s: %v", addr, err)
	}
	udp, ok := conn.(*net.UDPConn)
	if !ok {
		t.Fatalf("dial udp %s: got %T, want *net.UDPConn", addr, conn)
	}
	return udp
}

func tcpRoundTrip(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()

	if err := conn.SetDeadline(time.Now().Add(ioTimeout)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write %d bytes: %v", len(payload), err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read %d bytes: %v", len(payload), err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %q, want %q", got, payload)
	}
}

func udpRoundTrip(t *testing.T, conn *net.UDPConn, payload []byte) {
	t.Helper()

	if err := udpExchange(conn, payload, ioTimeout); err != nil {
		t.Fatalf("udp round trip %q: %v", payload, err)
	}
}

// udpExchange sends payload and waits for the echo. It returns an error
// instead of failing the test so that callers can retry.
func udpExchange(conn *net.UDPConn, payload []byte, timeout time.Duration) error {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return fmt.Errorf("set deadline: %w", err)
	}
	if _, err := conn.Write(payload); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return fmt.Errorf("read: %w", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		return fmt.Errorf("echo mismatch: got %q, want %q", buf[:n], payload)
	}
	return nil
}

// udpRoundTripRetry tolerates the datagram loss GOST may cause while it
// establishes a UDP session.
func udpRoundTripRetry(t *testing.T, conn *net.UDPConn, payload []byte, attempts int) {
	t.Helper()

	var lastErr error
	for i := 0; i < attempts; i++ {
		if err := udpExchange(conn, payload, 500*time.Millisecond); err != nil {
			lastErr = err
			continue
		}
		return
	}
	t.Fatalf("no echo for %q after %d attempts: %v", payload, attempts, lastErr)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestTCPEchoRoundTrip(t *testing.T) {
	echo := testfixture.StartTCPEcho(t)

	host, port, err := net.SplitHostPort(echo.Addr())
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", echo.Addr(), err)
	}
	if host != "127.0.0.1" {
		t.Fatalf("echo listens on %s, want 127.0.0.1", host)
	}
	if port == "0" {
		t.Fatalf("echo reports an unassigned port: %q", echo.Addr())
	}

	conn := dialTCP(t, echo.Addr())
	defer func() { _ = conn.Close() }()

	tcpRoundTrip(t, conn, []byte("hello goward"))
	tcpRoundTrip(t, conn, bytes.Repeat([]byte{0xAB}, 4096))

	waitFor(t, "one open connection", func() bool { return echo.Conns() == 1 })
	waitFor(t, "one accepted connection", func() bool { return echo.TotalConns() == 1 })
}

func TestTCPEchoConcurrentConnections(t *testing.T) {
	echo := testfixture.StartTCPEcho(t)

	const n = 8
	conns := make([]net.Conn, 0, n)
	for i := 0; i < n; i++ {
		conns = append(conns, dialTCP(t, echo.Addr()))
	}
	t.Cleanup(func() {
		for _, conn := range conns {
			_ = conn.Close()
		}
	})

	// All n connections are open at the same time before any of them is used.
	waitFor(t, "all connections open", func() bool { return echo.Conns() == n })

	errs := make([]error, n)
	var wg sync.WaitGroup
	for i, conn := range conns {
		wg.Add(1)
		go func(i int, conn net.Conn) {
			defer wg.Done()

			payload := []byte(fmt.Sprintf("conn-%d-%s", i, bytes.Repeat([]byte("x"), 512)))
			if err := conn.SetDeadline(time.Now().Add(ioTimeout)); err != nil {
				errs[i] = fmt.Errorf("set deadline: %w", err)
				return
			}
			if _, err := conn.Write(payload); err != nil {
				errs[i] = fmt.Errorf("write: %w", err)
				return
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				errs[i] = fmt.Errorf("read: %w", err)
				return
			}
			if !bytes.Equal(got, payload) {
				errs[i] = fmt.Errorf("echo mismatch: got %q, want %q", got, payload)
			}
		}(i, conn)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("connection %d: %v", i, err)
		}
	}

	waitFor(t, "all connections accepted", func() bool { return echo.TotalConns() == n })

	for _, conn := range conns {
		_ = conn.Close()
	}
	waitFor(t, "connections drained", func() bool { return echo.Conns() == 0 })
}

func TestTCPEchoCloseIsIdempotent(t *testing.T) {
	echo := testfixture.StartTCPEcho(t)

	if err := echo.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := echo.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if conn, err := net.DialTimeout("tcp4", echo.Addr(), 500*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("echo %s still accepts connections after Close", echo.Addr())
	}
}

func TestUDPEchoManyDatagramsFromOneSource(t *testing.T) {
	echo := testfixture.StartUDPEcho(t)

	host, _, err := net.SplitHostPort(echo.Addr())
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", echo.Addr(), err)
	}
	if host != "127.0.0.1" {
		t.Fatalf("echo listens on %s, want 127.0.0.1", host)
	}

	conn := dialUDP(t, echo.Addr())
	defer func() { _ = conn.Close() }()

	const datagrams = 5
	for i := 0; i < datagrams; i++ {
		udpRoundTrip(t, conn, []byte(fmt.Sprintf("datagram-%d", i)))
	}

	waitFor(t, "all datagrams echoed", func() bool { return echo.Packets() == datagrams })
}

func TestUDPEchoTwoSources(t *testing.T) {
	echo := testfixture.StartUDPEcho(t)

	first := dialUDP(t, echo.Addr())
	defer func() { _ = first.Close() }()
	second := dialUDP(t, echo.Addr())
	defer func() { _ = second.Close() }()

	if first.LocalAddr().String() == second.LocalAddr().String() {
		t.Fatalf("both sources share local address %s", first.LocalAddr())
	}

	// Interleaved datagrams: a payload mismatch would prove the reply went to
	// the wrong source.
	udpRoundTrip(t, first, []byte("from-first-1"))
	udpRoundTrip(t, second, []byte("from-second-1"))
	udpRoundTrip(t, first, []byte("from-first-2"))
	udpRoundTrip(t, second, []byte("from-second-2"))

	waitFor(t, "all datagrams echoed", func() bool { return echo.Packets() == 4 })
}
