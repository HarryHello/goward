package testfixture

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

// maxUDPDatagram is large enough for any UDP payload a test can send.
const maxUDPDatagram = 65535

// TCPEcho is a loopback TCP server that echoes every byte it receives back to
// the sender. It serves any number of concurrent connections.
type TCPEcho struct {
	ln   net.Listener
	addr string

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool

	open  atomic.Int64
	total atomic.Int64

	handlers   sync.WaitGroup
	acceptDone chan struct{}
	closeOnce  sync.Once
	closeErr   error
}

// StartTCPEcho starts a TCP echo server on 127.0.0.1 with an OS-assigned port.
// The server is shut down when the test finishes.
func StartTCPEcho(t testing.TB) *TCPEcho {
	t.Helper()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("testfixture: listen tcp on 127.0.0.1:0: %v", err)
	}

	e := &TCPEcho{
		ln:         ln,
		addr:       ln.Addr().String(),
		conns:      make(map[net.Conn]struct{}),
		acceptDone: make(chan struct{}),
	}
	go e.acceptLoop()
	t.Cleanup(func() { _ = e.Close() })
	return e
}

// Addr returns the listening address as host:port.
func (e *TCPEcho) Addr() string { return e.addr }

// Conns returns the number of connections that are open right now.
func (e *TCPEcho) Conns() int { return int(e.open.Load()) }

// TotalConns returns the number of connections accepted since the server
// started, including the ones that are already closed.
func (e *TCPEcho) TotalConns() int { return int(e.total.Load()) }

// Close stops the listener, drops the open connections and waits for every
// handler to finish. It is idempotent.
func (e *TCPEcho) Close() error {
	e.closeOnce.Do(func() {
		e.mu.Lock()
		e.closed = true
		live := make([]net.Conn, 0, len(e.conns))
		for c := range e.conns {
			live = append(live, c)
		}
		e.mu.Unlock()

		e.closeErr = e.ln.Close()
		<-e.acceptDone
		for _, c := range live {
			_ = c.Close()
		}
		e.handlers.Wait()
	})
	return e.closeErr
}

func (e *TCPEcho) acceptLoop() {
	defer close(e.acceptDone)
	for {
		conn, err := e.ln.Accept()
		if err != nil {
			return
		}
		e.total.Add(1)
		if !e.track(conn) {
			_ = conn.Close()
			continue
		}
		e.open.Add(1)
		e.handlers.Add(1)
		go e.handle(conn)
	}
}

// track registers conn for shutdown. It reports false once Close has run, so
// a connection accepted in the same instant is closed instead of leaked.
func (e *TCPEcho) track(conn net.Conn) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return false
	}
	e.conns[conn] = struct{}{}
	return true
}

func (e *TCPEcho) handle(conn net.Conn) {
	defer e.handlers.Done()
	defer func() {
		e.mu.Lock()
		delete(e.conns, conn)
		e.mu.Unlock()
		e.open.Add(-1)
		_ = conn.Close()
	}()

	// Copying the connection into itself echoes every byte back.
	_, _ = io.Copy(conn, conn)
}

// UDPEcho is a loopback UDP server that echoes every datagram back to the
// address it came from. It serves any number of sources.
type UDPEcho struct {
	conn *net.UDPConn
	addr string

	packets atomic.Int64

	done      chan struct{}
	closeOnce sync.Once
	closeErr  error
}

// StartUDPEcho starts a UDP echo server on 127.0.0.1 with an OS-assigned port.
// The server is shut down when the test finishes.
func StartUDPEcho(t testing.TB) *UDPEcho {
	t.Helper()

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("testfixture: listen udp on 127.0.0.1:0: %v", err)
	}

	u := &UDPEcho{
		conn: conn,
		addr: conn.LocalAddr().String(),
		done: make(chan struct{}),
	}
	go u.loop()
	t.Cleanup(func() { _ = u.Close() })
	return u
}

// Addr returns the listening address as host:port.
func (u *UDPEcho) Addr() string { return u.addr }

// Packets returns the number of datagrams echoed back since the server
// started.
func (u *UDPEcho) Packets() int { return int(u.packets.Load()) }

// Close stops the server and waits for its read loop to finish. It is
// idempotent.
func (u *UDPEcho) Close() error {
	u.closeOnce.Do(func() {
		u.closeErr = u.conn.Close()
		<-u.done
	})
	return u.closeErr
}

func (u *UDPEcho) loop() {
	defer close(u.done)

	buf := make([]byte, maxUDPDatagram)
	for {
		n, src, err := u.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if _, err := u.conn.WriteToUDP(buf[:n], src); err != nil {
			// The socket is still usable; only this reply was lost.
			continue
		}
		u.packets.Add(1)
	}
}
