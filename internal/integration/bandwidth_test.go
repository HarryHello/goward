package integration

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"goward/internal/store"
)

func TestAccountBandwidthSharedByTCPAndUDP(t *testing.T) {
	e := newEnv(t)
	if err := e.st.SetUserLimits(e.ctx, e.admin, e.friend.UserID, 5, 10, 1); err != nil {
		t.Fatal(err)
	}
	create := func(actor store.Actor, target store.Target) store.Rule {
		t.Helper()
		rule, err := e.st.CreateChannel(e.ctx, actor, store.NewChannel{
			Destination: target.Addr(), Protocol: target.Protocol, Start: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return rule
	}
	tcp := create(e.friend, e.tcpTarget)
	udp := create(e.friend, e.udpTarget)
	control := create(e.admin, e.tcpTarget)
	e.reconcile()
	waitFor(t, "listeners with account limits", func() bool {
		e.reconcile()
		return e.view(tcp.ID).Actual == store.ActualListening &&
			e.view(udp.ID).Actual == store.ActualListening
	})

	type result struct {
		protocol string
		elapsed  time.Duration
		err      error
	}
	start := make(chan struct{})
	results := make(chan result, 3)
	for _, sample := range []struct {
		label, protocol, addr string
		size                  int
	}{
		{"limited TCP", "tcp", entry(tcp), 256 * 1024},
		{"limited UDP", "udp", entry(udp), 256 * 1024},
		{"separate account", "tcp", entry(control), 512 * 1024},
	} {
		go func() {
			<-start
			begin := time.Now()
			err := echoBytes(sample.protocol, sample.addr, sample.size)
			results <- result{sample.label, time.Since(begin), err}
		}()
	}
	close(start)
	var shared time.Duration
	for range 3 {
		got := <-results
		if got.err != nil {
			t.Errorf("%s: %v", got.protocol, got.err)
		}
		t.Logf("%s completed in %.2fs", got.protocol, got.elapsed.Seconds())
		if got.protocol == "separate account" {
			if got.elapsed >= 2*time.Second {
				t.Errorf("unlimited account was unexpectedly slowed down: %s", got.elapsed)
			}
			continue
		}
		shared = max(shared, got.elapsed)
	}
	// The combined 512 KiB needs ~3.2 seconds at 125,000 bytes/sec
	// after the initial burst. Separate buckets would take ~1.1 seconds
	// each and complete concurrently.
	if shared < 2700*time.Millisecond {
		t.Errorf("TCP and UDP did not share the account's 1 Mbps cap: %s", shared)
	}
}

func TestChangingAnActiveAccountsBandwidthKeepsItsEntryPort(t *testing.T) {
	e := newEnv(t)
	rule, err := e.st.CreateChannel(e.ctx, e.friend, store.NewChannel{
		Destination: e.tcpTarget.Addr(), Protocol: "tcp", Start: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.reconcile()
	addr := entry(rule)
	for _, sample := range []struct {
		rate    int
		limited bool
	}{{1, true}, {0, false}} {
		if err := e.st.SetUserLimits(e.ctx, e.admin, e.friend.UserID, 5, 10, sample.rate); err != nil {
			t.Fatal(err)
		}
		e.reconcile()
		begin := time.Now()
		if err := echoBytes("tcp", addr, 256*1024); err != nil {
			t.Fatalf("old entry after changing the rate to %d Mbps: %v", sample.rate, err)
		}
		elapsed := time.Since(begin)
		if sample.limited && elapsed < 850*time.Millisecond {
			t.Fatalf("active rule did not pick up the new bandwidth limit: %s", elapsed)
		}
		if !sample.limited && elapsed > 850*time.Millisecond {
			t.Fatalf("new connections are still capped after removing the limit: %s", elapsed)
		}
	}
}

func echoBytes(protocol, addr string, size int) error {
	conn, err := net.DialTimeout(protocol, addr, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		return err
	}
	chunkSize := 1024
	if protocol == "tcp" {
		chunkSize = 16 * 1024
	}
	payload := bytes.Repeat([]byte{0xa5}, chunkSize)
	buf := make([]byte, chunkSize)
	for remaining := size; remaining > 0; remaining -= chunkSize {
		chunk := payload[:min(remaining, chunkSize)]
		if _, err := conn.Write(chunk); err != nil {
			return err
		}
		got := buf[:len(chunk)]
		if _, err := io.ReadFull(conn, got); err != nil {
			return err
		}
		if !bytes.Equal(got, chunk) {
			return fmt.Errorf("echo response differs from what was sent")
		}
	}
	return nil
}
