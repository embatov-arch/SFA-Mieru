//go:build linux && (amd64 || arm64)

package transport

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestSharedServerTwoTLSClients(t *testing.T) {
	server := udpSocket(t)
	cc, sc := certConfigs(t)
	start := time.Now()
	now := func() time.Duration { return time.Since(start) }
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	received := make(chan string, 8)
	accepted := make(chan HandshakeInfo, 4)
	l, e := NewServerLoop(server, ServerSettings{Establish: establishConfig(sc), MaxConnections: 2, Accepted: func(info HandshakeInfo, _ *SharedSession) (SessionCallbacks, LoopHooks, error) {
		accepted <- info
		return SessionCallbacks{Datagram: func(b []byte) { received <- string(b) }}, LoopHooks{}, nil
	}}, now)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	done := make(chan error, 1)
	go func() { done <- l.Run(ctx, LoopHooks{}) }()
	defer func() {
		cancel()
		if done != nil {
			<-done
		}
	}()
	clients := make([]*Loop, 0, 2)
	defer func() {
		for _, c := range clients {
			c.Close()
		}
	}()
	for i := 0; i < 2; i++ {
		sock := udpSocket(t)
		cl, _, e := Establish(ctx, sock, addrOf(server), establishConfig(cc), now)
		if e != nil {
			t.Fatal(e)
		}
		clients = append(clients, cl)
	}
	for i := 0; i < 2; i++ {
		select {
		case <-accepted:
		case <-ctx.Done():
			t.Fatal("missing accepted connection")
		}
	}
	cdone := make(chan error, 2)
	started := 0
	defer func() {
		cancel()
		for i := 0; i < started; i++ {
			<-cdone
		}
	}()
	for i, cl := range clients {
		payload := []byte{byte('a' + i)}
		go func(cl *Loop, p []byte) {
			cdone <- cl.Run(ctx, LoopHooks{Datagrams: func(q *Session, now time.Duration) (bool, SendResult, error) {
				if p == nil {
					return false, SendResult{}, nil
				}
				out, e := q.SendDatagrams(now, [][]byte{p})
				if out.Accepted == 1 {
					p = nil
				}
				return p != nil, out, e
			}})
		}(cl, payload)
		started++
	}
	seen := map[string]bool{}
	for len(seen) < 2 {
		select {
		case b := <-received:
			seen[b] = true
		case <-ctx.Done():
			t.Fatal("missing shared-server DATAGRAM", seen)
		}
	}
	if !seen["a"] || !seen["b"] {
		t.Fatal(seen)
	}
	// A third client is not admitted while both slots are occupied.
	third := udpSocket(t)
	cfg := establishConfig(cc)
	cfg.Timeout = 80 * time.Millisecond
	cl, _, e := Establish(ctx, third, addrOf(server), cfg, now)
	if cl != nil {
		cl.Close()
	}
	if !errors.Is(e, ErrHandshakeTimeout) {
		t.Fatalf("connection cap: %v", e)
	}
	cancel()
	e = <-done
	done = nil
	if !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}

func TestInitialRoutePeerAndLength(t *testing.T) {
	// Keep distinct original CIDs (including trailing zeroes) and peer paths.
	a := initialRoute{n: 8, peer: netip.MustParseAddrPort("127.0.0.1:1")}
	b := a
	b.n = 9
	c := a
	c.peer = netip.MustParseAddrPort("127.0.0.1:2")
	if a == b || a == c {
		t.Fatal("initial alias collision")
	}
}
