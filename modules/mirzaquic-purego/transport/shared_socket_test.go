//go:build linux && (amd64 || arm64)

package transport

import (
	"context"
	"errors"
	"mirzaquic/purego/recovery"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestSharedDestinationCID(t *testing.T) {
	k, ok := destinationCID(append([]byte{0x40}, []byte("12345678")...), 8)
	if !ok || string(k[:8]) != "12345678" {
		t.Fatal(k, ok)
	}
	long := append([]byte{0xc0, 0, 0, 0, 1, 8}, []byte("12345678")...)
	if x, ok := destinationCID(long, 8); !ok || x != k {
		t.Fatal(x, ok)
	}
	for _, b := range [][]byte{nil, {0}, {0x40}, {0xc0, 0, 0, 0, 1, 9}, {0xc0, 0, 0, 0, 1, 8, 1}} {
		if _, ok := destinationCID(b, 8); ok {
			t.Fatal("invalid CID accepted", b)
		}
	}
}

func TestSharedSocketDynamicConfirmedSessions(t *testing.T) {
	sock := udpSocket(t)
	start := time.Now()
	now := func() time.Duration { return time.Since(start) }
	loop, b, e := NewSharedLoop(sock, 12, true, true, false, now)
	if e != nil {
		t.Fatal(e)
	}
	defer loop.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cc, sc := certConfigs(t)
	type peer struct {
		c   *Loop
		q   *Session
		got chan string
	}
	makePeer := func() peer {
		c, s := udpSocket(t), udpSocket(t)
		cfgC, cfgS := establishConfig(cc), establishConfig(sc)
		got := make(chan string, 8)
		cfgS.Callbacks.Datagram = func(v []byte) { got <- string(v) }
		type result struct {
			l *Loop
			e error
		}
		ready := make(chan result, 1)
		go func() { l, _, e := Establish(ctx, s, netip.AddrPort{}, cfgS, now); ready <- result{l, e} }()
		cl, _, e := Establish(ctx, c, addrOf(s), cfgC, now)
		sr := <-ready
		if e != nil || sr.e != nil {
			if cl != nil {
				cl.Close()
			}
			if sr.l != nil {
				sr.l.Close()
			}
			t.Fatalf("establish: %v / %v", e, sr.e)
		}
		q := sr.l.q
		// Test-only handoff of completed TLS sessions to simulate stage 19's
		// admission. Production Attach never rewrites a path or swaps an IO.
		sr.l.ownsUnrunSession = false
		if e = sr.l.Close(); e != nil {
			t.Fatal(e)
		}
		q.s.e.io = b
		cl.q.s.peer = addrOf(sock)
		t.Cleanup(func() { cl.Close(); q.Close(nil) })
		return peer{cl, q, got}
	}
	p1, p2 := makePeer(), makePeer()
	var calls1, calls2 atomic.Uint64
	gone := make(chan error, 1)
	gone2 := make(chan error, 1)
	handle1, e := loop.Attach(p1.q, LoopHooks{Work: func(*Session, time.Duration) error { calls1.Add(1); return nil }, Closed: func(e error) { gone <- e }})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = loop.Attach(p1.q, LoopHooks{}); !errors.Is(e, recovery.ErrState) {
		t.Fatal("duplicate accepted", e)
	}
	done := make(chan error, 1)
	go func() { done <- loop.Run(ctx, LoopHooks{}) }()
	defer func() {
		cancel()
		if done != nil {
			<-done
		}
	}()
	deadline := time.Now().Add(time.Second)
	for calls1.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if calls1.Load() == 0 {
		t.Fatal("first attachment not scheduled")
	}
	handle2, e := loop.Attach(p2.q, LoopHooks{Work: func(*Session, time.Duration) error { calls2.Add(1); return nil }, Closed: func(e error) { gone2 <- e }})
	if e != nil {
		t.Fatal(e)
	}
	// Use real UDP clients; each retains the unsent suffix in its application.
	startClient := func(p peer, text string) chan error {
		done := make(chan error, 1)
		suffix := [][]byte{[]byte(text)}
		go func() {
			done <- p.c.Run(ctx, LoopHooks{Datagrams: func(q *Session, n time.Duration) (bool, SendResult, error) {
				if len(suffix) == 0 {
					return false, SendResult{}, nil
				}
				out, e := q.SendDatagrams(n, suffix)
				suffix = suffix[out.Accepted:]
				return len(suffix) > 0, out, e
			}})
		}()
		return done
	}
	d1, d2 := startClient(p1, "first"), startClient(p2, "second")
	defer func() { cancel(); <-d1; <-d2 }()
	for _, x := range []struct {
		p    peer
		want string
	}{{p1, "first"}, {p2, "second"}} {
		select {
		case v := <-x.p.got:
			if v != x.want {
				t.Fatal("misrouted", v)
			}
		case <-ctx.Done():
			t.Fatal("missing datagram", x.want)
		}
	}
	if e = handle1.Close(); e != nil {
		t.Fatal(e)
	}
	select {
	case e = <-gone:
		if !errors.Is(e, ErrSessionClosed) {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal("no close callback")
	}
	if e = handle1.Wake(); !errors.Is(e, ErrLoopClosed) {
		t.Fatal(e)
	}
	// Genuine ACK deadlines may still be outstanding; let them settle.
	time.Sleep(80 * time.Millisecond)
	before := calls2.Load()
	time.Sleep(40 * time.Millisecond)
	if calls2.Load() != before {
		t.Fatal("idle shared socket polled session")
	}
	if e = handle2.Wake(); e != nil {
		t.Fatal(e)
	}
	deadline = time.Now().Add(time.Second)
	for calls2.Load() == before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if calls2.Load() != before+1 {
		t.Fatal("targeted wake missing")
	}
	if e = handle2.Close(); e != nil {
		t.Fatal(e)
	}
	select {
	case e = <-gone2:
		if !errors.Is(e, ErrSessionClosed) {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal("second close callback missing")
	}
	select {
	case e = <-done:
		done = nil
		t.Fatal("empty shared loop exited", e)
	case <-time.After(20 * time.Millisecond):
	}
	cancel()
	e = <-done
	done = nil
	if !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if b.Stats().ReceivedPackets < 2 {
		t.Fatal("shared batch did not receive both sessions")
	}
}
