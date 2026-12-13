//go:build linux && (amd64 || arm64)

package transport

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSharedClientTwoTLSConnections(t *testing.T) {
	server, client := udpSocket(t), udpSocket(t)
	cc, sc := certConfigs(t)
	start := time.Now()
	now := func() time.Duration { return time.Since(start) }
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	received := make(chan string, 8)
	accepted := make(chan HandshakeInfo, 4)
	sl, e := NewServerLoop(server, ServerSettings{Establish: establishConfig(sc), MaxConnections: 4, Accepted: func(info HandshakeInfo, _ *SharedSession) (SessionCallbacks, LoopHooks, error) {
		accepted <- info
		return SessionCallbacks{Datagram: func(b []byte) { received <- string(b) }}, LoopHooks{}, nil
	}}, now)
	if e != nil {
		t.Fatal(e)
	}
	defer sl.Close()
	cl, e := NewClientLoop(client, ClientSettings{MaxConnections: 2, GSO: true, GRO: true}, now)
	if e != nil {
		t.Fatal(e)
	}
	defer cl.Close()
	connected := make(chan HandshakeInfo, 4)
	closed := make(chan error, 4)
	dial := func(payload string) (*SharedSession, error) {
		suffix := [][]byte{[]byte(payload)}
		return cl.Dial(addrOf(server), establishConfig(cc), LoopHooks{
			Closed: func(e error) { closed <- e },
			Datagrams: func(q *Session, at time.Duration) (bool, SendResult, error) {
				if len(suffix) == 0 {
					return false, SendResult{}, nil
				}
				out, e := q.SendDatagrams(at, suffix)
				suffix = suffix[out.Accepted:]
				return len(suffix) > 0, out, e
			},
		}, func(info HandshakeInfo, _ *SharedSession) error { connected <- info; return nil })
	}
	a, e := dial("one")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = dial("two"); e != nil {
		t.Fatal(e)
	}
	if _, e = dial("overflow"); !errors.Is(e, ErrConnectionLimit) {
		t.Fatal("limit", e)
	}
	sd, cd := make(chan error, 1), make(chan error, 1)
	go func() { sd <- sl.Run(ctx, LoopHooks{}) }()
	go func() { cd <- cl.Run(ctx, LoopHooks{}) }()
	defer func() { cancel(); <-sd; <-cd }()
	seen := map[string]bool{}
	for len(seen) < 2 {
		select {
		case s := <-received:
			seen[s] = true
		case <-ctx.Done():
			t.Fatal("transfer timeout", seen)
		}
	}
	if !seen["one"] || !seen["two"] {
		t.Fatal(seen)
	}
	cids := map[string]bool{}
	for i := 0; i < 2; i++ {
		select {
		case info := <-accepted:
			if info.Peer != addrOf(client) {
				t.Fatal("not a shared client socket", info.Peer)
			}
			cids[string(info.RemoteCID)] = true
		case <-ctx.Done():
			t.Fatal("accept timeout")
		}
	}
	if len(cids) != 2 {
		t.Fatal("CID reuse")
	}
	for i := 0; i < 2; i++ {
		select {
		case <-connected:
		case <-ctx.Done():
			t.Fatal("connect timeout")
		}
	}
	if e = a.Close(); e != nil {
		t.Fatal(e)
	}
	select {
	case e = <-closed:
		if !errors.Is(e, ErrSessionClosed) {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal("close timeout")
	}
	if _, e = dial("three"); e != nil {
		t.Fatal("slot was not released", e)
	}
	select {
	case s := <-received:
		if s != "three" {
			t.Fatal(s)
		}
	case <-ctx.Done():
		t.Fatal("redial timeout")
	}
}

func TestSharedClientCloseBeforeRun(t *testing.T) {
	client, server := udpSocket(t), udpSocket(t)
	cc, _ := certConfigs(t)
	start := time.Now()
	now := func() time.Duration { return time.Since(start) }
	l, e := NewClientLoop(client, ClientSettings{MaxConnections: 1}, now)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	closed := 0
	h, e := l.Dial(addrOf(server), establishConfig(cc), LoopHooks{Closed: func(e error) {
		if !errors.Is(e, ErrLoopClosed) {
			t.Error(e)
		}
		closed++
	}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = l.Close(); e != nil {
		t.Fatal(e)
	}
	if closed != 1 {
		t.Fatal("close callback", closed)
	}
	if e = h.Wake(); !errors.Is(e, ErrLoopClosed) {
		t.Fatal(e)
	}
}
