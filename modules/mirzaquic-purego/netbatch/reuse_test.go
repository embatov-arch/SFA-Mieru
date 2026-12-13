//go:build linux && (amd64 || arm64)

package netbatch

import (
	"errors"
	"net"
	"syscall"
	"testing"
)

func TestBatchHotPathAllocations(t *testing.T) {
	s, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	c, e := net.DialUDP("udp4", nil, s.LocalAddr().(*net.UDPAddr))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	tx, _, e := New(c, true, false)
	if e != nil {
		t.Fatal(e)
	}
	rx, _, e := New(s, false, true)
	if e != nil {
		t.Fatal(e)
	}
	packet := []Packet{{Data: make([]byte, 1100)}}
	got := 0
	consume := func(p Packet) {
		if len(p.Data) != 1100 {
			t.Fatal("payload length")
		}
		got++
	}
	alloc := testing.AllocsPerRun(1000, func() {
		n, e := tx.TrySend(packet)
		if e != nil || n != 1 {
			t.Fatalf("send %d %v", n, e)
		}
		n, e = rx.TryReceive(consume)
		if e != nil || n != 1 {
			t.Fatalf("receive %d %v", n, e)
		}
	})
	t.Logf("hot send+receive allocs/op=%.3f packets=%d", alloc, got)
	if alloc > 0 {
		t.Fatalf("unexpected hot path allocations: %.3f", alloc)
	}
	_, e = rx.TryReceive(consume)
	if !errors.Is(e, syscall.EAGAIN) {
		t.Fatalf("empty receive: %v", e)
	}
	c.Close()
	if n, e := tx.TrySend(packet); e == nil || n != 0 {
		t.Fatalf("closed socket send: %d %v", n, e)
	}
}
