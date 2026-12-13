//go:build linux && (amd64 || arm64)

package transport

import (
	"errors"
	"mirzaquic/purego/congestion"
	"mirzaquic/purego/netbatch"
	"mirzaquic/purego/recovery"
	"mirzaquic/purego/wire"
	"net"
	"syscall"
	"testing"
	"time"
)

type fakeIO struct {
	limit, calls int
	err          error
}

func (f *fakeIO) TrySend(p []netbatch.Packet) (int, error) {
	f.calls++
	return min(f.limit, len(p)), f.err
}
func (f *fakeIO) TryReceive(func(netbatch.Packet)) (int, error) { return 0, syscall.EAGAIN }
func settings() congestion.Settings {
	return congestion.Settings{Algorithm: congestion.RenoAlgorithm, Payload: 1200}
}
func packets(n int) []Datagram {
	p := make([]Datagram, n)
	for i := range p {
		p[i] = Datagram{UDP: netbatch.Packet{Data: make([]byte, 1200)}, Space: recovery.Application, Meta: recovery.Packet{Number: uint64(i), AckEliciting: true, InFlight: true}}
	}
	return p
}
func TestPartialSendAndPacing(t *testing.T) {
	f := &fakeIO{limit: 2}
	e, err := New(f, 100*time.Millisecond, 0, settings())
	if err != nil {
		t.Fatal(err)
	}
	p := packets(5)
	r, err := e.Send(0, p)
	if err != nil || r.Accepted != 2 || r.Blocked != SocketBackpressure || e.Flight() != 2400 {
		t.Fatal(r, err, e.Flight())
	}
	if pn, ok := e.NextNumber(recovery.Application); !ok || pn != 2 {
		t.Fatal(pn, ok)
	}
	at := e.Deadline(true, true)
	if at <= 0 || at >= recovery.NoTime {
		t.Fatal(at)
	}
	r, err = e.Send(0, p[2:])
	if err != nil || r.Accepted != 0 || r.Blocked != PacingDeadline || f.calls != 1 {
		t.Fatal(r, err, f.calls)
	}
	f.limit = 0
	f.err = syscall.EAGAIN
	r, err = e.Send(at, p[2:])
	if !errors.Is(err, syscall.EAGAIN) || r.Accepted != 0 || e.Flight() != 2400 {
		t.Fatal(r, err, e.Flight())
	}
	f.limit = 10
	f.err = nil
	r, err = e.Send(at, p[2:])
	if err != nil || r.Accepted != 3 || e.Flight() != 6000 {
		t.Fatal(r, err, e.Flight())
	}
	a, err := e.Ack(recovery.Application, wire.AckFrame{Largest: 4, FirstRange: 4}, at+100*time.Millisecond, 0, true, true, nil)
	if err != nil || a.DeliveredBytes != 6000 || e.Flight() != 0 || e.Window() != 18000 {
		t.Fatal(a, err, e.Flight(), e.Window())
	}
}
func TestWindowProbeAndInvalidBatch(t *testing.T) {
	f := &fakeIO{limit: 64}
	e, err := New(f, 100*time.Millisecond, 0, settings())
	if err != nil {
		t.Fatal(err)
	}
	p := packets(12)
	p[2].Meta.Number = 9
	if _, err = e.Send(0, p); err == nil || f.calls != 0 || e.Flight() != 0 {
		t.Fatal(err, f.calls, e.Flight())
	}
	p[2].Meta.Number = 2
	r, err := e.Send(0, p)
	if err != nil || r.Accepted != 10 || r.Blocked != CongestionWindow || e.Flight() != 12000 {
		t.Fatal(r, err, e.Flight())
	}
	r, err = e.Send(e.Deadline(true, true), p[10:])
	if err != nil || r.Accepted != 0 || r.Blocked != CongestionWindow {
		t.Fatal(r, err)
	}
	timer := e.Timer(true)
	if timer.Kind != recovery.PTOTimer {
		t.Fatal(timer)
	}
	e.ProbeScheduled()
	r, err = e.SendProbe(timer.At, p[10:])
	if err != nil || r.Accepted != 2 || e.Flight() != 14400 {
		t.Fatal(r, err, e.Flight())
	}
	if e.Timer(true).At <= timer.At {
		t.Fatal(e.Timer(true))
	}
}
func TestUDPProtectedBatchACK(t *testing.T) {
	s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, err := net.DialUDP("udp4", nil, s.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	e, b, _, err := NewUDP(c, true, true, 100*time.Millisecond, 0, settings())
	if err != nil {
		t.Fatal(err)
	}
	srv, _, err := netbatch.New(s, true, true)
	if err != nil {
		t.Fatal(err)
	}
	// Preinstalled test keys: this exercises wire protection, batch UDP and
	// feedback together, not handshake or production key management.
	cs, ss := wire.InitialSecrets([]byte("testcid!"))
	tx, _ := wire.NewKeys(wire.AES128GCM, cs)
	rx, _ := wire.NewKeys(wire.AES128GCM, cs)
	stx, _ := wire.NewKeys(wire.AES128GCM, ss)
	crx, _ := wire.NewKeys(wire.AES128GCM, ss)
	cid := []byte("testcid!")
	p := packets(8)
	for i := range p {
		plain := make([]byte, 1200-16-1-len(cid)-1)
		plain[0] = 1
		v, off, err := wire.AppendHeader(make([]byte, 0, 1200), wire.Short, cid, nil, nil, uint64(i), 1, len(plain))
		if err != nil {
			t.Fatal(err)
		}
		v = append(v, plain...)
		v, err = tx.Seal(v, off, uint64(i))
		if err != nil {
			t.Fatal(err)
		}
		p[i].UDP.Data = v
	}
	r, err := e.Send(0, p)
	if err != nil || r.Accepted != len(p) {
		t.Fatal(r, err)
	}
	var seen uint64
	var peer netbatch.Packet
	deadline := time.Now().Add(time.Second)
	for seen != 255 && time.Now().Before(deadline) {
		_, err = srv.TryReceive(func(d netbatch.Packet) {
			h, err := wire.ParseHeader(d.Data, len(cid))
			if err != nil {
				t.Fatal(err)
			}
			pl, pn, err := rx.Open(d.Data, h.PNOffset, 7)
			if err != nil || len(pl) == 0 || pl[0] != 1 || pn >= 8 {
				t.Fatal(err, pn)
			}
			seen |= 1 << pn
			peer.Peer = d.Peer
		})
		if err != nil && !errors.Is(err, syscall.EAGAIN) {
			t.Fatal(err)
		}
		if seen != 255 {
			time.Sleep(time.Millisecond)
		}
	}
	if seen != 255 {
		t.Fatal(seen)
	}
	plain, err := wire.AppendAck(make([]byte, 0, 64), 0, []wire.AckRange{{Smallest: 0, Largest: 7}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	v, off, err := wire.AppendHeader(make([]byte, 0, 128), wire.Short, cid, nil, nil, 0, 1, len(plain))
	if err != nil {
		t.Fatal(err)
	}
	v = append(v, plain...)
	v, err = stx.Seal(v, off, 0)
	if err != nil {
		t.Fatal(err)
	}
	peer.Data = v
	if n, err := srv.TrySend([]netbatch.Packet{peer}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	got := false
	deadline = time.Now().Add(time.Second)
	for !got && time.Now().Before(deadline) {
		_, err = e.Receive(func(d netbatch.Packet) {
			h, err := wire.ParseHeader(d.Data, len(cid))
			if err != nil {
				t.Fatal(err)
			}
			pl, _, err := crx.Open(d.Data, h.PNOffset, -1)
			if err != nil {
				t.Fatal(err)
			}
			fr, _, err := wire.ParseFrame(pl)
			if err != nil {
				t.Fatal(err)
			}
			res, err := e.Ack(recovery.Application, fr.Ack, 100*time.Millisecond, 0, true, true, nil)
			if err != nil || res.DeliveredBytes != 9600 {
				t.Fatal(res, err)
			}
			got = true
		})
		if err != nil && !errors.Is(err, syscall.EAGAIN) {
			t.Fatal(err)
		}
		if !got {
			time.Sleep(time.Millisecond)
		}
	}
	if !got || e.Flight() != 0 || e.DeliveryRate() != 96000 || e.Window() != 21600 {
		t.Fatal(got, e.Flight(), e.DeliveryRate(), e.Window())
	}
	t.Logf("batch stats: %+v", b.Stats())
}
