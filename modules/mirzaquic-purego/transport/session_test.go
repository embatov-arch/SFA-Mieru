//go:build linux && (amd64 || arm64)

package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"mirzaquic/purego/handshake"
	"mirzaquic/purego/netbatch"
	"mirzaquic/purego/recovery"
	"mirzaquic/purego/stream"
	"mirzaquic/purego/wire"
	"net"
	"syscall"
	"testing"
	"time"
)

type sessionPeer struct {
	sock           *net.UDPConn
	s              *Sender
	params         handshake.Parameters
	q              *Session
	tx, rx, crypto *stream.Budget
}

// Fixed CIDs/path are deliberate. Stage 13 is the application-session layer,
// not a test of connection discovery or handshake confirmation on the wire.
func makeSessionPair(t *testing.T, clientCB, serverCB SessionCallbacks, idle uint64) (*sessionPeer, *sessionPeer, func() time.Duration) {
	t.Helper()
	cc, sc := certConfigs(t)
	cid, sid := []byte("client01"), []byte("server01")
	cs, ss := wire.InitialSecrets(sid)
	mk := func(server bool, cfg *tls.Config, local, remote, rsecret, wsecret []byte) *sessionPeer {
		p := &sessionPeer{}
		var e error
		p.sock, e = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { p.sock.Close() })
		eng, _, _, e := NewUDP(p.sock, true, true, 20*time.Millisecond, time.Millisecond, settings())
		if e != nil {
			t.Fatal(e)
		}
		rec, e := NewReceiver(eng, ReceiveSettings{LocalCID: local, InitialCID: sid, Server: server, AckRanges: 128, AckDelay: time.Millisecond, AckExponent: 3, PeerAckExponent: 3, MaxDatagramFrameSize: 1200})
		if e != nil {
			t.Fatal(e)
		}
		p.tx, p.rx, p.crypto = stream.NewBudget(4096), stream.NewBudget(4096), stream.NewBudget(1<<20)
		p.s, e = NewSender(eng, rec, SendSettings{LocalCID: local, RemoteCID: remote, MTU: 1200, CryptoBudget: p.crypto})
		if e != nil {
			t.Fatal(e)
		}
		kr, _ := wire.NewKeys(wire.AES128GCM, rsecret)
		kw, _ := wire.NewKeys(wire.AES128GCM, wsecret)
		rec.SetReadKeys(recovery.Initial, kr)
		p.s.SetInitialKeys(kw)
		p.params = handshake.Parameters{{ID: handshake.InitialSourceCID, Value: local}}
		if server {
			p.params = append(p.params, handshake.Parameter{ID: handshake.OriginalDestinationCID, Value: sid})
		}
		for _, kv := range [][2]uint64{{handshake.InitialMaxData, 512}, {handshake.InitialMaxStreamDataBidiLocal, 256}, {handshake.InitialMaxStreamDataBidiRemote, 256}, {handshake.InitialMaxStreamDataUni, 256}, {handshake.InitialMaxStreamsBidi, 1}, {handshake.InitialMaxStreamsUni, 1}, {handshake.MaxDatagramFrameSize, 1200}, {handshake.MaxIdleTimeout, idle}, {handshake.MaxAckDelay, 1}} {
			v, _ := handshake.UintParameter(kv[0], kv[1])
			p.params = append(p.params, v)
		}
		d, e := handshake.NewDriver(cfg, server, p.params, handshake.PeerIDs{InitialSource: remote, OriginalDestination: sid}, 65536, p.s.EmitCrypto)
		if e != nil {
			t.Fatal(e)
		}
		p.s.BindTLS(d)
		t.Cleanup(func() { d.Close() })
		return p
	}
	c, s := mk(false, cc, cid, sid, ss, cs), mk(true, sc, sid, cid, cs, ss)
	c.s.peer = s.sock.LocalAddr().(*net.UDPAddr).AddrPort()
	s.s.peer = c.sock.LocalAddr().(*net.UDPAddr).AddrPort()
	for _, p := range []*sessionPeer{s, c} {
		if e := p.s.driver.Start(context.Background()); e != nil {
			t.Fatal(e)
		}
	}
	start := time.Now()
	now := func() time.Duration { return time.Since(start) }
	for until := time.Now().Add(2 * time.Second); time.Now().Before(until) && (!c.s.driver.Done() || !s.s.driver.Done()); {
		for _, p := range []*sessionPeer{c, s} {
			_, e := p.s.r.Receive(now(), false, true, func(b netbatch.Packet) bool { return b.Peer == p.s.peer }, p.s.Notify, func(_ recovery.Space, f wire.Frame) error {
				if f.Type != wire.FramePadding && f.Type != wire.FramePing {
					return ErrProtocol
				}
				return nil
			})
			if e != nil && !errors.Is(e, syscall.EAGAIN) {
				t.Fatal(e)
			}
			_, e = p.s.Flush(now())
			if e != nil && !errors.Is(e, syscall.EAGAIN) {
				t.Fatal(e)
			}
		}
		time.Sleep(100 * time.Microsecond)
	}
	for i, p := range []*sessionPeer{c, s} {
		if !p.s.driver.Done() {
			t.Fatal("TLS did not complete")
		}
		for _, sp := range []recovery.Space{recovery.Initial, recovery.Handshake} {
			if e := p.s.Discard(sp); e != nil {
				t.Fatal(e)
			}
		}
		cb := clientCB
		if i == 1 {
			cb = serverCB
		}
		var e error
		p.q, e = NewSession(p.s, SessionSettings{Local: p.params, TXBudget: p.tx, RXBudget: p.rx, Callbacks: cb, Now: now(), Confirmed: true})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { p.q.Close(nil) })
	}
	return c, s, now
}
func pumpSession(t *testing.T, c, s *sessionPeer, now func() time.Duration) {
	t.Helper()
	for _, p := range []*sessionPeer{c, s} {
		_, e := p.q.Receive(now())
		if e != nil && !errors.Is(e, syscall.EAGAIN) {
			t.Fatal(e)
		}
		_, e = p.q.Flush(now())
		if e != nil && !errors.Is(e, syscall.EAGAIN) {
			t.Fatal(e)
		}
	}
	time.Sleep(100 * time.Microsecond)
}
func untilSession(t *testing.T, c, s *sessionPeer, now func() time.Duration, done func() bool) {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); !done() && time.Now().Before(end); {
		pumpSession(t, c, s, now)
	}
	if !done() {
		t.Fatal("session pump timeout")
	}
}

func TestSessionFlowAndLifecycleUDP(t *testing.T) {
	var got []byte
	var fins, resets int
	var resetCode uint64
	c, s, now := makeSessionPair(t, SessionCallbacks{}, SessionCallbacks{Data: func(_ uint64, b []byte) { got = append(got, b...) }, FIN: func(uint64) { fins++ }, Reset: func(_ uint64, code uint64) { resets++; resetCode = code }}, 0)
	id, e := c.q.Open(true)
	if e != nil || id != 2 {
		t.Fatal(id, e)
	}
	if _, e = c.q.Open(true); !errors.Is(e, ErrStreamLimit) {
		t.Fatal(e)
	}
	if e = c.q.Write(id, make([]byte, 257), false, nil); !errors.Is(e, stream.ErrFlowControl) {
		t.Fatal(e)
	}
	// Deliberately lose the first outbound server packet. The sender
	// must recover and continue beyond both initial windows.
	drop := &dropFirstIO{IO: s.s.e.io, match: func(p netbatch.Packet) bool { return len(p.Data) > 0 }}
	s.s.e.io = drop
	want := bytes.Repeat([]byte("abcdef"), 300)
	offset, releases := 0, 0
	untilSession(t, c, s, now, func() bool {
		if offset < len(want) {
			n := min(len(want)-offset, int(c.q.Available(id)), 128)
			if n > 0 {
				b := bytes.Clone(want[offset : offset+n])
				if e := c.q.Write(id, b, offset+n == len(want), func([]byte) { releases++ }); e != nil {
					t.Fatal(e)
				}
				offset += n
			}
		}
		return offset == len(want) && c.q.streams[id].tx.Done() && fins == 1
	})
	if drop.dropped != 1 || !bytes.Equal(got, want) || c.tx.Used() != 0 || s.rx.Used() != 0 || releases == 0 || c.q.txCredit.Limit() <= 512 {
		t.Fatal(drop.dropped, len(got), c.tx.Used(), s.rx.Used(), releases, c.q.txCredit.Limit())
	}
	if e = s.q.Release(id); e != nil {
		t.Fatal(e)
	}
	if e = s.q.Release(id); e != nil {
		t.Fatal(e)
	}
	if e = c.q.Release(id); e != nil {
		t.Fatal(e)
	}
	untilSession(t, c, s, now, func() bool { return c.q.peerLimit[1] == 2 })
	id, e = c.q.Open(true)
	if e != nil || id != 6 {
		t.Fatal(id, e)
	}
	if e = c.q.Write(id, bytes.Repeat([]byte{7}, 50), false, nil); e != nil {
		t.Fatal(e)
	}
	if e = c.q.Reset(id, 42); e != nil {
		t.Fatal(e)
	}
	untilSession(t, c, s, now, func() bool {
		_, pending := c.s.controls[controlKey{wire.FrameResetStream, id}]
		return resets == 1 && !pending
	})
	if resetCode != 42 || c.tx.Used() != 0 || s.q.streams[id].rx.High() != 50 {
		t.Fatal(resetCode, c.tx.Used(), s.q.streams[id].rx.High())
	}
	if e = c.q.Release(id); e != nil {
		t.Fatal(e)
	}
	if e = s.q.Release(id); e != nil {
		t.Fatal(e)
	}
	// Bidi flow has both directions; local unidirectional receive is illegal.
	bid, e := c.q.Open(false)
	if e != nil || bid != 0 {
		t.Fatal(bid, e)
	}
	if e = c.q.Handle(recovery.Application, wire.Frame{Type: wire.FrameStream | 2, StreamID: id, Data: []byte("x")}); !errors.Is(e, ErrStreamState) {
		t.Fatal(e)
	}
	if e = c.q.Write(bid, []byte("bidi"), false, nil); e != nil {
		t.Fatal(e)
	}
	untilSession(t, c, s, now, func() bool { return s.q.streams[bid] != nil })
	if e = s.q.Write(bid, []byte("reply"), true, nil); e != nil {
		t.Fatal(e)
	}
	untilSession(t, c, s, now, func() bool { return c.q.streams[bid].rx.Done() })
}

func TestSessionControlGenerationAndIdle(t *testing.T) {
	c, s, now := makeSessionPair(t, SessionCallbacks{}, SessionCallbacks{}, 0)
	// No outstanding application data, no periodic wakeups even with pacing history.
	if d := c.q.Deadline(now(), NotBlocked); d != recovery.NoTime {
		t.Fatal("idle wakeup", d)
	}
	key := controlKey{wire.FrameMaxData, 0}
	if e := c.s.queueControl(wire.Frame{Type: key.typ, Value: 700}); e != nil {
		t.Fatal(e)
	}
	old := c.s.controls[key]
	if e := c.s.queueControl(wire.Frame{Type: key.typ, Value: 800}); e != nil {
		t.Fatal(e)
	}
	ev := recovery.Event{Kind: recovery.Acked, Packet: recovery.Packet{Frame: recovery.FrameRef{Kind: refControl, Offset: key.typ, Length: old.generation}}}
	c.s.Notify(ev)
	if c.s.controls[key].frame.Value != 800 || c.q.rxCredit.Limit() != 512 {
		t.Fatal("late ACK or premature advertisement")
	}
	untilSession(t, c, s, now, func() bool { return s.q.txCredit.Limit() == 800 })
	if c.q.rxCredit.Limit() != 800 {
		t.Fatal(c.q.rxCredit.Limit())
	}
	c.q.Close(nil)
	if c.q.Deadline(now(), NotBlocked) != recovery.NoTime || c.crypto.Used() != 0 || c.tx.Used() != 0 || c.rx.Used() != 0 {
		t.Fatal("close retained data")
	}
}
func TestSessionIdleTimeoutAndCleanup(t *testing.T) {
	c, _, now := makeSessionPair(t, SessionCallbacks{}, SessionCallbacks{}, 1000)
	id, e := c.q.Open(false)
	if e != nil {
		t.Fatal(e)
	}
	if e = c.q.Write(id, []byte("retained"), false, nil); e != nil {
		t.Fatal(e)
	}
	// A receive gap is also released on local close, even without RESET.
	if e = c.q.Handle(recovery.Application, wire.Frame{Type: wire.FrameStream | 6, StreamID: id, Offset: 10, Data: []byte("gap")}); e != nil {
		t.Fatal(e)
	}
	if c.tx.Used() == 0 || c.rx.Used() == 0 {
		t.Fatal("expected retained buffers")
	}
	at := c.q.idleDeadline()
	if at <= now() || at == recovery.NoTime {
		t.Fatal(at)
	}
	if _, e = c.q.Flush(at); !errors.Is(e, ErrIdle) {
		t.Fatal(e)
	}
	if c.tx.Used() != 0 || c.rx.Used() != 0 || c.crypto.Used() != 0 {
		t.Fatal("memory retained", c.tx.Used(), c.rx.Used(), c.crypto.Used())
	}
}

func TestSessionControlLossPTOAndStopReading(t *testing.T) {
	var stopped, reset int
	c, s, now := makeSessionPair(t, SessionCallbacks{Stop: func(_, code uint64) {
		if code != 9 {
			t.Fatal(code)
		}
		stopped++
	}}, SessionCallbacks{Reset: func(_, code uint64) {
		if code != 9 {
			t.Fatal(code)
		}
		reset++
	}}, 0)
	key := controlKey{wire.FrameMaxData, 0}
	if e := s.s.queueControl(wire.Frame{Type: key.typ, Value: 900}); e != nil {
		t.Fatal(e)
	}
	drop := &dropFirstIO{IO: s.s.e.io, match: func(netbatch.Packet) bool { return true }}
	s.s.e.io = drop
	// Send exactly the control frame through real socket IO, then lose it.
	out, e := s.s.flushControl(now(), key, s.s.controls[key], false)
	if e != nil || out.Accepted != 1 || drop.dropped != 1 {
		t.Fatal(out, e, drop.dropped)
	}
	untilSession(t, c, s, now, func() bool { _, pending := s.s.controls[key]; return c.q.txCredit.Limit() == 900 && !pending })
	id, e := c.q.Open(true)
	if e != nil {
		t.Fatal(e)
	}
	if e = c.q.Write(id, []byte("start"), false, nil); e != nil {
		t.Fatal(e)
	}
	untilSession(t, c, s, now, func() bool { return s.q.streams[id] != nil })
	if e = s.q.StopReading(id, 9); e != nil {
		t.Fatal(e)
	}
	untilSession(t, c, s, now, func() bool { return stopped == 1 && reset == 1 })
	if !c.q.streams[id].tx.Done() || !s.q.streams[id].rx.Done() {
		t.Fatal("directions not closed")
	}
}
