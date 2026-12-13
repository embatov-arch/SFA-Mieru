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

// A controlled network loss: the socket accepts the first matching packet,
// but it never reaches the peer. The rest of the batch uses real UDP IO.
type dropFirstIO struct {
	IO
	match   func(netbatch.Packet) bool
	dropped int
}

func (d *dropFirstIO) TrySend(p []netbatch.Packet) (int, error) {
	if len(p) > 0 && d.dropped == 0 && d.match(p[0]) {
		d.dropped++
		if len(p) == 1 {
			return 1, nil
		}
		n, e := d.IO.TrySend(p[1:])
		return n + 1, e
	}
	return d.IO.TrySend(p)
}

func TestAutomaticSenderTLSUDP(t *testing.T) {
	cc, sc := certConfigs(t)
	cid, sid := []byte("client01"), []byte("server01")
	cs, ss := wire.InitialSecrets(sid)
	type peer struct {
		sock     *net.UDPConn
		sender   *Sender
		receiver *Receiver
		driver   *handshake.Driver
		engine   *Engine
		budget   *stream.Budget
	}
	newPeer := func(server bool, cfg *tls.Config, local, remote, rxSecret, txSecret []byte) *peer {
		p := &peer{}
		var err error
		p.sock, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.sock.Close() })
		p.engine, _, _, err = NewUDP(p.sock, true, true, 100*time.Millisecond, time.Millisecond, settings())
		if err != nil {
			t.Fatal(err)
		}
		p.receiver, err = NewReceiver(p.engine, ReceiveSettings{LocalCID: local, InitialCID: sid, Server: server, AckRanges: 128, AckDelay: time.Millisecond, AckExponent: 3, PeerAckExponent: 3, MaxDatagramFrameSize: 1200})
		if err != nil {
			t.Fatal(err)
		}
		p.budget = stream.NewBudget(1 << 20)
		p.sender, err = NewSender(p.engine, p.receiver, SendSettings{LocalCID: local, RemoteCID: remote, MTU: 1200, CryptoBudget: p.budget})
		if err != nil {
			t.Fatal(err)
		}
		kr, _ := wire.NewKeys(wire.AES128GCM, rxSecret)
		kw, _ := wire.NewKeys(wire.AES128GCM, txSecret)
		p.receiver.SetReadKeys(recovery.Initial, kr)
		p.sender.SetInitialKeys(kw)
		md, _ := handshake.UintParameter(handshake.MaxDatagramFrameSize, 1200)
		params := handshake.Parameters{{ID: handshake.InitialSourceCID, Value: local}, md}
		if server {
			params = append(params, handshake.Parameter{ID: handshake.OriginalDestinationCID, Value: sid})
		}
		p.driver, err = handshake.NewDriver(cfg, server, params, handshake.PeerIDs{InitialSource: remote, OriginalDestination: sid}, 65536, p.sender.EmitCrypto)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.driver.Close() })
		p.sender.BindTLS(p.driver)
		return p
	}
	c := newPeer(false, cc, cid, sid, ss, cs)
	s := newPeer(true, sc, sid, cid, cs, ss)
	c.sender.peer = s.sock.LocalAddr().(*net.UDPAddr).AddrPort()
	s.sender.peer = c.sock.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := s.driver.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.driver.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	now := func() time.Duration { return time.Since(start) }
	credit, _ := stream.NewCredit(65536)
	rx, _ := stream.NewRX(credit, stream.NewBudget(65536), 65536)
	var got []byte
	var dgrams int
	handler := func(_ recovery.Space, f wire.Frame) error {
		switch {
		case f.IsStream():
			return rx.Push(f.Offset, f.Data, f.Fin(), func(b []byte) { got = append(got, b...) })
		case f.Type == wire.FrameDatagramLen:
			if string(f.Data) != "udp" {
				t.Fatal("wrong datagram")
			}
			dgrams++
		case f.Type == wire.FramePadding || f.Type == wire.FramePing:
		default:
			return ErrProtocol
		}
		return nil
	}
	pump := func() {
		for _, p := range []*peer{c, s} {
			_, err := p.receiver.Receive(now(), p.driver.Done(), true, func(b netbatch.Packet) bool { return b.Peer == p.sender.peer }, p.sender.Notify, handler)
			if err != nil && !errors.Is(err, syscall.EAGAIN) {
				t.Fatal(err)
			}
			tm := p.engine.Timer(p.driver.Done())
			if tm.At <= now() {
				if tm.Kind == recovery.LossTimer {
					_, err = p.sender.ExpireLoss(now(), p.driver.Done())
				} else if tm.Kind == recovery.PTOTimer {
					_, err = p.sender.Probe(now(), p.driver.Done())
				}
				if err != nil && !errors.Is(err, syscall.EAGAIN) {
					t.Fatal(err)
				}
			}
			_, err = p.sender.Flush(now())
			if err != nil && !errors.Is(err, syscall.EAGAIN) {
				t.Fatal(err)
			}
		}
		time.Sleep(100 * time.Microsecond)
	}
	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) && (!c.driver.Done() || !s.driver.Done()) {
		pump()
	}
	if !c.driver.Done() || !s.driver.Done() {
		t.Fatal("automatic handshake timed out")
	}
	tc, _ := stream.NewCredit(65536)
	budget := stream.NewBudget(65536)
	tx, _ := stream.NewTX(tc, budget, 65536)
	if err := c.sender.RegisterStream(0, tx); err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte("stream"), 2000)
	released := 0
	if err := tx.Commit(bytes.Clone(want), true, func([]byte) { released++ }); err != nil {
		t.Fatal(err)
	}
	// Lose the first full application STREAM packet; recover through the
	// real ACK/loss path, retaining the original application buffer once.
	normalIO := c.engine.io
	drop := &dropFirstIO{IO: normalIO, match: func(p netbatch.Packet) bool { return len(p.Data) > 1000 && p.Data[0]&0x80 == 0 }}
	c.engine.io = drop
	until = time.Now().Add(3 * time.Second)
	for time.Now().Before(until) && !tx.Done() {
		pump()
	}
	if drop.dropped != 1 || !tx.Done() || !rx.Done() || !bytes.Equal(got, want) || released != 1 || budget.Used() != 0 {
		t.Fatal(drop.dropped, tx.Done(), rx.Done(), len(got), released, budget.Used())
	}
	// Now accept and lose a DATAGRAM, followed by another DATAGRAM that the
	// peer receives. The missing unreliable payload must never be replayed.
	drop = &dropFirstIO{IO: normalIO, match: func(p netbatch.Packet) bool { return true }}
	c.engine.io = drop
	before := c.engine.rec.Rate.Lost
	payloads := [][]byte{[]byte("drop"), []byte("udp")}
	until = time.Now().Add(3 * time.Second)
	for time.Now().Before(until) && len(payloads) > 0 {
		out, e := c.sender.SendDatagrams(now(), payloads, 1200)
		if e != nil && !errors.Is(e, syscall.EAGAIN) {
			t.Fatal(e)
		}
		payloads = payloads[out.Accepted:]
		pump()
	}
	for time.Now().Before(until) && (dgrams != 1 || c.engine.rec.Rate.Lost <= before) {
		pump()
	}
	if len(payloads) != 0 || drop.dropped != 1 || dgrams != 1 || c.engine.rec.Rate.Lost <= before {
		t.Fatal(len(payloads), drop.dropped, dgrams, c.engine.rec.Rate.Lost, before)
	}
	for i := 0; i < 20; i++ {
		pump()
	}
	if dgrams != 1 || c.sender.Pending() {
		t.Fatal(dgrams, c.sender.Pending())
	}

}

func TestSenderPartialPTOAndLateACK(t *testing.T) {
	io := &fakeIO{limit: 1}
	eng, err := New(io, 100*time.Millisecond, 0, settings())
	if err != nil {
		t.Fatal(err)
	}
	r, _ := NewReceiver(eng, ReceiveSettings{LocalCID: []byte("local"), AckRanges: 32})
	budget := stream.NewBudget(65536)
	s, _ := NewSender(eng, r, SendSettings{LocalCID: []byte("local"), RemoteCID: []byte("peer"), MTU: 1200, CryptoBudget: budget})
	secret, _ := wire.InitialSecrets([]byte("peer"))
	k, _ := wire.NewKeys(wire.AES128GCM, secret)
	s.SetInitialKeys(k)
	if err = s.EmitCrypto(tls.QUICEncryptionLevelInitial, 0, bytes.Repeat([]byte{9}, 3000)); err != nil {
		t.Fatal(err)
	}
	out, err := s.Flush(0)
	if err != nil || out.Accepted != 1 || s.crypto[0].fresh == 0 || s.crypto[0].fresh >= 3000 {
		t.Fatal(out, err, s.crypto[0].fresh)
	}
	cursor := s.crypto[0].fresh
	at := eng.Deadline(false, true)
	io.limit = 0
	io.err = syscall.EAGAIN
	out, err = s.Flush(at)
	if !errors.Is(err, syscall.EAGAIN) || out.Accepted != 0 || s.crypto[0].fresh != cursor {
		t.Fatal(out, err, s.crypto[0].fresh)
	}
	io.limit = 64
	io.err = nil
	out, err = s.Flush(at)
	if err != nil || out.Accepted != 2 || s.crypto[0].fresh != 3000 {
		t.Fatal(out, err, s.crypto[0].fresh)
	}
	tm := eng.Timer(false)
	if tm.Kind != recovery.PTOTimer {
		t.Fatal(tm)
	}
	flight := eng.Flight()
	out, err = s.Probe(tm.At, false)
	if err != nil || out.Accepted != 1 || eng.Flight() != flight+1200 {
		t.Fatal(out, err, eng.Flight(), flight)
	}
	// ACK the probe and all original packets. Release once, not once per copy.
	_, err = eng.Ack(recovery.Initial, wire.AckFrame{Largest: 3, FirstRange: 3}, tm.At+time.Millisecond, 0, false, true, s.Notify)
	if err != nil || budget.Used() != 0 || s.crypto[0].tx.Acked() != 3000 || eng.Flight() != 0 {
		t.Fatal(err, budget.Used(), s.crypto[0].tx.Acked(), eng.Flight())
	}
}

func TestSenderRetryRangeAndLateOriginal(t *testing.T) {
	io := &fakeIO{limit: 64}
	eng, _ := New(io, 100*time.Millisecond, 0, settings())
	r, _ := NewReceiver(eng, ReceiveSettings{LocalCID: []byte("local"), AckRanges: 32})
	budget := stream.NewBudget(65536)
	s, _ := NewSender(eng, r, SendSettings{LocalCID: []byte("local"), RemoteCID: []byte("peer"), MTU: 1200, CryptoBudget: budget})
	secret, _ := wire.InitialSecrets([]byte("peer"))
	k, _ := wire.NewKeys(wire.AES128GCM, secret)
	s.SetInitialKeys(k)
	s.EmitCrypto(tls.QUICEncryptionLevelInitial, 0, bytes.Repeat([]byte{8}, 5000))
	o, e := s.Flush(0)
	if e != nil || o.Accepted != 5 {
		t.Fatal(o, e)
	}
	// ACK highest only; threshold marks at least first two original packets lost.
	_, e = eng.Ack(recovery.Initial, wire.AckFrame{Largest: 4}, 100*time.Millisecond, 0, false, true, s.Notify)
	if e != nil || len(s.crypto[0].retry) == 0 {
		t.Fatal(e, s.crypto[0].retry)
	}
	// A late ACK for original #0 eliminates its bytes from retransmission.
	_, e = eng.Ack(recovery.Initial, wire.AckFrame{Largest: 0}, 101*time.Millisecond, 0, false, true, s.Notify)
	if e != nil {
		t.Fatal(e)
	}
	acked := s.crypto[0].tx.Acked()
	if acked == 0 {
		t.Fatal("missing late ACK")
	}
	o, e = s.Flush(102 * time.Millisecond)
	if e != nil || o.Accepted == 0 {
		t.Fatal(o, e)
	}
	pn, _ := eng.NextNumber(recovery.Initial)
	if pn <= 5 {
		t.Fatal(pn)
	}
	_, e = eng.Ack(recovery.Initial, wire.AckFrame{Largest: pn - 1, FirstRange: pn - 1}, 200*time.Millisecond, 0, false, true, s.Notify)
	if e != nil || budget.Used() != 0 || s.crypto[0].tx.Acked() != 5000 {
		t.Fatal(e, budget.Used(), s.crypto[0].tx.Acked())
	}
}
