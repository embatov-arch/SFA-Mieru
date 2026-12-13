//go:build linux && (amd64 || arm64)

package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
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

func protectTest(t *testing.T, k *wire.Keys, kind wire.Kind, dcid, scid []byte, pn uint64, p []byte, minSize int) []byte {
	t.Helper()
	if k == nil {
		t.Fatal("no write key", kind)
	}
	// Test harness only: production packet builder must encode frames directly
	// into its retained packet slab, not duplicate plaintext storage.
	if kind == wire.Short {
		scid = nil
	}
	h, _, err := wire.AppendHeader(nil, kind, dcid, scid, nil, pn, 4, len(p))
	if err != nil {
		t.Fatal(err)
	}
	if n := minSize - len(h) - 16 - len(p); n > 0 {
		p = append(bytes.Clone(p), make([]byte, n)...)
	}
	b, off, err := wire.AppendHeader(make([]byte, 0, len(p)+128), kind, dcid, scid, nil, pn, 4, len(p))
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, p...)
	b, err = k.Seal(b, off, pn)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestReceiveAuthDuplicateAndLevel(t *testing.T) {
	e, _ := New(&fakeIO{limit: 64}, 0, 0, settings())
	cid := []byte("localcid")
	r, err := NewReceiver(e, ReceiveSettings{LocalCID: cid, AckRanges: 32, AckDelay: 25 * time.Millisecond, AckExponent: 3, PeerAckExponent: 3, MaxDatagramFrameSize: 128})
	if err != nil {
		t.Fatal(err)
	}
	cs, _ := wire.InitialSecrets(cid)
	w, _ := wire.NewKeys(wire.AES128GCM, cs)
	k, _ := wire.NewKeys(wire.AES128GCM, cs)
	r.SetReadKeys(recovery.Application, k)
	r.SetReadKeys(recovery.Handshake, k)
	calls := 0
	handle := func(_ recovery.Space, f wire.Frame) error {
		if f.Type == wire.FramePing {
			calls++
		}
		return nil
	}
	p := protectTest(t, w, wire.Short, cid, nil, 0, []byte{1}, 0)
	broken := bytes.Clone(p)
	broken[len(broken)-1] ^= 1
	if n, e := r.Datagram(broken, 0, true, true, nil, handle); n != 0 || e != nil || calls != 0 {
		t.Fatal(n, e, calls)
	}
	if n, e := r.Datagram(bytes.Clone(p), 0, true, true, nil, handle); n != 1 || e != nil || calls != 1 {
		t.Fatal(n, e, calls)
	}
	if n, e := r.Datagram(bytes.Clone(p), time.Millisecond, true, true, nil, handle); n != 0 || e != nil || calls != 1 {
		t.Fatal(n, e, calls)
	}
	wrong := protectTest(t, w, wire.Short, []byte("wrongcid"), nil, 1, []byte{1}, 0)
	if n, e := r.Datagram(wrong, 2*time.Millisecond, true, true, nil, handle); n != 0 || e != nil || calls != 1 {
		t.Fatal(n, e, calls)
	}
	hs := protectTest(t, w, wire.Handshake, cid, []byte("remote"), 0, []byte{1}, 0)
	app := protectTest(t, w, wire.Short, cid, nil, 1, []byte{1}, 0)
	if n, e := r.Datagram(append(hs, app...), 3*time.Millisecond, true, true, nil, handle); n != 2 || e != nil || calls != 3 {
		t.Fatal(n, e, calls)
	}
	f, _ := wire.AppendFrame(nil, wire.Frame{Type: wire.FrameDatagramLen, Data: []byte("not legal in handshake")})
	illegal := protectTest(t, w, wire.Handshake, cid, []byte("remote"), 1, f, 0)
	if n, e := r.Datagram(illegal, 4*time.Millisecond, true, true, nil, handle); n != 0 || !errors.Is(e, ErrProtocol) {
		t.Fatal(n, e)
	}
	if _, e := r.Datagram(bytes.Clone(p), 5*time.Millisecond, true, true, nil, handle); !errors.Is(e, ErrProtocol) {
		t.Fatal(e)
	}
}

type cryptoFlight struct {
	l   tls.QUICEncryptionLevel
	off uint64
	b   []byte
}
type testPeer struct {
	sock         *net.UDPConn
	eng          *Engine
	recv         *Receiver
	tls          *handshake.Driver
	cid          []byte
	initialWrite *wire.Keys
	flights      []cryptoFlight
	app          FrameHandler
}

func certConfigs(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"test.local"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	c := &tls.Config{ServerName: "test.local", RootCAs: roots, NextProtos: []string{"perf"}, CurvePreferences: []tls.CurveID{tls.CurveP256}}
	s := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"perf"}, CurvePreferences: []tls.CurveID{tls.CurveP256}}
	return c, s
}
func TestPacketizedTLSAndACKUDP(t *testing.T) {
	cc, sc := certConfigs(t)
	cid, sid, od := []byte("client01"), []byte("server01"), []byte("origcid1")
	cs, ss := wire.InitialSecrets(od)
	makePeer := func(server bool, cfg *tls.Config, local, remote, rxSecret, txSecret []byte) *testPeer {
		t.Helper()
		p := &testPeer{cid: local, app: func(_ recovery.Space, f wire.Frame) error {
			if f.Type != wire.FramePadding && f.Type != wire.FramePing {
				return ErrProtocol
			}
			return nil
		}}
		var e error
		p.sock, e = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { p.sock.Close() })
		p.eng, _, _, e = NewUDP(p.sock, true, true, 100*time.Millisecond, 25*time.Millisecond, settings())
		if e != nil {
			t.Fatal(e)
		}
		p.recv, e = NewReceiver(p.eng, ReceiveSettings{LocalCID: local, InitialCID: od, Server: server, AckRanges: 128, AckDelay: 25 * time.Millisecond, AckExponent: 3, PeerAckExponent: 3, MaxDatagramFrameSize: 1400})
		if e != nil {
			t.Fatal(e)
		}
		rkey, e := wire.NewKeys(wire.AES128GCM, rxSecret)
		if e != nil {
			t.Fatal(e)
		}
		p.recv.SetReadKeys(recovery.Initial, rkey)
		p.initialWrite, e = wire.NewKeys(wire.AES128GCM, txSecret)
		if e != nil {
			t.Fatal(e)
		}
		md, _ := handshake.UintParameter(handshake.MaxDatagramFrameSize, 1400)
		params := handshake.Parameters{{ID: handshake.InitialSourceCID, Value: local}, md}
		if server {
			params = append(params, handshake.Parameter{ID: handshake.OriginalDestinationCID, Value: od})
		}
		p.tls, e = handshake.NewDriver(cfg, server, params, handshake.PeerIDs{InitialSource: remote, OriginalDestination: od}, 65536, func(l tls.QUICEncryptionLevel, o uint64, b []byte) error {
			p.flights = append(p.flights, cryptoFlight{l, o, bytes.Clone(b)})
			return nil
		})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { p.tls.Close() })
		p.recv.BindTLS(p.tls)
		return p
	}
	c := makePeer(false, cc, cid, sid, ss, cs)
	s := makePeer(true, sc, sid, cid, cs, ss)
	if e := s.tls.Start(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := c.tls.Start(context.Background()); e != nil {
		t.Fatal(e)
	}
	now := time.Duration(0)
	receive := func(from, to *testPeer) {
		t.Helper()
		until := time.Now().Add(time.Second)
		src := from.sock.LocalAddr().(*net.UDPAddr).AddrPort()
		for time.Now().Before(until) {
			n, e := to.recv.Receive(now, c.tls.Done() && s.tls.Done(), true, func(p netbatch.Packet) bool { return p.Peer == src }, nil, to.app)
			if e != nil && !errors.Is(e, syscall.EAGAIN) {
				t.Fatal(e)
			}
			if n == 1 {
				return
			}
			if n != 0 {
				t.Fatal(n)
			}
			time.Sleep(100 * time.Microsecond)
		}
		t.Fatal("UDP receive timed out")
	}
	send := func(from, to *testPeer, sp recovery.Space, payload []byte, eliciting bool) []byte {
		t.Helper()
		now += 50 * time.Millisecond
		pn, ok := from.eng.NextNumber(sp)
		if !ok {
			t.Fatal("missing packet number")
		}
		kind := wire.Short
		minSize := 0
		key := from.tls.WriteKeys(level(sp))
		dest := to.cid
		if sp == recovery.Initial {
			kind = wire.Initial
			minSize = 1200
			key = from.initialWrite
			if from == c && pn == 0 {
				dest = od
			}
		} else if sp == recovery.Handshake {
			kind = wire.Handshake
		}
		b := protectTest(t, key, kind, dest, from.cid, pn, payload, minSize)
		peer := to.sock.LocalAddr().(*net.UDPAddr).AddrPort()
		out, e := from.eng.Send(now, []Datagram{{UDP: netbatch.Packet{Data: b, Peer: peer}, Space: sp, Meta: recovery.Packet{Number: pn, AckEliciting: eliciting, InFlight: eliciting || sp == recovery.Initial}}})
		if e != nil || out.Accepted != 1 {
			t.Fatal(out, e)
		}
		now += time.Millisecond
		receive(from, to)
		return b
	}
	ack := func(from, to *testPeer, sp recovery.Space) {
		t.Helper()
		a := from.recv.Tracker(sp)
		var buf [1200]byte
		b, token, e := a.AppendACK(buf[:0], now, 1100, true, sp == recovery.Application)
		if e != nil {
			t.Fatal(e)
		}
		if len(b) == 0 {
			return
		}
		send(from, to, sp, b, false)
		if !a.Commit(token) {
			t.Fatal("accepted ACK was not committed")
		}
	}
	pump := func(from, to *testPeer) {
		fs := from.flights
		from.flights = nil
		for _, f := range fs {
			sp := recovery.Application
			if f.l == tls.QUICEncryptionLevelInitial {
				sp = recovery.Initial
			} else if f.l == tls.QUICEncryptionLevelHandshake {
				sp = recovery.Handshake
			}
			for off := 0; off < len(f.b); {
				end := min(len(f.b), off+700)
				p, e := wire.AppendFrame(nil, wire.Frame{Type: wire.FrameCrypto, Offset: f.off + uint64(off), Data: f.b[off:end]})
				if e != nil {
					t.Fatal(e)
				}
				send(from, to, sp, p, true)
				off = end
			}
		}
		// ACKs only once a corresponding write key exists. The test drives
		// the existing transport manually, not a production handshake scheduler.
		for _, sp := range []recovery.Space{recovery.Initial, recovery.Handshake, recovery.Application} {
			if sp == recovery.Initial || to.tls.WriteKeys(level(sp)) != nil {
				ack(to, from, sp)
			}
		}
	}
	for i := 0; i < 12 && (!c.tls.Done() || !s.tls.Done()); i++ {
		pump(c, s)
		pump(s, c)
	}
	if !c.tls.Done() || !s.tls.Done() || c.tls.ConnectionState().NegotiatedProtocol != "perf" {
		t.Fatal("TLS failed")
	}
	// Deliver application frames using the new stream RX path and the borrowed
	// DATAGRAM callback, not quic-go. The app/test owns stream-ID policy.
	credit, _ := stream.NewCredit(1024)
	rx, _ := stream.NewRX(credit, stream.NewBudget(1024), 1024)
	var received []byte
	var dgrams int
	s.app = func(sp recovery.Space, f wire.Frame) error {
		if sp != recovery.Application {
			return ErrProtocol
		}
		if f.IsStream() {
			return rx.Push(f.Offset, f.Data, f.Fin(), func(b []byte) { received = append(received, b...) })
		}
		if f.Type == wire.FrameDatagramLen {
			if !bytes.Equal(f.Data, []byte("udp")) {
				return ErrProtocol
			}
			dgrams++
			return nil
		}
		return ErrProtocol
	}
	p, e := wire.AppendFrame(nil, wire.Frame{Type: wire.FrameStream | 3, StreamID: 0, Data: []byte("stream")})
	if e != nil {
		t.Fatal(e)
	}
	p, e = wire.AppendFrame(p, wire.Frame{Type: wire.FrameDatagramLen, Data: []byte("udp")})
	if e != nil {
		t.Fatal(e)
	}
	before := c.eng.Flight()
	b := send(c, s, recovery.Application, p, true)
	if c.eng.Flight() != before+uint64(len(b)) {
		t.Fatal("missing flight accounting")
	}
	if !rx.Done() || string(received) != "stream" || dgrams != 1 {
		t.Fatal(rx.Done(), received, dgrams)
	}
	if n, e := s.recv.Datagram(bytes.Clone(b), now, true, true, nil, s.app); n != 0 || e != nil || dgrams != 1 {
		t.Fatal(n, e, dgrams)
	}
	ack(s, c, recovery.Application)
	if c.eng.Flight() != before {
		t.Fatal(c.eng.Flight(), before)
	}
	if c.eng.DeliveryRate() == 0 {
		t.Fatal("no delivery rate")
	}
}
