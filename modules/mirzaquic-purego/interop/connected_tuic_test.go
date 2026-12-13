//go:build linux && (amd64 || arm64)

package interop

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"mirzaquic/purego/transport"
	"mirzaquic/purego/tuicwire"
)

// Test the actual TUIC v5 authentication bytes used by the existing outbound,
// against an independent TLS exporter. The external peer is a test QUIC peer,
// not a complete TUIC server. Batch traffic uses numbered opaque DATAGRAMs.
func TestConnectedTUICAuthAndBatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cc, sc := certs(t)
	cc.NextProtos = []string{"h3"}
	sc.NextProtos = []string{"h3"}
	ln, err := quic.ListenAddr("127.0.0.1:0", sc, externalConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	peer := ln.Addr().(*net.UDPAddr)
	sock, err := net.DialUDP("udp4", nil, peer)
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	start := time.Now()
	now := func() time.Duration { return time.Since(start) }
	if bad, e := transport.NewClientLoop(sock, transport.ClientSettings{MaxConnections: 2}, now); e == nil {
		bad.Close()
		t.Fatal("connected socket allowed multiple sessions")
	}
	l, err := transport.NewClientLoop(sock, transport.ClientSettings{MaxConnections: 1, GSO: true, GRO: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cfg := settings(t, cc)
	wrong := peer.AddrPort()
	if wrong.Port() == 65535 {
		wrong = netip.AddrPortFrom(wrong.Addr(), 1)
	} else {
		wrong = netip.AddrPortFrom(wrong.Addr(), wrong.Port()+1)
	}
	if _, e := l.Dial(wrong, cfg, transport.LoopHooks{}, nil); e == nil {
		t.Fatal("wrong connected peer accepted")
	}
	const count = 16
	var user = [16]byte{0x18, 0x24, 0x38, 0x42, 0x51, 0x60, 0x72, 0x89, 0x90, 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07}
	password := []byte("interop-test-only")
	var auth [50]byte
	auth[0] = 5
	copy(auth[2:18], user[:])
	ready, sendBatch := make(chan struct{}, 1), make(chan struct{}, 1)
	closed := make(chan error, 1)
	received := make(chan []byte, 1)
	cfg.Callbacks.Datagram = func(b []byte) {
		select {
		case received <- bytes.Clone(b):
		default:
		}
	}
	var backing [count][1100]byte
	var batch [count]transport.DatagramParts
	var headers [count][tuicwire.MaxPacketHeader]byte
	addr := []byte{1, 127, 0, 0, 1, 0, 53}
	for i := range batch {
		binary.BigEndian.PutUint32(backing[i][:], uint32(i))
		header, e := tuicwire.Header(headers[i][:0], 42, uint16(i), 1, 0, addr, len(backing[i]))
		if e != nil {
			t.Fatal(e)
		}
		batch[i] = transport.DatagramParts{Header: header, Payload: backing[i][:]}
	}
	suffix := batch[:]
	authenticated, enabled, sentAuth := false, false, false
	hooks := transport.LoopHooks{
		Closed: func(e error) {
			select {
			case closed <- e:
			default:
			}
		},
		Work: func(q *transport.Session, _ time.Duration) error {
			if !authenticated || sentAuth {
				return nil
			}
			id, e := q.Open(true)
			if e != nil {
				return e
			}
			if e = q.Write(id, auth[:], true, nil); e != nil {
				return e
			}
			sentAuth = true
			return nil
		},
		Datagrams: func(q *transport.Session, at time.Duration) (bool, transport.SendResult, error) {
			select {
			case <-sendBatch:
				enabled = true
			default:
			}
			if !enabled || len(suffix) == 0 {
				return false, transport.SendResult{}, nil
			}
			if q.MaxDatagramSize() < 1117 {
				return false, transport.SendResult{}, errors.New("insufficient negotiated DATAGRAM capacity")
			}
			out, e := q.SendDatagramParts(at, suffix)
			suffix = suffix[out.Accepted:]
			return len(suffix) > 0, out, e
		},
	}
	h, err := l.Dial(peer.AddrPort(), cfg, hooks, func(info transport.HandshakeInfo, _ *transport.SharedSession) error {
		state := info.TLS
		key, e := state.ExportKeyingMaterial(string(user[:]), password, 32)
		if e != nil {
			return e
		}
		copy(auth[18:], key)
		clear(key)
		authenticated = true
		ready <- struct{}{}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- l.Run(ctx, transport.LoopHooks{}) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("owner shutdown timeout")
		}
	}()
	c, err := ln.Accept(ctx)
	if err != nil {
		select {
		case e := <-closed:
			t.Logf("Mirza close: %v", e)
		default:
		}
		t.Fatal(err)
	}
	defer c.CloseWithError(0, "")
	select {
	case <-ready:
	case e := <-closed:
		t.Fatal(e)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if c.RemoteAddr().String() != sock.LocalAddr().String() {
		t.Fatal("dialer socket identity changed")
	}
	r, err := c.AcceptUniStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	r.SetReadDeadline(deadline)
	got, err := io.ReadAll(io.LimitReader(r, 51))
	if err != nil {
		t.Fatal(err)
	}
	state := c.ConnectionState().TLS
	expected, err := state.ExportKeyingMaterial(string(user[:]), password, 32)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 50 || got[0] != 5 || got[1] != 0 || !bytes.Equal(got[2:18], user[:]) || !bytes.Equal(got[18:], expected) {
		t.Fatal("TUIC auth mismatch")
	}
	clear(expected)
	t.Log("TUIC v5 TLS exporter auth bytes PASS; original connected UDP socket PASS")
	sendBatch <- struct{}{}
	if err = h.Wake(); err != nil {
		t.Fatal(err)
	}
	var seen [count]bool
	for i := 0; i < count; i++ {
		b, e := c.ReceiveDatagram(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if len(b) != 1117 {
			t.Fatal("DATAGRAM size", len(b))
		}
		// Independent expected bytes: do not validate the writer with its own parser.
		seq := binary.BigEndian.Uint32(b[17:])
		if seq >= count || seen[seq] {
			t.Fatal("DATAGRAM sequence", seq)
		}
		expected := []byte{5, 2, 0, 42, 0, byte(seq), 1, 0, 4, 76, 1, 127, 0, 0, 1, 0, 53}
		if !bytes.Equal(b[:17], expected) || !bytes.Equal(b[17:], backing[seq][:]) {
			t.Fatal("TUIC header or payload mismatch", seq)
		}
		seen[seq] = true
	}
	reply := []byte("external reply")
	if err = c.SendDatagram(reply); err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-received:
		if !bytes.Equal(b, reply) {
			t.Fatal("reply mismatch")
		}
	case e := <-closed:
		t.Fatal(e)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	t.Log("connected socket vectored TUIC header + payload batch TX and DATAGRAM RX PASS")
}
