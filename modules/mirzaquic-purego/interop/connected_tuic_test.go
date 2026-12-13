//go:build linux && (amd64 || arm64)

package interop

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"mirzaquic/purego/transport"
	"mirzaquic/purego/tuicbridge"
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
	var backing [count][3000]byte
	var batch [count]tuicbridge.Packet
	var scratch tuicbridge.Batch
	var cursor tuicbridge.Cursor
	addresses := [][]byte{
		{1, 127, 0, 0, 1, 0, 53},
		{2, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 53},
		{0, 3, 'a', 'b', 'c', 0, 53},
	}
	lengths := [...]int{0, 37, 1100, 3000}
	for i := range batch {
		data := backing[i][:lengths[i%len(lengths)]]
		for j := range data {
			data[j] = byte(i*11 + j)
		}
		batch[i] = tuicbridge.Packet{Association: uint16(42 + i%2), Sequence: uint16(i), Address: addresses[i%len(addresses)], Payload: data}
	}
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
			if !enabled || cursor.Done(batch[:]) {
				return false, transport.SendResult{}, nil
			}
			out, e := scratch.Send(q, at, batch[:], &cursor)
			return !cursor.Done(batch[:]), out, e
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
	// Independent receiver; verify the TUIC wire bytes and reconstruct
	// mixed packets, including empty UDP and multi-fragment payloads.
	var pieces [count][][]byte
	var seen [count][]bool
	var arrived [count]int
	completed, fragments := 0, 0
	for completed < count {
		b, e := c.ReceiveDatagram(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if len(b) < 11 || b[0] != 5 || b[1] != 2 {
			t.Fatal("bad TUIC header")
		}
		seq := int(binary.BigEndian.Uint16(b[4:6]))
		if seq >= count || binary.BigEndian.Uint16(b[2:4]) != batch[seq].Association {
			t.Fatal("association or sequence", seq)
		}
		total, index := int(b[6]), int(b[7])
		if total < 1 || index >= total {
			t.Fatal("bad fragment numbering")
		}
		if len(batch[seq].Payload) == 3000 && total < 2 {
			t.Fatal("fragmentation not exercised")
		}
		addr := batch[seq].Address
		if index != 0 {
			addr = []byte{0xff}
		}
		off := 10 + len(addr)
		if len(b) < off || !bytes.Equal(b[10:off], addr) || int(binary.BigEndian.Uint16(b[8:10])) != len(b)-off {
			t.Fatal("bad address or length", seq, index)
		}
		if pieces[seq] == nil {
			pieces[seq] = make([][]byte, total)
			seen[seq] = make([]bool, total)
		}
		if len(pieces[seq]) != total || seen[seq][index] {
			t.Fatal("duplicate or inconsistent fragment", seq, index)
		}
		pieces[seq][index] = bytes.Clone(b[off:])
		seen[seq][index] = true
		arrived[seq]++
		fragments++
		if arrived[seq] == total {
			if !bytes.Equal(bytes.Join(pieces[seq], nil), batch[seq].Payload) {
				t.Fatal("payload mismatch", seq)
			}
			completed++
		}
	}
	t.Logf("TUIC mixed UDP batch PASS packets=%d fragments=%d", completed, fragments)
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
