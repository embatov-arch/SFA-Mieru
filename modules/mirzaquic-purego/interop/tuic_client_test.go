//go:build linux && (amd64 || arm64)

package interop

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"mirzaquic/purego/tuicbridge"
	"mirzaquic/purego/tuicwire"
)

func TestTUICClientLifecycle(t *testing.T) {
	lifetime, stop := context.WithTimeout(context.Background(), 8*time.Second)
	defer stop()
	setup, cancel := context.WithTimeout(lifetime, 5*time.Second)
	defer cancel()
	cc, sc := certs(t)
	cc.NextProtos, sc.NextProtos = []string{"h3"}, []string{"h3"}
	ln, err := quic.ListenAddr("127.0.0.1:0", sc, externalConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	socket, err := net.DialUDP("udp4", nil, ln.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	var user = [16]byte{0x42, 0x18, 0x75, 0x31}
	const password = "interop-only-password"
	cfg := settings(t, cc)
	received := make(chan []byte, 1)
	cfg.Callbacks.Datagram = func(b []byte) {
		select {
		case received <- bytes.Clone(b):
		default:
		}
	}
	client, err := tuicbridge.DialConnected(setup, lifetime, socket, cfg, user, password)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	cancel() // ending setup must not cancel the established session
	server, err := ln.Accept(lifetime)
	if err != nil {
		t.Fatal(err)
	}
	defer server.CloseWithError(0, "")
	if server.RemoteAddr().String() != socket.LocalAddr().String() {
		t.Fatal("socket replaced")
	}
	r, err := server.AcceptUniStream(lifetime)
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := lifetime.Deadline()
	r.SetReadDeadline(deadline)
	got, err := io.ReadAll(io.LimitReader(r, 51))
	if err != nil {
		t.Fatal(err)
	}
	state := server.ConnectionState().TLS
	key, err := state.ExportKeyingMaterial(string(user[:]), []byte(password), 32)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	if len(got) != 50 || got[0] != 5 || got[1] != 0 || !bytes.Equal(got[2:18], user[:]) || !bytes.Equal(got[18:], key) {
		t.Fatal("wrong authentication")
	}
	addr := []byte{1, 127, 0, 0, 1, 0, 53}
	var payload [8][512]byte
	var packets [8]tuicbridge.Packet
	for i := range packets {
		payload[i][0] = byte(i)
		packets[i] = tuicbridge.Packet{Association: uint16(i%2 + 1), Sequence: uint16(i), Address: addr, Payload: payload[i][:]}
	}
	result, err := client.WriteBatch(lifetime, packets[:])
	if err != nil || result.Completed != len(packets) || result.Partial {
		t.Fatal(result, err)
	}
	var seen [8]bool
	for range packets {
		b, e := server.ReceiveDatagram(lifetime)
		if e != nil {
			t.Fatal(e)
		}
		assoc, seq, total, index, a, p, e := tuicwire.Parse(b)
		if e != nil || int(seq) >= len(packets) || seen[seq] || assoc != packets[seq].Association || total != 1 || index != 0 || !bytes.Equal(a, addr) || !bytes.Equal(p, payload[seq][:]) {
			t.Fatal("batch mismatch", seq, e)
		}
		seen[seq] = true
	}
	reply := []byte("reply")
	if err = server.SendDatagram(reply); err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-received:
		if !bytes.Equal(b, reply) {
			t.Fatal("reply mismatch")
		}
	case <-lifetime.Done():
		t.Fatal(lifetime.Err())
	}
	client.Close()
	select {
	case <-client.Done():
	default:
		t.Fatal("owner not joined")
	}
	if client.Err() == nil {
		t.Fatal("missing terminal reason")
	}
	if _, e := client.WriteBatch(context.Background(), packets[:]); e == nil {
		t.Fatal("write after close")
	}
	raw, e := socket.SyscallConn()
	if e != nil {
		t.Fatal("borrowed socket closed", e)
	}
	if e = raw.Control(func(uintptr) {}); e != nil {
		t.Fatal("borrowed socket unavailable", e)
	}
	t.Log("TUIC client setup/lifetime, auth ACK, borrowed batch, reply and joined shutdown PASS")
}

func TestTUICClientSetupCancellation(t *testing.T) {
	peer := udp(t) // bound socket with no QUIC peer
	sock, e := net.DialUDP("udp4", nil, peer.LocalAddr().(*net.UDPAddr))
	if e != nil {
		t.Fatal(e)
	}
	defer sock.Close()
	cc, _ := certs(t)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	c, e := tuicbridge.DialConnected(ctx, context.Background(), sock, settings(t, cc), [16]byte{}, "test")
	if c != nil {
		c.Close()
		t.Fatal("unexpected connection")
	}
	if !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
	raw, e := sock.SyscallConn()
	if e != nil {
		t.Fatal(e)
	}
	if e = raw.Control(func(uintptr) {}); e != nil {
		t.Fatal("socket closed after cancelled setup", e)
	}
}
