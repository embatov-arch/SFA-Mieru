//go:build linux && cgo && with_ngtcp2 && with_quic

package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"github.com/shenaba/2s-ui/core/transport/internal/quictest"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
)

// Independently decode the TUIC wire format at the receiving QUIC endpoint.
func TestTUICDatagramWire(t *testing.T) {
	ca, cert := quictest.Certificate(t)
	l, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	sock, err := net.DialUDP("udp4", nil, l.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := DialEvent(ctx, sock, ca, "doh.test", "h3", BBR)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	peer, err := l.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	addr := []byte{1, 192, 0, 2, 1, 1, 187}
	for _, size := range []int{0, 1, 8500, 65507} {
		data := make([]byte, size)
		for i := range data {
			data[i] = byte(i * 31)
		}
		if err = c.SendTUICDatagram(ctx, 0xabcd, 0x1234, addr, data); err != nil {
			t.Fatal(err)
		}
		var parts [][]byte
		for received := 0; parts == nil || received < len(parts); received++ {
			b, err := peer.ReceiveDatagram(ctx)
			if err != nil {
				t.Fatalf("size %d after %d fragments: %v", size, received, err)
			}
			if len(b) < 11 || !bytes.Equal(b[:6], []byte{5, 2, 0xab, 0xcd, 0x12, 0x34}) {
				t.Fatalf("bad packet %x", b)
			}
			count, index := int(b[6]), int(b[7])
			if parts == nil {
				parts = make([][]byte, count)
			}
			if count != len(parts) || index >= count || parts[index] != nil {
				t.Fatalf("bad fragment %d/%d", index, count)
			}
			dst := addr
			if index != 0 {
				dst = []byte{0xff}
			}
			if !bytes.HasPrefix(b[10:], dst) || int(binary.BigEndian.Uint16(b[8:])) != len(b)-10-len(dst) {
				t.Fatal("invalid address or payload length")
			}
			parts[index] = b[10+len(dst):]
		}
		if !bytes.Equal(bytes.Join(parts, nil), data) {
			t.Fatalf("corrupt payload of size %d", size)
		}
	}
}
