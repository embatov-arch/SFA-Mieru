package hysteria

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic/internal/udpcommon"
	"github.com/sagernet/sing/common/buf"
)

func TestSharedHysteriaWire(t *testing.T) {
	data := buf.NewSize(128)
	defer data.Release()
	data.Resize(64, 0)
	_, _ = data.Write([]byte{1, 2, 3})
	m := &udpMessage{sessionID: 0x01020304, fragmentTotal: 1, host: "example.org", port: 53, data: data}
	expected := udpcommon.Pack(m.data, m.headerSize(), m.writeHeader)
	defer expected.Release()
	if err := udpcommon.WithPacked(data, m.headerSize(), m.writeHeader, func(wire []byte) error {
		if !bytes.Equal(wire, expected.Bytes()) || binary.BigEndian.Uint16(wire[m.headerSize()-2:m.headerSize()]) != 3 || binary.BigEndian.Uint32(wire[:4]) != m.sessionID {
			t.Fatalf("invalid wire %x", wire)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if data.Start() != 64 || !bytes.Equal(data.Bytes(), []byte{1, 2, 3}) {
		t.Fatal("payload view not restored")
	}
}
func TestSharedHysteriaFragments(t *testing.T) {
	m := &udpMessage{sessionID: 123, fragmentTotal: 1, host: "example.org", port: 53, data: buf.As(make([]byte, 2500))}
	count, ids := 0, 0
	err := sendUDPMessage(m, func(p *udpMessage) error {
		if p == m {
			return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(m.headerSize() + 1000)}
		}
		if p.sessionID != 123 || p.packetID != 9 || p.fragmentID != uint8(count) || p.fragmentTotal != 3 || p.host != m.host || p.port != m.port {
			t.Fatal("wrong Hysteria fragment")
		}
		count++
		return nil
	}, func() uint16 { ids++; return 9 })
	if err != nil || count != 3 || ids != 1 || m.packetID != 0 {
		t.Fatalf("count=%d ids=%d err=%v", count, ids, err)
	}
}

func TestDirectUDPHeaderDecode(t *testing.T) {
	payload := []byte{1, 2, 3, 4, 5}

	for _, host := range []string{
		"example.org",
		"203.0.113.1",
		"2001:db8::1",
	} {
		message := udpMessage{
			sessionID:     0x12345678,
			packetID:      1234,
			fragmentID:    1,
			fragmentTotal: 3,
			host:          host,
			port:          443,
			data:          buf.As(payload),
		}

		packet := udpcommon.Pack(message.data, message.headerSize(), message.writeHeader)
		var decoded udpMessage

		if err := decodeUDPMessage(&decoded, packet.Bytes()); err != nil {
			t.Fatal(err)
		}

		if decoded.sessionID != message.sessionID ||
			decoded.packetID != message.packetID ||
			decoded.fragmentID != message.fragmentID ||
			decoded.fragmentTotal != message.fragmentTotal ||
			decoded.host != host ||
			decoded.port != message.port ||
			!bytes.Equal(decoded.data.Bytes(), payload) {
			t.Fatal("decoded Hysteria packet differs")
		}

		for n := 0; n < packet.Len(); n++ {
			var truncated udpMessage
			if decodeUDPMessage(&truncated, packet.Bytes()[:n]) == nil {
				t.Fatalf("accepted truncated packet: %d", n)
			}
		}

		decoded.data.Release()
		packet.Release()
		message.data.Release()
	}
}
