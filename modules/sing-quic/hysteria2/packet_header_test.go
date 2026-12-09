package hysteria2

import (
	"bytes"
	"github.com/sagernet/sing-quic/internal/udpcommon"
	"testing"

	"github.com/sagernet/sing/common/buf"
)

func TestUDPHeaderDecode(t *testing.T) {
	payload := []byte{1, 2, 3, 4, 5}

	message := udpMessage{
		sessionID:     0x12345678,
		packetID:      0x1234,
		fragmentID:    1,
		fragmentTotal: 3,
		destination:   "203.0.113.1:443",
		data:          buf.As(payload),
	}
	defer message.data.Release()

	packet := udpcommon.Pack(message.data, message.headerSize(), message.writeHeader)
	defer packet.Release()

	var decoded udpMessage

	if err := decodeUDPMessage(&decoded, packet.Bytes()); err != nil {
		t.Fatal(err)
	}
	defer decoded.data.Release()

	if decoded.sessionID != message.sessionID ||
		decoded.packetID != message.packetID ||
		decoded.fragmentID != message.fragmentID ||
		decoded.fragmentTotal != message.fragmentTotal ||
		decoded.destination != message.destination ||
		!bytes.Equal(decoded.data.Bytes(), payload) {
		t.Fatal("decoded packet differs")
	}

	for n := 0; n < 8; n++ {
		var truncated udpMessage
		if decodeUDPMessage(&truncated, packet.Bytes()[:n]) == nil {
			t.Fatalf("accepted truncated header: %d", n)
		}
	}
}
