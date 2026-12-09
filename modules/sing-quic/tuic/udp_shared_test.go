package tuic

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic/internal/udpcommon"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func TestSharedTUICWire(t *testing.T) {
	data := buf.NewSize(128)
	defer data.Release()
	data.Resize(64, 0)
	_, _ = data.Write([]byte{1, 2, 3})
	m := &udpMessage{sessionID: 0x0102, fragmentTotal: 1, destination: M.ParseSocksaddr("127.0.0.1:53"), data: data}
	expected := m.pack()
	defer expected.Release()
	if err := udpcommon.WithPacked(data, m.headerSize(), m.writeHeader, func(wire []byte) error {
		if !bytes.Equal(wire, expected.Bytes()) || binary.BigEndian.Uint16(wire[8:10]) != 3 || binary.BigEndian.Uint16(wire[2:4]) != m.sessionID {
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
func TestSharedTUICFragments(t *testing.T) {
	m := &udpMessage{sessionID: 123, fragmentTotal: 1, destination: M.ParseSocksaddr("127.0.0.1:53"), data: buf.As(make([]byte, 2500))}
	count, ids := 0, 0
	err := sendUDPMessage(m, func(p *udpMessage) error {
		if p == m {
			return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(m.headerSize() + 1000)}
		}
		if p.sessionID != 123 || p.packetID != 9 || p.fragmentID != uint8(count) || p.fragmentTotal != 3 {
			t.Fatal("wrong TUIC fragment")
		}
		if count == 0 && p.destination.String() != m.destination.String() {
			t.Fatal("first address missing")
		}
		if count > 0 && p.destination.IsValid() {
			t.Fatal("address repeated in later fragment")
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

	for _, address := range []string{
		"example.org:443",
		"203.0.113.1:443",
		"[2001:db8::1]:443",
	} {
		message := udpMessage{
			sessionID:     4321,
			packetID:      1234,
			fragmentID:    1,
			fragmentTotal: 3,
			destination:   M.ParseSocksaddr(address),
			data:          buf.As(payload),
		}

		packet := message.pack()
		wire := packet.Bytes()[2:]

		for _, stream := range []bool{false, true} {
			var decoded udpMessage
			var err error

			if stream {
				err = readUDPMessage(&decoded, bytes.NewReader(wire))
			} else {
				err = decodeUDPMessage(&decoded, wire)
			}

			if err != nil {
				t.Fatal(err)
			}

			if decoded.sessionID != message.sessionID ||
				decoded.packetID != message.packetID ||
				decoded.fragmentID != message.fragmentID ||
				decoded.fragmentTotal != message.fragmentTotal ||
				decoded.destination != message.destination ||
				!bytes.Equal(decoded.data.Bytes(), payload) {
				t.Fatal("decoded TUIC packet differs")
			}

			decoded.data.Release()
		}

		for n := 0; n < len(wire); n++ {
			var truncated udpMessage
			if decodeUDPMessage(&truncated, wire[:n]) == nil {
				t.Fatalf("accepted truncated packet: %d", n)
			}
		}

		packet.Release()
		message.data.Release()
	}
}
