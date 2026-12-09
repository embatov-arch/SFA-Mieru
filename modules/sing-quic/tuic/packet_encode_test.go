package tuic

import (
	"bytes"
	"encoding/binary"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"testing"
)

func (m *udpMessage) writeHeaderLegacy(buffer *buf.Buffer, payloadLen int) {
	common.Must(
		buffer.WriteByte(Version),
		buffer.WriteByte(CommandPacket),
		binary.Write(buffer, binary.BigEndian, m.sessionID),
		binary.Write(buffer, binary.BigEndian, m.packetID),
		binary.Write(buffer, binary.BigEndian, m.fragmentTotal),
		binary.Write(buffer, binary.BigEndian, m.fragmentID),
		binary.Write(buffer, binary.BigEndian, uint16(payloadLen)),
		AddressSerializer.WriteAddrPort(buffer, m.destination),
	)
}

func TestDirectUDPHeaderEncode(t *testing.T) {
	var messages []udpMessage

	for _, destination := range []M.Socksaddr{
		{},
		M.ParseSocksaddr("example.org:443"),
		M.ParseSocksaddr("203.0.113.1:443"),
		M.ParseSocksaddr("[2001:db8::1]:443"),
	} {
		messages = append(messages, udpMessage{
			sessionID:     4321,
			packetID:      1234,
			fragmentID:    2,
			fragmentTotal: 3,
			destination:   destination,
		})
	}

	for i := range messages {
		m := &messages[i]

		for _, size := range []int{0, 1, 1200, 65535} {
			old := buf.NewSize(m.headerSize())
			next := buf.NewSize(m.headerSize())

			m.writeHeaderLegacy(old, size)
			m.writeHeader(next, size)

			if next.Len() != m.headerSize() ||
				!bytes.Equal(old.Bytes(), next.Bytes()) {
				t.Fatalf("wire mismatch: old=%x new=%x",
					old.Bytes(), next.Bytes())
			}

			old.Release()
			next.Release()
		}
	}
}
