package hysteria

import (
	"bytes"
	"encoding/binary"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"strings"
	"testing"
)

func (m *udpMessage) writeHeaderLegacy(buffer *buf.Buffer, payloadLen int) {
	common.Must(
		binary.Write(buffer, binary.BigEndian, m.sessionID),
		binary.Write(buffer, binary.BigEndian, uint16(len(m.host))),
		common.Error(buffer.WriteString(m.host)),
		binary.Write(buffer, binary.BigEndian, m.port),
		binary.Write(buffer, binary.BigEndian, m.packetID),
		binary.Write(buffer, binary.BigEndian, m.fragmentID),
		binary.Write(buffer, binary.BigEndian, m.fragmentTotal),
		binary.Write(buffer, binary.BigEndian, uint16(payloadLen)),
	)
}

func TestDirectUDPHeaderEncode(t *testing.T) {
	var messages []udpMessage

	for _, host := range []string{
		"",
		"example.org",
		"203.0.113.1",
		"2001:db8::1",
		strings.Repeat("a", 255),
	} {
		messages = append(messages, udpMessage{
			sessionID:     0x12345678,
			packetID:      1234,
			fragmentID:    2,
			fragmentTotal: 3,
			host:          host,
			port:          443,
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
