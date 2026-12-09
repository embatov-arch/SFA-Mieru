package hysteria

import (
	"bytes"
	"context"
	"testing"

	"github.com/sagernet/sing-quic/internal/udpcommon"
	"github.com/sagernet/sing-quic/internal/udpcommon/udptest"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/pipe"
)

func TestUDPBufferReuse(t *testing.T) {
	payload := bytes.Repeat([]byte{0xab}, 1200)

	m := udpMessage{
		sessionID:     1,
		fragmentTotal: 1,
		data:          buf.As(payload),
		host:          "203.0.113.1",
		port:          443,
	}

	packet := udpcommon.Pack(
		m.data, m.headerSize(), m.writeHeader,
	)
	defer packet.Release()
	defer m.data.Release()

	wire := bytes.Clone(packet.Bytes())

	expected := M.ParseSocksaddr("203.0.113.1:443")

	udptest.CheckBufferReuse(t, wire, payload, expected,
		func(t *testing.T, data []byte) (udptest.Reader, *buf.Buffer) {
			conn := &udpPacketConn{
				ctx:          context.Background(),
				data:         make(chan *udpMessage, 4),
				readDeadline: pipe.MakeDeadline(),
			}
			message := allocMessage()
			if err := decodeUDPMessage(message, data); err != nil {
				t.Fatal(err)
			}
			original := message.data
			conn.data <- message
			return conn, original
		})
}
