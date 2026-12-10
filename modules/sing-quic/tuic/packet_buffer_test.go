package tuic

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/sagernet/sing-quic/internal/udpcommon"
	"github.com/sagernet/sing-quic/internal/udpcommon/udptest"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

func TestUDPBufferReuse(t *testing.T) {
	payload := bytes.Repeat([]byte{0xab}, 1200)

	m := udpMessage{
		sessionID:     1,
		fragmentTotal: 1,
		data:          buf.As(payload),
		destination:   M.ParseSocksaddr("203.0.113.1:443"),
	}

	packet := udpcommon.Pack(
		m.data, m.headerSize(), m.writeHeader,
	)
	defer packet.Release()
	defer m.data.Release()

	wire := bytes.Clone(packet.Bytes())
	wire = wire[2:]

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

func TestUDPTransmitHeadroom(t *testing.T) {
	c := &udpPacketConn{}
	opts := N.NewReadWaitOptions(nil, c)
	if opts.FrontHeadroom != 32 {
		t.Fatal(opts.FrontHeadroom)
	}

	for i, addr := range []string{
		"203.0.113.1:443",
		"[2001:db8:1234:5678:9abc:def0:1234:5678]:443",
		strings.Repeat("a", 63) + "." +
			strings.Repeat("b", 63) + ".example:443",
	} {
		destination := M.ParseSocksaddr(addr)
		payload := bytes.Repeat([]byte{0xab}, 1200)
		data := opts.NewBufferSize(len(payload))
		data.Write(payload)

		m := udpMessage{
			sessionID:     1,
			fragmentTotal: 1,
			data:          data,
			destination:   destination,
		}

		header := m.headerSize()
		original := data.Bytes()

		if i < 2 && header > opts.FrontHeadroom {
			t.Fatal("insufficient IP headroom")
		}

		err := udpcommon.WithPacked(
			data, header, m.writeHeader,
			func(wire []byte) error {
				if !bytes.Equal(wire[header:], payload) {
					t.Fatal("payload corrupted")
				}
				reused := &wire[header] == &original[0]
				if reused != (header <= opts.FrontHeadroom) {
					t.Fatal("unexpected buffer reuse")
				}
				return nil
			},
		)

		if err != nil ||
			!bytes.Equal(data.Bytes(), payload) ||
			data.Start() != opts.FrontHeadroom {
			t.Fatal("original buffer corrupted", err)
		}
		data.Release()
	}
}

func TestUDPBatchWriter(t *testing.T) {
	c := &udpPacketConn{ctx: context.Background()}
	if writer, ok := c.CreatePacketBatchWriter(); !ok || writer != c {
		t.Fatal("batch writer unavailable")
	}

	stream := &udpPacketConn{udpStream: true}
	if _, ok := stream.CreatePacketBatchWriter(); ok {
		t.Fatal("stream mode unexpectedly exposes batch writer")
	}

	dest := M.ParseSocksaddr("203.0.113.1:443")
	data := buf.NewSize(128)
	defer data.Release()
	data.Resize(c.FrontHeadroom(), 0)
	data.Write([]byte{1, 2, 3})
	original := data.Bytes()
	message, err := c.preparePacket(data, dest)
	if err != nil {
		t.Fatal(err)
	}
	size := message.headerSize()
	expected := udpcommon.Pack(data, size, message.writeHeader)
	defer expected.Release()
	message.release()
	wire := c.batchWire(data, dest)
	if !bytes.Equal(wire, expected.Bytes()) {
		t.Fatal("batch encoding differs")
	}
	if &wire[size] != &original[0] || !bytes.Equal(data.Bytes(), []byte{1, 2, 3}) || data.Start() != c.FrontHeadroom() {
		t.Fatal("payload copied or changed")
	}
	short := buf.As([]byte{4, 5, 6})
	if c.batchWire(short, dest) != nil {
		t.Fatal("short headroom must use fallback")
	}
}
