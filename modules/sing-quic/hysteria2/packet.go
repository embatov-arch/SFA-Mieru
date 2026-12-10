package hysteria2

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/quicvarint"
	"github.com/sagernet/sing-quic/hysteria2/internal/protocol"
	"github.com/sagernet/sing-quic/internal/udpcommon"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

var udpMessagePool udpcommon.Pool[udpMessage]

func allocMessage() *udpMessage {
	message := udpMessagePool.Get()
	message.referenced = true
	return message
}

type udpMessage struct {
	sessionID     uint32
	packetID      uint16
	fragmentID    uint8
	fragmentTotal uint8
	destination   string
	data          *buf.Buffer
	referenced    bool
}

func (m *udpMessage) release() {
	if !m.referenced {
		return
	}
	udpMessagePool.Put(m)
}

func (m *udpMessage) releaseMessage() {
	m.data.Release()
	m.release()
}

func (m *udpMessage) writeHeader(buffer *buf.Buffer, _ int) {
	h := buffer.Extend(8)

	binary.BigEndian.PutUint32(h[:4], m.sessionID)
	binary.BigEndian.PutUint16(h[4:6], m.packetID)
	h[6] = m.fragmentID
	h[7] = m.fragmentTotal

	common.Must(protocol.WriteVString(buffer, m.destination))
}

func (m *udpMessage) headerSize() int {
	return 8 + int(quicvarint.Len(uint64(len(m.destination)))) + len(m.destination)
}

func makeFragment(message *udpMessage, payload []byte, id uint16, index, total uint8) *udpMessage {
	part := allocMessage()
	*part = *message
	part.referenced = true
	part.packetID = id
	part.fragmentID = index
	part.fragmentTotal = total
	part.data = buf.As(payload)
	return part
}

func parseUDPAddress(address string) M.Socksaddr {
	return M.ParseSocksaddr(address).Unwrap()
}

func (c *udpPacketConn) parseAddress(address string) M.Socksaddr {
	return c.readAddress.Get(address, parseUDPAddress)
}

type udpPacketConn struct {
	readAddress  udpcommon.AddressCache[string, M.Socksaddr]
	writeAddress udpcommon.AddressCache[M.Socksaddr, string]

	ctx             context.Context
	cancel          context.CancelCauseFunc
	sessionID       uint32
	quicConn        *quic.Conn
	data            chan *udpMessage
	packetId        atomic.Uint32
	closeOnce       sync.Once
	defragger       *udpDefragger
	onDestroy       func()
	readWaitOptions N.ReadWaitOptions
	readDeadline    pipe.Deadline
}

func newUDPPacketConn(ctx context.Context, quicConn *quic.Conn, onDestroy func()) *udpPacketConn {
	ctx, cancel := context.WithCancelCause(ctx)
	return &udpPacketConn{
		ctx:          ctx,
		cancel:       cancel,
		quicConn:     quicConn,
		data:         make(chan *udpMessage, 64),
		defragger:    newUDPDefragger(),
		onDestroy:    onDestroy,
		readDeadline: pipe.MakeDeadline(),
	}
}

func (c *udpPacketConn) ReadPacket(buffer *buf.Buffer) (destination M.Socksaddr, err error) {
	select {
	case p := <-c.data:
		_, err = buffer.ReadOnceFrom(p.data)
		destination = c.parseAddress(p.destination)
		p.releaseMessage()
		return
	case <-c.ctx.Done():
		return M.Socksaddr{}, io.ErrClosedPipe
	case <-c.readDeadline.Wait():
		return M.Socksaddr{}, os.ErrDeadlineExceeded
	}
}

func (c *udpPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	select {
	case pkt := <-c.data:
		n = copy(p, pkt.data.Bytes())
		destination := c.parseAddress(pkt.destination)
		if destination.IsDomain() {
			addr = destination
		} else {
			addr = destination.UDPAddr()
		}
		pkt.releaseMessage()
		return n, addr, nil
	case <-c.ctx.Done():
		return 0, nil, io.ErrClosedPipe
	case <-c.readDeadline.Wait():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *udpPacketConn) FrontHeadroom() int {
	return 64
}

var _ N.FrontHeadroom = (*udpPacketConn)(nil)

func (c *udpPacketConn) preparePacket(buffer *buf.Buffer, destination M.Socksaddr) (*udpMessage, error) {
	select {
	case <-c.ctx.Done():
		return nil, net.ErrClosed
	default:
	}
	if buffer.Len() > protocol.MaxUDPSize {
		return nil, &quic.DatagramTooLargeError{MaxDatagramPayloadSize: protocol.MaxUDPSize}
	}
	if !destination.IsIP() && len(destination.Fqdn) > 255 {
		return nil, E.New("fqdn too long")
	}
	message := allocMessage()
	*message = udpMessage{
		referenced:    true,
		sessionID:     c.sessionID,
		fragmentTotal: 1,
		destination:   c.writeAddress.Get(destination, M.Socksaddr.String),
		data:          buffer,
	}
	return message, nil
}

func (c *udpPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	message, err := c.preparePacket(buffer, destination)
	if err != nil {
		return err
	}
	defer message.release()
	return sendUDPMessage(message, c.writePacket, c.nextPacketID)
}

func (c *udpPacketConn) batchWire(buffer *buf.Buffer, destination M.Socksaddr) []byte {
	message, err := c.preparePacket(buffer, destination)
	if err != nil {
		return nil
	}
	defer message.release()
	return udpcommon.BorrowPacked(buffer, message.headerSize(), message.writeHeader)
}

func (c *udpPacketConn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {

	return c, true
}

func (c *udpPacketConn) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {

	return udpcommon.WriteBatch(buffers, destinations, c.batchWire, c.quicConn.SendDatagrams, c.WritePacket)
}

var _ N.PacketBatchWriteCreator = (*udpPacketConn)(nil)
var _ N.PacketBatchWriter = (*udpPacketConn)(nil)

func (c *udpPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	select {
	case <-c.ctx.Done():
		return 0, net.ErrClosed
	default:
	}
	if len(p) > protocol.MaxUDPSize {
		return 0, &quic.DatagramTooLargeError{MaxDatagramPayloadSize: protocol.MaxUDPSize}
	}
	destination := M.SocksaddrFromNet(addr)
	if !destination.IsIP() && len(destination.Fqdn) > 255 {
		return 0, E.New("fqdn too long")
	}
	message := allocMessage()
	*message = udpMessage{
		referenced:    true,
		sessionID:     c.sessionID,
		fragmentTotal: 1,
		destination:   addr.String(),
		data:          buf.As(p),
	}
	defer message.release()
	if err = sendUDPMessage(message, c.writePacket, c.nextPacketID); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *udpPacketConn) inputPacket(message *udpMessage) {
	udpcommon.Deliver(c.data, c.defragger.Feed(message, message.packetID, message.fragmentID, message.fragmentTotal, combineFragments), (*udpMessage).releaseMessage)
}

func (c *udpPacketConn) nextPacketID() uint16 {
	return udpcommon.NextID(&c.packetId)
}

func sendUDPMessage(message *udpMessage, send func(*udpMessage) error, nextID func() uint16) error {
	return udpcommon.Send(message, message.data.Bytes(), (*udpMessage).headerSize, send, nextID, makeFragment, (*udpMessage).releaseMessage)
}

func (c *udpPacketConn) writePacket(message *udpMessage) error {
	return udpcommon.WithPacked(message.data, message.headerSize(), message.writeHeader, c.quicConn.SendDatagram)
}

func (c *udpPacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.closeWithError(os.ErrClosed)
		c.onDestroy()
	})
	return nil
}

func (c *udpPacketConn) closeWithError(err error) {
	c.cancel(err)
}

func (c *udpPacketConn) LocalAddr() net.Addr {
	return c.quicConn.LocalAddr()
}

func (c *udpPacketConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *udpPacketConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *udpPacketConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *udpPacketConn) ReaderMTU() int {
	return protocol.MaxUDPSize
}

func (c *udpPacketConn) WriterMTU() int {
	return protocol.MaxUDPSize
}

type udpDefragger = udpcommon.Defragger[udpMessage]

func newUDPDefragger() *udpDefragger {
	return udpcommon.NewDefragger((*udpMessage).releaseMessage)
}

func combineFragments(parts []*udpMessage) *udpMessage {
	data := udpcommon.Join(parts, func(m *udpMessage) *buf.Buffer { return m.data })
	if data == nil {
		return nil
	}
	result := allocMessage()
	*result = *parts[0]
	result.referenced = true
	result.data = data
	result.fragmentID = 0
	result.fragmentTotal = 1
	return result
}

func decodeUDPMessage(message *udpMessage, data []byte) error {
	if len(data) < 8 {
		switch len(data) {
		case 0, 4, 6, 7:
			return io.EOF
		default:
			return io.ErrUnexpectedEOF
		}
	}

	message.sessionID = binary.BigEndian.Uint32(data[0:4])
	message.packetID = binary.BigEndian.Uint16(data[4:6])
	message.fragmentID = data[6]
	message.fragmentTotal = data[7]

	reader := bytes.NewReader(data[8:])
	var err error
	message.destination, err = protocol.ReadVString(reader)
	if err != nil {
		return err
	}
	if len(message.destination) > 255 && len(M.ParseSocksaddr(message.destination).Fqdn) > 255 {
		return E.New("fqdn too long")
	}
	message.data = buf.As(data)
	message.data.Advance(len(data) - reader.Len())
	return nil
}
