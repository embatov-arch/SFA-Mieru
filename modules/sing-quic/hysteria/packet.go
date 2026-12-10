package hysteria

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic/internal/udpcommon"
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
	host          string
	port          uint16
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

func (m *udpMessage) writeHeader(buffer *buf.Buffer, payloadLen int) {
	h := buffer.Extend(14 + len(m.host))

	binary.BigEndian.PutUint32(h[:4], m.sessionID)
	binary.BigEndian.PutUint16(h[4:6], uint16(len(m.host)))

	offset := 6 + copy(h[6:], m.host)
	tail := h[offset:]

	binary.BigEndian.PutUint16(tail[:2], m.port)
	binary.BigEndian.PutUint16(tail[2:4], m.packetID)
	tail[4] = m.fragmentID
	tail[5] = m.fragmentTotal
	binary.BigEndian.PutUint16(tail[6:8], uint16(payloadLen))
}

func (m *udpMessage) headerSize() int {
	return 14 + len(m.host)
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

type udpAddressKey struct {
	host string
	port uint16
}

func (a udpAddressKey) parse() M.Socksaddr {
	return M.ParseSocksaddrHostPort(a.host, a.port).Unwrap()
}

func (c *udpPacketConn) parseAddress(host string, port uint16) M.Socksaddr {
	return c.readAddress.Get(
		udpAddressKey{host: host, port: port},
		udpAddressKey.parse,
	)
}

func (c *udpPacketConn) formatAddress(address M.Socksaddr) string {
	if !address.IsIP() {
		return address.AddrString()
	}
	return c.writeAddress.Get(address, M.Socksaddr.AddrString)
}

type udpPacketConn struct {
	readAddress  udpcommon.AddressCache[udpAddressKey, M.Socksaddr]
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
		destination = c.parseAddress(p.host, p.port)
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
		destination := c.parseAddress(pkt.host, pkt.port)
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
	if buffer.Len() > 0xffff {
		return nil, &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 0xffff}
	}
	if !destination.IsIP() && len(destination.Fqdn) > 255 {
		return nil, E.New("fqdn too long")
	}
	message := allocMessage()
	*message = udpMessage{
		referenced:    true,
		sessionID:     c.sessionID,
		fragmentTotal: 1,
		host:          c.formatAddress(destination),
		port:          destination.Port,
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
	if len(p) > 0xffff {
		return 0, &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 0xffff}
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
		host:          c.formatAddress(destination),
		port:          destination.Port,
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
	c.closeWithError(os.ErrClosed)
	return nil
}

func (c *udpPacketConn) closeWithError(err error) {
	c.closeOnce.Do(func() {
		c.cancel(err)
		c.onDestroy()
	})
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
	if len(data) < 6 {
		if len(data) == 0 || len(data) == 4 {
			return io.EOF
		}
		return io.ErrUnexpectedEOF
	}

	message.sessionID = binary.BigEndian.Uint32(data[:4])
	hostLen := int(binary.BigEndian.Uint16(data[4:6]))
	offset := 6 + hostLen

	if len(data) < offset {
		if len(data) == 6 {
			return io.EOF
		}
		return io.ErrUnexpectedEOF
	}

	if hostLen > 255 {
		return E.New("fqdn too long")
	}

	message.host = string(data[6:offset])
	wire := data
	data = data[offset:]

	if len(data) < 8 {
		switch len(data) {
		case 0, 2, 4, 5, 6:
			return io.EOF
		default:
			return io.ErrUnexpectedEOF
		}
	}

	message.port = binary.BigEndian.Uint16(data[:2])
	message.packetID = binary.BigEndian.Uint16(data[2:4])
	message.fragmentID = data[4]
	message.fragmentTotal = data[5]
	dataLen := int(binary.BigEndian.Uint16(data[6:8]))

	if len(data)-8 != dataLen {
		return E.New("invalid data length")
	}

	message.data = buf.As(wire)
	message.data.Advance(offset + 8)
	return nil
}
