package tuic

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
	sessionID     uint16
	packetID      uint16
	fragmentTotal uint8
	fragmentID    uint8
	destination   M.Socksaddr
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
	h := buffer.Extend(10)

	h[0] = Version
	h[1] = CommandPacket
	binary.BigEndian.PutUint16(h[2:4], m.sessionID)
	binary.BigEndian.PutUint16(h[4:6], m.packetID)
	h[6] = m.fragmentTotal
	h[7] = m.fragmentID
	binary.BigEndian.PutUint16(h[8:10], uint16(payloadLen))

	common.Must(AddressSerializer.WriteAddrPort(buffer, m.destination))
}

func (m *udpMessage) pack() *buf.Buffer {
	return udpcommon.Pack(m.data, m.headerSize(), m.writeHeader)
}

func (m *udpMessage) headerSize() int {
	return 10 + AddressSerializer.AddrPortLen(m.destination)
}

func makeFragment(message *udpMessage, payload []byte, id uint16, index, total uint8) *udpMessage {
	part := allocMessage()
	*part = *message
	part.referenced = true
	part.packetID = id
	part.fragmentID = index
	part.fragmentTotal = total
	part.data = buf.As(payload)
	if index != 0 {
		part.destination = M.Socksaddr{}
	}
	return part
}

var (
	_ N.NetPacketConn    = (*udpPacketConn)(nil)
	_ N.PacketReadWaiter = (*udpPacketConn)(nil)
)

type udpPacketConn struct {
	ctx             context.Context
	cancel          context.CancelCauseFunc
	sessionID       uint16
	quicConn        *quic.Conn
	data            chan *udpMessage
	udpStream       bool
	packetId        atomic.Uint32
	closeOnce       sync.Once
	isServer        bool
	defragger       *udpDefragger
	onDestroy       func()
	readWaitOptions N.ReadWaitOptions
	readDeadline    pipe.Deadline
}

func newUDPPacketConn(ctx context.Context, quicConn *quic.Conn, udpStream bool, isServer bool, onDestroy func()) *udpPacketConn {
	ctx, cancel := context.WithCancelCause(ctx)
	return &udpPacketConn{
		ctx:          ctx,
		cancel:       cancel,
		quicConn:     quicConn,
		data:         make(chan *udpMessage, 64),
		udpStream:    udpStream,
		isServer:     isServer,
		defragger:    newUDPDefragger(),
		onDestroy:    onDestroy,
		readDeadline: pipe.MakeDeadline(),
	}
}

func (c *udpPacketConn) ReadPacket(buffer *buf.Buffer) (destination M.Socksaddr, err error) {
	select {
	case p := <-c.data:
		_, err = buffer.ReadOnceFrom(p.data)
		destination = p.destination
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
		if pkt.destination.IsDomain() {
			addr = pkt.destination
		} else {
			addr = pkt.destination.UDPAddr()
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
	if c.udpStream {
		return 0
	}
	return 32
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
	if !destination.IsValid() {
		return nil, E.New("invalid destination address")
	}
	if !destination.IsIP() && len(destination.Fqdn) > 255 {
		return nil, E.New("fqdn too long")
	}
	message := allocMessage()
	*message = udpMessage{
		referenced:    true,
		sessionID:     c.sessionID,
		fragmentTotal: 1,
		destination:   destination,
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
	if c.udpStream {
		return c.writePacket(message)
	}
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
	if c.udpStream {
		return nil, false
	}
	return c, true
}

func (c *udpPacketConn) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if c.udpStream {
		return udpcommon.WriteBatch(buffers, destinations, nil, nil, c.WritePacket)
	}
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
	if !destination.IsValid() {
		return 0, E.New("invalid destination address")
	}
	if !destination.IsIP() && len(destination.Fqdn) > 255 {
		return 0, E.New("fqdn too long")
	}
	message := allocMessage()
	*message = udpMessage{
		referenced:    true,
		sessionID:     c.sessionID,
		fragmentTotal: 1,
		destination:   destination,
		data:          buf.As(p),
	}
	defer message.release()
	if c.udpStream {
		err = c.writePacket(message)
	} else {
		err = sendUDPMessage(message, c.writePacket, c.nextPacketID)
	}
	if err != nil {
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
	if !c.udpStream {
		return udpcommon.WithPacked(message.data, message.headerSize(), message.writeHeader, c.quicConn.SendDatagram)
	} else {
		stream, err := c.quicConn.OpenUniStream()
		if err != nil {
			return err
		}
		stopWatch := context.AfterFunc(c.ctx, func() {
			_ = stream.SetWriteDeadline(time.Now())
		})
		buffer := message.pack()
		_, err = stream.Write(buffer.Bytes())
		buffer.Release()
		stream.Close()
		stopWatch()
		if err != nil {
			return err
		}
	}
	return nil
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
	if !c.isServer {
		buffer := buf.NewSize(4)
		defer buffer.Release()
		buffer.WriteByte(Version)
		buffer.WriteByte(CommandDissociate)
		binary.Write(buffer, binary.BigEndian, c.sessionID)
		sendStream, openErr := c.quicConn.OpenUniStream()
		if openErr != nil {
			return
		}
		defer sendStream.Close()
		sendStream.Write(buffer.Bytes())
	}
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

func decodeUDPHeader(message *udpMessage, data []byte) uint16 {
	message.sessionID = binary.BigEndian.Uint16(data[:2])
	message.packetID = binary.BigEndian.Uint16(data[2:4])
	message.fragmentTotal = data[4]
	message.fragmentID = data[5]
	return binary.BigEndian.Uint16(data[6:8])
}

func readUDPMessage(message *udpMessage, reader io.Reader) error {
	var fixed [8]byte
	n, err := io.ReadFull(reader, fixed[:])
	if err != nil {
		if err == io.ErrUnexpectedEOF {
			switch n {
			case 2, 4, 5, 6:
				return io.EOF
			}
		}
		return err
	}

	dataLength := decodeUDPHeader(message, fixed[:])

	message.destination, err = AddressSerializer.ReadAddrPort(reader)
	if err != nil {
		return err
	}

	message.data = buf.NewSize(int(dataLength))
	_, err = message.data.ReadFullFrom(reader, message.data.FreeLen())
	return err
}

func decodeUDPMessage(message *udpMessage, data []byte) error {
	if len(data) < 8 {
		switch len(data) {
		case 0, 2, 4, 5, 6:
			return io.EOF
		default:
			return io.ErrUnexpectedEOF
		}
	}

	dataLength := decodeUDPHeader(message, data[:8])
	reader := bytes.NewReader(data[8:])

	var err error
	message.destination, err = AddressSerializer.ReadAddrPort(reader)
	if err != nil {
		return err
	}

	if reader.Len() != int(dataLength) {
		return io.ErrUnexpectedEOF
	}

	message.data = buf.As(data)
	message.data.Advance(len(data) - reader.Len())
	return nil
}
