package hysteria

import (
	"github.com/sagernet/sing-quic/internal/udpcommon"

	"io"
	"os"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func (c *udpPacketConn) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	c.readWaitOptions = options
	return options.NeedHeadroom()
}

func (c *udpPacketConn) WaitReadPacket() (buffer *buf.Buffer, destination M.Socksaddr, err error) {
	select {
	case p := <-c.data:
		destination = c.parseAddress(p.host, p.port)
		buffer = p.data
		p.release()
		buffer = c.readWaitOptions.Copy(buffer)
		return
	case <-c.ctx.Done():
		return nil, M.Socksaddr{}, io.ErrClosedPipe
	case <-c.readDeadline.Wait():
		return nil, M.Socksaddr{}, os.ErrDeadlineExceeded
	}
}

func (c *udpPacketConn) CreatePacketBatchReadWaiter() (N.PacketBatchReadWaiter, bool) {
	return udpcommon.NewBatchReader(
		c.ctx,
		c.data,
		c.readDeadline.Wait,
		func(p *udpMessage) (*buf.Buffer, M.Socksaddr) {
			destination := c.parseAddress(p.host, p.port)
			buffer := p.data
			p.release()
			return buffer, destination
		},
	), true
}
