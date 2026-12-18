package route

import (
	"context"
	C "github.com/sagernet/sing-box/constant"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
)

func (m *ConnectionManager) spliceConnection(
	ctx context.Context, conn net.Conn,
	remoteConn net.Conn, onClose N.CloseHandlerFunc,
) (bool, error) {
	return false, nil
}

func (m *ConnectionManager) splicePacketConnection(
	ctx context.Context, conn N.PacketConn,
	remote any, metadata *adapter.InboundContext,
	destinationAddress netip.Addr,
	udpTimeout time.Duration,
	onClose N.CloseHandlerFunc,
) (N.PacketConn, bool) {
	return conn, false
}

func packetTimeout(metadata *adapter.InboundContext) time.Duration {
	if metadata.UDPTimeout > 0 {
		return metadata.UDPTimeout
	}
	protocol := metadata.Protocol
	if protocol == "" {
		protocol = C.PortProtocols[metadata.Destination.Port]
	}
	if protocol != "" {
		return C.ProtocolTimeouts[protocol]
	}
	return 0
}
