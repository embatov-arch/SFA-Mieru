package realm

import (
	"net"
	"net/netip"
)

// PacketInfo preserves the destination address and interface
// of the received UDP datagram.
type PacketInfo struct {
	Addr    netip.Addr
	IfIndex uint32
}

// PacketTransport shares the UDP socket with the native
// QUIC listener without depending on a QUIC implementation.
type PacketTransport interface {
	WriteTo([]byte, net.Addr) (int, error)
	WritePacket([]byte, net.Addr, PacketInfo) (int, error)
}
