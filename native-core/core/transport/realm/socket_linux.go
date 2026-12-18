//go:build linux

package realm

import (
	"errors"
	"net"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type SocketTransport struct {
	conn *net.UDPConn
	v4   *ipv4.PacketConn
	v6   *ipv6.PacketConn
}

var _ PacketTransport = (*SocketTransport)(nil)

func NewSocketTransport(conn *net.UDPConn) *SocketTransport {
	return &SocketTransport{
		conn: conn,
		v4:   ipv4.NewPacketConn(conn),
		v6:   ipv6.NewPacketConn(conn),
	}
}

func (s *SocketTransport) WriteTo(
	b []byte, addr net.Addr,
) (int, error) {
	return s.conn.WriteTo(b, addr)
}

func (s *SocketTransport) WritePacket(
	b []byte, addr net.Addr, info PacketInfo,
) (int, error) {
	peer, ok := addr.(*net.UDPAddr)
	if !ok || peer == nil {
		return 0, errors.New("invalid Realm UDP peer")
	}

	if !info.Addr.IsValid() && info.IfIndex == 0 {
		return s.conn.WriteTo(b, addr)
	}

	if peer.IP.To4() != nil {
		cm := &ipv4.ControlMessage{
			IfIndex: int(info.IfIndex),
		}

		if info.Addr.IsValid() {
			cm.Src = net.IP(info.Addr.Unmap().AsSlice()).To4()
			if cm.Src == nil {
				return 0, errors.New("Realm IPv4 source mismatch")
			}
		}

		return s.v4.WriteTo(b, cm, peer)
	}

	cm := &ipv6.ControlMessage{
		IfIndex: int(info.IfIndex),
	}

	if info.Addr.IsValid() {
		if !info.Addr.Is6() || info.Addr.Is4In6() {
			return 0, errors.New("Realm IPv6 source mismatch")
		}
		cm.Src = net.IP(info.Addr.AsSlice())
	}

	return s.v6.WriteTo(b, cm, peer)
}
