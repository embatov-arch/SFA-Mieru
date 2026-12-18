//go:build linux

package realm

import (
	"errors"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// ConnectPacketSocket connects the existing UDP socket
// without creating a new NAT mapping.
func ConnectPacketSocket(
	conn net.PacketConn,
	peer netip.AddrPort,
) (net.Conn, error) {
	if !peer.IsValid() || peer.Port() == 0 {
		return nil, errors.New("invalid Realm peer")
	}

	sc, ok := conn.(syscall.Conn)
	if !ok {
		return nil, errors.New("Realm requires a native UDP socket")
	}

	raw, err := sc.SyscallConn()
	if err != nil {
		return nil, err
	}

	var socketErr error
	var fd int = -1

	err = raw.Control(func(n uintptr) {
		local, e := unix.Getsockname(int(n))
		if e != nil {
			socketErr = e
			return
		}

		ip := peer.Addr().Unmap()
		var sa unix.Sockaddr

		switch local.(type) {
		case *unix.SockaddrInet4:
			if !ip.Is4() {
				socketErr = errors.New("Realm address family mismatch")
				return
			}
			sa = &unix.SockaddrInet4{
				Port: int(peer.Port()),
				Addr: ip.As4(),
			}

		case *unix.SockaddrInet6:
			a := &unix.SockaddrInet6{
				Port: int(peer.Port()),
				Addr: ip.As16(),
			}
			if ip.Zone() != "" {
				iface, e := net.InterfaceByName(ip.Zone())
				if e != nil {
					socketErr = e
					return
				}
				a.ZoneId = uint32(iface.Index)
			}
			sa = a

		default:
			socketErr = errors.New("unsupported Realm socket")
			return
		}

		socketErr = unix.Connect(int(n), sa)
		if socketErr != nil {
			return
		}

		fd, socketErr = unix.FcntlInt(
			n, unix.F_DUPFD_CLOEXEC, 0,
		)
	})

	if err != nil || socketErr != nil {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return nil, errors.Join(err, socketErr)
	}

	return adoptConnectedSocket(fd)
}
