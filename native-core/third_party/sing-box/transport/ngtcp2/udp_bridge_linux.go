//go:build linux && cgo && with_ngtcp2

package transport

import (
	"net"
	"os"
	"sync"
)

// BridgeUDP preserves datagram boundaries and the original routed connection.
// Ownership of raw transfers to the bridge on success.
func BridgeUDP(raw net.Conn) (*os.File, func(), error) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{
		IP: net.IPv4(127, 0, 0, 1),
	})
	if err != nil {
		return nil, nil, err
	}

	local, err := net.DialUDP(
		"udp4", nil, peer.LocalAddr().(*net.UDPAddr),
	)
	if err != nil {
		peer.Close()
		return nil, nil, err
	}

	destination := local.LocalAddr().(*net.UDPAddr)

	file, err := ConnectedUDPFile(local)
	local.Close()
	if err != nil {
		peer.Close()
		return nil, nil, err
	}

	var once sync.Once

	stop := func() {
		once.Do(func() {
			peer.Close()
			raw.Close()
		})
	}

	go func() {
		defer stop()

		buf := make([]byte, 65536)

		for {
			n, source, err := peer.ReadFromUDP(buf)
			if err != nil {
				return
			}

			if source.Port != destination.Port ||
				!source.IP.Equal(destination.IP) {
				continue
			}

			written, err := raw.Write(buf[:n])
			if err != nil || written != n {
				return
			}
		}
	}()

	go func() {
		defer stop()

		buf := make([]byte, 65536)

		for {
			n, err := raw.Read(buf)
			if err != nil {
				return
			}

			written, err := peer.WriteToUDP(
				buf[:n], destination,
			)
			if err != nil || written != n {
				return
			}
		}
	}()

	return file, stop, nil
}
