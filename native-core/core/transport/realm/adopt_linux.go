//go:build linux

package realm

import (
	"net"
	"os"
)

func adoptConnectedSocket(fd int) (net.Conn, error) {
	file := os.NewFile(uintptr(fd), "realm-udp")
	defer file.Close()
	return net.FileConn(file)
}
