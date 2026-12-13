//go:build linux && (amd64 || arm64)

package netbatch

import (
	"encoding/binary"
	"syscall"
	"unsafe"
)

func appendControl(b []byte, off, level, typ, size int, value uint32) int {
	n := syscall.CmsgSpace(size)
	c := b[off : off+n]
	clear(c)
	h := (*syscall.Cmsghdr)(unsafe.Pointer(&c[0]))
	h.Len = uint64(syscall.CmsgLen(size))
	h.Level = int32(level)
	h.Type = int32(typ)
	if size == 2 {
		binary.NativeEndian.PutUint16(c[syscall.CmsgLen(0):], uint16(value))
	} else {
		binary.NativeEndian.PutUint32(c[syscall.CmsgLen(0):], value)
	}
	return off + n
}

// EnableECN configures receive ancillary data on the existing socket. Per-message
// markings preserve the socket DSCP and can be batched together with UDP_SEGMENT.
func (b *Batch) EnableECN() bool {
	ok := false
	e := b.raw.Control(func(fd uintptr) {
		f := int(fd)
		domain, err := syscall.GetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_DOMAIN)
		if err != nil {
			return
		}
		b.connectedV4 = domain == syscall.AF_INET
		if domain == syscall.AF_INET6 {
			if peer, err := syscall.Getpeername(f); err == nil {
				if v, ok := peer.(*syscall.SockaddrInet6); ok {
					b.connectedV4 = v.Addr[0] == 0 && v.Addr[1] == 0 && v.Addr[2] == 0 && v.Addr[3] == 0 && v.Addr[4] == 0 && v.Addr[5] == 0 && v.Addr[6] == 0 && v.Addr[7] == 0 && v.Addr[8] == 0 && v.Addr[9] == 0 && v.Addr[10] == 255 && v.Addr[11] == 255
				}
			}
			tos, err := syscall.GetsockoptInt(f, syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS)
			if err != nil {
				return
			}
			b.tos6 = uint8(tos)
			if syscall.SetsockoptInt(f, syscall.IPPROTO_IPV6, syscall.IPV6_RECVTCLASS, 1) != nil {
				return
			}
			// IPv6-only sockets need no IPv4 ancillary support.
			only, err := syscall.GetsockoptInt(f, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY)
			if err == nil && only != 0 {
				ok = true
				return
			}
		}
		tos, err := syscall.GetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_TOS)
		if err != nil {
			return
		}
		b.tos4 = uint8(tos)
		ok = syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_RECVTOS, 1) == nil
	})
	b.ecn = e == nil && ok
	return b.ecn
}
func (b *Batch) ECNEnabled() bool { return b.ecn }
