//go:build linux && cgo && with_ngtcp2

package transport

/*
#include "engine.h"
*/
import "C"

import (
	"net"
	"net/netip"
	"runtime/cgo"
	"strconv"
	"unsafe"

	"github.com/shenaba/2s-ui/core/transport/realm"
)

func realmAddr(a *C.struct_mq_server_addr) netip.Addr {
	var ip [16]byte
	for i := range ip {
		ip[i] = byte(a.ip[i])
	}
	if a.family == 4 {
		return netip.AddrFrom4([4]byte(ip[:4]))
	}
	if a.family == 6 {
		return netip.AddrFrom16(ip).Unmap()
	}
	return netip.Addr{}
}

// SetRealmInterceptor must run under the listener owner lock.
func (l *ServerListener) SetRealmInterceptor(
	conn *realm.PunchPacketConn,
) {
	if l.raw == nil {
		return
	}

	C.mq_server_listener_set_realm(l.raw, 0)

	if l.realmHandle != 0 {
		cgo.Handle(l.realmHandle).Delete()
		l.realmHandle = 0
	}

	if conn != nil {
		l.realmHandle = uintptr(cgo.NewHandle(conn))
		C.mq_server_listener_set_realm(
			l.raw, C.uintptr_t(l.realmHandle),
		)
	}
}

//export mqGoRealmIntercept
func mqGoRealmIntercept(
	handle C.uintptr_t,
	packet *C.uint8_t,
	length C.size_t,
	peer *C.struct_mq_server_addr,
	local *C.struct_mq_server_addr,
	ifindex C.uint,
) C.int {
	if handle == 0 || length == 0 || length > 65535 {
		return 0
	}

	conn := cgo.Handle(handle).Value().(*realm.PunchPacketConn)
	ip := realmAddr(peer)

	if !ip.IsValid() {
		return 0
	}

	addr := &net.UDPAddr{
		IP:   net.IP(ip.AsSlice()),
		Port: int(peer.port),
	}

	if peer.scope != 0 {
		addr.Zone = strconv.FormatUint(uint64(peer.scope), 10)
	}

	data := unsafe.Slice(
		(*byte)(unsafe.Pointer(packet)), int(length),
	)

	if conn.InterceptPacket(data, addr, realm.PacketInfo{
		Addr:    realmAddr(local),
		IfIndex: uint32(ifindex),
	}) {
		return 1
	}

	return 0
}
