//go:build linux && cgo && with_ngtcp2

package transport

import M "github.com/sagernet/sing/common/metadata"

// TUIC v5 wire address types. Use the existing lightweight metadata codec;
// no import of sing-quic, and no new networking stack.
var TUICAddress = M.NewSerializer(
	M.AddressFamilyByte(0x00, M.AddressFamilyFqdn),
	M.AddressFamilyByte(0x01, M.AddressFamilyIPv4),
	M.AddressFamilyByte(0x02, M.AddressFamilyIPv6),
	M.AddressFamilyByte(0xff, M.AddressFamilyEmpty),
)
