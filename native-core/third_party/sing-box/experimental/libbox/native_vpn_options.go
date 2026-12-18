package libbox

import (
	"net/netip"
	"runtime"

	"github.com/sagernet/sing-box/common/netmonitor"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"go4.org/netipx"
)

type nativeVPNOptions struct {
	Name                                               string
	MTU                                                uint32
	AutoRoute, StrictRoute                             bool
	DNSMode                                            string
	DNSAddress                                         []netip.Addr
	Inet4Address, Inet6Address                         []netip.Prefix
	Inet4RouteAddress, Inet6RouteAddress               []netip.Prefix
	Inet4RouteExcludeAddress, Inet6RouteExcludeAddress []netip.Prefix
	IncludePackage, ExcludePackage                     []string
	InterfaceMonitor                                   netmonitor.DefaultInterfaceMonitor
}

const autoRouteUseSubRanges = runtime.GOOS == "darwin"

func (o *nativeVPNOptions) DNSModeOrDefault() string {
	if o.DNSMode == "" {
		if o.AutoRoute {
			return DNSModeHijack
		}
		return DNSModeDisabled
	}
	return o.DNSMode
}

func (o *nativeVPNOptions) DNSServerAddress() ([]netip.Addr, error) {
	inet4DNS, err := o.Inet4DNSAddress()
	if err != nil {
		return nil, err
	}
	inet6DNS, err := o.Inet6DNSAddress()
	if err != nil {
		return nil, err
	}
	return append(inet4DNS, inet6DNS...), nil
}

func (o *nativeVPNOptions) Inet4DNSAddress() ([]netip.Addr, error) {
	if len(o.Inet4Address) == 0 {
		return nil, nil
	}
	if len(o.DNSAddress) > 0 {
		return common.Filter(o.DNSAddress, netip.Addr.Is4), nil
	}
	if HasNextAddress(o.Inet4Address[0], 1) {
		return []netip.Addr{o.Inet4Address[0].Addr().Next()}, nil
	}
	if !(len(o.Inet6Address) > 0 && HasNextAddress(o.Inet6Address[0], 1)) {
		return nil, E.New("no IPv4 server configured and no usable next address in ", o.Inet4Address[0], " for DNS")
	}
	return nil, nil
}

func (o *nativeVPNOptions) Inet6DNSAddress() ([]netip.Addr, error) {
	if len(o.Inet6Address) == 0 {
		return nil, nil
	}
	if len(o.DNSAddress) > 0 {
		return common.Filter(o.DNSAddress, netip.Addr.Is6), nil
	}
	if HasNextAddress(o.Inet6Address[0], 1) {
		return []netip.Addr{o.Inet6Address[0].Addr().Next()}, nil
	}
	if !(len(o.Inet4Address) > 0 && HasNextAddress(o.Inet4Address[0], 1)) {
		return nil, E.New("no IPv6 server configured and no usable next address in ", o.Inet6Address[0], " for DNS")
	}
	return nil, nil
}

func (o *nativeVPNOptions) BuildAutoRouteRanges(underNetworkExtension bool) ([]netip.Prefix, error) {
	var routeRanges []netip.Prefix
	if len(o.Inet4Address) > 0 {
		var inet4Ranges []netip.Prefix
		if len(o.Inet4RouteAddress) > 0 {
			inet4Ranges = o.Inet4RouteAddress
			if runtime.GOOS == "darwin" {
				for _, address := range o.Inet4Address {
					if address.Bits() < 32 {
						inet4Ranges = append(inet4Ranges, address.Masked())
					}
				}
			}
		} else if o.AutoRoute {
			if autoRouteUseSubRanges && !underNetworkExtension {
				inet4Ranges = []netip.Prefix{
					netip.PrefixFrom(netip.AddrFrom4([4]byte{0: 1}), 8),
					netip.PrefixFrom(netip.AddrFrom4([4]byte{0: 2}), 7),
					netip.PrefixFrom(netip.AddrFrom4([4]byte{0: 4}), 6),
					netip.PrefixFrom(netip.AddrFrom4([4]byte{0: 8}), 5),
					netip.PrefixFrom(netip.AddrFrom4([4]byte{0: 16}), 4),
					netip.PrefixFrom(netip.AddrFrom4([4]byte{0: 32}), 3),
					netip.PrefixFrom(netip.AddrFrom4([4]byte{0: 64}), 2),
					netip.PrefixFrom(netip.AddrFrom4([4]byte{0: 128}), 1),
				}
			} else {
				inet4Ranges = []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0)}
			}
		} else if runtime.GOOS == "darwin" {
			for _, address := range o.Inet4Address {
				if address.Bits() < 32 {
					inet4Ranges = append(inet4Ranges, address.Masked())
				}
			}
		}
		if len(o.Inet4RouteExcludeAddress) == 0 {
			routeRanges = append(routeRanges, inet4Ranges...)
		} else {
			var builder netipx.IPSetBuilder
			for _, inet4Range := range inet4Ranges {
				builder.AddPrefix(inet4Range)
			}
			for _, prefix := range o.Inet4RouteExcludeAddress {
				builder.RemovePrefix(prefix)
			}
			resultSet, err := builder.IPSet()
			if err != nil {
				return nil, E.Cause(err, "build IPv4 route address")
			}
			routeRanges = append(routeRanges, resultSet.Prefixes()...)
		}
	}
	if len(o.Inet6Address) > 0 {
		var inet6Ranges []netip.Prefix
		if len(o.Inet6RouteAddress) > 0 {
			inet6Ranges = o.Inet6RouteAddress
			if runtime.GOOS == "darwin" {
				for _, address := range o.Inet6Address {
					if address.Bits() < 32 {
						inet6Ranges = append(inet6Ranges, address.Masked())
					}
				}
			}
		} else if o.AutoRoute {
			if autoRouteUseSubRanges && !underNetworkExtension {
				inet6Ranges = []netip.Prefix{
					netip.PrefixFrom(netip.AddrFrom16([16]byte{0: 1}), 8),
					netip.PrefixFrom(netip.AddrFrom16([16]byte{0: 2}), 7),
					netip.PrefixFrom(netip.AddrFrom16([16]byte{0: 4}), 6),
					netip.PrefixFrom(netip.AddrFrom16([16]byte{0: 8}), 5),
					netip.PrefixFrom(netip.AddrFrom16([16]byte{0: 16}), 4),
					netip.PrefixFrom(netip.AddrFrom16([16]byte{0: 32}), 3),
					netip.PrefixFrom(netip.AddrFrom16([16]byte{0: 64}), 2),
					netip.PrefixFrom(netip.AddrFrom16([16]byte{0: 128}), 1),
				}
			} else {
				inet6Ranges = []netip.Prefix{netip.PrefixFrom(netip.IPv6Unspecified(), 0)}
			}
		} else if runtime.GOOS == "darwin" {
			for _, address := range o.Inet6Address {
				if address.Bits() < 32 {
					inet6Ranges = append(inet6Ranges, address.Masked())
				}
			}
		}
		if len(o.Inet6RouteExcludeAddress) == 0 {
			routeRanges = append(routeRanges, inet6Ranges...)
		} else {
			var builder netipx.IPSetBuilder
			for _, inet6Range := range inet6Ranges {
				builder.AddPrefix(inet6Range)
			}
			for _, prefix := range o.Inet6RouteExcludeAddress {
				builder.RemovePrefix(prefix)
			}
			resultSet, err := builder.IPSet()
			if err != nil {
				return nil, E.Cause(err, "build IPv6 route address")
			}
			routeRanges = append(routeRanges, resultSet.Prefixes()...)
		}
	}
	return routeRanges, nil
}

func HasNextAddress(prefix netip.Prefix, count int) bool {
	checkAddr := prefix.Addr()
	for range count {
		checkAddr = checkAddr.Next()
	}
	return prefix.Contains(checkAddr)
}
