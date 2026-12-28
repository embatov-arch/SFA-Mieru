package zeptun

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/service"
	"golang.org/x/sys/unix"
)

// Keep the SFA TunInboundOptions type so daemon overrides (per-app VPN)
// reach VpnService exactly as they do with a normal Android profile.
type mobile struct {
	logger           log.ContextLogger
	platform         adapter.PlatformInterface
	network          adapter.NetworkManager
	platformOptions  option.TunPlatformOptions
	device           tun.Options
	dns              []netip.Addr
	timeout          int64
	routes, excluded []adapter.RuleSet
}

type vpnOpener interface {
	OpenZeptunFD(*tun.Options, option.TunPlatformOptions) error
}

func split(prefixes []netip.Prefix, v4, v6 *[]netip.Prefix) {
	for _, p := range prefixes {
		if p.Addr().Is4() {
			*v4 = append(*v4, p)
		} else {
			*v6 = append(*v6, p)
		}
	}
}

func (z *Inbound) configure(ctx context.Context, logger log.ContextLogger, o option.TunInboundOptions) error {
	if o.AutoRedirect || o.MultiQueue || o.NetNs != "" || o.GSO {
		return fmt.Errorf("Zeptun R1 requires Android VPN mode without root auto-redirect, multiqueue, netns or GSO")
	}
	if len(o.IncludeUID)+len(o.ExcludeUID)+len(o.IncludeUIDRange)+len(o.ExcludeUIDRange)+len(o.IncludeAndroidUser) > 0 {
		return fmt.Errorf("Android VPN requires include_package or exclude_package for per-app routing")
	}
	if len(o.Inet4Address)+len(o.Inet6Address)+len(o.Inet4RouteAddress)+len(o.Inet6RouteAddress)+len(o.Inet4RouteExcludeAddress)+len(o.Inet6RouteExcludeAddress) > 0 {
		return fmt.Errorf("use address, route_address and route_exclude_address in the TUN profile")
	}
	if o.MTU == 0 {
		o.MTU = 1500
	}
	if o.MTU < 576 || o.MTU > 65535 {
		return fmt.Errorf("invalid TUN MTU %d", o.MTU)
	}
	z.logger = logger
	z.platform = service.FromContext[adapter.PlatformInterface](ctx)
	z.network = service.FromContext[adapter.NetworkManager](ctx)
	if o.Platform != nil {
		z.platformOptions = *o.Platform
	}
	z.timeout = time.Duration(o.UDPTimeout).Milliseconds()
	if o.UDPTimeout == 0 {
		z.timeout = 30000
	}
	if z.timeout < 1 || z.timeout > 4294967295 {
		return fmt.Errorf("invalid UDP timeout")
	}
	d := &z.device
	*d = tun.Options{
		Name: o.InterfaceName, MTU: o.MTU, AutoRoute: o.AutoRoute, StrictRoute: o.StrictRoute,
		DNSMode: o.DNSMode, DNSAddress: o.DNSAddress, IncludePackage: o.IncludePackage, ExcludePackage: o.ExcludePackage,
		IncludeInterface: o.IncludeInterface, ExcludeInterface: o.ExcludeInterface, Logger: logger,
	}
	split(o.Address, &d.Inet4Address, &d.Inet6Address)
	split(o.RouteAddress, &d.Inet4RouteAddress, &d.Inet6RouteAddress)
	split(o.RouteExcludeAddress, &d.Inet4RouteExcludeAddress, &d.Inet6RouteExcludeAddress)
	for _, group := range []struct {
		names []string
		out   *[]adapter.RuleSet
	}{
		{o.RouteAddressSet, &z.routes}, {o.RouteExcludeAddressSet, &z.excluded},
	} {
		for _, name := range group.names {
			rs, ok := z.router.RuleSet(name)
			if !ok {
				return fmt.Errorf("missing TUN route rule-set %q", name)
			}
			*group.out = append(*group.out, rs)
		}
	}
	return nil
}

func (z *Inbound) openVPN(scope *adapter.Scope) error {
	opener, ok := z.platform.(vpnOpener)
	if !ok || !z.platform.UsePlatformInterface() {
		return fmt.Errorf("Zeptun R1 needs Android VpnService")
	}
	d := &z.device
	d.InterfaceMonitor = z.network.InterfaceMonitor()
	if d.InterfaceMonitor == nil {
		return fmt.Errorf("missing Android interface monitor")
	}
	d.BridgeInterface = z.network.BridgeInterfaces()
	for _, rs := range z.routes {
		for _, set := range rs.ExtractIPSet() {
			split(set.Prefixes(), &d.Inet4RouteAddress, &d.Inet6RouteAddress)
		}
	}
	for _, rs := range z.excluded {
		for _, set := range rs.ExtractIPSet() {
			split(set.Prefixes(), &d.Inet4RouteExcludeAddress, &d.Inet6RouteExcludeAddress)
		}
	}
	// Only the virtual resolver addresses are implicit. Explicit DNS servers
	// follow the user's route rules, including hijack-dns if configured.
	if d.DNSModeOrDefault() != tun.DNSModeDisabled && len(d.DNSAddress) == 0 {
		v4, _ := d.Inet4DNSAddress()
		v6, _ := d.Inet6DNSAddress()
		z.dns = append(v4, v6...)
	}
	if err := opener.OpenZeptunFD(d, z.platformOptions); err != nil {
		return fmt.Errorf("open Android VPN: %w", err)
	}
	fd := d.FileDescriptor
	unix.CloseOnExec(fd)
	// Scope unwinds in reverse order. Stop and join R1 before closing the FD.
	scope.Add(func() error { return unix.Close(fd) })
	if err := z.platform.ProcessPlatformOptions(z.platformOptions); err != nil {
		return err
	}
	cfg, err := json.Marshal(map[string]any{
		"preset": "mobile", "log_level": "warn",
		"tun":     map[string]any{"fd": fd, "mtu": d.MTU, "configure": false, "offload": false, "queues": 1},
		"stack":   map[string]any{"mode": "userspace", "udp_nat": "address_port", "icmp": "drop", "udp_idle_timeout_ms": z.timeout},
		"io":      map[string]any{"backend": "epoll", "monitor_network": false, "elastic": "off"},
		"route":   map[string]bool{"auto_route": false},
		"handler": map[string]string{"kind": "direct"},
		"dns":     map[string]bool{"systemd_resolved": false, "hijack": false, "fake_ip": false},
	})
	z.cfg = cfg
	return err
}
