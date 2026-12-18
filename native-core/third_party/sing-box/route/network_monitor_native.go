//go:build linux && !android && cgo && with_zeptun_native

package route

import (
	"github.com/sagernet/sing-box/common/netmonitor"
	"github.com/sagernet/sing/common/logger"
)

func newNetworkMonitor(l logger.Logger) (netmonitor.NetworkUpdateMonitor, error) {
	return netmonitor.NewNetworkUpdateMonitor(l)
}

func newDefaultInterfaceMonitor(
	monitor netmonitor.NetworkUpdateMonitor,
	l logger.Logger,
	options netmonitor.DefaultInterfaceMonitorOptions,
) (netmonitor.DefaultInterfaceMonitor, error) {
	return netmonitor.NewDefaultInterfaceMonitor(
		monitor, l,
		netmonitor.DefaultInterfaceMonitorOptions(options),
	)
}
