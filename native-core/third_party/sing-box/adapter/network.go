package adapter

import (
	"context"
	"encoding/hex"
	"github.com/sagernet/sing-box/common/apppackage"
	"github.com/sagernet/sing-box/common/flow"
	"github.com/sagernet/sing-box/common/netmonitor"
	"net"
	"net/netip"
	"strings"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/control"
)

type NetworkManager interface {
	Lifecycle
	Initialize(ruleSets []RuleSet)
	InterfaceFinder() control.InterfaceFinder
	UpdateInterfaces() error
	DefaultNetworkInterface() *NetworkInterface
	NetworkInterfaces() []NetworkInterface
	NetworkEnvironment() uint64
	AutoDetectInterface() bool
	AutoDetectInterfaceFunc() control.Func
	ProtectFunc() control.Func
	DefaultOptions() NetworkOptions
	RegisterAutoRedirectOutputMark(mark uint32) error
	AutoRedirectOutputMark() uint32
	AutoRedirectOutputMarkFunc() control.Func
	RegisterBridgeInterface(interfaceName string)
	BridgeInterfaces() []string
	RegisterHostPort(port flow.RoutedPort)
	HostPort() flow.RoutedPort
	NetworkMonitor() netmonitor.NetworkUpdateMonitor
	InterfaceMonitor() netmonitor.DefaultInterfaceMonitor
	PackageManager() apppackage.PackageManager
	NeedWIFIState() bool
	WIFIState() WIFIState
	UpdateWIFIState(ctx context.Context)
	ResetNetwork(ctx context.Context)
	FlushSystemDNSCache()
	ReleaseMemory(ctx context.Context)
}

type NetworkOptions struct {
	BindInterface        string
	RoutingMark          uint32
	DomainResolver       string
	DomainResolveOptions DNSQueryOptions
	NetworkStrategy      *C.NetworkStrategy
	NetworkType          []C.InterfaceType
	FallbackNetworkType  []C.InterfaceType
	FallbackDelay        time.Duration
}

type InterfaceUpdateListener interface {
	InterfaceUpdated(ctx context.Context)
}

type SystemDNSCacheFlusher interface {
	FlushSystemDNSCache()
}

type WIFIState struct {
	SSID  string
	BSSID string
}

func NormalizeWIFIBSSID(bssid string) string {
	bssid = strings.TrimSpace(bssid)
	if bssid == "" {
		return ""
	}
	parsed, err := net.ParseMAC(bssid)
	if err == nil && len(parsed) == 6 {
		return parsed.String()
	}
	if len(bssid) == 12 {
		decoded, err := hex.DecodeString(bssid)
		if err == nil {
			return net.HardwareAddr(decoded).String()
		}
	}
	return bssid
}

type NetworkInterface struct {
	control.Interface
	Type             C.InterfaceType
	DNSServers       []string
	DNSSearchDomains []string
	Gateways         []netip.Addr
	Expensive        bool
	Constrained      bool
}
