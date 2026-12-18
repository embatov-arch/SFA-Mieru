//go:build linux && cgo && with_ngtcp2

package tuicnative

import (
	"context"
	"errors"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
	"github.com/shenaba/2s-ui/core/transport/realm"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
	mq "github.com/shenaba/2s-ui/core/transport/ngtcp2"
)

func RegisterHysteria2Outbound(registry *outbound.Registry) {
	outbound.Register[option.Hysteria2OutboundOptions](registry, C.TypeHysteria2, NewHysteria2Outbound)
}

// First native profile: verified TLS, optional Salamander/Gecko and port hopping, no Realm,
// BBR or negotiated Brutal. Unsupported options fail closed. No quic-go fallback.
func NewHysteria2Outbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.Hysteria2OutboundOptions) (adapter.Outbound, error) {
	t := options.TLS
	if t == nil || !t.Enabled {
		return nil, C.ErrTLSRequired
	}
	if err := validateNativeOptions(t, options.QUICOptions); err != nil {
		return nil, err
	}
	if options.Password == "" || strings.IndexByte(options.Password, 0) >= 0 {
		return nil, errors.New("invalid Hysteria2 password")
	}

	hops, hopMin, hopMax, err := parseHopOptions(options.ServerPorts, time.Duration(options.HopInterval), time.Duration(options.HopIntervalMax))
	if err != nil {
		return nil, err
	}
	salamander := ""
	gecko := false
	minp, maxp := 0, 0
	if options.Obfs != nil {
		switch options.Obfs.Type {
		case "salamander":
		case "gecko":
			gecko = true
			minp, maxp = options.Obfs.GeckoOptions.MinPacketSize, options.Obfs.GeckoOptions.MaxPacketSize
			if minp == 0 {
				minp = 512
			}
			if maxp == 0 {
				maxp = 1200
			}
			if minp < 1 || minp > maxp || maxp > 2048 {
				return nil, errors.New("invalid Gecko packet sizes")
			}
		default:
			return nil, errors.New("unknown Hysteria2 obfuscation")
		}
		salamander = options.Obfs.Password
		if salamander == "" || len(salamander) > 128 || strings.IndexByte(salamander, 0) >= 0 {
			return nil, errors.New("invalid Salamander password")
		}
	}
	if options.UpMbps < 0 || options.DownMbps < 0 || uint64(options.UpMbps) > ^uint64(0)/125000 || uint64(options.DownMbps) > ^uint64(0)/125000 {
		return nil, errors.New("invalid Hysteria2 bandwidth")
	}

	if len(t.ALPN) > 0 && (len(t.ALPN) != 1 || t.ALPN[0] != "h3") {
		return nil, errors.New("native Hysteria2 requires h3 ALPN")
	}
	host := t.ServerName

	if options.Realm != nil {
		if options.Server != "" ||
			options.ServerPort != 0 ||
			len(options.ServerPorts) > 0 {
			return nil, errors.New(
				"realm conflicts with server, server_port and server_ports")
		}

		u, err := url.Parse(options.Realm.ServerURL)
		if err != nil {
			return nil, err
		}
		if u.Hostname() == "" {
			return nil, errors.New("missing Realm server hostname")
		}
		if host == "" {
			host = u.Hostname()
		}
	} else if host == "" {
		host = options.Server
	}

	if host == "" {
		return nil, errors.New("native Hysteria2 requires a server address")
	}
	ca := t.CertificatePath
	if ca == "" {
		ca = mirzaDefaultCA()
	}
	if _, err := os.Stat(ca); err != nil {
		return nil, err
	}
	realmSTUNServersIsDomain := options.Realm != nil && options.Realm.STUNServersIsDomain()
	d, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   options.ServerIsDomain() || realmSTUNServersIsDomain,
		ResolverOnDetour: realmSTUNServersIsDomain,
		NewDialer:        realmSTUNServersIsDomain,
	})
	if err != nil {
		return nil, err
	}
	var realmOptions *realm.Options
	if options.Realm != nil {
		var queryOptions adapter.DNSQueryOptions
		if realmSTUNServersIsDomain {
			queryOptions = d.(dialer.ResolveDialer).QueryOptions()
		}
		var httpClientTransport adapter.HTTPTransport
		httpClientTransport, err = service.FromContext[adapter.HTTPClientManager](ctx).ResolveTransport(ctx, logger, common.PtrValueOrDefault(options.Realm.HTTPClient))
		if err != nil {
			return nil, E.Cause(err, "create realm http client")
		}
		dnsRouter := service.FromContext[adapter.DNSRouter](ctx)
		realmOptions = &realm.Options{
			ServerURL:   options.Realm.ServerURL,
			Token:       options.Realm.Token,
			RealmID:     options.Realm.RealmID,
			STUNServers: options.Realm.STUNServers,
			HTTPClient:  &http.Client{Transport: httpClientTransport},
			Resolver: func(ctx context.Context, host string, ipv4, ipv6 bool) ([]netip.Addr, error) {
				dnsOptions := queryOptions
				switch {
				case ipv4 && !ipv6:
					dnsOptions.Strategy = C.DomainStrategyIPv4Only
				case !ipv4 && ipv6:
					dnsOptions.Strategy = C.DomainStrategyIPv6Only
				}
				return dnsRouter.Lookup(ctx, host, dnsOptions)
			},
			Logger:    logger,
			IPVersion: options.Realm.IPVersion,
		}
		if options.Realm.PortMapping != nil && options.Realm.PortMapping.Enabled {
			realmOptions.PortMapping = &realm.PortMappingOptions{
				Timeout:  time.Duration(options.Realm.PortMapping.Timeout),
				Lifetime: time.Duration(options.Realm.PortMapping.Lifetime),
			}
		}
	}

	network := options.Network.Build()
	client := newMirzaClient(ctx, d, options.ServerOptions.Build(), ca, host, "h3", mq.BBR, [16]byte{}, options.Password, 0)
	client.quicOptions, _ = mq.ProxyOptions(options.QUICOptions) // validated above
	if err := client.quicOptions.SetBBRProfile(options.BBRProfile); err != nil {
		return nil, err
	}
	client.hysteria2 = true
	client.logger = logger
	client.realmOptions = realmOptions

	if realmOptions != nil {
		client.controlClient, err = realm.NewControlClient(
			realmOptions.ServerURL,
			realmOptions.Token,
			realmOptions.HTTPClient,
		)
		if err != nil {
			return nil, err
		}
	}

	client.insecure = t.Insecure
	client.browser = !options.DisableChromeParrot
	client.upBPS, client.downBPS = uint64(options.UpMbps)*125000, uint64(options.DownMbps)*125000
	client.brutalDebug = options.BrutalDebug
	client.salamander = salamander
	client.gecko, client.geckoMin, client.geckoMax = gecko, minp, maxp
	client.hopPorts, client.hopMin, client.hopMax = hops, hopMin, hopMax
	client.udpDisabled = !slices.Contains(network, N.NetworkUDP)
	logger.Info("mirzaquic native Hysteria2 outbound enabled (ngtcp2 + nghttp3)")
	return &Outbound{Adapter: outbound.NewAdapterWithDialerOptions(C.TypeHysteria2, tag, network, options.DialerOptions), logger: logger, client: client}, nil
}
