package mieru

import (
    "context"
    "fmt"
    "net"

    "github.com/sagernet/sing-box/adapter"
    "github.com/sagernet/sing-box/common/dialer"
    C "github.com/sagernet/sing-box/constant"
    "github.com/sagernet/sing-box/option"
    "github.com/sagernet/sing/service"
    mierucommon "github.com/enfein/mieru/v3/apis/common"
)

type mieruDNSResolver struct {
    router adapter.DNSRouter
    options adapter.DNSQueryOptions
}

var _ mierucommon.DNSResolver = (*mieruDNSResolver)(nil)

func newMieruDNSResolver(
    ctx context.Context,
    options option.DialerOptions,
) (*mieruDNSResolver, error) {
    router := service.FromContext[adapter.DNSRouter](ctx)
    if router == nil {
        return nil, fmt.Errorf("mieru: DNS router unavailable")
    }

    query, err := dialer.NewDNSQueryOptions(
        ctx, options.DomainResolver, false,
    )
    if err != nil {
        return nil, err
    }

    return &mieruDNSResolver{
        router: router,
        options: query,
    }, nil
}

func (r *mieruDNSResolver) LookupIP(
    ctx context.Context,
    network, host string,
) ([]net.IP, error) {
    options := r.options

    switch network {
    case "ip4":
        options.Strategy = C.DomainStrategyIPv4Only
    case "ip6":
        options.Strategy = C.DomainStrategyIPv6Only
    case "", "ip":
    default:
        return nil, net.UnknownNetworkError(network)
    }

    addresses, err := r.router.Lookup(ctx, host, options)
    if err != nil {
        return nil, err
    }

    ips := make([]net.IP, 0, len(addresses))
    for _, address := range addresses {
        address = address.Unmap()

        if network == "ip4" && !address.Is4() {
            continue
        }
        if network == "ip6" && !address.Is6() {
            continue
        }

        ips = append(ips, net.IP(address.AsSlice()))
    }

    if len(ips) == 0 {
        return nil, fmt.Errorf("mieru: no IP for %s", host)
    }

    return ips, nil
}
