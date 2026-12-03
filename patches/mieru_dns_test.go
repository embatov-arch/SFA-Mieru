package mieru

import (
    "context"
    "net/netip"
    "testing"

    "github.com/sagernet/sing-box/adapter"
    C "github.com/sagernet/sing-box/constant"
    mierucommon "github.com/enfein/mieru/v3/apis/common"
)

type testDNSRouter struct {
    adapter.DNSRouter
}

func (testDNSRouter) Lookup(
    ctx context.Context,
    host string,
    options adapter.DNSQueryOptions,
) ([]netip.Addr, error) {
    if options.Strategy == C.DomainStrategyIPv6Only {
        return []netip.Addr{
            netip.MustParseAddr("2001:db8::1"),
        }, nil
    }
    return []netip.Addr{
        netip.MustParseAddr("127.0.0.1"),
    }, nil
}

func TestMieruUDPDomainResolution(t *testing.T) {
    resolver := &mieruDNSResolver{
        router: testDNSRouter{},
    }

    for _, tc := range []struct {
        network string
        expected string
    }{
        {"udp4", "127.0.0.1"},
        {"udp6", "2001:db8::1"},
    } {
        addr, err := mierucommon.ResolveUDPAddr(
            context.Background(),
            resolver,
            tc.network,
            "mieru.example:8444",
        )

        if err != nil {
            t.Fatal(err)
        }
        if addr.IP.String() != tc.expected || addr.Port != 8444 {
            t.Fatalf("unexpected address: %v", addr)
        }
    }
}
