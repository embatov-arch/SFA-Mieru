package udpcommon

import (
	"sync"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
)

func TestAddressCache(t *testing.T) {
	var cache AddressCache[string, M.Socksaddr]
	calls := 0

	parse := func(s string) M.Socksaddr {
		calls++
		return M.ParseSocksaddr(s).Unwrap()
	}

	for _, s := range []string{
		"",
		"203.0.113.1:443",
		"[2001:db8::1]:443",
		"example.org:53",
		"203.0.113.1:80",
	} {
		want := M.ParseSocksaddr(s).Unwrap()
		before := calls

		for range 100 {
			if cache.Get(s, parse) != want {
				t.Fatal("address mismatch")
			}
		}

		if calls-before != 1 {
			t.Fatal("address converted more than once")
		}
	}
}

func TestAddressCacheConcurrent(t *testing.T) {
	var cache AddressCache[M.Socksaddr, string]
	var wg sync.WaitGroup

	for _, s := range []string{
		"203.0.113.1:443",
		"203.0.113.1:53",
		"[2001:db8::1]:443",
		"example.org:443",
	} {
		wg.Add(1)

		go func(s string) {
			defer wg.Done()

			address := M.ParseSocksaddr(s)

			for range 1000 {
				if cache.Get(address, M.Socksaddr.String) != address.String() {
					t.Error("concurrent address mismatch")
					return
				}
			}
		}(s)
	}

	wg.Wait()
}

var benchmarkAddress M.Socksaddr
var benchmarkString string

func BenchmarkAddressCache(b *testing.B) {
	addresses := []M.Socksaddr{
		M.ParseSocksaddr("203.0.113.1:443"),
		M.ParseSocksaddr("[2001:db8::1]:443"),
	}

	strings := []string{
		addresses[0].String(),
		addresses[1].String(),
	}

	parse := func(s string) M.Socksaddr {
		return M.ParseSocksaddr(s).Unwrap()
	}

	for _, scenario := range []struct {
		name string
		mask int
	}{
		{"Repeated", 0},
		{"Alternating", 1},
	} {
		b.Run(scenario.name+"/ParseDirect", func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				benchmarkAddress = parse(strings[i&scenario.mask])
			}
		})

		b.Run(scenario.name+"/ParseCached", func(b *testing.B) {
			var cache AddressCache[string, M.Socksaddr]
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				benchmarkAddress = cache.Get(
					strings[i&scenario.mask], parse,
				)
			}
		})

		b.Run(scenario.name+"/FormatDirect", func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				benchmarkString = addresses[i&scenario.mask].String()
			}
		})

		b.Run(scenario.name+"/FormatCached", func(b *testing.B) {
			var cache AddressCache[M.Socksaddr, string]
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				benchmarkString = cache.Get(
					addresses[i&scenario.mask],
					M.Socksaddr.String,
				)
			}
		})
	}
}
