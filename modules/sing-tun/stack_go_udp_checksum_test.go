package tun

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	M "github.com/sagernet/sing/common/metadata"
)

func TestGoUDPChecksumTemplate(t *testing.T) {
	for _, version := range []uint8{4, 6} {
		client := M.ParseSocksaddr("198.18.0.2:12345")

		remotes := []string{
			"203.0.113.1:443",
			"192.0.2.255:65535",
			"255.255.255.255:53",
			"0.0.0.0:0",
		}

		if version == 6 {
			client = M.ParseSocksaddr("[2001:db8::2]:12345")

			remotes = append(remotes,
				"[2001:db8::1]:443",
				"[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:53",
				"[::]:0",
			)
		}

		for _, address := range remotes {
			remote := M.ParseSocksaddr(address)

			for _, size := range []int{0, 1, 7, 64, 1200, 65507} {
				for _, offload := range []bool{false, true} {
					name := fmt.Sprintf(
						"IPv%d/%s/%d/offload=%v",
						version, address, size, offload,
					)

					t.Run(name, func(t *testing.T) {
						w := &GoPacketConn{
							engine: &goEngine{stack: &Go{}},
						}

						w.buildTemplate(version, client)

						payload := bytes.Repeat([]byte{0xab}, size)
						packet := make([]byte, w.templateLength)

						meta, err := w.preparePacketHeader(
							packet, payload, remote, offload,
						)

						if err != nil {
							t.Fatal(err)
						}

						var source, destination []byte

						if version == 4 {
							ip := header.IPv4(packet)

							if !ip.IsChecksumValid() {
								t.Fatal("invalid IPv4 checksum")
							}

							source = ip.SourceAddressSlice()
							destination = ip.DestinationAddressSlice()
						} else {
							ip := header.IPv6(packet)
							source = ip.SourceAddressSlice()
							destination = ip.DestinationAddressSlice()
						}

						udp := header.UDP(
							packet[w.templateLength-8:],
						)

						want := header.PseudoHeaderChecksum(
							header.UDPProtocolNumber,
							source, destination,
							uint16(size+8),
						)

						if !offload {
							want = ^checksum.Checksum(
								payload,
								udp.CalculateChecksum(want),
							)

							if want == 0 {
								want = 0xffff
							}
						}

						if udp.Checksum() != want {
							t.Fatalf(
								"checksum mismatch: got=%04x want=%04x",
								udp.Checksum(), want,
							)
						}

						if meta.needsChecksum != offload {
							t.Fatal("offload metadata mismatch")
						}
					})
				}
			}
		}
	}
}

var udpChecksumBenchmarkResult uint16

func BenchmarkGoUDPPseudoChecksum(b *testing.B) {
	for _, version := range []uint8{4, 6} {
		client := M.ParseSocksaddr("198.18.0.2:12345")
		remote := M.ParseSocksaddr("203.0.113.1:443")

		if version == 6 {
			client = M.ParseSocksaddr("[2001:db8::2]:12345")
			remote = M.ParseSocksaddr("[2001:db8::1]:443")
		}

		w := &GoPacketConn{}
		w.buildTemplate(version, client)

		source := remote.Addr.AsSlice()
		destination := client.Addr.AsSlice()

		b.Run(fmt.Sprintf("IPv%d/Original", version),
			func(b *testing.B) {
				b.ReportAllocs()

				for i := 0; i < b.N; i++ {
					udpChecksumBenchmarkResult =
						header.PseudoHeaderChecksum(
							header.UDPProtocolNumber,
							source, destination,
							uint16(8+i%1400),
						)
				}
			})

		b.Run(fmt.Sprintf("IPv%d/Cached", version),
			func(b *testing.B) {
				b.ReportAllocs()

				for i := 0; i < b.N; i++ {
					udpChecksumBenchmarkResult =
						w.udpPseudoChecksum(
							source,
							uint16(8+i%1400),
						)
				}
			})
	}
}
