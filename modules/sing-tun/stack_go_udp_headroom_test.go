package tun

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

type udpHeaderTestIO struct {
	goPlatformIO
	packets [][]byte
}

func (o *udpHeaderTestIO) mtu() int {
	return 1500
}

func (o *udpHeaderTestIO) transmitChecksumOffload() bool {
	return false
}

func (o *udpHeaderTestIO) writeDatagram(
	packet []byte, _ ForwardFrameMeta,
) error {
	o.packets = append(o.packets, bytes.Clone(packet))
	return nil
}

func (o *udpHeaderTestIO) writePacketBatch(
	frames []goUDPFrame,
) error {
	for _, frame := range frames {
		packet := bytes.Clone(frame.header[:frame.length])
		packet = append(packet, frame.payload...)
		o.packets = append(o.packets, packet)
	}
	return nil
}

func TestGoUDPHeaderPaths(t *testing.T) {
	for _, version := range []uint8{4, 6} {
		client := M.ParseSocksaddr("198.18.0.2:12345")
		remote := M.ParseSocksaddr("203.0.113.1:443")

		if version == 6 {
			client = M.ParseSocksaddr("[2001:db8::2]:12345")
			remote = M.ParseSocksaddr("[2001:db8::1]:443")
		}

		for _, size := range []int{0, 1, 1200, 3000} {
			t.Run(fmt.Sprintf("IPv%d/%d", version, size), func(t *testing.T) {
				payload := bytes.Repeat([]byte{0xab}, size)

				send := func(headroom int, batch bool) [][]byte {
					output := &udpHeaderTestIO{}
					writer := &GoPacketConn{
						engine:     &goEngine{stack: &Go{}},
						platformIO: output,
					}
					writer.buildTemplate(version, client)

					buffer := buf.NewSize(headroom + size)
					buffer.Resize(headroom, 0)
					copy(buffer.Extend(size), payload)

					var err error
					if batch {
						err = writer.WritePacketBatch(
							[]*buf.Buffer{buffer},
							[]M.Socksaddr{remote},
						)
					} else {
						err = writer.WritePacket(buffer, remote)
					}

					if err != nil {
						t.Fatal(err)
					}
					return output.packets
				}

				want := send(64, false)
				if len(want) == 0 {
					t.Fatal("no packets generated")
				}

				for _, batch := range []bool{false, true} {
					got := send(0, batch)

					if len(got) != len(want) {
						t.Fatal("packet count mismatch")
					}

					for i := range want {
						if !bytes.Equal(got[i], want[i]) {
							t.Fatalf("packet %d differs", i)
						}
					}
				}
			})
		}
	}
}
