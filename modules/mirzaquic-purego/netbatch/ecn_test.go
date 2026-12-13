//go:build linux && (amd64 || arm64)

package netbatch

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestECNBatch(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			ip := net.IPv4(127, 0, 0, 1)
			if network == "udp6" {
				ip = net.IPv6loopback
			}
			s, e := net.ListenUDP(network, &net.UDPAddr{IP: ip})
			if e != nil {
				t.Skip(e)
			}
			defer s.Close()
			c, e := net.DialUDP(network, nil, s.LocalAddr().(*net.UDPAddr))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			tx, _, e := New(c, true, false)
			if e != nil {
				t.Fatal(e)
			}
			rx, _, e := New(s, false, true)
			if e != nil {
				t.Fatal(e)
			}
			if !tx.EnableECN() || !rx.EnableECN() {
				t.Fatal("ECN unavailable")
			}
			p := make([]Packet, 8)
			for i := range p {
				p[i] = Packet{Data: make([]byte, 256), ECN: uint8(i / 2)}
				p[i].Data[0] = byte(i)
			}
			for off := 0; off < len(p); {
				n, e := tx.TrySend(p[off:])
				if e != nil || n == 0 {
					t.Fatal(n, e)
				}
				off += n
			}
			got := 0
			until := time.Now().Add(time.Second)
			for got < len(p) && time.Now().Before(until) {
				_, e := rx.TryReceive(func(x Packet) {
					i := int(x.Data[0])
					if i >= len(p) || x.ECN != p[i].ECN {
						t.Fatalf("packet %d ECN %d", i, x.ECN)
					}
					got++
				})
				if e != nil && !errors.Is(e, syscall.EAGAIN) {
					t.Fatal(e)
				}
				if got < len(p) {
					time.Sleep(time.Millisecond)
				}
			}
			if got != len(p) {
				t.Fatal(got)
			}
		})
	}
}
