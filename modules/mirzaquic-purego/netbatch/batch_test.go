//go:build linux && (amd64 || arm64)

package netbatch

import (
	"bytes"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func TestABI(t *testing.T) {
	if unsafe.Sizeof(message{}) != 64 || unsafe.Sizeof(syscall.Msghdr{}) != 56 {
		t.Fatal("wrong Linux ABI")
	}
}
func TestBatch(t *testing.T) {
	for _, gso := range []bool{false, true} {
		t.Run(map[bool]string{false: "scalar", true: "gso"}[gso], func(t *testing.T) {
			s, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			c, e := net.DialUDP("udp4", nil, s.LocalAddr().(*net.UDPAddr))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			tx, _, e := New(c, gso, false)
			if e != nil {
				t.Fatal(e)
			}
			rx, _, e := New(s, false, gso)
			if e != nil {
				t.Fatal(e)
			}
			var p []Packet
			for i := 0; i < 32; i++ {
				n := 256
				if i >= 16 {
					n = 1100
				}
				p = append(p, Packet{Data: bytes.Repeat([]byte{byte(i)}, n)})
			}
			for off := 0; off < len(p); {
				n, e := tx.TrySend(p[off:])
				if e != nil || n == 0 {
					t.Fatalf("send %d %v", n, e)
				}
				off += n
			}
			idx := 0
			deadline := time.Now().Add(time.Second)
			for idx < len(p) && time.Now().Before(deadline) {
				_, e := rx.TryReceive(func(x Packet) {
					if idx >= len(p) || !bytes.Equal(x.Data, p[idx].Data) {
						t.Fatalf("unexpected packet %d", idx)
					}
					if !x.Peer.IsValid() {
						t.Fatal("missing peer")
					}
					idx++
				})
				if e != nil && !errors.Is(e, syscall.EAGAIN) {
					t.Fatal(e)
				}
				if idx < len(p) {
					time.Sleep(time.Millisecond)
				}
			}
			if idx != len(p) {
				t.Fatalf("received %d", idx)
			}
			t.Logf("tx=%+v rx=%+v", tx.Stats(), rx.Stats())
			if gso && tx.Stats().GSOFallbacks == 0 && tx.Stats().GSOPackets != 32 {
				t.Fatal("GSO grouping missing")
			}
		})
	}
}

func TestIPv6Reply(t *testing.T) {
	s, e := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if e != nil {
		t.Skipf("IPv6 unavailable: %v", e)
	}
	defer s.Close()
	c, e := net.DialUDP("udp6", nil, s.LocalAddr().(*net.UDPAddr))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	tx, _, e := New(c, true, false)
	if e != nil {
		t.Fatal(e)
	}
	rx, _, e := New(s, true, true)
	if e != nil {
		t.Fatal(e)
	}
	payload := []byte("ipv6 test")
	n, e := tx.TrySend([]Packet{{Data: payload}})
	if n != 1 || e != nil {
		t.Fatalf("send %d %v", n, e)
	}
	var reply Packet
	deadline := time.Now().Add(time.Second)
	for !reply.Peer.IsValid() && time.Now().Before(deadline) {
		_, e = rx.TryReceive(func(p Packet) { reply = Packet{Data: append([]byte(nil), p.Data...), Peer: p.Peer} })
		if e != nil && !errors.Is(e, syscall.EAGAIN) {
			t.Fatal(e)
		}
	}
	if !reply.Peer.IsValid() || !bytes.Equal(reply.Data, payload) {
		t.Fatal("wrong request")
	}
	n, e = rx.TrySend([]Packet{reply})
	if n != 1 || e != nil {
		t.Fatalf("reply %d %v", n, e)
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 128)
	n, e = c.Read(buf)
	if e != nil || !bytes.Equal(buf[:n], payload) {
		t.Fatalf("read %d %v", n, e)
	}
}
