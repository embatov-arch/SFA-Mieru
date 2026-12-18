//go:build linux

package realm

import (
	"net"
	"testing"
	"time"
)

func TestRealmSocketHandoff(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			ip := net.IPv4(127, 0, 0, 1)
			if network == "udp6" {
				ip = net.IPv6loopback
			}

			server, err := net.ListenUDP(network,
				&net.UDPAddr{IP: ip})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()

			client, err := net.ListenUDP(network,
				&net.UDPAddr{IP: ip})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()

			original := client.LocalAddr().(*net.UDPAddr)
			peer := server.LocalAddr().(*net.UDPAddr)

			raw, err := ConnectPacketSocket(
				client, peer.AddrPort())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()

			if err := client.Close(); err != nil {
				t.Fatal(err)
			}

			actual := raw.LocalAddr().(*net.UDPAddr)
			if actual.Port != original.Port {
				t.Fatalf("UDP port changed: %d -> %d",
					original.Port, actual.Port)
			}

			deadline := time.Now().Add(3 * time.Second)
			raw.SetDeadline(deadline)
			server.SetDeadline(deadline)

			if _, err := raw.Write([]byte("realm-request")); err != nil {
				t.Fatal(err)
			}

			buf := make([]byte, 128)
			n, from, err := server.ReadFromUDP(buf)
			if err != nil {
				t.Fatal(err)
			}
			if from.Port != original.Port ||
				string(buf[:n]) != "realm-request" {
				t.Fatal("invalid outgoing packet")
			}

			if _, err := server.WriteToUDP(
				[]byte("realm-response"), from); err != nil {
				t.Fatal(err)
			}

			n, err = raw.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			if string(buf[:n]) != "realm-response" {
				t.Fatal("invalid incoming packet")
			}

			t.Logf("UDP port preserved: %d", actual.Port)
		})
	}
}
