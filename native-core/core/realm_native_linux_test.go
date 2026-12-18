//go:build linux && cgo && with_ngtcp2 && with_quic

package core

import (
	M "github.com/sagernet/sing/common/metadata"

	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestNativeHysteria2Realm(t *testing.T) {
	cert, key := writeTestCert(t)

	// Local RFC 5389 STUN responder.
	stun, err := net.ListenUDP("udp4",
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer stun.Close()

	go func() {
		b := make([]byte, 2048)
		for {
			n, peer, err := stun.ReadFromUDP(b)
			if err != nil {
				return
			}
			if n < 20 ||
				binary.BigEndian.Uint16(b[:2]) != 1 ||
				binary.BigEndian.Uint32(b[4:8]) != 0x2112a442 {
				continue
			}
			ip := peer.IP.To4()
			if ip == nil {
				continue
			}
			var reply [32]byte
			binary.BigEndian.PutUint16(reply[0:2], 0x0101)
			binary.BigEndian.PutUint16(reply[2:4], 12)
			copy(reply[4:20], b[4:20])
			binary.BigEndian.PutUint16(reply[20:22], 0x0020)
			binary.BigEndian.PutUint16(reply[22:24], 8)
			reply[25] = 1
			binary.BigEndian.PutUint16(reply[26:28],
				uint16(peer.Port)^0x2112)
			for i := 0; i < 4; i++ {
				reply[28+i] = ip[i] ^ b[4+i]
			}
			_, _ = stun.WriteToUDP(reply[:], peer)
		}
	}()

	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	realmPort := tcp.Addr().(*net.TCPAddr).Port
	tcp.Close()

	realmOptions := func() map[string]any {
		return map[string]any{
			"server_url": fmt.Sprintf(
				"http://127.0.0.1:%d", realmPort),
			"token":      "realm-test-token",
			"realm_id":   "native-test",
			"ip_version": 4,
			"stun_servers": []string{
				stun.LocalAddr().String(),
			},
		}
	}

	server := startTestCore(t, func() map[string]any {
		return map[string]any{
			"log": map[string]any{"level": "debug"},
			"services": []any{map[string]any{
				"type":        "hysteria-realm",
				"tag":         "realm-service",
				"listen":      "127.0.0.1",
				"listen_port": realmPort,
				"users": []any{map[string]any{
					"name":  "test",
					"token": "realm-test-token",
				}},
			}},
			"inbounds": []any{map[string]any{
				"type":        "hysteria2",
				"tag":         "hy-realm",
				"listen":      "127.0.0.1",
				"listen_port": freeUDPPort(t),
				"realm":       realmOptions(),
				"users": []any{map[string]any{
					"name":     "test",
					"password": "test-password",
				}},
				"tls": map[string]any{
					"enabled":          true,
					"certificate_path": cert,
					"key_path":         key,
					"alpn":             []string{"h3"},
				},
			}},
			"outbounds": []any{map[string]any{
				"type": "direct", "tag": "direct",
			}},
		}
	})

	inbound, ok := server.GetInstance().Inbound().Get("hy-realm")
	if !ok {
		t.Fatal("missing Hysteria2 inbound")
	}
	native, ok := inbound.(interface {
		NativeServerActive() bool
	})
	if !ok || !native.NativeServerActive() {
		t.Fatal("native Hysteria2 inactive")
	}

	client := startTestCore(t, func() map[string]any {
		return map[string]any{
			"log": map[string]any{"level": "debug"},
			"outbounds": []any{map[string]any{
				"type":                  "hysteria2",
				"tag":                   "hy-realm-client",
				"realm":                 realmOptions(),
				"password":              "test-password",
				"disable_chrome_parrot": true,
				"tls": map[string]any{
					"enabled":          true,
					"server_name":      "t.example.com",
					"certificate_path": cert,
					"alpn":             []string{"h3"},
				},
			}},
		}
	})

	outbound, ok := client.GetInstance().Outbound().Outbound(
		"hy-realm-client")
	if !ok {
		t.Fatal("missing Realm outbound")
	}

	target := echoServer(t)
	ctx, cancel := context.WithTimeout(
		context.Background(), 45*time.Second)
	defer cancel()

	var conn net.Conn
	for {
		conn, err = outbound.DialContext(ctx, "tcp", target)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("Realm connection: %v", err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	payload := []byte("native-hysteria2-realm")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, reply) {
		t.Fatal("Realm TCP payload mismatch")
	}

	t.Log("NATIVE_REALM_TCP=PASS")
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()

	go func() {
		b := make([]byte, 65535)
		for {
			n, addr, err := udp.ReadFrom(b)
			if err != nil {
				return
			}
			if _, err := udp.WriteTo(b[:n], addr); err != nil {
				return
			}
		}
	}()

	pc, err := outbound.ListenPacket(ctx,
		M.ParseSocksaddr(udp.LocalAddr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	for _, size := range []int{64, 1200, 4096, 4097, 8500} {
		payload := bytes.Repeat([]byte{byte(size)}, size)
		pc.SetDeadline(time.Now().Add(5 * time.Second))

		n, err := pc.WriteTo(payload, udp.LocalAddr())
		if err != nil || n != size {
			t.Fatalf("UDP send %d/%d: %v", n, size, err)
		}

		reply := make([]byte, 65535)
		n, addr, err := pc.ReadFrom(reply)
		if err != nil {
			t.Fatalf("UDP %d: %v", size, err)
		}
		if addr.String() != udp.LocalAddr().String() ||
			!bytes.Equal(payload, reply[:n]) {
			t.Fatalf("UDP mismatch %d/%d", n, size)
		}
		t.Logf("NATIVE_REALM_UDP_%d=PASS", size)
	}

}
