//go:build linux && cgo && with_ngtcp2 && with_quic

package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/quic-go/http3"
	"github.com/shenaba/2s-ui/core/transport/internal/quictest"
)

func TestConnectUDPRelay(t *testing.T) {
	ca, cert := quictest.Certificate(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, e := echo.ReadFromUDP(b)
			if e != nil {
				return
			}
			if _, e = echo.WriteToUDP(b[:n], a); e != nil {
				return
			}
		}
	}()
	target := echo.LocalAddr().(*net.UDPAddr)
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	srv := &http3.Server{EnableDatagrams: true, TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}})}
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Proto != "connect-udp" || r.URL.Path != "/.well-known/masque/udp/127.0.0.1/"+strconv.Itoa(target.Port)+"/" || r.Header.Get("Capsule-Protocol") != "?1" || r.Header.Get("Proxy-Authorization") != "Basic dTpw" {
			t.Errorf("bad CONNECT request %s %s %s %v", r.Method, r.Proto, r.URL.Path, r.Header)
			w.WriteHeader(400)
			return
		}
		relay, e := net.DialUDP("udp4", nil, target)
		if e != nil {
			t.Error(e)
			return
		}
		defer relay.Close()
		deadline, _ := ctx.Deadline()
		relay.SetDeadline(deadline)
		w.Header().Set("Capsule-Protocol", "?1")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		s := w.(http3.HTTPStreamer).HTTPStream()
		for {
			d, e := s.ReceiveDatagram(ctx)
			if e != nil {
				return
			}
			if len(d) < 1 || d[0] != 0 {
				t.Error("wrong context ID")
				return
			}
			if _, e = relay.Write(d[1:]); e != nil {
				t.Error(e)
				return
			}
			var buf [2048]byte
			n, e := relay.Read(buf[1:])
			if e != nil {
				t.Error(e)
				return
			}
			if e = s.SendDatagram(buf[:n+1]); e != nil {
				return
			}
		}
	})
	go srv.Serve(sock)
	defer func() { cancel(); srv.Close() }()
	udp, err := net.DialUDP("udp4", nil, sock.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	file, err := ConnectedUDPFile(udp)
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := DialConnectUDP(ctx, file, ca, "doh.test", "", "127.0.0.1", uint16(target.Port), "u", "p")
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	for _, size := range []int{0, 1, 1024} {
		data := bytes.Repeat([]byte{0x36}, size)
		if err = tunnel.Send(ctx, data); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 2048)
		n, err := tunnel.Receive(ctx, b)
		if err != nil || !bytes.Equal(b[:n], data) {
			t.Fatalf("size %d: %d bytes %v", size, n, err)
		}
	}
	if err = tunnel.Send(ctx, make([]byte, 2000)); err == nil {
		t.Fatal("oversized datagram accepted")
	}
}
