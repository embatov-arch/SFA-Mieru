//go:build linux && cgo && with_ngtcp2 && with_quic

package doqnative

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/shenaba/2s-ui/core/transport/internal/quictest"
	mq "github.com/shenaba/2s-ui/core/transport/ngtcp2"
)

func TestDoQExchange(t *testing.T) {
	ca, cert := quictest.Certificate(t)
	l, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	sock, err := net.DialUDP("udp4", nil, l.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := mq.DialEvent(ctx, sock, ca, "doh.test", "doq", mq.BBR)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	peer, err := l.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, wireID := range []uint16{0, 7, 0} {
		q := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
		q.Id = 123
		q.Ns = []dns.RR{&dns.NS{Hdr: dns.RR_Header{Name: "example.org.", Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: "ns.example.org."}}
		done := make(chan error, 1)
		go func() {
			r, e := exchange(ctx, c, q)
			if wireID != 0 {
				if e == nil || e.Error() != "invalid DoQ response" || r != nil {
					t.Errorf("expected nonzero ID rejection, got %v, %v", r, e)
				}
				e = nil
			} else if e == nil && (r.Id != 123 || len(r.Answer) != 1 || r.Answer[0].String() != "example.org.\t60\tIN\tA\t192.0.2.1") {
				t.Errorf("unexpected reply %v", r)
			}
			done <- e
		}()
		stream, err := peer.AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		deadline, _ := ctx.Deadline()
		stream.SetDeadline(deadline)
		msg, err := transport.ReadMessage(stream)
		if err != nil {
			t.Fatal(err)
		}
		if len(msg.Ns) != 1 || msg.Id != 0 || msg.Response || len(msg.Question) != 1 || msg.Question[0] != q.Question[0] {
			t.Fatalf("bad query %v", msg)
		}
		if n, err := stream.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Fatalf("expected FIN, got %d %v", n, err)
		}
		reply := new(dns.Msg).SetReply(msg)
		rr, err := dns.NewRR("example.org. 60 IN A 192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		reply.Answer = []dns.RR{rr}
		reply.Id = wireID
		reply.Compress = true
		raw, err := reply.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = stream.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(raw))), raw...)); err != nil {
			t.Fatal(err)
		}
		if err = stream.Close(); err != nil {
			t.Fatal(err)
		}
		if err = <-done; err != nil {
			t.Fatal(err)
		}
	}
}
