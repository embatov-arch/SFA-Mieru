//go:build linux && (amd64 || arm64)

package interop

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"mirzaquic/purego/congestion"
	"mirzaquic/purego/handshake"
	"mirzaquic/purego/stream"
	"mirzaquic/purego/transport"
)

const alpn = "mirzaquic-interop-v1"

func certs(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, e := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if e != nil {
		t.Fatal(e)
	}
	crt, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(crt)
	return &tls.Config{ServerName: "localhost", RootCAs: pool, MinVersion: tls.VersionTLS13, NextProtos: []string{alpn}}, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}, MinVersion: tls.VersionTLS13, NextProtos: []string{alpn}}
}
func udp(t *testing.T) *net.UDPConn {
	t.Helper()
	s, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
func settings(t *testing.T, tlsConf *tls.Config) transport.EstablishSettings {
	t.Helper()
	c := transport.EstablishSettings{TLS: tlsConf, Congestion: congestion.Settings{Algorithm: congestion.RenoAlgorithm, Payload: 1200}, InitialRTT: 20 * time.Millisecond, Timeout: 3 * time.Second, MTU: 1200, AckRanges: 128, CryptoWindow: 65536, CryptoBudget: stream.NewBudget(1 << 20), TXBudget: stream.NewBudget(1 << 20), RXBudget: stream.NewBudget(1 << 20), GSO: true, GRO: true, DisableECN: true}
	for _, kv := range [][2]uint64{{handshake.InitialMaxData, 65536}, {handshake.InitialMaxStreamDataBidiLocal, 65536}, {handshake.InitialMaxStreamDataBidiRemote, 65536}, {handshake.InitialMaxStreamDataUni, 65536}, {handshake.InitialMaxStreamsBidi, 8}, {handshake.InitialMaxStreamsUni, 8}, {handshake.MaxDatagramFrameSize, 1200}, {handshake.MaxAckDelay, 1}} {
		p, e := handshake.UintParameter(kv[0], kv[1])
		if e != nil {
			t.Fatal(e)
		}
		c.Parameters = append(c.Parameters, p)
	}
	return c
}
func externalConfig() *quic.Config {
	return &quic.Config{Versions: []quic.Version{quic.Version1}, EnableDatagrams: true, InitialPacketSize: 1200, DisablePathMTUDiscovery: true, HandshakeIdleTimeout: 3 * time.Second, MaxIdleTimeout: 5 * time.Second}
}

type exchange struct {
	streamIn, datagramIn   chan []byte
	closed                 chan error
	confirmed              chan transport.HandshakeInfo
	start                  chan struct{}
	streamOut, datagramOut []byte
}

func newExchange() *exchange {
	return &exchange{streamIn: make(chan []byte, 1), datagramIn: make(chan []byte, 1), closed: make(chan error, 1), confirmed: make(chan transport.HandshakeInfo, 1), start: make(chan struct{}, 1), streamOut: bytes.Repeat([]byte("mirza-stream-"), 256), datagramOut: []byte("mirza-datagram")}
}
func (x *exchange) callbacks() transport.SessionCallbacks {
	var b []byte
	return transport.SessionCallbacks{
		Data: func(_ uint64, p []byte) { b = append(b, p...) },
		FIN: func(_ uint64) {
			select {
			case x.streamIn <- b:
			default:
			}
			b = nil
		},
		Datagram: func(p []byte) {
			select {
			case x.datagramIn <- bytes.Clone(p):
			default:
			}
		},
	}
}
func (x *exchange) hooks() transport.LoopHooks {
	var enabled, submitted bool
	p := x.datagramOut
	return transport.LoopHooks{
		Closed: func(e error) {
			select {
			case x.closed <- e:
			default:
			}
		},
		Work: func(q *transport.Session, _ time.Duration) error {
			select {
			case <-x.start:
				enabled = true
			default:
			}
			if !enabled || submitted {
				return nil
			}
			id, e := q.Open(true)
			if e != nil {
				return e
			}
			if e = q.Write(id, x.streamOut, true, nil); e != nil {
				return e
			}
			submitted = true
			return nil
		},
		Datagrams: func(q *transport.Session, n time.Duration) (bool, transport.SendResult, error) {
			if !enabled || p == nil {
				return false, transport.SendResult{}, nil
			}
			out, e := q.SendDatagrams(n, [][]byte{p})
			if out.Accepted == 1 {
				p = nil
			}
			return p != nil, out, e
		},
	}
}
func run(t *testing.T, ctx context.Context, cancel context.CancelFunc, l *transport.Loop) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- l.Run(ctx, transport.LoopHooks{}) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("loop shutdown timeout")
		}
		l.Close()
	})
}
func confirmed(t *testing.T, ctx context.Context, x *exchange) {
	t.Helper()
	select {
	case h := <-x.confirmed:
		if h.TLS.NegotiatedProtocol != alpn {
			t.Fatalf("ALPN mismatch: %q", h.TLS.NegotiatedProtocol)
		}
		t.Logf("TLS confirmed suite=0x%x", h.TLS.CipherSuite)
	case e := <-x.closed:
		t.Fatalf("MirzaQUIC closed during handshake: %v", e)
	case <-ctx.Done():
		t.Fatalf("MirzaQUIC confirmation: %v", ctx.Err())
	}
}
func waitPayload(t *testing.T, ctx context.Context, x *exchange, ch <-chan []byte, want []byte, label string) {
	t.Helper()
	select {
	case b := <-ch:
		if !bytes.Equal(b, want) {
			t.Fatalf("%s mismatch got=%d want=%d", label, len(b), len(want))
		}
		t.Logf("%s PASS bytes=%d", label, len(b))
	case e := <-x.closed:
		t.Fatalf("%s: MirzaQUIC closed: %v", label, e)
	case <-ctx.Done():
		t.Fatalf("%s: %v", label, ctx.Err())
	}
}
func exchangeData(t *testing.T, ctx context.Context, c *quic.Conn, x *exchange, h *transport.SharedSession) {
	t.Helper()
	// Send the reliable stream before starting the reverse transfer. The payload
	// spans multiple packets, with FIN and exact byte comparison at both ends.
	data := bytes.Repeat([]byte("external-stream-"), 256)
	s, e := c.OpenUniStreamSync(ctx)
	if e != nil {
		t.Fatal("external open:", e)
	}
	deadline, _ := ctx.Deadline()
	s.SetWriteDeadline(deadline)
	n, e := s.Write(data)
	if e != nil || n != len(data) {
		t.Fatalf("external write %d: %v", n, e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	waitPayload(t, ctx, x, x.streamIn, data, "external -> Mirza STREAM")
	dg := []byte("external-datagram")
	if e = c.SendDatagram(dg); e != nil {
		t.Fatal("external DATAGRAM:", e)
	}
	waitPayload(t, ctx, x, x.datagramIn, dg, "external -> Mirza DATAGRAM")
	x.start <- struct{}{}
	if e = h.Wake(); e != nil {
		t.Fatal(e)
	}
	r, e := c.AcceptUniStream(ctx)
	if e != nil {
		t.Fatal("external accept stream:", e)
	}
	r.SetReadDeadline(deadline)
	b, e := io.ReadAll(io.LimitReader(r, int64(len(x.streamOut)+1)))
	if e != nil || !bytes.Equal(b, x.streamOut) {
		t.Fatalf("Mirza -> external STREAM got=%d: %v", len(b), e)
	}
	t.Logf("Mirza -> external STREAM PASS bytes=%d", len(b))
	b, e = c.ReceiveDatagram(ctx)
	if e != nil || !bytes.Equal(b, x.datagramOut) {
		t.Fatalf("Mirza -> external DATAGRAM got=%d: %v", len(b), e)
	}
	t.Logf("Mirza -> external DATAGRAM PASS bytes=%d", len(b))
}
func TestExternalQUIC(t *testing.T) {
	for _, mirzaServer := range []bool{true, false} {
		name := "mirza-client"
		if mirzaServer {
			name = "mirza-server"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			cc, sc := certs(t)
			x := newExchange()
			sock := udp(t)
			start := time.Now()
			now := func() time.Duration { return time.Since(start) }
			if mirzaServer {
				handles := make(chan *transport.SharedSession, 1)
				l, e := transport.NewServerLoop(sock, transport.ServerSettings{Establish: settings(t, sc), MaxConnections: 1, Accepted: func(info transport.HandshakeInfo, h *transport.SharedSession) (transport.SessionCallbacks, transport.LoopHooks, error) {
					x.confirmed <- info
					handles <- h
					return x.callbacks(), x.hooks(), nil
				}}, now)
				if e != nil {
					t.Fatal(e)
				}
				run(t, ctx, cancel, l)
				c, e := quic.DialAddr(ctx, sock.LocalAddr().String(), cc, externalConfig())
				if e != nil {
					select {
					case ce := <-x.closed:
						t.Logf("Mirza close: %v", ce)
					default:
					}
					t.Fatal("external Dial:", e)
				}
				defer c.CloseWithError(0, "")
				confirmed(t, ctx, x)
				var h *transport.SharedSession
				select {
				case h = <-handles:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				exchangeData(t, ctx, c, x, h)
			} else {
				ln, e := quic.ListenAddr("127.0.0.1:0", sc, externalConfig())
				if e != nil {
					t.Fatal(e)
				}
				defer ln.Close()
				l, e := transport.NewClientLoop(sock, transport.ClientSettings{MaxConnections: 1, GSO: true, GRO: true}, now)
				if e != nil {
					t.Fatal(e)
				}
				run(t, ctx, cancel, l)
				cfg := settings(t, cc)
				cfg.Callbacks = x.callbacks()
				h, e := l.Dial(ln.Addr().(*net.UDPAddr).AddrPort(), cfg, x.hooks(), func(info transport.HandshakeInfo, _ *transport.SharedSession) error { x.confirmed <- info; return nil })
				if e != nil {
					t.Fatal(e)
				}
				c, e := ln.Accept(ctx)
				if e != nil {
					select {
					case ce := <-x.closed:
						t.Logf("Mirza close: %v", ce)
					default:
					}
					t.Fatal("external Accept:", e)
				}
				defer c.CloseWithError(0, "")
				confirmed(t, ctx, x)
				exchangeData(t, ctx, c, x, h)
			}
			t.Logf("interop direction %s PASS", name)
		})
	}
}
