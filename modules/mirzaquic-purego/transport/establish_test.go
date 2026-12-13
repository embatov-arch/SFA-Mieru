//go:build linux && (amd64 || arm64)

package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"mirzaquic/purego/handshake"
	"mirzaquic/purego/recovery"
	"mirzaquic/purego/stream"
	"mirzaquic/purego/wire"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func establishConfig(cfg *tls.Config) EstablishSettings {
	c := EstablishSettings{TLS: cfg, Congestion: settings(), InitialRTT: 20 * time.Millisecond, Timeout: 2 * time.Second, MTU: 1200, AckRanges: 128, CryptoWindow: 65536, CryptoBudget: stream.NewBudget(1 << 20), TXBudget: stream.NewBudget(1 << 20), RXBudget: stream.NewBudget(1 << 20), GSO: true, GRO: true}
	for _, kv := range [][2]uint64{{handshake.InitialMaxData, 65536}, {handshake.InitialMaxStreamDataBidiLocal, 65536}, {handshake.InitialMaxStreamDataBidiRemote, 65536}, {handshake.InitialMaxStreamDataUni, 65536}, {handshake.InitialMaxStreamsBidi, 8}, {handshake.InitialMaxStreamsUni, 8}, {handshake.MaxDatagramFrameSize, 1200}, {handshake.MaxAckDelay, 1}} {
		p, _ := handshake.UintParameter(kv[0], kv[1])
		c.Parameters = append(c.Parameters, p)
	}
	return c
}
func udpSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
func addrOf(c *net.UDPConn) netip.AddrPort { return c.LocalAddr().(*net.UDPAddr).AddrPort() }

func TestEstablishAndTransfer(t *testing.T) {
	for _, loss := range []bool{false, true} {
		name := "direct"
		if loss {
			name = "lost-initial-and-confirmation"
		}
		t.Run(name, func(t *testing.T) {
			c, s := udpSocket(t), udpSocket(t)
			peer := addrOf(s)
			var droppedInitial, droppedDone atomic.Int32
			if loss {
				relay := udpSocket(t)
				peer = addrOf(relay)
				go func() {
					buf := make([]byte, 65536)
					for {
						n, from, e := relay.ReadFromUDPAddrPort(buf)
						if e != nil {
							return
						}
						dest := addrOf(s)
						if from == addrOf(c) {
							if n > 0 && buf[0]&0xf0 == 0xc0 && droppedInitial.CompareAndSwap(0, 1) {
								continue
							}
						} else if from == addrOf(s) {
							dest = addrOf(c)
							if n > 0 && buf[0]&0x80 == 0 && droppedDone.CompareAndSwap(0, 1) {
								continue
							}
						} else {
							continue
						}
						if _, e = relay.WriteToUDPAddrPort(buf[:n], dest); e != nil {
							return
						}
					}
				}()
			}
			cc, sc := certConfigs(t)
			cfgC, cfgS := establishConfig(cc), establishConfig(sc)
			start := time.Now()
			now := func() time.Duration { return time.Since(start) }
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			type ready struct {
				l    *Loop
				info HandshakeInfo
				err  error
			}
			serverReady := make(chan ready, 1)
			serverDone := make(chan error, 1)
			got := make(chan string, 1)
			var data []byte
			cfgS.Callbacks.Data = func(_ uint64, b []byte) { data = append(data, b...) }
			cfgS.Callbacks.FIN = func(_ uint64) { got <- string(data) }
			go func() {
				l, info, e := Establish(ctx, s, netip.AddrPort{}, cfgS, now)
				serverReady <- ready{l, info, e}
				if e == nil {
					e = l.Run(ctx, LoopHooks{})
				}
				serverDone <- e
			}()
			l, info, e := Establish(ctx, c, peer, cfgC, now)
			if e != nil {
				select {
				case r := <-serverReady:
					t.Fatalf("client %v server %v", e, r.err)
				default:
					t.Fatal(e)
				}
			}
			sr := <-serverReady
			if sr.err != nil {
				t.Fatal(sr.err)
			}
			if !bytes.Equal(info.LocalCID, sr.info.RemoteCID) || !bytes.Equal(info.RemoteCID, sr.info.LocalCID) || !bytes.Equal(info.OriginalDestinationCID, sr.info.OriginalDestinationCID) || bytes.Equal(info.RemoteCID, info.OriginalDestinationCID) || bytes.Equal(info.LocalCID, info.RemoteCID) {
				t.Fatal("CID binding failed")
			}
			if len(info.TLS.VerifiedChains) == 0 || info.TLS.NegotiatedProtocol != "perf" || !sr.info.TLS.HandshakeComplete {
				t.Fatal("TLS identity")
			}
			if sr.info.BeforeValidationReceived < 1200 || sr.info.BeforeValidationSent == 0 || sr.info.BeforeValidationSent > 3*sr.info.BeforeValidationReceived {
				t.Fatal(sr.info)
			}
			for _, sp := range []recovery.Space{recovery.Initial, recovery.Handshake} {
				if _, ok := l.q.s.e.NextNumber(sp); ok {
					t.Fatal("space not discarded")
				}
				if l.q.s.keys(sp) != nil || l.q.s.r.readKeys(sp) != nil {
					t.Fatal("keys retained")
				}
			}
			if cfgC.CryptoBudget.Used() != 0 || cfgS.CryptoBudget.Used() != 0 {
				t.Fatal("crypto retained")
			}
			if loss && (droppedInitial.Load() != 1 || droppedDone.Load() != 1) {
				t.Fatal("loss injection failed")
			}
			want := bytes.Repeat([]byte("stream"), 300)
			clientDone := make(chan error, 1)
			var once bool
			go func() {
				clientDone <- l.Run(ctx, LoopHooks{Work: func(q *Session, _ time.Duration) error {
					if once {
						return nil
					}
					once = true
					id, e := q.Open(false)
					if e != nil {
						return e
					}
					return q.Write(id, want, true, nil)
				}})
			}()
			select {
			case v := <-got:
				if v != string(want) {
					t.Fatal("payload")
				}
			case e := <-clientDone:
				t.Fatal(e)
			case <-ctx.Done():
				t.Fatal("stream timed out")
			}
			cancel()
			<-clientDone
			<-serverDone
		})
	}
}
func TestEstablishAmplification(t *testing.T) {
	f := &fakeIO{limit: 64}
	e, _ := New(f, 0, 0, settings())
	a := &amplification{}
	e.amp = a
	p := packets(4)
	a.receive(1200)
	out, err := e.Send(0, p)
	if err != nil || out.Accepted != 3 || out.Blocked != AmplificationBlocked || a.sent != 3600 || e.Flight() != 3600 {
		t.Fatal(out, err, a, e.Flight())
	}
	out, err = e.SendProbe(time.Millisecond, p[3:])
	if err != nil || out.Accepted != 0 || out.Blocked != AmplificationBlocked {
		t.Fatal(out, err)
	}
	a.validated = true
	out, err = e.SendProbe(time.Millisecond, p[3:])
	if err != nil || out.Accepted != 1 {
		t.Fatal(out, err)
	}
}
func TestEstablishRejectInitialAndTimeout(t *testing.T) {
	c, s := udpSocket(t), udpSocket(t)
	_, sc := certConfigs(t)
	cfg := establishConfig(sc)
	cfg.Timeout = 35 * time.Millisecond
	start := time.Now()
	now := func() time.Duration { return time.Since(start) }
	od := []byte("original")
	cs, _ := wire.InitialSecrets(od)
	k, _ := wire.NewKeys(wire.AES128GCM, cs)
	p := protectTest(t, k, wire.Initial, od, []byte("clientcid"), 0, []byte{byte(wire.FramePing)}, 1200)
	if _, ok := initialCandidate(p); ok {
		t.Fatal("accepted ping-only Initial")
	}
	if _, ok := initialCandidate(make([]byte, 1200)); ok {
		t.Fatal("accepted garbage")
	}
	_, _ = c.WriteToUDPAddrPort(p, addrOf(s))
	l, _, err := Establish(context.Background(), s, netip.AddrPort{}, cfg, now)
	if l != nil || !errors.Is(err, ErrHandshakeTimeout) {
		t.Fatal(l, err)
	}
	if cfg.CryptoBudget.Used() != 0 {
		t.Fatal("leak")
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	var b [2048]byte
	if n, _, e := c.ReadFromUDP(b[:]); e == nil {
		t.Fatal("unexpected reply", n)
	}
}
func TestEstablishCancelled(t *testing.T) {
	s := udpSocket(t)
	_, sc := certConfigs(t)
	cfg := establishConfig(sc)
	start := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(5*time.Millisecond, cancel)
	l, _, err := Establish(ctx, s, netip.AddrPort{}, cfg, func() time.Duration { return time.Since(start) })
	if l != nil || !errors.Is(err, context.Canceled) {
		t.Fatal(l, err)
	}
}

func TestEstablishRejectCertificate(t *testing.T) {
	c, s := udpSocket(t), udpSocket(t)
	cc, sc := certConfigs(t)
	cc.ServerName = "wrong.test.local"
	cfgC, cfgS := establishConfig(cc), establishConfig(sc)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	now := func() time.Duration { return time.Since(start) }
	done := make(chan error, 1)
	go func() {
		l, _, e := Establish(ctx, s, netip.AddrPort{}, cfgS, now)
		if l != nil {
			_ = l.Close()
		}
		done <- e
	}()
	l, _, err := Establish(ctx, c, addrOf(s), cfgC, now)
	if l != nil || err == nil || errors.Is(err, ErrHandshakeTimeout) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(l, err)
	}
	cancel()
	<-done
	if cfgC.CryptoBudget.Used() != 0 || cfgS.CryptoBudget.Used() != 0 {
		t.Fatal("CRYPTO not released on handshake failure")
	}
}
