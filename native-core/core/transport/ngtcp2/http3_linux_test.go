//go:build linux && cgo && with_ngtcp2 && with_quic

package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go/http3"
	"github.com/shenaba/2s-ui/core/transport/internal/quictest"
)

func TestHTTP3NativeMultiplex(t *testing.T)  { testHTTP3Multiplex(t, 0) }
func TestHTTP3NativePacketLoss(t *testing.T) { testHTTP3Multiplex(t, 100) }
func testHTTP3Multiplex(t *testing.T, dropEvery int) {
	ca, cert := quictest.Certificate(t)
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "key.pem")
	if err = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	fd, err := sock.File()
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewServerListener(fd, ca, keyFile, 8, 32<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err = l.ConfigureHTTP3(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	done := make(chan error, 1)
	go func() {
		type req struct {
			m *HTTP3Message
			b bytes.Buffer
		}
		pending := make(map[[2]uint64]*req)
		for ctx.Err() == nil {
			if _, e := l.Step(); e != nil {
				done <- e
				return
			}
			e := l.Visit(func(s ServerSession) error {
				for {
					m, e := s.NextHTTP3Request()
					if e != nil {
						return e
					}
					if m == nil {
						break
					}
					if m.Method != "POST" || m.Path != "/echo" || m.Authority == "" {
						return fmt.Errorf("bad request %v", m)
					}
					pending[[2]uint64{s.ID(), uint64(m.ID)}] = &req{m: m}
				}
				for k, r := range pending {
					if k[0] != s.ID() {
						continue
					}
					var chunk [8192]byte
					for {
						n, e := s.Read(r.m.ID, chunk[:])
						if n > 0 {
							r.b.Write(chunk[:n])
						}
						if e == io.EOF {
							delete(pending, k)
							if e = s.RespondHTTP3(r.m.ID, 201, http.Header{"X-Seq": []string{r.m.Header.Get("X-Seq")}}, r.b.Bytes()); e != nil {
								return e
							}
							break
						}
						if e != nil {
							return e
						}
						if n == 0 {
							break
						}
					}
				}
				return nil
			})
			if e != nil {
				done <- e
				return
			}
			time.Sleep(time.Millisecond)
		}
		done <- nil
	}()
	defer func() {
		cancel()
		if e := <-done; e != nil {
			t.Error(e)
		}
	}()
	addr := sock.LocalAddr().(*net.UDPAddr)
	if dropEvery > 0 {
		relay, closeRelay := testPacketRelay(t, addr, dropEvery)
		defer closeRelay()
		addr = relay
	}
	udp, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	file, err := ConnectedUDPFile(udp)
	if err != nil {
		t.Fatal(err)
	}
	c, err := DialHTTP3(ctx, file, ca, "doh.test")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := bytes.Repeat([]byte{byte(i)}, 128*1024+i)
			seq := fmt.Sprint(i)
			m, r, e := c.RequestHTTP3(ctx, HTTP3Message{Method: "POST", Authority: "doh.test", Path: "/echo", Header: http.Header{"X-Seq": []string{seq}}}, body)
			if e != nil {
				t.Error(e)
				return
			}
			defer r.Close()
			got, e := io.ReadAll(r)
			if e != nil || m.Status != 201 || m.Header.Get("X-Seq") != seq || !bytes.Equal(got, body) {
				t.Errorf("stream %d got %d: %v", i, len(got), e)
			}
		}()
	}
	wg.Wait()
	if !t.Failed() {
		t.Logf("aggregate payload %.2f Mbit/s", 2*8*(8*128*1024+28)/time.Since(start).Seconds()/1e6)
	}
	pool := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(leaf)
	other := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "doh.test"}}
	defer other.Close()
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+sock.LocalAddr().String()+"/echo", bytes.NewBufferString("independent"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := other.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil || string(got) != "independent" || resp.StatusCode != 201 {
		t.Fatal(errors.New("independent HTTP/3 client failed"), err)
	}
}
