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

	"github.com/shenaba/2s-ui/core/transport/internal/quictest"
)

func TestHTTP3VerifiedClient(t *testing.T) {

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
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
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
	pool := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(leaf)

	addr := sock.LocalAddr().String()

	dial := func(ctx context.Context, config *tls.Config, bridge bool) (*EventConn, error) {
		udp, err := net.Dial("udp4", addr)
		if err != nil {
			return nil, err
		}

		cleanup := func() { udp.Close() }
		var file *os.File

		if bridge {
			file, cleanup, err = BridgeUDP(udp)
		} else {
			file, err = ConnectedUDPFile(udp)
		}

		if err != nil {
			udp.Close()
			return nil, err
		}

		conn, err := DialHTTP3Verified(ctx, file, config, Options{})
		if err != nil {
			cleanup()
			return nil, err
		}

		go func() {
			<-conn.Done()
			cleanup()
		}()
		return conn, nil
	}

	config := &tls.Config{
		RootCAs:    pool,
		ServerName: "doh.test",
	}

	for _, name := range []string{"wrong.test", "doh.test"} {
		bad := config.Clone()
		bad.ServerName = name

		if name == "doh.test" {
			bad.RootCAs = x509.NewCertPool()
		}

		c, err := dial(ctx, bad, false)
		if err == nil {
			c.Close()
			t.Fatal("invalid certificate accepted")
		}
	}

	pinned := config.Clone()
	pinned.VerifyPeerCertificate = func(raw [][]byte, chains [][]*x509.Certificate) error {
		return errors.New("pin mismatch")
	}

	if c, err := dial(ctx, pinned, false); err == nil {
		c.Close()
		t.Fatal("invalid pin accepted")
	}

	for _, bridge := range []bool{false, true} {
		t.Run(fmt.Sprintf("bridge=%v", bridge), func(t *testing.T) {
			var mu sync.Mutex
			dials := 0

			client := NewHTTP3Client(func(ctx context.Context, _ string) (*EventConn, error) {
				mu.Lock()
				dials++
				mu.Unlock()
				return dial(ctx, config, bridge)
			})
			defer client.Close()

			request := func(seq int, cached bool) {
				body := bytes.Repeat([]byte{byte(seq)}, 128*1024+seq)
				req, err := http.NewRequestWithContext(
					ctx, "POST", "https://doh.test/echo", bytes.NewReader(body))
				if err != nil {
					t.Error(err)
					return
				}

				req.Header.Set("X-Seq", fmt.Sprint(seq))

				var resp *http.Response
				if cached {
					resp, err = client.RoundTripCached(req)
				} else {
					resp, err = client.RoundTrip(req)
				}

				if err != nil {
					t.Error(err)
					return
				}

				defer resp.Body.Close()
				got, err := io.ReadAll(resp.Body)

				if err != nil || resp.StatusCode != 201 ||
					resp.Header.Get("X-Seq") != fmt.Sprint(seq) ||
					!bytes.Equal(got, body) {
					t.Errorf("stream %d: invalid response: %v", seq, err)
				}
			}

			request(0, false)

			var wg sync.WaitGroup
			for i := 1; i <= 8; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					request(i, true)
				}(i)
			}
			wg.Wait()

			mu.Lock()
			defer mu.Unlock()

			if dials != 1 {
				t.Errorf("expected one QUIC connection, got %d", dials)
			}
		})
	}
}
