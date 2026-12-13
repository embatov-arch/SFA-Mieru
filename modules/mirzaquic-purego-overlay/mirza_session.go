//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package tuic

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"mirzaquic/purego/congestion"
	"mirzaquic/purego/handshake"
	"mirzaquic/purego/stream"
	"mirzaquic/purego/transport"
	mq "mirzaquic/purego/tuicbridge"
)

type mirzaClient struct {
	ctx                      context.Context
	dialer                   N.Dialer
	server                   M.Socksaddr
	ca, host, alpn, password string
	cc                       congestion.Algorithm
	uuid                     [16]byte
	heartbeat                time.Duration
	mu                       sync.Mutex
	current                  *mirzaSession
	pending                  *mirzaOffer
	keepIdle                 bool
	udpBudget                int64
}
type mirzaOffer struct {
	done   chan struct{}
	cancel context.CancelFunc
	err    error
}
type mirzaSession struct {
	owner        *mirzaClient
	ctx          context.Context
	cancel       context.CancelFunc
	raw          net.Conn
	conn         *mq.Client
	closeOnce    sync.Once
	users        int // owner.mu
	mu           sync.Mutex
	packets      map[uint16]*mirzaPacketConn
	nextID       uint16
	udpMem       atomic.Int64
	udpDrops     atomic.Uint64
	auditEnabled bool
	audit        pathAuditCounters
}

func newMirzaClient(ctx context.Context, d N.Dialer, server M.Socksaddr, ca, host, alpn string, cc congestion.Algorithm, user [16]byte, password string, heartbeat time.Duration) *mirzaClient {
	if ctx == nil {
		ctx = context.Background()
	}
	budget := int64(384)
	if value := os.Getenv("MQ_MEMORY_BUDGET_MIB"); value != "" {
		if n, e := strconv.ParseInt(value, 10, 64); e == nil && n >= 16 && n <= 1<<30 {
			budget = n
		}
	}
	return &mirzaClient{ctx: ctx, dialer: d, server: server, ca: ca, host: host, alpn: alpn, cc: cc, uuid: user, password: password, heartbeat: heartbeat, keepIdle: true, udpBudget: budget * 1024 * 1024 / 16}
}

// Use the original protected/marked socket; unsupported wrappers fail closed.
func mirzaUDPSocket(raw net.Conn) (*net.UDPConn, error) {
	var v any = raw
	for i := 0; i < 16 && v != nil; i++ {
		if u, ok := v.(*net.UDPConn); ok {
			if u.RemoteAddr() == nil {
				return nil, mq.ErrConnectedSocket
			}
			return u, nil
		}
		switch x := v.(type) {
		case interface{ Upstream() any }:
			v = x.Upstream()
		case interface{ UpstreamReader() io.Reader }:
			v = x.UpstreamReader()
		default:
			return nil, fmt.Errorf("mirzaquic: unsupported UDP dialer wrapper %T", v)
		}
	}
	return nil, mq.ErrConnectedSocket
}
func mirzaTLSConfig(ca, host, alpn string) (*tls.Config, error) {
	var roots *x509.CertPool
	var e error
	if ca == mirzaDefaultCA() {
		roots, e = x509.SystemCertPool()
		if e != nil {
			return nil, e
		}
	} else {
		roots = x509.NewCertPool()
		st, e := os.Stat(ca)
		if e != nil {
			return nil, e
		}
		var paths []string
		if st.IsDir() {
			entries, e := os.ReadDir(ca)
			if e != nil {
				return nil, e
			}
			for _, v := range entries {
				if !v.IsDir() {
					paths = append(paths, filepath.Join(ca, v.Name()))
				}
			}
		} else {
			paths = []string{ca}
		}
		ok := false
		for _, p := range paths {
			b, e := os.ReadFile(p)
			if e != nil {
				return nil, e
			}
			if roots.AppendCertsFromPEM(b) {
				ok = true
			} else if crt, e := x509.ParseCertificate(b); e == nil {
				roots.AddCert(crt)
				ok = true
			}
		}
		if !ok {
			return nil, errors.New("mirzaquic: no trusted certificates")
		}
	}
	return &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS13, NextProtos: []string{alpn}}, nil
}
func (c *mirzaClient) openSession(ctx context.Context) (*mirzaSession, error) {
	raw, e := c.dialer.DialContext(ctx, "udp", c.server)
	if e != nil {
		return nil, e
	}
	ok := false
	defer func() {
		if !ok {
			_ = raw.Close()
		}
	}()
	sock, e := mirzaUDPSocket(raw)
	if e != nil {
		return nil, e
	}
	tc, e := mirzaTLSConfig(c.ca, c.host, c.alpn)
	if e != nil {
		return nil, e
	}
	sessionCtx, cancel := context.WithCancel(c.ctx)
	defer func() {
		if !ok {
			cancel()
		}
	}()
	s := &mirzaSession{owner: c, ctx: sessionCtx, cancel: cancel, raw: raw, packets: make(map[uint16]*mirzaPacketConn), auditEnabled: os.Getenv("MQ_AUDIT") == "1"}
	// Connection credit is bounded by the same retained RX budget, not by a
	// separate unbounded adapter buffer. 1200-byte baseline, validated PMTU.
	budget := uint64(max(int64(1<<20), c.udpBudget))
	window := min(budget, uint64(16<<20))
	perStream := min(window, uint64(2<<20))
	cfg := transport.EstablishSettings{TLS: tc, Congestion: congestion.Settings{Algorithm: c.cc, Payload: 1452, RTT: 100 * time.Millisecond, Random: rand.Uint32N}, InitialRTT: 100 * time.Millisecond, Timeout: 15 * time.Second, MTU: 1452, AckRanges: 128, CryptoWindow: 65536, CryptoBudget: stream.NewBudget(1 << 20), TXBudget: stream.NewBudget(budget), RXBudget: stream.NewBudget(budget), GSO: true, GRO: true, Callbacks: transport.SessionCallbacks{PullStreams: true, Datagram: s.input}}
	for _, kv := range [][2]uint64{{handshake.InitialMaxData, window}, {handshake.InitialMaxStreamDataBidiLocal, perStream}, {handshake.InitialMaxStreamDataBidiRemote, perStream}, {handshake.InitialMaxStreamDataUni, 65536}, {handshake.InitialMaxStreamsBidi, 256}, {handshake.InitialMaxStreamsUni, 256}, {handshake.MaxUDPPayloadSize, 1452}, {handshake.MaxDatagramFrameSize, 65535}, {handshake.MaxAckDelay, 25}, {handshake.MaxIdleTimeout, 60000}} {
		v, e := handshake.UintParameter(kv[0], kv[1])
		if e != nil {
			return nil, e
		}
		cfg.Parameters = append(cfg.Parameters, v)
	}
	conn, e := mq.DialConnected(ctx, sessionCtx, sock, cfg, c.uuid, c.password)
	if e != nil {
		return nil, e
	}
	s.conn = conn
	ok = true
	fmt.Fprintln(os.Stderr, "MIRZAQUIC_PUREGO_SESSION=OK")
	return s, nil
}

func (c *mirzaClient) acquire(ctx context.Context) (*mirzaSession, error) {
	for {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		c.mu.Lock()
		if s := c.current; s != nil && s.active() {
			s.users++
			c.mu.Unlock()
			return s, nil
		}
		c.current = nil
		p := c.pending
		if p == nil {
			// Caller cancellation does not destroy a shared dial. The one-shot
			// setup deadline bounds a broken or unreachable server.
			dialCtx, cancel := context.WithTimeout(c.ctx, 30*time.Second)
			p = &mirzaOffer{done: make(chan struct{}), cancel: cancel}
			c.pending = p
			go c.complete(p, dialCtx)
		}
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-p.done:
			if p.err != nil {
				return nil, p.err
			}
		}
	}
}
func (c *mirzaClient) complete(p *mirzaOffer, ctx context.Context) {
	s, e := c.openSession(ctx)
	p.cancel()
	c.mu.Lock()
	if c.pending != p {
		p.err = net.ErrClosed
		close(p.done)
		c.mu.Unlock()
		if s != nil {
			s.close()
		}
		return
	}
	c.pending = nil
	p.err = e
	if e == nil {
		c.current = s
		go s.receive()
		if c.heartbeat > 0 {
			go s.heartbeats(c.heartbeat)
		}
	}
	close(p.done)
	c.mu.Unlock()
}
func (s *mirzaSession) active() bool {
	select {
	case <-s.ctx.Done():
		return false
	case <-s.conn.Done():
		return false
	default:
		return true
	}
}
func (s *mirzaSession) close() {
	s.closeOnce.Do(func() {
		s.cancel()
		s.conn.Close()
		_ = s.raw.Close()
		s.mu.Lock()
		packets := s.packets
		s.packets = nil
		s.mu.Unlock()
		for _, p := range packets {
			p.closeLocal()
		}
		fmt.Fprintf(os.Stderr, "MIRZAQUIC_UDP_DEMUX_DROPS=%d\n", s.udpDrops.Load())
		if s.auditEnabled {
			s.reportPathAudit()
		}
	})
}
func (c *mirzaClient) release(s *mirzaSession) {
	c.mu.Lock()
	s.users--
	closeIdle := c.current == s && !c.keepIdle && s.users == 0
	if closeIdle {
		c.current = nil
	}
	c.mu.Unlock()
	if closeIdle {
		s.close()
	}
}
func (c *mirzaClient) CloseWithError(err error) error {
	c.mu.Lock()
	s, p := c.current, c.pending
	c.current = nil
	c.pending = nil
	c.mu.Unlock()
	if p != nil {
		p.cancel()
	}
	if s != nil {
		s.close()
	}
	return nil
}
func (c *mirzaClient) SetKeepIdleConnections(keep bool) {
	c.mu.Lock()
	c.keepIdle = keep
	c.mu.Unlock()
	if !keep {
		c.CloseIdleConnections()
	}
}
func (c *mirzaClient) CloseIdleConnections() {
	c.mu.Lock()
	s := c.current
	if s == nil || s.users != 0 {
		c.mu.Unlock()
		return
	}
	c.current = nil
	c.mu.Unlock()
	s.close()
}
func (s *mirzaSession) heartbeats(d time.Duration) {
	ticker := time.NewTicker(d)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.conn.Done():
			return
		case <-ticker.C:
			if e := s.conn.SendDatagram(s.ctx, []byte{5, 4}); e != nil {
				return
			}
		}
	}
}

// Existing lifecycle watcher only; DATAGRAM demux runs directly in the owner.
func (s *mirzaSession) receive() { <-s.conn.Done(); s.close() }
func (s *mirzaSession) input(b []byte) {
	if len(b) < 10 || b[0] != 5 || b[1] != 2 {
		return
	}
	if s.auditEnabled {
		s.audit.rxFragments.Add(1)
		s.audit.rxFragmentBytes.Add(uint64(len(b)))
	}
	id := binary.BigEndian.Uint16(b[2:4])
	s.mu.Lock()
	p := s.packets[id]
	s.mu.Unlock()
	if p != nil {
		p.input(b)
	}
}

func (s *mirzaSession) reserveUDP(n int64) bool {
	for {
		old := s.udpMem.Load()
		if n > s.owner.udpBudget-old {
			return false
		}
		if s.udpMem.CompareAndSwap(old, old+n) {
			return true
		}
	}
}
func (s *mirzaSession) freeUDP(n int64) { s.udpMem.Add(-n) }

var _ tuicOutboundClient = (*mirzaClient)(nil)
