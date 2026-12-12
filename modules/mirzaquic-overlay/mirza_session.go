//go:build with_ngtcp2 && cgo

package tuic

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/unix"
	mq "mirzaquic/ngtcp2/transport"
)

type mirzaClient struct {
	ctx                      context.Context
	dialer                   N.Dialer
	server                   M.Socksaddr
	ca, host, alpn, password string
	cc                       mq.CongestionControl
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
	owner     *mirzaClient
	ctx       context.Context
	cancel    context.CancelFunc
	raw       net.Conn
	conn      *mq.EventConn
	closeOnce sync.Once
	users     int // owner.mu
	mu        sync.Mutex
	packets   map[uint16]*mirzaPacketConn
	nextID    uint16
	udpMem    atomic.Int64
	udpDrops  atomic.Uint64
}

func newMirzaClient(ctx context.Context, d N.Dialer, server M.Socksaddr, ca, host, alpn string, cc mq.CongestionControl, user [16]byte, password string, heartbeat time.Duration) *mirzaClient {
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

// Preserve sing-box socket creation (protect/bind/mark/DNS). Duplicate only
// its FD; no second network socket and no copy of packet payload here.
func mirzaSocketFile(raw net.Conn) (*os.File, error) {
	var v any = raw
	for v != nil {
		if sc, ok := v.(syscall.Conn); ok {
			r, e := sc.SyscallConn()
			if e != nil {
				return nil, e
			}
			var fd int = -1
			var dupErr error
			e = r.Control(func(n uintptr) { fd, dupErr = unix.FcntlInt(n, unix.F_DUPFD_CLOEXEC, 0) })
			if e != nil {
				if fd >= 0 {
					_ = unix.Close(fd)
				}
				return nil, e
			}
			if dupErr != nil {
				return nil, dupErr
			}
			if fd < 0 {
				return nil, errors.New("mirzaquic: no socket descriptor")
			}
			typ, e := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
			if e != nil || typ != unix.SOCK_DGRAM {
				_ = unix.Close(fd)
				return nil, errors.New("mirzaquic: dialer did not provide a datagram socket")
			}
			if _, e = unix.Getpeername(fd); e != nil {
				_ = unix.Close(fd)
				return nil, fmt.Errorf("mirzaquic: connected UDP socket required: %w", e)
			}
			return os.NewFile(uintptr(fd), "mirzaquic-udp"), nil
		}
		switch x := v.(type) {
		case interface{ Upstream() any }:
			v = x.Upstream()
		case interface{ UpstreamReader() io.Reader }:
			v = x.UpstreamReader()
		default:
			return nil, fmt.Errorf("mirzaquic: cannot extract UDP socket from %T", v)
		}
	}
	return nil, errors.New("mirzaquic: nil socket")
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
	file, e := mirzaSocketFile(raw)
	if e != nil {
		return nil, e
	}
	conn, e := mq.DialEventFile(ctx, file, c.ca, c.host, c.alpn, c.cc)
	if e != nil {
		return nil, e
	}
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	var auth [50]byte
	auth[0] = 5
	auth[1] = 0
	copy(auth[2:18], c.uuid[:])
	defer clear(auth[:])
	if e = conn.Export(ctx, c.uuid[:], []byte(c.password), auth[18:]); e != nil {
		return nil, e
	}
	id, e := conn.Open(ctx, true)
	if e != nil {
		return nil, e
	}
	if _, e = conn.Write(ctx, id, auth[:]); e != nil {
		return nil, e
	}
	if e = conn.CloseWrite(ctx, id); e != nil {
		return nil, e
	}
	if e = conn.Release(ctx, id); e != nil {
		return nil, e
	}
	sessionCtx, cancel := context.WithCancel(c.ctx)
	s := &mirzaSession{owner: c, ctx: sessionCtx, cancel: cancel, raw: raw, conn: conn, packets: make(map[uint16]*mirzaPacketConn)}
	ok = true
	fmt.Fprintln(os.Stderr, "MIRZAQUIC_NATIVE_SESSION=OK")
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
func (s *mirzaSession) receive() {
	defer s.close()
	buf := make([]byte, 65536)
	for {
		n, e := s.conn.ReceiveDatagram(s.ctx, buf)
		if e != nil {
			return
		}
		b := buf[:n]
		if len(b) < 2 || b[0] != 5 {
			continue
		}
		if b[1] == 4 {
			continue
		}
		if b[1] != 2 || len(b) < 10 {
			continue
		}
		id := binary.BigEndian.Uint16(b[2:4])
		s.mu.Lock()
		p := s.packets[id]
		s.mu.Unlock()
		if p != nil {
			p.input(b)
		}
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
