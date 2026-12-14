//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package naive

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/qpack"
	"github.com/sagernet/sing-box/common/badhttp"
	"github.com/sagernet/sing-box/common/mirzaquic"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"mirzaquic/purego/congestion"
	"mirzaquic/purego/handshake"
	"mirzaquic/purego/stream"
	"mirzaquic/purego/transport"
)

// CONNECT-only HTTP/3 profile. QPACK static table, no push or extended CONNECT.
// HTTP/3 is an application framing layer; MirzaQUIC owns all flow credit,
// packetization, pacing, retransmission and socket I/O.
const h3FieldBudget = 64 << 10 // header decoding memory bound, not DATA limit

func h3AppendVar(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return binary.BigEndian.AppendUint16(b, uint16(v)|0x4000)
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(b, uint32(v)|0x80000000)
	default:
		return binary.BigEndian.AppendUint64(b, v|0xc000000000000000)
	}
}
func h3ReadVar(r io.Reader) (uint64, error) {
	var b [8]byte
	if _, e := io.ReadFull(r, b[:1]); e != nil {
		return 0, e
	}
	n := 1 << uint(b[0]>>6)
	v := uint64(b[0] & 63)
	if _, e := io.ReadFull(r, b[1:n]); e != nil {
		return 0, e
	}
	for _, x := range b[1:n] {
		v = v<<8 | uint64(x)
	}
	return v, nil
}
func h3FrameHeader(b []byte, kind, size uint64) []byte {
	return h3AppendVar(h3AppendVar(b, kind), size)
}
func h3Frame(r io.Reader) (uint64, uint64, error) {
	t, e := h3ReadVar(r)
	if e != nil {
		return 0, 0, e
	}
	n, e := h3ReadVar(r)
	return t, n, e
}
func h3Skip(r io.Reader, n uint64) error { _, e := io.CopyN(io.Discard, r, int64(n)); return e }
func h3WriteHeaders(c *mirzaquic.StreamConn, fields []qpack.HeaderField) error {
	var b bytes.Buffer
	enc := qpack.NewEncoder(&b)
	size := 0
	for _, f := range fields {
		size += len(f.Name) + len(f.Value) + 32
		if size > h3FieldBudget {
			return errors.New("H3 field section too large")
		}
		if e := enc.WriteField(f); e != nil {
			return e
		}
	}
	if e := enc.Close(); e != nil {
		return e
	}
	var h [16]byte
	_, e := c.WriteParts(h3FrameHeader(h[:0], 1, uint64(b.Len())), b.Bytes())
	return e
}
func h3ReadHeaders(r io.Reader) (map[string]string, error) {
	t, n, e := h3Frame(r)
	if e != nil {
		return nil, e
	}
	if t != 1 || n > h3FieldBudget {
		return nil, errors.New("expected bounded H3 HEADERS")
	}
	b := make([]byte, int(n))
	if _, e = io.ReadFull(r, b); e != nil {
		return nil, e
	}
	next := qpack.NewDecoder().Decode(b)
	fields := make(map[string]string)
	regular := false
	size := 0
	for {
		f, e := next()
		if e == io.EOF {
			return fields, nil
		}
		if e != nil {
			return nil, e
		}
		size += len(f.Name) + len(f.Value) + 32
		if size > h3FieldBudget || f.Name == "" || f.Name != strings.ToLower(f.Name) || strings.ContainsAny(f.Value, "\r\n\x00") {
			return nil, errors.New("invalid H3 header")
		}
		if strings.HasPrefix(f.Name, ":") {
			if regular {
				return nil, errors.New("late H3 pseudo-header")
			}
		} else {
			regular = true
		}
		if _, ok := fields[f.Name]; ok {
			return nil, errors.New("duplicate H3 header")
		}
		fields[f.Name] = f.Value
	}
}

// DATA length is streamed directly from QUIC; no frame-sized RX allocation.
// One native write operation accepts the frame prefix and caller payload.
type h3DataConn struct {
	*mirzaquic.StreamConn
	remaining uint64
	writeMu   sync.Mutex
}

func (c *h3DataConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for c.remaining == 0 {
		t, n, e := h3Frame(c.StreamConn)
		if e != nil {
			return 0, e
		}
		switch t {
		case 0:
			c.remaining = n
		case 1, 3, 4, 5, 7, 13:
			return 0, errors.New("unexpected H3 tunnel frame")
		default:
			if e = h3Skip(c.StreamConn, n); e != nil {
				return 0, e
			}
		}
	}
	if uint64(len(p)) > c.remaining {
		p = p[:int(c.remaining)]
	}
	n, e := c.StreamConn.Read(p)
	c.remaining -= uint64(n)
	if e == io.EOF && c.remaining > 0 {
		e = io.ErrUnexpectedEOF
	}
	return n, e
}
func (c *h3DataConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	var b [16]byte
	h := h3FrameHeader(b[:0], 0, uint64(len(p)))
	n, e := c.WriteParts(h, p)
	if e != nil {
		_ = c.StreamConn.Close()
		return max(0, n-len(h)), e
	}
	return n - len(h), nil
}

// Do not expose StreamConn.WriteBuffer: it would bypass HTTP/3 framing.
// Upstream unwrapping must never skip DATA framing either.
func (c *h3DataConn) WriteBuffer(b *buf.Buffer) error { return c.MQWriteDataBuffer(b) }
func (c *h3DataConn) MQWriteDataBuffer(b *buf.Buffer) error {
	if b.Len() == 0 {
		b.Release()
		return nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	var prefix [16]byte
	h := h3FrameHeader(prefix[:0], 0, uint64(b.Len()))
	_, e := c.StreamConn.WriteOwnedParts(h, b)
	if e != nil {
		_ = c.StreamConn.Close()
	}
	return e
}
func (c *h3DataConn) ReadBuffer(b *buf.Buffer) error {
	n, e := c.Read(b.FreeBytes())
	b.Truncate(n)
	return e
}

// Each QUIC connection owns a single StreamPort. There is no separate H3
// payload queue, congestion controller or network loop.
type h3Session struct {
	ctx                                   context.Context
	cancel                                context.CancelCauseFunc
	port                                  *transport.StreamPort
	handle                                *transport.SharedSession
	local, peer                           net.Addr
	server                                *Inbound
	peerSettings                          chan struct{}
	mu                                    sync.Mutex
	controlSeen, encoderSeen, decoderSeen bool
}

func newH3Session(ctx context.Context, h *transport.SharedSession, local, peer net.Addr, server *Inbound) *h3Session {
	ctx, cancel := context.WithCancelCause(ctx)
	s := &h3Session{ctx: ctx, cancel: cancel, handle: h, local: local, peer: peer, server: server, peerSettings: make(chan struct{})}
	if h != nil {
		s.port = transport.NewStreamPort(h.Wake)
	}
	return s
}
func (s *h3Session) close() {
	s.fail(net.ErrClosed)
}

func (s *h3Session) fail(e error) {
	if e == nil {
		e = net.ErrClosed
	}
	if s.server != nil && s.ctx.Err() == nil && !errors.Is(e, net.ErrClosed) {
		s.server.logger.Warn("MirzaQUIC H3 session: ", e)
	}
	s.cancel(e)
	if s.handle != nil {
		_ = s.handle.Close()
	}
}

func (s *h3Session) shutdown(e error) {
	if e == nil {
		e = net.ErrClosed
	}
	if s.server != nil && s.ctx.Err() == nil {
		s.server.logger.Warn("MirzaQUIC H3 transport closed: ", e)
	}
	s.cancel(e)
	if s.port != nil {
		s.port.Shutdown(context.Cause(s.ctx))
	}
}
func (s *h3Session) hooks() transport.LoopHooks {
	return transport.LoopHooks{Work: func(q *transport.Session, _ time.Duration) error { return s.port.Service(q) }, Closed: s.shutdown}
}
func (s *h3Session) callbacks() transport.SessionCallbacks {
	return transport.SessionCallbacks{PullStreams: true, Opened: func(id uint64) {
		if id&2 != 0 {
			go s.readUni(id)
			return
		}
		if s.server == nil {
			go s.close()
			return
		}
		go s.serve(id)
	}}
}
func (s *h3Session) openControl(ctx context.Context) error {
	id, e := s.port.Open(ctx, true)
	if e != nil {
		return e
	}
	// Stream type CONTROL, SETTINGS with zero dynamic table capacity (default).
	_, e = s.port.Write(ctx, id, []byte{0, 4, 0})
	return e
}

type h3UniReader struct {
	s  *h3Session
	id int64
}

func (r h3UniReader) Read(b []byte) (int, error) { return r.s.port.Read(r.s.ctx, r.id, b) }
func (s *h3Session) readUni(id uint64) {
	r := h3UniReader{s, int64(id)}
	kind, e := h3ReadVar(r)
	if e != nil {
		s.fail(fmt.Errorf("read H3 stream type: %w", e))
		return
	}
	s.mu.Lock()
	dup := false
	switch kind {
	case 0:
		dup = s.controlSeen
		s.controlSeen = true
	case 2:
		dup = s.encoderSeen
		s.encoderSeen = true
	case 3:
		dup = s.decoderSeen
		s.decoderSeen = true
	}
	s.mu.Unlock()
	if dup || kind == 1 {
		s.fail(fmt.Errorf("invalid H3 stream type: %d", kind))
		return
	}
	if kind != 0 {
		// Peer QPACK streams may be opened but no dynamic instructions are valid
		// for the zero-capacity profile. Unknown extension streams may be drained.
		if kind == 2 || kind == 3 {
			var b [1]byte
			_, _ = r.Read(b[:])
			s.close()
			return
		}
		_, _ = io.Copy(io.Discard, r)
		_ = s.port.Release(s.ctx, int64(id))
		return
	}
	t, n, e := h3Frame(r)
	if e != nil {
		s.fail(fmt.Errorf("read peer SETTINGS: %w", e))
		return
	}
	if t != 4 || n > h3FieldBudget {
		s.fail(fmt.Errorf("invalid peer SETTINGS frame: type=%d size=%d", t, n))
		return
	}
	b := make([]byte, int(n))
	if _, e = io.ReadFull(r, b); e != nil {
		s.close()
		return
	}
	br := bytes.NewReader(b)
	seen := map[uint64]bool{}
	for br.Len() > 0 {
		k, e := h3ReadVar(br)
		if e != nil {
			s.close()
			return
		}
		_, e = h3ReadVar(br)
		if e != nil || seen[k] || k == 2 || k == 3 || k == 4 || k == 5 {
			s.close()
			return
		}
		seen[k] = true
	}
	// The client sends SETTINGS only after QUIC confirmation.
	// In the paired MirzaQUIC profile this prevents early
	// server STREAM frames from racing HANDSHAKE_DONE.
	if s.server != nil {
		if e := s.openControl(s.ctx); e != nil {
			s.fail(fmt.Errorf("send server SETTINGS: %w", e))
			return
		}
	}
	close(s.peerSettings)
	for {
		t, n, e = h3Frame(r)
		if e != nil {
			s.close()
			return
		}
		switch t {
		case 0, 1, 4, 5:
			s.close()
			return
		case 7:
			s.close()
			return
		default:
			if e = h3Skip(r, n); e != nil {
				s.close()
				return
			}
		}
	}
}
func (s *h3Session) stream(id int64, remote net.Addr) *mirzaquic.StreamConn {
	return mirzaquic.NewStreamConn(s.ctx, s.port, id, s.local, remote, nil)
}
func (s *h3Session) serve(id uint64) {
	c := s.stream(int64(id), s.peer)
	ok := false
	defer func() {
		if !ok {
			_ = c.Close()
		}
	}()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	fields, e := h3ReadHeaders(c)
	if e != nil {
		return
	}
	host := fields[":authority"]
	if v := fields["-connect-authority"]; v != "" {
		host = v
	}
	status := "200"
	dest := M.ParseSocksaddr(host).Unwrap()
	for k := range fields {
		if strings.HasPrefix(k, ":") && k != ":method" && k != ":authority" {
			status = "400"
		}
	}
	if fields[":method"] != "CONNECT" || fields["padding"] == "" || !dest.IsValid() || dest.Port == 0 {
		status = "400"
	}
	user, pass, authOK := badhttp.ParseBasicAuth(fields["proxy-authorization"])
	if status == "200" && (!authOK || !s.server.authenticator.Verify(user, pass)) {
		status = "407"
	}
	if e = h3WriteHeaders(c, []qpack.HeaderField{{Name: ":status", Value: status}, {Name: "padding", Value: generatePaddingHeader()}}); e != nil {
		return
	}
	if status != "200" {
		_ = c.CloseWrite()
		return
	}
	_ = c.SetDeadline(time.Time{})
	ok = true
	s.server.newConnection(s.ctx, false, &naiveConn{Conn: &h3DataConn{StreamConn: c}}, user, M.SocksaddrFromNet(s.peer).Unwrap(), dest)
}
func (s *h3Session) dial(ctx context.Context, dst M.Socksaddr, user, password string, extra map[string]string) (net.Conn, error) {
	select {
	case <-s.peerSettings:
	case <-s.ctx.Done():
		return nil, context.Cause(s.ctx)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	id, e := s.port.Open(ctx, false)
	if e != nil {
		return nil, e
	}
	c := s.stream(id, dst)
	ok := false
	defer func() {
		if !ok {
			_ = c.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	if t, yes := ctx.Deadline(); yes {
		_ = c.SetDeadline(t)
	}
	fields := []qpack.HeaderField{{Name: ":method", Value: "CONNECT"}, {Name: ":authority", Value: dst.String()}, {Name: "proxy-authorization", Value: "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))}, {Name: "padding", Value: generatePaddingHeader()}}
	for k, v := range extra {
		fields = append(fields, qpack.HeaderField{Name: k, Value: v})
	}
	if e = h3WriteHeaders(c, fields); e != nil {
		return nil, e
	}
	f, e := h3ReadHeaders(c)
	if e != nil {
		return nil, e
	}
	if f[":status"] != "200" || f["padding"] == "" {
		return nil, fmt.Errorf("Naive HTTP/3 CONNECT status %q or missing padding", f[":status"])
	}
	if !stop() && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	_ = c.SetDeadline(time.Time{})
	ok = true
	return &naiveConn{Conn: &h3DataConn{StreamConn: c}}, nil
}
func h3CC(name string) (congestion.Algorithm, error) {
	switch name {
	case "", "bbr":
		return congestion.BBRAlgorithm, nil
	case "cubic":
		return congestion.CubicAlgorithm, nil
	case "reno":
		return congestion.RenoAlgorithm, nil
	default:
		return congestion.BBRAlgorithm, fmt.Errorf("MirzaQUIC Naive: unsupported controller %q", name)
	}
}
func h3Config(tc *tls.Config, cc congestion.Algorithm, streamWin, connWin uint64) (transport.EstablishSettings, error) {
	if connWin == 0 {
		connWin = 64 << 20
	}
	if streamWin == 0 {
		streamWin = 4 << 20
	}
	if streamWin > connWin {
		return transport.EstablishSettings{}, errors.New("stream receive window exceeds connection receive window")
	}
	// Budget bounds retained reliable data; not a per-frame/group throttle.
	budget := max(connWin, uint64(64<<20))
	cfg := transport.EstablishSettings{TLS: tc, Congestion: congestion.Settings{Algorithm: cc, Payload: 1452, RTT: 100 * time.Millisecond, Random: rand.Uint32N}, InitialRTT: 100 * time.Millisecond, Timeout: 15 * time.Second, MTU: 1452, AckRanges: 128, CryptoWindow: 65536, CryptoBudget: stream.NewBudget(1 << 20), TXBudget: stream.NewBudget(budget), RXBudget: stream.NewBudget(budget), GSO: true, GRO: true}
	for _, kv := range [][2]uint64{{handshake.InitialMaxData, connWin}, {handshake.InitialMaxStreamDataBidiLocal, streamWin}, {handshake.InitialMaxStreamDataBidiRemote, streamWin}, {handshake.InitialMaxStreamDataUni, streamWin}, {handshake.InitialMaxStreamsBidi, 256}, {handshake.InitialMaxStreamsUni, 16}, {handshake.MaxUDPPayloadSize, 1452}, {handshake.MaxAckDelay, 25}, {handshake.MaxIdleTimeout, 60000}} {
		p, e := handshake.UintParameter(kv[0], kv[1])
		if e != nil {
			return cfg, e
		}
		cfg.Parameters = append(cfg.Parameters, p)
	}
	return cfg, nil
}

// Generic connected UDP socket extraction preserves the dialer's protect,
// interface, mark and detour setup. Never create an unprotected replacement.
func h3UDPSocket(raw net.Conn) (*net.UDPConn, error) {
	v := any(raw)
	for i := 0; i < 16 && v != nil; i++ {
		if u, ok := v.(*net.UDPConn); ok && u.RemoteAddr() != nil {
			return u, nil
		}
		switch x := v.(type) {
		case interface{ Upstream() any }:
			v = x.Upstream()
		case interface{ UpstreamReader() io.Reader }:
			v = x.UpstreamReader()
		default:
			return nil, fmt.Errorf("unsupported Naive UDP socket %T", v)
		}
	}
	return nil, errors.New("connected UDP socket required")
}

type h3Client struct {
	ctx                context.Context
	dialer             N.Dialer
	server             M.Socksaddr
	tc                 *tls.Config
	cc                 congestion.Algorithm
	user, password     string
	extra              map[string]string
	streamWin, connWin uint64
	mu                 sync.Mutex
	current            *h3Session
	pending            *h3Dial
	closed             bool
}
type h3Dial struct {
	done   chan struct{}
	cancel context.CancelFunc
	err    error
}

func (c *h3Client) Start() error { return nil }
func (c *h3Client) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.CloseAllConnections()
	return nil
}
func (c *h3Client) CloseAllConnections() {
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
}
func (c *h3Client) get(ctx context.Context) (*h3Session, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return nil, net.ErrClosed
		}
		s := c.current
		if s != nil && s.ctx.Err() == nil {
			c.mu.Unlock()
			return s, nil
		}
		c.current = nil
		p := c.pending
		if p == nil {
			dctx, cancel := context.WithTimeout(c.ctx, 20*time.Second)
			p = &h3Dial{done: make(chan struct{}), cancel: cancel}
			c.pending = p
			go c.connect(p, dctx)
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
func (c *h3Client) connect(p *h3Dial, ctx context.Context) {
	s, e := c.open(ctx)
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
	}
	close(p.done)
	c.mu.Unlock()
}
func (c *h3Client) open(ctx context.Context) (*h3Session, error) {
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
	sock, e := h3UDPSocket(raw)
	if e != nil {
		return nil, e
	}
	cfg, e := h3Config(c.tc.Clone(), c.cc, c.streamWin, c.connWin)
	if e != nil {
		return nil, e
	}
	origin := time.Now()
	loop, e := transport.NewClientLoop(sock, transport.ClientSettings{MaxConnections: 1, GSO: true, GRO: true, PMTU: true}, func() time.Duration { return time.Since(origin) })
	if e != nil {
		return nil, e
	}
	s := newH3Session(c.ctx, nil, raw.LocalAddr(), raw.RemoteAddr(), nil)
	ready := make(chan struct{})
	cfg.Callbacks = s.callbacks()
	hooks := s.hooks()
	oldClosed := hooks.Closed
	hooks.Closed = func(e error) { oldClosed(e); _ = loop.Close() }
	peer, yes := sock.RemoteAddr().(*net.UDPAddr)
	if !yes {
		_ = loop.Close()
		s.cancel(net.ErrClosed)
		return nil, errors.New("invalid UDP peer")
	}
	h, e := loop.Dial(peer.AddrPort(), cfg, hooks, func(_ transport.HandshakeInfo, _ *transport.SharedSession) error { close(ready); return nil })
	if e != nil {
		_ = loop.Close()
		s.cancel(net.ErrClosed)
		return nil, e
	}
	s.handle = h
	s.port = transport.NewStreamPort(h.Wake)
	ok = true
	go func() { e := loop.Run(s.ctx, transport.LoopHooks{}); s.shutdown(e); _ = raw.Close() }()
	select {
	case <-ready:
	case <-ctx.Done():
		s.close()
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, context.Cause(s.ctx)
	}
	if e = s.openControl(ctx); e != nil {
		e = fmt.Errorf("send client SETTINGS: %w", e)
		s.fail(e)
		return nil, e
	}
	return s, nil
}
func (c *h3Client) Dial(ctx context.Context, dst M.Socksaddr) (net.Conn, error) {
	s, e := c.get(ctx)
	if e != nil {
		return nil, e
	}
	return s.dial(ctx, dst, c.user, c.password, c.extra)
}
func init() {
	newNativeNaiveClient = func(c nativeNaiveConfig) (nativeNaiveClient, error) {
		cc, e := h3CC(c.cc)
		if e != nil {
			return nil, e
		}
		if c.concurrency > 1 {
			return nil, errors.New("MirzaQUIC Naive: multiple independent sessions not implemented")
		}
		tc := &tls.Config{ServerName: c.serverName, MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}
		if c.roots != "" {
			tc.RootCAs = x509.NewCertPool()
			if !tc.RootCAs.AppendCertsFromPEM([]byte(c.roots)) {
				return nil, errors.New("invalid Naive trusted certificates")
			}
		}
		if c.echEnabled {
			if len(c.ech) == 0 {
				return nil, errors.New("MirzaQUIC Naive: ECH DNS discovery not implemented")
			}
			tc.EncryptedClientHelloConfigList = c.ech
		}
		extra := make(map[string]string)
		for k, v := range c.extra {
			k = strings.ToLower(k)
			if k == "" || strings.HasPrefix(k, ":") || k == "proxy-authorization" || k == "padding" || k == "-connect-authority" || k == "host" || k == "connection" || k == "transfer-encoding" || strings.ContainsAny(k+v, "\r\n\x00") {
				return nil, fmt.Errorf("invalid Naive extra header %q", k)
			}
			extra[k] = v
		}
		return &h3Client{ctx: c.ctx, dialer: c.dialer, server: c.server, tc: tc, cc: cc, user: c.user, password: c.password, extra: extra, streamWin: c.streamWin, connWin: c.connWin}, nil
	}
}
