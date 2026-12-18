//go:build linux && cgo && with_ngtcp2

package hysteria2

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	mq "github.com/shenaba/2s-ui/core/transport/ngtcp2"
)

// TUIC shares listener ownership, routing, flow control and shutdown with
// Hysteria2. Its authentication and packet format are independent of HTTP/3.
type TUICInbound struct{ *Inbound }
type tuicConfig struct {
	early                  bool
	earlyCount             uint64
	users                  map[[16]byte]option.TUICUser
	authTimeout, heartbeat time.Duration
	alpn                   string
	cc                     mq.CongestionControl
	frame                  [65804]byte
}

func NewTUICInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, o option.TUICInboundOptions) (adapter.Inbound, error) {
	if o.TLS == nil {
		return nil, C.ErrTLSRequired
	}
	tls := *o.TLS
	tls.ALPN = nil
	if err := nativeTLSOptions(&tls); err != nil {
		return nil, err
	}
	if err := mq.ValidateOptions(&option.OutboundTLSOptions{}, o.QUICOptions); err != nil {
		return nil, err
	}
	cfg := &tuicConfig{early: o.ZeroRTTHandshake, alpn: "h3", authTimeout: time.Duration(o.AuthTimeout), heartbeat: time.Duration(o.Heartbeat)}
	if len(o.TLS.ALPN) > 1 {
		return nil, errors.New("native TUIC supports a single ALPN")
	}
	if len(o.TLS.ALPN) == 1 {
		cfg.alpn = o.TLS.ALPN[0]
	}
	if len(cfg.alpn) == 0 || len(cfg.alpn) > 255 {
		return nil, errors.New("invalid TUIC ALPN")
	}
	switch o.CongestionControl {
	case "", "bbr":
		cfg.cc = mq.BBR
	case "cubic":
		cfg.cc = mq.Cubic
	case "new_reno":
		cfg.cc = mq.Reno
	default:
		return nil, errors.New("invalid TUIC congestion control")
	}
	if cfg.authTimeout == 0 {
		cfg.authTimeout = 3 * time.Second
	}
	if cfg.heartbeat == 0 {
		cfg.heartbeat = 10 * time.Second
	}
	if cfg.heartbeat < 0 || cfg.authTimeout < 0 || o.UDPTimeout < 0 {
		return nil, errors.New("invalid TUIC timeout")
	}
	h := &TUICInbound{&Inbound{Adapter: inbound.NewAdapter(C.TypeTUIC, tag), ctx: ctx, router: router, logger: logger,
		tuic: cfg, changed: make(chan struct{}), done: make(chan struct{}), sessions: make(map[uint64]*nativeSession), udpTimeout: C.UDPTimeout,
		listener: listener.New(listener.Options{Context: ctx, Logger: logger, Listen: o.ListenOptions})}}
	h.options.ListenOptions = o.ListenOptions
	h.options.TLS = o.TLS
	h.options.QUICOptions = o.QUICOptions
	if o.UDPTimeout != 0 {
		h.udpTimeout = time.Duration(o.UDPTimeout)
	}
	if err := h.UpdateUsers(o.Users); err != nil {
		return nil, err
	}
	return h, nil
}

func (h *TUICInbound) UpdateUsers(users []option.TUICUser) error {
	next := make(map[[16]byte]option.TUICUser, len(users))
	for _, user := range users {
		id, err := uuid.FromString(user.UUID)
		if err != nil {
			return err
		}
		if _, exists := next[id]; exists {
			return errors.New("duplicate TUIC UUID")
		}
		next[id] = user
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, s := range h.sessions {
		if !s.authorized {
			continue
		}
		u, ok := next[s.uuid]
		if !ok || u.Name != s.user || u.Password != h.tuic.users[s.uuid].Password {
			h.dropLocked(s)
		}
	}
	h.tuic.users = next
	h.signalLocked()
	return nil
}

func (h *Inbound) visitTUIC(s *nativeSession, now time.Time) (bool, error) {
	cfg := h.tuic
	if !s.authorized && !now.Before(s.deadline) {
		return false, errors.New("TUIC authentication timeout")
	}
	dirty := false
	for i := 0; i < 128; i++ {
		n := s.handle.ReceiveTUICStream(cfg.frame[:])
		if n == 0 {
			break
		}
		if n < 2 || cfg.frame[0] != 5 {
			return false, errors.New("invalid TUIC command")
		}
		dirty = true
		b := cfg.frame[:n]
		if !s.authorized {
			if n != 50 || b[1] != 0 {
				return false, errors.New("expected TUIC authentication")
			}
			copy(s.uuid[:], b[2:18])
			u, ok := cfg.users[s.uuid]
			if !ok || !s.handle.VerifyTUIC(b, u.Password) {
				return false, errors.New("TUIC authentication failed")
			}
			s.user = u.Name
			s.authorized = true
			if s.handle.ReceivedEarlyData() {
				cfg.earlyCount++
			}
			s.deadline = now.Add(cfg.heartbeat)
			continue
		}
		switch b[1] {
		case 2:
			h.tuicPacket(s, b, true, now)
		case 3:
			if n != 4 {
				return false, errors.New("invalid TUIC dissociate")
			}
			if p := s.packets[uint32(binary.BigEndian.Uint16(b[2:]))]; p != nil {
				p.closeLocked()
			}
		default:
			return false, errors.New("unexpected TUIC command")
		}
	}
	if !s.authorized {
		return dirty, nil
	}
	if !now.Before(s.deadline) {
		if err := s.handle.TUICHeartbeat(); err != nil {
			return false, err
		}
		s.deadline = now.Add(cfg.heartbeat)
		dirty = true
	}
	for {
		id, ok, err := s.handle.NextStream()
		if err != nil {
			return false, err
		}
		if !ok {
			break
		}
		go h.tuicConnect(&nativeStreamConn{s: s, id: id, replied: true, rd: now.Add(cfg.authTimeout)})
	}
	for i := 0; i < 256; i++ {
		n, err := s.handle.ReceiveDatagram(cfg.frame[:])
		if err != nil {
			return false, err
		}
		if n == 0 {
			break
		}
		h.tuicPacket(s, cfg.frame[:n], false, now)
		if i == 255 {
			dirty = true
		}
	}
	return dirty, nil
}

func (h *Inbound) tuicConnect(c *nativeStreamConn) {
	var cmd [2]byte
	if _, err := io.ReadFull(c, cmd[:]); err != nil || cmd != [2]byte{5, 1} {
		c.Close()
		return
	}
	dst, err := mq.TUICAddress.ReadAddrPort(c)
	if err != nil || !dst.IsValid() || dst.Port == 0 {
		c.Close()
		return
	}
	c.SetReadDeadline(time.Time{})
	h.router.RouteConnectionEx(log.ContextWithNewID(h.ctx), c, h.metadata(c.s, dst), func(error) { c.Close() })
}

func (h *Inbound) tuicPacket(s *nativeSession, b []byte, stream bool, now time.Time) {
	if len(b) < 11 || b[0] != 5 || b[1] != 2 || b[7] >= b[6] {
		return
	}
	size := int(binary.BigEndian.Uint16(b[8:]))
	if size > len(b)-11 {
		return
	}
	id := uint32(binary.BigEndian.Uint16(b[2:]))
	p := s.packets[id]
	if p == nil {
		if len(s.packets) >= nativeUDPAssociations {
			return
		}
		p = &nativePacketConn{s: s, id: id, stream: stream, last: now}
		s.packets[id] = p
	}
	if p.stream != stream {
		return
	}
	body := b[10:]
	if b[6] > 1 {
		body = p.rasm.FeedTUIC(b, uint64(now.UnixMilli()))
		if body == nil {
			return
		}
	}
	r := bytes.NewReader(body)
	dst, err := mq.TUICAddress.ReadAddrPort(r)
	if err != nil || !dst.IsValid() || dst.Port == 0 || r.Len() > 65507 || (b[6] == 1 && r.Len() != size) {
		return
	}
	if len(p.queue) >= 32 || h.queueBytes+r.Len() > nativeQueueLimit {
		return
	}
	data := body[len(body)-r.Len():]
	if b[6] == 1 {
		data = bytes.Clone(data)
	}
	p.last = now
	p.queue = append(p.queue, nativePacket{data: data, destination: dst})
	h.queueBytes += len(data)
	if !p.started {
		p.started = true
		go h.router.RoutePacketConnectionEx(log.ContextWithNewID(h.ctx), p, h.metadata(s, dst), func(error) { p.Close() })
	}
}

func (p *nativePacketConn) sendTUIC(seq uint16, dst M.Socksaddr, data []byte) (bool, error) {
	var address bytes.Buffer
	if err := mq.TUICAddress.WriteAddrPort(&address, dst); err != nil {
		return false, err
	}
	return p.s.handle.SendTUIC(uint16(p.id), seq, address.Bytes(), data, p.stream)
}

// EarlyDataSessions counts authenticated sessions with received 0-RTT stream bytes.
func (h *TUICInbound) EarlyDataSessions() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.tuic.earlyCount
}
