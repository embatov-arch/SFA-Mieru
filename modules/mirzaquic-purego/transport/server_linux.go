//go:build linux && (amd64 || arm64)

package transport

import (
	"context"
	"mirzaquic/purego/netbatch"
	"mirzaquic/purego/recovery"
	"net"
	"net/netip"
	"time"
)

// ServerSettings admits bounded connections into the existing shared loop.
// Budgets in Establish are shared across this server's owner. Accepted runs
// once after TLS confirmation, on the owner, and must not block or reenter Run.
// It may publish the wake/close handle to the application. Returning an error
// disposes just that connection. Each connection receives its own callbacks.
// Initial CIDs are scoped by source address; server CIDs are unique 12-byte IDs.
// Retry, migration and stateless reset remain outside this stage.
type ServerSettings struct {
	Establish      EstablishSettings
	MaxConnections int
	Accepted       func(HandshakeInfo, *SharedSession) (SessionCallbacks, LoopHooks, error)
}

func NewServerLoop(socket *net.UDPConn, c ServerSettings, now func() time.Duration) (*Loop, error) {
	if c.MaxConnections < 1 || c.Accepted == nil {
		return nil, recovery.ErrState
	}
	if e := c.Establish.validate(true); e != nil {
		return nil, e
	}
	l, _, e := NewSharedLoop(socket, 12, c.Establish.GSO, c.Establish.GRO, c.Establish.MTU > basePayload, now)
	if e != nil {
		return nil, e
	}
	l.shared.listener = &c
	return l, nil
}

type initialRoute struct {
	cid  cidKey
	n    uint8
	peer netip.AddrPort
}

// Inspect only invariant header bytes. No authentication or allocation here.
func initialKey(p netbatch.Packet) (initialRoute, bool) {
	b := p.Data
	if !p.Peer.IsValid() || p.Peer.Addr().Zone() != "" || len(b) < 1200 || b[0]&0xf0 != 0xc0 {
		return initialRoute{}, false
	}
	if b[1] != 0 || b[2] != 0 || b[3] != 0 || b[4] != 1 {
		return initialRoute{}, false
	}
	n := int(b[5])
	if n < 8 || n > 20 || len(b) < 6+n {
		return initialRoute{}, false
	}
	k := initialRoute{n: uint8(n), peer: p.Peer}
	copy(k.cid[:], b[6:6+n])
	return k, true
}
func (m *loopMember) peer() netip.AddrPort {
	if m.handshake != nil {
		return m.handshake.peer
	}
	return m.q.s.peer
}

// Owner-only admission; normal RX is the existing borrowed batch. The
// existing initialCandidate performs one scratch copy for pre-admission
// screening (Initial keys are public; this is not address validation).
func (l *Loop) admit(ctx context.Context, p netbatch.Packet, now time.Duration, alias initialRoute) *loopMember {
	sh := l.shared
	head, ok := initialCandidate(p.Data)
	if !ok {
		return nil
	}
	local, e := randomCID()
	if e != nil {
		return nil
	}
	var key cidKey
	copy(key[:], local)
	if _, ok = sh.reserved[key]; ok {
		return nil
	}
	h := &establishing{cfg: sh.listener.Establish, server: true}
	if e = h.init(ctx, sh.batch, local, head.DCID, head.SCID, p.Peer, now); e != nil {
		h.dispose()
		return nil
	}
	m := &loopMember{fd: l.fd, shared: true, cid: key, index: -1, due: recovery.NoTime, handshake: h, limit: addTime(now, h.cfg.Timeout), initial: alias}
	l.life.Lock()
	sh.reserved[key] = struct{}{}
	l.life.Unlock()
	return m
}

func (l *Loop) receiveHandshake(m *loopMember, p netbatch.Packet, now time.Duration) error {
	// A dial request may have been indexed but not yet started by the owner.
	if m.handshake.s == nil {
		return nil
	}
	if now >= m.limit {
		return ErrHandshakeTimeout
	}
	h := m.handshake
	if e := h.receivePacket(p, now); e != nil {
		return e
	}
	if m.handshakeBlock == AmplificationBlocked {
		m.handshakeBlock = NotBlocked
	}
	if h.q == nil {
		return nil
	}
	// Transfer the same sender/recovery/keys, not a second connection.
	m.q = h.q
	m.handshake = nil
	if !h.server {
		connected := m.connected
		m.connected = nil
		if connected != nil {
			return connected(h.info(), &SharedSession{l: l, m: m})
		}
		return nil
	}
	cb, hooks, e := l.shared.listener.Accepted(h.info(), &SharedSession{l: l, m: m})
	m.h = hooks
	if e != nil {
		return e
	}
	m.q.cb = cb
	return nil
}
func (l *Loop) stepHandshake(ctx context.Context, m *loopMember) (time.Duration, error) {
	now := l.now()
	h := m.handshake
	if h.s == nil {
		if h.server || now < 0 || now == recovery.NoTime {
			return recovery.NoTime, recovery.ErrState
		}
		m.limit = addTime(now, h.cfg.Timeout)
		if e := h.init(ctx, l.shared.batch, h.local, h.original, h.original, h.peer, now); e != nil {
			return recovery.NoTime, e
		}
	}
	if now >= m.limit {
		return recovery.NoTime, ErrHandshakeTimeout
	}
	if !m.blocked && m.handshakeBlock != AmplificationBlocked {
		out, e := h.flush(now)
		if e != nil && !wouldBlock(e) {
			return recovery.NoTime, e
		}
		m.handshakeBlock = out.Blocked
		m.blocked = wouldBlock(e) || out.Blocked == SocketBackpressure
	}
	if m.blocked {
		return m.limit, nil
	}
	return h.deadline(l.now(), m.limit, m.handshakeBlock), nil
}
