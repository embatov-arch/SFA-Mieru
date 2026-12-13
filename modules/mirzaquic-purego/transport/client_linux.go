//go:build linux && (amd64 || arm64)

package transport

import (
	"errors"
	"mirzaquic/purego/recovery"
	"net"
	"net/netip"
	"time"
)

var ErrConnectionLimit = errors.New("quic: connection limit")

// ClientSettings configures one borrowed UDP socket and one owner. Connection
// settings (TLS, transport parameters and budgets) are supplied for each Dial.
// Socket offloads are configured here once, not separately for each connection.
type ClientSettings struct {
	MaxConnections int
	GSO, GRO, PMTU bool
}

func NewClientLoop(socket *net.UDPConn, c ClientSettings, now func() time.Duration) (*Loop, error) {
	if socket == nil || c.MaxConnections < 1 || (socket.RemoteAddr() != nil && c.MaxConnections != 1) {
		return nil, recovery.ErrState
	}
	l, _, e := newSharedLoop(socket, 12, c.GSO, c.GRO, c.PMTU, now)
	if e != nil {
		return nil, e
	}
	l.shared.client = &c
	return l, nil
}

// Dial reserves a bounded slot and queues only connection metadata. The
// existing scheduler creates TLS and sends the first Initial on its owner.
// May be called before or during Run. Settings and callbacks must remain
// immutable after Dial. Shared budgets may be used on this one owner only.
// Connected is called once, after TLS confirmation, before Work/Datagrams.
// Closed is called on failure, cancellation or disposal, including pre-Run
// Close. SharedSession.Close cancels a pending or established connection.
// The handshake timeout starts when the owner begins the dial, not while the
// loop is stopped. No DNS resolution, socket or goroutine is created here.
func (l *Loop) Dial(peer netip.AddrPort, cfg EstablishSettings, hooks LoopHooks, connected func(HandshakeInfo, *SharedSession) error) (*SharedSession, error) {
	if !peer.IsValid() || peer.Port() == 0 || peer.Addr().Zone() != "" {
		return nil, recovery.ErrState
	}
	if e := cfg.validate(false); e != nil {
		return nil, e
	}
	local, e := randomCID()
	if e != nil {
		return nil, e
	}
	original, e := randomCID()
	if e != nil {
		return nil, e
	}
	var key cidKey
	copy(key[:], local)
	l.life.Lock()
	defer l.life.Unlock()
	if l.finished || l.stopping.Load() {
		return nil, ErrLoopClosed
	}
	sh := l.shared
	if sh == nil || sh.client == nil || (cfg.MTU > basePayload && !sh.client.PMTU) {
		return nil, recovery.ErrState
	}
	if fixed := sh.batch.ConnectedPeer(); fixed.IsValid() {
		peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
		if peer != fixed {
			return nil, recovery.ErrState
		}
	}
	if len(sh.reserved) >= sh.client.MaxConnections {
		return nil, ErrConnectionLimit
	}
	if _, ok := sh.reserved[key]; ok {
		return nil, recovery.ErrState
	}
	h := &establishing{cfg: cfg, local: local, original: original, peer: peer}
	m := &loopMember{fd: l.fd, shared: true, cid: key, index: -1, due: recovery.NoTime, handshake: h, h: hooks, connected: connected}
	if e = l.signalLocked(); e != nil {
		return nil, e
	}
	sh.reserved[key] = struct{}{}
	sh.pending = append(sh.pending, m)
	return &SharedSession{l: l, m: m}, nil
}
