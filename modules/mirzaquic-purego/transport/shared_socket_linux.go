//go:build linux && (amd64 || arm64)

package transport

import (
	"mirzaquic/purego/netbatch"
	"mirzaquic/purego/recovery"
	"net"
	"time"
)

// All active short-header CIDs on this socket have the same nonzero length.
// The key is inline, comparable, and does not retain the borrowed RX slab.
type cidKey [20]byte

func destinationCID(b []byte, n int) (cidKey, bool) {
	var key cidKey
	if n < 1 || n > len(key) || len(b) < 1 || b[0]&0x40 == 0 {
		return key, false
	}
	off := 1
	if b[0]&0x80 != 0 {
		if len(b) < 6 || int(b[5]) != n {
			return key, false
		}
		off = 6
	}
	if len(b) < off+n {
		return key, false
	}
	copy(key[:], b[off:off+n]) // CID metadata only, never packet payload.
	return key, true
}

type sharedSocket struct {
	batch  *netbatch.Batch
	cidLen int
	// Only the lifetime lock protects attachment reservations and pending metadata.
	// The event owner has its own routing index; no lock is acquired on RX lookup.
	reserved map[cidKey]struct{}
	pending  []*loopMember
	listener *ServerSettings
	client   *ClientSettings
}

// NewSharedLoop creates a confirmed-session owner for one unconnected UDP
// socket. It owns exactly one batch (including RX slab) and the existing three
// readiness descriptors. The caller retains socket lifetime. Handshake admission
// on this socket is a separate layer; unknown CIDs are silently ignored here.
func NewSharedLoop(socket *net.UDPConn, cidLen int, gso, gro, pmtu bool, now func() time.Duration) (*Loop, *netbatch.Batch, error) {
	if socket == nil || socket.RemoteAddr() != nil {
		return nil, nil, recovery.ErrState
	}
	return newSharedLoop(socket, cidLen, gso, gro, pmtu, now)
}

// The client-only entrypoint also permits an already connected dialer socket.
// Listener and generic attachment APIs keep their unconnected-socket contract.
func newSharedLoop(socket *net.UDPConn, cidLen int, gso, gro, pmtu bool, now func() time.Duration) (*Loop, *netbatch.Batch, error) {
	if socket == nil || now == nil || cidLen < 1 || cidLen > 20 {
		return nil, nil, recovery.ErrState
	}
	b, _, e := netbatch.New(socket, gso, gro)
	if e != nil {
		return nil, nil, e
	}
	b.EnableECN()
	if pmtu {
		if e = b.EnablePMTU(); e != nil {
			return nil, nil, e
		}
	}
	l, e := newReadiness(socket, now)
	if e != nil {
		return nil, nil, e
	}
	l.shared = &sharedSocket{batch: b, cidLen: cidLen, reserved: make(map[cidKey]struct{})}
	return l, b, nil
}

// SharedBatchStats returns the existing socket counters. Like Stats, this
// must only be read by the owner or after Run has returned. No new counters
// or synchronization are added to the packet path.
func (l *Loop) SharedBatchStats() (netbatch.Counters, bool) {
	if l.shared == nil {
		return netbatch.Counters{}, false
	}
	return l.shared.batch.Stats(), true
}

// SharedSession is a lifetime/wakeup handle, not another transport owner.
// Close is asynchronous: Closed is invoked after owner-side disposal.
type SharedSession struct {
	l *Loop
	m *loopMember
}

func (h *SharedSession) Wake() error { return h.l.wakeMember(h.m) }
func (h *SharedSession) Close() error {
	l, m := h.l, h.m
	l.life.Lock()
	defer l.life.Unlock()
	if m.closed || m.retire.Load() {
		return nil
	}
	if l.finished || l.stopping.Load() {
		return ErrLoopClosed
	}
	m.retire.Store(true)
	if !m.wakePending {
		m.wakePending = true
		l.wakeMembers = append(l.wakeMembers, m)
	}
	return l.signalLocked()
}

// Attach transfers a confirmed session that already uses this exact batch.
// It may be called before or during Run. All timestamps must use the same
// clock origin. After success, the caller may use only the returned handle;
// session methods belong to the loop owner (including in callbacks).
// Duplicate CIDs are rejected before transferring ownership. No payload queue.
func (l *Loop) Attach(q *Session, h LoopHooks) (*SharedSession, error) {
	l.life.Lock()
	defer l.life.Unlock()
	if l.finished || l.stopping.Load() {
		return nil, ErrLoopClosed
	}
	sh := l.shared
	if sh == nil || sh.listener != nil || sh.client != nil || q == nil || q.closed != nil || q.s == nil || !q.s.peer.IsValid() || q.s.peer.Addr().Zone() != "" || len(q.s.r.cid) != sh.cidLen {
		return nil, recovery.ErrState
	}
	b, ok := q.s.e.io.(*netbatch.Batch)
	if !ok || b != sh.batch || q.s.r.Tracker(recovery.Initial) != nil || q.s.r.Tracker(recovery.Handshake) != nil {
		return nil, recovery.ErrState
	}
	var key cidKey
	copy(key[:], q.s.r.cid)
	if _, ok := sh.reserved[key]; ok {
		return nil, recovery.ErrState
	}
	m := &loopMember{q: q, fd: l.fd, h: h, shared: true, cid: key, index: -1, due: recovery.NoTime}
	// Under the same lock as the consumer: a failed signal transfers nothing.
	if e := l.signalLocked(); e != nil {
		return nil, e
	}
	sh.reserved[key] = struct{}{}
	sh.pending = append(sh.pending, m)
	return &SharedSession{l: l, m: m}, nil
}
