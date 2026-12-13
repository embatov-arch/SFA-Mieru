//go:build linux && (amd64 || arm64)

package transport

import (
	"container/heap"
	"context"
	"errors"
	"mirzaquic/purego/netbatch"
	"mirzaquic/purego/recovery"
	"net"
	"sync/atomic"
	"syscall"
	"time"
)

// A member holds scheduling metadata only. Session remains the sole owner of
// its recovery, pacing, flow control, buffers and protocol deadlines.
// A member's socket is borrowed, never closed by the scheduler.
type loopMember struct {
	q                                *Session
	socket                           *net.UDPConn
	fd                               int
	h                                LoopHooks
	owned                            bool
	readable, blocked, writeInterest bool
	ready, closed, wakePending       bool
	due                              time.Duration
	index                            int
	shared                           bool
	cid                              cidKey
	retire                           atomic.Bool
	handshake                        *establishing
	limit                            time.Duration
	handshakeBlock                   Blocked
	initial                          initialRoute
	connected                        func(HandshakeInfo, *SharedSession) error
}

// Join transfers a confirmed, not-yet-run Loop into l's descriptor set. Both
// sessions must use the SAME monotonic time origin and distinct UDP sockets.
// Call during setup, before Run, not from a session callback. The consumed
// Loop is closed as a handle (its session and UDP socket are NOT closed).
// Returned wake function is safe to call concurrently and targets this member.
func (l *Loop) Join(other *Loop, h LoopHooks) (func() error, error) {
	if other == nil || other == l {
		return nil, recovery.ErrState
	}
	l.life.Lock()
	defer l.life.Unlock()
	// No lock-order dependency on simultaneous reverse Join calls.
	if !other.life.TryLock() {
		return nil, recovery.ErrState
	}
	defer other.life.Unlock()
	if l.shared != nil || other.shared != nil || l.started || l.finished || l.q == nil || other.started || other.finished || other.q == nil || other.q.closed != nil || len(other.joined) != 0 || l.fd == other.fd || l.q == other.q {
		return nil, recovery.ErrState
	}
	for _, m := range l.joined {
		if m.fd == other.fd || m.q == other.q {
			return nil, recovery.ErrState
		}
	}
	if e := l.add(other.fd, syscall.EPOLLIN); e != nil {
		return nil, e
	}
	m := &loopMember{q: other.q, socket: other.socket, fd: other.fd, h: h, owned: other.ownsUnrunSession, index: -1, due: recovery.NoTime}
	l.joined = append(l.joined, m)
	other.closeFDs()
	other.finished = true
	other.q = nil
	other.socket = nil
	return func() error { return l.wakeMember(m) }, nil
}

func (l *Loop) wakeMember(m *loopMember) error {
	l.life.Lock()
	defer l.life.Unlock()
	if l.finished || l.stopping.Load() || m.closed {
		return ErrLoopClosed
	}
	if !m.wakePending {
		m.wakePending = true
		l.wakeMembers = append(l.wakeMembers, m)
	}
	return l.signalLocked()
}

// One index per session; the key is exactly Session.Deadline, not a second
// protocol timeout. No heap entries for quiescent sessions. Only the event
// owner touches heap/ready state. O(log n) deadline updates, no idle scan.
type deadlineHeap []*loopMember

func (h deadlineHeap) Len() int           { return len(h) }
func (h deadlineHeap) Less(i, j int) bool { return h[i].due < h[j].due }
func (h deadlineHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i]; h[i].index = i; h[j].index = j }
func (h *deadlineHeap) Push(x any)        { m := x.(*loopMember); m.index = len(*h); *h = append(*h, m) }
func (h *deadlineHeap) Pop() any {
	a := *h
	n := len(a) - 1
	m := a[n]
	a[n] = nil
	*h = a[:n]
	m.index = -1
	return m
}
func (h *deadlineHeap) remove(m *loopMember) {
	if m.index >= 0 {
		heap.Remove(h, m.index)
	}
}
func (h *deadlineHeap) schedule(m *loopMember, at time.Duration) {
	h.remove(m)
	m.due = at
	if at != recovery.NoTime {
		heap.Push(h, m)
	}
}

// step is the SAME confirmed-session scheduling path for Run with one or
// several sessions. At most one receive batch and one reliable flush plus one
// application datagram batch per ready turn. Blocked writes arm EPOLLOUT only
// for this socket. No worker, per-session timer or copied payload is created.
func (l *Loop) step(ctx context.Context, m *loopMember) (time.Duration, error) {
	if m.retire.Load() {
		return recovery.NoTime, ErrSessionClosed
	}
	if m.handshake != nil {
		return l.stepHandshake(ctx, m)
	}
	q, h := m.q, m.h
	now := l.now()
	if e := q.check(now); e != nil {
		return recovery.NoTime, e
	}
	if m.readable {
		m.readable = false
		if _, e := q.Receive(now); e != nil && !wouldBlock(e) {
			return recovery.NoTime, e
		}
	}
	if h.Work != nil {
		if e := h.Work(q, l.now()); e != nil {
			return recovery.NoTime, e
		}
	}
	now = l.now()
	if e := q.check(now); e != nil {
		return recovery.NoTime, e
	}
	reliableBlock := NotBlocked
	if !m.blocked {
		out, e := q.Flush(now)
		if e != nil && !wouldBlock(e) {
			return recovery.NoTime, e
		}
		reliableBlock = out.Blocked
		m.blocked = wouldBlock(e) || out.Blocked == SocketBackpressure
	}
	appPending := false
	appBlock := NotBlocked
	if !m.blocked && h.Datagrams != nil {
		pending, out, e := h.Datagrams(q, l.now())
		if e != nil && !wouldBlock(e) {
			return recovery.NoTime, e
		}
		appPending, appBlock = pending, out.Blocked
		m.blocked = wouldBlock(e) || out.Blocked == SocketBackpressure
		if pending && !m.blocked && out.Accepted == 0 && (out.Blocked == NotBlocked || out.Blocked == BatchQuantum) {
			return recovery.NoTime, ErrDatagramWork
		}
	}
	if m.blocked {
		reliableBlock = SocketBackpressure
	}
	if !m.shared {
		if e := l.setSocketWritable(m.fd, &m.writeInterest, m.blocked); e != nil {
			return recovery.NoTime, e
		}
	}
	now = l.now()
	at := q.Deadline(now, reliableBlock)
	if appPending && !m.blocked && appBlock != CongestionWindow {
		if p, ok := q.s.e.pacer.Deadline(); ok {
			at = min(at, p)
		} else {
			at = min(at, now)
		}
	}
	return at, nil
}

func (l *Loop) runSessions(ctx context.Context, h LoopHooks) (err error) {
	shared := l.shared
	var primary *loopMember
	byFD := make(map[int]*loopMember, 1+len(l.joined))
	byCID := make(map[cidKey]*loopMember)
	initials := make(map[initialRoute]*loopMember)
	blocked := make(map[*loopMember]struct{}) // only members waiting for shared EPOLLOUT
	deadlines := make(deadlineHeap, 0, 1+len(l.joined))
	ready := make([]*loopMember, 0, 1+len(l.joined))
	mark := func(m *loopMember) {
		if m == nil || m.closed || m.ready {
			return
		}
		deadlines.remove(m)
		m.ready = true
		ready = append(ready, m)
	}
	if shared == nil {
		primary = &loopMember{q: l.q, socket: l.socket, fd: l.fd, h: h, index: -1, writeInterest: l.writeInterest}
		byFD[primary.fd] = primary
		mark(primary)
		for _, m := range l.joined {
			byFD[m.fd] = m
			mark(m)
		}
	}
	takePending := func() []*loopMember {
		if shared == nil {
			return nil
		}
		l.life.Lock()
		pending := shared.pending
		shared.pending = nil
		l.life.Unlock()
		return pending
	}
	closeMember := func(m *loopMember, reason error) {
		l.life.Lock()
		if m.closed {
			l.life.Unlock()
			return
		}
		m.closed = true
		if m.shared {
			delete(shared.reserved, m.cid)
		}
		l.life.Unlock()
		deadlines.remove(m)
		if m.shared {
			delete(byCID, m.cid)
			if m.initial.n != 0 {
				delete(initials, m.initial)
			}
			delete(blocked, m)
		} else {
			delete(byFD, m.fd)
			_ = syscall.EpollCtl(l.ep, syscall.EPOLL_CTL_DEL, m.fd, nil)
		}
		if m.handshake != nil {
			m.handshake.dispose()
		} else if m.q != nil {
			m.q.Close(reason)
		}
		if m.h.Closed != nil {
			m.h.Closed(reason)
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = l.Wake() })
	defer func() {
		stop()
		l.stopping.Store(true)
		for _, m := range byFD {
			closeMember(m, err)
		}
		for _, m := range byCID {
			closeMember(m, err)
		}
		for _, m := range takePending() {
			closeMember(m, err)
		}
		l.life.Lock()
		l.joined = nil
		l.wakeMembers = nil
		l.closeFDs()
		l.finished = true
		l.life.Unlock()
	}()
	var events [64]syscall.EpollEvent
	var lastErr error
	for {
		if e := ctx.Err(); e != nil {
			return e
		}
		if l.stopping.Load() {
			return ErrLoopClosed
		}
		l.stats.Iterations++
		for _, m := range takePending() {
			byCID[m.cid] = m
			mark(m)
		}
		now := l.now()
		for len(deadlines) > 0 && deadlines[0].due <= now {
			mark(deadlines[0])
		}
		for i, m := range ready {
			ready[i] = nil
			m.ready = false
			if m.closed {
				continue
			}
			if e := ctx.Err(); e != nil {
				return e
			}
			if l.stopping.Load() {
				return ErrLoopClosed
			}
			at, e := l.step(ctx, m)
			if e != nil {
				lastErr = e
				closeMember(m, e)
				continue
			}
			if m.shared {
				if m.blocked {
					blocked[m] = struct{}{}
				} else {
					delete(blocked, m)
				}
			}
			deadlines.schedule(m, at)
		}
		ready = ready[:0]
		if shared == nil && len(byFD) == 0 {
			return lastErr
		}
		if shared != nil {
			if e := l.setWritable(len(blocked) > 0); e != nil {
				return e
			}
		}
		at := recovery.NoTime
		if len(deadlines) > 0 {
			at = deadlines[0].due
		}
		n, e := l.poll(at, l.now(), events[:])
		if e != nil {
			return e
		}
		// A newly attached CID must be visible before processing UDP readiness,
		// regardless of epoll's ordering of the socket and eventfd events.
		for _, m := range takePending() {
			byCID[m.cid] = m
			mark(m)
		}
		for _, ev := range events[:n] {
			fd := int(ev.Fd)
			consumed, e := l.counterEvent(fd)
			if e != nil {
				return e
			}
			if consumed {
				if fd == l.wake {
					l.life.Lock()
					if l.wakePrimary {
						mark(primary)
						l.wakePrimary = false
					}
					for i, m := range l.wakeMembers {
						m.wakePending = false
						// Newly attached members are marked when taken from pending.
						if !m.shared || byCID[m.cid] == m {
							mark(m)
						}
						l.wakeMembers[i] = nil
					}
					l.wakeMembers = l.wakeMembers[:0]
					l.life.Unlock()
				}
				continue
			}
			if shared != nil && fd == l.fd {
				if ev.Events&syscall.EPOLLHUP != 0 {
					return errors.New("shared UDP socket hung up")
				}
				if ev.Events&(syscall.EPOLLIN|syscall.EPOLLERR) != 0 {
					l.stats.ReadReady++
					now = l.now()
					// A single borrowed GRO-split batch is routed in place.
					// Never call a member's socket Receive on this descriptor.
					_, e := shared.batch.TryReceive(func(p netbatch.Packet) {
						key, ok := destinationCID(p.Data, shared.cidLen)
						var m *loopMember
						if ok {
							m = byCID[key]
						}
						if m != nil && m.peer() != p.Peer {
							m = nil
						}
						if m == nil && shared.listener != nil {
							alias, valid := initialKey(p)
							if valid {
								m = initials[alias]
								if m == nil && len(byCID) < shared.listener.MaxConnections {
									m = l.admit(ctx, p, now, alias)
									if m != nil {
										byCID[m.cid] = m
										initials[alias] = m
									}
								}
							}
						}
						if m == nil || m.closed || m.retire.Load() {
							return
						}
						if m.handshake != nil {
							e := l.receiveHandshake(m, p, now)
							if e != nil {
								lastErr = e
								closeMember(m, e)
								return
							}
							mark(m)
							return
						}
						n, e := m.q.receivePacket(p, now)
						if e != nil {
							lastErr = e
							closeMember(m, e)
							return
						}
						if n > 0 {
							mark(m)
						}
					})
					if e != nil && !wouldBlock(e) {
						return e
					}
				}
				if ev.Events&(syscall.EPOLLOUT|syscall.EPOLLERR) != 0 && len(blocked) > 0 {
					l.stats.WriteReady++
					for m := range blocked {
						m.blocked = false
						mark(m)
						delete(blocked, m)
					}
				}
				continue
			}
			m := byFD[fd]
			if m == nil {
				continue
			}
			if ev.Events&syscall.EPOLLHUP != 0 {
				lastErr = errors.New("UDP socket hung up")
				closeMember(m, lastErr)
				continue
			}
			if ev.Events&(syscall.EPOLLIN|syscall.EPOLLERR) != 0 {
				m.readable = true
				l.stats.ReadReady++
			}
			if ev.Events&(syscall.EPOLLOUT|syscall.EPOLLERR) != 0 && m.blocked {
				m.blocked = false
				l.stats.WriteReady++
			}
			mark(m)
		}
		if shared == nil && len(byFD) == 0 {
			return lastErr
		}
	}
}
