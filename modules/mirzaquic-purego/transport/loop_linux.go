//go:build linux && (amd64 || arm64)

package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"mirzaquic/purego/recovery"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// A Loop is a single-owner readiness driver for an already confirmed Session.
// The socket is borrowed: keep it open and do not read/write it elsewhere until
// Run returns. The existing netbatch layer performs all packet IO. No additional
// socket, payload queue, packet ledger, periodic timer or internal worker.
// Only Wake and Close are safe to call concurrently with Run.
type Loop struct {
	q                   *Session
	socket              *net.UDPConn
	now                 func() time.Duration
	ep, wake, timer, fd int
	writeInterest       bool
	armedAt             time.Duration
	stats               LoopStats
	// Lifetime lock protects ONLY the cross-thread wake/close descriptor. It is
	// never held around packet IO, callbacks, deadlines or epoll_wait.
	life              sync.Mutex
	started, finished bool
	ownsUnrunSession  bool
	stopping          atomic.Bool
	// Joined membership is immutable after Run starts. The lifetime lock also
	// protects coalesced application wake metadata, never packet IO.
	joined      []*loopMember
	wakePrimary bool
	wakeMembers []*loopMember
	shared      *sharedSocket
}

type LoopStats struct {
	Waits, ImmediateWaits, ReadReady, WriteReady, AppWake, TimerWake, TimerArms, Iterations uint64
}

// Work executes on the owner and may open/write/reset streams. It must not
// block, recurse into Run, close the socket or send directly. Datagrams can
// borrow application-owned batches and call Session.SendDatagrams after the
// reliable/control flush. Return whether there is an unsent suffix; retain it
// outside the loop. A pending result with no progress must report why blocked.
type LoopHooks struct {
	// Closed is invoked by the owner after local session disposal.
	Closed    func(error)
	Work      func(*Session, time.Duration) error
	Datagrams func(*Session, time.Duration) (pending bool, result SendResult, err error)
}

var ErrLoopClosed = errors.New("quic readiness loop closed")
var ErrLoopStarted = errors.New("quic readiness loop already started")
var ErrDatagramWork = errors.New("quic datagram work pending without progress or blocking reason")

const clockMonotonic = 1

type timerSpec struct{ Interval, Value syscall.Timespec }

func newKernelFD(number uintptr, a, b uintptr) (int, error) {
	fd, _, e := syscall.Syscall(number, a, b, 0)
	if e != 0 {
		return -1, e
	}
	return int(fd), nil
}

func NewLoop(socket *net.UDPConn, q *Session, now func() time.Duration) (*Loop, error) {
	if socket == nil || q == nil || q.closed != nil || now == nil {
		return nil, recovery.ErrState
	}
	l, err := newReadiness(socket, now)
	if err != nil {
		return nil, err
	}
	l.q = q
	return l, nil
}

func newReadiness(socket *net.UDPConn, now func() time.Duration) (*Loop, error) {
	l := &Loop{socket: socket, now: now, ep: -1, wake: -1, timer: -1, fd: -1, armedAt: recovery.NoTime}
	success := false
	defer func() {
		if !success {
			l.closeFDs()
		}
	}()
	var e error
	l.ep, e = syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if e != nil {
		return nil, e
	}
	l.wake, e = newKernelFD(syscall.SYS_EVENTFD2, 0, syscall.O_CLOEXEC|syscall.O_NONBLOCK)
	if e != nil {
		return nil, e
	}
	l.timer, e = newKernelFD(syscall.SYS_TIMERFD_CREATE, clockMonotonic, syscall.O_CLOEXEC|syscall.O_NONBLOCK)
	if e != nil {
		return nil, e
	}
	raw, e := socket.SyscallConn()
	if e != nil {
		return nil, e
	}
	var reg error
	e = raw.Control(func(fd uintptr) { l.fd = int(fd); reg = l.add(l.fd, syscall.EPOLLIN) })
	if e != nil {
		return nil, e
	}
	if reg != nil {
		return nil, reg
	}
	if e = l.add(l.wake, syscall.EPOLLIN); e != nil {
		return nil, e
	}
	if e = l.add(l.timer, syscall.EPOLLIN); e != nil {
		return nil, e
	}
	success = true
	return l, nil
}
func (l *Loop) add(fd int, events uint32) error {
	return syscall.EpollCtl(l.ep, syscall.EPOLL_CTL_ADD, fd, &syscall.EpollEvent{Events: events, Fd: int32(fd)})
}
func (l *Loop) closeFDs() {
	for _, fd := range []int{l.ep, l.timer, l.wake} {
		if fd >= 0 {
			_ = syscall.Close(fd)
		}
	}
	l.ep, l.timer, l.wake = -1, -1, -1
}
func (l *Loop) signalLocked() error {
	if l.finished || l.wake < 0 {
		return ErrLoopClosed
	}
	var b [8]byte
	binary.NativeEndian.PutUint64(b[:], 1)
	for {
		_, e := syscall.Write(l.wake, b[:])
		if e == syscall.EINTR {
			continue
		}
		if e == syscall.EAGAIN {
			return nil
		}
		return e
	}
}

// Wake coalesces application notifications. Publish work to application-owned
// synchronized state BEFORE signalling. The counter contains no payload.
func (l *Loop) Wake() error {
	l.life.Lock()
	defer l.life.Unlock()
	l.wakePrimary = true
	return l.signalLocked()
}

// Close requests shutdown. During Run the owner alone releases resources.
// When Run was never called, close only readiness descriptors, not Session.
func (l *Loop) Close() error {
	l.life.Lock()
	defer l.life.Unlock()
	if l.finished {
		return nil
	}
	l.stopping.Store(true)
	if l.started {
		return l.signalLocked()
	}
	if l.shared != nil {
		pending := l.shared.pending
		l.shared.pending = nil
		clear(l.shared.reserved)
		for _, m := range pending {
			m.closed = true
		}
		l.wakeMembers = nil
		l.closeFDs()
		l.finished = true
		// The lifetime lock must not surround application release callbacks.
		l.life.Unlock()
		defer l.life.Lock()
		for _, m := range pending {
			if m.handshake != nil {
				m.handshake.dispose()
			} else if m.q != nil {
				m.q.Close(ErrLoopClosed)
			}
			if m.h.Closed != nil {
				m.h.Closed(ErrLoopClosed)
			}
		}
		return nil
	}
	if l.ownsUnrunSession && l.q != nil {
		l.q.Close(nil)
	}
	for _, m := range l.joined {
		if m.owned {
			m.q.Close(nil)
		}
		m.closed = true
	}
	l.joined = nil
	l.wakeMembers = nil
	l.closeFDs()
	l.finished = true
	return nil
}

// Stats may be read only after Run returns (or before starting it).
func (l *Loop) Stats() LoopStats { return l.stats }
func (l *Loop) setWritable(enable bool) error {
	return l.setSocketWritable(l.fd, &l.writeInterest, enable)
}
func (l *Loop) setSocketWritable(fd int, current *bool, enable bool) error {
	if *current == enable {
		return nil
	}
	events := uint32(syscall.EPOLLIN)
	if enable {
		events |= syscall.EPOLLOUT
	}
	if e := syscall.EpollCtl(l.ep, syscall.EPOLL_CTL_MOD, fd, &syscall.EpollEvent{Events: events, Fd: int32(fd)}); e != nil {
		return e
	}
	*current = enable
	return nil
}
func (l *Loop) arm(at, now time.Duration) error {
	// Immediate deadlines use one nonblocking readiness check, not an already
	// expired periodic timer. The caller must have real work ready in that case.
	if at <= now {
		at = recovery.NoTime
	}
	if l.armedAt == at {
		return nil
	}
	// An already armed earlier one-shot is sufficient to observe a later
	// deadline. On expiry the owner re-evaluates the authoritative heap;
	// no session is run before its own deadline. Never defer an earlier
	// request, and disarm normally when the owner has no future work.
	if at != recovery.NoTime && l.armedAt != recovery.NoTime && l.armedAt < at {
		return nil
	}
	spec := timerSpec{}
	if at != recovery.NoTime {
		spec.Value = syscall.NsecToTimespec(int64(max(time.Nanosecond, at-now)))
	}
	_, _, e := syscall.Syscall6(syscall.SYS_TIMERFD_SETTIME, uintptr(l.timer), 0, uintptr(unsafe.Pointer(&spec)), 0, 0, 0)
	if e != 0 {
		return e
	}
	l.armedAt = at
	l.stats.TimerArms++
	return nil
}
func drainCounter(fd int) error {
	var b [8]byte
	for {
		n, e := syscall.Read(fd, b[:])
		if e == syscall.EINTR {
			continue
		}
		if e == syscall.EAGAIN {
			return nil
		}
		if e != nil {
			return e
		}
		if n != 8 {
			return errors.New("short readiness counter read")
		}
		return nil
	}
}
func wouldBlock(e error) bool {
	return errors.Is(e, syscall.EAGAIN) || errors.Is(e, syscall.EWOULDBLOCK)
}

// Run owns Session until it returns, then locally disposes it and closes its
// own readiness descriptors. The UDP socket remains caller-owned. Clock must
// use the SAME monotonic origin as TLS/session timestamps; no polling cadence.
// Context cancellation schedules only one wake; no per-packet timers/goroutines.
func (l *Loop) Run(ctx context.Context, h LoopHooks) (err error) {
	if ctx == nil {
		return recovery.ErrState
	}
	l.life.Lock()
	if l.finished {
		l.life.Unlock()
		return ErrLoopClosed
	}
	if l.started {
		l.life.Unlock()
		return ErrLoopStarted
	}
	if l.q == nil && l.shared == nil {
		l.life.Unlock()
		return recovery.ErrState
	}
	l.started = true
	l.life.Unlock()
	return l.runSessions(ctx, h)
}

// poll is the only epoll wait and timerfd arming path for both handshakes and
// confirmed sessions, single or shared. The caller supplies descriptor policy.
func (l *Loop) poll(at, now time.Duration, events []syscall.EpollEvent) (int, error) {
	if e := l.arm(at, now); e != nil {
		return 0, e
	}
	timeout := -1
	if at <= now {
		timeout = 0
		l.stats.ImmediateWaits++
	}
	for {
		l.stats.Waits++
		n, e := syscall.EpollWait(l.ep, events, timeout)
		if e == syscall.EINTR {
			continue
		}
		return n, e
	}
}
func (l *Loop) counterEvent(fd int) (bool, error) {
	switch fd {
	case l.wake:
		if e := drainCounter(fd); e != nil {
			return true, e
		}
		l.stats.AppWake++
	case l.timer:
		if e := drainCounter(fd); e != nil {
			return true, e
		}
		l.armedAt = recovery.NoTime
		l.stats.TimerWake++
	default:
		return false, nil
	}
	return true, nil
}

// wait drives the pre-confirmation single-socket handshake through the same
// poll and counter machinery as the confirmed-session scheduler.
func (l *Loop) wait(at, now time.Duration, blocked bool) (readable, writable bool, err error) {
	var events [3]syscall.EpollEvent
	if e := l.setWritable(blocked); e != nil {
		return false, false, e
	}
	n, e := l.poll(at, now, events[:])
	if e != nil {
		return false, false, e
	}

	for _, ev := range events[:n] {
		switch int(ev.Fd) {
		case l.fd:
			if ev.Events&syscall.EPOLLHUP != 0 {
				return false, false, errors.New("UDP socket hung up")
			}
			if ev.Events&(syscall.EPOLLIN|syscall.EPOLLERR) != 0 {
				readable = true
				l.stats.ReadReady++
			}
			if ev.Events&(syscall.EPOLLOUT|syscall.EPOLLERR) != 0 && blocked {
				writable = true
				l.stats.WriteReady++
			}
		default:
			if _, e := l.counterEvent(int(ev.Fd)); e != nil {
				return false, false, e
			}
		}
	}
	return readable, writable, nil
}
