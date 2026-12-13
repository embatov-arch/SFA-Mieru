//go:build linux && (amd64 || arm64)

package transport

import (
	"bytes"
	"context"
	"errors"
	"mirzaquic/purego/netbatch"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// The underlying UDP socket is truly writable, but inject one EAGAIN into
// the existing IO adapter to exercise EPOLLOUT and accepted-prefix semantics.
type blockOnceIO struct {
	IO
	blocked  bool
	attempts int
}

func (b *blockOnceIO) TrySend(p []netbatch.Packet) (int, error) {
	b.attempts++
	if !b.blocked {
		b.blocked = true
		return 0, syscall.EAGAIN
	}
	return b.IO.TrySend(p)
}

func TestLoopUDPApplicationWakeAndDatagrams(t *testing.T) {
	data := make(chan []byte, 8)
	dg := make(chan []byte, 8)
	fin := make(chan struct{}, 1)
	released := make(chan struct{}, 1)
	c, s, now := makeSessionPair(t, SessionCallbacks{}, SessionCallbacks{Data: func(_ uint64, b []byte) { data <- bytes.Clone(b) }, FIN: func(uint64) { fin <- struct{}{} }, Datagram: func(b []byte) { dg <- bytes.Clone(b) }}, 0)
	io := &blockOnceIO{IO: c.s.e.io}
	c.s.e.io = io
	cl, e := NewLoop(c.sock, c.q, now)
	if e != nil {
		t.Fatal(e)
	}
	defer cl.Close()
	sl, e := NewLoop(s.sock, s.q, now)
	if e != nil {
		t.Fatal(e)
	}
	defer sl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cdone, sdone := make(chan error, 1), make(chan error, 1)
	var calls atomic.Uint64
	begin := make(chan struct{}, 1)
	request := make(chan struct{}, 1)
	payload := bytes.Repeat([]byte{0x42}, 200)
	datagrams := [][]byte{[]byte("one"), []byte("two")}
	var suffix [][]byte
	hooks := LoopHooks{Work: func(q *Session, _ time.Duration) error {
		if calls.Add(1) == 1 {
			begin <- struct{}{}
		}
		select {
		case <-request:
			id, e := q.Open(false)
			if e != nil {
				return e
			}
			if e = q.Write(id, payload, true, func([]byte) { released <- struct{}{} }); e != nil {
				return e
			}
			suffix = datagrams
		default:
		}
		return nil
	}, Datagrams: func(q *Session, n time.Duration) (bool, SendResult, error) {
		if len(suffix) == 0 {
			return false, SendResult{}, nil
		}
		out, e := q.SendDatagrams(n, suffix)
		suffix = suffix[out.Accepted:]
		return len(suffix) > 0, out, e
	}}
	go func() { sdone <- sl.Run(ctx, LoopHooks{}) }()
	go func() { cdone <- cl.Run(ctx, hooks) }()
	// Ensure Run exits even if an assertion fails, before test cleanup touches Session.
	defer func() {
		cancel()
		if cdone != nil {
			<-cdone
		}
		if sdone != nil {
			<-sdone
		}
	}()
	select {
	case <-begin:
	case <-ctx.Done():
		t.Fatal("loop did not start")
	}
	request <- struct{}{}
	if e = cl.Wake(); e != nil {
		t.Fatal(e)
	}
	select {
	case b := <-data:
		if !bytes.Equal(b, payload) {
			t.Fatal("stream payload mismatch")
		}
	case <-ctx.Done():
		t.Fatal("stream not received")
	}
	select {
	case <-fin:
	case <-ctx.Done():
		t.Fatal("FIN not received")
	}
	for i := range datagrams {
		select {
		case b := <-dg:
			if !bytes.Equal(b, datagrams[i]) {
				t.Fatal("DATAGRAM mismatch")
			}
		case <-ctx.Done():
			t.Fatal("DATAGRAM not received")
		}
	}
	select {
	case <-released:
	case <-ctx.Done():
		t.Fatal("ACK did not release stream data")
	}
	cancel()
	e = <-cdone
	cdone = nil
	if !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	e = <-sdone
	sdone = nil
	if !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	st := cl.Stats()
	if st.WriteReady == 0 || st.AppWake == 0 || io.attempts < 2 {
		t.Fatalf("readiness not exercised: %+v attempts=%d", st, io.attempts)
	}
	if c.tx.Used() != 0 {
		t.Fatal("TX budget not released")
	}
	if !errors.Is(cl.Wake(), ErrLoopClosed) {
		t.Fatal("wake after close")
	}
	// The readiness loop did not take ownership of the socket.
	raw, e := c.sock.SyscallConn()
	if e != nil {
		t.Fatal(e)
	}
	if e = raw.Control(func(uintptr) {}); e != nil {
		t.Fatal(e)
	}
}

func TestLoopQuiescentNoPolling(t *testing.T) {
	c, _, now := makeSessionPair(t, SessionCallbacks{}, SessionCallbacks{}, 0)
	l, e := NewLoop(c.sock, c.q, now)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var calls atomic.Uint64
	started := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		done <- l.Run(ctx, LoopHooks{Work: func(*Session, time.Duration) error {
			n := calls.Add(1)
			if n == 1 {
				started <- struct{}{}
			}
			return nil
		}})
	}()
	defer func() {
		cancel()
		if done != nil {
			<-done
		}
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("start timeout")
	}
	time.Sleep(40 * time.Millisecond)
	// Initial TLS helper may leave a final ACK in the socket; no recurring polling.
	before := calls.Load()
	time.Sleep(40 * time.Millisecond)
	if calls.Load() != before {
		t.Fatalf("idle callback count grew from %d to %d", before, calls.Load())
	}
	if e = l.Wake(); e != nil {
		t.Fatal(e)
	}
	// The wake must cause one owner iteration; a prior final handshake ACK may
	// already have caused a second iteration, so observe the monotonic counter.
	deadline := time.Now().Add(time.Second)
	for calls.Load() == before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if calls.Load() != before+1 {
		t.Fatalf("wake not coalesced: %d -> %d", before, calls.Load())
	}
	if e = l.Close(); e != nil {
		t.Fatal(e)
	}
	e = <-done
	done = nil
	if !errors.Is(e, ErrLoopClosed) {
		t.Fatal(e)
	}
	st := l.Stats()
	t.Logf("idle: callbacks=%d, before wake=%d, stats=%+v", calls.Load(), before, st)
	if st.ImmediateWaits > 2 || st.TimerWake != 0 || st.TimerArms != 0 || st.WriteReady != 0 {
		t.Fatalf("unexpected idle polling: %+v", st)
	}
}

func TestLoopIdleTimerAndCloseBeforeRun(t *testing.T) {
	c, s, now := makeSessionPair(t, SessionCallbacks{}, SessionCallbacks{}, 30)
	l, e := NewLoop(c.sock, c.q, now)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if e = l.Run(ctx, LoopHooks{}); !errors.Is(e, ErrIdle) {
		t.Fatalf("idle timeout: %v", e)
	}
	st := l.Stats()
	if st.TimerWake == 0 || st.TimerArms == 0 || st.ImmediateWaits > 2 {
		t.Fatalf("unexpected idle timer: %+v", st)
	}
	unopened, e := NewLoop(s.sock, s.q, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = unopened.Close(); e != nil {
		t.Fatal(e)
	}
	if e = unopened.Run(ctx, LoopHooks{}); !errors.Is(e, ErrLoopClosed) {
		t.Fatal(e)
	}
	if s.q.closed != nil {
		t.Fatal("closing unused loop disposed caller's session")
	}
}

func TestLoopRejectsUnreportedDatagramBacklog(t *testing.T) {
	c, _, now := makeSessionPair(t, SessionCallbacks{}, SessionCallbacks{}, 0)
	l, e := NewLoop(c.sock, c.q, now)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	e = l.Run(context.Background(), LoopHooks{Datagrams: func(*Session, time.Duration) (bool, SendResult, error) { return true, SendResult{}, nil }})
	if !errors.Is(e, ErrDatagramWork) {
		t.Fatal(e)
	}
}

func TestLoopWakeBeforeRun(t *testing.T) {
	c, _, now := makeSessionPair(t, SessionCallbacks{}, SessionCallbacks{}, 0)
	l, e := NewLoop(c.sock, c.q, now)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	for i := 0; i < 100; i++ {
		if e = l.Wake(); e != nil {
			t.Fatal(e)
		}
	}
	sentinel := errors.New("observed wake")
	calls := 0
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	e = l.Run(ctx, LoopHooks{Work: func(*Session, time.Duration) error {
		calls++
		if l.stats.AppWake > 0 {
			return sentinel
		}
		return nil
	}})
	if !errors.Is(e, sentinel) || l.Stats().AppWake != 1 {
		t.Fatalf("pre-run wake lost: %v %+v calls=%d", e, l.Stats(), calls)
	}
}

// Model a network drop after socket acceptance; the sender must recover
// autonomously at PTO, without the application pumping or waking the loop.
func TestLoopAutonomousPTO(t *testing.T) {
	received := make(chan []byte, 2)
	released := make(chan struct{}, 1)
	c, s, now := makeSessionPair(t, SessionCallbacks{}, SessionCallbacks{Data: func(_ uint64, b []byte) { received <- bytes.Clone(b) }}, 0)
	io := &dropFirstIO{IO: c.s.e.io, match: func(netbatch.Packet) bool { return true }}
	c.s.e.io = io
	cl, e := NewLoop(c.sock, c.q, now)
	if e != nil {
		t.Fatal(e)
	}
	defer cl.Close()
	sl, e := NewLoop(s.sock, s.q, now)
	if e != nil {
		t.Fatal(e)
	}
	defer sl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cdone, sdone := make(chan error, 1), make(chan error, 1)
	go func() { sdone <- sl.Run(ctx, LoopHooks{}) }()
	payload := []byte("autonomous PTO")
	written := false
	go func() {
		cdone <- cl.Run(ctx, LoopHooks{Work: func(q *Session, _ time.Duration) error {
			if written {
				return nil
			}
			written = true
			id, e := q.Open(false)
			if e != nil {
				return e
			}
			return q.Write(id, payload, true, func([]byte) { released <- struct{}{} })
		}})
	}()
	defer func() {
		cancel()
		if cdone != nil {
			<-cdone
		}
		if sdone != nil {
			<-sdone
		}
	}()
	select {
	case b := <-received:
		if !bytes.Equal(b, payload) {
			t.Fatal("wrong data")
		}
	case <-ctx.Done():
		t.Fatal("PTO never recovered stream")
	}
	select {
	case <-released:
	case <-ctx.Done():
		t.Fatal("ACK did not release stream")
	}
	cancel()
	e = <-cdone
	cdone = nil
	if !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	e = <-sdone
	sdone = nil
	if !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if io.dropped != 1 || cl.Stats().TimerWake == 0 {
		t.Fatalf("PTO not exercised: %+v", cl.Stats())
	}
	select {
	case <-received:
		t.Fatal("duplicated STREAM payload")
	default:
	}
	t.Logf("PTO sender=%+v receiver=%+v", cl.Stats(), sl.Stats())
}
