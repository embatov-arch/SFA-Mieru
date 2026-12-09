package connreuse

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testConn struct{ done chan struct{} }

func testActive(c *testConn) bool {
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}
func testClose(c *testConn, _ error) { close(c.done) }

func TestSharedOfferAndCancellation(t *testing.T) {
	var m Manager[testConn]
	var calls atomic.Int32
	started, proceed := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	foreground, stop := context.WithCancel(ctx)
	defer stop()
	dial := func(c context.Context) (*testConn, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		select {
		case <-proceed:
			return &testConn{make(chan struct{})}, nil
		case <-c.Done():
			return nil, c.Err()
		}
	}
	canceled := make(chan error, 1)
	go func() { _, err := m.Offer(foreground, ctx, testActive, dial, testClose); canceled <- err }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	stop()
	if err := <-canceled; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	results := make(chan *testConn, 16)
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		go func() { c, err := m.Offer(ctx, ctx, testActive, dial, testClose); results <- c; errs <- err }()
	}
	close(proceed)
	var first *testConn
	for i := 0; i < 16; i++ {
		c := <-results
		if c == nil {
			t.Fatal("nil connection")
		}
		if first == nil {
			first = c
		}
		if c != first {
			t.Fatal("duplicated transport")
		}
	}
	for i := 0; i < 16; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("dial calls=%d", calls.Load())
	}
	m.Close(errors.New("stop"), testClose)
	if m.Current() != nil || testActive(first) {
		t.Fatal("connection not closed")
	}
}

func TestCloseDuringDial(t *testing.T) {
	var m Manager[testConn]
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started, closed := make(chan struct{}), make(chan struct{})
	why := errors.New("discard pending dial")
	dial := func(c context.Context) (*testConn, error) {
		close(started)
		<-c.Done()
		return &testConn{make(chan struct{})}, nil
	}
	result := make(chan error, 1)
	go func() {
		c, err := m.Offer(ctx, ctx, testActive, dial, func(c *testConn, e error) { testClose(c, e); close(closed) })
		if c != nil {
			result <- errors.New("discarded dial reused")
			return
		}
		result <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	m.Close(why, testClose)
	select {
	case err := <-result:
		if !errors.Is(err, why) {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case <-closed:
	case <-ctx.Done():
		t.Fatal("discarded transport not closed")
	}
	if m.Current() != nil {
		t.Fatal("discarded transport published")
	}
}

func TestStateCloseOnce(t *testing.T) {
	var lock sync.RWMutex
	done := make(chan struct{})
	var err error
	streams := 0
	if !AcquireStream(&lock, done, &streams) || streams != 1 {
		t.Fatal("stream not counted")
	}
	sessions := map[uint32]*int{1: new(int), 2: new(int)}
	mark := func(e error) bool { return MarkClosed(done, &err, e) }
	var closed, transport int
	closeSession := func(_ *int, _ error) { lock.Lock(); closed++; lock.Unlock() }
	closeTransport := func() { transport++ }
	why := errors.New("closed")
	CloseSessions(&lock, &sessions, mark, closeSession, closeTransport, why)
	CloseSessions(&lock, &sessions, mark, closeSession, closeTransport, why)
	if closed != 2 || transport != 1 || len(sessions) != 0 || !errors.Is(err, why) {
		t.Fatal("close accounting")
	}
	if AcquireStream(&lock, done, &streams) {
		t.Fatal("stream accepted after close")
	}
}
