//go:build linux && (amd64 || arm64)

package transport

import (
	"context"
	"errors"
	"mirzaquic/purego/recovery"
	"sync/atomic"
	"testing"
	"time"
)

func TestSharedLoopTargetedWakeAndIsolation(t *testing.T) {
	data := make(chan string, 1)
	c, s, now := makeSessionPair(t, SessionCallbacks{}, SessionCallbacks{Datagram: func(b []byte) { data <- string(b) }}, 0)
	l, e := NewLoop(c.sock, c.q, now)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	other, e := NewLoop(s.sock, s.q, now)
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	var callsC, callsS atomic.Uint64
	quit := make(chan struct{}, 1)
	closed := make(chan error, 1)
	stopReason := errors.New("member requested stop")
	wakeS, e := l.Join(other, LoopHooks{Work: func(q *Session, _ time.Duration) error {
		callsS.Add(1)
		select {
		case <-quit:
			return stopReason
		default:
			return nil
		}
	}, Closed: func(e error) { closed <- e }})
	if e != nil {
		t.Fatal(e)
	}
	if other.ep != -1 || other.timer != -1 || other.wake != -1 {
		t.Fatal("duplicate readiness descriptors retained")
	}
	if e = other.Run(context.Background(), LoopHooks{}); !errors.Is(e, ErrLoopClosed) {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	request := make(chan struct{}, 1)
	var suffix [][]byte
	go func() {
		done <- l.Run(ctx, LoopHooks{Work: func(_ *Session, _ time.Duration) error {
			callsC.Add(1)
			select {
			case <-request:
				suffix = [][]byte{[]byte("shared")}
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
		}})
	}()
	defer func() {
		cancel()
		if done != nil {
			<-done
		}
	}()
	request <- struct{}{}
	if e = l.Wake(); e != nil {
		t.Fatal(e)
	}
	select {
	case b := <-data:
		if b != "shared" {
			t.Fatal(b)
		}
	case <-ctx.Done():
		t.Fatal("missing datagram")
	}
	// Allow all genuine traffic/ACK deadlines to settle before measuring idle.
	time.Sleep(80 * time.Millisecond)
	beforeC, beforeS := callsC.Load(), callsS.Load()
	time.Sleep(40 * time.Millisecond)
	if callsC.Load() != beforeC || callsS.Load() != beforeS {
		t.Fatal("idle scheduler polled")
	}
	if e = wakeS(); e != nil {
		t.Fatal(e)
	}
	limit := time.Now().Add(time.Second)
	for callsS.Load() == beforeS && time.Now().Before(limit) {
		time.Sleep(time.Millisecond)
	}
	if callsS.Load() != beforeS+1 || callsC.Load() != beforeC {
		t.Fatalf("targeted wake C=%d/%d S=%d/%d", callsC.Load(), beforeC, callsS.Load(), beforeS)
	}
	quit <- struct{}{}
	if e = wakeS(); e != nil {
		t.Fatal(e)
	}
	select {
	case e = <-closed:
		if !errors.Is(e, stopReason) {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal("member was not closed")
	}
	if e = wakeS(); !errors.Is(e, ErrLoopClosed) {
		t.Fatal(e)
	}
	beforeC = callsC.Load()
	if e = l.Wake(); e != nil {
		t.Fatal(e)
	}
	limit = time.Now().Add(time.Second)
	for callsC.Load() == beforeC && time.Now().Before(limit) {
		time.Sleep(time.Millisecond)
	}
	if callsC.Load() != beforeC+1 {
		t.Fatal("healthy member stopped")
	}
	cancel()
	e = <-done
	done = nil
	if !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}

func TestSharedDeadlineHeap(t *testing.T) {
	h := deadlineHeap{}
	a, b, c := &loopMember{index: -1}, &loopMember{index: -1}, &loopMember{index: -1}
	h.schedule(a, 3)
	h.schedule(b, 1)
	h.schedule(c, 2)
	if h[0] != b {
		t.Fatal("deadline order")
	}
	h.schedule(b, 4)
	if h[0] != c {
		t.Fatal("reschedule")
	}
	h.remove(c)
	if h[0] != a || c.index != -1 {
		t.Fatal("remove")
	}
	h.schedule(a, recovery.NoTime)
	if h[0] != b {
		t.Fatal("idle deadline")
	}
}
