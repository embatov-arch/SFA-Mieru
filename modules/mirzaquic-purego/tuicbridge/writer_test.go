//go:build linux && (amd64 || arm64)

package tuicbridge

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestWriterBorrowCancellationAndClose(t *testing.T) {
	w := NewBatchWriter()
	p := []Packet{{Address: []byte{1, 127, 0, 0, 1, 0, 53}, Payload: []byte{1, 2, 3}}, {Payload: []byte{4}}}
	if _, e := w.WriteBatch(context.Background(), p); !errors.Is(e, ErrWriterUnbound) {
		t.Fatal(e)
	}
	wake := make(chan struct{}, 1)
	if e := w.Bind(func() error { wake <- struct{}{}; return nil }); e != nil {
		t.Fatal(e)
	}
	if e := w.Bind(func() error { return nil }); !errors.Is(e, ErrWriterBound) {
		t.Fatal(e)
	}
	type answer struct {
		r WriteResult
		e error
	}
	results := make(chan answer, 1)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() { r, e := w.WriteBatch(ctx, p); results <- answer{r, e} }()
	select {
	case <-wake:
	case <-ctx.Done():
		t.Fatal("wake timeout")
	}
	if _, e := w.WriteBatch(ctx, p); !errors.Is(e, ErrWriterBusy) {
		t.Fatal(e)
	}
	w.mu.Lock()
	if &w.packets[0].Payload[0] != &p[0].Payload[0] {
		t.Error("payload copied")
	}
	// Simulate the already accepted prefix; actual partial send is covered by
	// the bridge and external QUIC tests, not by this metadata-only assertion.
	w.cursor = Cursor{packet: 1, fragment: 1, chunk: 1, total: 2}
	w.mu.Unlock()
	cancel()
	select {
	case a := <-results:
		if !errors.Is(a.e, context.Canceled) || a.r != (WriteResult{Completed: 1, Partial: true}) {
			t.Fatal(a)
		}
	case <-time.After(time.Second):
		t.Fatal("cancel timeout")
	}
	w.mu.Lock()
	if w.packets != nil || w.active || w.pending {
		t.Error("borrow retained")
	}
	w.mu.Unlock()
	if pending, _, e := w.Datagrams(nil, 0); pending || e != nil {
		t.Fatal(pending, e)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	go func() { r, e := w.WriteBatch(ctx2, p); results <- answer{r, e} }()
	select {
	case <-wake:
	case <-ctx2.Done():
		t.Fatal("second wake timeout")
	}
	closed := errors.New("owner closed")
	w.Closed(closed)
	select {
	case a := <-results:
		if !errors.Is(a.e, closed) || a.r != (WriteResult{}) {
			t.Fatal(a)
		}
	case <-ctx2.Done():
		t.Fatal("close timeout")
	}
	if _, e := w.WriteBatch(ctx2, p); !errors.Is(e, closed) {
		t.Fatal(e)
	}
}

func TestWriterWakeFailureReleasesBorrow(t *testing.T) {
	w := NewBatchWriter()
	fail := errors.New("wake failed")
	if e := w.Bind(func() error { return fail }); e != nil {
		t.Fatal(e)
	}
	p := []Packet{{Payload: []byte{1}}}
	for i := 0; i < 2; i++ {
		if r, e := w.WriteBatch(context.Background(), p); !errors.Is(e, fail) || r != (WriteResult{}) {
			t.Fatal(r, e)
		}
		if w.packets != nil || w.active || w.pending {
			t.Fatal("retained failed request")
		}
	}
}

func TestWriterCompletionSignalReuse(t *testing.T) {
	w := NewBatchWriter()
	// This fake synchronous owner tests the reusable rendezvous alone.
	if e := w.Bind(func() error {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.cursor = Cursor{packet: len(w.packets)}
		w.finishLocked(nil)
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	p := []Packet{{Payload: []byte{1}}}
	if n := testing.AllocsPerRun(1000, func() {
		r, e := w.WriteBatch(context.Background(), p)
		if e != nil || r.Completed != 1 || r.Partial {
			panic("completion")
		}
	}); n != 0 {
		t.Fatal("rendezvous allocations", n)
	}
}
