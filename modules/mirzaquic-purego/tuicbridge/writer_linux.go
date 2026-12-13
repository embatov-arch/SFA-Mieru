//go:build linux && (amd64 || arm64)

package tuicbridge

import (
	"context"
	"errors"
	"sync"
	"syscall"
	"time"

	"mirzaquic/purego/transport"
	"mirzaquic/purego/tuicwire"
)

var ErrWriterBusy = errors.New("tuic: batch writer already borrowed a batch")
var ErrWriterUnbound = errors.New("tuic: batch writer has no wake handle")
var ErrWriterBound = errors.New("tuic: batch writer wake handle already bound")

// WriteResult counts complete original UDP packets. Partial means that some
// fragments of the following packet were accepted. On error the caller must
// not automatically replay that packet. UDP acceptance is not delivery.
type WriteResult struct {
	Completed int
	Partial   bool
}

// BatchWriter is a single borrowed-batch rendezvous with the existing QUIC
// owner, not a packet queue. It owns only the existing bridge scratch, one
// completion signal and metadata. No extra goroutine, timer, socket or payload
// storage. An upstream batch producer calls WriteBatch, not the owner hooks.
// A concurrent producer must handle ErrWriterBusy; no hidden second queue.
// Construct with NewBatchWriter and do not copy after first use.
type BatchWriter struct {
	mu              sync.Mutex
	wake            func() error
	done            chan struct{}
	active, pending bool
	packets         []Packet
	raw             []byte
	cursor          Cursor
	scratch         Batch
	result          WriteResult
	err, closed     error
}

func NewBatchWriter() *BatchWriter {
	return &BatchWriter{done: make(chan struct{}, 1)}
}

// Bind once to the SharedSession.Wake method. Do this before accepting work.
func (w *BatchWriter) Bind(wake func() error) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed != nil {
		return w.closed
	}
	if wake == nil || w.done == nil {
		return ErrWriterUnbound
	}
	if w.wake != nil {
		return ErrWriterBound
	}
	w.wake = wake
	return nil
}

// finishLocked relinquishes every borrowed reference before waking the caller.
// The completion slot stays reserved until the caller consumes its result.
func (w *BatchWriter) finishLocked(err error) {
	if !w.pending {
		return
	}
	w.result = WriteResult{Completed: w.cursor.Completed(), Partial: w.cursor.fragment != 0}
	w.err = err
	w.packets = nil
	w.raw = nil
	w.cursor = Cursor{}
	w.pending = false
	w.done <- struct{}{}
}

// WriteBatch borrows p and its address/payload bytes until it returns, even
// on cancellation. The caller must not mutate them while the call is active.
// No copy or admission of a second batch. The caller retains all buffers.
func (w *BatchWriter) WriteBatch(ctx context.Context, p []Packet) (WriteResult, error) {
	return w.write(ctx, p, nil)
}
func (w *BatchWriter) WriteRaw(ctx context.Context, p []byte) error {
	if len(p) == 0 {
		return tuicwire.ErrPacket
	}
	_, e := w.write(ctx, nil, p)
	return e
}
func (w *BatchWriter) write(ctx context.Context, p []Packet, raw []byte) (WriteResult, error) {
	if err := ctx.Err(); err != nil {
		return WriteResult{}, err
	}
	w.mu.Lock()
	if w.closed != nil {
		err := w.closed
		w.mu.Unlock()
		return WriteResult{}, err
	}
	if w.wake == nil || w.done == nil {
		w.mu.Unlock()
		return WriteResult{}, ErrWriterUnbound
	}
	if w.active {
		w.mu.Unlock()
		return WriteResult{}, ErrWriterBusy
	}
	if len(p) == 0 && raw == nil {
		w.mu.Unlock()
		return WriteResult{}, nil
	}
	w.active, w.pending = true, true
	w.packets, w.cursor, w.raw = p, Cursor{}, raw
	w.result, w.err = WriteResult{}, nil
	wake := w.wake
	w.mu.Unlock()

	// Publish before waking; do not hold our mutex across the lifetime lock.
	if err := wake(); err != nil {
		w.mu.Lock()
		w.finishLocked(err)
		w.mu.Unlock()
	}
	select {
	case <-w.done:
	case <-ctx.Done():
		// If a nonblocking send is currently borrowing the batch, wait only
		// for that owner critical section. No reference survives this return.
		w.mu.Lock()
		w.finishLocked(ctx.Err())
		w.mu.Unlock()
		<-w.done
	}
	w.mu.Lock()
	result, err := w.result, w.err
	w.active = false
	w.mu.Unlock()
	return result, err
}

// Datagrams is installed as the existing LoopHooks.Datagrams callback. It
// never waits for a producer. Socket, pacing and CWND backpressure use the
// original loop and the existing cursor. No periodic flush or fill delay.
func (w *BatchWriter) Datagrams(q *transport.Session, now time.Duration) (bool, transport.SendResult, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.pending {
		return false, transport.SendResult{}, nil
	}
	if w.raw != nil {
		out, e := q.SendDatagrams(now, [][]byte{w.raw})
		if out.Accepted == 1 {
			w.finishLocked(e)
			return false, out, e
		}
		if e != nil && !errors.Is(e, syscall.EAGAIN) {
			w.finishLocked(e)
			return false, out, e
		}
		return true, out, e
	}
	out, err := w.scratch.Send(q, now, w.packets, &w.cursor)
	if err != nil && errors.Is(err, syscall.EAGAIN) && !w.cursor.Done(w.packets) {
		return true, out, err
	}
	if err != nil {
		w.finishLocked(err)
		// Malformed application metadata or an MTU reduction rejects this
		// borrowed request, not the authenticated connection. No fragment replay.
		if errors.Is(err, ErrFragmentMTU) || errors.Is(err, tuicwire.ErrPacket) || errors.Is(err, syscall.EMSGSIZE) {
			return false, out, nil
		}
		return false, out, err
	}
	if w.cursor.Done(w.packets) {
		w.finishLocked(nil)
		return false, out, nil
	}
	return true, out, nil
}

// Closed is installed in (or called from) LoopHooks.Closed. It must also be
// called when the surrounding adapter abandons a session before starting it.
func (w *BatchWriter) Closed(err error) {
	if err == nil {
		err = transport.ErrSessionClosed
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed == nil {
		w.closed = err
	}
	w.finishLocked(w.closed)
}
