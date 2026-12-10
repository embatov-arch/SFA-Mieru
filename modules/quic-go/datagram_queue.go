package quic

import (
	"context"
	"sync"

	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/utils/ringbuffer"
	"github.com/sagernet/quic-go/internal/wire"
	"github.com/sagernet/quic-go/qlog"
	"github.com/sagernet/quic-go/qlogwriter"
)

const (
	maxDatagramSendQueueLen = 32
	maxDatagramRcvQueueLen  = 128
)

type datagramQueue struct {
	sendMx    sync.Mutex
	sendQueue ringbuffer.RingBuffer[*wire.DatagramFrame]
	sent      chan struct{} // used to notify Add that a datagram was dequeued

	rcvMx    sync.Mutex
	rcvQueue [][]byte
	rcvd     chan struct{} // used to notify Receive that a new datagram was received

	closeErr error
	closed   chan struct{}

	hasData func()

	logger  utils.Logger
	qlogger qlogwriter.Recorder
}

func newDatagramQueue(hasData func(), logger utils.Logger, qlogger qlogwriter.Recorder) *datagramQueue {
	return &datagramQueue{
		hasData: hasData,
		rcvd:    make(chan struct{}, 1),
		sent:    make(chan struct{}, 1),
		closed:  make(chan struct{}),
		logger:  logger,
		qlogger: qlogger,
	}
}

// Add queues a new DATAGRAM frame for sending.
// Up to 32 DATAGRAM frames will be queued.
// Once that limit is reached, Add blocks until the queue size has reduced.
func (h *datagramQueue) Add(f *wire.DatagramFrame) error {
	_, err := h.AddBatch([]*wire.DatagramFrame{f})
	return err
}

func (h *datagramQueue) AddBatch(frames []*wire.DatagramFrame) (int, error) {
	added := 0
	waited := false
	for added < len(frames) {
		h.sendMx.Lock()
		select {
		case <-h.closed:
			h.sendMx.Unlock()
			return added, h.closeErr
		default:
		}

		available := maxDatagramSendQueueLen - h.sendQueue.Len()
		if available > 0 {
			n := min(available, len(frames)-added)
			for _, f := range frames[added : added+n] {
				h.sendQueue.PushBack(f)
			}
			added += n
			if waited && h.sendQueue.Len() < maxDatagramSendQueueLen {
				h.notifySendSpaceLocked()
			}
			h.sendMx.Unlock()
			h.hasData()
			continue
		}

		select {
		case <-h.sent:
		default:
		}
		h.sendMx.Unlock()

		select {
		case <-h.closed:
			return added, h.closeErr
		case <-h.sent:
			waited = true
		}
	}
	return added, nil
}

// Peek checks the front of the send queue without removing a frame.
// Used by the connection loop for its app-limited check.
func (h *datagramQueue) Peek() *wire.DatagramFrame {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	if h.sendQueue.Empty() {
		return nil
	}
	return h.sendQueue.PeekFront()
}

// notifySendSpaceLocked wakes a producer after one or more slots were freed.
// sendMx must be held.
func (h *datagramQueue) notifySendSpaceLocked() {
	select {
	case h.sent <- struct{}{}:
	default:
	}
}

// HandleDatagramFrame copies the borrowed payload only if the queue can accept
// it. The caller may reuse the decrypted input as soon as this method returns.
func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {
	var queued bool
	h.rcvMx.Lock()
	if len(h.rcvQueue) < maxDatagramRcvQueueLen {
		data := make([]byte, len(f.Data))
		copy(data, f.Data)
		h.rcvQueue = append(h.rcvQueue, data)
		queued = true
		select {
		case h.rcvd <- struct{}{}:
		default:
		}
	}
	h.rcvMx.Unlock()

	if !queued {
		if h.logger.Debug() {
			h.logger.Debugf("Discarding received DATAGRAM frame (%d bytes payload)", len(f.Data))
		}
		if h.qlogger != nil {
			h.qlogger.RecordEvent(qlog.DatagramDropped{
				Direction: qlog.DirectionReceiving,
				Raw:       qlog.RawInfo{Length: len(f.Data), PayloadLength: qlog.OmitLength},
				Trigger:   "buffer_full",
			})
		}
	}
}

// Receive gets a received DATAGRAM frame.
func (h *datagramQueue) Receive(ctx context.Context) ([]byte, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	for {
		h.rcvMx.Lock()
		if len(h.rcvQueue) > 0 {
			data := h.rcvQueue[0]
			h.rcvQueue[0] = nil
			h.rcvQueue = h.rcvQueue[1:]
			h.notifyRemainingLocked()
			h.rcvMx.Unlock()
			return data, nil
		}
		h.rcvMx.Unlock()
		select {
		case <-h.rcvd:
			continue
		case <-h.closed:
			return nil, h.closeErr
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	}
}

// notifyRemainingLocked wakes another reader if a batch did not drain the queue.
// rcvMx must be held.
func (h *datagramQueue) notifyRemainingLocked() {
	if len(h.rcvQueue) != 0 {
		select {
		case h.rcvd <- struct{}{}:
		default:
		}
	}
}

// ReceiveBatch waits for the first available datagram, then takes up to len(dst)
// existing payload slices under one lock. It never waits to fill the batch.
func (h *datagramQueue) ReceiveBatch(ctx context.Context, dst [][]byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if err := context.Cause(ctx); err != nil {
		return 0, err
	}
	for {
		h.rcvMx.Lock()
		if n := min(len(dst), len(h.rcvQueue)); n > 0 {
			// Copy slice descriptors, not packet payloads.
			copy(dst[:n], h.rcvQueue[:n])
			clear(h.rcvQueue[:n])
			h.rcvQueue = h.rcvQueue[n:]
			h.notifyRemainingLocked()
			h.rcvMx.Unlock()
			return n, nil
		}
		h.rcvMx.Unlock()
		select {
		case <-h.rcvd:
		case <-h.closed:
			return 0, h.closeErr
		case <-ctx.Done():
			return 0, context.Cause(ctx)
		}
	}
}

func (h *datagramQueue) CloseWithError(e error) {
	h.closeErr = e
	close(h.closed)
}
