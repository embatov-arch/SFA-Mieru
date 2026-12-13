// Package stream contains single-owner QUIC stream storage and flow-control
// accounting. It follows the contiguous ACK/gap/reorder concepts in ngtcp2
// lib/ngtcp2_strm.c, ngtcp2_gaptr.c and ngtcp2_rob.c. Packet recovery and the
// connection event loop own scheduling, not these data structures.
package stream

import (
	"errors"
	"mirzaquic/purego/wire"
)

var (
	ErrFlowControl = errors.New("quic: flow control limit")
	ErrFinalSize   = errors.New("quic: inconsistent final size")
	ErrBlocked     = errors.New("quic: local storage unavailable")
	ErrClosed      = errors.New("quic: stream direction closed")
)

// Credit tracks connection-wide MAX_DATA. TX and RX use separate instances.
// A retransmission does not consume new credit. RX counts highest observed
// offsets per stream, including RESET_STREAM final size, not unique bytes.
// All instances are confined to the connection's single owner.
type Credit struct{ limit, used uint64 }

func NewCredit(limit uint64) (*Credit, error) {
	if limit > wire.MaxVarint {
		return nil, wire.ErrInvalid
	}
	return &Credit{limit: limit}, nil
}
func (c *Credit) Limit() uint64     { return c.limit }
func (c *Credit) Used() uint64      { return c.used }
func (c *Credit) Available() uint64 { return c.limit - c.used }

// Raise never decreases an advertised limit. Window autotuning is external.
func (c *Credit) Raise(limit uint64) error {
	if limit > wire.MaxVarint {
		return wire.ErrInvalid
	}
	if limit > c.limit {
		c.limit = limit
	}
	return nil
}

// Budget is an explicitly supplied local storage policy, shared by streams.
// It accounts for retained payload capacity, not Go runtime/descriptor memory.
// It is not a second congestion controller and never sets cwnd or pacing.
type Budget struct{ limit, used uint64 }

func NewBudget(limit uint64) *Budget { return &Budget{limit: limit} }
func (b *Budget) Used() uint64       { return b.used }
func (b *Budget) Available() uint64 {
	if b.used >= b.limit {
		return 0
	}
	return b.limit - b.used
}
func (b *Budget) SetLimit(limit uint64) { b.limit = limit }
func (b *Budget) reserve(n uint64) bool {
	if n > b.Available() {
		return false
	}
	b.used += n
	return true
}
func (b *Budget) release(n uint64) {
	if n > b.used {
		panic("stream budget underflow")
	}
	b.used -= n
}

func endOf(offset uint64, n int) (uint64, error) {
	if offset > wire.MaxVarint || uint64(n) > wire.MaxVarint-offset {
		return 0, wire.ErrInvalid
	}
	return offset + uint64(n), nil
}
