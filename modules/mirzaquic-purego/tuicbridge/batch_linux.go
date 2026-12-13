//go:build linux && (amd64 || arm64)

// Package tuicbridge connects application-owned UDP batches to the existing
// QUIC owner. It has no goroutine, queue, timer, socket or second packet slab.
package tuicbridge

import (
	"errors"
	"mirzaquic/purego/netbatch"
	"mirzaquic/purego/transport"
	"mirzaquic/purego/tuicwire"
	"time"
)

// Packet is borrowed from the upstream owner. Address is the TUIC wire
// address, and Sequence belongs to the association, not the QUIC connection.
type Packet struct {
	Association, Sequence uint16
	Address, Payload      []byte
}

// Cursor contains only metadata. Keep the same immutable input batch until
// Done; after completion reset the cursor before submitting another batch.
// A partially accepted UDP packet retains its original fragmentation plan.
type Cursor struct{ packet, fragment, chunk, total int }

func (c Cursor) Completed() int       { return c.packet }
func (c Cursor) Done(p []Packet) bool { return c.packet == len(p) && c.fragment == 0 }

// DiscardCurrent explicitly abandons one UDP packet (e.g. after PMTU shrink).
// Already accepted unreliable fragments are never replayed.
func (c *Cursor) DiscardCurrent(p []Packet) bool {
	if c == nil || c.packet < 0 || c.packet >= len(p) {
		return false
	}
	*c = Cursor{packet: c.packet + 1}
	return true
}

var ErrFragmentMTU = errors.New("tuic: path limit shrank during a fragmented UDP packet")
var ErrBatchState = errors.New("tuic: invalid batch cursor or accepted prefix")

// Batch is reusable owner-local header and descriptor scratch. It never keeps
// borrowed payload references after Send returns. Do not use concurrently.
type Batch struct {
	headers [netbatch.BatchSize][tuicwire.MaxPacketHeader]byte
	parts   [netbatch.BatchSize]transport.DatagramParts
	after   [netbatch.BatchSize]Cursor
}

func (b *Batch) prepare(p []Packet, c Cursor, limit int) (int, error) {
	if c.packet < 0 || c.packet > len(p) || (c.packet == len(p) && c.fragment != 0) {
		return 0, ErrBatchState
	}
	n := 0
	for n < len(b.parts) && c.packet < len(p) {
		pkt := p[c.packet]
		if c.fragment == 0 {
			chunk, total, e := tuicwire.FragmentPlan(len(pkt.Payload), limit, len(pkt.Address), 1)
			if e != nil {
				if n > 0 {
					break
				}
				return 0, e
			}
			c.chunk, c.total = chunk, total
		} else if c.chunk <= 0 || c.total < 2 || c.fragment >= c.total || c.total != max(1, (len(pkt.Payload)+c.chunk-1)/c.chunk) {
			if n > 0 {
				break
			}
			return 0, ErrBatchState
		}
		off := c.fragment * c.chunk
		if off > len(pkt.Payload) {
			if n > 0 {
				break
			}
			return 0, ErrBatchState
		}
		end := min(len(pkt.Payload), off+c.chunk)
		address := pkt.Address
		if c.fragment != 0 {
			address = []byte{0xff}
		}
		if tuicwire.FixedPacketHeader+len(address)+end-off > limit {
			if n > 0 {
				break
			}
			return 0, ErrFragmentMTU
		}
		h, e := tuicwire.Header(b.headers[n][:0], pkt.Association, pkt.Sequence, c.total, c.fragment, address, end-off)
		if e != nil {
			if n > 0 {
				break
			}
			return 0, e
		}
		b.parts[n] = transport.DatagramParts{Header: h, Payload: pkt.Payload[off:end:end]}
		c.fragment++
		if c.fragment == c.total {
			c = Cursor{packet: c.packet + 1}
		}
		b.after[n] = c
		n++
	}
	return n, nil
}
func (b *Batch) commit(c *Cursor, n, accepted int) error {
	if accepted < 0 || accepted > n || n > len(b.after) {
		return ErrBatchState
	}
	if accepted > 0 {
		*c = b.after[accepted-1]
	}
	return nil
}

// Send emits one actual QUIC batch (up to 64 fragments) through the original
// controller. Accepted in the result counts QUIC DATAGRAM fragments;
// Cursor.Completed counts complete application UDP packets. The caller must
// retain the unsent suffix and retry on the existing readiness/deadline.
func (b *Batch) Send(q *transport.Session, now time.Duration, p []Packet, c *Cursor) (transport.SendResult, error) {
	if q == nil || c == nil {
		return transport.SendResult{}, ErrBatchState
	}
	defer func() { clear(b.parts[:]) }()
	n, e := b.prepare(p, *c, q.MaxDatagramSize())
	if e != nil || n == 0 {
		return transport.SendResult{}, e
	}
	out, e := q.SendDatagramParts(now, b.parts[:n])
	if x := b.commit(c, n, out.Accepted); x != nil {
		return out, x
	}
	return out, e
}
