package stream

import (
	"mirzaquic/purego/wire"
	"sort"
)

type span struct{ start, end uint64 }

// ackSet keeps the contiguous ACK fast path allocation-free. Only gaps require
// descriptors. Ranges are sorted, disjoint and non-adjacent.
type ackSet struct {
	prefix uint64
	later  []span
}

func (a *ackSet) add(start, end uint64) {
	if start >= end || end <= a.prefix {
		return
	}
	if start <= a.prefix {
		a.prefix = end
		i := 0
		for i < len(a.later) && a.later[i].start <= a.prefix {
			if a.later[i].end > a.prefix {
				a.prefix = a.later[i].end
			}
			i++
		}
		if i > 0 {
			copy(a.later, a.later[i:])
			a.later = a.later[:len(a.later)-i]
		}
		return
	}
	i := sort.Search(len(a.later), func(i int) bool { return a.later[i].end >= start })
	j := i
	for j < len(a.later) && a.later[j].start <= end {
		if a.later[j].start < start {
			start = a.later[j].start
		}
		if a.later[j].end > end {
			end = a.later[j].end
		}
		j++
	}
	if i == j {
		a.later = append(a.later, span{})
		copy(a.later[i+1:], a.later[i:])
	} else {
		copy(a.later[i+1:], a.later[j:])
		a.later = a.later[:len(a.later)-(j-i-1)]
	}
	a.later[i] = span{start, end}
}
func (a *ackSet) gap(start, end uint64) (uint64, uint64) {
	if start < a.prefix {
		start = a.prefix
	}
	if start >= end {
		return end, end
	}
	i := sort.Search(len(a.later), func(i int) bool { return a.later[i].end > start })
	for ; i < len(a.later) && a.later[i].start < end; i++ {
		r := a.later[i]
		if r.start > start {
			return start, r.start
		}
		if r.end > start {
			start = r.end
		}
		if start >= end {
			return end, end
		}
	}
	return start, end
}

type owned struct {
	offset  uint64
	data    []byte
	release func([]byte)
}

func (o owned) end() uint64 { return o.offset + uint64(len(o.data)) }

// TX retains ownership of committed STREAM bytes until contiguous ACK or abort.
// The packet/recovery layer records offsets, never long-lived borrowed slices.
// Caller prepares/sends a packet and commits newly accepted bytes exactly once;
// it must check Available and arrange storage before committing a packet to IO.
// No goroutine, mutex, application send queue or payload copy is introduced.
type TX struct {
	credit               *Credit
	budget               *Budget
	limit, sent          uint64
	ack                  ackSet
	blocks               []owned
	head                 int
	fin, finAck, aborted bool
}

func NewTX(c *Credit, b *Budget, limit uint64) (*TX, error) {
	if c == nil || b == nil || limit > wire.MaxVarint {
		return nil, wire.ErrInvalid
	}
	return &TX{credit: c, budget: b, limit: limit}, nil
}
func (t *TX) Sent() uint64  { return t.sent }
func (t *TX) Acked() uint64 { return t.ack.prefix }
func (t *TX) Done() bool    { return t.aborted || (t.finAck && t.ack.prefix == t.sent) }
func (t *TX) Raise(limit uint64) error {
	if limit > wire.MaxVarint {
		return wire.ErrInvalid
	}
	if limit > t.limit {
		t.limit = limit
	}
	return nil
}
func (t *TX) Available() uint64 {
	if t.fin || t.aborted {
		return 0
	}
	return min(t.limit-t.sent, t.credit.Available(), t.budget.Available())
}

// Commit transfers ownership of data and its entire capacity; the caller must
// not mutate/reuse it until release is called. On error ownership stays with
// caller. A nil callback lets Go GC reclaim the buffer. No payload copy.
func (t *TX) Commit(data []byte, fin bool, release func([]byte)) error {
	if t.fin || t.aborted {
		return ErrClosed
	}
	if len(data) == 0 && !fin {
		return wire.ErrInvalid
	}
	n := uint64(len(data))
	if n > t.limit-t.sent || n > t.credit.Available() {
		return ErrFlowControl
	}
	if n > 0 {
		if !t.budget.reserve(uint64(cap(data))) {
			return ErrBlocked
		}
		t.blocks = append(t.blocks, owned{t.sent, data, release})
	} else if release != nil {
		release(data)
	}
	t.sent += n
	t.credit.used += n
	t.fin = fin
	return nil
}

// Ack records a previously sent STREAM frame. FIN is independent of byte ACKs.
func (t *TX) Ack(offset, length uint64, fin bool) error {
	if offset > t.sent || length > t.sent-offset || fin && (!t.fin || offset+length != t.sent) {
		return wire.ErrInvalid
	}
	if t.aborted {
		return nil
	}
	t.ack.add(offset, offset+length)
	if fin {
		t.finAck = true
	}
	for t.head < len(t.blocks) && t.blocks[t.head].end() <= t.ack.prefix {
		t.drop(t.head)
		t.head++
	}
	t.compact()
	return nil
}
func (t *TX) drop(i int) {
	o := t.blocks[i]
	t.blocks[i] = owned{}
	t.budget.release(uint64(cap(o.data)))
	if o.release != nil {
		o.release(o.data)
	}
}
func (t *TX) compact() {
	if t.head == len(t.blocks) {
		t.blocks = t.blocks[:0]
		t.head = 0
	} else if t.head >= len(t.blocks)-t.head {
		n := copy(t.blocks, t.blocks[t.head:])
		clear(t.blocks[n:])
		t.blocks = t.blocks[:n]
		t.head = 0
	}
}

// Unacked locates the first remaining retransmission slice within [start,end).
// Returned data aliases retained storage and is valid only until Ack/Abort.
// The caller must handle FIN separately via FINPending. No send accounting.
func (t *TX) Unacked(start, end uint64) (offset uint64, data []byte, err error) {
	if start > end || end > t.sent {
		return 0, nil, wire.ErrInvalid
	}
	if t.aborted {
		return end, nil, nil
	}
	start, end = t.ack.gap(start, end)
	if start == end {
		return end, nil, nil
	}
	i := t.head + sort.Search(len(t.blocks)-t.head, func(i int) bool { return t.blocks[t.head+i].end() > start })
	if i >= len(t.blocks) || t.blocks[i].offset > start {
		return 0, nil, wire.ErrInvalid
	}
	o := t.blocks[i]
	stop := min(end, o.end())
	return start, o.data[start-o.offset : stop-o.offset], nil
}
func (t *TX) FINPending() bool { return t.fin && !t.finAck && !t.aborted }

// Abort after RESET_STREAM decision. Packet recovery must not retain slices.
// Flow credit already consumed is not returned: RESET_STREAM uses final size.
func (t *TX) Abort() {
	if t.aborted {
		return
	}
	t.aborted = true
	for i := t.head; i < len(t.blocks); i++ {
		t.drop(i)
	}
	t.blocks = nil
	t.head = 0
	t.ack.later = nil
}

func (t *TX) Writable() bool { return !t.fin && !t.aborted }
