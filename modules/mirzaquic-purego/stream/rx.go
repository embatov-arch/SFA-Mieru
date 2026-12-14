package stream

import (
	"io"
	"mirzaquic/purego/wire"
	"sort"
	"sync"
)

type fragment struct {
	offset uint64
	data   []byte
	storage *rxPacketStorage
}

func (f fragment) end() uint64 { return f.offset + uint64(len(f.data)) }

// Exact-length reuse for typical QUIC STREAM packet payloads. These are
// allocation classes only: any other valid length uses ordinary allocation.
// Budget accounting is unchanged (cap == len); no extra queued payload.
const rxPoolMin = 1200
const rxPoolMax = 1452
type rxPacketStorage struct { data []byte }
var rxPacketPools [rxPoolMax-rxPoolMin+1]sync.Pool
func newRXFragment(offset uint64, data []byte) fragment {
 f := fragment{offset:offset}
 n := len(data)
 if n >= rxPoolMin && n <= rxPoolMax {
  pool := &rxPacketPools[n-rxPoolMin]
  if v:=pool.Get(); v!=nil { f.storage=v.(*rxPacketStorage) } else { f.storage=&rxPacketStorage{data:make([]byte,n)} }
  f.data=f.storage.data
 } else { f.data=make([]byte,n) }
 copy(f.data,data)
 return f
}
func (r *RX) releaseFragment(f fragment) {
 r.budget.release(uint64(cap(f.data)))
 if f.storage!=nil { rxPacketPools[len(f.data)-rxPoolMin].Put(f.storage) }
}
// Advance the descriptor head; compact only when the consumed prefix is at
// least as large as the remaining suffix. No per-read full-array move.
func (r *RX) consumePrefix(i int) {
 clear(r.frags[r.head:i]); r.head=i
 if i==len(r.frags) { r.frags=r.frags[:0]; r.head=0 } else if i>=len(r.frags)-i {
  n:=copy(r.frags,r.frags[i:]); clear(r.frags[n:]); r.frags=r.frags[:n]; r.head=0
 }
}

// RX delivers contiguous bytes synchronously without a copy and retains only
// new out-of-order bytes. Consumer must accept each slice synchronously and
// must not keep it or reenter RX. An async application may instead take its
// own ownership at the eventual connection/application boundary.
// The local budget is independent of advertised flow limits; on ErrBlocked
// caller must not ACK the packet as processed (or must close explicitly).
type RX struct {
	credit                   *Credit
	budget                   *Budget
	limit, high, next, final uint64
	finalSet, reset          bool
	frags                    []fragment
	head                     int
}

func NewRX(c *Credit, b *Budget, limit uint64) (*RX, error) {
	if c == nil || b == nil || limit > wire.MaxVarint {
		return nil, wire.ErrInvalid
	}
	return &RX{credit: c, budget: b, limit: limit}, nil
}
func (r *RX) Offset() uint64            { return r.next }
func (r *RX) High() uint64              { return r.high }
func (r *RX) Done() bool                { return r.reset || r.finalSet && r.next == r.final }
func (r *RX) FinalSize() (uint64, bool) { return r.final, r.finalSet }
func (r *RX) Raise(limit uint64) error {
	if limit > wire.MaxVarint {
		return wire.ErrInvalid
	}
	if limit > r.limit {
		r.limit = limit
	}
	return nil
}
func (r *RX) validate(end uint64, fin bool) error {
	if end > wire.MaxVarint {
		return wire.ErrInvalid
	}
	if r.finalSet && (end > r.final || fin && end != r.final) || fin && end < r.high {
		return ErrFinalSize
	}
	if end > r.limit || end > r.high && end-r.high > r.credit.Available() {
		return ErrFlowControl
	}
	return nil
}
func (r *RX) account(end uint64, fin bool) {
	if end > r.high {
		r.credit.used += end - r.high
		r.high = end
	}
	if fin {
		r.final = end
		r.finalSet = true
	}
}

// Push admits one STREAM frame. Flow credit accounts for gaps, duplicates do
// not consume credit. FIN may arrive before missing data. No mutation on
// validation or budget failure. Consume must be non-nil.
func (r *RX) Push(offset uint64, data []byte, fin bool, consume func([]byte)) error {
	end, e := endOf(offset, len(data))
	if e != nil {
		return e
	}
	if consume == nil {
		return wire.ErrInvalid
	}
	if e = r.validate(end, fin); e != nil {
		return e
	}
	if r.reset || end <= r.next || len(data) == 0 {
		r.account(end, fin)
		return nil
	}
	if offset < r.next {
		data = data[r.next-offset:]
		offset = r.next
	}
	if offset == r.next {
		r.account(end, fin)
		// Incoming bytes fill the gap up to buffered data. Already-buffered data
		// wins overlap and is delivered without an additional copy.
		for offset < end {
			n := len(data)
			if len(r.frags) > r.head && r.frags[r.head].offset-offset < uint64(n) {
				n = int(r.frags[r.head].offset - offset)
			}
			if n > 0 {
				consume(data[:n])
				r.next += uint64(n)
			}
			r.drain(consume)
			if r.next >= end {
				return nil
			}
			data = data[r.next-offset:]
			offset = r.next
		}
		return nil
	}
	return r.buffer(offset, end, data, fin)
}

func (r *RX) buffer(offset, end uint64, data []byte, fin bool) error {
 // In-order/non-overlapping append: skip gap search and descriptor insertion.
 if r.head==len(r.frags) || r.frags[len(r.frags)-1].end()<=offset {
  if !r.budget.reserve(uint64(len(data))) { return ErrBlocked }
  r.account(end,fin)
  r.frags=append(r.frags,newRXFragment(offset,data))
  return nil
 }
	// Preflight all uncovered bytes before changing state. Keep only the gaps.
	missing := uint64(0)
	r.gaps(offset, end, func(a, b uint64) { missing += b - a })
	if !r.budget.reserve(missing) {
		return ErrBlocked
	}
	r.account(end, fin)
	// Compute each gap against existing sorted descriptors. Insertions do not
	// invalidate the next search; there is no duplicate payload allocation.
	pos := offset
	for pos < end {
		i := r.head + sort.Search(len(r.frags)-r.head, func(i int) bool { return r.frags[r.head+i].end() > pos })
		if i < len(r.frags) && r.frags[i].offset <= pos {
			pos = r.frags[i].end()
			continue
		}
		stop := end
		if i < len(r.frags) && r.frags[i].offset < stop {
			stop = r.frags[i].offset
		}
		r.frags = append(r.frags, fragment{})
		copy(r.frags[i+1:], r.frags[i:])
		r.frags[i] = newRXFragment(pos,data[pos-offset:stop-offset])
		pos = stop
	}
	return nil
}
func (r *RX) gaps(start, end uint64, f func(uint64, uint64)) {
	i := r.head + sort.Search(len(r.frags)-r.head, func(i int) bool { return r.frags[r.head+i].end() > start })
	for ; i < len(r.frags) && r.frags[i].offset < end; i++ {
		v := r.frags[i]
		if v.offset > start {
			f(start, v.offset)
		}
		if v.end() > start {
			start = v.end()
		}
		if start >= end {
			return
		}
	}
	if start < end {
		f(start, end)
	}
}
func (r *RX) drain(consume func([]byte)) {
	i := r.head
	for i < len(r.frags) && r.frags[i].offset == r.next {
		f := r.frags[i]
		consume(f.data)
		r.next = f.end()
		r.releaseFragment(f)
		i++
	}
	if i > r.head { r.consumePrefix(i) }
}

// Reset validates the final size even after FIN, consumes connection credit for
// missing bytes, and releases retained fragments. No later STREAM delivery.
func (r *RX) Reset(final uint64) error {
	if e := r.validate(final, true); e != nil {
		return e
	}
	r.account(final, true)
	r.reset = true
	for _, f := range r.frags[r.head:] {
		r.releaseFragment(f)
	}
	r.frags = nil
	r.head = 0
	return nil
}

// Limit is the advertised stream credit. Abort discards local storage when the
// entire connection terminates; it does not pretend a RESET was received.
func (r *RX) Limit() uint64 { return r.limit }
func (r *RX) Abort() {
	for _, f := range r.frags[r.head:] {
		r.releaseFragment(f)
	}
	r.frags = nil
	r.head = 0
	r.reset = true
}

// Buffer admits STREAM bytes for an asynchronous reader. The same gap store
// owns all retained data, including contiguous bytes. Credit follows ReadBuffered.
// A stream uses either Buffer/ReadBuffered or Push, never both.
func (r *RX) Buffer(offset uint64, data []byte, fin bool) error {
	end, err := endOf(offset, len(data))
	if err != nil {
		return err
	}
	if err = r.validate(end, fin); err != nil {
		return err
	}
	if r.reset || end <= r.next || len(data) == 0 {
		r.account(end, fin)
		return nil
	}
	if offset < r.next {
		data = data[r.next-offset:]
		offset = r.next
	}
	return r.buffer(offset, end, data, fin)
}

// ReadBuffered copies directly into the caller's final Read buffer. A partial
// read retains the original fragment and budget charge until fully consumed.
func (r *RX) ReadBuffered(dst []byte) (int, error) {
	if r.reset {
		return 0, ErrClosed
	}
	if len(dst) == 0 {
		return 0, nil
	}
	n, i := 0, r.head
	for n < len(dst) && i < len(r.frags) {
		f := r.frags[i]
		if f.offset > r.next {
			break
		}
		if f.end() <= r.next {
			return n, wire.ErrInvalid
		}
		k := copy(dst[n:], f.data[r.next-f.offset:])
		n += k
		r.next += uint64(k)
		if r.next != f.end() {
			break
		}
		r.releaseFragment(f)
		i++
	}
	if i > r.head { r.consumePrefix(i) }
	if n != 0 {
		return n, nil
	}
	if r.Done() {
		return 0, io.EOF
	}
	return 0, ErrBlocked
}

// DiscardBuffered is used only when the application stops reading. The
// highest received offset remains part of QUIC flow/final-size accounting.
func (r *RX) DiscardBuffered() {
	for _, f := range r.frags[r.head:] {
		r.releaseFragment(f)
	}
	r.frags = nil
	r.head = 0
	r.next = r.high
}
func (r *RX) DiscardFrame(offset uint64, data []byte, fin bool) error {
	end, e := endOf(offset, len(data))
	if e != nil {
		return e
	}
	if e = r.validate(end, fin); e != nil {
		return e
	}
	r.account(end, fin)
	r.DiscardBuffered()
	return nil
}
