package stream

import (
	"io"
	"mirzaquic/purego/wire"
	"sort"
)

type fragment struct {
	offset uint64
	data   []byte
}

func (f fragment) end() uint64 { return f.offset + uint64(len(f.data)) }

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
			if len(r.frags) > 0 && r.frags[0].offset-offset < uint64(n) {
				n = int(r.frags[0].offset - offset)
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
		i := sort.Search(len(r.frags), func(i int) bool { return r.frags[i].end() > pos })
		if i < len(r.frags) && r.frags[i].offset <= pos {
			pos = r.frags[i].end()
			continue
		}
		stop := end
		if i < len(r.frags) && r.frags[i].offset < stop {
			stop = r.frags[i].offset
		}
		b := make([]byte, int(stop-pos))
		copy(b, data[pos-offset:stop-offset])
		r.frags = append(r.frags, fragment{})
		copy(r.frags[i+1:], r.frags[i:])
		r.frags[i] = fragment{pos, b}
		pos = stop
	}
	return nil
}
func (r *RX) gaps(start, end uint64, f func(uint64, uint64)) {
	i := sort.Search(len(r.frags), func(i int) bool { return r.frags[i].end() > start })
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
	i := 0
	for i < len(r.frags) && r.frags[i].offset == r.next {
		f := r.frags[i]
		consume(f.data)
		r.next = f.end()
		r.budget.release(uint64(cap(f.data)))
		i++
	}
	if i > 0 {
		n := copy(r.frags, r.frags[i:])
		clear(r.frags[n:])
		r.frags = r.frags[:n]
	}
}

// Reset validates the final size even after FIN, consumes connection credit for
// missing bytes, and releases retained fragments. No later STREAM delivery.
func (r *RX) Reset(final uint64) error {
	if e := r.validate(final, true); e != nil {
		return e
	}
	r.account(final, true)
	r.reset = true
	for _, f := range r.frags {
		r.budget.release(uint64(cap(f.data)))
	}
	r.frags = nil
	return nil
}

// Limit is the advertised stream credit. Abort discards local storage when the
// entire connection terminates; it does not pretend a RESET was received.
func (r *RX) Limit() uint64 { return r.limit }
func (r *RX) Abort() {
	for _, f := range r.frags {
		r.budget.release(uint64(cap(f.data)))
	}
	r.frags = nil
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
	n, i := 0, 0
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
		r.budget.release(uint64(cap(f.data)))
		i++
	}
	if i != 0 {
		k := copy(r.frags, r.frags[i:])
		clear(r.frags[k:])
		r.frags = r.frags[:k]
	}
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
	for _, f := range r.frags {
		r.budget.release(uint64(cap(f.data)))
	}
	r.frags = nil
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
