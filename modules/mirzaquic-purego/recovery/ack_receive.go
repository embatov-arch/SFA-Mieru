package recovery

// Receive-side packet ranges and delayed ACK scheduling follow ngtcp2_acktr.c
// (ngtcp2 1.26.0, pinned source in README). One range set doubles as duplicate
// detection. A bounded history is explicit connection policy; packets below
// the retired floor are discarded, never delivered again.
import (
	"mirzaquic/purego/wire"
	"sort"
	"time"
)

type AckTracker struct {
	ranges              []wire.AckRange // descending, nonadjacent
	limit               int
	floor               uint64
	largestAt, deadline time.Duration
	delay               time.Duration
	exponent            uint8
	count               uint64
	generation          uint64
	pending             bool
	ecn                 [3]uint64
}

// limit is the number of retained disjoint ranges, not a packet count or rate.
// delay=0 is used for Initial and Handshake. Application uses local max_ack_delay.
func NewAckTracker(limit int, delay time.Duration, exponent uint8) (*AckTracker, error) {
	if limit < 1 || delay < 0 || delay >= NoTime || exponent > 20 {
		return nil, ErrState
	}
	return &AckTracker{limit: limit, delay: delay, exponent: exponent, deadline: NoTime}, nil
}
func (a *AckTracker) Largest() int64 {
	if len(a.ranges) == 0 {
		return -1
	}
	return int64(a.ranges[0].Largest)
}
func (a *AckTracker) Deadline() time.Duration { return a.deadline }
func (a *AckTracker) index(pn uint64) int {
	return sort.Search(len(a.ranges), func(i int) bool { return a.ranges[i].Smallest <= pn })
}

// Seen includes intentionally forgotten packet numbers. A new packet that
// cannot fit below the oldest range is dropped rather than delivered untracked.
func (a *AckTracker) Seen(pn uint64) bool {
	if pn < a.floor {
		return true
	}
	i := a.index(pn)
	if i < len(a.ranges) {
		return pn <= a.ranges[i].Largest
	}
	return len(a.ranges) == a.limit && pn+1 < a.ranges[i-1].Smallest
}

// Record only after successful authenticated frame processing. No ACK-only loop.
func (a *AckTracker) Record(pn uint64, now time.Duration, eliciting bool) (bool, error) {
	return a.RecordECN(pn, now, eliciting, 0)
}
func (a *AckTracker) RecordECN(pn uint64, now time.Duration, eliciting bool, ecn uint8) (bool, error) {
	if pn > wire.MaxVarint || now < 0 || now == NoTime {
		return false, ErrState
	}
	if a.Seen(pn) {
		return false, nil
	}
	largest := a.Largest()
	i := a.index(pn)
	upper := i > 0 && a.ranges[i-1].Smallest == pn+1
	lower := i < len(a.ranges) && a.ranges[i].Largest+1 == pn
	switch {
	case upper && lower:
		a.ranges[i-1].Smallest = a.ranges[i].Smallest
		copy(a.ranges[i:], a.ranges[i+1:])
		a.ranges = a.ranges[:len(a.ranges)-1]
	case upper:
		a.ranges[i-1].Smallest = pn
	case lower:
		a.ranges[i].Largest = pn
	default:
		if len(a.ranges) == a.limit {
			a.floor = a.ranges[len(a.ranges)-1].Largest + 1
			a.ranges = a.ranges[:len(a.ranges)-1]
		}
		a.ranges = append(a.ranges, wire.AckRange{})
		copy(a.ranges[i+1:], a.ranges[i:])
		a.ranges[i] = wire.AckRange{Smallest: pn, Largest: pn}
	}
	switch ecn {
	case 2:
		a.ecn[0]++
	case 1:
		a.ecn[1]++
	case 3:
		a.ecn[2]++
	}
	if int64(pn) > largest {
		a.largestAt = now
	}
	if eliciting {
		a.generation++
		if !a.pending {
			a.pending = true
			a.deadline = add(now, a.delay)
			a.count = 0
		}
		a.count++
		// RFC 9000: acknowledge out-of-order packets promptly; at least every two
		// ack-eliciting packets in the normal application-data path.
		if a.count >= 2 || int64(pn) != largest+1 {
			a.deadline = min(a.deadline, now)
		}
	}
	return true, nil
}

// AckToken ties a prepared ACK to its tracker and active-ACK generation.
// Only the socket-accepted prefix may commit tokens. An older prepared ACK
// cannot cancel the deadline for newly received ack-eliciting packets.
type AckToken struct {
	owner      *AckTracker
	generation uint64
}

func (a *AckTracker) Commit(t AckToken) bool {
	if t.owner != a || !a.pending || t.generation != a.generation {
		return false
	}
	a.pending = false
	a.count = 0
	a.deadline = NoTime
	return true
}

// AppendACK writes the most recent ranges that fit the caller-provided frame
// budget. No temporary range slice or allocation, if dst has capacity.
// force allows piggybacking before the delayed-ACK deadline.
func (a *AckTracker) AppendACK(dst []byte, now time.Duration, maxBytes int, force, application bool) ([]byte, AckToken, error) {
	if now < 0 || now == NoTime || maxBytes < 0 {
		return dst, AckToken{}, ErrState
	}
	if !a.pending || (!force && now < a.deadline) {
		return dst, AckToken{}, nil
	}
	if len(a.ranges) == 0 || now < a.largestAt {
		return dst, AckToken{}, ErrState
	}
	delay := uint64(0)
	if application {
		delay = uint64((now-a.largestAt)/time.Microsecond) >> a.exponent
	}
	maxBytes = min(maxBytes, cap(dst)-len(dst))
	first := a.ranges[0]
	base := 1 + wire.VarintLen(first.Largest) + wire.VarintLen(delay) + wire.VarintLen(first.Largest-first.Smallest)
	var ecn *[3]uint64
	if a.ecn != [3]uint64{} {
		ecn = &a.ecn
		for _, v := range a.ecn {
			base += wire.VarintLen(v)
		}
	}
	n := 1
	extra := 0
	if base+1 > maxBytes {
		return dst, AckToken{}, wire.ErrTruncated
	}
	for i := 1; i < len(a.ranges); i++ {
		r := a.ranges[i]
		prev := a.ranges[i-1]
		v := wire.VarintLen(prev.Smallest-r.Largest-2) + wire.VarintLen(r.Largest-r.Smallest)
		if base+extra+v+wire.VarintLen(uint64(i)) > maxBytes {
			break
		}
		extra += v
		n++
	}
	out, e := wire.AppendAck(dst, delay, a.ranges[:n], ecn)
	if e != nil {
		return dst, AckToken{}, e
	}
	return out, AckToken{a, a.generation}, nil
}
