// Package congestion ports the ngtcp2 delivery-rate sampler and congestion
// control primitives. All state belongs to the connection event-loop owner.
package congestion

import (
	"math/bits"
	"time"
)

// Snapshot is stored with each in-flight packet in recovery, not in a second
// packet queue. ID is shared by all packet-number spaces.
type Snapshot struct {
	ID                        uint64
	FirstSent, DeliveredAt    time.Duration
	Delivered, InFlight, Lost uint64
	AppLimited                bool
}

type Sample struct {
	Interval, PriorAt, SendElapsed, AckElapsed time.Duration
	Delivered, PriorDelivered, LastID          uint64
	InFlight, LostAtSend                       uint64
	AppLimited, HasPrior, Valid                bool
}

// Sampler follows ngtcp2_rst.c. All times are monotonic connection-relative
// nanoseconds. Zero is a valid timestamp. A new sampler has no sample yet.
type Sampler struct {
	Sample                                 Sample
	Delivered, Lost, AppLimitedUntil, Rate uint64 // Rate in bytes/second
	DeliveredAt, FirstSent                 time.Duration
	nextID                                 uint64
}

func mulDiv(a, b, d uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	if d == 0 || hi >= d {
		return ^uint64(0)
	}
	q, _ := bits.Div64(hi, lo, d)
	return q
}
func satAdd(a, b uint64) uint64 {
	s, c := bits.Add64(a, b, 0)
	if c != 0 {
		return ^uint64(0)
	}
	return s
}

// OnSent must be called after adding size to the connection's bytes in flight.
func (s *Sampler) OnSent(at time.Duration, size, flight uint64) Snapshot {
	if flight == size {
		s.FirstSent = at
		s.DeliveredAt = at
	}
	p := Snapshot{ID: s.nextID, FirstSent: s.FirstSent, DeliveredAt: s.DeliveredAt, Delivered: s.Delivered, InFlight: flight, Lost: s.Lost, AppLimited: s.AppLimitedUntil != 0}
	s.nextID++
	return p
}

// OnAcked is called exactly once for each newly acknowledged tracked packet,
// including a late ACK for a packet previously marked lost.
func (s *Sampler) OnAcked(p Snapshot, sent, now time.Duration, size uint64) {
	s.Delivered = satAdd(s.Delivered, size)
	s.DeliveredAt = now
	r := &s.Sample
	if !r.HasPrior || p.ID > r.LastID {
		r.PriorDelivered = p.Delivered
		r.PriorAt = p.DeliveredAt
		r.AppLimited = p.AppLimited
		r.InFlight = p.InFlight
		r.LostAtSend = p.Lost
		r.SendElapsed = sent - p.FirstSent
		r.AckElapsed = now - p.DeliveredAt
		r.LastID = p.ID
		r.HasPrior = true
		s.FirstSent = sent
	}
}

// EndACK is ngtcp2_rst_on_ack_recv. ACK compression cannot raise the rate
// above that implied by the send interval. An interval shorter than min RTT
// is not a new valid rate estimate. The previous rate is retained.
func (s *Sampler) EndACK(minRTT time.Duration) bool {
	if s.AppLimitedUntil != 0 && s.Delivered > s.AppLimitedUntil {
		s.AppLimitedUntil = 0
	}
	r := &s.Sample
	r.Valid = false
	if !r.HasPrior {
		return false
	}
	r.Interval = max(r.SendElapsed, r.AckElapsed)
	r.Delivered = s.Delivered - r.PriorDelivered
	if r.Interval <= 0 || minRTT <= 0 || r.Interval < minRTT {
		return false
	}
	s.Rate = mulDiv(r.Delivered, uint64(time.Second), uint64(r.Interval))
	r.Valid = true
	return true
}

// MarkAppLimited implements bbr_mark_connection_app_limited. The eventual
// controller/connection decides when to call it; rst's automatic detection
// is a TODO in the pinned ngtcp2 source, not a heuristic invented here.
func (s *Sampler) MarkAppLimited(flight uint64) {
	s.AppLimitedUntil = max(1, satAdd(s.Delivered, flight))
}
func (s *Sampler) OnLost(size uint64) { s.Lost = satAdd(s.Lost, size) }
func (s *Sampler) ResetRateSample() {
	s.Sample.HasPrior = false
	s.Sample.Valid = false
	s.Sample.Interval = 0
	s.Rate = 0
}

// Reset preserves packet IDs across a path reset, as in ngtcp2. The caller
// must exclude old-path entries from subsequent rate/congestion accounting.
func (s *Sampler) Reset() { id := s.nextID; *s = Sampler{nextID: id} }
