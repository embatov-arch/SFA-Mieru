// Package recovery ports the RTT, sent-packet tracking and loss/PTO primitives
// from ngtcp2 lib/ngtcp2_conn.c and lib/ngtcp2_rtb.c (see README).
// All methods belong to one event-loop owner. No payloads are stored here.
package recovery

import (
	"errors"
	"math"
	"mirzaquic/purego/congestion"
	"mirzaquic/purego/wire"
	"sort"
	"time"
)

const (
	Granularity = time.Millisecond
	InitialRTT  = 333 * time.Millisecond
	NoTime      = time.Duration(math.MaxInt64)
)

var ErrState = errors.New("quic recovery: invalid packet state")

type Space uint8

const (
	Initial Space = iota
	Handshake
	Application
	spaceCount
)

type RTT struct {
	Latest, Min, Smoothed, Variance time.Duration
	Valid                           bool
}

func NewRTT(initial time.Duration) RTT {
	if initial <= 0 || initial >= NoTime {
		initial = InitialRTT
	}
	return RTT{Smoothed: initial, Variance: initial / 2}
}
func add(a, b time.Duration) time.Duration {
	if b >= NoTime-a {
		return NoTime
	}
	return a + b
}
func mul(a time.Duration, n uint64) time.Duration {
	if n == 0 || a == 0 {
		return 0
	}
	if n > uint64(NoTime/a) {
		return NoTime
	}
	return a * time.Duration(n)
}
func abs(a time.Duration) time.Duration {
	if a < 0 {
		return -a
	}
	return a
}

// Weighted averages written without overflowing for large durations.
func avg(a, b time.Duration, n time.Duration) time.Duration {
	return a/n*(n-1) + b/n + ((a%n)*(n-1)+b%n)/n
}
func (r *RTT) Update(sample, delay, maxDelay time.Duration, confirmed bool) bool {
	if sample <= 0 || sample == NoTime || delay < 0 || maxDelay < 0 {
		return false
	}
	if !r.Valid {
		r.Latest = sample
		r.Min = sample
		r.Smoothed = sample
		r.Variance = sample / 2
		r.Valid = true
		return true
	}
	if confirmed {
		delay = min(delay, maxDelay)
	} else if delay > 0 && sample >= r.Min && sample-r.Min < delay {
		return false
	}
	r.Latest = sample
	r.Min = min(r.Min, sample)
	if sample-r.Min >= delay {
		sample -= delay
	}
	r.Variance = avg(r.Variance, abs(r.Smoothed-sample), 4)
	r.Smoothed = avg(r.Smoothed, sample, 8)
	return true
}
func (r RTT) LossDelay() time.Duration {
	v := max(r.Latest, r.Smoothed)
	return max(Granularity, add(v, v/8))
}
func (r RTT) PTO(maxDelay time.Duration) time.Duration {
	return add(add(r.Smoothed, max(mul(r.Variance, 4), Granularity)), max(0, maxDelay))
}

// Packet holds metadata only. Tag identifies frames owned by the connection;
// it remains valid until Acked, Retired or Discarded. Lost is NOT terminal.
// InFlight includes ACK-eliciting packets and packets with padding.
// PMTUProbe suppresses congestion loss bytes for a probe, not flight accounting.
// FrameRef describes a single reliable frame without retaining payload slices.
// Zero Kind means there is no reliable data in the packet.
type FrameRef struct {
	Kind                     uint8
	StreamID, Offset, Length uint64
	FIN                      bool
}

type Packet struct {
	Number, Tag                       uint64
	Sent                              time.Duration
	Size                              uint64
	AckEliciting, InFlight, PMTUProbe bool
	// Rate is filled by Recovery.Sent; the caller must not supply a snapshot.
	ECT0  bool // accepted socket marking, not an extra packet ledger
	Rate  congestion.Snapshot
	Frame FrameRef
}
type EventKind uint8

const (
	Acked EventKind = iota
	Lost
	Retired
	Discarded
)

type Event struct {
	Kind     EventKind
	Space    Space
	Packet   Packet
	Spurious bool
}
type Notify func(Event)
type packetState uint8

const (
	pending packetState = iota
	lost
	terminal
)

type entry struct {
	p      Packet
	state  packetState
	lostAt time.Duration
}
type packetSpace struct {
	entries                           []entry
	head, dead, lostEntries           int
	nextRetire                        time.Duration
	next, largestAck                  uint64
	hasAck, discarded                 bool
	flight, ccFlight, eliciting       uint64
	lastSent, lastEliciting, lossTime time.Duration
}
type Recovery struct {
	RTT           RTT
	MaxAckDelay   time.Duration
	MaxUDPPayload uint64
	PTOCount      uint32
	Flight        uint64
	// Rate is shared across packet number spaces, as in ngtcp2.
	Rate           congestion.Sampler
	spaces         [spaceCount]packetSpace
	controller     *congestion.Controller
	congestionLost uint64
	lossConfirmed  bool
	ecn            ecnValidation
}

func New(initialRTT, maxAckDelay time.Duration, maxUDP uint64) *Recovery {
	if maxUDP == 0 {
		maxUDP = 1200
	}
	r := &Recovery{RTT: NewRTT(initialRTT), MaxAckDelay: max(0, maxAckDelay), MaxUDPPayload: maxUDP}
	for i := range r.spaces {
		r.spaces[i].lossTime = NoTime
	}
	return r
}

// ACK-only metadata is useful for RTT only while an older unresolved
// ack-eliciting packet could be newly acknowledged in the same ACK. Tagged
// packets and any in-flight (including padding) packet remain tracked.
func (p Packet) disposableACK() bool {
	return !p.InFlight && !p.AckEliciting && !p.ECT0 && p.Tag == 0 && p.Frame.Kind == 0
}

func (s *packetSpace) trim() {
	for s.head < len(s.entries) {
		e := &s.entries[s.head]
		if e.state == terminal {
			s.dead--
		} else if !e.p.disposableACK() {
			break
		} else if e.state == lost {
			s.lostEntries--
		}
		// No earlier unresolved packet remains; this ACK-only prefix cannot
		// supply an RTT sample for any future ACK of an eliciting packet.
		*e = entry{}
		s.head++
	}
	if s.head == len(s.entries) {
		s.entries = s.entries[:0]
		s.head = 0
		s.dead = 0
		return
	}
	// Compact only when at least half the storage is dead; preserve capacity.
	if s.head+s.dead >= len(s.entries)/2 && s.head+s.dead > 0 {
		j := 0
		for i := s.head; i < len(s.entries); i++ {
			if s.entries[i].state != terminal {
				s.entries[j] = s.entries[i]
				j++
			}
		}
		clear(s.entries[j:])
		s.entries = s.entries[:j]
		s.head = 0
		s.dead = 0
	}
}

// Sent commits a packet only after it has been accepted by socket IO.
// This first port requires consecutive packet numbers starting at zero; deliberate
// skip packet numbers are not supported yet. Timestamps are monotonic durations.
func (r *Recovery) Sent(sp Space, p Packet) error {
	number, ok := r.NextNumber(sp)
	if !ok {
		return ErrState
	}
	if err := r.ValidateSend(sp, p, number, r.Flight); err != nil {
		return err
	}
	s := &r.spaces[sp]
	if p.InFlight && r.controller != nil {
		r.controller.OnTransmit(p.Sent, r.Flight)
	}
	s.next++
	s.lastSent = p.Sent
	if p.InFlight {
		r.Flight += p.Size
		s.flight += p.Size
		if !p.PMTUProbe {
			s.ccFlight += p.Size
		}
		p.Rate = r.Rate.OnSent(p.Sent, p.Size, r.Flight)
	}
	if p.ECT0 && sp == Application {
		r.ecn.sent++
	}
	// Keep packet-number validation and lastSent even without a recovery entry.
	// Never allocate an unbounded pure-ACK history on a receive-only connection.
	if !p.disposableACK() || s.head < len(s.entries) {
		s.entries = append(s.entries, entry{p: p})
	}
	if p.AckEliciting {
		s.eliciting++
		s.lastEliciting = p.Sent
	}
	return nil
}
func (r *Recovery) removeFlight(s *packetSpace, p Packet) {
	if p.InFlight {
		r.Flight -= p.Size
		s.flight -= p.Size
		if !p.PMTUProbe {
			s.ccFlight -= p.Size
		}
	}
	if p.AckEliciting {
		s.eliciting--
	}
}
func (r *Recovery) threshold(s *packetSpace) uint64 {
	return min(uint64(256), max(uint64(3), s.ccFlight/max(1, r.MaxUDPPayload)/2))
}

type Result struct {
	AckBytes, LostBytes, CongestionLostBytes uint64
	AckPackets, LostPackets, SpuriousPackets uint64
	RTTSampled                               bool
	LargestAckedSent                         time.Duration
	// Delivered includes late ACKs; AckBytes counts only newly removed flight.
	DeliveredBytes, CongestionAckPackets, CongestionLostPackets uint64
	ccSample                                                    congestion.Snapshot
	ccSampleValid                                               bool
	ccLargestSent, ccLostSent                                   time.Duration
}

func emit(f Notify, e Event) {
	if f != nil {
		f(e)
	}
}

// Ack validates the complete frame before mutating state. AckDelay has already
// been decoded using the peer's exponent by the caller. No callback reentry.
// peerValidated permits resetting PTO backoff on newly ACKed eliciting packets.
func (r *Recovery) Ack(sp Space, a wire.AckFrame, now, ackDelay time.Duration, confirmed, peerValidated bool, notify Notify) (Result, error) {
	return r.AckECN(sp, a, false, now, ackDelay, confirmed, peerValidated, notify)
}
func (r *Recovery) AckECN(sp Space, a wire.AckFrame, hasECN bool, now, ackDelay time.Duration, confirmed, peerValidated bool, notify Notify) (Result, error) {
	out := Result{LargestAckedSent: NoTime, ccLargestSent: -1, ccLostSent: -1}
	if sp >= spaceCount || now < 0 || now == NoTime || ackDelay < 0 {
		return out, ErrState
	}
	s := &r.spaces[sp]
	if s.discarded || s.next == 0 || a.Largest >= s.next || now < s.lastSent {
		return out, ErrState
	}
	it := a.Iterator()
	for {
		_, ok, e := it.Next()
		if e != nil {
			return out, e
		}
		if !ok {
			break
		}
	}
	// Ranges descend, packet entries ascend; traverse only the matching region.
	it = a.Iterator()
	j := len(s.entries) - 1
	anyEliciting := false
	var newlyECT0 uint64
	latestECT0 := time.Duration(-1)
	largestNew := false
	rateAcked := false
	hadLoss := r.congestionLost != 0
	renoChanged := false
	for {
		rg, ok, _ := it.Next()
		if !ok {
			break
		}
		if j >= s.head && s.entries[j].p.Number > rg.Largest {
			j = s.head + sort.Search(j-s.head+1, func(i int) bool { return s.entries[s.head+i].p.Number > rg.Largest }) - 1
		}
		for j >= s.head && s.entries[j].p.Number >= rg.Smallest {
			e := &s.entries[j]
			j--
			if e.state == terminal {
				continue
			}
			p := e.p
			spurious := e.state == lost
			if p.ECT0 {
				newlyECT0++
				latestECT0 = max(latestECT0, p.Sent)
			}
			if p.Number == a.Largest {
				largestNew = true
				out.LargestAckedSent = p.Sent
			}
			anyEliciting = anyEliciting || p.AckEliciting
			if spurious {
				s.lostEntries--
				out.SpuriousPackets++
				if p.InFlight && !p.PMTUProbe {
					r.congestionLost--
				}
			} else {
				r.removeFlight(s, p)
				if p.InFlight {
					out.AckBytes += p.Size
				}
			}
			out.AckPackets++
			if p.InFlight {
				r.Rate.OnAcked(p.Rate, p.Sent, now, p.Size)
				rateAcked = true
				out.DeliveredBytes += p.Size
				out.CongestionAckPackets++
				out.ccLargestSent = max(out.ccLargestSent, p.Sent)
				if !out.ccSampleValid || p.Rate.ID > out.ccSample.ID {
					out.ccSample = p.Rate
					out.ccSampleValid = true
				}
				if r.controller != nil {
					// Reno window growth is independent of RTT. Recompute its
					// pacing once the RTT sample for this ACK is available.
					renoChanged = r.controller.OnPacketAcked(p.Rate, p.Size, p.Sent, r.pacingRTT()) || renoChanged
				}
			}
			e.state = terminal
			s.dead++
			emit(notify, Event{Acked, sp, p, spurious})
		}
	}
	newLargest := !s.hasAck || a.Largest > s.largestAck
	if newLargest {
		s.largestAck = a.Largest
		s.hasAck = true
	}
	if largestNew && anyEliciting {
		if sp != Application {
			ackDelay = 0
		}
		out.RTTSampled = r.RTT.Update(now-out.LargestAckedSent, ackDelay, r.MaxAckDelay, confirmed)
	}
	if anyEliciting && peerValidated {
		r.PTOCount = 0
	}
	if rateAcked {
		r.Rate.EndACK(r.RTT.Min)
	}
	if r.controller != nil {
		if renoChanged {
			r.controller.RefreshRenoPacing(r.pacingRTT())
		}
		if hadLoss && r.congestionLost == 0 && !r.lossConfirmed {
			r.controller.OnSpuriousCongestion(r.pacingRTT())
		}
	}
	if r.congestionLost == 0 {
		r.lossConfirmed = false
	}
	r.detect(sp, now, &out, notify)
	r.feedback(out, now)
	if sp == Application && newLargest && r.ecn.validate(a.ECN, hasECN, newlyECT0) && r.controller != nil {
		// ECN is congestion, not a lost packet: do not touch flight, retry,
		// sampler loss or loss counters. Never undo CE as spurious loss.
		if latestECT0 < 0 && out.LargestAckedSent != NoTime {
			latestECT0 = out.LargestAckedSent
		}
		if latestECT0 >= 0 {
			r.controller.OnCongestion(latestECT0, now, r.pacingRTT(), r.Flight, 0)
			r.controller.OnLossConfirmed()
			if r.congestionLost != 0 {
				r.lossConfirmed = true
			}
		}
	}
	s.trim()
	return out, nil
}
func (r *Recovery) detect(sp Space, now time.Duration, out *Result, notify Notify) {
	s := &r.spaces[sp]
	s.lossTime = NoTime
	if !s.hasAck {
		return
	}
	delay := r.RTT.LossDelay()
	th := r.threshold(s)
	for i := s.head; i < len(s.entries); i++ {
		e := &s.entries[i]
		p := e.p
		if p.Number > s.largestAck {
			break
		}
		if e.state != pending {
			continue
		}
		deadline := add(p.Sent, delay)
		if s.largestAck-p.Number >= th || now >= deadline {
			r.removeFlight(s, p)
			e.state = lost
			s.lostEntries++
			if sp == Application && p.ECT0 {
				r.ecn.lost++
				if !r.ecn.capable && r.ecn.lost == r.ecn.sent {
					r.ecn.failed = true
				}
			}
			e.lostAt = now
			out.LostPackets++
			if p.InFlight {
				out.LostBytes += p.Size
				if !p.PMTUProbe {
					out.CongestionLostBytes += p.Size
					r.Rate.OnLost(p.Size)
					r.congestionLost++
					out.CongestionLostPackets++
					out.ccLostSent = max(out.ccLostSent, p.Sent)
					if r.controller != nil {
						r.controller.OnPacketLost(p.Rate, p.Size, r.Flight, now)
					}
				}
			}
			emit(notify, Event{Lost, sp, p, false})
		} else {
			s.lossTime = min(s.lossTime, deadline)
		}
	}
}

// DetectLost handles the time threshold; a PTO event must not call this as a
// substitute for sending probes. DetectLost never marks unacknowledged tail lost.
func (r *Recovery) DetectLost(sp Space, now time.Duration, notify Notify) (Result, error) {
	out := Result{LargestAckedSent: NoTime, ccLargestSent: -1, ccLostSent: -1}
	if sp >= spaceCount || now < 0 || now == NoTime {
		return out, ErrState
	}
	s := &r.spaces[sp]
	if s.discarded || (s.next > 0 && now < s.lastSent) {
		return out, ErrState
	}
	r.detect(sp, now, &out, notify)
	r.feedback(out, now)
	return out, nil
}

type TimerKind uint8

const (
	NoTimer TimerKind = iota
	LossTimer
	PTOTimer
)

type Timer struct {
	Kind  TimerKind
	Space Space
	At    time.Duration
}

// Timer prioritizes pending loss deadlines over PTO, as in ngtcp2. For the
// unvalidated-client/no-flight case, caller supplies the probe space and base
// timestamp separately through FallbackPTO. Anti-amplification is a conn policy.
func (r *Recovery) Timer(confirmed bool) Timer {
	t := Timer{At: NoTime}
	for i := Space(0); i < spaceCount; i++ {
		s := &r.spaces[i]
		if !s.discarded && s.lossTime < t.At {
			t = Timer{LossTimer, i, s.lossTime}
		}
	}
	if t.Kind != NoTimer {
		return t
	}
	for i := Space(0); i < spaceCount; i++ {
		s := &r.spaces[i]
		if s.discarded || s.eliciting == 0 || i == Application && !confirmed {
			continue
		}
		at := add(s.lastEliciting, r.PTODuration(i))
		if at < t.At {
			t = Timer{PTOTimer, i, at}
		}
	}
	return t
}
func (r *Recovery) PTODuration(sp Space) time.Duration {
	d := time.Duration(0)
	if sp == Application {
		d = r.MaxAckDelay
	}
	p := r.RTT.PTO(d)
	if r.PTOCount >= 63 {
		return NoTime
	}
	return mul(p, uint64(1)<<r.PTOCount)
}
func (r *Recovery) FallbackPTO(sp Space, base time.Duration) (Timer, error) {
	if sp >= spaceCount || r.spaces[sp].discarded || base < 0 || base == NoTime {
		return Timer{}, ErrState
	}
	return Timer{PTOTimer, sp, add(base, r.PTODuration(sp))}, nil
}

// ProbeSent is called once per PTO expiry when the connection schedules probes.
// It does not declare packets lost or remove them from flight.
func (r *Recovery) ProbeSent() {
	if r.PTOCount < 63 {
		r.PTOCount++
	}
}

// RetireLost frees metadata after the caller's spurious-loss retention policy.
// cutoff is a monotonic timestamp; this does not change bytes in flight.
// RetireExpired runs on an already-awake confirmed connection. Retain loss
// records for three unbacked-off PTO intervals for spurious-loss detection.
// This affects metadata only; Lost already notified the reliable sender.
// No timer, additional queue or new owner; at most one scan per PTO (>=1ms).
func (r *Recovery) RetireExpired(sp Space, now time.Duration, notify Notify) error {
	if sp >= spaceCount || now < 0 || now == NoTime {
		return ErrState
	}
	s := &r.spaces[sp]
	if s.discarded || s.lostEntries == 0 || now < s.nextRetire {
		return nil
	}
	delay := time.Duration(0)
	if sp == Application {
		delay = r.MaxAckDelay
	}
	pto := max(Granularity, r.RTT.PTO(delay))
	s.nextRetire = add(now, pto)
	keep := mul(pto, 3)
	if now < keep {
		return nil
	}
	return r.RetireLost(sp, now-keep, notify)
}

func (r *Recovery) RetireLost(sp Space, cutoff time.Duration, notify Notify) error {
	if sp >= spaceCount || cutoff < 0 {
		return ErrState
	}
	s := &r.spaces[sp]
	for i := s.head; i < len(s.entries); i++ {
		e := &s.entries[i]
		if e.state == lost && e.lostAt <= cutoff {
			s.lostEntries--
			if e.p.InFlight && !e.p.PMTUProbe {
				r.congestionLost--
				r.lossConfirmed = r.congestionLost != 0
				if r.controller != nil {
					r.controller.OnLossConfirmed()
				}
			}
			e.state = terminal
			s.dead++
			emit(notify, Event{Retired, sp, e.p, false})
		}
	}
	s.trim()
	return nil
}

// Discard drops a packet-number space after its keys are discarded, not as loss.
func (r *Recovery) Discard(sp Space, notify Notify) error {
	if sp >= spaceCount {
		return ErrState
	}
	s := &r.spaces[sp]
	if s.discarded {
		return nil
	}
	for i := s.head; i < len(s.entries); i++ {
		e := s.entries[i]
		if e.state == terminal {
			continue
		}
		if e.state == pending {
			r.removeFlight(s, e.p)
		} else if e.state == lost && e.p.InFlight && !e.p.PMTUProbe {
			r.congestionLost--
			// Key discard is not proof of a spurious loss.
			r.lossConfirmed = r.congestionLost != 0
			if r.controller != nil {
				r.controller.OnLossConfirmed()
			}
		}
		emit(notify, Event{Discarded, sp, e.p, false})
	}
	*s = packetSpace{discarded: true, lossTime: NoTime}
	r.PTOCount = 0
	return nil
}
