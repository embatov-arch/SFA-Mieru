package recovery

import (
	"mirzaquic/purego/congestion"
	"mirzaquic/purego/wire"
	"time"
)

// NewControlled initializes one recovery ledger and one controller sharing its
// sampler. Do not copy Recovery after construction (the controller references Rate).
func NewControlled(initialRTT, maxAckDelay time.Duration, settings congestion.Settings) (*Recovery, error) {
	r := New(initialRTT, maxAckDelay, settings.Payload)
	c, err := congestion.NewController(settings, &r.Rate)
	if err != nil {
		return nil, err
	}
	r.controller = c
	return r, nil
}

func (r *Recovery) Controller() *congestion.Controller { return r.controller }
func (r *Recovery) pacingRTT() time.Duration {
	if !r.RTT.Valid {
		return 0
	}
	return r.RTT.Smoothed
}

// NextNumber is the next committable number; a discarded or exhausted space
// is not writable. Prepared but unsent datagrams do not advance it.
func (r *Recovery) NextNumber(sp Space) (uint64, bool) {
	if sp >= spaceCount {
		return 0, false
	}
	s := &r.spaces[sp]
	return s.next, !s.discarded && s.next <= wire.MaxVarint
}

// ValidateSend checks metadata prior to socket IO. number is the expected
// number within a prepared batch, flight is projected total flight.
func (r *Recovery) ValidateSend(sp Space, p Packet, number, flight uint64) error {
	if sp >= spaceCount || p.Number != number || p.Number > wire.MaxVarint || p.Sent < 0 || p.Sent == NoTime || p.Size == 0 || (p.AckEliciting && !p.InFlight) || (p.PMTUProbe && !p.InFlight) {
		return ErrState
	}
	s := &r.spaces[sp]
	if s.discarded || number < s.next || (s.next > 0 && p.Sent < s.lastSent) || (p.InFlight && p.Size > ^uint64(0)-flight) {
		return ErrState
	}
	return nil
}

func (r *Recovery) feedback(out Result, now time.Duration) {
	c := r.controller
	if c == nil || out.CongestionAckPackets == 0 && out.CongestionLostPackets == 0 {
		return
	}
	a := congestion.BBRAck{BytesDelivered: out.DeliveredBytes, BytesLost: out.CongestionLostBytes, RTT: -1, LargestSent: out.ccLargestSent}
	if out.RTTSampled {
		a.RTT = r.RTT.Latest
	}
	if out.ccSampleValid {
		a.PacketDelivered = out.ccSample.Delivered
		a.SampleInFlight = r.Rate.Sample.InFlight
		a.SampleLost = r.Rate.Lost - r.Rate.Sample.LostAtSend
	}
	if out.CongestionLostBytes != 0 {
		c.OnCongestion(out.ccLostSent, now, r.pacingRTT(), r.Flight, out.CongestionLostBytes)
	}
	// Time-only losses carry no new ACK sample: BBR/CUBIC handle the loss
	// callback above; Brutal still receives packet-loss counts.
	c.OnFeedback(congestion.Feedback{Ack: a, Now: now, SmoothedRTT: r.pacingRTT(), Flight: r.Flight, AckedPackets: out.CongestionAckPackets, LostPackets: out.CongestionLostPackets})
}

// ProbeCandidate returns the oldest outstanding ACK-eliciting packet in a
// space. PTO does not declare it lost. Payload remains owned by the sender.
func (r *Recovery) ProbeCandidate(sp Space) (Packet, bool) {
	if sp >= spaceCount {
		return Packet{}, false
	}
	s := &r.spaces[sp]
	for i := s.head; i < len(s.entries); i++ {
		e := &s.entries[i]
		if e.state == pending && e.p.AckEliciting {
			return e.p, true
		}
	}
	return Packet{}, false
}
