package congestion

import (
	"errors"
	"time"
)

// Algorithm selects exactly one active controller for a connection.
// A connection owns one Sampler (in recovery) and one Pacer. No goroutines,
// packet queues, or scheduling deadlines are created by this selector.
type Algorithm string

const (
	RenoAlgorithm   Algorithm = "reno"
	CubicAlgorithm  Algorithm = "cubic"
	BBRAlgorithm    Algorithm = "bbr2"
	BrutalAlgorithm Algorithm = "brutal"
)

type Controller struct {
	algorithm Algorithm
	reno      *Reno
	cubic     *Cubic
	bbr       *BBR
	brutal    *Brutal
}
type Settings struct {
	Algorithm       Algorithm
	Payload, Target uint64
	RTT, Now        time.Duration
	Random          func(uint32) uint32
}

func NewController(s Settings, rate *Sampler) (*Controller, error) {
	if rate == nil {
		return nil, errors.New("controller requires shared recovery sampler")
	}
	c := &Controller{algorithm: s.Algorithm}
	var e error
	switch s.Algorithm {
	case RenoAlgorithm:
		c.reno, e = NewReno(s.Payload)
	case CubicAlgorithm:
		c.cubic, e = NewCubic(s.Payload, rate)
	case BBRAlgorithm:
		c.bbr, e = NewBBR(s.Payload, rate, s.RTT, s.Now, s.Random)
	case BrutalAlgorithm:
		c.brutal, e = NewBrutal(s.Payload, s.Target)
	default:
		return nil, errors.New("unknown congestion algorithm")
	}
	if e != nil {
		return nil, e
	}
	return c, nil
}
func (c *Controller) Algorithm() Algorithm { return c.algorithm }
func (c *Controller) Window() uint64 {
	switch c.algorithm {
	case RenoAlgorithm:
		return c.reno.CWND
	case CubicAlgorithm:
		return c.cubic.CWND
	case BBRAlgorithm:
		return c.bbr.CWND
	default:
		return c.brutal.CWND
	}
}
func (c *Controller) PacingConfig() Pacing {
	switch c.algorithm {
	case RenoAlgorithm:
		return c.reno.Pacing
	case CubicAlgorithm:
		return c.cubic.Pacing
	case BBRAlgorithm:
		return c.bbr.Pacing
	default:
		return c.brutal.Pacing
	}
}
func (c *Controller) Available(flight uint64) uint64 {
	w := c.Window()
	if flight >= w {
		return 0
	}
	return w - flight
}
func (c *Controller) MarkCWNDLimited() {
	if c.bbr != nil {
		c.bbr.CWNDLimited = true
	}
	if c.cubic != nil {
		c.cubic.CWNDLimited = true
	}
}
func (c *Controller) OnTransmit(now time.Duration, flight uint64) {
	if c.bbr != nil {
		c.bbr.Flight = flight
		c.bbr.OnTransmit(now)
	}
}

// OnPacketAcked is Reno's per-packet callback; other controllers consume the
// aggregate below. Caller supplies the packet's original sampler snapshot.
func (c *Controller) OnPacketAcked(p Snapshot, size uint64, sent, rtt time.Duration) bool {
	if c.reno == nil || c.reno.inRecovery(sent) || p.AppLimited {
		return false
	}
	c.reno.OnAck(size, sent, p.AppLimited, rtt)
	return true
}

// OnPacketLost follows recovery.Rate.OnLost for non-PMTU in-flight packets.
func (c *Controller) OnPacketLost(p Snapshot, size, flight uint64, now time.Duration) {
	if c.bbr != nil {
		c.bbr.Flight = flight
		c.bbr.OnPacketLost(p, size, now)
	}
}
func (c *Controller) OnCongestion(sent, now, rtt time.Duration, flight, lost uint64) {
	switch c.algorithm {
	case RenoAlgorithm:
		c.reno.OnCongestion(sent, now, rtt)
	case CubicAlgorithm:
		c.cubic.OnCongestion(sent, now, rtt, flight, lost)
	case BBRAlgorithm:
		c.bbr.Flight = flight
		c.bbr.OnCongestion(sent, now)
	}
}

// Feedback is called after per-packet notifications and the shared rate sample.
// Packet counts are congestion-relevant packets, not all QUIC frames.
type Feedback struct {
	Ack                               BBRAck
	Now, SmoothedRTT                  time.Duration
	Flight, AckedPackets, LostPackets uint64
}

func (c *Controller) OnFeedback(f Feedback) {
	switch c.algorithm {
	case CubicAlgorithm:
		c.cubic.OnACK(f.Ack, f.Now, f.SmoothedRTT)
	case BBRAlgorithm:
		c.bbr.Flight = f.Flight
		c.bbr.OnACK(f.Ack, f.Now)
	case BrutalAlgorithm:
		c.brutal.OnFeedback(f.Now, f.SmoothedRTT, f.AckedPackets, f.LostPackets)
	}
}
func (c *Controller) OnSpuriousCongestion(rtt time.Duration) {
	if c.cubic != nil {
		c.cubic.OnSpuriousCongestion(rtt)
	}
	if c.bbr != nil {
		c.bbr.OnSpuriousCongestion()
	}
}
func (c *Controller) OnLossConfirmed() {
	if c.cubic != nil {
		c.cubic.OnLossConfirmed()
	}
}
func (c *Controller) OnPersistentCongestion(flight uint64, rtt time.Duration) {
	switch c.algorithm {
	case RenoAlgorithm:
		c.reno.OnPersistentCongestion(rtt)
	case CubicAlgorithm:
		c.cubic.OnPersistentCongestion(rtt)
	case BBRAlgorithm:
		c.bbr.Flight = flight
		c.bbr.OnPersistentCongestion()
	}
}

// RefreshRenoPacing uses the RTT sampled by the current ACK, after its
// per-packet window updates. Other controllers consume aggregate feedback.
func (c *Controller) RefreshRenoPacing(rtt time.Duration) {
	if c.reno != nil {
		c.reno.pace(rtt)
	}
}

// SetPayload updates the active algorithm in place. Existing byte-valued
// congestion window, sampler, recovery epoch and pacer are not replaced.
func (c *Controller) SetPayload(payload uint64, rtt time.Duration) {
	if payload < 1200 || payload > 65507 {
		return
	}
	switch c.algorithm {
	case RenoAlgorithm:
		c.reno.Payload = payload
		c.reno.pace(rtt)
	case CubicAlgorithm:
		c.cubic.Payload = payload
		c.cubic.pace(rtt)
	case BBRAlgorithm:
		c.bbr.Payload = payload
		c.bbr.Pacing = BBRRatePacing(c.bbr.Pacing, c.bbr.bw, payload, c.bbr.pacingGain, c.bbr.fullBWReached)
	case BrutalAlgorithm:
		c.brutal.Payload = payload
		c.brutal.Pacing.Quantum = SendQuantum(c.brutal.Pacing.Interval, payload, 10)
	}
}
