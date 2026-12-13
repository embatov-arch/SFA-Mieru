package congestion

// BBRv2 state machine ported from ngtcp2 lib/ngtcp2_bbr.c at
// 6a22a4d7a111f6b52391910e40ad3681a09cfb9c. Copyright (c) 2021 ngtcp2 contributors.
// MIT license: ../wire/NGTCP2-LICENSE.txt.
// The connection owns the controller and calls its callbacks serially.
import (
	"errors"
	"math/bits"
	"time"
)

const unlimited = ^uint64(0)
const noStamp = time.Duration(1<<63 - 1)
const maxBDP = 10 * (1 << 30)

type BBRState uint8

const (
	BBRNone BBRState = iota
	BBRStartup
	BBRDrain
	BBRProbeDown
	BBRProbeCruise
	BBRProbeRefill
	BBRProbeUp
	BBRProbeRTT
)

type ackPhase uint8

const (
	ackInit ackPhase = iota
	ackStarting
	ackStopping
	ackFeedback
	ackRefilling
)

// BBRAck is the ngtcp2 cc_ack and rate sample view. BytesDelivered counts
// newly acknowledged congestion-controlled packet bytes, including late ACKs.
// PacketDelivered is the delivered counter captured on the newest ACKed packet.
// RTT and LargestSent use -1 for no sample. SampleLost and SampleInFlight
// describe the selected rate sample; do not substitute current flight for them.
type BBRAck struct {
	BytesDelivered, BytesLost, PacketDelivered uint64
	RTT, LargestSent                           time.Duration
	SampleLost, SampleInFlight                 uint64
}

// BBR uses the existing shared delivery sampler, not another packet ledger.
// Payload, Flight and CWND are bytes. Rate/BW are bytes per second.
// Flight is supplied by recovery before each callback. CWNDLimited must be
// set when the sender is limited by CWND, and is cleared on a new round.
type BBR struct {
	State                                                                   BBRState
	Payload, CWND, Flight                                                   uint64
	Pacing                                                                  Pacing
	CWNDLimited                                                             bool
	Rate                                                                    *Sampler
	initialCWND                                                             uint64
	random                                                                  func(uint32) uint32
	maxBWFilter, extraFilter                                                MaxFilter
	minRTT, minRTTStamp, probeDone, probeMin, probeMinStamp                 time.Duration
	probeRoundDone, idleRestart, probeExpired                               bool
	priorCWND                                                               uint64
	extraStart                                                              time.Duration
	extraDelivered                                                          uint64
	lossInRound, lossRoundStart                                             bool
	bwLatest, inflightLatest, bwShort, inflightShort                        uint64
	nextRoundDelivered, roundCount                                          uint64
	roundStart                                                              bool
	fullBW, fullBWCount                                                     uint64
	fullBWReached, fullBWNow                                                bool
	pacingGain, cwndGain                                                    uint64
	undoState                                                               BBRState
	undoBWShort, undoInflightShort, undoInflightLong                        uint64
	lossRoundDelivered, roundsSinceProbe, maxBW, bw, cycleCount, extraAcked uint64
	bytesLostRound, lossEventsRound, offloadBudget, probeAckedPerInc        uint64
	cycleStamp, probeWait                                                   time.Duration
	phase                                                                   ackPhase
	probeUpRounds, probeUpAcked, inflightLong                               uint64
	roundAtRecovery, maxInflight, bdp, drainStartRound                      uint64
	probeSample, inRecovery, prevTooHigh, prevPrecautionary                 bool
	recoveryAt                                                              time.Duration
}

// random(n) returns a value in [0,n). The connection may supply its existing
// PRNG. A nil source is rejected, avoiding a hidden deterministic probe schedule.
func NewBBR(payload uint64, rate *Sampler, initialRTT, now time.Duration, random func(uint32) uint32) (*BBR, error) {
	if payload == 0 || payload > 65527 || rate == nil || random == nil || now < 0 {
		return nil, errors.New("invalid BBR settings")
	}
	b := &BBR{Payload: payload, CWND: InitialWindow(payload), Rate: rate, random: random}
	b.initialCWND = b.CWND
	b.ResetController(initialRTT, now)
	return b, nil
}

// PCG32 is ngtcp2's probe timing PRNG (not cryptographic). Seed from the
// connection's randomness; deterministic seeds are useful for trace tests.
// PCG copyright 2014-2019 Melissa O'Neill and PCG Project contributors; MIT.
type PCG32 struct{ state uint64 }

func NewPCG32(seed uint64) PCG32 { p := PCG32{}; p.step(); p.state += seed; p.step(); return p }
func (p *PCG32) step()           { p.state = p.state*6364136223846793005 + 1442695040888963407 }
func (p *PCG32) Uint32() uint32 {
	old := p.state
	p.step()
	return bits.RotateLeft32(uint32(((old>>18)^old)>>27), -int(old>>59))
}
func (p *PCG32) Bounded(n uint32) uint32 { return uint32(uint64(p.Uint32()) * uint64(n) >> 32) }

// ResetController matches bbr_on_init. Path reset policy owns CWND, sampler,
// flight and recovery epoch. initialRTT <=0 indicates no valid RTT sample.
func (b *BBR) ResetController(initialRTT, now time.Duration) {
	payload, cwnd, flight, initial, rate, random, recoveryAt := b.Payload, b.CWND, b.Flight, b.initialCWND, b.Rate, b.random, b.recoveryAt
	*b = BBR{Payload: payload, CWND: cwnd, Flight: flight, initialCWND: initial, Rate: rate, random: random, recoveryAt: recoveryAt}
	b.maxBWFilter = NewMaxFilter(2)
	b.extraFilter = NewMaxFilter(10)
	b.minRTT = initialRTT
	if initialRTT <= 0 {
		b.minRTT = noStamp
	}
	b.minRTTStamp = now
	b.probeDone = noStamp
	b.extraStart = now
	b.resetShort()
	b.Pacing = BBRInitialPacing(initial, payload, initialRTT)
	b.startup()
	b.lossRoundDelivered = unlimited
	b.probeAckedPerInc = unlimited
	b.cycleStamp = noStamp
	b.inflightLong = unlimited
	b.probeMin = noStamp
	b.probeMinStamp = now
	b.roundAtRecovery = unlimited
	b.recoveryAt = -1
}
func (b *BBR) Bandwidth() uint64     { return b.bw }
func (b *BBR) BDP() uint64           { return b.bdp }
func (b *BBR) MinRTT() time.Duration { return b.minRTT }
func (b *BBR) Available() uint64 {
	if b.Flight >= b.CWND {
		return 0
	}
	return b.CWND - b.Flight
}
func (b *BBR) resetSignals() { b.lossInRound = false; b.bwLatest = 0; b.inflightLatest = 0 }
func (b *BBR) resetShort()   { b.bwShort = unlimited; b.inflightShort = unlimited }
func (b *BBR) resetFull()    { b.fullBW = 0; b.fullBWCount = 0; b.fullBWNow = false }
func (b *BBR) startRound()   { b.nextRoundDelivered = b.Rate.Delivered }
func (b *BBR) startup()      { b.State = BBRStartup; b.pacingGain = 277; b.cwndGain = 200 }
func (b *BBR) drain() {
	b.State = BBRDrain
	b.pacingGain = 50
	b.cwndGain = 200
	b.drainStartRound = b.roundCount
}
func (b *BBR) probing() bool {
	return b.State == BBRStartup || b.State == BBRProbeRefill || b.State == BBRProbeUp
}
func (b *BBR) probeBW() bool { return b.State >= BBRProbeDown && b.State <= BBRProbeUp }
func (b *BBR) down(now time.Duration) {
	b.resetSignals()
	b.probeAckedPerInc = unlimited
	b.roundsSinceProbe = uint64(b.random(2))
	b.probeWait = 2*time.Second + time.Duration(b.random(uint32(time.Second)+1))
	b.cycleStamp = now
	b.phase = ackStopping
	b.startRound()
	b.State = BBRProbeDown
	b.pacingGain = 90
	b.cwndGain = 200
}
func (b *BBR) cruise() { b.State = BBRProbeCruise; b.pacingGain = 100; b.cwndGain = 200 }
func (b *BBR) refill() {
	b.resetShort()
	b.probeUpRounds = 0
	b.probeUpAcked = 0
	b.prevPrecautionary = false
	b.phase = ackRefilling
	b.startRound()
	b.State = BBRProbeRefill
	b.pacingGain = 100
	b.cwndGain = 200
}
func (b *BBR) raiseSlope() {
	growth := uint64(1) << b.probeUpRounds
	b.probeUpRounds = min(b.probeUpRounds+1, 30)
	b.probeAckedPerInc = max(b.CWND/growth, b.Payload)
}
func (b *BBR) up() {
	b.phase = ackStarting
	b.startRound()
	b.resetFull()
	b.fullBW = b.Rate.Rate
	b.State = BBRProbeUp
	b.pacingGain = 125
	b.cwndGain = 225
	b.raiseSlope()
}
func (b *BBR) bdpMultiple(gain uint64) uint64 {
	if b.minRTT == noStamp {
		return b.initialCWND
	}
	b.bdp = max(1, min(maxBDP, mulDiv(b.bw, uint64(b.minRTT), uint64(time.Second))))
	return b.bdp * gain / 100
}
func (b *BBR) minPipe() uint64 { return 4 * b.Payload }
func (b *BBR) quantize(inflight uint64) uint64 {
	b.offloadBudget = 3 * b.Pacing.Quantum
	inflight = max(inflight, b.offloadBudget, b.minPipe())
	if b.State == BBRProbeUp {
		inflight = satAdd(inflight, 2*b.Payload)
	}
	return inflight
}
func (b *BBR) inflight(gain uint64) uint64 { return b.quantize(b.bdpMultiple(gain)) }
func (b *BBR) headroom() uint64 {
	if b.inflightLong == unlimited {
		return unlimited
	}
	h := max(b.Payload, mulDiv(b.inflightLong, 15, 100))
	if h >= b.inflightLong {
		return b.minPipe()
	}
	return max(b.inflightLong-h, b.minPipe())
}
func (b *BBR) target() uint64           { return min(b.bdp, b.CWND) }
func highLoss(lost, flight uint64) bool { return lost > flight/50 } // lost*100 > flight*2, without overflow
func (b *BBR) updateRound(a BBRAck) {
	b.roundStart = a.PacketDelivered >= b.nextRoundDelivered
	if b.roundStart {
		b.startRound()
		b.roundCount++
		b.roundsSinceProbe++
		b.bytesLostRound = 0
		b.lossEventsRound = 0
		b.CWNDLimited = false
	}
}
func (b *BBR) updateSignals(a BBRAck) {
	r := &b.Rate.Sample
	b.lossRoundStart = r.PriorDelivered >= b.lossRoundDelivered
	b.bwLatest = max(b.bwLatest, b.Rate.Rate)
	b.inflightLatest = max(b.inflightLatest, r.Delivered)
	if b.lossRoundStart {
		b.lossRoundDelivered = b.Rate.Delivered
	}
	b.updateRound(a)
	if b.Rate.Rate != 0 && (b.Rate.Rate >= b.maxBW || !r.AppLimited) {
		b.maxBWFilter.Update(b.Rate.Rate, b.cycleCount)
		b.maxBW = b.maxBWFilter.Best()
	}
	if a.BytesLost != 0 {
		b.bytesLostRound = satAdd(b.bytesLostRound, a.BytesLost)
		b.lossEventsRound++
	}
	if b.lossRoundStart {
		if !b.probing() && b.lossInRound {
			if b.bwShort == unlimited {
				b.bwShort = b.maxBW
			}
			if b.inflightShort == unlimited {
				b.inflightShort = b.CWND
			}
			b.bwShort = max(b.bwLatest, mulDiv(b.bwShort, 7, 10))
			b.inflightShort = max(b.inflightLatest, mulDiv(b.inflightShort, 7, 10))
		}
		b.lossInRound = false
	}
}
func (b *BBR) aggregation(a BBRAck, now time.Duration) {
	expected := mulDiv(b.bw, uint64(now-b.extraStart), uint64(time.Second))
	if b.extraDelivered <= expected {
		b.extraDelivered = 0
		b.extraStart = now
		expected = 0
	}
	b.extraDelivered = satAdd(b.extraDelivered, a.BytesDelivered)
	extra := uint64(0)
	if b.extraDelivered > expected {
		extra = min(b.extraDelivered-expected, b.CWND)
	}
	b.extraFilter.window = 1
	if b.fullBWReached {
		b.extraFilter.window = 10
	}
	b.extraFilter.Update(extra, b.roundCount)
	b.extraAcked = b.extraFilter.Best()
}
func (b *BBR) checkFull(a BBRAck) {
	if !b.fullBWNow && b.roundStart && !b.Rate.Sample.AppLimited {
		if b.Rate.Rate >= satAdd(b.fullBW, b.fullBW/4+boolUint(b.fullBW%4 != 0)) {
			b.resetFull()
			b.fullBW = b.Rate.Rate
		} else {
			b.fullBWCount++
			b.fullBWNow = b.fullBWCount >= 3
			if b.fullBWNow {
				b.fullBWReached = true
			}
		}
	}
	if !b.fullBWReached && b.lossEventsRound > 6 && (!b.inRecovery || b.roundCount > b.roundAtRecovery) && highLoss(a.SampleLost, a.SampleInFlight) {
		b.fullBWReached = true
		b.inflightLong = max(b.bdpMultiple(b.cwndGain), b.inflightLatest)
	}
	if b.State == BBRStartup && b.fullBWReached {
		b.drain()
	}
}
func (b *BBR) adaptLong(a BBRAck) bool {
	if b.phase == ackStarting && b.roundStart {
		b.phase = ackFeedback
	}
	if b.phase == ackStopping && b.roundStart {
		b.probeSample = false
		b.phase = ackInit
		if b.probeBW() && !b.Rate.Sample.AppLimited {
			b.cycleCount++
		}
		if b.probeBW() && b.prevPrecautionary && !b.prevTooHigh {
			b.refill()
			return true
		}
	}
	if !highLoss(a.SampleLost, a.SampleInFlight) && b.inflightLong != unlimited {
		b.inflightLong = max(b.inflightLong, a.SampleInFlight)
		if b.State == BBRProbeUp && b.CWNDLimited && b.CWND >= b.inflightLong {
			b.probeUpAcked = satAdd(b.probeUpAcked, a.BytesDelivered)
			if b.probeUpAcked >= b.probeAckedPerInc {
				d := b.probeUpAcked / b.probeAckedPerInc
				b.probeUpAcked -= d * b.probeAckedPerInc
				b.inflightLong = satAdd(b.inflightLong, mulDiv(d, b.Payload, 1))
			}
			if b.roundStart {
				b.raiseSlope()
			}
		}
	}
	return false
}
func (b *BBR) cycle(a BBRAck, now time.Duration) {
	if !b.fullBWReached || b.adaptLong(a) || !b.probeBW() {
		return
	}
	switch b.State {
	case BBRProbeDown, BBRProbeCruise:
		if now > b.cycleStamp+b.probeWait || b.roundsSinceProbe >= min(b.target()/b.Payload, 63) {
			b.refill()
			return
		}
		if b.State == BBRProbeDown && b.Flight <= min(b.headroom(), b.inflight(100)) {
			b.cruise()
		}
	case BBRProbeRefill:
		if b.roundStart {
			b.probeSample = true
			b.up()
		}
	case BBRProbeUp:
		goDown := b.fullBWNow
		if b.prevTooHigh && b.Flight >= b.inflightLong {
			b.prevPrecautionary = true
			goDown = true
		} else if b.CWNDLimited && b.CWND >= b.inflightLong {
			b.resetFull()
			b.fullBW = b.Rate.Rate
			goDown = false
		}
		if goDown {
			b.prevTooHigh = false
			b.down(now)
		}
	}
}
func (b *BBR) saveCWND() {
	if !b.inRecovery && b.State != BBRProbeRTT {
		b.priorCWND = b.CWND
	} else {
		b.priorCWND = max(b.priorCWND, b.CWND)
	}
}
func (b *BBR) restoreCWND()      { b.CWND = max(b.CWND, b.priorCWND) }
func (b *BBR) probeCWND() uint64 { return max(b.bdpMultiple(50), b.minPipe()) }
func (b *BBR) checkProbeDone(now time.Duration) {
	if b.probeDone != noStamp && now > b.probeDone {
		b.probeMinStamp = now
		b.restoreCWND()
		b.resetShort()
		if b.fullBWReached {
			b.down(now)
			b.cruise()
		} else {
			b.startup()
		}
	}
}
func (b *BBR) updateRTT(a BBRAck, now time.Duration) {
	b.probeExpired = now-b.probeMinStamp > 5*time.Second
	if a.RTT > 0 && (a.RTT < b.probeMin || b.probeExpired) {
		b.probeMin = a.RTT
		b.probeMinStamp = now
	}
	if b.probeMin < b.minRTT || now-b.minRTTStamp > 10*time.Second {
		b.minRTT = b.probeMin
		b.minRTTStamp = b.probeMinStamp
	}
	if b.State != BBRProbeRTT && b.probeExpired && !b.idleRestart {
		b.State = BBRProbeRTT
		b.pacingGain = 100
		b.cwndGain = 50
		b.saveCWND()
		b.probeDone = noStamp
		b.phase = ackStopping
		b.startRound()
	}
	if b.State == BBRProbeRTT {
		b.Rate.MarkAppLimited(b.Flight)
		if b.probeDone == noStamp && b.Flight <= b.probeCWND() {
			b.probeDone = durationAdd(now, 200*time.Millisecond)
			b.probeRoundDone = false
			b.startRound()
		} else if b.probeDone != noStamp {
			if b.roundStart {
				b.probeRoundDone = true
			}
			if b.probeRoundDone {
				b.checkProbeDone(now)
			}
		}
	}
	if b.Rate.Sample.Delivered != 0 {
		b.idleRestart = false
	}
}
func (b *BBR) setCWND(a BBRAck) {
	b.maxInflight = b.quantize(satAdd(b.bdpMultiple(b.cwndGain), b.extraAcked))
	if b.fullBWReached {
		b.CWND = min(satAdd(b.CWND, a.BytesDelivered), b.maxInflight)
	} else if b.CWND < b.maxInflight || b.Rate.Delivered < b.initialCWND {
		b.CWND = satAdd(b.CWND, a.BytesDelivered)
	}
	b.CWND = max(b.CWND, b.minPipe())
	if b.State == BBRProbeRTT {
		b.CWND = min(b.CWND, b.probeCWND())
	}
	limit := unlimited
	if b.probeBW() && b.State != BBRProbeCruise {
		limit = b.inflightLong
	} else if b.State == BBRProbeRTT || b.State == BBRProbeCruise {
		limit = b.headroom()
	}
	b.CWND = min(b.CWND, max(min(limit, b.inflightShort), b.minPipe()))
}

// OnACK runs after all packet ACK/loss notifications and the delivery sample.
func (b *BBR) OnACK(a BBRAck, now time.Duration) {
	if b.inRecovery && a.LargestSent >= 0 && a.LargestSent > b.recoveryAt {
		b.inRecovery = false
		b.roundAtRecovery = unlimited
		b.restoreCWND()
	}
	if a.BytesDelivered == 0 {
		return
	}
	b.updateSignals(a)
	b.aggregation(a, now)
	b.checkFull(a)
	if b.State == BBRDrain && (b.Flight <= b.inflight(100) || b.roundCount > b.drainStartRound+3) {
		b.down(now)
	}
	b.cycle(a, now)
	b.updateRTT(a, now)
	if b.lossRoundStart {
		b.bwLatest = b.Rate.Rate
		b.inflightLatest = b.Rate.Sample.Delivered
	}
	b.bw = min(b.maxBW, b.bwShort)
	b.Pacing = BBRRatePacing(b.Pacing, b.bw, b.Payload, b.pacingGain, b.fullBWReached)
	b.setCWND(a)
}

// OnPacketLost follows rst.OnLost. PMTU/skip losses are excluded by recovery.
func (b *BBR) OnPacketLost(p Snapshot, size uint64, now time.Duration) {
	if !b.lossInRound {
		b.lossRoundDelivered = b.Rate.Delivered
		b.saveCWND()
		b.undoState = b.State
		b.undoBWShort = b.bwShort
		b.undoInflightShort = b.inflightShort
		b.undoInflightLong = b.inflightLong
	}
	b.lossInRound = true
	if !b.probeSample || b.Rate.Lost < p.Lost || p.InFlight < size {
		return
	}
	lost := b.Rate.Lost - p.Lost
	if !highLoss(lost, p.InFlight) || lost < size {
		return
	}
	flightPrev, lostPrev := p.InFlight-size, lost-size
	atLoss := flightPrev
	if !highLoss(lostPrev, flightPrev) {
		atLoss = satAdd(flightPrev, ((flightPrev/50-lostPrev)*100+(flightPrev%50)*2)/98)
	}
	b.prevTooHigh = true
	b.probeSample = false
	if !p.AppLimited {
		b.inflightLong = max(atLoss, mulDiv(b.target(), 7, 10))
	}
	if b.State == BBRProbeUp {
		b.down(now)
	}
}
func (b *BBR) OnCongestion(sent, now time.Duration) {
	if b.inRecovery || sent <= b.recoveryAt {
		return
	}
	b.inRecovery = true
	b.roundAtRecovery = b.roundCount
	if !b.roundStart {
		b.roundAtRecovery++
	}
	b.recoveryAt = now
}
func (b *BBR) OnSpuriousCongestion() {
	b.recoveryAt = -1
	b.inRecovery = false
	b.roundAtRecovery = unlimited
	b.restoreCWND()
	b.lossInRound = false
	b.resetFull()
	b.bwShort = max(b.bwShort, b.undoBWShort)
	b.inflightShort = max(b.inflightShort, b.undoInflightShort)
	b.inflightLong = max(b.inflightLong, b.undoInflightLong)
	if b.undoState == BBRStartup && b.State != BBRStartup {
		b.fullBWReached = false
		if b.State != BBRProbeRTT {
			b.startup()
		}
	} else if b.undoState == BBRProbeUp && b.State != BBRProbeUp && b.State != BBRProbeRTT {
		b.refill()
	}
	b.undoState = BBRNone
}
func (b *BBR) OnPersistentCongestion() {
	b.recoveryAt = -1
	b.inRecovery = false
	b.roundAtRecovery = unlimited
	b.CWND = max(satAdd(b.Flight, b.Payload), b.minPipe())
}

// OnTransmit uses flight before adding the first packet of a new send batch.
func (b *BBR) OnTransmit(now time.Duration) {
	if b.Flight == 0 && b.Rate.AppLimitedUntil != 0 {
		b.idleRestart = true
		b.extraStart = now
		if b.probeBW() {
			q := b.Pacing.Quantum
			b.Pacing = BBRRatePacing(b.Pacing, b.bw, b.Payload, 100, b.fullBWReached)
			b.Pacing.Quantum = q
		} else if b.State == BBRProbeRTT {
			b.checkProbeDone(now)
		}
	}
}

func boolUint(v bool) uint64 {
	if v {
		return 1
	}
	return 0
}
