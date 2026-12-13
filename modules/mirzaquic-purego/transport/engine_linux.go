//go:build linux && (amd64 || arm64)

// Package transport joins the packet ledger, controller, pacing and native
// batch IO. It is the send/receive scheduling core, not a complete QUIC conn.
// A single connection owner serializes calls; no internal goroutines/timers.
package transport

import (
	"errors"
	"mirzaquic/purego/congestion"
	"mirzaquic/purego/netbatch"
	"mirzaquic/purego/recovery"
	"mirzaquic/purego/wire"
	"net"
	"time"
)

// IO may be backed by netbatch.Batch. The accepted prefix is the sole source
// of truth for committing a send. No retention of borrowed slices after return.
type IO interface {
	TrySend([]netbatch.Packet) (int, error)
	TryReceive(func(netbatch.Packet)) (int, error)
}

type Engine struct {
	io            IO
	rec           *recovery.Recovery
	pacer         congestion.Pacer
	amp           *amplification
	lastEliciting time.Duration
	elicitingSent uint64
	// Scratch descriptors only; no payload storage or second packet ledger.
	tx [netbatch.BatchSize]netbatch.Packet
}

func New(io IO, initialRTT, maxAckDelay time.Duration, settings congestion.Settings) (*Engine, error) {
	if io == nil {
		return nil, errors.New("transport requires packet IO")
	}
	r, err := recovery.NewControlled(initialRTT, maxAckDelay, settings)
	if err != nil {
		return nil, err
	}
	return &Engine{io: io, rec: r}, nil
}
func NewUDP(c *net.UDPConn, gso, gro bool, initialRTT, maxAckDelay time.Duration, settings congestion.Settings) (*Engine, *netbatch.Batch, bool, error) {
	if c == nil {
		return nil, nil, false, errors.New("transport requires UDP socket")
	}
	b, enabled, err := netbatch.New(c, gso, gro)
	if err != nil {
		return nil, nil, false, err
	}
	e, err := New(b, initialRTT, maxAckDelay, settings)
	return e, b, enabled, err
}
func (e *Engine) Flight() uint64                              { return e.rec.Flight }
func (e *Engine) Window() uint64                              { return e.rec.Controller().Window() }
func (e *Engine) Pacing() congestion.Pacing                   { return e.rec.Controller().PacingConfig() }
func (e *Engine) RTT() recovery.RTT                           { return e.rec.RTT }
func (e *Engine) DeliveryRate() uint64                        { return e.rec.Rate.Rate }
func (e *Engine) NextNumber(sp recovery.Space) (uint64, bool) { return e.rec.NextNumber(sp) }
func (e *Engine) MarkAppLimited()                             { e.rec.Rate.MarkAppLimited(e.rec.Flight) }

// Datagram contains one already protected QUIC packet. Coalesced long-header
// packets are not supported by this layer yet. Size and Sent are filled from
// the accepted datagram and batch timestamp, not taken from caller metadata.
// Callers retain the unsent suffix (including packet numbers and ciphertext).
type Datagram struct {
	UDP   netbatch.Packet
	Space recovery.Space
	Meta  recovery.Packet
}

type Blocked uint8

const (
	NotBlocked Blocked = iota
	CongestionWindow
	PacingDeadline
	BatchQuantum
	SocketBackpressure
	AmplificationBlocked
)

type SendResult struct {
	Accepted int
	Blocked  Blocked
}

// Send transmits the longest permitted prefix, with one timestamp per batch.
// ACK-only packets do not consume CWND or pacing budget, but ordering is never
// changed. Probe bypass is explicit and limited to the caller's PTO probes.
// The connection layer must enforce anti-amplification and frame legality.
func (e *Engine) Send(now time.Duration, packets []Datagram) (SendResult, error) {
	return e.send(now, packets, false)
}
func (e *Engine) SendProbe(now time.Duration, packets []Datagram) (SendResult, error) {
	// QUIC PTO allows up to two probe datagrams. Caller owns the PTO policy.
	if len(packets) > 2 {
		return SendResult{}, recovery.ErrState
	}
	for _, p := range packets {
		if !p.Meta.AckEliciting || !p.Meta.InFlight {
			return SendResult{}, recovery.ErrState
		}
	}
	return e.send(now, packets, true)
}
func (e *Engine) send(now time.Duration, packets []Datagram, probe bool) (SendResult, error) {
	var result SendResult
	if now < 0 || now == recovery.NoTime {
		return result, recovery.ErrState
	}
	if len(packets) == 0 {
		return result, nil
	}
	c := e.rec.Controller()
	pace := c.PacingConfig()
	flight := e.rec.Flight
	var next [3]uint64
	var known [3]bool
	var bytes, wireBytes uint64
	var marked uint64
	n := 0
	defer clear(e.tx[:])
	// Check pacing only on in-flight traffic. ACK-only packets bypass it.
	ready := false
	for i := 0; i < len(packets) && i < len(e.tx); i++ {
		d := packets[i]
		sp := d.Space
		p := d.Meta
		if sp > recovery.Application || len(d.UDP.Data) == 0 || len(d.UDP.Data) > 65507 {
			return SendResult{}, recovery.ErrState
		}
		p.Sent = now
		p.Size = uint64(len(d.UDP.Data))
		if !known[sp] {
			var ok bool
			next[sp], ok = e.rec.NextNumber(sp)
			if !ok {
				return SendResult{}, recovery.ErrState
			}
			known[sp] = true
		}
		if err := e.rec.ValidateSend(sp, p, next[sp], flight); err != nil {
			return SendResult{}, err
		}
		if e.amp != nil && !e.amp.permits(wireBytes, p.Size) {
			result.Blocked = AmplificationBlocked
			break
		}
		if p.InFlight && !probe {
			if p.Size > c.Available(flight) {
				c.MarkCWNDLimited()
				result.Blocked = CongestionWindow
				break
			}
			if !ready {
				if at, ok := e.pacer.Deadline(); ok && now < at {
					result.Blocked = PacingDeadline
					break
				}
				ready = true
			}
			// Always permit one valid packet if quantum is smaller after path change.
			if bytes != 0 && (bytes >= pace.Quantum || p.Size > pace.Quantum-bytes) {
				result.Blocked = BatchQuantum
				break
			}
		}
		if p.InFlight {
			flight += p.Size
			bytes += p.Size
		}
		wireBytes += p.Size
		next[sp]++
		e.tx[n] = d.UDP
		// The native session tests ECT(0) on ordinary application packets.
		// Neither PMTU nor PTO probes nor ACK-only packets are marked.
		e.tx[n].ECN = 0
		if sp == recovery.Application && p.AckEliciting && !p.PMTUProbe && !probe && e.rec.MarkECT0(marked) {
			e.tx[n].ECN = 2
			marked++
		}
		n++
	}
	if n == 0 {
		return result, nil
	}
	if n < len(packets) && result.Blocked == NotBlocked {
		result.Blocked = BatchQuantum
	}
	accepted, err := e.io.TrySend(e.tx[:n])
	if accepted < 0 || accepted > n {
		return SendResult{}, errors.New("invalid IO accepted count")
	}
	var sentBytes uint64
	for i := 0; i < accepted; i++ {
		d := packets[i]
		p := d.Meta
		p.Size = uint64(len(d.UDP.Data))
		p.Sent = now
		p.ECT0 = e.tx[i].ECN == 2
		if e.amp != nil {
			e.amp.sent += p.Size
		}
		if commitErr := e.rec.Sent(d.Space, p); commitErr != nil {
			return SendResult{Accepted: i}, commitErr
		} // prevalidated
		if p.AckEliciting {
			e.lastEliciting = now
			e.elicitingSent++
		}
		if p.InFlight {
			sentBytes += p.Size
		}
	}
	if sentBytes != 0 {
		// Only accepted in-flight bytes advance the pacing clock. PTO bypasses a
		// pending deadline, but still accounts for the bytes actually transmitted.
		e.pacer.Ready(now)
		e.pacer.Sent(now, sentBytes, c.PacingConfig().Interval)
	}
	result.Accepted = accepted
	if accepted < n {
		result.Blocked = SocketBackpressure
	}
	return result, err
}

// Receive exposes GRO-split borrowed datagrams to the connection packet parser.
// The caller authenticates and decodes them before applying ACK/frame effects.
func (e *Engine) Receive(consume func(netbatch.Packet)) (int, error) { return e.io.TryReceive(consume) }
func (e *Engine) Ack(sp recovery.Space, a wire.AckFrame, now, delay time.Duration, confirmed, validated bool, notify recovery.Notify) (recovery.Result, error) {
	return e.rec.Ack(sp, a, now, delay, confirmed, validated, notify)
}
func (e *Engine) Discard(sp recovery.Space, notify recovery.Notify) error {
	return e.rec.Discard(sp, notify)
}
func (e *Engine) RetireLost(sp recovery.Space, cutoff time.Duration, notify recovery.Notify) error {
	return e.rec.RetireLost(sp, cutoff, notify)
}

// Deadline is the only next-wakeup calculation for pacing/recovery. The
// connection may combine it with ACK, handshake and idle deadlines. A pacing
// deadline is relevant only when there is data to send and CWND is available.
func (e *Engine) Deadline(confirmed, sendPending bool) time.Duration {
	at := e.rec.Timer(confirmed).At
	if sendPending && e.rec.Controller().Available(e.rec.Flight) > 0 {
		if p, ok := e.pacer.Deadline(); ok && p < at {
			at = p
		}
	}
	return at
}

// Timer identifies the recovery action. PTO is returned to the owner, not
// converted to a loss event or an implicit retransmit queue.
func (e *Engine) Timer(confirmed bool) recovery.Timer { return e.rec.Timer(confirmed) }
func (e *Engine) ExpireLoss(now time.Duration, confirmed bool, notify recovery.Notify) (recovery.Result, error) {
	t := e.rec.Timer(confirmed)
	if t.Kind != recovery.LossTimer || now < t.At {
		return recovery.Result{}, recovery.ErrState
	}
	return e.rec.DetectLost(t.Space, now, notify)
}
func (e *Engine) ProbeScheduled() { e.rec.ProbeSent() }
