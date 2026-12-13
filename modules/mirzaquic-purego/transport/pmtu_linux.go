//go:build linux && (amd64 || arm64)

package transport

import (
	"errors"
	"mirzaquic/purego/recovery"
	"mirzaquic/purego/wire"
	"syscall"
	"time"
)

const basePayload = 1200
const probeAttempts = 3
const probeResolution = 8

// pathMTU holds one outstanding discovery candidate, not another packet ledger.
// Sender.mtu is the sole current packetization limit. Recovery owns loss/ACK.
// A normal authenticated ACK supplies permission to try a larger probe; there
// is no periodic keepalive, probing goroutine, or independent timer.
type pathMTU struct {
	enabled, confirmed, ready, inFlight, narrow bool
	limit, proposed, failedSize, failures       int
	number                                      uint64
}

func (p *pathMTU) candidate(current int) int {
	if p.limit-current < probeResolution {
		return 0
	}
	if p.narrow {
		return current + (p.limit-current+1)/2
	}
	return min(p.limit, current+max(128, current/4))
}
func (p *pathMTU) canProbe(current int) bool {
	return p.enabled && p.confirmed && p.ready && !p.inFlight && p.proposed == 0 && p.candidate(current) != 0
}
func (p *pathMTU) sent(number uint64) { p.number = number; p.inFlight = true; p.ready = false }
func (p *pathMTU) reject(size int, definitive bool) {
	if p.failedSize != size {
		p.failedSize = size
		p.failures = 0
	}
	p.failures++
	if definitive || p.failures >= probeAttempts {
		p.limit = min(p.limit, size-1)
		p.narrow = true
		// Bisect the interval after a failed candidate.
		p.failures = 0
		p.failedSize = 0
	}
}
func (p *pathMTU) event(current int, ev recovery.Event) {
	if !p.enabled || !p.confirmed || ev.Space != recovery.Application {
		return
	}
	packet := ev.Packet
	if !packet.PMTUProbe {
		if ev.Kind == recovery.Acked && packet.AckEliciting {
			p.ready = true
		}
		return
	}
	if !p.inFlight || packet.Number != p.number {
		return
	}
	switch ev.Kind {
	case recovery.Acked:
		p.inFlight = false
		if int(packet.Size) > current && int(packet.Size) <= p.limit {
			p.proposed = int(packet.Size)
			p.failedSize, p.failures = 0, 0
		}
	case recovery.Lost:
		p.inFlight = false
		p.reject(int(packet.Size), false)
	case recovery.Discarded, recovery.Retired:
		p.inFlight = false
	}
}

func (s *Sender) setPathMTU(size int) {
	// Never allocate or copy a slab on a probe or on ACK. All slices in the
	// sender use the same slab and the current stride.
	s.mtu = size
	if s.e.rec.MaxUDPPayload == uint64(size) {
		return
	}
	s.e.rec.MaxUDPPayload = uint64(size)
	s.e.rec.Controller().SetPayload(uint64(size), s.e.rec.RTT.Smoothed)
}
func (s *Sender) applyPathMTU() {
	if n := s.pmtu.proposed; n > s.mtu {
		s.setPathMTU(n)
	}
	s.pmtu.proposed = 0
}
func (s *Sender) fallbackPathMTU() bool {
	if s.mtu <= basePayload {
		return false
	}
	// Conservative black-hole fallback for this connection. Do not enter a
	// repeated large-probe/fallback cycle on a broken path.
	s.pmtu.limit = basePayload
	s.pmtu.proposed = 0
	s.pmtu.inFlight, s.pmtu.ready = false, false
	s.setPathMTU(basePayload)
	return true
}
func (s *Sender) handlePathSendError(out SendResult, err error) (SendResult, error) {
	if errors.Is(err, syscall.EMSGSIZE) && s.fallbackPathMTU() {
		out.Blocked = BatchQuantum
		return out, nil
	}
	return out, err
}
func (s *Sender) sendPathProbe(now time.Duration) (SendResult, error) {
	size := s.pmtu.candidate(s.mtu)
	pn, ok := s.e.NextNumber(recovery.Application)
	if !ok || size <= s.mtu || size > len(s.slab) {
		return SendResult{}, wire.ErrInvalid
	}
	if b := s.batchBlocked(now, 0, uint64(size)); b != NotBlocked {
		return SendResult{Blocked: b}, nil
	}
	d, err := s.packetAt(recovery.Application, pn, s.slab[:size:size], wire.Frame{Type: wire.FramePing}, nil, size, true)
	if err != nil {
		return SendResult{}, err
	}
	if len(d.UDP.Data) != size {
		return SendResult{}, wire.ErrInvalid
	}
	d.Meta.PMTUProbe = true
	out, err := s.e.Send(now, []Datagram{d})
	if out.Accepted == 1 {
		s.pmtu.sent(pn)
	}
	if out.Accepted == 0 && errors.Is(err, syscall.EMSGSIZE) {
		s.pmtu.reject(size, true)
		s.pmtu.ready = false
		return SendResult{}, nil
	}
	return out, err
}

// PathPayload returns the current maximum UDP payload, including QUIC headers.
func (q *Session) PathPayload() int { return q.s.mtu }
