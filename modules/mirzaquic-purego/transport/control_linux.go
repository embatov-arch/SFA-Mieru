//go:build linux && (amd64 || arm64)

package transport

import (
	"mirzaquic/purego/recovery"
	"mirzaquic/purego/wire"
	"time"
)

// One current value per reliable control frame, not another packet ledger.
// A superseded MAX_* need not be retransmitted; a late ACK cannot clear a newer value.
type controlKey struct{ typ, id uint64 }
type controlFrame struct {
	frame      wire.Frame
	generation uint64
	pending    bool
}

func (s *Sender) queueControl(f wire.Frame) error {
	switch f.Type {
	case wire.FrameMaxData, wire.FrameMaxStreamData, wire.FrameMaxStreamsBidi, wire.FrameMaxStreamsUni, wire.FrameResetStream, wire.FrameStopSending, wire.FrameHandshakeDone:
	default:
		return wire.ErrInvalid
	}
	if s.controls == nil {
		s.controls = make(map[controlKey]controlFrame)
	}
	key := controlKey{f.Type, f.StreamID}
	if old, ok := s.controls[key]; ok && old.frame.Value == f.Value && old.frame.ErrorCode == f.ErrorCode && old.frame.FinalSize == f.FinalSize {
		return nil
	}
	if s.controlGen == wire.MaxVarint {
		return wire.ErrInvalid
	}
	s.controlGen++
	s.controls[key] = controlFrame{f, s.controlGen, true}
	return nil
}
func (s *Sender) notifyControl(ev recovery.Event) {
	f := ev.Packet.Frame
	key := controlKey{f.Offset, f.StreamID}
	c, ok := s.controls[key]
	if !ok || c.generation != f.Length {
		return
	}
	switch ev.Kind {
	case recovery.Acked:
		delete(s.controls, key)
	case recovery.Lost:
		c.pending = true
		s.controls[key] = c
	}
}
func (s *Sender) flushControl(now time.Duration, key controlKey, c controlFrame, probe bool) (SendResult, error) {
	pn, ok := s.e.NextNumber(recovery.Application)
	if !ok || s.keys(recovery.Application) == nil {
		return SendResult{}, wire.ErrInvalid
	}
	// The existing packet encoder must know the control frame's actual length.
	b, err := wire.AppendFrame(s.ackScratch[:0], c.frame)
	if err != nil {
		return SendResult{}, err
	}
	if !probe {
		if blocked := s.batchBlocked(now, 0, uint64(s.plannedSize(recovery.Application, len(b)))); blocked != NotBlocked {
			return SendResult{Blocked: blocked}, nil
		}
	}
	d, err := s.packet(recovery.Application, pn, s.slab[:s.mtu:s.mtu], c.frame, b)
	if err != nil {
		return SendResult{}, err
	}
	// packet() treats preencoded bytes as ACK by default. These frames are eliciting.
	d.Meta.AckEliciting = true
	d.Meta.InFlight = true
	d.Meta.Frame = recovery.FrameRef{Kind: refControl, StreamID: key.id, Offset: key.typ, Length: c.generation}
	var out SendResult
	if probe {
		out, err = s.e.SendProbe(now, []Datagram{d})
	} else {
		out, err = s.e.Send(now, []Datagram{d})
	}
	if out.Accepted == 1 {
		c.pending = false
		s.controls[key] = c
		if s.controlSent != nil {
			s.controlSent(c.frame)
		}
		if probe {
			s.e.ProbeScheduled()
		}
	}
	return out, err
}
