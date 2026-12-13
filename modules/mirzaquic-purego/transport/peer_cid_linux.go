//go:build linux && (amd64 || arm64)

package transport

import (
	"bytes"
	"fmt"
	"mirzaquic/purego/handshake"
	"mirzaquic/purego/wire"
)

// Inline bounded metadata; no packet retention. The original peer CID remains
// active on this fixed path. Rotation/retirement is a separate protocol step.
type peerCID struct {
	cid   [20]byte
	n     int
	token [16]byte
}

func (s *Sender) recordPeerCID(f wire.Frame, local handshake.Parameters) error {
	if len(s.remote) == 0 || len(f.Data) < 1 || len(f.Data) > 20 || len(f.ResetToken) != 16 || f.RetirePriorTo > f.Value {
		return ErrProtocol
	}
	if f.RetirePriorTo != 0 {
		return fmt.Errorf("CID retirement requested (%d): %w", f.RetirePriorTo, wire.ErrUnsupported)
	}
	var v peerCID
	v.n = len(f.Data)
	copy(v.cid[:], f.Data)
	copy(v.token[:], f.ResetToken)
	if old, ok := s.peerCIDs[f.Value]; ok {
		if old != v {
			return ErrProtocol
		}
		return nil
	}
	if f.Value == 0 { // Sequence zero must agree with the handshake CID.
		if !bytes.Equal(s.remote, f.Data) {
			return ErrProtocol
		}
	} else if bytes.Equal(s.remote, f.Data) {
		return ErrProtocol
	}
	for _, old := range s.peerCIDs {
		if old.n == v.n && old.cid == v.cid {
			return ErrProtocol
		}
	}
	limit, err := local.Numeric(handshake.ActiveCIDLimit)
	if err != nil {
		return err
	}
	count := uint64(len(s.peerCIDs))
	if _, ok := s.peerCIDs[0]; !ok {
		count++
	}
	if f.Value != 0 && count >= limit {
		return fmt.Errorf("peer CID limit %d: %w", limit, ErrProtocol)
	}
	if s.peerCIDs == nil {
		s.peerCIDs = make(map[uint64]peerCID)
	}
	s.peerCIDs[f.Value] = v
	return nil
}
