// Package handshake bridges Go TLS 1.3 and QUIC CRYPTO streams. The connection
// event loop owns every object in this package; no concurrent calls are allowed.
package handshake

import (
	"bytes"
	"fmt"
	"mirzaquic/purego/wire"
)

const (
	OriginalDestinationCID         uint64 = 0x00
	MaxIdleTimeout                 uint64 = 0x01
	StatelessResetToken            uint64 = 0x02
	MaxUDPPayloadSize              uint64 = 0x03
	InitialMaxData                 uint64 = 0x04
	InitialMaxStreamDataBidiLocal  uint64 = 0x05
	InitialMaxStreamDataBidiRemote uint64 = 0x06
	InitialMaxStreamDataUni        uint64 = 0x07
	InitialMaxStreamsBidi          uint64 = 0x08
	InitialMaxStreamsUni           uint64 = 0x09
	AckDelayExponent               uint64 = 0x0a
	MaxAckDelay                    uint64 = 0x0b
	DisableActiveMigration         uint64 = 0x0c
	PreferredAddress               uint64 = 0x0d
	ActiveCIDLimit                 uint64 = 0x0e
	InitialSourceCID               uint64 = 0x0f
	RetrySourceCID                 uint64 = 0x10
	MaxDatagramFrameSize           uint64 = 0x20
)

type Parameter struct {
	ID    uint64
	Value []byte
}
type Parameters []Parameter

func UintParameter(id, value uint64) (Parameter, error) {
	b, e := wire.AppendVarint(nil, value)
	return Parameter{id, b}, e
}
func (p Parameters) Get(id uint64) ([]byte, bool) {
	for _, x := range p {
		if x.ID == id {
			return x.Value, true
		}
	}
	return nil, false
}

// Numeric returns the RFC default for an absent recognized numeric parameter.
// Presence of DATAGRAM is indicated by a nonzero MaxDatagramFrameSize.
func (p Parameters) Numeric(id uint64) (uint64, error) {
	if b, ok := p.Get(id); ok {
		v, n, e := wire.ReadVarint(b)
		if e != nil || n != len(b) {
			return 0, wire.ErrInvalid
		}
		return v, nil
	}
	switch id {
	case MaxUDPPayloadSize:
		return 65527, nil
	case AckDelayExponent:
		return 3, nil
	case MaxAckDelay:
		return 25, nil
	case ActiveCIDLimit:
		return 2, nil
	default:
		return 0, nil
	}
}
func ParseParameters(b []byte, server bool) (Parameters, error) {
	var p Parameters
	seen := make(map[uint64]bool)
	for len(b) > 0 {
		id, n, e := wire.ReadVarint(b)
		if e != nil {
			return nil, e
		}
		b = b[n:]
		size, n, e := wire.ReadVarint(b)
		if e != nil {
			return nil, e
		}
		b = b[n:]
		if size > uint64(len(b)) {
			return nil, wire.ErrTruncated
		}
		if seen[id] {
			return nil, fmt.Errorf("duplicate transport parameter %#x", id)
		}
		seen[id] = true
		p = append(p, Parameter{id, bytes.Clone(b[:int(size)])})
		b = b[int(size):]
	}
	if e := p.Validate(server); e != nil {
		return nil, e
	}
	return p, nil
}
func (p Parameters) Marshal(server bool) ([]byte, error) {
	if e := p.Validate(server); e != nil {
		return nil, e
	}
	var b []byte
	for _, x := range p {
		b, _ = wire.AppendVarint(b, x.ID)
		b, _ = wire.AppendVarint(b, uint64(len(x.Value)))
		b = append(b, x.Value...)
	}
	return b, nil
}
func (p Parameters) Validate(server bool) error {
	seen := make(map[uint64]bool)
	for _, x := range p {
		id, b := x.ID, x.Value
		if id > wire.MaxVarint || seen[id] {
			return wire.ErrInvalid
		}
		seen[id] = true
		switch id {
		case OriginalDestinationCID, RetrySourceCID, StatelessResetToken, PreferredAddress:
			if !server {
				return fmt.Errorf("server-only transport parameter %#x", id)
			}
		}
		switch id {
		case OriginalDestinationCID, RetrySourceCID, InitialSourceCID:
			if len(b) > 20 {
				return wire.ErrInvalid
			}
		case StatelessResetToken:
			if len(b) != 16 {
				return wire.ErrInvalid
			}
		case DisableActiveMigration:
			if len(b) != 0 {
				return wire.ErrInvalid
			}
		case PreferredAddress:
			if len(b) < 42 || b[24] < 1 || b[24] > 20 || len(b) != 41+int(b[24]) {
				return wire.ErrInvalid
			}
		case MaxIdleTimeout, MaxUDPPayloadSize, InitialMaxData, InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote, InitialMaxStreamDataUni, InitialMaxStreamsBidi, InitialMaxStreamsUni, AckDelayExponent, MaxAckDelay, ActiveCIDLimit, MaxDatagramFrameSize:
			v, n, e := wire.ReadVarint(b)
			if e != nil || n != len(b) {
				return wire.ErrInvalid
			}
			if id == MaxUDPPayloadSize && v < 1200 || id == AckDelayExponent && v > 20 || id == MaxAckDelay && v >= 1<<14 || id == ActiveCIDLimit && v < 2 || (id == InitialMaxStreamsBidi || id == InitialMaxStreamsUni) && v > 1<<60 {
				return fmt.Errorf("invalid transport parameter %#x", id)
			}
		}
	}
	if !seen[InitialSourceCID] || server && !seen[OriginalDestinationCID] {
		return fmt.Errorf("missing required connection ID parameter")
	}
	return nil
}

// PeerIDs must come from the packet layer, not from TLS parameters. Verify the
// binding before accepting peer settings. Retry is an explicit path decision.
type PeerIDs struct {
	InitialSource, OriginalDestination, RetrySource []byte
	Retried                                         bool
}

func (p Parameters) ValidateIDs(server bool, ids PeerIDs) error {
	match := func(id uint64, want []byte) bool { v, ok := p.Get(id); return ok && bytes.Equal(v, want) }
	if !match(InitialSourceCID, ids.InitialSource) {
		return fmt.Errorf("initial source CID mismatch")
	}
	if server {
		if !match(OriginalDestinationCID, ids.OriginalDestination) {
			return fmt.Errorf("original destination CID mismatch")
		}
		_, has := p.Get(RetrySourceCID)
		if has != ids.Retried || has && !match(RetrySourceCID, ids.RetrySource) {
			return fmt.Errorf("retry source CID mismatch")
		}
	}
	return nil
}
