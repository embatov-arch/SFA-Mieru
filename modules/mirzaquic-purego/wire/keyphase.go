package wire

import (
	"errors"
	"math"
	"time"
)

var ErrKeyUpdate = errors.New("quic key update protocol error")
var ErrAuthenticatedHeader = errors.New("quic authenticated invalid header")
var ErrKeyUpdatePending = errors.New("quic key update not yet permitted")

const NoKeyDeadline = time.Duration(math.MaxInt64)

// KeyPhases owns the two 1-RTT traffic directions (RFC 9001 section 6).
// Packet numbers are not reset. No packet data or additional timers are owned
// here. The connection supplies its current next committable send number and
// an unbacked-off three-PTO duration. All calls are serialized by its owner.
// Header protection keys are unchanged. Only authenticated packets promote
// read keys; current and next read keys are precomputed, and old read keys
// are retained until their deadline. There is exactly one AEAD open per packet.
type KeyPhases struct {
	read, next, previous, write *Keys
	rxGen, txGen                uint64
	rxSeen, prevSeen            bool
	rxMin, rxMax, prevMax       uint64
	txFirst                     uint64
	txAcked, rxAcked            bool
	prevDeadline, nextUpdate    time.Duration
}

func NewKeyPhases(read, write *Keys) (*KeyPhases, error) {
	if read == nil || write == nil || read == write || read.suite != write.suite {
		return nil, ErrInvalid
	}
	next, e := read.Next()
	if e != nil {
		return nil, e
	}
	return &KeyPhases{read: read, next: next, write: write, rxAcked: true, prevDeadline: NoKeyDeadline}, nil
}
func (p *KeyPhases) Read() *Keys                       { return p.read }
func (p *KeyPhases) Write() *Keys                      { return p.write }
func (p *KeyPhases) Generations() (read, write uint64) { return p.rxGen, p.txGen }
func (p *KeyPhases) Deadline() time.Duration           { return p.prevDeadline }
func keyDeadline(now, retention time.Duration) time.Duration {
	if retention > NoKeyDeadline-now {
		return NoKeyDeadline
	}
	return now + retention
}
func (p *KeyPhases) Expire(now time.Duration) {
	if p.previous != nil && now >= p.prevDeadline {
		p.previous = nil
		p.prevDeadline = NoKeyDeadline
	}
}
func (p *KeyPhases) advanceWrite(nextPN uint64) error {
	next, e := p.write.Next()
	if e != nil {
		return e
	}
	// The previous write key is never used again, even for retransmissions.
	p.write = next
	p.txGen++
	p.txFirst = nextPN
	p.txAcked = false
	return nil
}

// Initiate is only called between batches, after handshake confirmation and
// acknowledgment of the current sending generation. Subsequent local updates
// wait three PTOs after the previous generation was confirmed.
func (p *KeyPhases) Initiate(confirmed bool, nextPN uint64, now time.Duration) error {
	if !confirmed || nextPN > MaxVarint || now < 0 || now == NoKeyDeadline {
		return ErrKeyUpdatePending
	}
	if p.rxGen != p.txGen || !p.txAcked || now < p.nextUpdate {
		return ErrKeyUpdatePending
	}
	return p.advanceWrite(nextPN)
}
func (p *KeyPhases) Seal(packet []byte, off int, pn uint64) ([]byte, error) {
	if len(packet) == 0 || packet[0]&0x80 != 0 || pn < p.txFirst {
		return nil, ErrInvalid
	}
	packet[0] = (packet[0] &^ byte(4)) | byte((p.txGen&1)<<2)
	return p.write.Seal(packet, off, pn)
}

// Open selects a key generation by the unprotected phase bit and packet
// number. Failed authentication never changes generation. An authenticated
// packet using a generation out of order is a KEY_UPDATE_ERROR.
func (p *KeyPhases) Open(packet []byte, off int, largest int64, now, retention time.Duration, nextSend uint64) ([]byte, uint64, uint64, error) {
	if len(packet) == 0 || packet[0]&0x80 != 0 || now < 0 || now == NoKeyDeadline || retention <= 0 || nextSend > MaxVarint {
		return nil, 0, 0, ErrInvalid
	}
	p.Expire(now)
	// A TLS read key can be installed before the matching write key. Adopt
	// the already authenticated packet-number watermark on first use.
	if !p.rxSeen && p.rxGen == 0 && largest >= 0 {
		p.rxSeen = true
		p.rxMin = 0
		p.rxMax = uint64(largest)
	}
	head, pn, e := p.read.unprotectHeader(packet, off, largest)
	if e != nil {
		return nil, 0, 0, e
	}
	phase := uint64(packet[0]>>2) & 1
	k, gen := p.read, p.rxGen
	if phase != p.rxGen&1 {
		if p.rxSeen && pn < p.rxMin && p.previous != nil {
			k, gen = p.previous, p.rxGen-1
		} else {
			k, gen = p.next, p.rxGen+1
		}
	}
	plain, e := k.openPayload(packet, head, pn)
	if e != nil {
		return nil, pn, gen, e
	}
	// Authenticate before declaring a protocol error. Reserved bits are checked
	// before a generation can advance (short header bits 0x18).
	if packet[0]&0x18 != 0 {
		return nil, pn, gen, ErrAuthenticatedHeader
	}
	switch {
	case gen < p.rxGen:
		if pn >= p.rxMin {
			return nil, pn, gen, ErrKeyUpdate
		}
		p.prevMax = max(p.prevMax, pn)
		p.prevSeen = true
	case gen == p.rxGen:
		if p.prevSeen && pn <= p.prevMax {
			return nil, pn, gen, ErrKeyUpdate
		}
		if !p.rxSeen {
			p.rxMin, p.rxMax, p.rxSeen = pn, pn, true
		} else {
			p.rxMin = min(p.rxMin, pn)
			p.rxMax = max(p.rxMax, pn)
		}
	default:
		if (p.rxSeen && pn <= p.rxMax) || (p.prevSeen && pn <= p.prevMax) {
			return nil, pn, gen, ErrKeyUpdate
		}
		if p.txGen == p.rxGen && p.rxGen > 0 && !p.rxAcked {
			return nil, pn, gen, ErrKeyUpdate
		}
		following, e := p.next.Next()
		if e != nil {
			return nil, pn, gen, e
		}
		if p.txGen < gen {
			if e = p.advanceWrite(nextSend); e != nil {
				return nil, pn, gen, e
			}
		}
		p.previous, p.read, p.next = p.read, p.next, following
		// Previous key is retained for decryption only, no further derivation.
		clear(p.previous.secret[:])
		p.prevDeadline = keyDeadline(now, retention)
		p.prevSeen, p.prevMax = p.rxSeen, p.rxMax
		p.rxMin, p.rxMax, p.rxSeen = pn, pn, true
		p.rxGen = gen
		p.rxAcked = false
	}
	return plain, pn, gen, nil
}

// AckReceived must be called only after recovery validates the entire ACK.
// No new packet ledger: every transmitted packet number is consecutive and
// the largest number in an ACK is itself acknowledged. Acknowledgment under
// old peer keys cannot confirm a newer generation.
func (p *KeyPhases) AckReceived(largest, carrierGen uint64, now, retention time.Duration) error {
	if largest < p.txFirst {
		return nil
	}
	if carrierGen < p.txGen {
		return ErrKeyUpdate
	}
	if !p.txAcked {
		p.txAcked = true
		if p.txGen > 0 {
			p.nextUpdate = keyDeadline(now, retention)
		}
	}
	return nil
}

// AckSent is called only after socket acceptance of the ACK-bearing packet.
func (p *KeyPhases) AckSent(largest uint64) {
	if p.rxSeen && largest >= p.rxMin {
		p.rxAcked = true
	}
}
