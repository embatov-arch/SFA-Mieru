//go:build linux && (amd64 || arm64)

package transport

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"mirzaquic/purego/handshake"
	"mirzaquic/purego/netbatch"
	"mirzaquic/purego/recovery"
	"mirzaquic/purego/wire"
	"time"
)

// Receiver is the authenticated receive path of a single, already demultiplexed
// QUIC v1 connection. The owner validates the source path and provides keys.
// It does not open sockets, start goroutines or keep a second recovery ledger.
type Receiver struct {
	engine          *Engine
	trackers        [3]*recovery.AckTracker
	keys            [3]*wire.Keys
	cid, initialCID []byte
	server          bool
	peerExponent    uint8
	maxDatagram     uint64
	driver          *handshake.Driver
	failed          error
	authFailures    uint64
	// Optional handshake-only CID/path observation, before frame effects.
	onAuthenticated func(recovery.Space, wire.Header) (accept, validated bool)
}
type ReceiveSettings struct {
	LocalCID, InitialCID         []byte // InitialCID is an additional accepted Initial DCID (server)
	Server                       bool
	AckRanges                    int
	AckDelay                     time.Duration
	AckExponent, PeerAckExponent uint8
	MaxDatagramFrameSize         uint64 // our advertised receive limit; 0 disables DATAGRAM
}

func NewReceiver(e *Engine, s ReceiveSettings) (*Receiver, error) {
	if e == nil || len(s.LocalCID) > 20 || len(s.InitialCID) > 20 || s.PeerAckExponent > 20 || s.MaxDatagramFrameSize > wire.MaxVarint {
		return nil, wire.ErrInvalid
	}
	r := &Receiver{engine: e, cid: bytes.Clone(s.LocalCID), initialCID: bytes.Clone(s.InitialCID), server: s.Server, peerExponent: s.PeerAckExponent, maxDatagram: s.MaxDatagramFrameSize}
	for i := range r.trackers {
		d := s.AckDelay
		if i != int(recovery.Application) {
			d = 0
		}
		a, err := recovery.NewAckTracker(s.AckRanges, d, s.AckExponent)
		if err != nil {
			return nil, err
		}
		r.trackers[i] = a
	}
	return r, nil
}
func (r *Receiver) SetReadKeys(sp recovery.Space, k *wire.Keys) error {
	if sp > recovery.Application {
		return wire.ErrInvalid
	}
	r.keys[sp] = k
	return nil
}

// BindTLS attaches the existing driver. The caller starts TLS and owns outgoing
// CRYPTO retention. Handshake/application read keys are fetched directly from it.
func (r *Receiver) BindTLS(d *handshake.Driver) { r.driver = d }
func (r *Receiver) SetPeerAckExponent(v uint8) error {
	if v > 20 {
		return wire.ErrInvalid
	}
	r.peerExponent = v
	return nil
}
func (r *Receiver) Tracker(sp recovery.Space) *recovery.AckTracker {
	if sp > recovery.Application {
		return nil
	}
	return r.trackers[sp]
}
func (r *Receiver) Deadline(confirmed, sendPending bool) time.Duration {
	at := r.engine.Deadline(confirmed, sendPending)
	for _, a := range r.trackers {
		if a != nil {
			at = min(at, a.Deadline())
		}
	}
	return at
}
func (r *Receiver) Discard(sp recovery.Space, notify recovery.Notify) error {
	if err := r.engine.Discard(sp, notify); err != nil {
		return err
	}
	r.trackers[sp] = nil
	r.keys[sp] = nil
	return nil
}
func level(sp recovery.Space) tls.QUICEncryptionLevel {
	switch sp {
	case recovery.Initial:
		return tls.QUICEncryptionLevelInitial
	case recovery.Handshake:
		return tls.QUICEncryptionLevelHandshake
	default:
		return tls.QUICEncryptionLevelApplication
	}
}
func (r *Receiver) keyRetention() time.Duration {
	p := r.engine.rec.RTT.PTO(r.engine.rec.MaxAckDelay)
	if p > recovery.NoTime/3 {
		return recovery.NoTime
	}
	return 3 * p
}
func (r *Receiver) readKeys(sp recovery.Space) *wire.Keys {
	if r.driver != nil && sp != recovery.Initial {
		return r.driver.ReadKeys(level(sp))
	}
	return r.keys[sp]
}

// FrameHandler consumes borrowed frame data synchronously. An error is fatal
// to this receive path: previously applied frame effects must not be replayed.
// ACK and bound TLS CRYPTO are handled internally, not duplicated in handler.
type FrameHandler func(recovery.Space, wire.Frame) error

var ErrProtocol = errors.New("quic authenticated protocol violation")

func (r *Receiver) legal(sp recovery.Space, f wire.Frame, n int) bool {
	if sp != recovery.Application {
		switch f.Type {
		case wire.FramePadding, wire.FramePing, wire.FrameAck, wire.FrameAckECN, wire.FrameCrypto, wire.FrameConnectionClose:
			return true
		}
		return false
	}
	switch f.Type {
	case wire.FrameHandshakeDone, wire.FrameNewToken:
		return !r.server
	case wire.FrameDatagram, wire.FrameDatagramLen:
		return r.maxDatagram != 0 && uint64(n) <= r.maxDatagram
	}
	return true
}
func ackDelay(v uint64, exp uint8) time.Duration {
	scale := uint64(time.Microsecond) << exp
	if v > uint64(recovery.NoTime)/scale {
		return recovery.NoTime
	}
	return time.Duration(v * scale)
}

// Datagram parses coalesced packets in place. Unauthenticated/corrupt, unknown
// key, wrong CID and duplicate packets are dropped. Authenticated malformed
// packets latch a fatal error for the connection owner to close. No automatic
// path validation, Retry, 0-RTT or version negotiation yet.
func (r *Receiver) Datagram(data []byte, now time.Duration, confirmed, validated bool, notify recovery.Notify, handle FrameHandler) (int, error) {
	return r.datagramECN(data, 0, now, confirmed, validated, notify, handle)
}
func (r *Receiver) datagramECN(data []byte, ecn uint8, now time.Duration, confirmed, validated bool, notify recovery.Notify, handle FrameHandler) (int, error) {
	if r.failed != nil {
		return 0, r.failed
	}
	if now < 0 || now == recovery.NoTime || handle == nil {
		return 0, wire.ErrInvalid
	}
	count := 0
	datagramLen := len(data)
	for len(data) > 0 {
		h, e := wire.ParseHeader(data, len(r.cid))
		if e != nil {
			return count, nil
		}
		b := data[:h.End:h.End]
		data = data[h.End:]
		var sp recovery.Space
		switch h.Kind {
		case wire.Initial:
			if r.server && datagramLen < 1200 {
				continue
			}
			sp = recovery.Initial
		case wire.Handshake:
			sp = recovery.Handshake
		case wire.Short:
			sp = recovery.Application
		default:
			continue
		}
		if !bytes.Equal(h.DCID, r.cid) && !(sp == recovery.Initial && r.server && len(r.initialCID) > 0 && bytes.Equal(h.DCID, r.initialCID)) {
			continue
		}
		a := r.trackers[sp]
		if a == nil || b[0]&0x40 == 0 {
			continue
		}
		k := r.readKeys(sp)
		if k == nil {
			continue
		}
		var plain []byte
		var pn, gen uint64
		var phases *wire.KeyPhases
		if sp == recovery.Application && r.driver != nil {
			phases = r.driver.ApplicationKeys()
		}
		if phases != nil {
			next, ok := r.engine.NextNumber(recovery.Application)
			if !ok {
				continue
			}
			plain, pn, gen, e = phases.Open(b, h.PNOffset, a.Largest(), now, r.keyRetention(), next)
		} else {
			plain, pn, e = k.Open(b, h.PNOffset, a.Largest())
		}
		if e != nil {
			if errors.Is(e, wire.ErrAuthenticatedHeader) {
				r.failed = ErrProtocol
				return count, r.failed
			}
			if errors.Is(e, wire.ErrKeyUpdate) {
				r.failed = e
				return count, e
			}
			if errors.Is(e, wire.ErrAuthentication) {
				r.authFailures++
				limit := uint64(1 << 52)
				if k.Suite() == wire.ChaCha20Poly1305 || r.driver != nil && r.driver.ApplicationKeys() != nil && r.driver.ApplicationKeys().Read().Suite() == wire.ChaCha20Poly1305 {
					limit = 1 << 36
				}
				if r.authFailures >= limit {
					r.failed = wire.ErrKeyLimit
					return count, r.failed
				}
			}
			continue
		}
		if a.Seen(pn) {
			continue
		}
		if (sp == recovery.Application && (b[0]&0x18 != 0 || phases == nil && b[0]&4 != 0)) || (sp != recovery.Application && b[0]&0x0c != 0) || len(plain) == 0 {
			r.failed = ErrProtocol
			return count, r.failed
		}
		if r.onAuthenticated != nil {
			accept, pathValidated := r.onAuthenticated(sp, h)
			if !accept {
				continue
			}
			validated = validated || pathValidated
		}
		// A single frame parse/dispatch pass. Any authenticated error is
		// terminal; partial effects cannot be replayed as a new packet.
		eliciting := false
		for p := plain; len(p) > 0; {
			f, n, parseErr := wire.ParseFrame(p)
			if parseErr != nil || !r.legal(sp, f, n) {
				r.failed = ErrProtocol
				return count, r.failed
			}
			eliciting = eliciting || f.AckEliciting()
			p = p[n:]
			switch {
			case f.Type == wire.FrameAck || f.Type == wire.FrameAckECN:
				_, e = r.engine.rec.AckECN(sp, f.Ack, f.Type == wire.FrameAckECN, now, ackDelay(f.Ack.Delay, r.peerExponent), confirmed, validated, notify)
				if e == nil && phases != nil {
					e = phases.AckReceived(f.Ack.Largest, gen, now, r.keyRetention())
				}
			case f.Type == wire.FrameCrypto && r.driver != nil:
				e = r.driver.Receive(level(sp), f.Offset, f.Data)
			default:
				e = handle(sp, f)
			}
			if e != nil {
				r.failed = fmt.Errorf("authenticated frame %#x space %d: %w", f.Type, sp, e)
				return count, r.failed
			}
		}
		if _, e = a.RecordECN(pn, now, eliciting, ecn); e != nil {
			r.failed = e
			return count, e
		}
		count++
	}
	return count, nil
}

// Receive drains one netbatch batch. The caller must enforce source-path policy
// using acceptPeer. Packet buffers are borrowed from the existing batch layer.
func (r *Receiver) Receive(now time.Duration, confirmed, validated bool, acceptPeer func(netbatch.Packet) bool, notify recovery.Notify, handle FrameHandler) (int, error) {
	if acceptPeer == nil {
		return 0, wire.ErrInvalid
	}
	if r.failed != nil {
		return 0, r.failed
	}
	count := 0
	var fatal error
	_, ioErr := r.engine.Receive(func(p netbatch.Packet) {
		if fatal != nil || !acceptPeer(p) {
			return
		}
		n, e := r.datagramECN(p.Data, p.ECN, now, confirmed, validated, notify, handle)
		count += n
		fatal = e
	})
	if fatal != nil {
		return count, fatal
	}
	return count, ioErr
}
