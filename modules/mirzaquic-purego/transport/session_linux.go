//go:build linux && (amd64 || arm64)

package transport

import (
	"errors"
	"fmt"
	"mirzaquic/purego/handshake"
	"mirzaquic/purego/netbatch"
	"mirzaquic/purego/recovery"
	"mirzaquic/purego/stream"
	"mirzaquic/purego/wire"
	"syscall"
	"time"
)

var ErrStreamLimit = errors.New("quic: stream limit")
var ErrStreamState = errors.New("quic: stream state")
var ErrIdle = errors.New("quic: idle timeout")
var ErrSessionClosed = errors.New("quic: session closed")

// Session owns application stream directions and their negotiated flow credit.
// This staged integration starts AFTER TLS with externally validated path/CIDs.
// All callbacks consume synchronously and must not reenter Session.
type SessionCallbacks struct {
	Data     func(id uint64, b []byte)
	FIN      func(id uint64)
	Reset    func(id, code uint64)
	Stop     func(id, code uint64)
	Datagram func([]byte)
	// PullStreams selects bounded RX storage and explicit ReadStream consumption.
	PullStreams bool
}
type SessionSettings struct {
	Local              handshake.Parameters // exactly the parameters supplied to TLS
	TXBudget, RXBudget *stream.Budget
	Callbacks          SessionCallbacks
	Now                time.Duration
	Confirmed          bool // caller has validated the path and confirmed the TLS handshake
}
type appStream struct {
	tx                             *stream.TX
	rx                             *stream.RX
	rxWindow, rxUnsent, rxConsumed uint64
	rxNotified, stopped, released  bool
	stopReading                    bool
}
type Session struct {
	s                                             *Sender
	server                                        bool
	local, peer                                   handshake.Parameters
	txCredit, rxCredit                            *stream.Credit
	txBudget, rxBudget                            *stream.Budget
	cb                                            SessionCallbacks
	streams                                       map[uint64]*appStream
	nextLocal, peerLimit, localLimit, localUnsent [2]uint64
	rxWindow, rxUnsent, datagramLimit             uint64
	idle, lastActivity                            time.Duration
	sentSinceReceive                              bool
	observedSends                                 uint64
	closed                                        error
}

func numeric(p handshake.Parameters, id uint64) uint64 { v, _ := p.Numeric(id); return v }
func ms(v uint64) time.Duration {
	if v > uint64(recovery.NoTime/time.Millisecond) {
		return recovery.NoTime
	}
	return time.Duration(v) * time.Millisecond
}
func addTime(a, b time.Duration) time.Duration {
	if b >= recovery.NoTime-a {
		return recovery.NoTime
	}
	return a + b
}
func addCredit(a, b uint64) uint64 { return a + min(b, wire.MaxVarint-a) }
func NewSession(s *Sender, c SessionSettings) (*Session, error) {
	if s == nil || s.driver == nil || !s.driver.Done() || !c.Confirmed || len(s.streams) != 0 || s.controlSent != nil || c.TXBudget == nil || c.RXBudget == nil || c.Now < 0 || c.Now == recovery.NoTime {
		return nil, wire.ErrInvalid
	}
	if err := c.Local.Validate(s.r.server); err != nil {
		return nil, err
	}
	peer := s.driver.PeerParameters()
	tx, _ := stream.NewCredit(numeric(peer, handshake.InitialMaxData))
	rx, _ := stream.NewCredit(numeric(c.Local, handshake.InitialMaxData))
	q := &Session{s: s, server: s.r.server, local: c.Local, peer: peer, txCredit: tx, rxCredit: rx, txBudget: c.TXBudget, rxBudget: c.RXBudget, cb: c.Callbacks, streams: make(map[uint64]*appStream), rxWindow: rx.Limit(), rxUnsent: rx.Limit(), datagramLimit: numeric(peer, handshake.MaxDatagramFrameSize), lastActivity: c.Now, observedSends: s.e.elicitingSent}
	for i, id := range []uint64{handshake.InitialMaxStreamsBidi, handshake.InitialMaxStreamsUni} {
		q.peerLimit[i] = numeric(peer, id)
		q.localLimit[i] = numeric(c.Local, id)
		q.localUnsent[i] = q.localLimit[i]
	}
	l, r := ms(numeric(c.Local, handshake.MaxIdleTimeout)), ms(numeric(peer, handshake.MaxIdleTimeout))
	q.idle = l
	if l == 0 || (r > 0 && r < l) {
		q.idle = r
	}
	if err := s.r.SetPeerAckExponent(uint8(numeric(peer, handshake.AckDelayExponent))); err != nil {
		return nil, err
	}
	s.e.rec.MaxAckDelay = ms(numeric(peer, handshake.MaxAckDelay))
	// Clamp the outgoing ceiling to the peer's advertised receive limit.
	// The slab already reserves the configured upper bound.
	limit := int(min(uint64(len(s.slab)/netbatch.BatchSize), numeric(peer, handshake.MaxUDPPayloadSize)))
	if limit < basePayload {
		return nil, wire.ErrInvalid
	}
	s.pmtu.limit = limit
	s.pmtu.confirmed = true
	if s.mtu > limit {
		s.setPathMTU(limit)
	}
	s.controlSent = q.controlAccepted
	return q, nil
}
func (q *Session) localID(id uint64) bool { return (id&1 == 1) == q.server }
func streamKind(id uint64) int            { return int((id >> 1) & 1) }
func (q *Session) makeStream(id uint64) (*appStream, error) {
	local := q.localID(id)
	uni := streamKind(id) == 1
	t := &appStream{}
	if !uni || local {
		param := handshake.InitialMaxStreamDataBidiLocal
		if local {
			param = handshake.InitialMaxStreamDataBidiRemote
		}
		if uni {
			param = handshake.InitialMaxStreamDataUni
		}
		t.tx, _ = stream.NewTX(q.txCredit, q.txBudget, numeric(q.peer, param))
		if err := q.s.RegisterStream(id, t.tx); err != nil {
			return nil, err
		}
	}
	if !uni || !local {
		param := handshake.InitialMaxStreamDataBidiRemote
		if local {
			param = handshake.InitialMaxStreamDataBidiLocal
		}
		if uni {
			param = handshake.InitialMaxStreamDataUni
		}
		t.rxWindow = numeric(q.local, param)
		t.rxUnsent = t.rxWindow
		t.rx, _ = stream.NewRX(q.rxCredit, q.rxBudget, t.rxWindow)
	}
	q.streams[id] = t
	return t, nil
}
func (q *Session) Open(uni bool) (uint64, error) {
	if q.closed != nil {
		return 0, q.closed
	}
	k := 0
	if uni {
		k = 1
	}
	n := q.nextLocal[k]
	if n >= q.peerLimit[k] {
		return 0, ErrStreamLimit
	}
	id := n*4 + uint64(k*2)
	if q.server {
		id++
	}
	if _, err := q.makeStream(id); err != nil {
		return 0, err
	}
	q.nextLocal[k]++
	return id, nil
}

// Lazy allocation for implicitly opened peer streams: no allocation for all
// lower stream IDs just because a high valid ID was received.
func (q *Session) incoming(id uint64, receive bool) (*appStream, error) {
	if id > wire.MaxVarint {
		return nil, wire.ErrInvalid
	}
	local := q.localID(id)
	k := streamKind(id)
	if k == 1 && local == receive {
		return nil, ErrStreamState
	}
	if t := q.streams[id]; t != nil {
		return t, nil
	}
	if local {
		return nil, ErrStreamState
	}
	if id/4 >= q.localLimit[k] {
		return nil, ErrStreamLimit
	}
	return q.makeStream(id)
}
func (q *Session) Available(id uint64) uint64 {
	if t := q.streams[id]; q.closed == nil && t != nil && t.tx != nil {
		return t.tx.Available()
	}
	return 0
}
func (q *Session) Write(id uint64, b []byte, fin bool, release func([]byte)) error {
	if q.closed != nil {
		return q.closed
	}
	t := q.streams[id]
	if t == nil || t.tx == nil || t.released {
		return ErrStreamState
	}
	return t.tx.Commit(b, fin, release)
}
func (q *Session) Reset(id, code uint64) error {
	if q.closed != nil {
		return q.closed
	}
	t := q.streams[id]
	if t == nil || t.tx == nil || code > wire.MaxVarint {
		return ErrStreamState
	}
	if t.tx.Done() {
		return nil
	}
	if err := q.s.queueControl(wire.Frame{Type: wire.FrameResetStream, StreamID: id, ErrorCode: code, FinalSize: t.tx.Sent()}); err != nil {
		return err
	}
	t.tx.Abort()
	return nil
}

// StopReading asks the peer to reset its sending direction. Until a final
// size arrives, bytes still count toward flow credit but are not delivered.
func (q *Session) StopReading(id, code uint64) error {
	if q.closed != nil {
		return q.closed
	}
	t := q.streams[id]
	if t == nil || t.rx == nil || code > wire.MaxVarint {
		return ErrStreamState
	}
	if t.rx.Done() || t.stopReading {
		return nil
	}
	if e := q.s.queueControl(wire.Frame{Type: wire.FrameStopSending, StreamID: id, ErrorCode: code}); e != nil {
		return e
	}
	t.stopReading = true
	if q.cb.PullStreams {
		t.rx.DiscardBuffered()
		if e := q.credit(id, t, t.rx.Offset(), true); e != nil {
			return e
		}
	}
	delete(q.s.controls, controlKey{wire.FrameMaxStreamData, id})
	return nil
}
func (q *Session) credit(id uint64, t *appStream, consumed uint64, finished bool) error {
	if consumed < t.rxConsumed {
		return ErrStreamState
	}
	n := consumed - t.rxConsumed
	t.rxConsumed = consumed
	q.rxUnsent = addCredit(q.rxUnsent, n)
	t.rxUnsent = addCredit(t.rxUnsent, n)
	// ngtcp2 sends updates when window < 4 * (unsent - advertised).
	// Compare without multiplication overflow. No time-based window growth yet.
	if q.rxUnsent-q.rxCredit.Limit() > q.rxWindow/4 {
		if err := q.s.queueControl(wire.Frame{Type: wire.FrameMaxData, Value: q.rxUnsent}); err != nil {
			return err
		}
	}
	if !finished && !t.stopReading && t.rxUnsent-t.rx.Limit() > t.rxWindow/4 {
		if err := q.s.queueControl(wire.Frame{Type: wire.FrameMaxStreamData, StreamID: id, Value: t.rxUnsent}); err != nil {
			return err
		}
	}
	return nil
}
func (q *Session) Handle(sp recovery.Space, f wire.Frame) error {
	if q.closed != nil {
		return q.closed
	}
	switch {
	case f.Type == wire.FramePadding || f.Type == wire.FramePing:
		return nil
	case f.Type == wire.FrameConnectionClose || f.Type == wire.FrameApplicationClose:
		return ErrSessionClosed
	}
	if sp != recovery.Application {
		return ErrProtocol
	}
	switch {
	case f.IsStream():
		t, e := q.incoming(f.StreamID, true)
		if e != nil {
			return e
		}
		if q.cb.PullStreams {
			if t.stopReading {
				e = t.rx.DiscardFrame(f.Offset, f.Data, f.Fin())
			} else {
				e = t.rx.Buffer(f.Offset, f.Data, f.Fin())
			}
		} else {
			e = t.rx.Push(f.Offset, f.Data, f.Fin(), func(b []byte) {
				if q.cb.Data != nil && !t.stopReading {
					q.cb.Data(f.StreamID, b)
				}
			})
		}
		if e != nil {
			return e
		}
		// Reset has already consumed final size, not merely contiguous offset.
		if !t.rxNotified {
			if e = q.credit(f.StreamID, t, t.rx.Offset(), t.rx.Done()); e != nil {
				return e
			}
			if t.rx.Done() {
				t.rxNotified = true
				delete(q.s.controls, controlKey{wire.FrameStopSending, f.StreamID})
				if q.cb.FIN != nil {
					q.cb.FIN(f.StreamID)
				}
			}
		}
		return nil
	case f.Type == wire.FrameResetStream:
		t, e := q.incoming(f.StreamID, true)
		if e != nil {
			return e
		}
		if e = t.rx.Reset(f.FinalSize); e != nil {
			return e
		}
		if !t.rxNotified {
			if e = q.credit(f.StreamID, t, f.FinalSize, true); e != nil {
				return e
			}
			t.rxNotified = true
			delete(q.s.controls, controlKey{wire.FrameStopSending, f.StreamID})
			if q.cb.Reset != nil {
				q.cb.Reset(f.StreamID, f.ErrorCode)
			}
		}
		return nil
	case f.Type == wire.FrameStopSending:
		t, e := q.incoming(f.StreamID, false)
		if e != nil {
			return e
		}
		if t.stopped {
			return nil
		}
		t.stopped = true
		if e = q.Reset(f.StreamID, f.ErrorCode); e != nil {
			return e
		}
		if q.cb.Stop != nil {
			q.cb.Stop(f.StreamID, f.ErrorCode)
		}
		return nil
	case f.Type == wire.FrameMaxData:
		return q.txCredit.Raise(f.Value)
	case f.Type == wire.FrameMaxStreamData:
		t, e := q.incoming(f.StreamID, false)
		if e != nil {
			return e
		}
		return t.tx.Raise(f.Value)
	case f.Type == wire.FrameMaxStreamsBidi || f.Type == wire.FrameMaxStreamsUni:
		if f.Value > 1<<60 {
			return wire.ErrInvalid
		}
		k := int(f.Type - wire.FrameMaxStreamsBidi)
		q.peerLimit[k] = max(q.peerLimit[k], f.Value)
		return nil
	case f.Type == wire.FrameNewToken && !q.server:
		return nil // No future-connection token cache.
	case f.Type == wire.FrameNewConnectionID:
		return q.s.recordPeerCID(f, q.local)
	case f.Type == wire.FrameHandshakeDone && !q.server:
		return nil // repeated HANDSHAKE_DONE after confirmation
	case f.Type == wire.FrameDatagram || f.Type == wire.FrameDatagramLen:
		if q.cb.Datagram != nil {
			q.cb.Datagram(f.Data)
		}
		return nil
	case f.Type == wire.FrameDataBlocked || f.Type == wire.FrameStreamsBlockedBidi || f.Type == wire.FrameStreamsBlockedUni:
		return nil
	case f.Type == wire.FrameStreamDataBlocked:
		_, e := q.incoming(f.StreamID, true)
		return e
	default:
		return fmt.Errorf("session frame %#x: %w", f.Type, wire.ErrUnsupported)
	}
}

// Release retires completed application directions from the sender scheduler;
// keep final-size tombstones to validate late frames. Peer MAX_STREAMS credit
// is returned only once, when the application explicitly releases the stream.
func (q *Session) Release(id uint64) error {
	if q.closed != nil {
		return q.closed
	}
	t := q.streams[id]
	if t == nil {
		return ErrStreamState
	}
	if t.released {
		return nil
	}
	if t.tx != nil && !t.tx.Done() || t.rx != nil && !t.rx.Done() {
		return ErrStreamState
	}
	// RESET_STREAM must be acknowledged before freeing the stream slot.
	if _, ok := q.s.controls[controlKey{wire.FrameResetStream, id}]; ok {
		return ErrStreamState
	}
	t.released = true
	delete(q.s.controls, controlKey{wire.FrameMaxStreamData, id})
	delete(q.s.controls, controlKey{wire.FrameStopSending, id})
	if t.tx != nil {
		delete(q.s.streams, id)
		for i, v := range q.s.order {
			if v == id {
				copy(q.s.order[i:], q.s.order[i+1:])
				q.s.order = q.s.order[:len(q.s.order)-1]
				if q.s.cursor > i {
					q.s.cursor--
				}
				if q.s.cursor >= len(q.s.order) {
					q.s.cursor = 0
				}
				break
			}
		}
	}
	if !q.localID(id) {
		k := streamKind(id)
		if q.localUnsent[k] < 1<<60 {
			q.localUnsent[k]++
			return q.s.queueControl(wire.Frame{Type: wire.FrameMaxStreamsBidi + uint64(k), Value: q.localUnsent[k]})
		}
	}
	return nil
}

// Commit advertised limits only when the socket accepts the control frame.
func (q *Session) controlAccepted(f wire.Frame) {
	switch f.Type {
	case wire.FrameMaxData:
		_ = q.rxCredit.Raise(f.Value)
	case wire.FrameMaxStreamData:
		if t := q.streams[f.StreamID]; t != nil && t.rx != nil {
			_ = t.rx.Raise(f.Value)
		}
	case wire.FrameMaxStreamsBidi, wire.FrameMaxStreamsUni:
		k := int(f.Type - wire.FrameMaxStreamsBidi)
		q.localLimit[k] = max(q.localLimit[k], f.Value)
	}
}
func (q *Session) observeSend() {
	if q.observedSends != q.s.e.elicitingSent {
		q.observedSends = q.s.e.elicitingSent
		if !q.sentSinceReceive {
			q.lastActivity = max(q.lastActivity, q.s.e.lastEliciting)
			q.sentSinceReceive = true
		}
	}
}
func (q *Session) idleDeadline() time.Duration {
	if q.idle == 0 {
		return recovery.NoTime
	}
	pto := q.s.e.rec.RTT.PTO(q.s.e.rec.MaxAckDelay)
	floor := recovery.NoTime
	if pto <= recovery.NoTime/3 {
		floor = 3 * pto
	}
	return addTime(q.lastActivity, max(q.idle, floor))
}
func (q *Session) check(now time.Duration) error {
	if q.closed != nil {
		return q.closed
	}
	if now < q.lastActivity || now == recovery.NoTime {
		return wire.ErrInvalid
	}
	if q.s.driver != nil && q.s.driver.ApplicationKeys() != nil {
		q.s.driver.ApplicationKeys().Expire(now)
	}
	if now >= q.idleDeadline() {
		q.Close(ErrIdle)
		return ErrIdle
	}
	return nil
}
func (q *Session) Receive(now time.Duration) (int, error) {
	if e := q.check(now); e != nil {
		return 0, e
	}
	n, e := q.s.r.Receive(now, true, true, func(p netbatch.Packet) bool { return p.Peer == q.s.peer }, q.s.Notify, q.Handle)
	return q.finishReceive(n, e, now)
}

// receivePacket is used only by the owner after shared-socket CID/path routing.
// The borrowed packet is decrypted and consumed synchronously, never queued.
func (q *Session) receivePacket(p netbatch.Packet, now time.Duration) (int, error) {
	if e := q.check(now); e != nil {
		return 0, e
	}
	if p.Peer != q.s.peer {
		return 0, nil
	}
	n, e := q.s.r.datagramECN(p.Data, p.ECN, now, true, true, q.s.Notify, q.Handle)
	return q.finishReceive(n, e, now)
}
func (q *Session) finishReceive(n int, e error, now time.Duration) (int, error) {
	q.s.applyPathMTU()
	if n > 0 {
		q.lastActivity = now
		q.sentSinceReceive = false
	}
	if e != nil && !wouldBlock(e) {
		q.Close(e)
	}
	return n, e
}

// UpdateKeys is an owner-only operation; the next packet will carry the new phase.
func (q *Session) UpdateKeys(now time.Duration) error {
	if e := q.check(now); e != nil {
		return e
	}
	p := q.s.driver.ApplicationKeys()
	if p == nil {
		return wire.ErrKeyUpdatePending
	}
	next, ok := q.s.e.NextNumber(recovery.Application)
	if !ok {
		return wire.ErrKeyUpdatePending
	}
	return p.Initiate(true, next, now)
}

// Reserve a whole packetization batch before attempting a local update. If an
// ACK is still outstanding, use the remaining allowance, not a premature
// disconnect. Seal enforces the actual hard AEAD limit even for unsent packets.
func (q *Session) ensureKeys(now time.Duration) error {
	p := q.s.driver.ApplicationKeys()
	if p == nil || p.Write().Remaining() > netbatch.BatchSize {
		return nil
	}
	e := q.UpdateKeys(now)
	if errors.Is(e, wire.ErrKeyUpdatePending) {
		return nil
	}
	return e
}
func (q *Session) Flush(now time.Duration) (SendResult, error) {
	if e := q.check(now); e != nil {
		return SendResult{}, e
	}
	if e := q.s.e.rec.RetireExpired(recovery.Application, now, q.s.Notify); e != nil {
		return SendResult{}, e
	}
	if e := q.ensureKeys(now); e != nil {
		return SendResult{}, e
	}
	q.s.applyPathMTU()
	var out SendResult
	var e error
	tm := q.s.e.Timer(true)
	if tm.At <= now {
		if tm.Kind == recovery.LossTimer {
			_, e = q.s.ExpireLoss(now, true)
		} else if tm.Kind == recovery.PTOTimer {
			// Repeated PTO at a larger size may indicate a path black hole.
			if q.s.e.rec.PTOCount >= 2 {
				q.s.fallbackPathMTU()
			}
			out, e = q.s.Probe(now, true)
			out, e = q.s.handlePathSendError(out, e)
			q.observeSend()
			if errors.Is(e, wire.ErrKeyLimit) {
				q.Close(e)
			}
			return out, e
		}
	}
	if e == nil {
		// No extra packet queue: submit a discovery probe through the same Engine.
		// Do not starve ordinary traffic if the larger probe cannot fit CWND.
		if q.s.pmtu.canProbe(q.s.mtu) && q.s.e.rec.Controller().Available(q.s.e.Flight()) >= uint64(q.s.pmtu.candidate(q.s.mtu)) {
			out, e = q.s.sendPathProbe(now)
		}
		if e == nil && out.Accepted == 0 && out.Blocked == NotBlocked {
			out, e = q.s.Flush(now)
		}
		out, e = q.s.handlePathSendError(out, e)
	}
	q.observeSend()
	if errors.Is(e, wire.ErrKeyLimit) {
		q.Close(e)
	}
	return out, e
}

// MaxDatagramSize reports the current maximum application DATAGRAM payload.
// Owner only; it may change with path MTU. Includes neither frame nor QUIC header.
func (q *Session) MaxDatagramSize() int {
	if q.closed != nil || q.datagramLimit == 0 {
		return 0
	}
	limit := min(uint64(q.s.maxPlain(recovery.Application)), q.datagramLimit)
	if limit < 2 {
		return 0
	}
	return max(0, maxFrameData(int(limit), 1))
}
func (q *Session) SendDatagrams(now time.Duration, b [][]byte) (SendResult, error) {
	return q.sendDatagrams(now, b, nil)
}

// SendDatagramParts uses the same keys, pacing, recovery, slab and native I/O
// as SendDatagrams. The application owns the unsent suffix; no hidden queue.
func (q *Session) SendDatagramParts(now time.Duration, b []DatagramParts) (SendResult, error) {
	return q.sendDatagrams(now, nil, b)
}
func (q *Session) sendDatagrams(now time.Duration, b [][]byte, parts []DatagramParts) (SendResult, error) {
	if e := q.check(now); e != nil {
		return SendResult{}, e
	}
	if e := q.ensureKeys(now); e != nil {
		return SendResult{}, e
	}
	q.s.applyPathMTU()
	out, e := q.s.sendDatagrams(now, b, parts, q.datagramLimit)
	// Do not report a rejected application DATAGRAM as accepted. The owner
	// must resize/drop it according to the new payload limit.
	if errors.Is(e, syscall.EMSGSIZE) {
		q.s.fallbackPathMTU()
	}
	q.observeSend()
	if errors.Is(e, wire.ErrKeyLimit) {
		q.Close(e)
	}
	return out, e
}

// Deadline does not create timers. Caller combines socket readiness/application
// wakeup with this deadline. When socket is blocked, wait for writable instead
// of retrying an already expired send timer. No polling interval is imposed.
func (q *Session) Deadline(now time.Duration, blocked Blocked) time.Duration {
	if q.closed != nil {
		return recovery.NoTime
	}
	at := q.idleDeadline()
	if q.s.driver != nil && q.s.driver.ApplicationKeys() != nil {
		at = min(at, q.s.driver.ApplicationKeys().Deadline())
	}
	if blocked == SocketBackpressure {
		return at
	}
	at = min(at, q.s.e.Timer(true).At)
	for i, a := range q.s.r.trackers {
		if a != nil && q.s.keys(recovery.Space(i)) != nil {
			if i == int(recovery.Initial) {
				if q.s.e.Window()-min(q.s.e.Window(), q.s.e.Flight()) < uint64(q.s.mtu) {
					continue
				}
				if p, ok := q.s.e.pacer.Deadline(); ok && p > now {
					at = min(at, max(p, a.Deadline()))
					continue
				}
			}
			at = min(at, a.Deadline())
		}
	}
	probeReady := q.s.pmtu.canProbe(q.s.mtu) && q.s.e.rec.Controller().Available(q.s.e.Flight()) >= uint64(q.s.pmtu.candidate(q.s.mtu))
	if (q.s.Pending() || probeReady) && blocked != CongestionWindow && q.s.e.Flight() < q.s.e.Window() {
		if p, ok := q.s.e.pacer.Deadline(); ok {
			at = min(at, p)
		} else {
			at = min(at, now)
		}
	}
	return at
}

// Close is local resource disposal, not a wire CONNECTION_CLOSE handshake.
// Caller owns UDP socket. No implicit keepalive, goroutine or timer.
func (q *Session) Close(reason error) {
	if q.closed != nil {
		return
	}
	if reason == nil {
		reason = ErrSessionClosed
	}
	q.closed = reason
	for _, t := range q.streams {
		if t.tx != nil {
			t.tx.Abort()
		}
		if t.rx != nil {
			t.rx.Abort()
		}
	}
	for _, t := range q.s.crypto {
		t.tx.Abort()
		t.retry = nil
	}
	clear(q.s.controls)
	clear(q.s.streams)
	q.s.order = nil
	clear(q.streams)
	for i := recovery.Initial; i <= recovery.Application; i++ {
		_ = q.s.r.Discard(i, nil)
	}
	_ = q.s.driver.Close()
	q.s.initial = nil
	q.s.driver = nil
	q.s.r.driver = nil
	q.s.controlSent = nil
	q.s.slab = nil
	q.s.ackScratch = nil
}

// ReadStream is owner-only. It returns ErrBlocked until contiguous data is
// available, and raises receive credit only after the application consumes it.
func (q *Session) ReadStream(id uint64, dst []byte) (int, error) {
	if q.closed != nil {
		return 0, q.closed
	}
	t := q.streams[id]
	if !q.cb.PullStreams || t == nil || t.rx == nil || t.released {
		return 0, ErrStreamState
	}
	if t.stopReading {
		return 0, stream.ErrClosed
	}
	n, e := t.rx.ReadBuffered(dst)
	if n > 0 && !t.rxNotified {
		if x := q.credit(id, t, t.rx.Offset(), t.rx.Done()); x != nil {
			return n, x
		}
		if t.rx.Done() {
			t.rxNotified = true
			delete(q.s.controls, controlKey{wire.FrameStopSending, id})
			if q.cb.FIN != nil {
				q.cb.FIN(id)
			}
		}
	}
	return n, e
}
func (q *Session) WriteAvailable(id uint64) (uint64, error) {
	if q.closed != nil {
		return 0, q.closed
	}
	t := q.streams[id]
	if t == nil || t.tx == nil || t.released {
		return 0, ErrStreamState
	}
	if !t.tx.Writable() {
		return 0, stream.ErrClosed
	}
	return t.tx.Available(), nil
}
