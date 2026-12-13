//go:build linux && (amd64 || arm64)

package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"mirzaquic/purego/congestion"
	"mirzaquic/purego/handshake"
	"mirzaquic/purego/netbatch"
	"mirzaquic/purego/recovery"
	"mirzaquic/purego/stream"
	"mirzaquic/purego/wire"
	"net"
	"net/netip"
	"time"
)

var ErrHandshakeTimeout = errors.New("quic handshake timeout")

// amplification is the server's pre-validation accounting, not congestion
// control. The engine checks every datagram (including ACK and PTO probes).
type amplification struct {
	received, sent uint64
	validated      bool
}

func (a *amplification) receive(n uint64) { a.received += min(n, math.MaxUint64-a.received) }
func (a *amplification) permits(prepared, n uint64) bool {
	if a.validated {
		return true
	}
	cap := min(a.received, math.MaxUint64/3) * 3
	if a.sent > cap || prepared > cap-a.sent {
		return false
	}
	return n <= cap-a.sent-prepared
}

// EstablishSettings deliberately supports one peer on an unconnected UDP
// socket. Parameters excludes connection IDs, which are generated here. A
// server without Retry is limited by the three-times amplification rule.
// A caller must supply a deadline and memory/window policies; no hidden
// handshake goroutine or polling timer is created.
type EstablishSettings struct {
	TLS                              *tls.Config
	Parameters                       handshake.Parameters
	Congestion                       congestion.Settings
	InitialRTT, Timeout              time.Duration
	MTU, AckRanges                   int
	CryptoWindow                     uint64
	CryptoBudget, TXBudget, RXBudget *stream.Budget
	Callbacks                        SessionCallbacks
	GSO, GRO                         bool
	DisableECN                       bool // disable outgoing ECN validation; reception remains supported
}
type HandshakeInfo struct {
	LocalCID, RemoteCID, OriginalDestinationCID    []byte
	Peer                                           netip.AddrPort
	TLS                                            tls.ConnectionState
	BeforeValidationReceived, BeforeValidationSent uint64
}
type establishing struct {
	s                                     *Sender
	cfg                                   EstablishSettings
	local, original                       []byte
	peer                                  netip.AddrPort
	params                                handshake.Parameters
	server, learned, validated, confirmed bool
	amp                                   amplification
	q                                     *Session
	lastProgress                          time.Duration
}

func randomCID() ([]byte, error) { b := make([]byte, 12); _, e := rand.Read(b); return b, e }
func (c EstablishSettings) validate(server bool) error {
	if c.TLS == nil || c.TLS.InsecureSkipVerify || c.Timeout <= 0 || c.MTU < 1200 || c.MTU > 65507 || c.Congestion.Payload != uint64(c.MTU) || c.AckRanges < 1 || c.CryptoWindow == 0 || c.CryptoWindow > wire.MaxVarint || c.CryptoBudget == nil || c.TXBudget == nil || c.RXBudget == nil {
		return wire.ErrInvalid
	}
	for _, p := range c.Parameters {
		switch p.ID {
		case handshake.InitialSourceCID, handshake.OriginalDestinationCID, handshake.RetrySourceCID, handshake.PreferredAddress, handshake.StatelessResetToken:
			return wire.ErrUnsupported
		}
	}
	p := append(append(handshake.Parameters(nil), c.Parameters...), handshake.Parameter{ID: handshake.InitialSourceCID, Value: []byte("placeholder")})
	if server {
		p = append(p, handshake.Parameter{ID: handshake.OriginalDestinationCID, Value: []byte("placeholder")})
	}
	if err := p.Validate(server); err != nil {
		return err
	}
	if numeric(p, handshake.MaxUDPPayloadSize) < uint64(c.MTU) {
		return wire.ErrInvalid
	}
	return nil
}

// initialCandidate screens malformed/no-CRYPTO Initials before allocating a
// session. Initial keys are public: this is NOT identity or address validation.
// Only the first admission attempt copies one datagram; normal receive is
// unchanged. Retry and address tokens are intentionally not supported yet.
func initialCandidate(b []byte) (wire.Header, bool) {
	if len(b) < 1200 || b[0]&0x40 == 0 {
		return wire.Header{}, false
	}
	h, e := wire.ParseHeader(b, 0)
	if e != nil || h.Kind != wire.Initial || len(h.DCID) < 8 || len(h.Token) != 0 {
		return wire.Header{}, false
	}
	cs, _ := wire.InitialSecrets(h.DCID)
	k, e := wire.NewKeys(wire.AES128GCM, cs)
	if e != nil {
		return wire.Header{}, false
	}
	scratch := bytes.Clone(b[:h.End])
	plain, _, e := k.Open(scratch, h.PNOffset, -1)
	if e != nil || scratch[0]&0x0c != 0 {
		return wire.Header{}, false
	}
	crypto := false
	for len(plain) > 0 {
		f, n, e := wire.ParseFrame(plain)
		if e != nil {
			return wire.Header{}, false
		}
		switch f.Type {
		case wire.FrameCrypto:
			crypto = crypto || len(f.Data) > 0
		case wire.FramePadding, wire.FramePing:
		default:
			return wire.Header{}, false
		}
		plain = plain[n:]
	}
	return h, crypto
}
func (h *establishing) init(ctx context.Context, b *netbatch.Batch, local, original, remote []byte, peer netip.AddrPort, now time.Duration) error {
	h.local, h.original, h.peer = bytes.Clone(local), bytes.Clone(original), peer
	h.params = append(append(handshake.Parameters(nil), h.cfg.Parameters...), handshake.Parameter{ID: handshake.InitialSourceCID, Value: h.local})
	if h.server {
		h.params = append(h.params, handshake.Parameter{ID: handshake.OriginalDestinationCID, Value: h.original})
	}
	cc := h.cfg.Congestion
	cc.Now = now
	cc.Payload = basePayload
	e, err := New(b, h.cfg.InitialRTT, 25*time.Millisecond, cc)
	if err != nil {
		return err
	}
	e.rec.EnableECN(b.ECNEnabled() && !h.cfg.DisableECN)
	r, err := NewReceiver(e, ReceiveSettings{LocalCID: h.local, InitialCID: h.original, Server: h.server, AckRanges: h.cfg.AckRanges, AckDelay: ms(numeric(h.params, handshake.MaxAckDelay)), AckExponent: uint8(numeric(h.params, handshake.AckDelayExponent)), PeerAckExponent: 3, MaxDatagramFrameSize: numeric(h.params, handshake.MaxDatagramFrameSize)})
	if err != nil {
		return err
	}
	s, err := NewSender(e, r, SendSettings{LocalCID: h.local, RemoteCID: remote, Peer: peer, MTU: h.cfg.MTU, CryptoBudget: h.cfg.CryptoBudget})
	if err != nil {
		return err
	}
	h.s = s
	s.setPathMTU(basePayload)
	s.pmtu.enabled = h.cfg.MTU > basePayload
	cs, ss := wire.InitialSecrets(h.original)
	rx, tx := ss, cs
	if h.server {
		rx, tx = cs, ss
		e.amp = &h.amp
		h.learned = true
	}
	kr, err := wire.NewKeys(wire.AES128GCM, rx)
	if err != nil {
		return err
	}
	kw, err := wire.NewKeys(wire.AES128GCM, tx)
	if err != nil {
		return err
	}
	_ = r.SetReadKeys(recovery.Initial, kr)
	s.SetInitialKeys(kw)
	ids := handshake.PeerIDs{OriginalDestination: h.original}
	if h.server {
		ids.InitialSource = bytes.Clone(remote)
	}
	d, err := handshake.NewDriver(h.cfg.TLS, h.server, h.params, ids, h.cfg.CryptoWindow, s.EmitCrypto)
	if err != nil {
		return err
	}
	s.BindTLS(d)
	r.onAuthenticated = h.authenticated
	h.lastProgress = now
	return d.Start(ctx)
}
func (h *establishing) authenticated(sp recovery.Space, p wire.Header) (bool, bool) {
	if sp == recovery.Initial && !h.learned {
		if h.s.driver.BindPeerInitialSource(p.SCID) != nil || h.s.SetRemoteCID(p.SCID) != nil {
			return false, false
		}
		h.learned = true
	}
	if sp != recovery.Application && !bytes.Equal(h.s.remote, p.SCID) {
		return false, false
	}
	if sp == recovery.Handshake && h.server {
		h.validated = true
		h.amp.validated = true
		h.s.e.amp = nil
	}
	return true, h.validated
}
func (h *establishing) handle(sp recovery.Space, f wire.Frame) error {
	switch f.Type {
	case wire.FramePadding, wire.FramePing:
		return nil
	case wire.FrameConnectionClose, wire.FrameApplicationClose:
		return ErrSessionClosed
	case wire.FrameNewToken:
		if h.server || sp != recovery.Application {
			return ErrProtocol
		}
		// Optional future-connection token; no token cache in this transport.
		return nil
	case wire.FrameNewConnectionID:
		if sp != recovery.Application {
			return ErrProtocol
		}
		return h.s.recordPeerCID(f, h.params)
	case wire.FrameHandshakeDone:
		if h.server || sp != recovery.Application || !h.s.driver.Done() {
			return ErrProtocol
		}
		h.confirmed = true
		h.validated = true
		return nil
	}
	if h.q != nil {
		return h.q.Handle(sp, f)
	}
	// The first standalone version expects the peer not to send application
	// frames before HANDSHAKE_DONE. Full early application delivery is pending.
	return fmt.Errorf("handshake frame %#x: %w", f.Type, wire.ErrUnsupported)
}
func (h *establishing) finish(now time.Duration) error {
	if h.q != nil {
		return nil
	}
	if h.server {
		if !h.validated || !h.s.driver.Done() {
			return nil
		}
		h.confirmed = true
	} else if !h.confirmed {
		return nil
	}
	if !h.s.driver.Done() {
		return ErrProtocol
	}
	for _, sp := range []recovery.Space{recovery.Initial, recovery.Handshake} {
		if _, ok := h.s.e.NextNumber(sp); ok {
			if err := h.s.Discard(sp); err != nil {
				return err
			}
		}
	}
	h.s.r.onAuthenticated = nil
	q, err := NewSession(h.s, SessionSettings{Local: h.params, TXBudget: h.cfg.TXBudget, RXBudget: h.cfg.RXBudget, Callbacks: h.cfg.Callbacks, Now: now, Confirmed: true})
	if err != nil {
		return err
	}
	h.q = q
	if h.server {
		return h.s.queueControl(wire.Frame{Type: wire.FrameHandshakeDone})
	}
	return nil
}
func (h *establishing) receive(ctx context.Context, b *netbatch.Batch, now time.Duration) error {
	var fatal error
	_, err := b.TryReceive(func(p netbatch.Packet) {
		if fatal != nil {
			return
		}
		if h.s == nil {
			if !p.Peer.IsValid() {
				return
			}
			head, ok := initialCandidate(p.Data)
			if !ok {
				return
			}
			local, e := randomCID()
			if e != nil {
				fatal = e
				return
			}
			fatal = h.init(ctx, b, local, head.DCID, head.SCID, p.Peer, now)
			if fatal != nil {
				return
			}
		}
		fatal = h.receivePacket(p, now)
	})
	if fatal != nil {
		return fatal
	}
	if wouldBlock(err) {
		return nil
	}
	return err
}

// receivePacket consumes a borrowed datagram on either readiness path.
func (h *establishing) receivePacket(p netbatch.Packet, now time.Duration) error {
	if p.Peer != h.peer {
		return nil
	}
	if h.server && !h.validated {
		h.amp.receive(uint64(len(p.Data)))
	}
	if h.q != nil {
		_, e := h.q.receivePacket(p, now)
		return e
	}
	n, e := h.s.r.datagramECN(p.Data, p.ECN, now, false, h.validated, h.s.Notify, h.handle)
	if e != nil {
		return e
	}
	if n > 0 {
		h.lastProgress = now
	}
	if h.server && h.validated {
		if _, ok := h.s.e.NextNumber(recovery.Initial); ok {
			if e = h.s.Discard(recovery.Initial); e != nil {
				return e
			}
		}
	}
	return h.finish(now)
}
func (h *establishing) info() HandshakeInfo {
	return HandshakeInfo{LocalCID: bytes.Clone(h.local), RemoteCID: bytes.Clone(h.s.remote), OriginalDestinationCID: bytes.Clone(h.original), Peer: h.peer, TLS: h.s.driver.ConnectionState(), BeforeValidationReceived: h.amp.received, BeforeValidationSent: h.amp.sent}
}
func (h *establishing) timer() recovery.Timer {
	t := h.s.e.Timer(false)
	if t.Kind == recovery.NoTimer && !h.server && !h.confirmed {
		sp := recovery.Initial
		if h.s.keys(recovery.Handshake) != nil {
			sp = recovery.Handshake
		}
		if h.s.keys(sp) != nil {
			t, _ = h.s.e.rec.FallbackPTO(sp, h.lastProgress)
		}
	}
	return t
}
func (h *establishing) flush(now time.Duration) (SendResult, error) {
	if h.q != nil {
		return h.q.Flush(now)
	}
	tm := h.timer()
	var out SendResult
	var err error
	before, _ := h.s.e.NextNumber(recovery.Handshake)
	if tm.At <= now && tm.Kind == recovery.PTOTimer {
		out, err = h.s.probeAt(now, tm)
	} else {
		if tm.At <= now && tm.Kind == recovery.LossTimer {
			_, err = h.s.ExpireLoss(now, false)
		}
		if err == nil {
			out, err = h.s.Flush(now)
		}
	}
	after, _ := h.s.e.NextNumber(recovery.Handshake)
	if !h.server && after > before {
		h.lastProgress = now
		if _, ok := h.s.e.NextNumber(recovery.Initial); ok {
			if e := h.s.Discard(recovery.Initial); e != nil {
				return out, e
			}
		}
	}
	if out.Accepted > 0 {
		h.lastProgress = now
	}
	return out, err
}
func (h *establishing) deadline(now, limit time.Duration, block Blocked) time.Duration {
	if h.s == nil || block == SocketBackpressure || block == AmplificationBlocked {
		return limit
	}
	if h.q != nil {
		return min(limit, h.q.Deadline(now, block))
	}
	at := min(limit, h.timer().At)
	for i, a := range h.s.r.trackers {
		sp := recovery.Space(i)
		if a == nil || h.s.keys(sp) == nil {
			continue
		}
		d := a.Deadline()
		if sp == recovery.Initial {
			if h.s.e.Flight() >= h.s.e.Window() || uint64(h.s.mtu) > h.s.e.Window()-h.s.e.Flight() {
				continue
			}
			if p, ok := h.s.e.pacer.Deadline(); ok {
				d = max(d, p)
			}
		}
		at = min(at, d)
	}
	if h.s.Pending() && block != CongestionWindow && h.s.e.Flight() < h.s.e.Window() {
		if p, ok := h.s.e.pacer.Deadline(); ok {
			at = min(at, p)
		} else {
			at = min(at, now)
		}
	}
	return at
}
func (h *establishing) dispose() {
	if h.q != nil {
		h.q.Close(nil)
		return
	}
	if h.s != nil {
		for _, t := range h.s.crypto {
			t.tx.Abort()
		}
		for sp := recovery.Initial; sp <= recovery.Application; sp++ {
			_ = h.s.r.Discard(sp, nil)
		}
		if h.s.driver != nil {
			_ = h.s.driver.Close()
		}
	}
}

// Establish performs a one-peer QUIC v1 handshake on the caller's UDP
// socket. Client supplies the remote address; server passes an invalid one.
// On success the SAME readiness descriptors and Session transfer to Loop.Run.
// Run must be started by the caller to handle application work and any late
// HANDSHAKE_DONE retransmission. All packet I/O uses the existing netbatch.
func Establish(ctx context.Context, socket *net.UDPConn, peer netip.AddrPort, c EstablishSettings, now func() time.Duration) (loop *Loop, info HandshakeInfo, err error) {
	if ctx == nil || socket == nil || socket.RemoteAddr() != nil || now == nil {
		return nil, info, wire.ErrInvalid
	}
	server := !peer.IsValid()
	if err = c.validate(server); err != nil {
		return nil, info, err
	}
	if peer.IsValid() && peer.Addr().Zone() != "" {
		return nil, info, wire.ErrUnsupported
	}
	start := now()
	if start < 0 || start == recovery.NoTime {
		return nil, info, wire.ErrInvalid
	}
	limit := addTime(start, c.Timeout)
	l, e := newReadiness(socket, now)
	if e != nil {
		return nil, info, e
	}
	h := &establishing{cfg: c, server: server}
	success := false
	stop := context.AfterFunc(ctx, func() { _ = l.Wake() })
	defer func() {
		stop()
		if !success {
			h.dispose()
			_ = l.Close()
		}
	}()
	b, _, e := netbatch.New(socket, c.GSO, c.GRO)
	if e != nil {
		return nil, info, e
	}
	b.EnableECN() // optional kernel capability; Not-ECT fallback
	if c.MTU > basePayload {
		if e = b.EnablePMTU(); e != nil {
			return nil, info, e
		}
	}
	if !server {
		local, e := randomCID()
		if e != nil {
			return nil, info, e
		}
		original, e := randomCID()
		if e != nil {
			return nil, info, e
		}
		if e = h.init(ctx, b, local, original, original, peer, start); e != nil {
			return nil, info, e
		}
	}
	readable, blocked := false, false
	block := NotBlocked
	for {
		if e = ctx.Err(); e != nil {
			return nil, info, e
		}
		t := now()
		if t >= limit {
			return nil, info, ErrHandshakeTimeout
		}
		if readable {
			if e = h.receive(ctx, b, t); e != nil {
				return nil, info, e
			}
			readable = false
			if block == AmplificationBlocked {
				block = NotBlocked
			}
		}
		if h.q != nil && !server {
			break
		}
		if h.s != nil && !blocked && block != AmplificationBlocked {
			out, e := h.flush(t)
			if e != nil && !wouldBlock(e) {
				return nil, info, e
			}
			block = out.Blocked
			blocked = wouldBlock(e) || block == SocketBackpressure
		}
		if h.q != nil && server {
			if cf, ok := h.s.controls[controlKey{wire.FrameHandshakeDone, 0}]; !ok || !cf.pending {
				break
			}
		}
		if blocked {
			block = SocketBackpressure
		}
		at := h.deadline(now(), limit, block)
		rd, wr, e := l.wait(at, now(), blocked)
		if e != nil {
			return nil, info, e
		}
		readable = rd
		if wr {
			blocked = false
			block = NotBlocked
		}
	}
	l.q = h.q
	l.ownsUnrunSession = true
	info = h.info()
	success = true
	return l, info, nil
}
