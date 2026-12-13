//go:build linux && (amd64 || arm64)

package transport

import (
	"bytes"
	"crypto/tls"
	"mirzaquic/purego/handshake"
	"mirzaquic/purego/netbatch"
	"mirzaquic/purego/recovery"
	"mirzaquic/purego/stream"
	"mirzaquic/purego/wire"
	"net/netip"
	"time"
)

const (
	refCrypto  uint8 = 1
	refStream  uint8 = 2
	refControl uint8 = 3
)

type sendRange struct {
	start, end uint64
	fin        bool
}
type source struct {
	tx      *stream.TX
	fresh   uint64
	finSent bool
	retry   []sendRange // offsets only; bytes remain in TX
}

// Sender packetizes owned STREAM buffers and the TLS driver's CRYPTO output.
// One fixed reusable batch of ciphertext, no second payload retention queue.
// Single owner; do not interleave direct Engine.Send calls with Sender.Flush.
type Sender struct {
	e             *Engine
	r             *Receiver
	driver        *handshake.Driver
	initial       *wire.Keys
	local, remote []byte
	peer          netip.AddrPort
	mtu           int
	pmtu          pathMTU
	crypto        [3]*source
	streams       map[uint64]*source
	order         []uint64
	cursor        int
	slab          []byte
	batch         [netbatch.BatchSize]Datagram
	ackScratch    []byte
	failed        error
	controls      map[controlKey]controlFrame
	controlGen    uint64
	peerCIDs      map[uint64]peerCID
	controlSent   func(wire.Frame)
}
type SendSettings struct {
	LocalCID, RemoteCID []byte
	Peer                netip.AddrPort
	MTU                 int
	CryptoBudget        *stream.Budget
}

func NewSender(e *Engine, r *Receiver, s SendSettings) (*Sender, error) {
	if e == nil || r == nil || r.engine != e || s.MTU < 1200 || s.MTU > 65507 || len(s.LocalCID) > 20 || len(s.RemoteCID) > 20 || s.CryptoBudget == nil {
		return nil, wire.ErrInvalid
	}
	p := &Sender{e: e, r: r, local: bytes.Clone(s.LocalCID), remote: bytes.Clone(s.RemoteCID), peer: s.Peer, mtu: s.MTU, streams: make(map[uint64]*source), slab: make([]byte, s.MTU*netbatch.BatchSize), ackScratch: make([]byte, 0, s.MTU)}
	for i := range p.crypto {
		c, _ := stream.NewCredit(wire.MaxVarint)
		tx, _ := stream.NewTX(c, s.CryptoBudget, wire.MaxVarint)
		p.crypto[i] = &source{tx: tx}
	}
	return p, nil
}
func (s *Sender) BindTLS(d *handshake.Driver) { s.driver = d; s.r.BindTLS(d) }
func (s *Sender) SetInitialKeys(k *wire.Keys) { s.initial = k }

// RemoteCID is supplied by the owner after authenticating the peer's Initial.
func (s *Sender) SetRemoteCID(cid []byte) error {
	if len(cid) > 20 {
		return wire.ErrInvalid
	}
	s.remote = append(s.remote[:0], cid...)
	return nil
}

// EmitCrypto is passed to NewDriver; TLS event data is borrowed, so retain
// exactly one copy in the existing stream.TX ownership mechanism.
func (s *Sender) EmitCrypto(l tls.QUICEncryptionLevel, off uint64, b []byte) error {
	var sp recovery.Space
	switch l {
	case tls.QUICEncryptionLevelInitial:
		sp = recovery.Initial
	case tls.QUICEncryptionLevelHandshake:
		sp = recovery.Handshake
	case tls.QUICEncryptionLevelApplication:
		sp = recovery.Application
	default:
		return wire.ErrInvalid
	}
	t := s.crypto[sp].tx
	if off != t.Sent() {
		return wire.ErrInvalid
	}
	if len(b) == 0 {
		return nil
	}
	return t.Commit(bytes.Clone(b), false, nil)
}

// RegisterStream takes an existing TX; its shared MAX_DATA and storage policy
// are owned by the connection. Commit on TX reserves ownership/flow credit
// before socket submission; fresh cursor advances only for accepted packets.
func (s *Sender) RegisterStream(id uint64, tx *stream.TX) error {
	if id > wire.MaxVarint || tx == nil || tx.Sent() != 0 || s.streams[id] != nil {
		return wire.ErrInvalid
	}
	s.streams[id] = &source{tx: tx}
	s.order = append(s.order, id)
	return nil
}
func (s *Sender) find(sp recovery.Space, f recovery.FrameRef) *source {
	switch f.Kind {
	case refCrypto:
		return s.crypto[sp]
	case refStream:
		return s.streams[f.StreamID]
	}
	return nil
}
func (s *Sender) Notify(ev recovery.Event) {
	s.pmtu.event(s.mtu, ev)
	f := ev.Packet.Frame
	if f.Kind == refControl {
		s.notifyControl(ev)
		return
	}
	t := s.find(ev.Space, f)
	if t == nil {
		return
	}
	switch ev.Kind {
	case recovery.Acked:
		if e := t.tx.Ack(f.Offset, f.Length, f.FIN); e != nil {
			s.failed = e
		}
	case recovery.Lost:
		t.addRetry(sendRange{f.Offset, f.Offset + f.Length, f.FIN})
	}
}

// Merge only overlapping or adjacent ranges. FIN belongs to the stream's
// final offset; a late ACK is filtered against TX before retransmission.
func (t *source) addRetry(v sendRange) {
	if t.tx.Done() || (v.end <= t.tx.Acked() && (!v.fin || !t.tx.FINPending())) {
		return
	}
	i := 0
	for i < len(t.retry) && t.retry[i].end < v.start {
		i++
	}
	j := i
	for j < len(t.retry) && t.retry[j].start <= v.end {
		r := t.retry[j]
		v.start = min(v.start, r.start)
		v.end = max(v.end, r.end)
		v.fin = v.fin || r.fin
		j++
	}
	if i == j {
		t.retry = append(t.retry, sendRange{})
		copy(t.retry[i+1:], t.retry[i:])
	} else {
		copy(t.retry[i+1:], t.retry[j:])
		t.retry = t.retry[:len(t.retry)-(j-i-1)]
	}
	t.retry[i] = v
}
func (t *source) pending() bool {
	return !t.tx.Done() && (len(t.retry) > 0 || t.fresh < t.tx.Sent() || !t.finSent && t.tx.FINPending())
}
func (s *Sender) keys(sp recovery.Space) *wire.Keys {
	if _, ok := s.e.NextNumber(sp); !ok {
		return nil
	}
	if sp == recovery.Initial {
		return s.initial
	}
	if s.driver == nil {
		return nil
	}
	return s.driver.WriteKeys(level(sp))
}
func (s *Sender) Pending() bool {
	for i, t := range s.crypto {
		if s.keys(recovery.Space(i)) != nil && t.pending() {
			return true
		}
	}
	if s.keys(recovery.Application) != nil {
		for _, c := range s.controls {
			if c.pending {
				return true
			}
		}
		for _, id := range s.order {
			if s.streams[id].pending() {
				return true
			}
		}
	}
	return false
}

// maxPlain accounts for the real CID and QUIC length field, rather than a
// fixed payload ceiling. Packet number length is currently four bytes.
func (s *Sender) maxPlain(sp recovery.Space) int {
	return s.maxPlainAt(sp, s.mtu)
}
func (s *Sender) maxPlainAt(sp recovery.Space, mtu int) int {
	kind := wire.Short
	var scid []byte
	if sp != recovery.Application {
		kind = wire.Handshake
		scid = s.local
		if sp == recovery.Initial {
			kind = wire.Initial
		}
	}
	var buf [64]byte
	h, _, _ := wire.AppendHeader(buf[:0], kind, s.remote, scid, nil, 0, 4, mtu)
	n := mtu - len(h) - 16
	// A long-header varint can become shorter when the payload is reduced.
	for {
		h, _, _ = wire.AppendHeader(buf[:0], kind, s.remote, scid, nil, 0, 4, n)
		next := mtu - len(h) - 16
		if next <= n {
			return n
		}
		n = next
	}
}
func maxFrameData(plain, overhead int) int {
	n := plain - overhead - 1
	if n < 0 {
		return 0
	}
	for n+wire.VarintLen(uint64(n))+overhead > plain {
		n--
	}
	return n
}

// framePlainLen matches our packetizer's restricted frame set.
func framePlainLen(f wire.Frame) int {
	n := wire.VarintLen(f.Type)
	switch {
	case f.Type == wire.FrameCrypto:
		n += wire.VarintLen(f.Offset) + wire.VarintLen(uint64(len(f.Data))) + len(f.Data)
	case f.IsStream():
		n += wire.VarintLen(f.StreamID) + wire.VarintLen(f.Offset) + wire.VarintLen(uint64(len(f.Data))) + len(f.Data)
	case f.Type == wire.FrameDatagramLen:
		n += wire.VarintLen(uint64(len(f.Data))) + len(f.Data)
	}
	return n
}
func (s *Sender) headerKind(sp recovery.Space) (wire.Kind, []byte) {
	if sp == recovery.Initial {
		return wire.Initial, s.local
	}
	if sp == recovery.Handshake {
		return wire.Handshake, s.local
	}
	return wire.Short, nil
}
func (s *Sender) plannedSize(sp recovery.Space, plain int) int {
	if sp == recovery.Initial {
		plain = s.maxPlain(sp)
	}
	kind, scid := s.headerKind(sp)
	var buf [64]byte
	h, _, _ := wire.AppendHeader(buf[:0], kind, s.remote, scid, nil, 0, 4, plain)
	return len(h) + plain + 16
}

// Check the existing engine's window and deadline BEFORE sealing packets. No
// new pacing state. Engine.Send still independently validates accepted prefix.
func (s *Sender) batchBlocked(now time.Duration, bytes, packet uint64) Blocked {
	c := s.e.rec.Controller()
	available := c.Available(s.e.Flight())
	if bytes > available || packet > available-bytes {
		c.MarkCWNDLimited()
		return CongestionWindow
	}
	if at, ok := s.e.pacer.Deadline(); ok && now < at {
		return PacingDeadline
	}
	q := c.PacingConfig().Quantum
	if bytes != 0 && (bytes >= q || packet > q-bytes) {
		return BatchQuantum
	}
	return NotBlocked
}

// Header is written directly into the packet slab, followed by its frames.
// Initial datagrams are padded to the largest encodable length within MTU.
func (s *Sender) packet(sp recovery.Space, pn uint64, b []byte, frame wire.Frame, ack []byte) (Datagram, error) {
	return s.packetAt(sp, pn, b, frame, ack, s.mtu, sp == recovery.Initial)
}
func (s *Sender) packetAt(sp recovery.Space, pn uint64, b []byte, frame wire.Frame, ack []byte, mtu int, pad bool) (Datagram, error) {
	return s.packetAtParts(sp, pn, b, frame, ack, nil, mtu, pad)
}

// A protocol prefix and a borrowed payload go directly into the existing
// ciphertext slab. There is no concatenation buffer or additional packetizer.
func (s *Sender) packetAtParts(sp recovery.Space, pn uint64, b []byte, frame wire.Frame, ack, prefix []byte, mtu int, pad bool) (Datagram, error) {
	var d Datagram
	k := s.keys(sp)
	if k == nil {
		return d, wire.ErrInvalid
	}
	kind, scid := s.headerKind(sp)
	n := len(ack)
	if len(prefix) != 0 {
		if sp != recovery.Application || frame.Type != wire.FrameDatagramLen || len(ack) != 0 || len(prefix) > mtu || len(frame.Data) > mtu-len(prefix) {
			return d, wire.ErrInvalid
		}
		size := len(prefix) + len(frame.Data)
		n = 1 + wire.VarintLen(uint64(size)) + size
	} else if n == 0 {
		n = framePlainLen(frame)
	}
	plain := n
	if pad {
		plain = s.maxPlainAt(sp, mtu)
	}
	if plain < n {
		return d, wire.ErrTruncated
	}

	b, off, err := wire.AppendHeader(b[:0], kind, s.remote, scid, nil, pn, 4, plain)
	if err != nil || len(b)+plain+16 > mtu {
		return d, wire.ErrTruncated
	}
	if len(ack) > 0 {
		b = append(b, ack...)
	} else if len(prefix) != 0 {
		b, err = wire.AppendVarint(b, wire.FrameDatagramLen)
		if err != nil {
			return d, err
		}
		b, err = wire.AppendVarint(b, uint64(len(prefix)+len(frame.Data)))
		if err != nil {
			return d, err
		}
		b = append(b, prefix...)
		b = append(b, frame.Data...)
	} else {
		b, err = wire.AppendFrame(b, frame)
		if err != nil {
			return d, err
		}
	}
	padding := plain - n
	if padding > 0 {
		b = b[:len(b)+padding]
		clear(b[len(b)-padding:])
	}
	if sp == recovery.Application && s.driver != nil && s.driver.ApplicationKeys() != nil {
		b, err = s.driver.ApplicationKeys().Seal(b, off, pn)
	} else {
		b, err = k.Seal(b, off, pn)
	}
	if err != nil {
		return d, err
	}
	eliciting := len(ack) == 0 && frame.AckEliciting()
	d = Datagram{UDP: netbatch.Packet{Data: b, Peer: s.peer}, Space: sp, Meta: recovery.Packet{Number: pn, AckEliciting: eliciting, InFlight: eliciting || padding > 0}}
	return d, nil
}

// Flush sends due ACKs first, then one source's batch. Round-robin STREAM
// selection; retransmission ranges take priority within each source.
// Caller owns path validation/anti-amplification and calls on writable/deadline.
func (s *Sender) Flush(now time.Duration) (SendResult, error) {
	if s.failed != nil {
		return SendResult{}, s.failed
	}
	for i := recovery.Initial; i <= recovery.Application; i++ {
		a := s.r.Tracker(i)
		if a == nil || s.keys(i) == nil || a.Deadline() > now {
			continue
		}
		pn, ok := s.e.NextNumber(i)
		if !ok {
			continue
		}
		b, tok, err := a.AppendACK(s.ackScratch[:0], now, s.maxPlain(i), false, i == recovery.Application)
		if err != nil {
			return SendResult{}, err
		}
		if len(b) == 0 {
			continue
		}
		d, err := s.packet(i, pn, s.slab[:s.mtu:s.mtu], wire.Frame{}, b)
		if err != nil {
			return SendResult{}, err
		}
		out, err := s.e.Send(now, []Datagram{d})
		if out.Accepted == 1 {
			if a.Commit(tok) && i == recovery.Application && s.driver != nil && s.driver.ApplicationKeys() != nil {
				s.driver.ApplicationKeys().AckSent(uint64(a.Largest()))
			}
		}
		return out, err
	}
	for i := recovery.Initial; i <= recovery.Application; i++ {
		if s.keys(i) != nil && s.crypto[i].pending() {
			return s.flushSource(now, i, refCrypto, 0, s.crypto[i])
		}
	}
	if s.keys(recovery.Application) != nil {
		for key, c := range s.controls {
			if c.pending {
				return s.flushControl(now, key, c, false)
			}
		}
		for range s.order {
			id := s.order[s.cursor]
			s.cursor = (s.cursor + 1) % len(s.order)
			t := s.streams[id]
			if t.pending() {
				return s.flushSource(now, recovery.Application, refStream, id, t)
			}
		}
	}
	return SendResult{}, nil
}
func (s *Sender) flushSource(now time.Duration, sp recovery.Space, kind uint8, id uint64, t *source) (SendResult, error) {
	defer clear(s.batch[:])
	pn, ok := s.e.NextNumber(sp)
	if !ok {
		return SendResult{}, wire.ErrInvalid
	}
	retry := len(t.retry) > 0
	start, end, fin := t.fresh, t.tx.Sent(), t.tx.FINPending() && !t.finSent
	if retry {
		r := t.retry[0]
		start, end, fin = r.start, r.end, r.fin && t.tx.FINPending()
	}
	n := 0
	var prepared uint64
	blocked := NotBlocked
	plain := s.maxPlain(sp)
	pos := start
	for n < len(s.batch) {
		if n > 0 && s.keys(sp).Remaining() == 0 {
			break
		}
		off, data, err := t.tx.Unacked(pos, end)
		if err != nil {
			return SendResult{}, err
		}
		overhead := 1 + wire.VarintLen(off)
		if kind == refStream {
			overhead += wire.VarintLen(id)
		}
		maxData := maxFrameData(plain, overhead)
		if len(data) > maxData {
			data = data[:maxData]
		}
		next := off + uint64(len(data))
		last := fin && next == end
		if len(data) == 0 && !last {
			break
		}
		f := wire.Frame{Offset: off, Data: data}
		if kind == refCrypto {
			f.Type = wire.FrameCrypto
		} else {
			f.Type = wire.FrameStream | 6
			f.StreamID = id
			if last {
				f.Type |= 1
			}
		}
		size := uint64(s.plannedSize(sp, framePlainLen(f)))
		blocked = s.batchBlocked(now, prepared, size)
		if blocked != NotBlocked {
			break
		}
		prepared += size
		d, err := s.packet(sp, pn+uint64(n), s.slab[n*s.mtu:(n+1)*s.mtu:(n+1)*s.mtu], f, nil)
		if err != nil {
			return SendResult{}, err
		}
		d.Meta.Frame = recovery.FrameRef{Kind: kind, StreamID: id, Offset: off, Length: uint64(len(data)), FIN: last}
		s.batch[n] = d
		n++
		pos = next
		if pos == end {
			break
		}
	}
	if n == 0 {
		if blocked != NotBlocked {
			return SendResult{Blocked: blocked}, nil
		}
		if retry {
			t.retry = t.retry[1:]
		} else {
			t.fresh = end
		}
		return SendResult{}, nil
	}
	out, err := s.e.Send(now, s.batch[:n])
	if out.Accepted == n && out.Blocked == NotBlocked {
		out.Blocked = blocked
	}
	if out.Accepted > 0 {
		f := s.batch[out.Accepted-1].Meta.Frame
		next := f.Offset + f.Length
		if retry {
			if next == end {
				t.retry = t.retry[1:]
			} else {
				t.retry[0].start = next
			}
		} else {
			t.fresh = next
			if f.FIN {
				t.finSent = true
			}
		}
	}
	return out, err
}

// SendDatagram is synchronous and never retained or retried. Peer limit is
// supplied by the owner after transport-parameter negotiation.
func (s *Sender) SendDatagram(now time.Duration, b []byte, peerLimit uint64) (SendResult, error) {
	return s.SendDatagrams(now, [][]byte{b}, peerLimit)
}

// SendDatagrams borrows input until return; only the accepted prefix is sent.
// Loss never queues a DATAGRAM for retransmission.
// DatagramParts borrows the protocol header and payload until Send returns.
// Only the accepted prefix is sent; no caller memory is retained.
type DatagramParts struct{ Header, Payload []byte }

func (s *Sender) SendDatagrams(now time.Duration, data [][]byte, peerLimit uint64) (SendResult, error) {
	return s.sendDatagrams(now, data, nil, peerLimit)
}
func (s *Sender) SendDatagramParts(now time.Duration, parts []DatagramParts, peerLimit uint64) (SendResult, error) {
	return s.sendDatagrams(now, nil, parts, peerLimit)
}
func (s *Sender) sendDatagrams(now time.Duration, data [][]byte, parts []DatagramParts, peerLimit uint64) (SendResult, error) {
	count := len(data)
	if parts != nil {
		count = len(parts)
	}
	if s.failed != nil {
		return SendResult{}, s.failed
	}
	if count == 0 {
		return SendResult{}, nil
	}
	if s.keys(recovery.Application) == nil || peerLimit == 0 {
		return SendResult{}, wire.ErrInvalid
	}
	defer clear(s.batch[:])
	pn, ok := s.e.NextNumber(recovery.Application)
	if !ok {
		return SendResult{}, wire.ErrInvalid
	}
	n := min(count, len(s.batch))
	limit := s.maxPlain(recovery.Application)
	var prepared uint64
	blocked := NotBlocked
	for i := 0; i < n; i++ {
		var prefix, b []byte
		if parts != nil {
			prefix, b = parts[i].Header, parts[i].Payload
		} else {
			b = data[i]
		}
		if i > 0 && s.keys(recovery.Application).Remaining() == 0 {
			n = i
			blocked = BatchQuantum
			break
		}
		if len(prefix) > limit || len(b) > limit-len(prefix) {
			return SendResult{}, wire.ErrInvalid
		}
		payload := len(prefix) + len(b)
		size := 1 + wire.VarintLen(uint64(payload)) + payload
		if size > limit || uint64(size) > peerLimit {
			return SendResult{}, wire.ErrInvalid
		}
		wireSize := uint64(s.plannedSize(recovery.Application, size))
		blocked = s.batchBlocked(now, prepared, wireSize)
		if blocked != NotBlocked {
			n = i
			break
		}
		prepared += wireSize
		d, err := s.packetAtParts(recovery.Application, pn+uint64(i), s.slab[i*s.mtu:(i+1)*s.mtu:(i+1)*s.mtu], wire.Frame{Type: wire.FrameDatagramLen, Data: b}, nil, prefix, s.mtu, false)
		if err != nil {
			return SendResult{}, err
		}
		s.batch[i] = d
	}
	if n == 0 {
		return SendResult{Blocked: blocked}, nil
	}
	out, err := s.e.Send(now, s.batch[:n])
	if out.Accepted == n && n < count && out.Blocked == NotBlocked {
		out.Blocked = blocked
		if blocked == NotBlocked {
			out.Blocked = BatchQuantum
		}
	}
	return out, err
}

// Probe sends one ACK-eliciting datagram on PTO, using the original retained
// reliable data if possible. It does not declare the original packet lost.
// A DATAGRAM-only outstanding packet results in PING, never DATAGRAM replay.
func (s *Sender) Probe(now time.Duration, confirmed bool) (SendResult, error) {
	if s.failed != nil {
		return SendResult{}, s.failed
	}
	timer := s.e.Timer(confirmed)
	if timer.Kind != recovery.PTOTimer || now < timer.At {
		return SendResult{}, recovery.ErrState
	}
	return s.probeAt(now, timer)
}

func (s *Sender) probeAt(now time.Duration, timer recovery.Timer) (SendResult, error) {
	sp := timer.Space
	pn, ok := s.e.NextNumber(sp)
	if !ok || s.keys(sp) == nil {
		return SendResult{}, wire.ErrInvalid
	}
	frame := wire.Frame{Type: wire.FramePing}
	var ref recovery.FrameRef
	if p, ok := s.e.rec.ProbeCandidate(sp); ok {
		r := p.Frame
		if r.Kind == refControl {
			key := controlKey{r.Offset, r.StreamID}
			if c, ok := s.controls[key]; ok && c.generation == r.Length {
				return s.flushControl(now, key, c, true)
			}
		}
		if t := s.find(sp, r); t != nil {
			end := r.Offset + r.Length
			off, data, err := t.tx.Unacked(r.Offset, end)
			if err != nil {
				return SendResult{}, err
			}
			overhead := 1 + wire.VarintLen(off)
			if r.Kind == refStream {
				overhead += wire.VarintLen(r.StreamID)
			}
			data = data[:min(len(data), maxFrameData(s.maxPlain(sp), overhead))]
			fin := r.FIN && t.tx.FINPending() && off+uint64(len(data)) == end
			if len(data) > 0 || fin {
				frame = wire.Frame{Type: wire.FrameCrypto, Offset: off, Data: data}
				if r.Kind == refStream {
					frame.Type = wire.FrameStream | 6
					frame.StreamID = r.StreamID
					if fin {
						frame.Type |= 1
					}
				}
				ref = recovery.FrameRef{Kind: r.Kind, StreamID: r.StreamID, Offset: off, Length: uint64(len(data)), FIN: fin}
			}
		}
	}
	d, err := s.packet(sp, pn, s.slab[:s.mtu:s.mtu], frame, nil)
	if err != nil {
		return SendResult{}, err
	}
	d.Meta.Frame = ref
	out, err := s.e.SendProbe(now, []Datagram{d})
	if out.Accepted == 1 {
		s.e.ProbeScheduled()
	}
	return out, err
}

// ExpireLoss drives the existing recovery ledger, not a second timeout queue.
func (s *Sender) ExpireLoss(now time.Duration, confirmed bool) (recovery.Result, error) {
	return s.e.ExpireLoss(now, confirmed, s.Notify)
}

// Discard frees CRYPTO storage only after the owner has discarded the keys.
func (s *Sender) Discard(sp recovery.Space) error {
	if sp >= recovery.Application {
		return wire.ErrInvalid
	}
	if err := s.r.Discard(sp, s.Notify); err != nil {
		return err
	}
	s.crypto[sp].tx.Abort()
	s.crypto[sp].retry = nil
	if sp == recovery.Initial {
		s.initial = nil
	}
	if s.driver != nil {
		s.driver.DiscardLevel(level(sp))
	}
	return nil
}
