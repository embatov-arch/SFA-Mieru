//go:build with_ngtcp2 && cgo

package tuic

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"

	T "github.com/sagernet/sing-quic/tuic"
	M "github.com/sagernet/sing/common/metadata"
)

// A protocol-required association queue, allocated on demand. No fixed 64
// packet channel. Native slab + demux share the existing datagram budget.
type mirzaPacket struct {
	next              *mirzaPacket
	parts             [][]byte
	total, size, seen int
	addr              M.Socksaddr
	charge            int64
	expires           time.Time
}
type mirzaPacketConn struct {
	s           *mirzaSession
	id          uint16
	ctx         context.Context
	cancel      context.CancelFunc
	mu          sync.Mutex
	closed      bool
	first, last *mirzaPacket
	fragments   map[uint16]*mirzaPacket
	ready       chan struct{}
	rd, wd      mirzaDeadline
	wmu         sync.Mutex
	seq         uint16
	once        sync.Once
}

func (c *mirzaClient) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	s, e := c.acquire(ctx)
	if e != nil {
		return nil, e
	}
	pctx, cancel := context.WithCancel(s.ctx)
	p := &mirzaPacketConn{s: s, ctx: pctx, cancel: cancel, ready: make(chan struct{}, 1), fragments: make(map[uint16]*mirzaPacket)}
	s.mu.Lock()
	if s.packets == nil {
		s.mu.Unlock()
		cancel()
		c.release(s)
		return nil, net.ErrClosed
	}
	// 16-bit association ID is a wire protocol limit, not a wrapper limit.
	for attempts := 0; attempts < 65536; attempts++ {
		id := s.nextID
		s.nextID++
		if _, exists := s.packets[id]; !exists {
			p.id = id
			s.packets[id] = p
			s.mu.Unlock()
			return p, nil
		}
	}
	s.mu.Unlock()
	cancel()
	c.release(s)
	return nil, errors.New("TUIC association IDs exhausted")
}
func (p *mirzaPacketConn) notify() {
	select {
	case p.ready <- struct{}{}:
	default:
	}
}
func (p *mirzaPacketConn) enqueue(m *mirzaPacket) {
	if p.last != nil {
		p.last.next = m
	} else {
		p.first = m
	}
	p.last = m
	p.notify()
}
func (p *mirzaPacketConn) drop() { p.s.udpDrops.Add(1) }
func (p *mirzaPacketConn) input(b []byte) {
	if len(b) < 10 {
		return
	}
	seq := binary.BigEndian.Uint16(b[4:6])
	total, index := int(b[6]), int(b[7])
	size := int(binary.BigEndian.Uint16(b[8:10]))
	if total < 1 || index >= total {
		return
	}
	r := bytes.NewReader(b[10:])
	addr, e := T.AddressSerializer.ReadAddrPort(r)
	if e != nil || r.Len() != size {
		return
	}
	data := b[len(b)-size:]
	if index == 0 && !addr.IsValid() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	now := time.Now()
	for k, m := range p.fragments {
		if !now.Before(m.expires) {
			delete(p.fragments, k)
			p.s.freeUDP(m.charge)
			p.drop()
		}
	}
	if total == 1 {
		charge := int64(256 + size + len(addr.Fqdn))
		if !p.s.reserveUDP(charge) {
			p.drop()
			return
		}
		p.enqueue(&mirzaPacket{parts: [][]byte{bytes.Clone(data)}, total: 1, size: size, seen: 1, addr: addr, charge: charge})
		return
	}
	m := p.fragments[seq]
	if m != nil && m.total != total {
		delete(p.fragments, seq)
		p.s.freeUDP(m.charge)
		m = nil
		p.drop()
	}
	if m == nil {
		charge := int64(256 + 32*total)
		if !p.s.reserveUDP(charge) {
			p.drop()
			return
		}
		m = &mirzaPacket{parts: make([][]byte, total), total: total, charge: charge, expires: now.Add(10 * time.Second)}
		p.fragments[seq] = m
	}
	if m.parts[index] != nil {
		return
	}
	if size > 65535-m.size {
		delete(p.fragments, seq)
		p.s.freeUDP(m.charge)
		p.drop()
		return
	}
	charge := int64(size + len(addr.Fqdn))
	if !p.s.reserveUDP(charge) {
		delete(p.fragments, seq)
		p.s.freeUDP(m.charge)
		p.drop()
		return
	}
	// Empty fragments still get a nonnil slice to track receipt correctly.
	part := make([]byte, size)
	copy(part, data)
	m.parts[index] = part
	m.charge += charge
	m.size += size
	m.seen++
	if index == 0 {
		m.addr = addr
	}
	if m.seen == m.total {
		delete(p.fragments, seq)
		if !m.addr.IsValid() {
			p.s.freeUDP(m.charge)
			p.drop()
			return
		}
		p.enqueue(m)
	}
}
func (p *mirzaPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	ctx, done := p.rd.begin(p.ctx)
	defer done()
	for {
		if e := ctx.Err(); e != nil {
			return 0, nil, mirzaOperationError(ctx, e)
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return 0, nil, net.ErrClosed
		}
		m := p.first
		if m != nil {
			p.first = m.next
			if p.first == nil {
				p.last = nil
			} else {
				p.notify()
			}
		}
		p.mu.Unlock()
		if m != nil {
			n := 0
			for _, part := range m.parts {
				n += copy(b[n:], part)
				if n == len(b) {
					break
				}
			}
			p.s.freeUDP(m.charge)
			if m.addr.IsDomain() {
				return n, m.addr, nil
			}
			return n, m.addr.UDPAddr(), nil
		}
		select {
		case <-ctx.Done():
			return 0, nil, mirzaOperationError(ctx, ctx.Err())
		case <-p.ready:
		}
	}
}
func (p *mirzaPacketConn) WriteTo(data []byte, addr net.Addr) (int, error) {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	ctx, done := p.wd.begin(p.ctx)
	defer done()
	if e := ctx.Err(); e != nil {
		return 0, mirzaOperationError(ctx, e)
	}
	if len(data) > 65535 {
		return 0, errors.New("TUIC UDP payload exceeds protocol limit")
	}
	dst := M.SocksaddrFromNet(addr)
	if !dst.IsValid() {
		return 0, errors.New("invalid UDP address")
	}
	var first, empty bytes.Buffer
	if e := T.AddressSerializer.WriteAddrPort(&first, dst); e != nil {
		return 0, e
	}
	if e := T.AddressSerializer.WriteAddrPort(&empty, M.Socksaddr{}); e != nil {
		return 0, e
	}
	max := p.s.conn.MaxDatagramSize()
	chunk := max - 10 - first.Len()
	if v := max - 10 - empty.Len(); v < chunk {
		chunk = v
	}
	if chunk <= 0 {
		return 0, errors.New("QUIC peer/path has no DATAGRAM capacity")
	}
	total := (len(data) + chunk - 1) / chunk
	if total == 0 {
		total = 1
	}
	if total > 255 {
		return 0, errors.New("TUIC fragment count exceeds wire limit")
	}
	p.seq++
	seq := p.seq
	off := 0
	for i := 0; i < total; i++ {
		n := len(data) - off
		if n > chunk {
			n = chunk
		}
		ab := first.Bytes()
		if i > 0 {
			ab = empty.Bytes()
		}
		b := make([]byte, 10+len(ab)+n)
		b[0] = 5
		b[1] = 2
		binary.BigEndian.PutUint16(b[2:4], p.id)
		binary.BigEndian.PutUint16(b[4:6], seq)
		b[6] = byte(total)
		b[7] = byte(i)
		binary.BigEndian.PutUint16(b[8:10], uint16(n))
		copy(b[10:], ab)
		copy(b[10+len(ab):], data[off:off+n])
		if e := p.s.conn.SendDatagram(ctx, b); e != nil {
			return 0, mirzaOperationError(ctx, e)
		}
		off += n
	}
	return len(data), nil
}
func (p *mirzaPacketConn) closeLocal() {
	p.cancel()
	p.rd.stop()
	p.wd.stop()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	p.closed = true
	for m := p.first; m != nil; m = m.next {
		p.s.freeUDP(m.charge)
	}
	p.first = nil
	p.last = nil
	for _, m := range p.fragments {
		p.s.freeUDP(m.charge)
	}
	p.fragments = nil
}
func (p *mirzaPacketConn) Close() error {
	p.once.Do(func() {
		p.closeLocal()
		p.s.mu.Lock()
		delete(p.s.packets, p.id)
		p.s.mu.Unlock()
		if p.s.active() {
			ctx, cancel := context.WithTimeout(p.s.ctx, 2*time.Second)
			id, e := p.s.conn.Open(ctx, true)
			if e == nil {
				var b [4]byte
				b[0] = 5
				b[1] = 3
				binary.BigEndian.PutUint16(b[2:], p.id)
				if _, e = p.s.conn.Write(ctx, id, b[:]); e == nil {
					e = p.s.conn.CloseWrite(ctx, id)
				}
				if e == nil {
					_ = p.s.conn.Finish(id)
				} else {
					_ = p.s.conn.Abort(id, 0)
				}
			}
			cancel()
		}
		p.s.owner.release(p.s)
	})
	return nil
}
func (p *mirzaPacketConn) LocalAddr() net.Addr                { return p.s.raw.LocalAddr() }
func (p *mirzaPacketConn) SetDeadline(t time.Time) error      { p.rd.set(t); p.wd.set(t); return nil }
func (p *mirzaPacketConn) SetReadDeadline(t time.Time) error  { p.rd.set(t); return nil }
func (p *mirzaPacketConn) SetWriteDeadline(t time.Time) error { p.wd.set(t); return nil }

var _ net.PacketConn = (*mirzaPacketConn)(nil)
