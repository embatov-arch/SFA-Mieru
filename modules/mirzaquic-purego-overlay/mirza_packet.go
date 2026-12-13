//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package tuic

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"mirzaquic/purego/tuicbridge"
	"mirzaquic/purego/tuicwire"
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

	_, seq, total, index, encoded, data, e := tuicwire.Parse(b)
	if e != nil {
		return
	}
	addr := mirzaDecodeAddress(encoded)
	size := len(data)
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

func (p *mirzaPacketConn) pop(ctx context.Context, wait bool) (*mirzaPacket, error) {
	for {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, net.ErrClosed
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
			return m, nil
		}
		if !wait {
			return nil, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-p.ready:
		}
	}
}
func (p *mirzaPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	ctx, done := p.rd.begin(p.ctx)
	defer done()
	m, e := p.pop(ctx, true)
	if e != nil {
		return 0, nil, mirzaOperationError(ctx, e)
	}
	n := 0
	for _, part := range m.parts {
		n += copy(b[n:], part)
		if n == len(b) {
			break
		}
	}
	p.s.freeUDP(m.charge)
	if p.s.auditEnabled {
		a := &p.s.audit
		a.rxCalls.Add(1)
		a.rxPackets.Add(1)
		a.rxSingles.Add(1)
		a.rxBytes.Add(uint64(n))
	}
	if m.addr.IsDomain() {
		return n, m.addr, nil
	}
	return n, m.addr.UDPAddr(), nil
}
func (p *mirzaPacketConn) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	n, a, e := p.ReadFrom(b.FreeBytes())
	if e != nil {
		return M.Socksaddr{}, e
	}
	b.Truncate(n)
	return M.SocksaddrFromNet(a), nil
}
func mirzaDecodeAddress(b []byte) M.Socksaddr {
	switch b[0] {
	case 1:
		return M.Socksaddr{Addr: netip.AddrFrom4([4]byte(b[1:5])), Port: binary.BigEndian.Uint16(b[5:7])}
	case 2:
		return M.Socksaddr{Addr: netip.AddrFrom16([16]byte(b[1:17])).Unmap(), Port: binary.BigEndian.Uint16(b[17:19])}
	case 0:
		return M.Socksaddr{Fqdn: string(b[2 : len(b)-2]), Port: binary.BigEndian.Uint16(b[len(b)-2:])}
	}
	return M.Socksaddr{}
}
func mirzaEncodeAddress(b []byte, d M.Socksaddr) ([]byte, error) {
	if !d.IsValid() {
		return nil, tuicwire.ErrPacket
	}
	ip := d.Addr.Unmap()
	switch {
	case ip.Is4():
		b = b[:7]
		b[0] = 1
		v := ip.As4()
		copy(b[1:], v[:])
	case ip.Is6() && ip.Zone() == "":
		b = b[:19]
		b[0] = 2
		v := ip.As16()
		copy(b[1:], v[:])
	case d.IsDomain() && len(d.Fqdn) > 0 && len(d.Fqdn) <= 255:
		b = b[:len(d.Fqdn)+4]
		b[0] = 0
		b[1] = byte(len(d.Fqdn))
		copy(b[2:], d.Fqdn)
	default:
		return nil, tuicwire.ErrPacket
	}
	binary.BigEndian.PutUint16(b[len(b)-2:], d.Port)
	return b, nil
}

// Scratch contains addresses and references only. Reuse across associations;
// payload buffers remain with the existing sing caller until WriteBatch returns.
type mirzaBatchScratch struct {
	addr    [64][tuicwire.MaxAddress]byte
	packets [64]tuicbridge.Packet
}

var mirzaBatchPool = sync.Pool{New: func() any { return new(mirzaBatchScratch) }}

func (p *mirzaPacketConn) WriteTo(data []byte, addr net.Addr) (int, error) {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	ctx, done := p.wd.begin(p.ctx)
	defer done()
	x := mirzaBatchPool.Get().(*mirzaBatchScratch)
	defer func() { clear(x.packets[:]); mirzaBatchPool.Put(x) }()
	address, e := mirzaEncodeAddress(x.addr[0][:], M.SocksaddrFromNet(addr))
	if e != nil {
		return 0, e
	}
	p.seq++
	x.packets[0] = tuicbridge.Packet{Association: p.id, Sequence: p.seq, Address: address, Payload: data}
	if p.s.auditEnabled {
		a := &p.s.audit
		a.txCalls.Add(1)
		a.txPackets.Add(1)
		a.txSingles.Add(1)
		a.txBytes.Add(uint64(len(data)))
	}
	r, e := p.s.conn.WriteBatch(ctx, x.packets[:1])
	if p.s.auditEnabled {
		p.s.audit.txAccepted.Add(uint64(r.Completed))
	}
	if e != nil {
		return 0, mirzaOperationError(ctx, e)
	}
	if r.Completed != 1 || r.Partial {
		return 0, io.ErrShortWrite
	}
	return len(data), nil
}
func (p *mirzaPacketConn) WritePacket(b *buf.Buffer, d M.Socksaddr) error {
	defer b.Release()
	_, e := p.WriteTo(b.Bytes(), d)
	return e
}
func (p *mirzaPacketConn) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	// sing PacketBatchWriter owns all input buffers on success and failure.
	defer func() {
		for _, b := range buffers {
			if b != nil {
				b.Release()
			}
		}
	}()
	if len(buffers) != len(destinations) {
		return tuicwire.ErrPacket
	}
	p.wmu.Lock()
	defer p.wmu.Unlock()
	ctx, done := p.wd.begin(p.ctx)
	defer done()
	x := mirzaBatchPool.Get().(*mirzaBatchScratch)
	defer func() { clear(x.packets[:]); mirzaBatchPool.Put(x) }()
	for pos := 0; pos < len(buffers); {
		n := min(len(x.packets), len(buffers)-pos)
		for i := 0; i < n; i++ {
			if buffers[pos+i] == nil {
				return tuicwire.ErrPacket
			}
			a, e := mirzaEncodeAddress(x.addr[i][:], destinations[pos+i])
			if e != nil {
				return e
			}
			p.seq++
			x.packets[i] = tuicbridge.Packet{Association: p.id, Sequence: p.seq, Address: a, Payload: buffers[pos+i].Bytes()}
		}
		if p.s.auditEnabled {
			a := &p.s.audit
			var bytes uint64
			for _, pkt := range x.packets[:n] {
				bytes += uint64(len(pkt.Payload))
			}
			a.txCalls.Add(1)
			a.txPackets.Add(uint64(n))
			a.txBytes.Add(bytes)
			if n == 1 {
				a.txSingles.Add(1)
			}
		}
		r, e := p.s.conn.WriteBatch(ctx, x.packets[:n])
		if p.s.auditEnabled {
			p.s.audit.txAccepted.Add(uint64(r.Completed))
		}
		clear(x.packets[:n])
		if e != nil {
			return mirzaOperationError(ctx, e)
		}
		if r.Completed != n || r.Partial {
			return io.ErrShortWrite
		}
		pos += n
	}
	return nil
}

// The existing association receive storage is consumed in groups. An
// unfragmented packet transfers its owned slice without a second payload copy.
// Headroom or fragment reassembly can require one final copy.
type mirzaReadBatch struct {
	p       *mirzaPacketConn
	options N.ReadWaitOptions
}

func (p *mirzaPacketConn) CreatePacketBatchReadWaiter() (N.PacketBatchReadWaiter, bool) {
	return &mirzaReadBatch{p: p}, true
}
func (r *mirzaReadBatch) InitializeReadWaiter(o N.ReadWaitOptions) bool { r.options = o; return false }
func (r *mirzaReadBatch) WaitReadPackets() ([]*buf.Buffer, []M.Socksaddr, error) {
	p := r.p
	ctx, done := p.rd.begin(p.ctx)
	defer done()
	limit := max(1, min(64, r.options.BatchSize))
	m, e := p.pop(ctx, true)
	if e != nil {
		return nil, nil, mirzaOperationError(ctx, e)
	}
	buffers := make([]*buf.Buffer, 0, limit)
	addresses := make([]M.Socksaddr, 0, limit)
	for m != nil {
		var b *buf.Buffer
		if len(m.parts) == 1 {
			b = r.options.Copy(buf.As(m.parts[0]))
		} else {
			b = r.options.NewBufferSize(m.size)
			for _, part := range m.parts {
				_, _ = b.Write(part)
			}
			r.options.PostReturn(b)
		}
		buffers = append(buffers, b)
		addresses = append(addresses, m.addr)
		p.s.freeUDP(m.charge)
		if len(buffers) == limit {
			break
		}
		m, e = p.pop(ctx, false)
		if e != nil {
			break
		}
	}
	if p.s.auditEnabled {
		a := &p.s.audit
		var bytes uint64
		for _, b := range buffers {
			bytes += uint64(b.Len())
		}
		a.rxCalls.Add(1)
		a.rxPackets.Add(uint64(len(buffers)))
		a.rxBytes.Add(bytes)
		if len(buffers) == 1 {
			a.rxSingles.Add(1)
		}
	}
	return buffers, addresses, nil
}

var _ N.NetPacketConn = (*mirzaPacketConn)(nil)
var _ N.PacketBatchWriter = (*mirzaPacketConn)(nil)
var _ N.PacketBatchReadWaitCreator = (*mirzaPacketConn)(nil)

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
