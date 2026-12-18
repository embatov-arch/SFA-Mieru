//go:build linux && with_ngtcp2 && cgo

package tuicnative

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	mq "github.com/shenaba/2s-ui/core/transport/ngtcp2"
)

var traceUDPPacket=os.Getenv("MIRZA_UDP_TRACE")=="1"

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
	id          uint32
	ctx         context.Context
	cancel      context.CancelFunc
	mu          sync.Mutex
	closed      bool
	first, last *mirzaPacket
	fragments   map[uint16]*mirzaPacket // TUIC only
	hy2Rasm     mq.Hysteria2Reassembly
	ready       chan struct{}
	rd, wd      mirzaDeadline
	wmu         sync.Mutex
	seq         uint16
	once        sync.Once
	readWaitOptions N.ReadWaitOptions
}

func (c *mirzaClient) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	s, e := c.acquire(ctx)
	if e != nil {
		return nil, e
	}
	if !s.udpOK {c.release(s);return nil,errors.New("native QUIC peer does not permit UDP")}
	pctx, cancel := context.WithCancel(s.ctx)
	p := &mirzaPacketConn{s: s, ctx: pctx, cancel: cancel, ready: make(chan struct{}, 1)}
	if !c.hysteria2 {p.fragments=make(map[uint16]*mirzaPacket)}
	s.mu.Lock()
	if s.packets == nil {
		s.mu.Unlock()
		cancel()
		c.release(s)
		return nil, net.ErrClosed
	}
	// Hysteria2 requires a unique 32-bit association ID per connection.
	// TUIC v5 uses a 16-bit ID and an explicit Dissociate.
	if c.hysteria2 {
		if s.idExhausted {
			s.mu.Unlock();cancel();c.release(s)
			return nil,errors.New("Hysteria2 association IDs exhausted")
		}
		p.id=s.nextID
		s.nextID++
		if s.nextID==0 {s.idExhausted=true}
		s.packets[p.id]=p
		s.mu.Unlock()
		return p,nil
	}
	// 16-bit association ID is a wire protocol limit, not a wrapper limit.
	for attempts := 0; attempts < 65536; attempts++ {
		id := uint32(uint16(s.nextID))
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
	if traceUDPPacket {fmt.Fprintf(os.Stderr,"UDP_TRACE native.reassembled len=%d parts=%d\n",m.size,len(m.parts))}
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
	var seq uint16
	var total,index int
	var addr M.Socksaddr
	var data []byte
	if p.s.owner.hysteria2 {
		f,err:=parseHY2Packet(b)
		if err!=nil || f.id!=p.id{return}
		if f.total>1 {p.inputHY2Fragments(b,f.addr);return}
		seq,total,index,addr,data=f.seq,f.total,f.index,f.addr,f.data
	} else {
		if len(b)<10{return}
		seq=binary.BigEndian.Uint16(b[4:6])
		total,index=int(b[6]),int(b[7])
		size:=int(binary.BigEndian.Uint16(b[8:10]))
		r:=bytes.NewReader(b[10:])
		var err error
		addr,err=addressSerializer.ReadAddrPort(r)
		if err!=nil || r.Len()!=size{return}
		data=b[len(b)-size:]
	}
	size:=len(data)
	if total<1 || index>=total || size>65535 || (index==0 && !addr.IsValid()) {return}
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
var hy2ReassemblyEpoch = time.Now()

// Fragment retention and assembly use the original Steer C implementation.
// Reserve both the native completion and the brief Go compatibility copy
// against the existing per-session budget before calling C.
func (p *mirzaPacketConn) inputHY2Fragments(wire []byte,addr M.Socksaddr) {
    p.mu.Lock()
    defer p.mu.Unlock()
    if p.closed{return}
    now:=uint64(time.Since(hy2ReassemblyEpoch)/time.Millisecond)
    old:=p.hy2Rasm.Bytes()
    p.hy2Rasm.Expire(now)
    before:=p.hy2Rasm.Bytes()
    p.s.freeUDP(old-before)
    need:=p.hy2Rasm.Required(wire)
    if need<0{p.drop();return}
    if need==0{return}
    reserved:=2*need+256+int64(len(addr.Fqdn))
    if !p.s.reserveUDP(reserved){p.drop();return}
    data,ok:=p.hy2Rasm.Feed(wire,now)
    after:=p.hy2Rasm.Bytes()
    var charge int64
    if ok{
        charge=int64(256+len(data)+len(addr.Fqdn))
        p.enqueue(&mirzaPacket{parts:[][]byte{data},total:1,size:len(data),seen:1,addr:addr,charge:charge})
    }
    p.s.freeUDP(reserved+before-after-charge)
}

// takePacket transfers one complete UDP message, including all fragments.
// The caller owns its budget charge until it has copied or consumed it.
func (p *mirzaPacketConn) takePacket() (*mirzaPacket,error) {
	ctx, done := p.rd.begin(p.ctx)
	defer done()
	for {
		if e := ctx.Err(); e != nil {return nil,mirzaOperationError(ctx,e)}
		p.mu.Lock()
		if p.closed {p.mu.Unlock();return nil,net.ErrClosed}
		m := p.first
		if m != nil {
			p.first=m.next
			m.next=nil
			if p.first==nil {p.last=nil} else {p.notify()}
		}
		p.mu.Unlock()
		if m!=nil{return m,nil}
		select {
		case <-ctx.Done():return nil,mirzaOperationError(ctx,ctx.Err())
		case <-p.ready:
		}
	}
}

// NetPacketConn + PacketReadWaiter let Router preserve the complete
// datagram instead of wrapping ReadFrom in a fixed-size buffer.
func (p *mirzaPacketConn) ReadFrom(b []byte) (int,net.Addr,error) {
	m,e:=p.takePacket();if e!=nil{return 0,nil,e}
	defer p.s.freeUDP(m.charge)
	if traceUDPPacket {fmt.Fprintf(os.Stderr,"UDP_TRACE native.readfrom len=%d cap=%d\n",m.size,len(b))}
	if len(b)<m.size{return 0,nil,N.ErrPacketTooBig}
	n:=0;for _,part:=range m.parts{n+=copy(b[n:],part)}
	if m.addr.IsDomain(){return n,m.addr,nil}
	return n,m.addr.UDPAddr(),nil
}
func (p *mirzaPacketConn) ReadPacket(b *buf.Buffer)(M.Socksaddr,error){
	m,e:=p.takePacket();if e!=nil{return M.Socksaddr{},e}
	defer p.s.freeUDP(m.charge)
	if traceUDPPacket {fmt.Fprintf(os.Stderr,"UDP_TRACE native.readpacket len=%d cap=%d\n",m.size,b.FreeLen())}
	if b.FreeLen()<m.size{return M.Socksaddr{},N.ErrPacketTooBig}
	for _,part:=range m.parts{n,e:=b.Write(part);if e!=nil{return M.Socksaddr{},e};if n!=len(part){return M.Socksaddr{},N.ErrPacketTooBig}}
	return m.addr,nil
}
func (p *mirzaPacketConn) InitializeReadWaiter(o N.ReadWaitOptions)bool{p.readWaitOptions=o;return false}
func (p *mirzaPacketConn) WaitReadPacket()(*buf.Buffer,M.Socksaddr,error){
	m,e:=p.takePacket();if e!=nil{return nil,M.Socksaddr{},e}
	defer p.s.freeUDP(m.charge)
	b:=p.readWaitOptions.NewBufferSize(m.size)
	if traceUDPPacket {fmt.Fprintf(os.Stderr,"UDP_TRACE native.waitread len=%d cap=%d\n",m.size,b.FreeLen())}
	if b.FreeLen()<m.size{b.Release();return nil,M.Socksaddr{},N.ErrPacketTooBig}
	for _,part:=range m.parts{n,e:=b.Write(part);if e!=nil{b.Release();return nil,M.Socksaddr{},e};if n!=len(part){b.Release();return nil,M.Socksaddr{},N.ErrPacketTooBig}}
	p.readWaitOptions.PostReturn(b)
	return b,m.addr,nil
}
func (p *mirzaPacketConn) WritePacket(b *buf.Buffer,dst M.Socksaddr)error{
	defer b.Release()
	n,e:=p.WriteTo(b.Bytes(),dst)
	if e==nil&&n!=b.Len(){return N.ErrPacketTooBig}
	return e
}
var _ N.NetPacketConn=(*mirzaPacketConn)(nil)
var _ N.PacketReadWaiter=(*mirzaPacketConn)(nil)

func (p *mirzaPacketConn) WriteTo(data []byte, addr net.Addr) (int, error) {
	if traceUDPPacket {fmt.Fprintf(os.Stderr,"UDP_TRACE native.send len=%d\n",len(data))}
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
	if p.s.owner.hysteria2 {return p.writeHY2(ctx,data,dst)}
	var first bytes.Buffer
	if e := addressSerializer.WriteAddrPort(&first, dst); e != nil {
		return 0, e
	}
	p.seq++
	send:=p.s.conn.SendTUICDatagram
 if p.s.owner.streamRelay {send=p.s.conn.SendTUICStream}
 if err := send(ctx, uint16(p.id), p.seq, first.Bytes(), data); err != nil {
		return 0, mirzaOperationError(ctx, err)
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
	p.s.freeUDP(p.hy2Rasm.Bytes())
	p.hy2Rasm.Close()
}
func (p *mirzaPacketConn) Close() error {
	p.once.Do(func() {
		p.closeLocal()
		p.s.mu.Lock()
		delete(p.s.packets, p.id)
		p.s.mu.Unlock()
		if !p.s.owner.hysteria2 && p.s.active() {
			ctx, cancel := context.WithTimeout(p.s.ctx, 2*time.Second)
			id, e := p.s.conn.Open(ctx, true)
			if e == nil {
				var b [4]byte
				b[0] = 5
				b[1] = 3
				binary.BigEndian.PutUint16(b[2:], uint16(p.id))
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
