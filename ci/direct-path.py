#!/usr/bin/env python3
"""Experimental direct UDP handoff. Only applied to this trace checkout.
After routing, pass ready groups synchronously to the real next writer.
The setup backlog is drained once. QUIC admission/recovery, fragment storage,
kernel buffers and fallback paths retain their existing bounds.
"""
import pathlib, subprocess as sp
ROOT=pathlib.Path(__file__).resolve().parent.parent
D=ROOT/'trace-deps'; SB=ROOT/'sing-box'
files={}
def get(p): return files.get(p,p.read_text())
def edit(p,a,b,n=1):
    s=get(p);assert s.count(a)==n,(str(p),a,s.count(a),n);files[p]=s.replace(a,b)
def new(p,s):
    assert not p.exists(),p;files[p]=s

def append(p,s):files[p]=get(p)+s
# This owns descriptors for a group only while the producer executes it.
# The sole channel carries terminal status, never a packet. Callers serialize
# Attach/Append/Flush and never hold their original queue mutex during I/O.
new(D/'sing/common/network/mq_direct.go',r'''package network
import (
    "context"
    "io"
    "os"
    "github.com/sagernet/sing/common/buf"
    M "github.com/sagernet/sing/common/metadata"
)
type MQDirectSink func([]*buf.Buffer,[]M.Socksaddr)error
type MQDirectBatchSource interface {
    MQRunDirectBatch(context.Context,ReadWaitOptions,MQDirectSink,func()error)(bool,error)
}
type MQDirectPipe struct {
    Options ReadWaitOptions
    Buffers [64]*buf.Buffer
    Destinations [64]M.Socksaddr
    Count int
    Failed bool
    sink MQDirectSink
    failure chan error
}
func NewMQDirectPipe(options ReadWaitOptions,sink MQDirectSink)*MQDirectPipe {
    return &MQDirectPipe{Options:options,sink:sink,failure:make(chan error,1)}
}
func(d *MQDirectPipe) Errors()<-chan error{return d.failure}
func(d *MQDirectPipe) Append(b *buf.Buffer,addr M.Socksaddr){
    d.Buffers[d.Count]=b;d.Destinations[d.Count]=addr;d.Count++
}
func(d *MQDirectPipe) Discard(){
    buf.ReleaseMulti(d.Buffers[:d.Count]);clear(d.Buffers[:d.Count]);clear(d.Destinations[:d.Count]);d.Count=0
}
func(d *MQDirectPipe) Flush(){
    n:=d.Count;if n==0{return}
    if d.Failed{d.Discard();return}
    for i,b:=range d.Buffers[:n]{d.Buffers[i]=d.Options.Copy(b)}
    err:=d.sink(d.Buffers[:n],d.Destinations[:n])
    // The writer consumes all buffers, including on failure.
    clear(d.Buffers[:n]);clear(d.Destinations[:n]);d.Count=0
    if err!=nil&&!IsPacketTooBig(err){d.Failed=true;d.failure<-err}
}
func(d *MQDirectPipe) Wait(ctx context.Context,done <-chan struct{},deadline func()chan struct{},renew func()error)error{
    for {
        select{
        case err:=<-d.failure:return err
        case <-ctx.Done():return context.Cause(ctx)
        case <-done:return io.ErrClosedPipe
        case <-deadline():
            if renew==nil{return os.ErrDeadlineExceeded}
            if err:=renew();err!=nil{return err}
        }
    }
}
''')
# Preserve timeout wrappers rather than bypassing them. Rearm the original
# deadline only when it expires, based on the most recent activity.
new(D/'sing/common/canceler/mq_direct.go',r'''package canceler
import (
    "context"
    "os"
    "time"
    "github.com/sagernet/sing/common/buf"
    M "github.com/sagernet/sing/common/metadata"
    N "github.com/sagernet/sing/common/network"
)
func(c *TimeoutPacketConn) MQRunDirectBatch(ctx context.Context,o N.ReadWaitOptions,sink N.MQDirectSink,_ func()error)(bool,error){
    source,ok:=c.PacketConn.(N.MQDirectBatchSource);if !ok{return false,nil}
    if err:=c.setReadDeadline();err!=nil{return true,err}
    return source.MQRunDirectBatch(ctx,o,func(b []*buf.Buffer,a []M.Socksaddr)error{
        c.updateActive();return sink(b,a)
    },func()error{
        c.access.RLock();at:=c.active.Add(c.timeout);c.access.RUnlock()
        if !time.Now().Before(at){c.cancel(os.ErrDeadlineExceeded);return os.ErrDeadlineExceeded}
        return c.PacketConn.SetReadDeadline(at)
    })
}
func(c *TimerPacketConn) MQRunDirectBatch(ctx context.Context,o N.ReadWaitOptions,sink N.MQDirectSink,renew func()error)(bool,error){
    source,ok:=c.PacketConn.(N.MQDirectBatchSource);if !ok{return false,nil}
    return source.MQRunDirectBatch(ctx,o,func(b []*buf.Buffer,a []M.Socksaddr)error{
        c.instance.Update();return sink(b,a)
    },renew)
}
''')
# Client TUN/NAT: retain startup and unsupported-flow queue. Once the actual
# routed writer is installed, deliver the engine's ready burst directly.
p=D/'sing-tun/udp_nat.go'
import re
matches=re.findall(r'(?m)^\s*queueHead\s+int$',get(p));assert len(matches)==1,matches
edit(p,matches[0],matches[0]+'\n\tmqDirectMu sync.Mutex\n\tmqDirect *N.MQDirectPipe')
edit(p,'func (c *UDPNatConn) enqueueBatch(packets []udpNatPacket) {\n','''func (c *UDPNatConn) enqueueBatch(packets []udpNatPacket) {
    c.mqDirectMu.Lock();defer c.mqDirectMu.Unlock()
    if d:=c.mqDirect;d!=nil {
        for _,packet:=range packets {
            mqtrace.Mark(mqtrace.NatIn,packet.buffer.Bytes())
            if d.Failed||c.isClosed(){packet.buffer.Release();continue}
            mqtrace.Mark(mqtrace.NatQueued,packet.buffer.Bytes())
            mqtrace.Mark(mqtrace.NatOut,packet.buffer.Bytes())
            d.Append(packet.buffer,packet.destination)
            if d.Count==len(d.Buffers){d.Flush()}
        }
        d.Flush();return
    }
''')
new(D/'sing-tun/mq_direct.go',r'''package tun
import (
    "context"
    "fmt"
    "os"
    N "github.com/sagernet/sing/common/network"
)
func(c *UDPNatConn) MQRunDirectBatch(ctx context.Context,o N.ReadWaitOptions,sink N.MQDirectSink,renew func()error)(bool,error){
    c.mqDirectMu.Lock()
    if c.mqDirect!=nil||c.isClosed(){c.mqDirectMu.Unlock();return false,nil}
    c.readWaitOptions.Store(&o)
    d:=N.NewMQDirectPipe(o,sink);c.mqDirect=d
    // Only the startup backlog is drained. New arrivals are serialized by
    // mqDirectMu; no queue lock is held while calling the actual writer.
    for {
        c.access.Lock();var removed int64
        for d.Count<len(d.Buffers){
            p,cost,ok:=c.popLocked();if !ok{break}
            removed+=int64(cost);d.Append(p.buffer,p.destination)
        }
        if removed!=0{c.service.queuedBytes.Add(-removed)}
        c.access.Unlock()
        if d.Count==0{break};d.Flush()
    }
    c.mqDirectMu.Unlock()
    fmt.Fprintln(os.Stderr,"MQDIRECT source=nat attached=1")
    return true,d.Wait(ctx,c.doneChan,c.readDeadline.Wait,renew)
}
''')
# Server TUIC: direct delivery after normal auth, route, dial and association
# setup. Stream-mode and legacy readers still use the original queue.
p=D/'sing-quic/tuic/packet.go'
import re
matches=re.findall(r'(?m)^\s*dataMu\s+sync\.Mutex$',get(p));assert len(matches)==1,matches
edit(p,matches[0],matches[0]+'\n\tmqDirectMu sync.Mutex\n\tmqDirect *N.MQDirectPipe')
edit(p,'func (c *udpPacketConn) enqueueMessages(messages []*udpMessage) {\n','''func (c *udpPacketConn) enqueueMessages(messages []*udpMessage) {
    c.mqDirectMu.Lock();defer c.mqDirectMu.Unlock()
    if d:=c.mqDirect;d!=nil {
        for _,m:=range messages {
            if d.Failed||c.ctx.Err()!=nil{m.releaseMessage();continue}
            mqtrace.Mark(mqtrace.TuicQueued,m.data.Bytes());mqtrace.Mark(mqtrace.TuicOut,m.data.Bytes())
            b,a:=m.data,m.destination;m.release();d.Append(b,a)
            if d.Count==len(d.Buffers){d.Flush()}
        }
        d.Flush();return
    }
''')
new(D/'sing-quic/tuic/mq_direct.go',r'''package tuic
import (
    "context"
    "fmt"
    "os"
    "github.com/sagernet/sing/common/mqtrace"
    N "github.com/sagernet/sing/common/network"
)
func(c *udpPacketConn) MQRunDirectBatch(ctx context.Context,o N.ReadWaitOptions,sink N.MQDirectSink,renew func()error)(bool,error){
    if c.udpStream{return false,nil}
    c.mqDirectMu.Lock()
    if c.mqDirect!=nil||c.ctx.Err()!=nil{c.mqDirectMu.Unlock();return false,nil}
    d:=N.NewMQDirectPipe(o,sink);c.mqDirect=d
    c.dataMu.Lock()
    for c.dataCount>0 {
        m:=c.data[c.dataHead];c.data[c.dataHead]=nil;c.dataHead=(c.dataHead+1)%len(c.data);c.dataCount--
        mqtrace.Mark(mqtrace.TuicOut,m.data.Bytes())
        b,a:=m.data,m.destination;m.release();d.Append(b,a)
    }
    c.dataMu.Unlock();d.Flush();c.mqDirectMu.Unlock()
    fmt.Fprintln(os.Stderr,"MQDIRECT source=server-tuic attached=1")
    return true,d.Wait(ctx,c.ctx.Done(),c.readDeadline.Wait,renew)
}
''')
# Client Mirza RX: use the existing native receive turn as the group boundary.
# Decrypted memory is borrowed/reused by QUIC, so keep precisely one owned
# payload copy per unfragmented datagram until this receive turn is flushed.
p=SB/'protocol/tuic/mirza_packet.go'
edit(p,'type mirzaPacketConn struct {\n','type mirzaPacketConn struct {\n\tmqDirectMu sync.Mutex\n\tmqDirect *N.MQDirectPipe\n\tmqDirectPending bool\n')
edit(p,'func (p *mirzaPacketConn) enqueue(m *mirzaPacket) {\n','''func (p *mirzaPacketConn) enqueue(m *mirzaPacket) {
    if d:=p.mqDirect;d!=nil {
        b:=p.mqPacketBuffer(m,d.Options)
        p.s.freeUDP(m.charge);p.mqStageDirect(b,m.addr);return
    }
''')
edit(p,'\tp.mu.Lock()\n\tdefer p.mu.Unlock()\n\tif p.closed {\n\t\treturn\n\t}\n\tnow := time.Now()','''    p.mqDirectMu.Lock();defer p.mqDirectMu.Unlock()
    if d:=p.mqDirect;d!=nil&&d.Count==len(d.Buffers){p.mqFlushDirect()}
    p.mu.Lock()
    defer p.mu.Unlock()
    if p.closed {return}
    now := time.Now()''')
edit(p,'\tif total == 1 {\n\t\tcharge := int64(256 + size + len(addr.Fqdn))','''    if total==1 && p.mqDirect!=nil {
        d:=p.mqDirect
        if d.Failed{p.drop();return}
        b:=d.Options.NewBufferSize(size);b.Write(data);d.Options.PostReturn(b)
        p.mqStageDirect(b,addr);return
    }
    if total == 1 {
        charge := int64(256 + size + len(addr.Fqdn))''')
# Keep old fallback batching allocations bounded and reuse descriptor slices.
edit(p,'type mirzaReadBatch struct {\n','type mirzaReadBatch struct {\n\tbuffers []*buf.Buffer\n\taddresses []M.Socksaddr\n')
edit(p,'buffers := make([]*buf.Buffer, 0, limit)\n\taddresses := make([]M.Socksaddr, 0, limit)','''clear(r.buffers);clear(r.addresses)
    buffers:=r.buffers[:0];addresses:=r.addresses[:0]''')
edit(p,'\treturn buffers, addresses, nil\n}', '\tr.buffers=buffers;r.addresses=addresses\n\treturn buffers, addresses, nil\n}')
new(SB/'protocol/tuic/mirza_direct.go',r'''//go:build with_mirzaquic_purego && linux && (amd64 || arm64)
package tuic
import (
    "context"
    "errors"
    "fmt"
    "os"
    "github.com/sagernet/sing/common/buf"
    M "github.com/sagernet/sing/common/metadata"
    "github.com/sagernet/sing/common/mqtrace"
    N "github.com/sagernet/sing/common/network"
)
func(p *mirzaPacketConn) mqPacketBuffer(m *mirzaPacket,o N.ReadWaitOptions)*buf.Buffer{
    if len(m.parts)==1{return buf.As(m.parts[0])}
    b:=o.NewBufferSize(m.size);for _,part:=range m.parts{b.Write(part)};o.PostReturn(b);return b
}
// Only the QUIC owner calls mqStageDirect. The scratch cannot escape the
// current native receive turn. No independent reader goroutine or wakeup.
func(p *mirzaPacketConn) mqStageDirect(b *buf.Buffer,a M.Socksaddr){
    d:=p.mqDirect
    if d.Failed{b.Release();p.drop();return}
    mqtrace.Mark(mqtrace.TuicQueued,b.Bytes());d.Append(b,a)
    if !p.mqDirectPending{p.mqDirectPending=true;p.s.mqDirectPending=append(p.s.mqDirectPending,p)}
}
func(p *mirzaPacketConn) mqFlushDirect(){
    d:=p.mqDirect;if d==nil{return}
    if p.ctx.Err()!=nil{d.Discard();return}
    for _,b:=range d.Buffers[:d.Count]{mqtrace.Mark(mqtrace.TuicOut,b.Bytes())}
    d.Flush()
}
func(s *mirzaSession) mqFlushDirect(){
    for _,p:=range s.mqDirectPending{
        p.mqDirectMu.Lock();p.mqDirectPending=false;p.mqFlushDirect();p.mqDirectMu.Unlock()
    }
    clear(s.mqDirectPending);s.mqDirectPending=s.mqDirectPending[:0]
}
func(p *mirzaPacketConn) MQRunDirectBatch(ctx context.Context,o N.ReadWaitOptions,sink N.MQDirectSink,renew func()error)(bool,error){
    p.mqDirectMu.Lock()
    if p.mqDirect!=nil||p.ctx.Err()!=nil{p.mqDirectMu.Unlock();return false,nil}
    d:=N.NewMQDirectPipe(o,sink);p.mqDirect=d
    for {
        p.mu.Lock()
        for p.first!=nil&&d.Count<len(d.Buffers){
            m:=p.first;p.first=m.next;if p.first==nil{p.last=nil}
            b:=p.mqPacketBuffer(m,o);p.s.freeUDP(m.charge);d.Append(b,m.addr)
        }
        p.mu.Unlock()
        if d.Count==0{break};p.mqFlushDirect()
    }
    p.mqDirectMu.Unlock()
    fmt.Fprintln(os.Stderr,"MQDIRECT source=client-mirza attached=1")
    for {
        op,done:=p.rd.begin(p.ctx)
        var err error
        select{case <-ctx.Done():err=context.Cause(ctx);case <-op.Done():err=context.Cause(op);case err=<-d.Errors():}
        done()
        if errors.Is(err,os.ErrDeadlineExceeded)&&renew!=nil{if err=renew();err==nil{continue}}
        return true,err
    }
}
''')
p=SB/'protocol/tuic/mirza_session.go'
edit(p,'type mirzaSession struct {\n','type mirzaSession struct {\n\tmqDirectPending []*mirzaPacketConn\n')
edit(p,'Callbacks: transport.SessionCallbacks{PullStreams: true, Datagram: s.input}','Callbacks: transport.SessionCallbacks{PullStreams: true, Datagram: s.input, DatagramFlush:s.mqFlushDirect}')
p=ROOT/'modules/mirzaquic-purego/transport/session_linux.go'
edit(p,'Datagram func([]byte)','Datagram func([]byte)\n\tDatagramFlush func()')
edit(p,'return q.finishReceive(n, e, now)\n}\n\n// receivePacket','if q.cb.DatagramFlush!=nil{q.cb.DatagramFlush()}\n\treturn q.finishReceive(n, e, now)\n}\n\n// receivePacket')
# Error may close the member before the shared ready-list flush.
edit(p,'if e != nil && !wouldBlock(e) {\n\t\tq.Close(e)\n\t}\n\treturn n, e','if e != nil && !wouldBlock(e) {\n\t\tif q.cb.DatagramFlush!=nil{q.cb.DatagramFlush()}\n\t\tq.Close(e)\n\t}\n\treturn n, e')
p=ROOT/'modules/mirzaquic-purego/transport/shared_loop_linux.go'
edit(p,'\t\t\t\t\t})\n\t\t\t\t\tif e != nil && !wouldBlock(e) {\n\t\t\t\t\t\treturn e','''                    })
                    for _,member:=range ready{
                        if !member.closed&&member.q!=nil&&member.q.cb.DatagramFlush!=nil{member.q.cb.DatagramFlush()}
                    }
                    if e != nil && !wouldBlock(e) {
                        return e''')
# Remove the extra TUIC-pack -> QUIC-copy on the server batch transmit path.
# The encoded slice is uniquely Go-owned and never returned to a pool while
# QUIC retains it. The original copying SendDatagrams API is unchanged.
p=D/'quic-go/mq_batch.go'
edit(p,'func (c *Conn) SendDatagrams(payloads [][]byte) (int, error) {','''func(c *Conn) SendDatagrams(payloads [][]byte)(int,error){return c.mqSendDatagrams(payloads,false)}
// Owned slices must not be modified or pooled by the caller after submission.
func(c *Conn) SendDatagramsOwned(payloads [][]byte)(int,error){return c.mqSendDatagrams(payloads,true)}
func(c *Conn) mqSendDatagrams(payloads [][]byte,owned bool)(int,error){''')
edit(p,'f := &wire.DatagramFrame{DataLenPresent: true, Data: make([]byte, len(p))}\n\t\t\tcopy(f.Data, p)','''f:=&wire.DatagramFrame{DataLenPresent:true,Data:p}
            if !owned{f.Data=make([]byte,len(p));copy(f.Data,p)}''')
p=D/'sing-quic/tuic/packet.go'
edit(p,'buffer := buf.NewSize(m.headerSize() + m.data.Len())\n\tcommon.Must(','''buffer := buf.NewSize(m.headerSize() + m.data.Len())
    return m.packInto(buffer)
}
func(m *udpMessage) packOwned()[]byte{
    return m.packInto(buf.With(make([]byte,m.headerSize()+m.data.Len()))).Bytes()
}
func(m *udpMessage) packInto(buffer *buf.Buffer)*buf.Buffer{
    common.Must(''')
p=D/'sing-quic/tuic/mq_batch.go'
edit(p,'var packed [32]*buf.Buffer\n\tvar payloads [32][]byte','var payloads [32][]byte')
edit(p,'len(packed)','len(payloads)')
edit(p,'packed[count] = message.pack()\n\t\t\tpayloads[count] = packed[count].Bytes()','payloads[count]=message.packOwned()')
edit(p,'n, err := c.quicConn.SendDatagrams(payloads[:count])\n\t\tbuf.ReleaseMulti(packed[:count])\n\t\tclear(packed[:count])','n, err := c.quicConn.SendDatagramsOwned(payloads[:count])')
# Route layer still performs normal authentication, DNS, policy and dialing.
# Enable direct only on explicitly compatible sources and actual batch writer.
# Do not bypass cached/handshake or counter wrappers that need their own logic.
p=SB/'route/conn.go'
edit(p,'_, err := bufio.CopyPacket(destination, source)\n\tif !direction {','''handled,err:=mqDirectCopy(ctx,source,destination)
    if !handled{_,err=bufio.CopyPacket(destination,source)}
    if !direction {''')
new(SB/'route/mq_direct.go',r'''package route
import (
    "context"
    "fmt"
    "os"
    "sync/atomic"
    "github.com/sagernet/sing/common/buf"
    "github.com/sagernet/sing/common/bufio"
    M "github.com/sagernet/sing/common/metadata"
    "github.com/sagernet/sing/common/mqtrace"
    N "github.com/sagernet/sing/common/network"
)
func mqDirectCopy(ctx context.Context,source N.PacketReader,destination N.PacketWriter)(bool,error){
    if os.Getenv("MQ_DIRECT_PATH")!="1"{return false,nil}
    direct,ok:=source.(N.MQDirectBatchSource);if !ok{return false,nil}
    _,readCounters:=N.UnwrapCountPacketReader(source,nil)
    _,writeCounters:=N.UnwrapCountPacketWriter(destination,nil)
    if len(readCounters)!=0||len(writeCounters)!=0||N.NewPacketHandshakeState(source,destination).Upgradable(){return false,nil}
    writer,ok:=bufio.CreatePacketBatchWriter(destination);if !ok{return false,nil}
    options:=N.NewReadWaitOptions(source,destination);options.BatchSize=64
    // IDs and lengths are descriptor scratch only; downstream consumes buffers.
    var ids [64]uint32
    var groups,packets atomic.Uint64
    handled,err:=direct.MQRunDirectBatch(ctx,options,func(buffers []*buf.Buffer,addresses []M.Socksaddr)error{
        n:=len(buffers);if n>len(ids){panic("direct batch overflow")}
        if err:=ctx.Err();err!=nil{buf.ReleaseMulti(buffers);return err}
        groups.Add(1);packets.Add(uint64(n))
        for i,b:=range buffers{ids[i]=mqtrace.ID(b.Bytes());mqtrace.MarkID(mqtrace.CopyRead,ids[i])}
        err:=writer.WritePacketBatch(buffers,addresses)
        if err==nil{for _,id:=range ids[:n]{mqtrace.MarkID(mqtrace.CopyWrite,id)}}
        return err
    },nil)
    if handled{fmt.Fprintf(os.Stderr,"MQDIRECT_COPY source=%T writer=%T groups=%d packets=%d\n",source,writer,groups.Load(),packets.Load())}
    return handled,err
}
''')
new(D/'sing/common/network/mq_direct_test.go',r'''package network
import (
    "errors"
    "testing"
    "github.com/sagernet/sing/common/buf"
    M "github.com/sagernet/sing/common/metadata"
)
func TestMQDirectOwnership(t *testing.T){
    a,b:=buf.NewSize(16),buf.NewSize(16)
    a.Write([]byte{1});b.Write([]byte{2})
    calls:=0
    d:=NewMQDirectPipe(ReadWaitOptions{},func(bx []*buf.Buffer,ax []M.Socksaddr)error{
        calls++
        if len(bx)!=2||len(ax)!=2||bx[0]!=a||bx[1]!=b||bx[0].Byte(0)!=1||bx[1].Byte(0)!=2{t.Fatal("wrong group or ownership")}
        buf.ReleaseMulti(bx);return nil
    })
    d.Append(a,M.Socksaddr{});d.Append(b,M.Socksaddr{});d.Flush()
    if d.Count!=0||d.Failed||calls!=1{t.Fatal("direct dispatch state")}
    failure:=errors.New("test failure")
    d=NewMQDirectPipe(ReadWaitOptions{},func(bx []*buf.Buffer,_ []M.Socksaddr)error{buf.ReleaseMulti(bx);return failure})
    d.Append(buf.NewSize(1),M.Socksaddr{});d.Flush()
    if !d.Failed||d.Count!=0{t.Fatal("failure not recorded")}
    select{case e:=<-d.Errors():if e!=failure{t.Fatal(e)};default:t.Fatal("missing terminal status")}
    d.Append(buf.NewSize(1),M.Socksaddr{});d.Flush()
    if d.Count!=0{t.Fatal("failed path retains buffers")}
}
''')
for p,s in files.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,files)])
print('MQ_DIRECT_PATH_FILES='+str(len(files)),flush=True)
