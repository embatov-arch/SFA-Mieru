#!/usr/bin/env python3
"""Restore batch capability across existing wrappers and TUIC server TX.
Applied only to the disposable traced checkout. Keep queue bounds and timeouts.
"""
import pathlib, subprocess as sp
ROOT=pathlib.Path(__file__).resolve().parent.parent
D=ROOT/'trace-deps'
files={}
def get(p):return files.get(p,p.read_text())
def edit(p,a,b,n=1):
    s=get(p);assert s.count(a)==n,(str(p),a,s.count(a),n)
    files[p]=s.replace(a,b)
def new(p,s):
    assert not p.exists(),p
    files[p]=s

# Preserve both addressed and connected batch interfaces. The wrapper must
# not be unwrapped, because that would bypass its timeout/active accounting.
base=D/'sing/common/canceler'
src='''package canceler

import (
    "github.com/sagernet/sing/common/buf"
    "github.com/sagernet/sing/common/bufio"
    E "github.com/sagernet/sing/common/exceptions"
    M "github.com/sagernet/sing/common/metadata"
    N "github.com/sagernet/sing/common/network"
)
'''
for typ,stem,active,timeout in [('TimerPacketConn','timer','w.instance.Update()',False),('TimeoutPacketConn','timeout','w.updateActive()',True)]:
    for connected in [False,True]:
        part='ConnectedPacketBatch' if connected else 'PacketBatch'
        wait='WaitReadConnectedPackets' if connected else 'WaitReadPackets'
        write='WriteConnectedPacketBatch' if connected else 'WritePacketBatch'
        rr=stem+part+'ReadWaiter';ww=stem+part+'Writer'
        desttype='M.Socksaddr' if connected else '[]M.Socksaddr'
        destarg='' if connected else ', destinations []M.Socksaddr'
        destpass='' if connected else ', destinations'
        src+=f'''
var _ N.{part}ReadWaitCreator = (*{typ})(nil)
var _ N.{part}WriteCreator = (*{typ})(nil)

type {rr} struct {{ *{typ}; reader N.{part}ReadWaiter }}
func (c *{typ}) Create{part}ReadWaiter() (N.{part}ReadWaiter,bool) {{
    reader,ok:=bufio.Create{part}ReadWaiter(c.PacketConn)
    if !ok {{return nil,false}}
    return &{rr}{{c,reader}},true
}}
func(w *{rr}) InitializeReadWaiter(options N.ReadWaitOptions)bool {{return w.reader.InitializeReadWaiter(options)}}
func(w *{rr}) {wait}()(buffers []*buf.Buffer,destination {desttype},err error) {{
'''
        if timeout:
            src+=f'''    for {{
        if err=w.setReadDeadline();err!=nil{{return}}
        buffers,destination,err=w.reader.{wait}()
        if err==nil {{{active};return}}
        if !E.IsTimeout(err){{return}}
        if w.isInactive(){{w.cancel(err);return}}
    }}
'''
        else:
            src+=f'''    buffers,destination,err=w.reader.{wait}()
    if err==nil {{{active}}}
    return
'''
        src+=f'''}}
type {ww} struct {{ *{typ}; writer N.{part}Writer }}
func(c *{typ}) Create{part}Writer()(N.{part}Writer,bool){{
    writer,ok:=bufio.Create{part}Writer(c.PacketConn)
    if !ok{{return nil,false}}
    return &{ww}{{c,writer}},true
}}
func(w *{ww}) {write}(buffers []*buf.Buffer{destarg})error{{
    err:=w.writer.{write}(buffers{destpass})
    if err==nil{{{active}}}
    return err
}}
'''
new(base/'mq_batch.go',src)

# Bounded QUIC TX queue: enqueue the available prefix once, wait on the
# existing sent notification if full. Do not drop or re-submit a prefix.
p=D/'quic-go/datagram_queue.go'
files[p]=get(p)+r'''

// addBatch returns the exact prefix enqueued, including on closure.
func (h *datagramQueue) addBatch(frames []*wire.DatagramFrame)(int,error){
    accepted:=0
    for accepted<len(frames){
        h.sendMx.Lock()
        select{case <-h.closed:h.sendMx.Unlock();return accepted,h.closeErr;default:}
        n:=min(len(frames)-accepted,maxDatagramSendQueueLen-h.sendQueue.Len())
        if n>0{
            for _,f:=range frames[accepted:accepted+n]{
                h.sendQueue.PushBack(f)
                mqtrace.Tuic(mqtrace.QuicQueued,f.Data)
            }
            accepted+=n
            h.sendMx.Unlock()
            h.hasData()
            continue
        }
        select{case <-h.sent:default:}
        h.sendMx.Unlock()
        select{case <-h.closed:return accepted,h.closeErr;case <-h.sent:}
    }
    return accepted,nil
}
'''
# Do not replace the ordinary SendDatagram API or change its copy ownership.
# Limit the temporary frame descriptors to the existing TX queue capacity.
new(D/'quic-go/mq_batch.go',r'''package quic
import (
    "errors"
    "github.com/sagernet/quic-go/internal/protocol"
    "github.com/sagernet/quic-go/internal/wire"
    "github.com/sagernet/sing/common/mqtrace"
)

// SendDatagrams sends a bounded group of datagrams with the same ownership
// semantics as SendDatagram. Invalid size rejects the current group before
// enqueue; on closure the return value is the exact accepted prefix.
func(c *Conn) SendDatagrams(payloads [][]byte)(int,error){
    total:=0
    for len(payloads)>0{
        count:=min(len(payloads),maxDatagramSendQueueLen)
        peer:=c.peerMaxDatagramFrameSize(c.peerParams.Load())
        if peer<=0{return total,errors.New("datagram support disabled")}
        probe:=wire.DatagramFrame{DataLenPresent:true}
        limit:=min(probe.MaxDataLen(peer,c.version),protocol.ByteCount(c.maxPayloadSizeEstimate.Load()))
        for _,p:=range payloads[:count]{
            if protocol.ByteCount(len(p))>limit || peer==1{return total,&DatagramTooLargeError{MaxDatagramPayloadSize:int64(limit)}}
        }
        var frames [maxDatagramSendQueueLen]*wire.DatagramFrame
        for i,p:=range payloads[:count]{
            mqtrace.Tuic(mqtrace.QuicIn,p)
            f:=&wire.DatagramFrame{DataLenPresent:true,Data:make([]byte,len(p))}
            copy(f.Data,p)
            frames[i]=f
        }
        n,err:=c.datagramQueue.addBatch(frames[:count]);total+=n
        if err!=nil{return total,err}
        if n!=count{return total,errors.New("incomplete datagram queue admission")}
        payloads=payloads[count:]
    }
    return total,nil
}
''')
# Actual TUIC server TX grouping, not a fake batch wrapper looping through
# SendDatagram. Only complete unfragmented datagrams are grouped; original
# path handles stream mode, MTU changes and fragmentation. Never replay a
# successfully enqueued prefix. Rejected suffix buffers remain caller-owned
# until they are explicitly sent or released here.
new(D/'sing-quic/tuic/mq_batch.go',r'''package tuic
import (
    "errors"
    "io"
    "math"
    "net"
    "os"
    "github.com/sagernet/quic-go"
    "github.com/sagernet/sing/common/buf"
    M "github.com/sagernet/sing/common/metadata"
    N "github.com/sagernet/sing/common/network"
    "github.com/sagernet/sing/common/mqtrace"
)

var _ N.PacketBatchWriteCreator=(*udpPacketConn)(nil)
var _ N.PacketBatchWriter=(*udpPacketConn)(nil)
func(c *udpPacketConn) CreatePacketBatchWriter()(N.PacketBatchWriter,bool){
    if c.udpStream{return nil,false}
    return c,true
}
func(c *udpPacketConn) WritePacketBatch(buffers []*buf.Buffer,destinations []M.Socksaddr)error{
    if len(buffers)!=len(destinations){buf.ReleaseMulti(buffers);return os.ErrInvalid}
    pos:=0
    defer func(){buf.ReleaseMulti(buffers[pos:])}()
    var tooLarge error
    var packed [32]*buf.Buffer
    var payloads [32][]byte
    single:=func()error{
        i:=pos;pos++ // WritePacket consumes its buffer, even on failure.
        err:=c.WritePacket(buffers[i],destinations[i])
        if N.IsPacketTooBig(err){tooLarge=err;return nil}
        return err
    }
    for pos<len(buffers){
        if c.ctx.Err()!=nil{return net.ErrClosed}
        count:=0
        for count<len(packed)&&pos+count<len(buffers)&&!c.udpStream{
            i:=pos+count;b,addr:=buffers[i],destinations[i]
            if b.Len()>0xffff||!addr.IsValid()||(!addr.IsIP()&&len(addr.Fqdn)>255){break}
            message:=udpMessage{sessionID:c.sessionID,fragmentTotal:1,destination:addr,data:b}
            if c.udpMTU<=message.headerSize()||b.Len()>c.udpMTU-message.headerSize(){break}
            message.packetID=uint16(c.packetId.Add(1)%math.MaxUint16)
            mqtrace.Mark(mqtrace.TuicIn,b.Bytes())
            packed[count]=message.pack();payloads[count]=packed[count].Bytes()
            mqtrace.Tuic(mqtrace.TuicEncoded,payloads[count])
            count++
        }
        if count==0{if err:=single();err!=nil{return err};continue}
        n,err:=c.quicConn.SendDatagrams(payloads[:count])
        buf.ReleaseMulti(packed[:count]);clear(packed[:count]);clear(payloads[:count])
        if n<0||n>count{return io.ErrShortWrite}
        buf.ReleaseMulti(buffers[pos:pos+n]);pos+=n
        if err!=nil{
            var sizeErr *quic.DatagramTooLargeError
            if !errors.As(err,&sizeErr)||pos>=len(buffers){return err}
            // No accepted prefix is replayed. Existing single-packet path
            // renegotiates MTU/fragmentation for the first unsent datagram.
            if err=single();err!=nil{return err}
            continue
        }
        if n!=count{return io.ErrShortWrite}
    }
    return tooLarge
}
''')
# Actual batch path and group histogram at the copy boundary. Reuse scratch
# for lengths and connected destinations, not packet contents. Log once on
# entry/exit of each copy session, never once per packet.
p=D/'sing/common/bufio/copy_direct.go'
edit(p,'import (\n','import (\n\t"fmt"\n\t"os"\n\t"math/bits"\n')
s=get(p)
for name in ['copyPacketWaitWithPool','copyPacketBatchWaitWithPool','copyPacketBatchToConnectedWaitWithPool','copyConnectedPacketBatchWaitWithPool','copyConnectedPacketBatchToConnectedWaitWithPool']:
    start=s.index('func '+name+'(');end=s.find('\nfunc ',start+1)
    if end<0:end=len(s)
    chunk=s[start:end]
    if name=='copyPacketWaitWithPool':
        anchor='handled = true\n';assert chunk.count(anchor)==1
        chunk=chunk.replace(anchor,anchor+'\tfmt.Fprintf(os.Stderr,"MQCOPYMODE mode=single source=%T destination=%T\\n",source,destinationConn)\n')
    else:
        anchor='handled = true\n';assert chunk.count(anchor)==1
        init='\tvar dataLens []int\n\tvar hist [8]uint64\n\tvar groups,packets uint64\n'
        if 'destinations := make([]M.Socksaddr, len(buffers))' in chunk:init+='\tvar destinations []M.Socksaddr\n'
        init+=f'\tfmt.Fprintf(os.Stderr,"MQCOPYMODE mode={name} source=%T destination=%T\\n",source,destinationConn)\n\tdefer func(){{fmt.Fprintf(os.Stderr,"MQBATCH mode={name} groups=%d packets=%d histogram=%v\\n",groups,packets,hist)}}()\n'
        chunk=chunk.replace(anchor,anchor+init)
        anchor='dataLens := make([]int, len(buffers))';assert chunk.count(anchor)==1
        chunk=chunk.replace(anchor,'if len(buffers)>0 {groups++;packets+=uint64(len(buffers));hist[min(7,bits.Len(uint(len(buffers)-1)))]++}\n\t\tif cap(dataLens)<len(buffers){dataLens=make([]int,len(buffers))}else{dataLens=dataLens[:len(buffers)]}')
        if 'destinations := make([]M.Socksaddr, len(buffers))' in chunk:chunk=chunk.replace('destinations := make([]M.Socksaddr, len(buffers))','if cap(destinations)<len(buffers){destinations=make([]M.Socksaddr,len(buffers))}else{destinations=destinations[:len(buffers)]}')
    s=s[:start]+chunk+s[end:]
files[p]=s
# Unit test checks that the wrapper does not replace groups by single I/O,
# preserves buffer identity and destination, and retains deadline/activity.
new(base/'mq_batch_test.go',r'''package canceler
import (
    "context"
    "testing"
    "time"
    "github.com/sagernet/sing/common/buf"
    M "github.com/sagernet/sing/common/metadata"
    N "github.com/sagernet/sing/common/network"
)
type mqBatchTestConn struct{
    N.PacketConn
    buffers []*buf.Buffer
    destinations []M.Socksaddr
    deadlines,reads,writes int
}
func(c *mqBatchTestConn) SetReadDeadline(time.Time)error{c.deadlines++;return nil}
func(c *mqBatchTestConn) InitializeReadWaiter(N.ReadWaitOptions)bool{return false}
func(c *mqBatchTestConn) WaitReadPackets()([]*buf.Buffer,[]M.Socksaddr,error){c.reads++;return c.buffers,c.destinations,nil}
func(c *mqBatchTestConn) WritePacketBatch(b []*buf.Buffer,d []M.Socksaddr)error{c.writes++;buf.ReleaseMulti(b);return nil}
func TestMQTimeoutPreservesPacketBatch(t *testing.T){
    underlying:=&mqBatchTestConn{buffers:[]*buf.Buffer{buf.NewSize(16),buf.NewSize(16)},destinations:make([]M.Socksaddr,2)}
    _,wrapped:=NewTimeoutPacketConn(context.Background(),underlying,time.Minute)
    c:=wrapped.(*TimeoutPacketConn)
    r,ok:=c.CreatePacketBatchReadWaiter();if !ok{t.Fatal("batch reader hidden")}
    r.InitializeReadWaiter(N.ReadWaitOptions{BatchSize:64})
    b,d,err:=r.WaitReadPackets()
    if err!=nil||len(b)!=2||len(d)!=2||b[0]!=underlying.buffers[0]||underlying.reads!=1||underlying.deadlines!=1||c.active.IsZero(){t.Fatalf("batch read: %v",err)}
    w,ok:=c.CreatePacketBatchWriter();if !ok{t.Fatal("batch writer hidden")}
    if err=w.WritePacketBatch(b,d);err!=nil||underlying.writes!=1{t.Fatalf("batch write: %v",err)}
}
''')
for p,s in files.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,files)])
print('MQ_BATCH_RESTORE_FILES='+str(len(files)),flush=True)
