#!/usr/bin/env python3
"""Bounded batch queues. Applied to the disposable traced dependency checkout.
No capacity increases, timers, workers or extra asynchronous payload queues.
"""
import pathlib, subprocess as sp
ROOT=pathlib.Path(__file__).resolve().parent.parent
D=ROOT/'trace-deps'; SB=ROOT/'sing-box'
files={}
def get(p): return files.get(p,p.read_text())
def edit(p,a,b,n=1):
    s=get(p); count=s.count(a)
    if count!=n: raise RuntimeError(f'{p}: expected {n}, found {count}: {a!r}')
    files[p]=s.replace(a,b)
def func(p,start,body):
    s=get(p); assert s.count(start)==1,(p,start)
    i=s.index(start); j=s.find('\nfunc ',i+len(start))
    if j<0: j=len(s)
    # only replace a function, not type declarations following it
    k=s.find('\ntype ',i+len(start))
    if 0<=k<j:j=k
    files[p]=s[:i]+body.rstrip()+'\n'+s[j:]

# NAT ring: retain only the original bounded queue, with amortized descriptor
# growth. Batch admission and dequeue retain the original memory accounting.
p=D/'sing-tun/udp_nat.go'
edit(p,'queueHead       int','queueHead       int\n\tqueueCount int')
func(p,'func (c *UDPNatConn) enqueue(',r'''func (c *UDPNatConn) enqueue(buffer *buf.Buffer, destination M.Socksaddr) {
    packets := [1]udpNatPacket{{buffer: buffer, destination: destination}}
    c.enqueueBatch(packets[:])
}

// The caller transfers ownership of every buffer, including rejected suffixes.
func (c *UDPNatConn) enqueueBatch(packets []udpNatPacket) {
    if len(packets)==0 { return }
    for i := range packets { mqtrace.Mark(mqtrace.NatIn,packets[i].buffer.Bytes()) }
    c.access.Lock()
    closed:=c.isClosed()
    empty:=c.queueCount==0
    accepted:=0
    var added int64
    if !closed {
        limit:=c.service.queueLimitBytes()
        // Reserve the entire admitted prefix once. Retry only on concurrent
        // changes to the shared budget; preserve the original first-packet
        // allowance and threshold semantics for each connection.
        for {
            global:=c.service.queuedBytes.Load()
            accepted=0;added=0
            for i:=range packets {
                local:=int64(c.queuedBytes)+added
                if local>0 && (local>=int64(c.service.queueCapacity) || global+added>=limit) {break}
                added+=int64(packets[i].memoryCost());accepted++
            }
            if added==0 || c.service.queuedBytes.CompareAndSwap(global,global+added) {break}
        }
        for i:=0;i<accepted;i++ {
            packet:=packets[i]
            if c.queueCount==len(c.queue) {
                grown:=make([]udpNatPacket,max(16,len(c.queue)*2))
                if c.queueCount>0 {
                    n:=copy(grown,c.queue[c.queueHead:])
                    copy(grown[n:],c.queue[:c.queueHead])
                }
                c.queue=grown;c.queueHead=0
            }
            tail:=(c.queueHead+c.queueCount)%len(c.queue)
            c.queue[tail]=packet;c.queueCount++
            mqtrace.Mark(mqtrace.NatQueued,packet.buffer.Bytes())
        }
        c.queuedBytes+=int(added)
    }
    c.access.Unlock()
    if empty && accepted>0 {select {case c.readSignal<-struct{}{}:default:}}
    for i:=accepted;i<len(packets);i++ {packets[i].buffer.Release()}
    if !closed && accepted<len(packets) {c.service.droppedPackets.recordN(c.service.logger,"udp nat: ","packets",uint64(len(packets)-accepted))}
}''')
func(p,'func (c *UDPNatConn) dequeueLocked(',r'''// popLocked transfers a buffer without changing the shared byte counter.
func (c *UDPNatConn) popLocked() (udpNatPacket,int,bool) {
    if c.queueCount==0 {return udpNatPacket{},0,false}
    packet:=c.queue[c.queueHead]
    c.queue[c.queueHead]=udpNatPacket{}
    c.queueHead=(c.queueHead+1)%len(c.queue);c.queueCount--
    if c.queueCount==0 {c.queueHead=0}
    cost:=packet.memoryCost();c.queuedBytes-=cost
    mqtrace.Mark(mqtrace.NatOut,packet.buffer.Bytes())
    return packet,cost,true
}

func (c *UDPNatConn) dequeueLocked() (udpNatPacket,bool) {
    packet,cost,ok:=c.popLocked()
    if ok {c.service.queuedBytes.Add(-int64(cost))}
    return packet,ok
}''')
func(p,'func (s *UDPNat) NewPacketBatch(',r'''func (s *UDPNat) NewPacketBatch(buffers []*buf.Buffer, sources []M.Socksaddr, destination M.Socksaddr, userData any) {
    if len(buffers)!=len(sources) {buf.ReleaseMulti(buffers);return}
    var group [64]udpNatPacket
    var current *UDPNatConn
    count:=0
    flush:=func(){if count!=0 {current.enqueueBatch(group[:count]);clear(group[:count]);count=0}}
    for i,buffer:=range buffers {
        conn,ok:=s.getOrCreate(s.sessionKey(sources[i],destination),sources[i],destination,userData,nil)
        if !ok {flush();buffer.Release();continue}
        if conn!=current || count==len(group) {flush();current=conn}
        group[count]=udpNatPacket{buffer:conn.loadReadWaitOptions().Copy(buffer),destination:destination};count++
    }
    flush()
}''')
func(p,'func (c *UDPNatConn) WaitReadPackets(',r'''func (c *UDPNatConn) WaitReadPackets() (buffers []*buf.Buffer, destinations []M.Socksaddr, err error) {
    batch:=c.readBatch
    if batch==nil {batch=new(udpNatReadBatch);c.readBatch=batch}
    clear(batch.buffers);clear(batch.destinations)
    buffers=batch.buffers[:0];destinations=batch.destinations[:0]
    options:=c.loadReadWaitOptions()
    batchSize:=max(1,options.BatchSize)
    defer func(){batch.buffers=buffers;batch.destinations=destinations}()
    for {
        select {case <-c.readDeadline.Wait():return nil,nil,os.ErrDeadlineExceeded;default:}
        c.access.Lock()
        var removed int64
        for len(buffers)<batchSize {
            packet,cost,loaded:=c.popLocked();if !loaded {break}
            removed+=int64(cost);buffers=append(buffers,packet.buffer);destinations=append(destinations,packet.destination)
        }
        if removed!=0 {c.service.queuedBytes.Add(-removed)}
        c.access.Unlock()
        if len(buffers)>0 {
            // Headroom conversion only when necessary and outside the queue lock.
            for i,b:=range buffers {buffers[i]=options.Copy(b)}
            return
        }
        select {case <-c.readSignal:case <-c.doneChan:return nil,nil,io.ErrClosedPipe;case <-c.readDeadline.Wait():return nil,nil,os.ErrDeadlineExceeded}
    }
}''')
p=D/'sing-tun/drop_counter.go'
edit(p,'total := c.total.Add(1)','c.recordN(dropLogger,prefix,kind,1)\n}\n\nfunc (c *dropCounter) recordN(dropLogger logger.Logger, prefix string, kind string, count uint64) {\n\ttotal := c.total.Add(count)')
# The actual Go TUN engine collects only the already-read burst. No added
# scheduling wait; flush at all existing packet-upload flush boundaries.
p=D/'sing-tun/stack_go_engine.go'
edit(p,'udpNat               *UDPNat','udpNat               *UDPNat\n\tnatBatchConn *UDPNatConn\n\tnatBatch [64]udpNatPacket\n\tnatBatchCount int')
for p in [D/'sing-tun/stack_go_engine.go',D/'sing-tun/stack_go_udp.go']:
    n=get(p).count('e.flushPacketUploads()')
    assert n>0
    edit(p,'e.flushPacketUploads()','e.flushNatBatch()\n\te.flushPacketUploads()',n)
p=D/'sing-tun/stack_go_udp.go'
edit(p,'conn.enqueue(buffer, destination)\n\te.wokeHandlerThisBurst = true','e.queueNatPacket(conn,buffer,destination)\n\te.wokeHandlerThisBurst = true')
files[p]=get(p)+r'''

func (e *goEngine) queueNatPacket(conn *UDPNatConn, buffer *buf.Buffer, destination M.Socksaddr) {
    if e.natBatchConn!=conn || e.natBatchCount==len(e.natBatch) {e.flushNatBatch();e.natBatchConn=conn}
    e.natBatch[e.natBatchCount]=udpNatPacket{buffer:buffer,destination:destination}
    e.natBatchCount++
}
func (e *goEngine) flushNatBatch() {
    if e.natBatchCount==0 {return}
    e.natBatchConn.enqueueBatch(e.natBatch[:e.natBatchCount])
    clear(e.natBatch[:e.natBatchCount]);e.natBatchCount=0;e.natBatchConn=nil
}
'''
# quic-go receives groups into the caller's existing scratch. The receive
# ring has the original limit of 128 and allocates payload only if admitted.
p=D/'quic-go/datagram_queue.go'
edit(p,'rcvQueue [][]byte','rcvQueue [maxDatagramRcvQueueLen][]byte\n\trcvHead int\n\trcvCount int')
func(p,'func (h *datagramQueue) HandleDatagramFrame(',r'''func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {
    mqtrace.Tuic(mqtrace.QuicDecoded,f.Data)
    h.rcvMx.Lock()
    queued:=h.rcvCount<len(h.rcvQueue)
    if queued {
        data:=make([]byte,len(f.Data));copy(data,f.Data)
        empty:=h.rcvCount==0
        h.rcvQueue[(h.rcvHead+h.rcvCount)%len(h.rcvQueue)]=data;h.rcvCount++
        mqtrace.Tuic(mqtrace.QuicRxQueued,data)
        if empty {select {case h.rcvd<-struct{}{}:default:}}
    }
    h.rcvMx.Unlock()
    if !queued {
        if h.logger.Debug(){h.logger.Debugf("Discarding received DATAGRAM frame (%d bytes payload)",len(f.Data))}
        if h.qlogger!=nil {h.qlogger.RecordEvent(qlog.DatagramDropped{Direction:qlog.DirectionReceiving,Raw:qlog.RawInfo{Length:len(f.Data),PayloadLength:qlog.OmitLength},Trigger:"buffer_full"})}
    }
}''')
func(p,'func (h *datagramQueue) Receive(',r'''func (h *datagramQueue) Receive(ctx context.Context) ([]byte,error) {
    var one [1][]byte
    _,err:=h.ReceiveBatch(ctx,one[:]);return one[0],err
}

func (h *datagramQueue) ReceiveBatch(ctx context.Context,dst [][]byte)(int,error){
    if len(dst)==0{return 0,nil}
    if err:=context.Cause(ctx);err!=nil{return 0,err}
    for {
        h.rcvMx.Lock()
        n:=min(len(dst),h.rcvCount)
        for i:=0;i<n;i++ {
            dst[i]=h.rcvQueue[h.rcvHead];h.rcvQueue[h.rcvHead]=nil
            h.rcvHead=(h.rcvHead+1)%len(h.rcvQueue);h.rcvCount--
            mqtrace.Tuic(mqtrace.QuicRxOut,dst[i])
        }
        if h.rcvCount>0 {select {case h.rcvd<-struct{}{}:default:}}
        h.rcvMx.Unlock()
        if n>0{return n,nil}
        select {case <-h.rcvd:case <-h.closed:return 0,h.closeErr;case <-ctx.Done():return 0,ctx.Err()}
    }
}''')
p=D/'quic-go/connection.go'
anchor='// LocalAddr returns the local address of the QUIC connection.'
edit(p,anchor,r'''// ReceiveDatagrams waits for one DATAGRAM and drains only the already ready suffix.
func (c *Conn) ReceiveDatagrams(ctx context.Context,dst [][]byte)(int,error){
    if !c.config.EnableDatagrams{return 0,errors.New("datagram support disabled")}
    return c.datagramQueue.ReceiveBatch(ctx,dst)
}

'''+anchor)
# TUIC server/client receive queue. Same 64-message bound; one mutex and one
# wake per group, no chan operation per packet, release rejected buffers.
p=D/'sing-quic/tuic/packet.go'
edit(p,'data            chan *udpMessage','data [64]*udpMessage\n\tdataMu sync.Mutex\n\tdataHead,dataCount int\n\tdataSignal chan struct{}\n\treadBatchBuffers []*buf.Buffer\n\treadBatchDestinations []M.Socksaddr')
edit(p,'data:         make(chan *udpMessage, 64),','dataSignal: make(chan struct{},1),')
func(p,'func (c *udpPacketConn) ReadPacket(',r'''func (c *udpPacketConn) ReadPacket(buffer *buf.Buffer) (destination M.Socksaddr,err error) {
    var one [1]*udpMessage
    if _,err=c.readMessages(one[:]);err!=nil{return M.Socksaddr{},err}
    p:=one[0];destination=p.destination;_,err=buffer.ReadOnceFrom(p.data);p.releaseMessage();return
}''')
func(p,'func (c *udpPacketConn) ReadFrom(',r'''func (c *udpPacketConn) ReadFrom(p []byte)(n int,addr net.Addr,err error){
    var one [1]*udpMessage
    if _,err=c.readMessages(one[:]);err!=nil{return 0,nil,err}
    pkt:=one[0];n=copy(p,pkt.data.Bytes())
    if pkt.destination.IsDomain(){addr=pkt.destination}else{addr=pkt.destination.UDPAddr()}
    pkt.releaseMessage();return n,addr,nil
}''')
func(p,'func (c *udpPacketConn) inputPacket(',r'''func (c *udpPacketConn) completePacket(message *udpMessage)*udpMessage {
    mqtrace.Mark(mqtrace.TuicDecoded,message.data.Bytes())
    if message.fragmentTotal<=1 {return message}
    return c.defragger.feed(message)
}
func (c *udpPacketConn) inputPacket(message *udpMessage) {
    if m:=c.completePacket(message);m!=nil {one:=[1]*udpMessage{m};c.enqueueMessages(one[:])}
}
func (c *udpPacketConn) enqueueMessages(messages []*udpMessage) {
    c.dataMu.Lock()
    accepted:=0;empty:=c.dataCount==0
    if c.ctx.Err()==nil {
        accepted=min(len(messages),len(c.data)-c.dataCount)
        for _,m:=range messages[:accepted] {
            c.data[(c.dataHead+c.dataCount)%len(c.data)]=m;c.dataCount++
            mqtrace.Mark(mqtrace.TuicQueued,m.data.Bytes())
        }
    }
    c.dataMu.Unlock()
    if empty&&accepted>0 {select {case c.dataSignal<-struct{}{}:default:}}
    for _,m:=range messages[accepted:] {m.releaseMessage()}
}
func (c *udpPacketConn) readMessages(dst []*udpMessage)(int,error){
    if len(dst)==0{return 0,nil}
    for {
        select{case <-c.ctx.Done():return 0,io.ErrClosedPipe;case <-c.readDeadline.Wait():return 0,os.ErrDeadlineExceeded;default:}
        c.dataMu.Lock();n:=min(len(dst),c.dataCount)
        for i:=0;i<n;i++ {
            dst[i]=c.data[c.dataHead];c.data[c.dataHead]=nil
            c.dataHead=(c.dataHead+1)%len(c.data);c.dataCount--
            mqtrace.Mark(mqtrace.TuicOut,dst[i].data.Bytes())
        }
        if c.dataCount>0 {select{case c.dataSignal<-struct{}{}:default:}}
        c.dataMu.Unlock()
        if n>0{return n,nil}
        select{case <-c.dataSignal:case <-c.ctx.Done():return 0,io.ErrClosedPipe;case <-c.readDeadline.Wait():return 0,os.ErrDeadlineExceeded}
    }
}
func (c *udpPacketConn) clearMessages(){
    c.dataMu.Lock()
    for c.dataCount>0 {m:=c.data[c.dataHead];c.data[c.dataHead]=nil;c.dataHead=(c.dataHead+1)%len(c.data);c.dataCount--;m.releaseMessage()}
    c.dataMu.Unlock()
}''')
edit(p,'c.cancel(err)\n\tif !c.isServer {','c.cancel(err)\n\tc.clearMessages()\n\tif !c.isServer {')
p=D/'sing-quic/tuic/packet_wait.go'
# original imports io/os no longer used: the queue implements deadline handling.
edit(p,'\t"io"\n\t"os"\n','')
# imported mqtrace by earlier trace patch, now all tracing at actual pop.
edit(p,'\t"github.com/sagernet/sing/common/mqtrace"\n','')
files[p]=get(p).split('func (c *udpPacketConn) InitializeReadWaiter(',1)[0]+r'''func (c *udpPacketConn) InitializeReadWaiter(options N.ReadWaitOptions) bool {c.readWaitOptions=options;return false}
func (c *udpPacketConn) takeMessage(p *udpMessage)(*buf.Buffer,M.Socksaddr){
    b,addr:=p.data,p.destination;p.release();return c.readWaitOptions.Copy(b),addr
}
func (c *udpPacketConn) WaitReadPacket()(buffer *buf.Buffer,destination M.Socksaddr,err error){
    var one [1]*udpMessage
    if _,err=c.readMessages(one[:]);err!=nil{return nil,M.Socksaddr{},err}
    buffer,destination=c.takeMessage(one[0]);return
}
func (c *udpPacketConn) CreatePacketBatchReadWaiter()(N.PacketBatchReadWaiter,bool){return c,true}
func (c *udpPacketConn) WaitReadPackets()([]*buf.Buffer,[]M.Socksaddr,error){
    var messages [64]*udpMessage
    n,err:=c.readMessages(messages[:min(len(messages),max(1,c.readWaitOptions.BatchSize))]);if err!=nil{return nil,nil,err}
    clear(c.readBatchBuffers);clear(c.readBatchDestinations)
    c.readBatchBuffers=c.readBatchBuffers[:0];c.readBatchDestinations=c.readBatchDestinations[:0]
    for _,m:=range messages[:n] {b,addr:=c.takeMessage(m);c.readBatchBuffers=append(c.readBatchBuffers,b);c.readBatchDestinations=append(c.readBatchDestinations,addr)}
    return c.readBatchBuffers,c.readBatchDestinations,nil
}
'''
# The server consumes ready QUIC groups and admits contiguous associations in
# groups. Stream-mode input retains the same single-message fallback.
p=D/'sing-quic/tuic/service_packet.go'
func(p,'func (s *serverSession[U]) loopMessages(',r'''func (s *serverSession[U]) loopMessages(){
    select{case <-s.connDone:return;case <-s.authDone:}
    var datagrams [64][]byte
    var messages [64]*udpMessage
    for {
        n,err:=s.quicConn.ReceiveDatagrams(s.ctx,datagrams[:]);if err!=nil{s.closeWithError(E.Cause(err,"receive message"));return}
        var conn *udpPacketConn;count:=0
        flush:=func(){if count>0{conn.enqueueMessages(messages[:count]);clear(messages[:count]);count=0}}
        for _,data:=range datagrams[:n] {
            message,hErr:=decodeServerMessage(data)
            if hErr!=nil {flush();s.closeWithError(E.Cause(hErr,"handle message"));return}
            if message==nil{continue}
            next:=s.getUDPConnection(message,false)
            if next!=conn{flush();conn=next}
            if complete:=conn.completePacket(message);complete!=nil {messages[count]=complete;count++}
        }
        flush();clear(datagrams[:n])
    }
}''')
func(p,'func (s *serverSession[U]) handleMessage(',r'''func decodeServerMessage(data []byte)(*udpMessage,error){
    if len(data)<2{return nil,E.New("invalid message")}
    if data[0]!=Version{return nil,E.New("unknown version ",data[0])}
    switch data[1] {
    case CommandPacket:
        message:=allocMessage();err:=decodeUDPMessage(message,data[2:]);if err!=nil{message.releaseMessage();return nil,E.Cause(err,"decode UDP message")};return message,nil
    case CommandHeartbeat:return nil,nil
    default:return nil,E.New("unknown command ",data[0])
    }
}
func (s *serverSession[U]) handleMessage(data []byte)error {
    message,err:=decodeServerMessage(data);if err!=nil{return err};if message!=nil{s.handleUDPMessage(message,false)};return nil
}''')
edit(p,'func (s *serverSession[U]) handleUDPMessage(message *udpMessage, udpStream bool) {','func (s *serverSession[U]) handleUDPMessage(message *udpMessage, udpStream bool) {\n\ts.getUDPConnection(message,udpStream).inputPacket(message)\n}\n\nfunc (s *serverSession[U]) getUDPConnection(message *udpMessage, udpStream bool) *udpPacketConn {')
edit(p,'\tudpConn.inputPacket(message)\n}','\treturn udpConn\n}')
for p,s in files.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,files)])
print('QUEUE_FIX_FILES='+str(len(files)),flush=True)
