//go:build linux && cgo && with_zeptun && with_zeptun_native

package zeptun

import (
 "context"
 "fmt"
 "io"
 "net"
 "os"
 "sync"
 "time"

 "github.com/sagernet/sing-box/adapter"
 C "github.com/sagernet/sing-box/constant"
 "github.com/sagernet/sing-box/log"
 "github.com/sagernet/sing/common/buf"
 M "github.com/sagernet/sing/common/metadata"
 N "github.com/sagernet/sing/common/network"
)

// RouterProvider attaches the one Zeptun TCP/IP stack to the existing Router.
// The existing outbound API is still blocking, so bounded ownership queues
// cross the callback boundary. No socketpair, SOCKS, TPROXY, second TUN or
// additional IP stack is created. This is the compatibility bridge, not
// yet the final direct native QUIC provider. All route decisions stay in
// Router, including DNS hijack, sniffing, route overrides and tracking.
const (
 flowQueueBytes = 256 << 10
 providerQueueBytes = 64 << 20
 maxBridgeFlows = 16384
 maxQueuedPackets = 256
)

type RouterProvider struct {
 ctx context.Context
 cancel context.CancelFunc
 router adapter.Router
 tag string
 mu sync.Mutex
 stopped bool
 streams map[Token]*streamEndpoint
 packets map[Token]*packetEndpoint
 readyStream [][]Token
 readyUDP [][]Token
 wake chan uint16
 pendingWake []bool
 wakeDone chan struct{}
 queuedBytes int
 blockedInput map[*streamEndpoint]struct{}
 blockedOutput map[*streamEndpoint]struct{}
}

func NewRouterProvider(ctx context.Context,router adapter.Router,tag string,workers int)*RouterProvider{
 if workers<1||workers>65535{panic("invalid Zeptun worker count")}
 ctx,cancel:=context.WithCancel(ctx)
 return &RouterProvider{ctx:ctx,cancel:cancel,router:router,tag:tag,
 streams:make(map[Token]*streamEndpoint),packets:make(map[Token]*packetEndpoint),
 readyStream:make([][]Token,workers),readyUDP:make([][]Token,workers),
 blockedInput:make(map[*streamEndpoint]struct{}),blockedOutput:make(map[*streamEndpoint]struct{}),
 wake:make(chan uint16,workers),pendingWake:make([]bool,workers),wakeDone:make(chan struct{})}
}
func(p *RouterProvider) valid(t Token)bool{return t.ID!=0&&int(t.Worker)<len(p.pendingWake)}
func(p *RouterProvider) signal(t Token){
 if p.stopped||p.pendingWake[t.Worker]{return}
 p.pendingWake[t.Worker]=true
 p.wake<-t.Worker // at most one pending entry per worker, capacity = workers
}
func(p *RouterProvider) RunWake(e *ProviderEngine){
 go func(){
  defer close(p.wakeDone)
  for{
   select{
   case <-p.ctx.Done():return
   case worker:=<-p.wake:
    p.mu.Lock();p.pendingWake[worker]=false;stopped:=p.stopped;p.mu.Unlock()
    if stopped{return}
    _=e.WakeStream(worker)
    _=e.WakeUDP(worker)
   }
  }
 }()
}
// Stop wake producers before destroying the native callback context.
func(p *RouterProvider) Stop(){
 p.mu.Lock()
 if !p.stopped{
  p.stopped=true;p.cancel()
  for _,s:=range p.streams{s.nativeClosed=true;s.cancel();s.cond.Broadcast()}
  for _,s:=range p.packets{s.nativeClosed=true;s.cancel();s.cond.Broadcast()}
 }
 p.mu.Unlock()
}
func(p *RouterProvider) JoinWake(){<-p.wakeDone}
func(p *RouterProvider) metadata(f Flow)adapter.InboundContext{
 network:=N.NetworkTCP;if f.Protocol==17{network=N.NetworkUDP}
 return adapter.InboundContext{Inbound:p.tag,InboundType:C.TypeTun,Network:network,
 Source:M.SocksaddrFromNetIP(f.Source),Destination:M.SocksaddrFromNetIP(f.Destination)}
}
type endpoint struct{
 p *RouterProvider
 token Token
 flow Flow
 ctx context.Context
 cancel context.CancelFunc
 cond *sync.Cond
 nativeClosed,routerClosed bool
 rd,wd time.Time
}
func(p *RouterProvider) newEndpoint(t Token,f Flow)*endpoint{
 ctx,cancel:=context.WithCancel(p.ctx)
 return &endpoint{p:p,token:t,flow:f,ctx:log.ContextWithNewID(ctx),cancel:cancel,cond:sync.NewCond(&p.mu)}
}
func(e *endpoint) LocalAddr()net.Addr{return M.SocksaddrFromNetIP(e.flow.Source)}
func(e *endpoint) RemoteAddr()net.Addr{return M.SocksaddrFromNetIP(e.flow.Destination)}
func(e *endpoint) SetDeadline(t time.Time)error{e.p.mu.Lock();defer e.p.mu.Unlock();e.rd,e.wd=t,t;e.cond.Broadcast();return nil}
func(e *endpoint) SetReadDeadline(t time.Time)error{e.p.mu.Lock();defer e.p.mu.Unlock();e.rd=t;e.cond.Broadcast();return nil}
func(e *endpoint) SetWriteDeadline(t time.Time)error{e.p.mu.Lock();defer e.p.mu.Unlock();e.wd=t;e.cond.Broadcast();return nil}
func(e *endpoint) wait(read bool)error{
 if e.nativeClosed||e.routerClosed||e.p.stopped{return net.ErrClosed}
 deadline:=e.wd;if read{deadline=e.rd}
 if !deadline.IsZero()&&!time.Now().Before(deadline){return os.ErrDeadlineExceeded}
 var timer *time.Timer
 if !deadline.IsZero(){timer=time.AfterFunc(time.Until(deadline),func(){e.p.mu.Lock();e.cond.Broadcast();e.p.mu.Unlock()})}
 e.cond.Wait()
 if timer!=nil{timer.Stop()}
 return nil
}
// Called under p.mu. Global memory released by one flow must also wake
// streams blocked by the shared budget, not just its own writers.
func(p *RouterProvider) freed(n int){
 if n<=0{return}
 p.queuedBytes-=n
 for s:=range p.blockedInput{delete(p.blockedInput,s);s.ready(StreamWritable)}
 for s:=range p.blockedOutput{delete(p.blockedOutput,s);s.cond.Broadcast()}
}
type bytesQueue struct{chunks [][]byte;size int}
func(q *bytesQueue) put(p *RouterProvider,b []byte)int{
 n:=min(len(b),flowQueueBytes-q.size,providerQueueBytes-p.queuedBytes)
 if n<=0{return 0}
 q.chunks=append(q.chunks,append([]byte(nil),b[:n]...));q.size+=n;p.queuedBytes+=n;return n
}
func(q *bytesQueue) read(p *RouterProvider,b []byte)int{
 n:=0
 for len(q.chunks)>0&&n<len(b){
  k:=copy(b[n:],q.chunks[0]);n+=k;q.chunks[0]=q.chunks[0][k:]
  if len(q.chunks[0])==0{q.chunks[0]=nil;q.chunks=q.chunks[1:]}
 }
 q.size-=n;p.freed(n)
 if q.size==0{q.chunks=nil}
 return n
}
func(q *bytesQueue) clear(p *RouterProvider){p.freed(q.size);*q=bytesQueue{}}
type streamEndpoint struct{
 *endpoint
 input,output bytesQueue
 inputFIN,outputFIN,failed bool
 flags uint32
}
func(s *streamEndpoint) ready(flags uint32){
 if s.nativeClosed{return}
 if s.flags==0{s.p.readyStream[s.token.Worker]=append(s.p.readyStream[s.token.Worker],s.token)}
 s.flags|=flags;s.p.signal(s.token)
}
func(p *RouterProvider) OpenStream(t Token,f Flow)Verdict{
 p.mu.Lock()
 if p.stopped||!p.valid(t)||f.Protocol!=6||len(p.streams)+len(p.packets)>=maxBridgeFlows||p.streams[t]!=nil{p.mu.Unlock();return Reject}
 s:=&streamEndpoint{endpoint:p.newEndpoint(t,f)}
 p.streams[t]=s;p.mu.Unlock()
 go p.router.RouteConnectionEx(s.ctx,s,p.metadata(f),func(err error){s.finish(err)})
 return Proxy
}
func(p *RouterProvider) WriteStream(t Token,parts [][]byte)int{
 p.mu.Lock();defer p.mu.Unlock()
 s:=p.streams[t];if s==nil||s.nativeClosed||s.failed||s.routerClosed||s.inputFIN{return StreamError}
 n:=0;for _,b:=range parts{k:=s.input.put(p,b);n+=k;if k<len(b){break}}
 if p.queuedBytes>=providerQueueBytes&&s.input.size<flowQueueBytes{p.blockedInput[s]=struct{}{}}
 if n==0{return StreamWouldBlock};s.cond.Broadcast();return n
}
func(p *RouterProvider) ReadStream(t Token,b []byte)int{
 p.mu.Lock();defer p.mu.Unlock()
 s:=p.streams[t];if s==nil||s.nativeClosed||s.failed{return StreamError}
 if n:=s.output.read(p,b);n>0{s.cond.Broadcast();return n}
 if s.outputFIN||s.routerClosed{return 0}
 return StreamWouldBlock
}
func(p *RouterProvider) ShutdownStream(t Token)int{
 p.mu.Lock();defer p.mu.Unlock()
 s:=p.streams[t];if s==nil||s.nativeClosed{return -1}
 s.inputFIN=true;s.cond.Broadcast();return 1
}
func(p *RouterProvider) CloseStream(t Token){
 p.mu.Lock();defer p.mu.Unlock()
 if s:=p.streams[t];s!=nil{
  delete(p.streams,t);delete(p.blockedInput,s);delete(p.blockedOutput,s);s.nativeClosed=true;s.input.clear(p);s.output.clear(p);s.cancel();s.cond.Broadcast()
 }
}
func(p *RouterProvider) PollStream(w uint16)(StreamEvent,bool){
 p.mu.Lock();defer p.mu.Unlock()
 if int(w)>=len(p.readyStream){return StreamEvent{},false}
 for len(p.readyStream[w])>0{
  t:=p.readyStream[w][0];p.readyStream[w]=p.readyStream[w][1:]
  s:=p.streams[t];if s==nil||s.flags==0{continue}
  f:=s.flags;s.flags=0;return StreamEvent{Flow:s.flow,Token:t,Flags:f},true
 }
 return StreamEvent{},false
}
func(s *streamEndpoint) Read(b []byte)(int,error){
 if len(b)==0{return 0,nil}
 p:=s.p;p.mu.Lock();defer p.mu.Unlock()
 for{
  if s.nativeClosed||s.failed||s.routerClosed||p.stopped{return 0,net.ErrClosed}
  if n:=s.input.read(p,b);n>0{s.ready(StreamWritable);return n,nil}
  if s.inputFIN{return 0,io.EOF}
  if err:=s.wait(true);err!=nil{return 0,err}
 }
}
func(s *streamEndpoint) Write(b []byte)(int,error){
 p:=s.p;p.mu.Lock();defer p.mu.Unlock();n:=0
 for n<len(b){
  if s.nativeClosed||s.failed||s.routerClosed||s.outputFIN||p.stopped{return n,net.ErrClosed}
  k:=s.output.put(p,b[n:]);n+=k
  if k>0{s.ready(StreamReadable);continue}
  if p.queuedBytes>=providerQueueBytes{p.blockedOutput[s]=struct{}{}}
  err:=s.wait(false);delete(p.blockedOutput,s);if err!=nil{return n,err}
 }
 return n,nil
}
func(s *streamEndpoint) CloseWrite()error{s.p.mu.Lock();defer s.p.mu.Unlock();s.outputFIN=true;s.ready(StreamReadable);s.cond.Broadcast();return nil}
func(s *streamEndpoint) Close()error{s.finish(nil);return nil}
func(s *streamEndpoint) finish(err error){
 p:=s.p;p.mu.Lock();defer p.mu.Unlock()
 s.routerClosed=true;s.outputFIN=true;delete(p.blockedInput,s);delete(p.blockedOutput,s);s.input.clear(p)
 if err!=nil{s.failed=true;s.output.clear(p);s.ready(StreamFailed)}else{s.ready(StreamReadable)}
 s.cond.Broadcast()
}

var traceUDPBridge=os.Getenv("MIRZA_UDP_TRACE")=="1"

type packetGroup struct{data []byte;segment int}
type packetQueue struct{groups []packetGroup;size int}
func(q *packetQueue) push(p *RouterProvider,data []byte,segment int)bool{
 if len(q.groups)>=maxQueuedPackets||len(data)>flowQueueBytes-q.size||len(data)>providerQueueBytes-p.queuedBytes{return false}
 q.groups=append(q.groups,packetGroup{append([]byte(nil),data...),segment});q.size+=len(data);p.queuedBytes+=len(data);return true
}
func(q *packetQueue) take(p *RouterProvider)([]byte,bool){
 if len(q.groups)==0{return nil,false}
 g:=&q.groups[0];n:=len(g.data)
 if g.segment>0&&g.segment<n{n=g.segment}
 b:=g.data[:n];g.data=g.data[n:];q.size-=n;p.freed(n)
 if len(g.data)==0{q.groups[0]=packetGroup{};q.groups=q.groups[1:];if len(q.groups)==0{q.groups=nil}}
 return b,true
}
func(q *packetQueue) clear(p *RouterProvider){p.freed(q.size);*q=packetQueue{}}
type packetEndpoint struct{*endpoint;input,output packetQueue;ready bool;readOptions N.ReadWaitOptions}
func(p *RouterProvider) OpenUDP(t Token,f Flow,_ []byte,_ uint16)Verdict{
 p.mu.Lock()
 if p.stopped||!p.valid(t)||f.Protocol!=17||len(p.streams)+len(p.packets)>=maxBridgeFlows||p.packets[t]!=nil{p.mu.Unlock();return Reject}
 s:=&packetEndpoint{endpoint:p.newEndpoint(t,f)};p.packets[t]=s;p.mu.Unlock()
 // Zeptun calls SendUDP for the first datagram after OpenUDP; don't enqueue twice.
 go p.router.RoutePacketConnectionEx(s.ctx,s,p.metadata(f),func(error){_ = s.Close()})
 return Proxy
}
func(p *RouterProvider) SendUDP(t Token,b []byte,segment uint16)bool{
 if traceUDPBridge {fmt.Fprintf(os.Stderr,"UDP_TRACE zeptun.send len=%d segment=%d\n",len(b),segment)}
 p.mu.Lock();defer p.mu.Unlock()
 s:=p.packets[t];if s==nil||s.nativeClosed||s.routerClosed||p.stopped{return false}
 if !s.input.push(p,b,int(segment)){return false}
 s.cond.Broadcast();return true
}
func(p *RouterProvider) CloseUDP(t Token){
 p.mu.Lock();defer p.mu.Unlock()
 if s:=p.packets[t];s!=nil{
  delete(p.packets,t);s.nativeClosed=true;s.input.clear(p);s.output.clear(p);s.cancel();s.cond.Broadcast()
 }
}
func(p *RouterProvider) ReceiveUDP(w uint16,b []byte)(Datagram,bool){
 p.mu.Lock();defer p.mu.Unlock()
 if int(w)>=len(p.readyUDP){return Datagram{},false}
 for len(p.readyUDP[w])>0{
  t:=p.readyUDP[w][0];p.readyUDP[w]=p.readyUDP[w][1:]
  s:=p.packets[t];if s==nil{continue}
  data,ok:=s.output.take(p);s.ready=false
  if len(s.output.groups)>0{s.ready=true;p.readyUDP[w]=append(p.readyUDP[w],t)}
  s.cond.Broadcast()
  if !ok||len(data)>len(b){continue}
  if traceUDPBridge {fmt.Fprintf(os.Stderr,"UDP_TRACE zeptun.recv len=%d cap=%d\n",len(data),len(b))}
  copy(b,data);return Datagram{Flow:s.flow,Token:t,Size:len(data)},true
 }
 return Datagram{},false
}
func(s *packetEndpoint) next()([]byte,error){
 p:=s.p;p.mu.Lock();defer p.mu.Unlock()
 for{
  if s.nativeClosed||s.routerClosed||p.stopped{return nil,net.ErrClosed}
  if b,ok:=s.input.take(p);ok{return b,nil}
  if err:=s.wait(true);err!=nil{return nil,err}
 }
}
func(s *packetEndpoint) ReadPacket(b *buf.Buffer)(M.Socksaddr,error){
 data,e:=s.next();if e!=nil{return M.Socksaddr{},e}
 if len(data)>b.FreeLen(){return M.Socksaddr{},N.ErrPacketTooBig}
 _,e=b.Write(data);return M.SocksaddrFromNetIP(s.flow.Destination),e
}
func(s *packetEndpoint) InitializeReadWaiter(o N.ReadWaitOptions)bool{s.readOptions=o;return false}
func(s *packetEndpoint) WaitReadPacket()(*buf.Buffer,M.Socksaddr,error){
 data,e:=s.next();if e!=nil{return nil,M.Socksaddr{},e}
 b:=s.readOptions.NewBufferSize(len(data));if traceUDPBridge {fmt.Fprintf(os.Stderr,"UDP_TRACE zeptun.waitread len=%d cap=%d\n",len(data),b.FreeLen())};_,e=b.Write(data);if e!=nil{b.Release();return nil,M.Socksaddr{},e}
 s.readOptions.PostReturn(b);return b,M.SocksaddrFromNetIP(s.flow.Destination),nil
}
func(s *packetEndpoint) WritePacket(b *buf.Buffer,_ M.Socksaddr)error{
 if traceUDPBridge {fmt.Fprintf(os.Stderr,"UDP_TRACE zeptun.write len=%d\n",b.Len())}
 defer b.Release()
 p:=s.p;p.mu.Lock();defer p.mu.Unlock()
 if s.nativeClosed||s.routerClosed||p.stopped{return net.ErrClosed}
 // One Zeptun association is a full five-tuple. Router may have rewritten
 // its destination (DNS/FakeIP); replies use the original TUN tuple.
 if !s.output.push(p,b.Bytes(),0){return N.ErrPacketTooBig}
 if !s.ready{s.ready=true;p.readyUDP[s.token.Worker]=append(p.readyUDP[s.token.Worker],s.token)}
 p.signal(s.token);return nil
}
func(s *packetEndpoint) Close()error{
 p:=s.p;p.mu.Lock();defer p.mu.Unlock()
 s.routerClosed=true;s.input.clear(p);s.cond.Broadcast();return nil
}
var _ TransportProvider=(*RouterProvider)(nil)
var _ net.Conn=(*streamEndpoint)(nil)
var _ N.PacketConn=(*packetEndpoint)(nil)
var _ N.PacketReadWaiter=(*packetEndpoint)(nil)
