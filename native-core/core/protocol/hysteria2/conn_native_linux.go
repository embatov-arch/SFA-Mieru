//go:build linux && cgo && with_ngtcp2

package hysteria2

import(
 "errors"
 "io"
 "net"
 "os"
 "strings"
 "time"

 "github.com/sagernet/sing/common/buf"
 M "github.com/sagernet/sing/common/metadata"
 N "github.com/sagernet/sing/common/network"
 mq "github.com/shenaba/2s-ui/core/transport/ngtcp2"
)
func waitNative(ch <-chan struct{},deadline time.Time)error{
 if deadline.IsZero(){<-ch;return nil}
 d:=time.Until(deadline);if d<=0{return os.ErrDeadlineExceeded}
 timer:=time.NewTimer(d);defer timer.Stop()
 select{case <-ch:return nil;case <-timer.C:return os.ErrDeadlineExceeded}
}
type nativeStreamConn struct{
 s *nativeSession
 id int64
 closed,replied,writeClosed bool
 rd,wd time.Time
}
func(c *nativeStreamConn) Read(b []byte)(int,error){
 if len(b)==0{return 0,nil}
 h:=c.s.owner
 for{
  h.mu.Lock()
  if c.closed||c.s.dead{h.mu.Unlock();return 0,net.ErrClosed}
  if !c.rd.IsZero()&&!time.Now().Before(c.rd){h.mu.Unlock();return 0,os.ErrDeadlineExceeded}
  n,e:=c.s.handle.Read(c.id,b)
  if n>0||e!=nil{if n>0{h.wake.Signal()};h.mu.Unlock();return n,e}
  ch,d:=h.changed,c.rd;h.mu.Unlock()
  if e=waitNative(ch,d);e!=nil{return 0,e}
 }
}
func(c *nativeStreamConn) reply(ok bool,msg string)error{
 h:=c.s.owner
 msg=strings.ReplaceAll(msg,"\x00","");if len(msg)>4096{msg=msg[:4096]}
 for{
  h.mu.Lock()
  if c.closed||c.s.dead{h.mu.Unlock();return net.ErrClosed}
  if h.tuic!=nil&&!ok{e:=c.s.handle.Abort(c.id,0);h.signalLocked();h.mu.Unlock();return e}
  if c.replied{h.mu.Unlock();if ok{return nil};return os.ErrInvalid}
  if !c.wd.IsZero()&&!time.Now().Before(c.wd){h.mu.Unlock();return os.ErrDeadlineExceeded}
  accepted,e:=c.s.handle.ReplyTCP(c.id,ok,msg)
  if accepted{c.replied=true;h.wake.Signal();h.mu.Unlock();return nil}
  if e!=nil{h.mu.Unlock();return e}
  ch,d:=h.changed,c.wd;h.mu.Unlock()
  if e=waitNative(ch,d);e!=nil{return e}
 }
}
func(c *nativeStreamConn) HandshakeSuccess()error{return c.reply(true,"")}
func(c *nativeStreamConn) HandshakeFailure(e error)error{if e==nil{e=errors.New("connection failed")};return c.reply(false,e.Error())}
func(c *nativeStreamConn) send(b []byte,fin bool)error{
 h:=c.s.owner
 for{
  h.mu.Lock()
  if c.closed||c.s.dead{h.mu.Unlock();return net.ErrClosed}
  if c.writeClosed{h.mu.Unlock();if fin{return nil};return io.ErrClosedPipe}
  if !c.wd.IsZero()&&!time.Now().Before(c.wd){h.mu.Unlock();return os.ErrDeadlineExceeded}
  ok,e:=c.s.handle.Write(c.id,b,fin)
  if ok{if fin{c.writeClosed=true};h.wake.Signal();h.mu.Unlock();return nil}
  if e!=nil{h.mu.Unlock();return e}
  ch,d:=h.changed,c.wd;h.mu.Unlock()
  if e=waitNative(ch,d);e!=nil{return e}
 }
}
func(c *nativeStreamConn) Write(b []byte)(int,error){
 if len(b)==0{return 0,nil}
 if e:=c.HandshakeSuccess();e!=nil{return 0,e}
 sent:=0
 for sent<len(b){
  n:=len(b)-sent;if n>32768{n=32768}
  if e:=c.send(b[sent:sent+n],false);e!=nil{return sent,e}
  sent+=n
 }
 return sent,nil
}
func(c *nativeStreamConn) CloseWrite()error{if e:=c.HandshakeSuccess();e!=nil{return e};return c.send(nil,true)}
func(c *nativeStreamConn) CloseRead()error{
 h:=c.s.owner;h.mu.Lock();defer h.mu.Unlock()
 if c.closed||c.s.dead{return nil}
 e:=c.s.handle.StopRead(c.id);h.signalLocked();return e
}
func(c *nativeStreamConn) Close()error{
 h:=c.s.owner;h.mu.Lock();defer h.mu.Unlock()
 if c.closed{return nil};c.closed=true
 var e error;if !c.s.dead{e=c.s.handle.Finish(c.id)}
 h.signalLocked();return e
}
func(c *nativeStreamConn) LocalAddr()net.Addr{return c.s.owner.listener.UDPAddr()}
func(c *nativeStreamConn) RemoteAddr()net.Addr{return c.s.peer}
func(c *nativeStreamConn) SetDeadline(t time.Time)error{h:=c.s.owner;h.mu.Lock();c.rd=t;c.wd=t;h.signalLocked();h.mu.Unlock();return nil}
func(c *nativeStreamConn) SetReadDeadline(t time.Time)error{h:=c.s.owner;h.mu.Lock();c.rd=t;h.signalLocked();h.mu.Unlock();return nil}
func(c *nativeStreamConn) SetWriteDeadline(t time.Time)error{h:=c.s.owner;h.mu.Lock();c.wd=t;h.signalLocked();h.mu.Unlock();return nil}

type nativePacket struct{data []byte;destination M.Socksaddr}
type nativePacketConn struct{
 s *nativeSession
 id uint32
 sequence uint16
 queue []nativePacket
 stream bool
 rasm mq.Hysteria2Reassembly
 closed,started bool
 last,rd,wd time.Time
 waitOptions N.ReadWaitOptions
}
func(p *nativePacketConn) closeLocked(){
 if p.closed{return};p.closed=true
 h:=p.s.owner
 for _,packet:=range p.queue{h.queueBytes-=len(packet.data)}
 p.queue=nil;p.rasm.Close();delete(p.s.packets,p.id)
}
func(p *nativePacketConn) Close()error{
 h:=p.s.owner;h.mu.Lock();p.closeLocked();h.signalLocked();h.mu.Unlock();return nil
}
func(p *nativePacketConn) next()(nativePacket,error){
 h:=p.s.owner
 for{
  h.mu.Lock()
  if p.closed||p.s.dead{h.mu.Unlock();return nativePacket{},net.ErrClosed}
  if !p.rd.IsZero()&&!time.Now().Before(p.rd){h.mu.Unlock();return nativePacket{},os.ErrDeadlineExceeded}
  if len(p.queue)>0{
   packet:=p.queue[0];p.queue[0]=nativePacket{};p.queue=p.queue[1:];h.queueBytes-=len(packet.data)
   h.mu.Unlock();return packet,nil
  }
  ch,d:=h.changed,p.rd;h.mu.Unlock()
  if e:=waitNative(ch,d);e!=nil{return nativePacket{},e}
 }
}
func(p *nativePacketConn) ReadPacket(b *buf.Buffer)(M.Socksaddr,error){
 v,e:=p.next();if e!=nil{return M.Socksaddr{},e}
 if len(v.data)>b.FreeLen(){return M.Socksaddr{},N.ErrPacketTooBig}
 _,e=b.Write(v.data);return v.destination,e
}
func(p *nativePacketConn) InitializeReadWaiter(o N.ReadWaitOptions)bool{p.waitOptions=o;return false}
func(p *nativePacketConn) WaitReadPacket()(*buf.Buffer,M.Socksaddr,error){
 v,e:=p.next();if e!=nil{return nil,M.Socksaddr{},e}
 b:=p.waitOptions.NewBufferSize(len(v.data))
 if _,e=b.Write(v.data);e!=nil{b.Release();return nil,M.Socksaddr{},e}
 p.waitOptions.PostReturn(b);return b,v.destination,nil
}
func(p *nativePacketConn) WritePacket(b *buf.Buffer,dst M.Socksaddr)error{
 defer b.Release()
 if b.Len()>65507{return N.ErrPacketTooBig}
 h:=p.s.owner
 for{
  h.mu.Lock()
  if p.closed||p.s.dead{h.mu.Unlock();return net.ErrClosed}
  if !p.wd.IsZero()&&!time.Now().Before(p.wd){h.mu.Unlock();return os.ErrDeadlineExceeded}
  seq:=p.sequence+1;if seq==0{seq++}
  var accepted bool
  var e error
  if h.tuic!=nil{accepted,e=p.sendTUIC(seq,dst,b.Bytes())}else{
   accepted,e=p.s.handle.SendHysteria2(p.id,seq,dst.String(),b.Bytes())
  }
  if accepted{p.sequence=seq;p.last=time.Now();h.wake.Signal();h.mu.Unlock();return nil}
  if e!=nil{h.mu.Unlock();return e}
  ch,d:=h.changed,p.wd;h.mu.Unlock()
  if e=waitNative(ch,d);e!=nil{return e}
 }
}
// Advertise application datagram capacity, NOT QUIC's per-frame MTU.
// This prevents the Router from allocating the old 4096-byte relay buffer.
func(p *nativePacketConn) WriterMTU()int{return 65507}
func(p *nativePacketConn) ReaderMTU()int{return 65507}
func(p *nativePacketConn) LocalAddr()net.Addr{return p.s.owner.listener.UDPAddr()}
func(p *nativePacketConn) SetDeadline(t time.Time)error{h:=p.s.owner;h.mu.Lock();p.rd=t;p.wd=t;h.signalLocked();h.mu.Unlock();return nil}
func(p *nativePacketConn) SetReadDeadline(t time.Time)error{h:=p.s.owner;h.mu.Lock();p.rd=t;h.signalLocked();h.mu.Unlock();return nil}
func(p *nativePacketConn) SetWriteDeadline(t time.Time)error{h:=p.s.owner;h.mu.Lock();p.wd=t;h.signalLocked();h.mu.Unlock();return nil}
var _ net.Conn=(*nativeStreamConn)(nil)
var _ N.PacketConn=(*nativePacketConn)(nil)
var _ N.PacketReadWaiter=(*nativePacketConn)(nil)
