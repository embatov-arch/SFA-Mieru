#!/usr/bin/env python3
"""Apply after unified-stream.py. Reuse its StreamPort/Conn for HTTP/3 CONNECT.
Experimental paired profile. Do not remove quic-go for other protocols.
"""
from pathlib import Path
import subprocess as sp
import re
R=Path(__file__).resolve().parent.parent
SB=R/'sing-box';CORE=R/'modules/mirzaquic-purego';T=CORE/'transport';P=SB/'protocol/tuic';N=SB/'protocol/naive';C=SB/'common/mirzaquic'
F={}
def get(p):return F[p] if p in F else p.read_text()
def replace(p,a,b,n=1):
 s=get(p);assert s.count(a)==n,(str(p),a,s.count(a));F[p]=s.replace(a,b)
def regex(p,a,b,n=1):
 s,k=re.subn(a,b,get(p),flags=re.M);assert k==n,(str(p),a,k);F[p]=s

def new(p,s):
 assert not p.exists(),p;F[p]=s
# Generic net.Conn: move (not copy) the already working TUIC stream adapter.
p=P/'mirza_stream.go';s=get(p)
a=s.index('// Explicit net.Conn deadlines');b=s.index('func (c *mirzaClient) DialConn(');d=s.index('func (s *mirzaStream) Read(')
body=s[a:b]+s[d:]
body=body.replace('mirzaStream','StreamConn').replace('return s.dst','return s.remote')
body,k=re.subn(r'^\s*dst\s+M\.Socksaddr$', '\n\tremote net.Addr',body,flags=re.M);assert k==1
assert 'M.Socksaddr' not in body and 's.dst' not in body
ctor='''func NewStreamConn(ctx context.Context,port *transport.StreamPort,id int64,local,remote net.Addr,onClose func())*StreamConn{
 rctx,rcancel:=context.WithCancelCause(ctx);wctx,wcancel:=context.WithCancelCause(ctx)
 return &StreamConn{port:port,local:local,remote:remote,id:id,rctx:rctx,wctx:wctx,rcancel:rcancel,wcancel:wcancel,onClose:onClose}
}
func(s *StreamConn) SetRemoteAddr(remote net.Addr){s.remote=remote}
func(s *StreamConn) WriteOwnedParts(header []byte,b *buf.Buffer)(int,error){
 s.wmu.Lock();defer s.wmu.Unlock();if s.writeClosed{b.Release();return 0,net.ErrClosed}
 ctx,done:=s.wd.begin(s.wctx);defer done();n,e:=s.port.WriteOwnedParts(ctx,s.id,header,b.Bytes(),b.Release);return n,mirzaOperationError(ctx,e)
}
func(s *StreamConn) WriteParts(parts ...[]byte)(int,error){
 s.wmu.Lock();defer s.wmu.Unlock();if s.writeClosed{return 0,net.ErrClosed}
 ctx,done:=s.wd.begin(s.wctx);defer done();n,e:=s.port.WriteParts(ctx,s.id,parts...);return n,mirzaOperationError(ctx,e)
}
'''
# Ensure the moved code contains all original net.Conn/deadline/ownership methods.
new(C/'stream_linux.go',s[:s.index('package tuic')]+'''package mirzaquic
import (
 "context"
 "net"
 "os"
 "sync"
 "time"
 "github.com/sagernet/sing/common/buf"
 N "github.com/sagernet/sing/common/network"
 "mirzaquic/purego/transport"
)
'''+body+ctor)
dial=s[b:d]
idx=dial.index('\trctx, rcancel := context.WithCancelCause(s.ctx)')
dial=dial[:idx]+''' return mirzaquic.NewStreamConn(s.ctx,s.conn.StreamPort,id,s.raw.LocalAddr(),dst,func(){s.owner.release(s)}),nil
}
'''
F[p]=s[:s.index('package tuic')]+'''package tuic
import (
 "bytes"
 "context"
 "net"
 T "github.com/sagernet/sing-quic/tuic"
 M "github.com/sagernet/sing/common/metadata"
 "github.com/sagernet/sing-box/common/mirzaquic"
)
'''+dial
p=P/'mirza_native_server.go'
replace(p,'\t"github.com/sagernet/sing/common/auth"','\t"github.com/sagernet/sing/common/auth"\n\t"github.com/sagernet/sing-box/common/mirzaquic"')
s=get(p);a=s.index('\trctx, rcancel := context.WithCancelCause(ctx)',s.index('func (s *mirzaNativeService) serveConnect'));b=s.index('\n\tvar header [2]byte',a)
F[p]=s[:a]+'\tconn := mirzaquic.NewStreamConn(ctx, port, int64(id), s.inbound.listener.UDPAddr(), peer, nil)'+s[b:]
replace(p,'conn.dst = dst','conn.SetRemoteAddr(dst)')
# One owner-call path for a vectored application write. No extra payload queue.
p=T/'stream_port_linux.go';s=get(p);a=s.index('func (c *StreamPort) write(');b=s.index('func (c *StreamPort) CloseWrite(',a)
F[p]=s[:a]+'''func (c *StreamPort) write(ctx context.Context,id int64,b []byte,own func()func([]byte))(int,error){return c.writeParts(ctx,id,[][]byte{b},own,0)}
func (c *StreamPort) WriteParts(ctx context.Context,id int64,parts ...[]byte)(int,error){return c.writeParts(ctx,id,parts,nil,-1)}
func (c *StreamPort) WriteOwnedParts(ctx context.Context,id int64,header,payload []byte,release func())(int,error){
 if release==nil{return c.WriteParts(ctx,id,header,payload)}
 var refs atomic.Int64;refs.Store(1);drop:=func(){if refs.Add(-1)==0{release()}};defer drop()
 return c.writeParts(ctx,id,[][]byte{header,payload},func()func([]byte){refs.Add(1);return func([]byte){drop()}},1)
}
func (c *StreamPort) writeParts(ctx context.Context,id int64,parts [][]byte,own func()func([]byte),ownedPart int)(int,error){
 total,part,off:=0,0,0
 for part<len(parts){
  if off==len(parts[part]){part++;off=0;continue}
  e:=c.call(ctx,func(q *Session)error{
   start:=total
   for part<len(parts){
    if off==len(parts[part]){part++;off=0;continue}
    available,e:=q.WriteAvailable(uint64(id));if e!=nil{return e}
    if available==0{if total!=start{return nil};return stream.ErrBlocked}
    k:=int(min(uint64(len(parts[part])-off),available));data:=parts[part][off:off+k:off+k];var free func([]byte)
    if own==nil||part!=ownedPart{data=append(make([]byte,0,k),data...)}else{free=own()}
    if e=q.Write(uint64(id),data,false,free);e!=nil{if free!=nil{free(data)};if total!=start&&errors.Is(e,stream.ErrBlocked){return nil};return e}
    total+=k;off+=k
   };return nil
  });if e!=nil{return total,e}
 };return total,nil
}
'''+s[b:]
# Install native application adapter only for MirzaQUIC-tagged builds.
for name in ['mirza_native_api.go','mirza_h3.go','mirza_h3_inbound.go']:
 new(N/name,(R/'modules/mirza-naive-overlay'/name).read_text())
p=N/'inbound.go'
replace(p,'http3Server, err := ConfigureHTTP3ListenerFunc(n.ctx, n.logger, n.listener, n, n.tlsConfig, n.options)','''var http3Server io.Closer;var err error
  if startNativeNaiveServer!=nil{http3Server,err=startNativeNaiveServer(n)}else{http3Server,err=ConfigureHTTP3ListenerFunc(n.ctx,n.logger,n.listener,n,n.tlsConfig,n.options)}''')
# No Cronet QUIC instance when native mode is selected. HTTP/2 remains Cronet.
p=N/'outbound.go'
replace(p,'\tclient       *cronet.NaiveClient','\tclient       *cronet.NaiveClient\n\tnative nativeNaiveClient')
replace(p,'client, err := cronet.NewNaiveClient(cronet.NaiveClientOptions{','''var client *cronet.NaiveClient;var native nativeNaiveClient
 if options.QUIC&&newNativeNaiveClient!=nil{
  native,err=newNativeNaiveClient(nativeNaiveConfig{ctx:ctx,dialer:outboundDialer,server:serverAddress,serverName:serverName,user:options.Username,password:options.Password,roots:trustedRootCertificates,cc:options.QUICCongestionControl,extra:extraHeaders,echEnabled:echEnabled,ech:echConfigList,concurrency:options.InsecureConcurrency,streamWin:uint64(options.ReceiveWindow.Value()),connWin:uint64(options.QUICSessionReceiveWindow.Value())})
 }else{client,err=cronet.NewNaiveClient(cronet.NaiveClientOptions{''')
replace(p,'QUICSessionReceiveWindow: options.QUICSessionReceiveWindow.Value(),\n\t})','QUICSessionReceiveWindow: options.QUICSessionReceiveWindow.Value(),\n\t})}')
replace(p,'client:  client,','client:  client,\n\t\tnative:native,')
replace(p,'\terr := h.client.Start()',''' if h.native!=nil{if err:=h.native.Start();err!=nil{return err};scope.Add(h.native.Close);h.logger.Info("Naive HTTP/3 transport: MirzaQUIC");return nil}
 err := h.client.Start()''')
replace(p,'h.client.CloseAllConnections()','h.closeAllTransportConnections()',3)
F[p]=get(p)+'''
func(h *Outbound) closeAllTransportConnections(){if h.native!=nil{h.native.CloseAllConnections()}else{h.client.CloseAllConnections()}}
type nativeStreamConn struct{net.Conn;once sync.Once;onClose func()}
func(c *nativeStreamConn) Close()error{e:=c.Conn.Close();c.once.Do(c.onClose);return e}
func(c *nativeStreamConn) Upstream()any{return c.Conn}
func(c *nativeStreamConn) ReaderReplaceable()bool{return true}
func(c *nativeStreamConn) WriterReplaceable()bool{return true}
'''
replace(p,'conn, err := h.client.DialEarly(ctx, destination)','''if h.native!=nil{
  conn,err:=h.native.Dial(ctx,destination);if err!=nil{h.releaseStream(keepSession);return nil,err}
  return &nativeStreamConn{Conn:conn,onClose:func(){h.releaseStream(keepSession)}},nil
 }
 conn, err := h.client.DialEarly(ctx, destination)''')
# Only Naive H3 skips application chunking once the eight required padding
# records have been sent. Retain the 16-bit padding format itself.
p=N/'inbound_conn.go'
replace(p,'func (c *naiveConn) Write(p []byte) (n int, err error) {','''func (c *naiveConn) Write(p []byte) (n int, err error) {
 if c.writePadding>=paddingCount{if _,ok:=c.Conn.(interface{MQWriteDataBuffer(*buf.Buffer)error});ok{n,err=c.Conn.Write(p);return n,wrapError(err)}}''')
replace(p,'func (c *naiveConn) WriteBuffer(buffer *buf.Buffer) error {','''func (c *naiveConn) WriteBuffer(buffer *buf.Buffer) error {
 if c.writePadding>=paddingCount{if w,ok:=c.Conn.(interface{MQWriteDataBuffer(*buf.Buffer)error});ok{return wrapError(w.MQWriteDataBuffer(buffer))}}''')
# Deadline ownership is shared by STREAM and TUIC DATAGRAM. The original
# move inadvertently hid the type and error helper from the TUIC package.
# Export the single implementation and update all remaining TUIC consumers.
shared=C/'stream_linux.go'
ss=get(shared)
assert ss.count('type mirzaDeadline struct')==1
assert ss.count('func mirzaOperationError(')==1
ss=re.sub(r'\bmirzaDeadline\b','Deadline',ss)
ss=re.sub(r'\bmirzaOperationError\b','OperationError',ss)
for old,newname in [('begin','Begin'),('set','Set'),('stop','Stop')]:
    needle=f'func (d *Deadline) {old}('
    assert ss.count(needle)==1,needle
    ss=ss.replace(needle,f'func (d *Deadline) {newname}(')
    ss=re.sub(rf'\b(d|s\.rd|s\.wd)\.{old}\(',lambda m:m.group(1)+'.'+newname+'(',ss)
F[shared]=ss
changed=set()
paths=set(P.glob('mirza_*.go')) | {
    x for x in F if x.parent==P and x.suffix=='.go'
}
for path in sorted(paths):
    old=get(path)
    data=re.sub(r'\bmirzaDeadline\b','mirzaquic.Deadline',old)
    data=re.sub(r'\bmirzaOperationError\b','mirzaquic.OperationError',data)
    for before,after in [('begin','Begin'),('set','Set'),('stop','Stop')]:
        data=re.sub(
            rf'\b(rd|wd)\.{before}\(',
            lambda m:m.group(1)+'.'+after+'(',
            data
        )
    if data==old:
        continue
    if re.search(r'\bmirzaquic\.(Deadline|OperationError)\b',data) and '"github.com/sagernet/sing-box/common/mirzaquic"' not in data:
        assert data.count('import (')==1,path
        data=data.replace(
            'import (',
            'import (\n "github.com/sagernet/sing-box/common/mirzaquic"',
            1
        )
    F[path]=data
    changed.add(path.name)

assert {
    'mirza_packet.go',
    'mirza_owned_tx.go',
    'mirza_direct.go'
}<=changed,changed

for path in paths:
    data=get(path)
    assert not re.search(
        r'\b(mirzaDeadline|mirzaOperationError)\b',data
    ),path
    assert not re.search(
        r'\b(rd|wd)\.(begin|set|stop)\(',data
    ),path
print('MQ_SHARED_DEADLINE_CONSUMERS='+','.join(sorted(changed)),flush=True)

# Validate every anchor before writing any file; format only Go sources.
for p,s in F.items():p.parent.mkdir(parents=True,exist_ok=True);p.write_text(s)
sp.check_call(['gofmt','-w',*[str(p) for p in F if p.suffix=='.go']])
print('MQ_NAIVE_H3_OVERLAY=APPLIED',flush=True)
