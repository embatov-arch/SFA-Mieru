#!/usr/bin/env python3
"""Share stream ownership between client and server; add native TUIC CONNECT.
Apply after the frozen 7debde9 overlays. No transport loop, packet queue or
congestion controller is added. Existing UDP behavior is intentionally kept.
"""
from pathlib import Path
import subprocess as sp
ROOT=Path(__file__).resolve().parent.parent
CORE=ROOT/'modules/mirzaquic-purego'
B=CORE/'tuicbridge'; T=CORE/'transport'; P=ROOT/'sing-box/protocol/tuic'
files={}
def get(p):return files[p] if p in files else p.read_text()
def replace(p,a,b,n=1):
 s=get(p);assert s.count(a)==n,(str(p),a,s.count(a));files[p]=s.replace(a,b)
# Move the existing owner-call machinery out of the TUIC bridge and into
# the protocol-independent transport package. Client and server share it.
p=B/'client_linux.go'
replace(p,'\t"sync"\n','')
replace(p,'\topsMu     sync.Mutex\n\tops       []*ownerCall\n\topsClosed error\n\twake      func() error\n\tretire    map[uint64]struct{}\n','\t*transport.StreamPort\n\twake func()error\n')
replace(p,'retire: make(map[uint64]struct{}),','StreamPort: transport.NewStreamPort(nil),')
replace(p,'c.wake = h.Wake','c.wake = h.Wake\n\tc.StreamPort=transport.NewStreamPort(c.wake)')
replace(p,'c.serviceCalls(q)','c.StreamPort.Service(q)')
replace(p,'c.closeCalls(e)','c.StreamPort.Shutdown(e)')
replace(p,'c.closeCalls(c.reason)','c.StreamPort.Shutdown(c.reason)')
p=B/'streams_linux.go'
s=get(p);a=s.index('// ownerCall retains');b=s.index('func (c *Client) enterBatch(');c=s.index('func (c *Client) Open(')
files[p]=s[:s.index('import (')]+ 'import "context"\n\n'+s[b:c]
port=s[:s.index('import (')].replace('package tuicbridge','package transport')+'''import (
 "context"
 "errors"
 "net"
 "sync"
 "sync/atomic"
 "mirzaquic/purego/stream"
)
// StreamPort runs application operations on an existing QUIC owner.
// A pending call retains the caller's operation, not a second packet queue.
type StreamPort struct {
    opsMu sync.Mutex
    ops []*ownerCall
    opsClosed error
    wake func() error
    retire map[uint64]struct{}
}
func NewStreamPort(wake func()error)*StreamPort{return &StreamPort{wake:wake,retire:make(map[uint64]struct{})}}
func (c *StreamPort) Service(q *Session)error{return c.serviceCalls(q)}
func (c *StreamPort) Shutdown(e error){if e==nil{e=ErrSessionClosed};c.closeCalls(e)}
'''+s[a:b]+s[c:]
port=port.replace('func (c *Client) ','func (c *StreamPort) ').replace('transport.','')
assert port.count('min(uint64(len(b)), available, 65536)')==1
port=port.replace('min(uint64(len(b)), available, 65536)','min(uint64(len(b)), available)')
assert not (T/'stream_port_linux.go').exists()
files[T/'stream_port_linux.go']=port
# Control unidirectional streams retain their original synchronous handling.
# Only CONNECT streams use the same flow-controlled pull RX as the client.
p=T/'session_linux.go'
replace(p,'PullStreams bool','''PullStreams bool
    PullStream func(id uint64)bool
    Opened func(id uint64)''')
replace(p,'type appStream struct {','type appStream struct {\n\tpull bool')
replace(p,'t := &appStream{}','t := &appStream{pull:q.cb.PullStreams || (q.cb.PullStream!=nil && q.cb.PullStream(id))}')
replace(p,'q.streams[id] = t\n\treturn t, nil','q.streams[id] = t\n\tif !local && q.cb.Opened!=nil{q.cb.Opened(id)}\n\treturn t, nil')
replace(p,'if q.cb.PullStreams {','if t.pull {',2)
replace(p,'if !q.cb.PullStreams || t == nil || t.rx == nil || t.released {','if t == nil || !t.pull || t.rx == nil || t.released {')
# Keep a single net.Conn implementation and one ownership/deadline contract.
p=P/'mirza_stream.go'
replace(p,'\tN "github.com/sagernet/sing/common/network"','\tN "github.com/sagernet/sing/common/network"\n\t"mirzaquic/purego/transport"')
replace(p,'s                *mirzaSession','port             *transport.StreamPort\n\tlocal            net.Addr\n\tonClose          func()')
replace(p,'return &mirzaStream{s: s, id: id, dst: dst, rctx: rctx, wctx: wctx, rcancel: rcancel, wcancel: wcancel}, nil','return &mirzaStream{port:s.conn.StreamPort,local:s.raw.LocalAddr(),onClose:func(){s.owner.release(s)},id:id,dst:dst,rctx:rctx,wctx:wctx,rcancel:rcancel,wcancel:wcancel},nil')
s=get(p);assert s.count('s.s.conn.')==6,s.count('s.s.conn.');files[p]=s.replace('s.s.conn.','s.port.')
replace(p,'s.s.owner.release(s.s)','if s.onClose!=nil{s.onClose()}')
replace(p,'return s.s.raw.LocalAddr()','return s.local')
# Native inbound: no auth bypass. A peer can open CONNECT before the auth
# stream is delivered; retain only IDs (protocol stream credit bounds them),
# leave payload in existing RX. Route starts once the auth token is verified.
p=P/'mirza_native_server.go'
replace(p,'\t"fmt"','\t"fmt"\n\t"io"')
replace(p,'\t"github.com/sagernet/sing/common/auth"','\tT "github.com/sagernet/sing-quic/tuic"\n\t"github.com/sagernet/sing/common/auth"')
replace(p,'\tvar release []uint64','\tvar release []uint64\n\tvar pendingBidi []uint64\n\tport:=transport.NewStreamPort(h.Wake)')
replace(p,'callback := transport.SessionCallbacks{','''callback := transport.SessionCallbacks{
        PullStream:func(id uint64)bool{return id&3==0},
        Opened:func(id uint64){if id&3==0{pendingBidi=append(pendingBidi,id)}},''')
replace(p,'''if id&3 != 2 {
                failure = errors.New("native UDP experiment does not accept TCP CONNECT")
                return
            }'''.replace('                ','\t\t\t\t').replace('            }','\t\t\t}'),'''if id&3 != 2 {failure=errors.New("invalid TUIC control stream direction");return}''')
replace(p,'FIN: func(id uint64) {\n\t\t\tif failure != nil {','FIN: func(id uint64) {\n\t\t\tif id&3==0{return}\n\t\t\tif failure != nil {')
# Match normalized reset callback without assuming one-line gofmt layout.
s=get(p);import re
m=re.search(r'^\t\tReset:\s*func\(id, code uint64\) \{',s,re.M);assert m
start=m.start();end=s.index('\n\t\tDatagram:',start)
files[p]=s[:start]+'''\t\tReset:func(id,code uint64){if id&3==0{return};delete(controls,id);failure=errors.New("TUIC control stream reset")},'''+s[end:]
replace(p,'release = release[:0]\n\t\t\treturn nil','''release = release[:0]
            if authenticated {
                for _,id:=range pendingBidi {go s.serveConnect(ctx,port,id,user,peer)}
                pendingBidi=pendingBidi[:0]
            }
            return port.Service(q)''')
replace(p,'timeout.Stop()\n\t\t\twriter.Closed(e)','timeout.Stop()\n\t\t\tport.Shutdown(e)\n\t\t\twriter.Closed(e)')
files[p]=get(p)+'''
// A CONNECT stream uses normal sing-box routing and the same reliable stream
// store as the outbound. Only the protocol header is consumed here.
func(s *mirzaNativeService)serveConnect(ctx context.Context,port *transport.StreamPort,id uint64,user int,peer M.Socksaddr){
    rctx,rcancel:=context.WithCancelCause(ctx)
    wctx,wcancel:=context.WithCancelCause(ctx)
    conn:=&mirzaStream{port:port,local:s.inbound.listener.UDPAddr(),id:int64(id),rctx:rctx,wctx:wctx,rcancel:rcancel,wcancel:wcancel}
    var header [2]byte
    if _,e:=io.ReadFull(conn,header[:]);e!=nil||header!=([2]byte{5,1}){_ = conn.Close();return}
    dst,e:=T.AddressSerializer.ReadAddrPort(conn)
    if e!=nil||!dst.IsValid(){_ = conn.Close();return}
    conn.dst=dst
    fmt.Fprintln(os.Stderr,"MIRZAQUIC_NATIVE_TCP=OK")
    s.inbound.NewConnectionEx(auth.ContextWithUser(ctx,user),conn,peer,dst,func(error){_ = conn.Close()})
}
'''
# No actual files are written until every anchor is validated.
for p,s in files.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,files)])
print('MQ_SHARED_STREAM_PORT=APPLIED',flush=True)
