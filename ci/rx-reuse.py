#!/usr/bin/env python3
"""Experimental overlay, after native-io.py. Retain unused RX descriptors and
publish a live, client-only ingress envelope. No independent rate policy."""
import pathlib, re, subprocess as sp
ROOT=pathlib.Path(__file__).resolve().parent.parent
T=ROOT/'modules/mirzaquic-purego/transport'
F=ROOT/'trace-deps/sing/common/bufio'
files={}
def get(p): return files[p] if p in files else p.read_text()
def edit(p,a,b,n=1):
 s=get(p); assert s.count(a)==n,(str(p),a,s.count(a),n);files[p]=s.replace(a,b)
def regex(p,a,b,n=1):
 s,k=re.subn(a,lambda _:b,get(p),flags=re.M|re.S);assert k==n,(str(p),a,k,n);files[p]=s
def new(p,s): assert not p.exists(),p;files[p]=s

# A raw TUN turn is shared by all client sessions. A DNS connection must
# not reduce the grant of a different connection. Publish atomic per-session
# values; registry writes occur only on join/leave, not on each packet/grant.
p=T/'admission_linux.go'
edit(p,'"mirzaquic/purego/netbatch"\n','')
edit(p,'"sync/atomic"','"sync"\n\t"sync/atomic"')
edit(p,'publishIngressHint(g)','q.publishIngressHint(g)')
regex(p,r'// Raw shared TUN.*?(?=// Wire size and budget)',r'''// Raw TUN has not routed the packet yet. Use an envelope of the live
// native client grants for the ready-read turn, never for per-flow admission.
// A server-side QUIC session is not an outbound TUN producer.
type ingressGrantSlot struct { value atomic.Uint64 }
type ingressGrantList struct { slots []*ingressGrantSlot }
type ingressGrantRegistry struct {
    mu sync.Mutex
    live atomic.Pointer[ingressGrantList]
}
var nativeIngress ingressGrantRegistry

func(r *ingressGrantRegistry) add(s *ingressGrantSlot) {
    r.mu.Lock(); defer r.mu.Unlock()
    var slots []*ingressGrantSlot
    if old:=r.live.Load();old!=nil{slots=append(slots,old.slots...)}
    slots=append(slots,s)
    r.live.Store(&ingressGrantList{slots:slots})
}
func(r *ingressGrantRegistry) remove(s *ingressGrantSlot) {
    r.mu.Lock(); defer r.mu.Unlock()
    old:=r.live.Load();if old==nil{return}
    slots:=make([]*ingressGrantSlot,0,len(old.slots))
    for _,x:=range old.slots{if x!=s{slots=append(slots,x)}}
    r.live.Store(&ingressGrantList{slots:slots})
}
func ingressGrantValue(g DatagramGrant)uint64{
    n:=max(1,g.PrefetchBytes/max(1,g.MTU))
    return uint64(uint32(n))<<32|uint64(uint32(g.PrefetchBytes))
}
func(r *ingressGrantRegistry) hint()(int,int){
    var packets,bytes int
    if list:=r.live.Load();list!=nil{
        for _,s:=range list.slots{
            v:=s.value.Load()
            packets=max(packets,int(v>>32));bytes=max(bytes,int(uint32(v)))
        }
    }
    if bytes==0{
        // Bootstrap comes from native QUIC's initial window, not a local
        // 64-packet policy. Actual routing/admission still happens below TUN.
        bytes=int(congestion.InitialWindow(basePayload))
        packets=max(1,bytes/basePayload)
    }
    return packets,bytes
}
func(q *Session) publishIngressHint(g DatagramGrant){
    if q.server || q.closed!=nil{return}
    v:=ingressGrantValue(g)
    if q.ingressGrant==nil{
        s:=new(ingressGrantSlot);s.value.Store(v);q.ingressGrant=s;nativeIngress.add(s)
        return
    }
    q.ingressGrant.value.Store(v)
}
func(q *Session) clearIngressHint(){
    if s:=q.ingressGrant;s!=nil{s.value.Store(0);nativeIngress.remove(s);q.ingressGrant=nil}
}
func ControllerIngressHint()(int,int){return nativeIngress.hint()}

''')
p=T/'session_linux.go'
edit(p,'type Session struct {','type Session struct {\n\tingressGrant *ingressGrantSlot')
edit(p,'q.closed = reason','q.closed = reason\n\tq.clearIngressHint()')
new(T/'ingress_registry_test.go',r'''//go:build linux && (amd64 || arm64)
package transport
import "testing"
func TestControllerIngressRegistry(t *testing.T){
    var r ingressGrantRegistry
    p,b:=r.hint();if p<=0||b<=0{t.Fatal(p,b)}
    fast,slow:=new(ingressGrantSlot),new(ingressGrantSlot)
    fast.value.Store(ingressGrantValue(DatagramGrant{PrefetchBytes:900000,MTU:1200}))
    slow.value.Store(ingressGrantValue(DatagramGrant{PrefetchBytes:3600,MTU:1200}))
    r.add(fast);r.add(slow)
    if p,b:=r.hint();p!=750||b!=900000{t.Fatal(p,b)}
    slow.value.Store(ingressGrantValue(DatagramGrant{PrefetchBytes:1200,MTU:1200}))
    if p,b:=r.hint();p!=750||b!=900000{t.Fatal("last publisher wins",p,b)}
    fast.value.Store(ingressGrantValue(DatagramGrant{PrefetchBytes:4800,MTU:1200}))
    if p,b:=r.hint();p!=4||b!=4800{t.Fatal("shrink",p,b)}
    r.remove(fast)
    if p,b:=r.hint();p!=1||b!=1200{t.Fatal("stale session",p,b)}
    r.remove(slow)
    if x,y:=r.hint();x!=p||y!=b{t.Fatal("bootstrap",x,y,p,b)}
}
''')

# On the routed server path, the native owner's requested vlen is respected
# verbatim. Keep only the pre-existing unused buffers and their descriptors.
# Linux recvmmsg touches the returned prefix and potentially one failed
# message; reset that boundary too. Never retain descriptors of transferred
# buffers. Rebuild all pointers after workspace growth or idle release.
p=F/'packet_batch_mmsg.go'
edit(p,'type syscallPacketBatchReadWaiter struct {','''type syscallPacketBatchReadWaiter struct {
    mqPrepared,mqDirty int
    mqBuilds,mqSyscalls,mqRequested,mqReceived uint64''')
# Capture the original descriptor initialization as a helper, without guessing
# dependency code layout beyond the verified loop anchors.
s=get(p);a=s.index('\t\tfor i := range w.msgvec[:n] {');b=s.index('\n\t\tw.released = false',a)
old=s[a:b]
assert old.count('w.options.NewPacketBuffer()')==1,old
body=old[old.index('{')+1:old.rindex('}')]
replacement=r'''        if w.mqReadLimit>0 && N.MQControllerGroups(){
            if w.released{w.mqPrepared=0;w.mqDirty=0}
            dirty:=min(n,w.mqDirty)
            for i:=0;i<dirty;i++{w.mqPrepareDescriptor(i);w.mqBuilds++}
            for i:=max(dirty,w.mqPrepared);i<n;i++{w.mqPrepareDescriptor(i);w.mqBuilds++}
            w.mqPrepared=max(w.mqPrepared,n)
            if n>=w.mqDirty{w.mqDirty=0}
        }else{
            w.mqPrepared=0;w.mqDirty=0
            for i:=range w.msgvec[:n]{w.mqPrepareDescriptor(i)}
        }'''
files[p]=s[:a]+replacement+s[b:]+ '\nfunc(w *syscallPacketBatchReadWaiter) mqPrepareDescriptor(i int){'+body+'\n}\n'
edit(p,'w.readN, errno = recvmmsg(int(fd), w.msgvec[:n], 0)','''if w.mqReadLimit>0 && N.MQControllerGroups(){w.mqSyscalls++;w.mqRequested+=uint64(n)}
            w.readN, errno = recvmmsg(int(fd), w.msgvec[:n], 0)''')
edit(p,'if w.readN == 0 && w.readErr == nil {','''if w.mqReadLimit>0 && N.MQControllerGroups() && w.readErr==nil{
            w.mqReceived+=uint64(w.readN)
            // A smaller grant must not forget a dirty suffix from an earlier
            // larger read. A future increase will initialize it before use.
            w.mqDirty=max(w.mqDirty,min(n,w.readN+1))
        }
        if w.readN == 0 && w.readErr == nil {''')
p=F/'packet_batch_grant_linux.go'
# gofmt has normalized the controller-groups overlay already.
regex(p,r'if N\.MQControllerGroups\(\) && limit > len\(w\.msgvec\) \{', '''if N.MQControllerGroups() && limit > len(w.msgvec) {
        w.mqPrepared=0;w.mqDirty=0
        clear(w.iovecs);clear(w.msgvec)''')
edit(p,'if err := w.read(); err != nil {','if err := w.mqReadGranted(); err != nil {')
# Keep ordinary ReadWaiter read() unchanged on other platforms and paths.
# The Linux specialized read copies its exact error and idle-release contract.
edit(p,'import (','import (\n\t"io"\n\t"fmt"\n\tE "github.com/sagernet/sing/common/exceptions"')
files[p]=get(p)+r'''

func(w *syscallPacketBatchReadWaiter) mqReadGranted()error{
    if !N.MQControllerGroups(){return w.read()}
    w.readErr=nil
    w.probe=w.released
    err:=w.rawConn.Read(w.readFunc)
    if err==nil && w.readErr!=nil{
        if w.readErr==io.EOF{err=io.EOF}else{err=E.Cause(w.readErr,"raw read")}
    }
    if err!=nil{w.releaseBuffers();w.mqPrepared=0;w.mqDirty=0;return err}
    // Only the returned prefix is about to transfer ownership. Clearing it
    // removes every reference to these buffers before the consumer can free.
    // The following (possibly touched) message is rebuilt using mqDirty.
    clear(w.iovecs[:w.readN]);clear(w.msgvec[:w.readN])
    return nil
}
func(w *syscallPacketBatchReadWaiter) MQReadStats()string{
    return fmt.Sprintf("MQRX_REUSE syscalls=%d requested=%d received=%d descriptors_built=%d",w.mqSyscalls,w.mqRequested,w.mqReceived,w.mqBuilds)
}
'''
p=F/'copy_direct.go'
edit(p,'fmt.Fprintln(os.Stderr, "MQGRANT_READ attached=1")','''fmt.Fprintln(os.Stderr, "MQGRANT_READ attached=1")
        if stats,ok:=source.(interface{MQReadStats()string});ok{defer func(){fmt.Fprintln(os.Stderr,stats.MQReadStats())}()}''')
new(F/'mq_rx_reuse_linux_test.go',r'''//go:build linux
package bufio
import (
    "encoding/binary"
    "net"
    "testing"
    "time"
    N "github.com/sagernet/sing/common/network"
)
func TestMQGrantedDescriptorReuse(t *testing.T){
    old:=N.MQIngressHint;N.MQIngressHint=func()(int,int){return 160,200000};defer func(){N.MQIngressHint=old}()
    rx,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if e!=nil{t.Fatal(e)};defer rx.Close()
    if e=rx.SetReadBuffer(1<<20);e!=nil{t.Fatal(e)}
    if e=rx.SetReadDeadline(time.Now().Add(3*time.Second));e!=nil{t.Fatal(e)}
    tx,e:=net.DialUDP("udp4",nil,rx.LocalAddr().(*net.UDPAddr));if e!=nil{t.Fatal(e)};defer tx.Close()
    raw,e:=rx.SyscallConn();if e!=nil{t.Fatal(e)}
    w:=&syscallPacketBatchReadWaiter{rawConn:raw}
    w.InitializeReadWaiter(N.ReadWaitOptions{BatchSize:64});defer w.releaseBuffers()
    send:=func(id uint64){t.Helper();var x [8]byte;binary.LittleEndian.PutUint64(x[:],id);if _,e:=tx.Write(x[:]);e!=nil{t.Fatal(e)}}
    read:=func(limit int,id uint64){t.Helper();b,addr,e:=w.MQReadGrantedPackets(limit);if e!=nil{t.Fatal(e)};defer func(){for _,x:=range b{x.Release()}}();if len(b)!=1||len(addr)!=1||len(b[0].Bytes())!=8||binary.LittleEndian.Uint64(b[0].Bytes())!=id{t.Fatal("payload/address",len(b),len(addr))}}
    send(1);read(64,1);built:=w.mqBuilds
    if built<64{t.Fatal(built)}
    send(2);read(64,2);if d:=w.mqBuilds-built;d>2{t.Fatal("rebuilt unused descriptors",d)}
    send(3);read(1,3)
    send(4);read(64,4)
    send(5);read(160,5) // reallocation must rebuild all vector pointers
    send(6);read(2,6)
    send(7);read(160,7)
    for i:=uint64(8);i<158;i++{send(i)}
    for i:=uint64(8);i<158;{
        b,a,e:=w.MQReadGrantedPackets(160);if e!=nil{t.Fatal(e)}
        if len(b)==0||len(b)!=len(a){t.Fatal(len(b),len(a))}
        for _,x:=range b{if len(x.Bytes())!=8||binary.LittleEndian.Uint64(x.Bytes())!=i{x.Release();t.Fatal("order",i)};x.Release();i++}
    }
    send(158);read(1,158) // shrink after a large returned prefix
    send(159);read(160,159) // all formerly consumed descriptors must be rebuilt
    // An actual idle/error path must release unused payload buffers.
    if e=rx.SetReadDeadline(time.Now().Add(20*time.Millisecond));e!=nil{t.Fatal(e)}
    if _,_,e=w.MQReadGrantedPackets(160);e==nil{t.Fatal("expected timeout")}
    for _,x:=range w.buffers{if x!=nil{t.Fatal("buffer retained after idle timeout")}}
}
''')
for p,s in files.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,files)])
print('MQ_RX_REUSE_PATCH_FILES='+str(len(files)),flush=True)
