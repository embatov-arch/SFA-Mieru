#!/usr/bin/env python3
"""One controller's logical UDP group; native syscall workspaces are not gates.
Experimental CI overlay on e740d27. MQ_ALL_GRANTS=0 is the previous unified
implementation; =1 delegates logical group sizes to MirzaQUIC throughout the
native routed UDP path. No new transport, goroutine, timer or payload queue.
"""
import pathlib, re, subprocess as sp
ROOT=pathlib.Path(__file__).resolve().parent.parent
CORE=ROOT/'modules/mirzaquic-purego'; T=CORE/'transport'; B=CORE/'tuicbridge'
P=ROOT/'sing-box/protocol/tuic'; D=ROOT/'trace-deps'; N=D/'sing/common/network'; F=D/'sing/common/bufio'; U=D/'sing-tun'
files={}
def get(p): return files.get(p,p.read_text())
def edit(p,a,b,n=1):
 s=get(p); assert s.count(a)==n,(str(p),a,s.count(a),n); files[p]=s.replace(a,b)
def regex(p,a,b,n=1):
 s,k=re.subn(a,b,get(p),flags=re.M); assert k==n,(str(p),a,k,n);files[p]=s
def new(p,s):
 assert not p.exists(),p;files[p]=s
def append(p,s):files[p]=get(p)+s
# Core owns both the rate horizon and the resource bound. The latter is not
# an independent per-stage batch cap. Keep old policy only for A/B.
p=CORE/'congestion/pacing.go'
edit(p,'"math"','"math"\n\t"os"')
edit(p,'func SendQuantum(interval, payload, floorPackets uint64) uint64 {','''// GroupPolicy is selected once at process startup in this experimental build.
// This is the single memory safety budget for a connection's logical TX turn.
const GroupMemorySafety = 2 * 1024 * 1024
var ControllerGroups = os.Getenv("MQ_ALL_GRANTS") == "1"

func groupQuantum(interval,payload,floorPackets uint64)uint64{
    return min(uint64(GroupMemorySafety),max(msQ10/max(uint64(1),interval),floorPackets*payload))
}
func SendQuantum(interval, payload, floorPackets uint64) uint64 {
    if ControllerGroups{return groupQuantum(interval,payload,floorPackets)}''')
new(CORE/'congestion/group_policy_test.go','''package congestion
import "testing"
func TestControllerLogicalQuantum(t *testing.T){
    if q:=groupQuantum(819,1452,2);q!=1250305{t.Fatal(q)}
    if q:=groupQuantum(81920,1452,2);q!=12500{t.Fatal(q)}
    if q:=groupQuantum(1,1452,2);q!=GroupMemorySafety{t.Fatal(q)}
}
''')
p=T/'admission_linux.go'
edit(p,'import "time"','''import (
 "time"
 "sync/atomic"
 "mirzaquic/purego/congestion"
 "mirzaquic/purego/netbatch"
 "mirzaquic/purego/recovery"
 "mirzaquic/purego/wire"
)''')
edit(p,'const DatagramPrefetchSafety = 2 * 1024 * 1024','const DatagramPrefetchSafety = congestion.GroupMemorySafety')
edit(p,'return DatagramGrant{PrefetchBytes: datagramPrefetch(p.Interval, p.Quantum, a), Quantum: p.Quantum, Available: a, Interval: p.Interval, MTU: q.s.mtu}','''g:=DatagramGrant{PrefetchBytes: datagramPrefetch(p.Interval, p.Quantum, a), Quantum: p.Quantum, Available: a, Interval: p.Interval, MTU: q.s.mtu}
    if congestion.ControllerGroups{publishIngressHint(g)}
    return g''')
append(p, '''
// Raw shared TUN does not yet know the destination association. A native
// snapshot is a nonblocking read-turn hint, never a cross-flow admission gate.
// Actual admission is per connection, after routing. A process may have many
// connections; the latest native grant merely sizes a ready read turn.
var ingressHint atomic.Uint64
func publishIngressHint(g DatagramGrant){
    n:=max(1,g.PrefetchBytes/max(1,g.MTU)); ingressHint.Store(uint64(uint32(n))<<32|uint64(uint32(g.PrefetchBytes)))
}
func ControllerIngressHint()(int,int){
    v:=ingressHint.Load();if v==0{return netbatch.BatchSize,netbatch.BatchSize*1452}
    return int(v>>32),int(uint32(v))
}
// Wire size and budget use the actual native packetizer and controller. The
// bridge does not estimate a second quantum or introduce a pacing deadline.
func(q *Session) DatagramLogicalBudget()uint64{
    c:=q.s.e.rec.Controller();return min(c.PacingConfig().Quantum,c.Available(q.s.e.Flight()))
}
func(q *Session) DatagramWireSize(payload int)uint64{
    return uint64(q.s.plannedSize(recovery.Application,1+wire.VarintLen(uint64(payload))+payload))
}
''')
# Engine validates one logical group and advances the one pacing clock once.
# Linux physical I/O retains its fixed reusable descriptor workspace. Send
# chunks synchronously, with one accepted prefix and no artificial pacing
# barrier between chunks. Stop immediately on partial/error.
p=T/'engine_linux.go'
regex(p,r'^\s*tx \[netbatch\.BatchSize\]netbatch\.Packet$', '\n\ttx []netbatch.Packet')
edit(p,'return &Engine{io: io, rec: r}, nil','return &Engine{io: io, rec: r, tx:make([]netbatch.Packet,netbatch.BatchSize)}, nil')
edit(p,'defer clear(e.tx[:])','''if congestion.ControllerGroups && len(packets)>len(e.tx){e.tx=make([]netbatch.Packet,max(len(packets),2*len(e.tx)))}
    defer clear(e.tx[:])''')
edit(p,'accepted, err := e.io.TrySend(e.tx[:n])','''accepted, err := e.sendPhysicalPrefix(e.tx[:n])''')
append(p,'''
// The only physical partition is the existing native I/O workspace. A short
// syscall prefix is final for this turn; never replay an accepted datagram.
func(e *Engine) sendPhysicalPrefix(p []netbatch.Packet)(int,error){
    total:=0
    for total<len(p){
        n:=min(len(p)-total,netbatch.BatchSize)
        accepted,err:=e.io.TrySend(p[total:total+n])
        if accepted<0||accepted>n{return total,errors.New("invalid IO accepted count")}
        total+=accepted
        if err!=nil||accepted<n{return total,err}
    }
    return total,nil
}
''')
# Ciphertext storage grows with the native logical group; no concatenation or
# extra payload retention. Preserve capacity for a later PMTU stride increase.
p=T/'send_linux.go'
edit(p,'"crypto/tls"','"crypto/tls"\n\t"mirzaquic/purego/congestion"')
regex(p,r'^\s*batch\s+\[netbatch\.BatchSize\]Datagram$', '\n\tbatch []Datagram')
edit(p,'slab: make([]byte, s.MTU*netbatch.BatchSize), ackScratch:', 'slab: make([]byte, s.MTU*netbatch.BatchSize), batch:make([]Datagram,netbatch.BatchSize), ackScratch:')
edit(p,'n := min(count, len(s.batch))','''if congestion.ControllerGroups && count>len(s.batch){
        capacity:=max(count,2*len(s.batch))
        s.batch=make([]Datagram,capacity)
        stride:=max(s.mtu,s.pmtu.limit)
        if capacity*stride>len(s.slab){s.slab=make([]byte,capacity*stride)}
    }
    n := min(count, len(s.batch))''')
# Bridge prepares only the native budget, including actual wire overhead. A
# reusable dynamic descriptor workspace replaces its independent 64 cap.
p=B/'batch_linux.go'
edit(p,'"errors"','"errors"\n\t"mirzaquic/purego/congestion"')
regex(p,r'^\s*headers \[netbatch\.BatchSize\]\[tuicwire\.MaxPacketHeader\]byte$', '\n\theaders [][tuicwire.MaxPacketHeader]byte')
regex(p,r'^\s*parts\s+\[netbatch\.BatchSize\]transport\.DatagramParts$', '\n\tparts []transport.DatagramParts')
regex(p,r'^\s*after\s+\[netbatch\.BatchSize\]Cursor$', '\n\tafter []Cursor')
edit(p,'func (b *Batch) prepare(p []Packet, c Cursor, limit int) (int, error) {','''func growGroupSlice[T any](s []T,n int)[]T{
    if n<=len(s){return s};if n<=cap(s){return s[:n]}
    x:=make([]T,max(n,max(netbatch.BatchSize,2*len(s))));copy(x,s);return x
}
func(b *Batch) reserve(n int){
    b.headers=growGroupSlice(b.headers,n);b.parts=growGroupSlice(b.parts,n);b.after=growGroupSlice(b.after,n)
}
func (b *Batch) prepare(p []Packet, c Cursor, limit int) (int, error) {
    return b.prepareGroup(p,c,limit,0,nil)
}
func (b *Batch) prepareGroup(p []Packet, c Cursor, limit int, budget uint64, wireSize func(int)uint64) (int, error) {
    b.reserve(netbatch.BatchSize)
    var bytes uint64''')
edit(p,'for n < len(b.parts) && c.packet < len(p) {','''for c.packet < len(p) && (wireSize!=nil || n<netbatch.BatchSize) {''')
edit(p,'h, e := tuicwire.Header(b.headers[n][:0], pkt.Association, pkt.Sequence, c.total, c.fragment, address, end-off)','''if wireSize!=nil{
            size:=wireSize(tuicwire.FixedPacketHeader+len(address)+end-off)
            if n>0&&(bytes>=budget||size>budget-bytes){break}
            bytes+=size
        }
        b.reserve(n+1)
        h, e := tuicwire.Header(b.headers[n][:0], pkt.Association, pkt.Sequence, c.total, c.fragment, address, end-off)''')
edit(p,'n, e := b.prepare(p, *c, q.MaxDatagramSize())','''var n int;var e error
    if congestion.ControllerGroups{n,e=b.prepareGroup(p,*c,q.MaxDatagramSize(),q.DatagramLogicalBudget(),q.DatagramWireSize)}else{n,e=b.prepare(p,*c,q.MaxDatagramSize())}''')
# The ring is sized by the native byte grant only. Slot allocation derives
# from the minimum charged descriptor (not a second packet-count policy).
p=B/'owned_grant_linux.go'
edit(p,'"context"','"context"\n\t"mirzaquic/purego/congestion"')
edit(p,'r.slotLimit = grantSlotSafety','''r.slotLimit = grantSlotSafety
    if congestion.ControllerGroups{r.slotLimit=transport.DatagramPrefetchSafety/65+1}''')
edit(p,'r.quantum = g.Quantum','r.quantum = g.Quantum\n\tr.maxQuantum=max(r.maxQuantum,g.Quantum)')
edit(p,'r.credit = min(transport.DatagramPrefetchSafety, max(1, g.PrefetchBytes))','''r.credit = min(transport.DatagramPrefetchSafety, max(1, g.PrefetchBytes))
    if congestion.ControllerGroups{r.credit=g.PrefetchBytes;r.slotLimit=max(r.count,r.credit/65+1)}''')
p=B/'owned_linux.go'
edit(p,'"context"','"context"\n\t"mirzaquic/purego/congestion"')
regex(p,r'^\s*view\s+\[netbatch\.BatchSize\]Packet$', '\n\tview []Packet\n\treleased []OwnedPayload\n\tmaxGroup,maxQuantum uint64')
edit(p,'n := min(len(r.view), r.count)','''n:=min(netbatch.BatchSize,r.count)
        if congestion.ControllerGroups{n=r.count}
        r.view=growGroupSlice(r.view,n)''')
edit(p,'var released [netbatch.BatchSize]OwnedPayload','''r.released=growGroupSlice(r.released,retired)
        released:=r.released[:retired]''')
edit(p,'r.sendAccepted += uint64(out.Accepted)','r.sendAccepted += uint64(out.Accepted)\n\t\tr.maxGroup=max(r.maxGroup,uint64(out.Accepted))')
edit(p,'released[i].Release()','released[i].Release()\n\t\t\treleased[i]=nil')
edit(p,'blocked_amplification=%d\\n",','blocked_amplification=%d max_logical_group=%d max_quantum=%d controller_groups=%t\\n",')
edit(p,'r.blocked[transport.AmplificationBlocked])','r.blocked[transport.AmplificationBlocked],r.maxGroup,r.maxQuantum,congestion.ControllerGroups)')
# TUIC hands the entire group of descriptors to the one native admission
# boundary. No local 64 split in the active ownership-transfer path.
p=P/'mirza_packet.go'
regex(p,r'^\s*owned\s+\[64\]tuicbridge\.OwnedPacket$', '\n\towned []tuicbridge.OwnedPacket')
p=P/'mirza_owned_tx.go'
edit(p,'x := mirzaBatchPool.Get().(*mirzaBatchScratch)','''x := mirzaBatchPool.Get().(*mirzaBatchScratch)
    limit:=64;if mqControllerGroups{limit=max(1,len(buffers))}
    if cap(x.owned)<limit{x.owned=make([]mq.OwnedPacket,limit)}else{x.owned=x.owned[:limit]}''')
# Registration is init-only. The shared TUN gets a nonblocking size hint from
# MirzaQUIC; route-specific credit remains the only actual admission gate.
p=P/'mirza_read_grant.go'
edit(p,'package tuic','''package tuic
import (
 N "github.com/sagernet/sing/common/network"
 "mirzaquic/purego/congestion"
 "mirzaquic/purego/transport"
)
var mqControllerGroups=congestion.ControllerGroups
func init(){if mqControllerGroups{N.MQIngressHint=transport.ControllerIngressHint}}''')
new(N/'mq_group.go','''package network
// Set once by native MirzaQUIC before any listener starts. The raw TUN has
// not routed a packet yet; this is a ready-read turn hint, not an admission
// test. It never waits for a group to fill.
var MQIngressHint func()(packets,bytes int)
func MQControllerGroups()bool{return MQIngressHint!=nil}
''')
# Direct pipes preserve the full ready group. Arrays are descriptor storage,
# not packet queues; only the existing current read/receive turn uses them.
p=N/'mq_direct.go'
regex(p,r'^\s*Buffers\s+\[64\]\*buf\.Buffer$', '\n\tBuffers []*buf.Buffer')
regex(p,r'^\s*Destinations\s+\[64\]M\.Socksaddr$', '\n\tDestinations []M.Socksaddr')
edit(p,'&MQDirectPipe{Options: options, sink: sink, failure: make(chan error, 1)}','&MQDirectPipe{Options: options, sink: sink, failure: make(chan error, 1),Buffers:make([]*buf.Buffer,64),Destinations:make([]M.Socksaddr,64)}')
edit(p,'d.Buffers[d.Count] = b','''if d.Count==len(d.Buffers){
        d.Buffers=append(d.Buffers,make([]*buf.Buffer,len(d.Buffers))...)
        d.Destinations=append(d.Destinations,make([]M.Socksaddr,len(d.Destinations))...)
    }
    d.Buffers[d.Count] = b''')
p=U/'mq_direct.go'
edit(p,'for d.Count < len(d.Buffers) {','for N.MQControllerGroups() || d.Count < len(d.Buffers) {')
p=P/'mirza_direct.go'
edit(p,'for p.first != nil && d.Count < len(d.Buffers) {','for p.first != nil && (mqControllerGroups || d.Count < len(d.Buffers)) {')
p=U/'udp_nat.go'
edit(p,'if d.Count == len(d.Buffers) {','if !N.MQControllerGroups() && d.Count == len(d.Buffers) {')
p=P/'mirza_packet.go'
edit(p,'if d := p.mqDirect; d != nil && d.Count == len(d.Buffers) {','if d := p.mqDirect; d != nil && !mqControllerGroups && d.Count == len(d.Buffers) {')
p=ROOT/'sing-box/route/mq_direct.go'
edit(p,'options.BatchSize = 64','if N.MQControllerGroups(){options.BatchSize,_=N.MQIngressHint()}else{options.BatchSize=64}')
edit(p,'var ids [64]uint32','var ids []uint32')
edit(p,'if n > len(ids) {\n\t\t\tpanic("direct batch overflow")\n\t\t}','if cap(ids)<n{ids=make([]uint32,n)}else{ids=ids[:n]}')
# TUN: one logical read turn comes from the native hint. The existing fixed
# platform scratch is reused for individual nonblocking reads, not a logical
# boundary. NAT only flushes on route change, end of the ready turn, or error.
p=U/'stack_go_engine.go'
regex(p,r'^\s*natBatch\s+\[64\]udpNatPacket$', '\n\tnatBatch []udpNatPacket')
edit(p,'remaining := e.stack.profile.readBatch\n\tbudget := e.stack.profile.engineBurstBytes','''remaining := e.stack.profile.readBatch
    budget := e.stack.profile.engineBurstBytes
    controlled:=N.MQIngressHint!=nil
    if controlled{remaining,budget=N.MQIngressHint();defer e.flushNatBatch()}''')
edit(p,'e.platformIO.readBurst(e.frames[:remaining], *e.packetReadOptions.Load())','e.platformIO.readBurst(e.frames[:min(remaining,len(e.frames))], *e.packetReadOptions.Load())')
# Only this loop's flush moves: other flushes protect unrelated paths.
edit(p,'\t\te.flushNatBatch()\n\t\te.flushPacketUploads()\n\t\tclear(e.frames[:count])','\t\tif !controlled{e.flushNatBatch()}\n\t\te.flushPacketUploads()\n\t\tclear(e.frames[:count])')
p=U/'stack_go_udp.go'
edit(p,'e.gsoFrame = goFrame{}\n\te.flushNatBatch()','e.gsoFrame = goFrame{}\n\tif !N.MQControllerGroups(){e.flushNatBatch()}')
edit(p,'if e.natBatchConn != conn || e.natBatchCount == len(e.natBatch) {','''if len(e.natBatch)==0{e.natBatch=make([]udpNatPacket,64)}
    if e.natBatchConn != conn || (!N.MQControllerGroups() && e.natBatchCount == len(e.natBatch)) {''')
edit(p,'e.natBatch[e.natBatchCount] = udpNatPacket{buffer: buffer, destination: destination}','''if e.natBatchCount==len(e.natBatch){e.natBatch=append(e.natBatch,make([]udpNatPacket,len(e.natBatch))...)}
    e.natBatch[e.natBatchCount] = udpNatPacket{buffer: buffer, destination: destination}''')
# Return to TUN: header scratch follows ready group. Only the Linux USO
# packet size and segment count limit each physical writev operation.
edit(p,'return new([goPacketBatchSize]goUDPFrame)','v:=make([]goUDPFrame,goPacketBatchSize);return &v')
edit(p,'frames := goUDPFramePool.Get().(*[goPacketBatchSize]goUDPFrame)','''frameStore:=goUDPFramePool.Get().(*[]goUDPFrame)
    frames:=*frameStore
    if N.MQControllerGroups(){
        if cap(frames)<len(buffers){frames=make([]goUDPFrame,len(buffers))}else{frames=frames[:len(buffers)]}
    }else{frames=frames[:goPacketBatchSize]}''')
edit(p,'goUDPFramePool.Put(frames)','*frameStore=frames\n\t\tgoUDPFramePool.Put(frameStore)')
edit(p,'for end < len(frames) {','for end < len(frames) && end-index<goGSOMaxSegments {')
p=U/'stack_go_io_linux.go'
edit(p,'var segments [goPacketBatchSize + 1][]byte','var segments [goGSOMaxSegments + 1][]byte')
# Routed server socket: recvmmsg's kernel vlen bound is physical, not an
# arbitrary 64 policy. Enlarge reusable descriptors only when the native
# credit asks for more. No minimum fill or periodic aggregation.
p=F/'packet_batch_grant_linux.go'
edit(p,'w.mqReadLimit = max(1, min(limit, len(w.msgvec)))','''if N.MQControllerGroups() && limit>len(w.msgvec){
        w.buffers=append(w.buffers,make([]*buf.Buffer,limit-len(w.buffers))...)
        if !w.connected{
            w.destinations=append(w.destinations,make([]M.Socksaddr,limit-len(w.destinations))...)
            w.names=append(w.names,make([]unix.RawSockaddrAny,limit-len(w.names))...)
        }
        w.iovecs=append(w.iovecs,make([]unix.Iovec,limit-len(w.iovecs))...)
        w.msgvec=append(w.msgvec,make([]mmsghdr,limit-len(w.msgvec))...)
    }
    w.mqReadLimit = max(1, min(limit, len(w.msgvec)))''')
edit(p,'"github.com/sagernet/sing/common/buf"','"github.com/sagernet/sing/common/buf"\n N "github.com/sagernet/sing/common/network"\n "golang.org/x/sys/unix"')
p=F/'copy_direct.go'
edit(p,'limit, err = grantWriter.MQReadGrant(DefaultPacketReadBatchSize)','''maximum:=DefaultPacketReadBatchSize
            if N.MQControllerGroups(){maximum=1024} // Linux UIO_MAXIOV syscall bound
            limit, err = grantWriter.MQReadGrant(maximum)''')
# Trace scratch must not itself cap the data plane. Reuse descriptors in all
# four existing batch copy loops. No new payload copy or per-group allocation.
edit(p,'var dataLens []int','var dataLens []int\n\tvar ids []uint32',4)
regex(p,r'var ids \[256\]uint32\n\s*if len\(buffers\) > len\(ids\) \{\n\s*panic\("trace batch capacity"\)\n\s*\}', 'if cap(ids)<len(buffers){ids=make([]uint32,len(buffers))}else{ids=ids[:len(buffers)]}',4)
# Test logical >64 and exact physical accepted prefix, including partial
# completion across the syscall boundary. No network or benchmark matrix.
new(T/'group_prefix_test.go','''//go:build linux && (amd64 || arm64)
package transport
import("testing";"syscall";"mirzaquic/purego/netbatch")
type groupTestIO struct{calls int;partial bool}
func(f *groupTestIO)TrySend(p []netbatch.Packet)(int,error){
    f.calls++;if len(p)>netbatch.BatchSize{panic("physical workspace overflow")}
    if f.partial&&f.calls==2{return 3,syscall.EAGAIN};return len(p),nil
}
func(*groupTestIO)TryReceive(func(netbatch.Packet))(int,error){return 0,syscall.EAGAIN}
func TestControllerPhysicalPrefix(t *testing.T){
    f:=&groupTestIO{};e:=&Engine{io:f};p:=make([]netbatch.Packet,150)
    if n,err:=e.sendPhysicalPrefix(p);n!=150||err!=nil||f.calls!=3{t.Fatal(n,err,f.calls)}
    f.calls=0;f.partial=true
    if n,err:=e.sendPhysicalPrefix(p);n!=netbatch.BatchSize+3||err!=syscall.EAGAIN||f.calls!=2{t.Fatal(n,err,f.calls)}
}
''')
new(B/'group_policy_test.go','''//go:build linux && (amd64 || arm64)
package tuicbridge
import("testing";"mirzaquic/purego/netbatch")
func TestControllerBridgeLogicalGroup(t *testing.T){
    p:=make([]Packet,150);payload:=make([]byte,1100);address:=[]byte{1,127,0,0,1,0,53}
    for i:=range p{p[i]=Packet{Sequence:uint16(i),Address:address,Payload:payload}}
    var b Batch
    // Actual size callback represents the native packetizer's size for this test.
    wire:=func(n int)uint64{return uint64(n+32)}
    n,e:=b.prepareGroup(p,Cursor{},1400,300000,wire)
    if e!=nil||n!=150||n<=netbatch.BatchSize{t.Fatal(n,e)}
    for i:=0;i<n;i++{if &b.parts[i].Payload[0]!=&payload[0]{t.Fatal("payload copied")}}
    n,e=b.prepareGroup(p,Cursor{},1400,1150*10,wire)
    if e!=nil||n!=10{t.Fatal(n,e)}
}
''')
for p,s in files.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,files)])
print('MQ_CONTROLLER_GROUP_FILES='+str(len(files)),flush=True)
