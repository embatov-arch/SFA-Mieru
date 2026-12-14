#!/usr/bin/env python3
"""J3: lazily allocate state owners only for concurrently ready independent work.
Keep J2's proven protocol/idle fixes and packet ownership barrier. No CPU pinning.
"""
from pathlib import Path
import re, subprocess as sp
root=Path(__file__).resolve().parent.parent
tun=root/'trace-deps/sing-tun'
touched=set()
def read(p): return p.read_text()
def write(p,s): p.write_text(s);touched.add(p)
def edit(p,a,b,n=1):
 s=read(p);assert s.count(a)==n,(str(p),a,s.count(a),n);write(p,s.replace(a,b))
def regex(p,a,b,n=1):
 s,k=re.subn(a,b,read(p),flags=re.M);assert k==n,(str(p),a,k,n);write(p,s)

# Keep the real TUN reader and its original fd. Additional engines get their
# own event poller, but share the same write fd and never open/read another TUN.
p=tun/'stack_go_io_linux.go'
regex(p,r'if !nativeTun\.multiQueue && mqSoftwareEnabled\(\) && runtime\.GOMAXPROCS\(0\) > 1 \{\s*stack\.mqSoftwareQueues = true\s*queueCount = runtime\.GOMAXPROCS\(0\)\s*\}', '''if !nativeTun.multiQueue && mqSoftwareEnabled() {
        stack.mqSoftwareQueues = true
        stack.mqOpenWorker = func() (goPlatformIO,error) {
            worker:=&goLinuxIO{device:device,tun:nativeTun,tunFd:nativeTun.rawFileDescriptor(),softWorker:true}
            if err:=worker.start();err!=nil{return nil,err}
            return worker,nil
        }
        // Software mode always begins with one state owner. Do not equate
        // current GOMAXPROCS with the number of owners to allocate.
    }''')
# Hardware multi-queue stays unchanged; delete unreachable preallocation path.
regex(p,r'if stack\.mqSoftwareQueues \{\s*queues\[index\] = &goLinuxIO\{device: device, tun: nativeTun, tunFd: nativeTun\.rawFileDescriptor\(\), softWorker: true\}\s*\} else \{\s*queues\[index\] = &goLinuxIO\{device: device, tun: nativeTun, tunFd: -1\}\s*\}', 'queues[index] = &goLinuxIO{device: device, tun: nativeTun, tunFd: -1}')

p=tun/'stack_go.go'
regex(p,r'^(\s*mqSoftwareQueues\s+bool)$',r'\1\n mqOpenWorker func() (goPlatformIO,error)\n mqPrimary *goEngine\n mqGrowthFailed bool')
edit(p,'udpNATOptions.Shared = index+int(natCount) < len(queues)','udpNATOptions.Shared = s.mqSoftwareQueues || index+int(natCount) < len(queues)')
edit(p,'if natCount > 1 {','if natCount > 1 || s.mqSoftwareQueues {')
# One shared NAT service keeps its original global resource budget; do not
# create a NAT cache, cleanup loop and independent byte limit for each owner.
edit(p,'s.engines[index] = newGoEngine(s, queue, len(queues))','s.engines[index] = newGoEngine(s, queue, s.mqMemoryShares(len(queues)))')
regex(p,r'if s\.mqSoftwareQueues \{\s*s\.logger\.Info\("MQ_SOFT_TUN_ENGINES=", len\(s\.engines\)\)\s*for i, engine := range s\.engines \{\s*engine\.mqLoan = make\(chan \*mqFrameLoan, 1\)\s*engine\.mqIndex = i\s*\}\s*\}', '''if s.mqSoftwareQueues {
        s.mqPrimary=s.engines[0]
        s.mqPrimary.mqInitOwner(0)
        s.logger.Info("MQ_DEMAND_TUN_START=1; CPU scheduling=Go/Android")
    }''')
# WritePackets can execute concurrently with growth. Its primary pointer is
# immutable after Start. Do not read the growing slice header unsynchronized.
edit(p,'platformIO := s.engines[0].platformIO','''var platformIO goPlatformIO
    if s.mqSoftwareQueues { platformIO=s.mqPrimary.platformIO } else { platformIO=s.engines[0].platformIO }''')
# All cross-owner map checks must be true even before the second owner exists.
# Short-circuiting avoids a concurrent read of the mutable engine slice.
for p in (tun/'stack_go.go',tun/'stack_go_engine.go',tun/'stack_go_listen.go'):
 s=read(p)
 s=re.sub(r'len\((listener\.engine\.stack|socket\.engine\.stack|conn\.engine\.stack|e\.stack)\.engines\) > 1',r'\1.mqMultipleEngines()',s)
 write(p,s)
p=tun/'stack_go_engine.go'
edit(p,'if engineCount > 1 {','if engineCount > 1 || stack.mqSoftwareQueues {')
regex(p,r'^(\s*mqLoans\s+\[\]\*mqFrameLoan)$',r'\1\n mqOwners map[mqAffinityKey]int\n mqPlans []mqFramePlan\n mqAssigned []int\n mqNextOwner int\n mqAffinityFrozen bool')
edit(p,'e.mqDistribute(e.frames[:count])','if err:=e.mqDistribute(e.frames[:count],!drained);err!=nil{return err}')
edit(p,'e.processParsed(buffer, ForwardFrameMeta{}, &parsed)\n\te.flushPacketUploads()', '''if e.stack.mqSoftwareQueues && e.mqIndex==0 && e.mqForwardReassembled(buffer.Bytes(),&parsed) {return}
    e.processParsed(buffer, ForwardFrameMeta{}, &parsed)
    e.flushPacketUploads()''')
# Existing local dial selection is serialized by s.access. The reader also
# publishes new owners under that lock. The slice is not changed on Close.

p=tun/'mq_software_engine.go'
assert 'func (e *goEngine) mqDistribute(' in read(p)
write(p,'''package tun

import (
    "hash/maphash"
    "os"
    "runtime"

    "github.com/sagernet/sing-tun/gtcpip/header"
    E "github.com/sagernet/sing/common/exceptions"
    M "github.com/sagernet/sing/common/metadata"
)

func mqSoftwareEnabled() bool {
    v:=os.Getenv("MQ_SOFT_TUN")
    return v=="1" || (v=="" && runtime.GOOS=="android")
}

// Software ownership is possible from startup, even when only one owner
// exists. For hardware mode the slice never changes after Start.
func (s *Go) mqMultipleEngines() bool {
    return s.mqSoftwareQueues || len(s.engines)>1
}

// Preserve the previous per-owner resource safety policy without allocating
// that many owners. The scheduler ceiling is read, never written.
func (s *Go) mqMemoryShares(normal int) int {
    if s.mqSoftwareQueues {return max(1,runtime.GOMAXPROCS(0))}
    return normal
}

func (e *goEngine) mqInitOwner(index int) {
    e.mqIndex=index
    e.mqLoan=make(chan *mqFrameLoan,1)
}

// Called under s.access, which also serializes Close, Reset and selectEngine.
// A worker is created only after the ready-work planner requests one.
func (s *Go) mqGrowLocked() (*goEngine,error) {
    if s.closed.Load(){return nil,os.ErrClosed}
    if !s.mqSoftwareQueues || s.mqGrowthFailed || len(s.engines)>=runtime.GOMAXPROCS(0){return nil,nil}
    platform,err:=s.mqOpenWorker()
    if err!=nil {
        // No assigned work is lost: the caller keeps the new flow on an
        // existing owner. Do not retry allocation on every packet.
        s.mqGrowthFailed=true
        s.logger.Warn(E.Cause(err,"MQ: cannot allocate additional state owner"))
        return nil,nil
    }
    engine:=newGoEngine(s,platform,s.mqMemoryShares(len(s.engines)+1))
    if len(s.udpNats)>0 {engine.udpNat=s.udpNats[0]}
    engine.mqInitOwner(len(s.engines))
    s.engines=append(s.engines,engine)
    go engine.run()
    s.logger.Info("MQ_DEMAND_TUN_GROW=",len(s.engines)," runtime_parallelism=",runtime.GOMAXPROCS(0))
    return engine,nil
}

// Only the primary reader calls this in production. Existing elements are
// immutable; a published slice snapshot is safe outside the lock. Never
// hold s.access while waiting for packet processing or a worker shutdown.
func (s *Go) mqSnapshot(grow bool) ([]*goEngine,error) {
    s.access.Lock()
    defer s.access.Unlock()
    if s.closed.Load(){return nil,os.ErrClosed}
    if grow {if _,err:=s.mqGrowLocked();err!=nil{return nil,err}}
    return s.engines,nil
}

type mqFrameLoan struct {frames []goFrame;done chan struct{}}
type mqAffinityKey struct {
    tcp flowKey
    nat udpNatSessionKey
    kind uint8
}
type mqFramePlan struct {key mqAffinityKey;owner int;confirmed bool}

// Normal TCP uses its actual 5-tuple, not the remote IP pair. UDP follows
// the configured NAT mapping key. Fragments have one reassembly owner; the
// completed packet is delivered to its flow owner by the existing injector.
func (e *goEngine) mqPlanFrame(frame *goFrame) mqFramePlan {
    p,ok:=parseForwardPacket(frame.buffer.Bytes())
    if !ok{return mqFramePlan{owner:0}}
    return e.mqPlanParsed(&p)
}
func (e *goEngine) mqPlanParsed(p *forwardPacket) mqFramePlan {
    if p.fragment || !p.hasFlow{return mqFramePlan{owner:0}}
    switch p.protocol {
    case uint8(header.TCPProtocolNumber):
        key:=mqAffinityKey{tcp:p.flowKey(),kind:1}
        if c:=e.stack.directory.lookup(p.flowKey());c!=nil{return mqFramePlan{key:key,owner:c.engine.mqIndex,confirmed:true}}
        return mqFramePlan{key:key,owner:-1}
    case uint8(header.UDPProtocolNumber):
        if c:=e.stack.directory.lookupUDPSocket(p.destination);c!=nil{return mqFramePlan{owner:c.engine.mqIndex}}
        if e.udpNat!=nil {
            key:=e.udpNat.sessionKey(M.SocksaddrFromNetIP(p.source),M.SocksaddrFromNetIP(p.destination))
            affinity:=mqAffinityKey{nat:key,kind:2}
            d:=&e.stack.directory
            d.access.RLock();w:=d.udpFlows[key];d.access.RUnlock()
            if w!=nil {
                c:=w.conn.Load()
                if c==nil || !c.isClosed(){return mqFramePlan{key:affinity,owner:w.engine.mqIndex,confirmed:true}}
            }
            return mqFramePlan{key:affinity,owner:-1}
        }
    }
    return mqFramePlan{owner:0}
}

// Readiness, not CPU count, triggers growth. A lightly loaded reader does
// not expand even if two keys happen to arrive together. Only a full read
// turn with independent work and no unused owner allows another owner.
func mqDemandPick(assigned []int,next,parallelism int,backlogged bool)(int,bool) {
    best:=next%len(assigned)
    for i:=1;i<len(assigned);i++ {
        j:=(next+i)%len(assigned)
        if assigned[j]<assigned[best]{best=j}
    }
    return best,backlogged && assigned[best]>0 && len(assigned)<parallelism
}

func (e *goEngine) mqEnsureLoanSlots(n int) {
    for len(e.mqLoans)<n {e.mqLoans=append(e.mqLoans,&mqFrameLoan{done:make(chan struct{},1)})}
    if cap(e.mqAssigned)<n {old:=e.mqAssigned;e.mqAssigned=make([]int,n);copy(e.mqAssigned,old)} else {e.mqAssigned=e.mqAssigned[:n]}
}

// Keep only pending flow affinity (before the normal directory/NAT owner
// exists). Once confirmed, release the temporary entry after planning the
// whole batch. Resource exhaustion freezes topology growth and hashes only
// new pending keys; it never remaps a live flow or drops a packet.
func (e *goEngine) mqAffinityLimit() int {
    return max(1,e.stack.profile.flowCapacity+int(e.stack.profile.udpNATMax))
}
func (e *goEngine) mqPlanBatch(frames []goFrame,engines []*goEngine,backlogged bool)([]*goEngine,error) {
    if e.mqOwners==nil {e.mqOwners=make(map[mqAffinityKey]int)}
    if cap(e.mqPlans)<len(frames){e.mqPlans=make([]mqFramePlan,len(frames))}else{e.mqPlans=e.mqPlans[:len(frames)]}
    e.mqEnsureLoanSlots(len(engines));clear(e.mqAssigned)
    // Snapshot the pending owner in a first pass. Confirmed ownership wins
    // over an earlier unconfirmed lookup in this same ready batch.
    unknown:=false
    for i:=range frames {
        plan:=e.mqPlanFrame(&frames[i])
        if plan.owner<0 {unknown=true}
        e.mqPlans[i]=plan
    }
    // Established-only batches do not insert/delete affinity entries for
    // every packet. A temporary confirmed entry is needed only if this batch
    // also contains a lookup not yet present in the normal flow directory.
    if unknown {for _,plan:=range e.mqPlans {if plan.confirmed{e.mqOwners[plan.key]=plan.owner}}}
    for i:=range frames {
        plan:=&e.mqPlans[i]
        if plan.owner<0 {if owner,ok:=e.mqOwners[plan.key];ok {plan.owner=owner}}
        if plan.owner>=0 {e.mqAssigned[plan.owner]+=max(1,frames[i].buffer.Len())}
    }
    limit:=e.mqAffinityLimit()
    parallelism:=runtime.GOMAXPROCS(0)
    for i:=range frames {
        plan:=&e.mqPlans[i]
        if plan.owner>=0 {continue}
        if owner,ok:=e.mqOwners[plan.key];ok {plan.owner=owner} else if e.mqAffinityFrozen || len(e.mqOwners)>=limit {
            e.mqAffinityFrozen=true
            plan.owner=int(maphash.Comparable(e.sequenceSeed,plan.key)%uint64(len(engines)))
        } else {
            owner,grow:=mqDemandPick(e.mqAssigned,e.mqNextOwner,parallelism,backlogged)
            if grow {
                previous:=len(engines)
                var err error
                engines,err=e.stack.mqSnapshot(true)
                if err!=nil{return nil,err}
                if len(engines)>previous {e.mqEnsureLoanSlots(len(engines));owner=previous}
            }
            plan.owner=owner;e.mqOwners[plan.key]=owner
            e.mqNextOwner=(owner+1)%len(engines)
        }
        e.mqAssigned[plan.owner]+=max(1,frames[i].buffer.Len())
    }
    for _,plan:=range e.mqPlans {if plan.confirmed{delete(e.mqOwners,plan.key)}}
    return engines,nil
}

// Rare IP fragmentation is reassembled on the primary. Do not start a new
// worker just for one reassembled packet. Normal frames never use injection.
func (e *goEngine) mqForwardReassembled(packet []byte,p *forwardPacket) bool {
    plan:=e.mqPlanParsed(p)
    if plan.owner<0 {
        if e.mqOwners==nil {e.mqOwners=make(map[mqAffinityKey]int)}
        if owner,ok:=e.mqOwners[plan.key];ok {plan.owner=owner} else if e.mqAffinityFrozen || len(e.mqOwners)>=e.mqAffinityLimit() {
            e.mqAffinityFrozen=true
            engines,err:=e.stack.mqSnapshot(false);if err!=nil{return true}
            plan.owner=int(maphash.Comparable(e.sequenceSeed,plan.key)%uint64(len(engines)))
        } else {plan.owner=0;e.mqOwners[plan.key]=0}
    }
    if plan.owner==0{return false}
    engines,err:=e.stack.mqSnapshot(false);if err!=nil{return true}
    engines[plan.owner].inject(packet,ForwardFrameMeta{})
    return true
}

// The owner alone touches its TCP/UDP state. Reuse J2's proven loan lifetime:
// the reader cannot recycle its pooled/mmap packet buffer before completion.
func (e *goEngine) mqProcessLoan(frames []goFrame) {
    if e.stack.closed.Load() || len(frames)==0{return}
    e.readBuffersHeld=true;e.idleSince=-1
    e.mqFrames+=uint64(len(frames))
    for i:=range frames {e.processFrame(&frames[i])}
    e.flushNatBatch();e.flushPacketUploads();e.flushPacketFrames();e.platformIO.flush()
}
func (e *goEngine) mqDrainLoan() {
    select {case loan:=<-e.mqLoan:
        e.mqProcessLoan(loan.frames);loan.done<-struct{}{}
    default:}
}
func (e *goEngine) mqDistribute(frames []goFrame,backlogged bool) error {
    if len(frames)==0{return nil}
    engines,err:=e.stack.mqSnapshot(false);if err!=nil{return err}
    engines,err=e.mqPlanBatch(frames,engines,backlogged);if err!=nil{return err}
    if len(engines)==1 {e.mqProcessLoan(frames);return nil}
    for i:=range frames {l:=e.mqLoans[e.mqPlans[i].owner];l.frames=append(l.frames,frames[i])}
    // One outstanding borrowed batch per owner; no extra packet copy, no
    // periodic worker poll, no permanent work for an inactive owner.
    var failed bool
    for i:=1;i<len(engines);i++ {
        l:=e.mqLoans[i];if len(l.frames)==0{continue}
        worker:=engines[i]
        select{case worker.mqLoan<-l:worker.platformIO.wake();case <-worker.exitSignal:failed=true}
    }
    e.mqProcessLoan(e.mqLoans[0].frames)
    for i:=1;i<len(engines);i++ {
        l:=e.mqLoans[i];if len(l.frames)==0{continue}
        select{case <-l.done:case <-engines[i].exitSignal:failed=true}
    }
    for _,l:=range e.mqLoans {clear(l.frames);l.frames=l.frames[:0]}
    if e.stack.closed.Load(){return os.ErrClosed}
    if failed{return E.New("MQ: packet owner unexpectedly exited")}
    return nil
}
''')
# Replace J2 fixed-size assertions with a ready-work planner unit test and
# verify real state owner construction + exact TCP data on a single TUN.
p=tun/'mq_software_engine_test.go'
write(p,'''package tun
import "testing"
func TestMQSoftwareDemandPick(t *testing.T){
    for _,c:=range []struct{used []int;next,parallelism,owner int;backlogged,grow bool}{
        {[]int{0},0,8,0,true,false},
        {[]int{100},0,8,0,false,false},
        {[]int{100},0,8,0,true,true},
        {[]int{100},0,1,0,true,false},
        {[]int{100,0},0,8,1,true,false},
        {[]int{100,200},0,8,0,true,true},
        {[]int{100,200},0,2,0,true,false},
        {[]int{0,0,0},2,8,2,false,false},
        {[]int{5,2,1},0,1,2,true,false},
    }{owner,grow:=mqDemandPick(c.used,c.next,c.parallelism,c.backlogged);if owner!=c.owner||grow!=c.grow{t.Fatalf("used=%v next=%d parallelism=%d backlog=%v got=%d/%v want=%d/%v",c.used,c.next,c.parallelism,c.backlogged,owner,grow,c.owner,c.grow)}}
}
''')
p=tun/'mq_software_kernel_linux_test.go'
write(p,'''//go:build linux && !android

package tun
import("net";"runtime";"testing")
func TestMQSoftwareSingleQueueKernel(t *testing.T) {
    t.Setenv("MQ_SOFT_TUN","1")
    previous:=runtime.GOMAXPROCS(2);defer runtime.GOMAXPROCS(previous)
    for _,gso:=range []bool{false,true} {
        name:="plain";if gso{name="gso"}
        t.Run(name,func(t *testing.T){
            f:=newKernelStackFixture(t,kernelStackConfig{mtu:1500,gso:gso})
            f.stack.access.Lock()
            start:=len(f.stack.engines);software:=f.stack.mqSoftwareQueues
            f.stack.access.Unlock()
            if !software || start!=1 {t.Fatalf("idle single TUN allocated %d owners",start)}
            // Low traffic must not allocate an owner just because the
            // runtime allows two. Confirm actual connection and payload.
            lightClient,lightServer:=f.pair(t,true)
            if err:=kernelTransfer(lightClient,lightServer,kernelPayload(4096,43),false);err!=nil{t.Fatal(err)}
            f.stack.access.Lock()
            light:=len(f.stack.engines)
            worker,err:=f.stack.mqGrowLocked()
            after:=len(f.stack.engines)
            f.stack.access.Unlock()
            if light!=1 {t.Fatalf("light flow allocated %d owners",light)}
            if err!=nil || worker==nil || after!=2 {t.Fatalf("owner allocation failed: %v, owners=%d",err,after)}
            // Exercise the same allocation function the planner calls;
            // actual coalescing of unrelated SYNs is not deterministic in CI.
            // Same destination IP, different transport connections must be
            // capable of using different owners, unlike J2 IP-pair hashing.
            c1,s1:=f.pair(t,true);c2,s2:=f.pair(t,true)
            if s1.engine==s2.engine {t.Fatal("independent TCP flows share one owner")}
            type pair struct{client net.Conn;server *GoConn}
            done:=make(chan error,4)
            for _,p:=range []pair{{c1,s1},{c2,s2}} {
                up,down:=kernelPayload(512<<10,71),kernelPayload(512<<10,97)
                go func(){done<-kernelTransfer(p.client,p.server,up,false)}()
                go func(){done<-kernelTransfer(p.server,p.client,down,false)}()
            }
            for i:=0;i<4;i++{if err:=<-done;err!=nil{t.Fatal(err)}}
            t.Log("SOFTWARE_TUN_DEMAND_GROWTH=PASS")
        })
    }
}
''')
# Audit all non-test references to the mutable slice. Unknown references must
# be reviewed, not silently allowed to race. This also catches upstream drift.
for p in tun.glob('*.go'):
 if p.name.endswith('_test.go') or p.name in ('stack_go.go','stack_go_dial.go','mq_software_engine.go'):continue
 for line in read(p).splitlines():
  if re.search(r'\.engines\b',line):raise RuntimeError(f'unreviewed engine slice reference: {p.name}: {line}')
# Android application ID and signing remain exactly J2.
p=root/'sing-box-for-android/version.properties'
edit(p,'VERSION_CODE=757\n','VERSION_CODE=758\n')
edit(p,'VERSION_NAME=1.15.0-alpha.17-mirzaquic-j2','VERSION_NAME=1.15.0-alpha.17-mirzaquic-j3-demand')
sp.check_call(['gofmt','-w',*[str(p) for p in sorted(touched) if p.suffix=='.go']])
for folder in (root/'sing-box',tun,root/'modules/mirzaquic-purego'):
 for f in folder.rglob('*.go'):
  if f.name.endswith('_test.go'):continue
  for m in re.finditer(r'\bruntime\.GOMAXPROCS\s*\(([^)]*)\)',read(f)):
   arg=m.group(1).strip()
   if not re.fullmatch(r'0|-[0-9]+',arg):
    raise RuntimeError(f'production GOMAXPROCS override must be reviewed: {f}: {m.group(0)}')
print('ANDROID_J3_DEMAND_PREPARE=PASS',flush=True)
