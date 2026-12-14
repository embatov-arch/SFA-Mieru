#!/usr/bin/env python3
"""Android candidate atop exact J. No modifications to original Naive/Cronet."""
from pathlib import Path
import re, json, subprocess as sp
root=Path(__file__).resolve().parent.parent
core=root/'sing-box'; tun=root/'trace-deps/sing-tun'; sing=root/'trace-deps/sing'; quic=root/'trace-deps/sing-quic'
touched=set()
def read(p): return p.read_text()
def write(p,s): p.write_text(s);touched.add(p)
def edit(p,a,b,n=1):
 s=read(p);assert s.count(a)==n,(str(p),a,s.count(a),n);write(p,s.replace(a,b))
def regex(p,a,b,n=1):
 s=read(p);s,k=re.subn(a,b,s,flags=re.M);assert k==n,(str(p),a,k,n);write(p,s)

# 1. TUIC: physically remove the original constructor and import. Retain the
# exact TUIC address wire format, not a second transport implementation.
p=core/'protocol/tuic/outbound.go';s=read(p)
assert s.count('func NewOutbound(')==1
start=s.index('func NewOutbound(');end=s.index('func (h *Outbound) DialContext(',start)
s=s[:start]+s[end:]
for imp in ('time','github.com/sagernet/sing-box/common/dialer','github.com/sagernet/sing-box/common/tls','github.com/sagernet/sing-box/log','github.com/sagernet/sing-quic','github.com/sagernet/sing-quic/tuic','github.com/sagernet/sing/common','github.com/gofrs/uuid/v5'):
 pat=r'^\s*(?:qtls )?"'+re.escape(imp)+r'"\n';s,n=re.subn(pat,'\n',s,flags=re.M);assert n==1,(imp,n)
assert 'NewCompatibleTUICOutbound' not in s
write(p,s)
p=core/'protocol/tuic/mirza_address.go';assert not p.exists()
write(p,read(quic/'tuic/address.go'))
for p in (core/'protocol/tuic').glob('*.go'):
 s=read(p)
 if '"github.com/sagernet/sing-quic/tuic"' not in s:continue
 s,n=re.subn(r'^\s*T "github.com/sagernet/sing-quic/tuic"\n','\n',s,flags=re.M);assert n==1,p
 s=s.replace('T.AddressSerializer','AddressSerializer');assert not re.search(r'\bT\.',s),p
 write(p,s)
assert all('"github.com/sagernet/sing-quic/tuic"' not in read(p) for p in (core/'protocol/tuic').glob('*.go'))
# 2. Keepalive: preserve explicit positive settings, do not manufacture PINGs.
for sub in ('hysteria','hysteria2'):
 for fn in ('client.go','service.go'):
  p=quic/sub/fn
  regex(p,r'(KeepAlivePeriod:\s*)(?:hysteria\.)?DefaultKeepAlivePeriod,',r'\g<1>0,')
p=core/'common/dialer/default.go'
edit(p,'if options.DisableTCPKeepAlive {','if options.DisableTCPKeepAlive || (!options.TCPKeepAliveSystemDefaults && options.TCPKeepAlive == 0 && options.TCPKeepAliveInterval == 0) {')
# AnyTLS: use a one-shot expiry deadline, not periodic scans. Generation guards
# stale callbacks after Stop/Reset. Keep explicitly configured retained sessions.
anytls=root/'trace-deps/sing-anytls'
if not anytls.exists():
 # Resolve the version from the pinned upstream go.mod, never guess a version.
 version=sp.check_output(['go','list','-m','-f','{{.Version}}','github.com/sagernet/sing-anytls'],cwd=core,text=True).strip()
 assert version.endswith('3d7db6ab4eb1'),version
 info=json.loads(sp.check_output(['go','mod','download','-json','github.com/sagernet/sing-anytls@'+version],cwd=core))
 import shutil
 shutil.copytree(info['Dir'],anytls)
 for p in [anytls,*anytls.rglob('*')]:p.chmod(p.stat().st_mode|0o200)
 sp.check_call(['go','mod','edit','-replace=github.com/sagernet/sing-anytls='+str(anytls)],cwd=core)
p=anytls/'client.go'
edit(p,'idleTimer    *time.Timer','idleTimer    *time.Timer\n idleGeneration uint64')
edit(p,'\t\tidle.element = nil\n\t\treturn idle','\t\tidle.element = nil\n        c.scheduleIdleLocked()\n\t\treturn idle')
edit(p,'\t\tif c.idleTimer == nil {\n\t\t\tc.idleTimer = time.AfterFunc(c.idleCheckInterval, c.cleanupIdleSessions)\n\t\t}\n\t}\n\tc.access.Unlock()','\t}\n    c.scheduleIdleLocked()\n\tc.access.Unlock()')
# Reschedule whenever an idle entry is removed; no live timer for an empty list.
edit(p,'\t\tdelete(c.sessions, released)\n\t\tc.access.Unlock()', '\t\tdelete(c.sessions, released)\n        c.scheduleIdleLocked()\n\t\tc.access.Unlock()',2)
edit(p,'\t\tclosing = append(closing, idle)\n\t}\n\tc.access.Unlock()', '\t\tclosing = append(closing, idle)\n\t}\n    c.scheduleIdleLocked()\n\tc.access.Unlock()')
edit(p,'\tc.idleSessions.Init()\n\tc.access.Unlock()','\tc.idleSessions.Init()\n    c.scheduleIdleLocked()\n\tc.access.Unlock()',2)
edit(p,'\tdelete(c.sessions, removed)\n}', '\tdelete(c.sessions, removed)\n    c.scheduleIdleLocked()\n}')
s=read(p);a=s.index('func (c *Client) cleanupIdleSessions()');b=s.index('func (c *Client) Close() error',a)
write(p,s[:a]+'''// Called only under c.access. No polling timer for retained or empty pools.
func (c *Client) scheduleIdleLocked() {
    c.idleGeneration++
    if c.idleTimer != nil { c.idleTimer.Stop(); c.idleTimer=nil }
    if c.closed || c.idleSessions.Len() <= c.minIdleSession { return }
    var next time.Time
    for el:=c.idleSessions.Back(); el!=nil; el=el.Prev() {
        idle:=el.Value
        if idle.hasStreams() { continue }
        next=idle.idleSince.Add(c.idleTimeout)
        break
    }
    if next.IsZero() { return }
    generation:=c.idleGeneration
    c.idleTimer=time.AfterFunc(max(time.Until(next),0),func(){c.cleanupIdleSessions(generation)})
}
func (c *Client) cleanupIdleSessions(generation uint64) {
    var expired []*session
    c.access.Lock()
    if c.closed || generation!=c.idleGeneration { c.access.Unlock();return }
    c.idleTimer=nil
    deadline:=time.Now().Add(-c.idleTimeout)
    for element:=c.idleSessions.Back(); element!=nil && c.idleSessions.Len()>c.minIdleSession; {
        previous:=element.Prev();idle:=element.Value
        if idle.idleSince.After(deadline) { break }
        if !idle.hasStreams(){
            c.idleSessions.Remove(element);idle.element=nil
            delete(c.sessions,idle);expired=append(expired,idle)
        }
        element=previous
    }
    c.scheduleIdleLocked()
    c.access.Unlock()
    for _,idle:=range expired{idle.Close()}
}

'''+s[b:])

# Exercise the new one-shot timeout with real client sessions and net.Pipe.
p=anytls/'mq_idle_deadline_test.go'
assert not p.exists()
write(p,'''package anytls

import (
    "net"
    "testing"
    "time"
)

func TestMQIdleDeadlineLifecycle(t *testing.T) {
    c,err:=NewClient(ClientOptions{MinIdleSession:1})
    if err!=nil {t.Fatal(err)}
    defer c.Close()
    c.idleTimeout=50*time.Millisecond
    add:=func()*session {
        a,b:=net.Pipe()
        t.Cleanup(func(){b.Close()})
        s:=newClientSession(c,a)
        c.access.Lock()
        c.sessions[s]=struct{}{}
        c.access.Unlock()
        c.releaseSession(s)
        return s
    }
    first:=add()
    c.access.Lock()
    noTimer:=c.idleTimer==nil
    c.access.Unlock()
    if !noTimer {t.Fatal("timer for a retained idle session")}
    second:=add()
    select {
    case <-first.done:
    case <-time.After(3*time.Second):t.Fatal("idle session did not expire")
    }
    c.access.Lock()
    count:=c.idleSessions.Len()
    noTimer=c.idleTimer==nil
    c.access.Unlock()
    if count!=1 || !noTimer {t.Fatalf("retained count=%d, timer stopped=%v",count,noTimer)}
    if second.IsClosed(){t.Fatal("retained session was closed")}
    if got:=c.takeIdleSession();got!=second {t.Fatal("retained session not reusable")}
    c.access.Lock()
    noTimer=c.idleTimer==nil
    c.access.Unlock()
    if !noTimer {t.Fatal("timer for empty idle pool")}
    if err:=second.Close();err!=nil {t.Fatal(err)}
}
''')

# 3. Do not let the most recent TUIC session choose the raw shared TUN budget.
# Retain the routed per-connection admission interface and dynamic groups.
p=sing/'common/network/mq_group.go'
regex(p,r'func MQControllerGroups\(\)\s*bool\s*\{\s*return MQIngressHint\s*!=\s*nil\s*\}', 'var MQControllerGroupsEnabled bool\nfunc MQControllerGroups() bool { return MQControllerGroupsEnabled || MQIngressHint != nil }')
p=core/'protocol/tuic/mirza_read_grant.go';s=read(p)
s,n=re.subn(r'(?m)^\s*"mirzaquic/purego/transport"\n','\n',s);assert n==1
s,n=re.subn(r'N\.MQIngressHint\s*=\s*transport\.ControllerIngressHint','N.MQControllerGroupsEnabled = true',s);assert n==1
write(p,s)
p=core/'route/mq_direct.go';s=read(p)
# Only this pre-routing scratch hint is restored to the upstream initial size.
s,n=re.subn(r'if N\.MQControllerGroups\(\)\s*\{\s*options\.BatchSize,\s*_\s*=\s*N\.MQIngressHint\(\)\s*\}\s*else\s*\{\s*options\.BatchSize\s*=\s*64\s*\}', 'options.BatchSize = 64',s);assert n==1,(p,n)
write(p,s)
for path in (core, sing, tun):
 for f in path.rglob('*.go'):
  if f.name.endswith('_test.go'):continue
  for line in read(f).splitlines():
   if 'MQIngressHint()' in line and f.name!='stack_go_engine.go':
    raise RuntimeError(f'unreviewed raw ingress hint: {f}: {line}')

# 4. Software multi-engine path, even when VpnService supplies a single FD.
# One reader borrows its existing batch to the existing owner engines. A
# barrier prevents reuse of mmap/pooled read slots before each owner is done.
# No per-packet goroutine, no new payload copy, no unbounded queue. IPv4/v6
# fragments and same IP pair share an owner; existing TCP/UDP owners win.
# Enable in Linux CI explicitly; default Android, with explicit 0 fallback.
p=tun/'stack_go.go'
edit(p,'engines                []*goEngine','engines                []*goEngine\n mqSoftwareQueues bool')
edit(p,'\tfor _, engine := range s.engines {\n\t\tgo engine.run()\n\t}', '''    if s.mqSoftwareQueues {
        s.logger.Info("MQ_SOFT_TUN_ENGINES=",len(s.engines))
        for i,engine:=range s.engines { engine.mqLoan=make(chan *mqFrameLoan,1);engine.mqIndex=i }
    }
    for _, engine := range s.engines { go engine.run() }''')
p=tun/'stack_go_io_linux.go'
regex(p,r'^([ \t]*)ownsFd[ \t]+bool[ \t]*$',r'\g<1>ownsFd bool\n\g<1>softWorker bool')
edit(p,'\tqueues := make([]goPlatformIO, queueCount)', '''    if !nativeTun.multiQueue && mqSoftwareEnabled() && runtime.GOMAXPROCS(0)>1 {
        stack.mqSoftwareQueues=true
        queueCount=runtime.GOMAXPROCS(0)
    }
    stack.logger.Info("MQ_TUN_CAPS vnet_header=",vnetHeader," kernel_multiqueue=",nativeTun.multiQueue," software_engines=",queueCount)
    queues := make([]goPlatformIO, queueCount)''')
edit(p,'queues[index] = &goLinuxIO{device: device, tun: nativeTun, tunFd: -1}', '''if stack.mqSoftwareQueues {
            queues[index]=&goLinuxIO{device:device,tun:nativeTun,tunFd:nativeTun.rawFileDescriptor(),softWorker:true}
        } else { queues[index] = &goLinuxIO{device: device, tun: nativeTun, tunFd: -1} }''')
edit(p,'func (o *goLinuxIO) start() error {','''func (o *goLinuxIO) start() error {
    if o.softWorker { return o.goPoller.open(-1) } // no competing reads from the shared descriptor''')
# Actual TUN offload status. The existing per-packet fallback remains intact.
edit(p,'o.device.transmitOffload.Store(true)','o.device.transmitOffload.Store(true)\n                o.device.stack.logger.Info("MQ_TUN_TCP_GSO_PROBE=PASS")')
regex(p,r'^([ \t]*)udpTransmitDisabled[ \t]+atomic\.Bool[ \t]*$',r'\g<1>udpTransmitDisabled atomic.Bool\n\g<1>mqUDPTransmitLogged atomic.Bool\n\g<1>mqUDPReceiveLogged atomic.Bool')
edit(p,'meta := goFrameMeta(virtioOptions)','meta := goFrameMeta(virtioOptions)\n if meta.gsoType==goUDPGSOType && o.device.mqUDPReceiveLogged.CompareAndSwap(false,true){o.device.stack.logger.Info("MQ_TUN_UDP_GRO=ACTIVE")}')
edit(p,'errno := o.transmitFrame(segments[:end-index+1], meta)','errno := o.transmitFrame(segments[:end-index+1], meta)\n if errno==0 && end-index>1 && o.device.mqUDPTransmitLogged.CompareAndSwap(false,true){o.device.stack.logger.Info("MQ_TUN_UDP_GSO=ACTIVE")}')
edit(p,'o.device.udpTransmitDisabled.Store(true)','if o.device.udpTransmitDisabled.CompareAndSwap(false,true){o.device.stack.logger.Info("MQ_TUN_UDP_GSO=UNAVAILABLE; using normal packet writes")}')

p=tun/'stack_go_engine.go'
edit(p,'type goEngine struct {','''type goEngine struct {
    mqLoan chan *mqFrameLoan
    mqIndex int
    mqFrames uint64
    mqLoans []*mqFrameLoan''')
edit(p,'\t\te.inlineTransmitBudget = goEngineInlineBurst\n\t\te.platformIO.flush()','\t\te.inlineTransmitBudget = goEngineInlineBurst\n\t\te.platformIO.flush()\n        e.mqDrainLoan()')
edit(p,'func (e *goEngine) exit() {','''func (e *goEngine) exit() {
    if e.mqLoan!=nil { e.stack.logger.Info("MQ_SOFT_TUN_ENGINE index=",e.mqIndex," frames=",e.mqFrames) }''')
edit(p,'if e.controlStack.head.Load() != nil {','if e.controlStack.head.Load() != nil || len(e.mqLoan)>0 {')
edit(p,'&& e.controlStack.head.Load() == nil {','&& e.controlStack.head.Load() == nil && len(e.mqLoan)==0 {')
# J overlays leave this per-burst loop intact, including budget accounting.
s=read(p);a=s.index('func (e *goEngine) processBurst() error');b=s.index('func (e *goEngine) processFrame(',a)
part=s[a:b];part,n=re.subn(r'for index := range count \{\s*budget -= e\.frames\[index\]\.buffer\.Len\(\)\s*e\.processFrame\(&e\.frames\[index\]\)\s*\}', '''for index := range count { budget -= e.frames[index].buffer.Len() }
        if e.stack.mqSoftwareQueues && e.mqIndex==0 { e.mqDistribute(e.frames[:count]) } else {
            for index:=range count { e.processFrame(&e.frames[index]) }
        }''',part);assert n==1,(p,n,part)
write(p,s[:a]+part+s[b:])
p=tun/'mq_software_engine.go';assert not p.exists()
write(p,'''package tun
import (
 "hash/maphash"
 "net/netip"
 "os"
 "runtime"
 "github.com/sagernet/sing-tun/gtcpip/header"
)
func mqSoftwareEnabled() bool {
    v:=os.Getenv("MQ_SOFT_TUN")
    return v=="1" || (v=="" && runtime.GOOS=="android")
}
type mqFrameLoan struct { frames []goFrame; done chan struct{} }
func mqPairIndex(seed maphash.Seed, a,b netip.Addr, n int) int {
    if a.Compare(b)>0 { a,b=b,a }
    return int(maphash.Comparable(seed,[2]netip.Addr{a,b})%uint64(n))
}
func (e *goEngine) mqFrameOwner(frame *goFrame) int {
    p,ok:=parseForwardPacket(frame.buffer.Bytes());if !ok{return 0}
    if p.hasFlow {
        if p.protocol==uint8(header.TCPProtocolNumber) {
            if c:=e.stack.directory.lookup(p.flowKey());c!=nil{return c.engine.mqIndex}
        } else if p.protocol==uint8(header.UDPProtocolNumber) {
            if c:=e.stack.directory.lookupUDPSocket(p.destination);c!=nil{return c.engine.mqIndex}
        }
    }
    return mqPairIndex(e.sequenceSeed,p.source.Addr(),p.destination.Addr(),len(e.stack.engines))
}
// Executed only by the owner engine, including its NAT and socket state.
func (e *goEngine) mqProcessLoan(frames []goFrame) {
    if e.stack.closed.Load(){return}
    if len(frames)==0{return}
    e.readBuffersHeld=true
    e.idleSince=-1
    e.mqFrames+=uint64(len(frames))
    for i:=range frames { e.processFrame(&frames[i]) }
    e.flushNatBatch();e.flushPacketUploads();e.flushPacketFrames();e.platformIO.flush()
}
func (e *goEngine) mqDrainLoan() {
    select {case loan:=<-e.mqLoan:
        e.mqProcessLoan(loan.frames);loan.done<-struct{}{}
    default:}
}
// One outstanding borrowed batch per worker. Reuse descriptors, not packet
// backing storage. No reader can advance until all workers release the loan.
func (e *goEngine) mqDistribute(frames []goFrame) {
    engines:=e.stack.engines
    if e.mqLoans==nil {
        e.mqLoans=make([]*mqFrameLoan,len(engines))
        for i:=range engines{e.mqLoans[i]=&mqFrameLoan{done:make(chan struct{},1)}}
    }
    for i:=range frames {
        owner:=e.mqFrameOwner(&frames[i]);l:=e.mqLoans[owner];l.frames=append(l.frames,frames[i])
    }
    for i:=1;i<len(engines);i++ {
        l:=e.mqLoans[i];if len(l.frames)==0{continue}
        worker:=engines[i]
        select{case worker.mqLoan<-l:worker.platformIO.wake();case <-worker.exitSignal:}
    }
    e.mqProcessLoan(e.mqLoans[0].frames)
    for i:=1;i<len(engines);i++ {
        l:=e.mqLoans[i];if len(l.frames)==0{continue}
        select{case <-l.done:case <-engines[i].exitSignal:}
    }
    for _,l:=range e.mqLoans { clear(l.frames);l.frames=l.frames[:0] }
}
''')
p=tun/'mq_software_engine_test.go';write(p,'''package tun
import("hash/maphash";"net/netip";"testing")
func TestMQSoftwarePairAffinity(t *testing.T){
 seed:=maphash.MakeSeed();a:=netip.MustParseAddr("172.30.0.1");seen:=map[int]bool{}
 for i:=1;i<200;i++{b:=netip.AddrFrom4([4]byte{198,19,11,byte(i)});x:=mqPairIndex(seed,a,b,4);if x!=mqPairIndex(seed,b,a,4){t.Fatal("asymmetric affinity")};seen[x]=true}
 if len(seen)!=4{t.Fatalf("only %d of 4 engines used",len(seen))}
}
''')
# Integration gate on a real single-queue Linux TUN. Select two distinct
# destination addresses by the actual owner hash; exercise both owners with
# simultaneous full-duplex transfers and verify exact payloads.
p=tun/'mq_software_kernel_linux_test.go';write(p,'''//go:build linux && !android

package tun
import (
 "net"
 "net/netip"
 "runtime"
 "testing"
 "time"
)
func TestMQSoftwareSingleQueueKernel(t *testing.T) {
    t.Setenv("MQ_SOFT_TUN","1")
    previous:=runtime.GOMAXPROCS(2);defer runtime.GOMAXPROCS(previous)
    for _,gso:=range []bool{false,true} {
        name:="plain";if gso{name="gso"}
        t.Run(name,func(t *testing.T){
            f:=newKernelStackFixture(t,kernelStackConfig{mtu:1500,gso:gso})
            if !f.stack.mqSoftwareQueues || len(f.stack.engines)!=2 {t.Fatal("single TUN did not create two software engines")}
            src:=f.kernelAddress(true)
            seed:=f.stack.engines[0].sequenceSeed
            type pair struct{client net.Conn;server *GoConn}
            var pairs []pair
            for owner:=0;owner<2;owner++ {
                dst:=src.Next()
                for n:=0;n<1000 && mqPairIndex(seed,src,dst,2)!=owner;n++{dst=dst.Next()}
                if mqPairIndex(seed,src,dst,2)!=owner{t.Fatal("could not select target engine")}
                port:=uint16(20000+f.port.Add(1))
                accepted:=make(chan kernelAccept,1)
                f.access.Lock();f.tcp[port]=accepted;f.access.Unlock()
                d:=net.Dialer{Timeout:3*time.Second,LocalAddr:&net.TCPAddr{IP:net.IP(src.AsSlice())}}
                c,err:=d.Dial("tcp6",netip.AddrPortFrom(dst,port).String());if err!=nil{t.Fatal(err)}
                t.Cleanup(func(){c.Close()});c.SetDeadline(time.Now().Add(10*time.Second))
                select{
                case a:=<-accepted:
                    if a.err!=nil{t.Fatal(a.err)}
                    t.Cleanup(func(){a.conn.Close()})
                    if a.conn.engine.mqIndex!=owner{t.Fatalf("actual engine %d, want %d",a.conn.engine.mqIndex,owner)}
                    pairs=append(pairs,pair{c,a.conn})
                case <-time.After(3*time.Second):t.Fatal("worker did not accept connection")
                }
            }
            done:=make(chan error,4)
            for _,p:=range pairs{
                up,down:=kernelPayload(512<<10,71),kernelPayload(512<<10,97)
                go func(){done<-kernelTransfer(p.client,p.server,up,false)}()
                go func(){done<-kernelTransfer(p.server,p.client,down,false)}()
            }
            for i:=0;i<4;i++{if err:=<-done;err!=nil{t.Fatal(err)}}
            t.Log("SOFTWARE_TUN_TWO_OWNERS=PASS")
        })
    }
}
''')
# Increment version only; preserve the successful signed application's ID.
p=root/'sing-box-for-android/version.properties'
edit(p,'VERSION_CODE=756\n','VERSION_CODE=757\n')
edit(p,'VERSION_NAME=1.15.0-alpha.17-mirzaquic-j','VERSION_NAME=1.15.0-alpha.17-mirzaquic-j2')
sp.check_call(['gofmt','-w',*[str(p) for p in sorted(touched) if p.suffix=='.go']])
print('ANDROID_J2_SOURCE_PREPARE=PASS',flush=True)
