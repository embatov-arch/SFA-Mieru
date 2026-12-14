#!/usr/bin/env python3
"""Apply after shared-stream-conn.py, on the pinned experimental build.
One connection-wide preparation ledger; actual transmission remains Engine.Send.
"""
from pathlib import Path
import re, subprocess as sp
ROOT=Path(__file__).resolve().parent.parent
T=ROOT/'modules/mirzaquic-purego/transport'
B=ROOT/'modules/mirzaquic-purego/tuicbridge'
C=ROOT/'sing-box/common/mirzaquic'
F=ROOT/'trace-deps/sing/common/bufio'
files={}
def get(p):return files[p] if p in files else p.read_text()
def edit(p,a,b,n=1):
 s=get(p);assert s.count(a)==n,(str(p),a,s.count(a),n);files[p]=s.replace(a,b)
def regex(p,a,b,n=1):
 s,k=re.subn(a,b,get(p),flags=re.M|re.S);assert k==n,(str(p),a,k,n);files[p]=s
def new(p,s):
 assert not p.exists(),p;files[p]=s
# Shared ledger, not a second pacer. Current + revocable next preparation
# credit is derived solely from the controller. Outstanding STREAM bytes
# already sent are not charged here; the existing reliable TX budget owns them.
new(T/'group_admission_linux.go',r'''//go:build linux && (amd64 || arm64)

package transport

import (
 "fmt"
 "os"
 "sync"
 "sync/atomic"
 "mirzaquic/purego/congestion"
)

// AdmissionLedger is the shared preparation budget for one connection.
// Only the owner changes the window or reconciles reliable pending bytes.
// The UDP producer reserves under the same lock as the reliable owner.
// No timer, additional payload storage or independent congestion state.
type AdmissionLedger struct {
 mu sync.Mutex
 current,next,stream,datagram,reading,peak uint64
 readGroups,readBytes uint64
 updates,zero,streamRes,datagramRes,grantChanges,budgetChanges uint64
 sendWindow,sendWindowZero,readyLimit uint64
 freeSnapshot,readyFreeSnapshot atomic.Uint64
}
// Preparation credit is a bounded storage horizon, not permission to send.
// A full congestion window may defer transmission without forbidding staging.
// The two existing controller-sized turns share the unchanged memory ceiling.
func groupPreparation(quantum uint64)(current,next uint64){
 ceiling:=uint64(congestion.GroupMemorySafety)
 current=min(quantum,ceiling)
 next=min(quantum,ceiling-current)
 return
}
// Already-received UDP is queued in the transport's existing storage, not
// in the send window. A transient CWND/pacing restriction is not a storage
// exhaustion condition. Keep the existing connection-wide hard ceiling;
// pull-read preparation still follows the owner's current/next quantum.
func groupReadyLimit(current,next uint64)uint64{
 if current==0&&next==0{return 0} // not initialized / disabled
 return uint64(congestion.GroupMemorySafety)
}
func(a *AdmissionLedger) freeLocked()uint64{return a.freeForLocked(a.current+a.next)}
func(a *AdmissionLedger) freeForLocked(limit uint64)uint64{
 if a.stream>=limit{return 0}
 if a.datagram>=limit-a.stream{return 0}
 free:=limit-a.stream-a.datagram
 if a.reading>=free{return 0};return free-a.reading
}
func(a *AdmissionLedger) update(current,next,stream uint64){a.updateWindow(current,next,stream,0)}
func(a *AdmissionLedger) updateWindow(current,next,stream,sendWindow uint64)uint64{
 a.mu.Lock();defer a.mu.Unlock()
 readyLimit:=groupReadyLimit(current,next)
 a.sendWindow=sendWindow;if sendWindow==0{a.sendWindowZero++}
 a.updates++;if current+next==0{a.zero++}
 if a.current==current&&a.next==next&&a.stream==stream&&a.readyLimit==readyLimit{return readyLimit}
 if a.current!=current||a.next!=next{a.grantChanges++}
 a.budgetChanges++
 a.current,a.next,a.stream,a.readyLimit=current,next,stream,readyLimit
 a.peak=max(a.peak,a.stream+a.datagram+a.reading)
 a.publishFreeLocked()
 return readyLimit
}
func(a *AdmissionLedger) publishFreeLocked(){
 a.freeSnapshot.Store(a.freeLocked())
 a.readyFreeSnapshot.Store(a.freeForLocked(a.readyLimit))
}
// Wake a blocked writer for actual storage availability, independently of
// the speculative read preparation allowance. Snapshot is only a wake hint.
func(a *AdmissionLedger) ReadyAvailable()uint64{return a.readyFreeSnapshot.Load()}
// Advisory snapshot; reservations are still checked atomically under mu.
func(a *AdmissionLedger) Available()uint64{return a.freeSnapshot.Load()}
func(a *AdmissionLedger) reserveStream(n uint64)uint64{
 a.mu.Lock();defer a.mu.Unlock()
 n=min(n,a.freeLocked());if n!=0{a.stream+=n;a.streamRes++;a.peak=max(a.peak,a.stream+a.datagram+a.reading);a.publishFreeLocked()};return n
}
func(a *AdmissionLedger) releaseStream(n uint64){
 a.mu.Lock();defer a.mu.Unlock();if n>a.stream{panic("stream grant accounting")};a.stream-=n;a.publishFreeLocked()
}
func(a *AdmissionLedger) ReserveDatagram(n uint64,atomicPayload bool)bool{
 a.mu.Lock();defer a.mu.Unlock()
 free:=a.freeLocked()
 // One indivisible application datagram may need several wire fragments.
 // It cannot enter on a zero grant or when another payload is staged.
 if n==0||free==0||n>free&&(!atomicPayload||a.stream!=0||a.datagram!=0||a.reading!=0||n>uint64(congestion.GroupMemorySafety)){return false}
 a.datagram+=n;a.datagramRes++;a.peak=max(a.peak,a.stream+a.datagram+a.reading);a.publishFreeLocked();return true
}
// Reserve an entire prefix under one lock, rather than one lock per packet.
// The callback owns existing ring descriptors and returns the total charge.
func(a *AdmissionLedger) ReserveDatagramGroup(prepare func(uint64,bool)uint64)uint64{return a.reserveDatagramGroup(false,prepare)}
func(a *AdmissionLedger) ReserveReadyDatagramGroup(prepare func(uint64,bool)uint64)uint64{return a.reserveDatagramGroup(true,prepare)}
func(a *AdmissionLedger) reserveDatagramGroup(ready bool,prepare func(uint64,bool)uint64)uint64{
 a.mu.Lock();defer a.mu.Unlock();free:=a.freeLocked()
 if ready{free=a.freeForLocked(a.readyLimit)}
 if free==0{return 0}
 atomicPayload:=a.stream==0&&a.datagram==0&&a.reading==0
 n:=prepare(free,atomicPayload)
 if n>free&&(!atomicPayload||n>uint64(congestion.GroupMemorySafety)){panic("datagram group overcommit")}
 if n!=0{a.datagram+=n;a.datagramRes++;a.peak=max(a.peak,a.stream+a.datagram+a.reading);a.publishFreeLocked()};return n
}
func(a *AdmissionLedger) ReleaseDatagram(n uint64){
 a.mu.Lock();defer a.mu.Unlock();if n>a.datagram{panic("datagram grant accounting")};a.datagram-=n;a.publishFreeLocked()
}
// A ticket is granted only for bytes already reported ready by the source.
// It does not reserve the QUIC flight window for an indefinitely idle socket.
// After a grant shrink, previously reserved reliable bytes may still commit.
// Unused bytes are returned on EOF, short read, error or cancellation.
type ReadTicket struct {
 ledger *AdmissionLedger
 limit,remaining uint64
}
func(a *AdmissionLedger) reserveRead(maximum uint64)*ReadTicket{
 a.mu.Lock();defer a.mu.Unlock()
 n:=min(maximum,a.freeLocked());if n==0{return nil}
 a.reading+=n;a.readGroups++;a.readBytes+=n
 a.peak=max(a.peak,a.stream+a.datagram+a.reading);a.publishFreeLocked()
 return &ReadTicket{ledger:a,limit:n,remaining:n}
}
func(t *ReadTicket) Limit()int{return int(t.limit)}
func(t *ReadTicket) Trim(n uint64){
 a:=t.ledger;a.mu.Lock();defer a.mu.Unlock()
 if n>=t.remaining{return};a.reading-=t.remaining-n;t.remaining=n;a.publishFreeLocked()
}
func(t *ReadTicket) Cancel(){if t!=nil{t.Trim(0)}}
func(t *ReadTicket) consume(a *AdmissionLedger,n uint64)bool{
 if t.ledger!=a{return false};a.mu.Lock();defer a.mu.Unlock()
 if n>t.remaining{return false};t.remaining-=n;a.reading-=n;a.stream+=n;a.streamRes++;a.publishFreeLocked();return true
}
func(t *ReadTicket) restore(n uint64){
 a:=t.ledger;a.mu.Lock();defer a.mu.Unlock()
 a.stream-=n;a.reading+=n;t.remaining+=n;a.publishFreeLocked()
}
func(q *Session) pendingStreamBytes()uint64{return q.s.pendingFresh}
func GroupAdmissionEnabled()bool{return congestion.ControllerGroups}
func(q *Session) StreamReadLimit(id uint64,maximum int)(int,error){
 a,e:=q.WriteAvailable(id);if e!=nil{return 0,e}
 if !congestion.ControllerGroups{return int(min(uint64(maximum),a)),nil}
 return int(min(uint64(maximum),a,q.groupAdmission.Available())),nil
}
func(q *Session) ReserveStreamWrite(id uint64,maximum uint64)(uint64,error){
 a,e:=q.WriteAvailable(id);if e!=nil{return 0,e}
 a=min(a,maximum);if !congestion.ControllerGroups{return a,nil}
 return q.groupAdmission.reserveStream(a),nil
}
func(q *Session) ReleaseStreamWrite(n uint64){if congestion.ControllerGroups{q.groupAdmission.releaseStream(n)}}
var reportGroupGrant=os.Getenv("MQ_GRANT_SUMMARY")=="1"
func(q *Session) reportGroupAdmission(){
 if !reportGroupGrant{return}
 a:=&q.groupAdmission;a.mu.Lock();defer a.mu.Unlock()
 fmt.Fprintf(os.Stderr,"MQGROUP_GRANT current=%d next=%d send_window=%d send_window_zero=%d ready_limit=%d pending_stream=%d pending_datagram=%d pending_read=%d read_groups=%d read_bytes=%d peak_staged=%d tx_storage_peak=%d group_owned_bytes=%d group_copied_bytes=%d updates=%d grant_changes=%d budget_changes=%d zero=%d stream_reservations=%d datagram_reservations=%d stream_groups=%d stream_packets=%d stream_max_group=%d datagram_groups=%d datagram_packets=%d datagram_max_group=%d quic_declared_lost=%d quic_spurious_ack=%d\n",a.current,a.next,a.sendWindow,a.sendWindowZero,a.readyLimit,a.stream,a.datagram,a.reading,a.readGroups,a.readBytes,a.peak,q.s.groupStoragePeak,q.s.groupOwnedBytes,q.s.groupCopiedBytes,a.updates,a.grantChanges,a.budgetChanges,a.zero,a.streamRes,a.datagramRes,q.s.streamGroups,q.s.streamPackets,q.s.streamMaxGroup,q.s.datagramGroups,q.s.datagramPackets,q.s.datagramMaxGroup,q.s.declaredLost,q.s.spuriousAck)
}
''')
p=T/'session_linux.go'
edit(p,'type Session struct {','type Session struct {\n groupAdmission AdmissionLedger')
edit(p,'q.closed = reason','q.reportGroupAdmission()\n q.closed = reason')
p=T/'admission_linux.go'
edit(p,'type DatagramGrant struct {','type GroupGrant struct {\n Current,Next,ReadyLimit uint64\n Ledger *AdmissionLedger')
edit(p,'const DatagramPrefetchSafety = congestion.GroupMemorySafety','type DatagramGrant = GroupGrant\n\nconst DatagramPrefetchSafety = congestion.GroupMemorySafety')
# Preserve the legacy function signature for callers and unit tests, but
# the active group path has only one preparation policy.
regex(p,r'if congestion\.ControllerGroups \{\s*q\.publishIngressHint\(g\)\s*\}',r'''if congestion.ControllerGroups {
 g.Current,g.Next=groupPreparation(g.Quantum)
 g.PrefetchBytes=int(g.Current+g.Next)
 g.ReadyLimit=q.groupAdmission.updateWindow(g.Current,g.Next,q.pendingStreamBytes(),min(g.Quantum,g.Available))
 g.Ledger=&q.groupAdmission
 q.publishIngressHint(g)
 }''')
# UDP admission uses the same ledger as STREAM, not a second rate-derived cap.
p=B/'owned_linux.go'
edit(p,'type ownedRing struct {','type ownedRing struct {\n ledger *transport.AdmissionLedger')
edit(p,'r.used -= r.charge(*x)','charge:=r.charge(*x)\n r.used -= charge\n releasedCharge+=uint64(charge)')
edit(p,'for i := 0; i < retired; i++ {\n\t\t\tx := &r.slots[r.head]','var releasedCharge uint64\n for i := 0; i < retired; i++ {\n\t\t\tx := &r.slots[r.head]')
# The existing accepted-prefix cursor is unchanged.
edit(p,'if retired > 0 {\n\t\t\tr.signalRoom()\n\t\t}','')
edit(p,'if discard && out.Accepted == 0 && pending {','''if retired>0{
   if r.ledger!=nil&&releasedCharge!=0{r.ledger.ReleaseDatagram(releasedCharge)}
   r.signalRoom()
  }
  if discard && out.Accepted == 0 && pending {''')
edit(p,'n := 0\n\t\tfor total+n < len(p) {','''n := 0
 rejectReason:=1 // grant unavailable before callback
 admit:=func(free uint64,atomicPayload bool)uint64{
 rejectReason=0
 var charged uint64
 for total+n<len(p){''')
edit(p,'if !r.canAdmit(charge) {\n\t\t\t\tbreak\n\t\t\t}','''if r.ledger==nil{if !r.canAdmit(charge){rejectReason=4;break}}else{
 if r.count>=r.slotLimit{rejectReason=3;break}
 if uint64(charge)>free-charged&&(!atomicPayload||n!=0||uint64(charge)>uint64(transport.DatagramPrefetchSafety)){rejectReason=2;break}
 }''')
edit(p,'mqtrace.Mark(mqtrace.QuicQueued, x.Payload.Bytes())\n\t\t}\n\t\tr.admitted += uint64(n)','''mqtrace.Mark(mqtrace.QuicQueued, x.Payload.Bytes())
 charged+=uint64(charge)
 if r.ledger!=nil&&charged>=free{rejectReason=2;break}
 }
 return charged
 }
 if r.ledger!=nil{r.ledger.ReserveReadyDatagramGroup(admit)}else{admit(0,false)}
 r.admitted += uint64(n)''')
edit(p,'r.used = 0','if r.ledger!=nil{r.ledger.ReleaseDatagram(uint64(r.used))}\n r.used = 0')
edit(p,'r.closed = err\n\tclose(r.done)','''r.closed = err
 close(r.done)
 defer func(){r.slots=nil;r.view=nil;r.released=nil}()''')
# Revoke stale preparation credit before releasing a physically sent prefix.
edit(p,'out, err := scratch.Send(q, now, r.view[:n], &c)','out, err := scratch.Send(q, now, r.view[:n], &c)\n if r.ledger!=nil&&(out.Accepted>0||err!=nil){r.publishGrant(q.DatagramAdmission())}')
p=B/'owned_grant_linux.go'
edit(p,'old := r.credit','old := r.credit\n if g.Ledger!=nil{r.ledger=g.Ledger}')
edit(p,'r.slotLimit = max(r.count, r.credit/65+1)','r.slotLimit = max(r.count, r.credit/65+1)\n if g.Ledger!=nil{r.slotLimit=max(r.slotLimit,int(g.ReadyLimit)/65+1)}')
edit(p,'if r.credit > old {','if r.credit > old || r.ledger!=nil&&r.ledger.ReadyAvailable()>0 {')
edit(p,'if r.credit <= 0 || r.count >= r.slotLimit {','if r.count >= r.slotLimit || (r.ledger==nil && r.credit <= 0) {')
edit(p,'free := r.credit - r.used','free := r.credit - r.used\n if r.ledger!=nil{return readyUDPReadCount(maximum,r.slotLimit-r.count,r.mtu,r.ledger.ReadyAvailable())}')
# Count the physical live block once (not just the payload slice). Descriptor
# workspace high-water capacity is separately reported, not claimed as RSS.
edit(p,'"time"','"time"\n "unsafe"')
edit(p,'n += x.AddressLen + 64','''n += x.AddressLen + 64
  if b,ok:=x.Payload.(interface{RawCap()int});ok{
   n=max(n,max(len(x.Payload.Bytes()),b.RawCap())+int(unsafe.Sizeof(x)))
  }''')
# Unify logical group workspace. Physical sendmmsg/GSO limits remain in the
# existing Engine/netbatch code. Pack ciphertext by actual wire length, not
# MTU-sized slots: tiny STREAM tails do not inflate the slab.
p=T/'send_linux.go'
edit(p,'func (s *Sender) Notify(ev recovery.Event) {','func (s *Sender) Notify(ev recovery.Event) {\n if reportGroupGrant&&ev.Space==recovery.Application{if ev.Kind==recovery.Lost&&ev.Packet.InFlight{s.declaredLost++};if ev.Kind==recovery.Acked&&ev.Spurious{s.spuriousAck++}}')
edit(p,'type Sender struct {','type Sender struct {\n streamGroups,streamPackets,streamMaxGroup,datagramGroups,datagramPackets,datagramMaxGroup,declaredLost,spuriousAck uint64\n groupStoragePeak,groupOwnedBytes,groupCopiedBytes uint64')
anchor='func (s *Sender) flushSource('
assert get(p).count(anchor)==1
files[p]=get(p).replace(anchor,r'''// Reserve the group slab once before constructing packets. Its capacity is
// the controller's wire quantum plus room for a valid single packet / MTU.
// Descriptor growth does not relocate already prepared ciphertext.
func(s *Sender) prepareGroupSlab(){
 n:=int(s.e.Pacing().Quantum)+max(s.mtu,s.pmtu.limit)
 if n>len(s.slab){s.slab=make([]byte,n)}
}
func(s *Sender) reserveGroupDescriptors(n int){
 if n>len(s.batch){s.batch=append(s.batch,make([]Datagram,max(n-len(s.batch),len(s.batch)))...)}
}
func(s *Sender) recordGroup(reliable bool,n int){
 if n<=0||!reportGroupGrant{return};k:=uint64(n)
 if reliable{s.streamGroups++;s.streamPackets+=k;s.streamMaxGroup=max(s.streamMaxGroup,k)}else{s.datagramGroups++;s.datagramPackets+=k;s.datagramMaxGroup=max(s.datagramMaxGroup,k)}
}
'''+anchor)
# Only confirmed application STREAM uses dynamic grouping, so handshake slab
# capacity cannot accidentally change the negotiated path MTU ceiling.
edit(p,'func (s *Sender) flushSource(now time.Duration, sp recovery.Space, kind uint8, id uint64, t *source) (SendResult, error) {\n\tdefer clear(s.batch[:])','''func (s *Sender) flushSource(now time.Duration, sp recovery.Space, kind uint8, id uint64, t *source) (SendResult, error) {
 dynamic:=congestion.ControllerGroups&&sp==recovery.Application&&kind==refStream
 if dynamic{s.prepareGroupSlab()}
 n:=0
 defer func(){clear(s.batch[:n])}()''')
edit(p,'n := 0\n\tvar prepared uint64','var prepared uint64')
edit(p,'for n < len(s.batch) {','''for dynamic||n<len(s.batch){''')
edit(p,'prepared += size\n\t\td, err := s.packet(sp, pn+uint64(n), s.slab[n*s.mtu:(n+1)*s.mtu:(n+1)*s.mtu], f, nil)','''startAt:=n*s.mtu
 if dynamic{startAt=int(prepared);s.reserveGroupDescriptors(n+1)}
 prepared += size
 d, err := s.packet(sp, pn+uint64(n), s.slab[startAt:startAt+s.mtu:startAt+s.mtu], f, nil)''')
edit(p,'out, err := s.e.Send(now, s.batch[:n])\n\tif out.Accepted == n && out.Blocked == NotBlocked {','out, err := s.e.Send(now, s.batch[:n])\n if kind==refStream{s.recordGroup(true,out.Accepted)}\n\tif out.Accepted == n && out.Blocked == NotBlocked {')
# Replace the previous DATAGRAM-only workspace expansion with the same slab
# and descriptor policy. Clear only entries actually populated.
regex(p,r'if congestion\.ControllerGroups && count > len\(s\.batch\) \{\s*capacity := max\(count, 2\*len\(s\.batch\)\)\s*s\.batch = make\(\[\]Datagram, capacity\)\s*stride := max\(s\.mtu, s\.pmtu\.limit\)\s*if capacity\*stride > len\(s\.slab\) \{\s*s\.slab = make\(\[\]byte, capacity\*stride\)\s*\}\s*\}',r'''if congestion.ControllerGroups{s.prepareGroupSlab();s.reserveGroupDescriptors(count)}''')
# Datagram defer was evaluated before capacity expansion. Clear the live
# slice, not the old backing array, and only the populated prefix.
edit(p,'defer clear(s.batch[:])\n\tpn, ok := s.e.NextNumber(recovery.Application)','populated:=0\n defer func(){clear(s.batch[:populated])}()\n\tpn, ok := s.e.NextNumber(recovery.Application)')
edit(p,'prepared += wireSize\n\t\td, err := s.packetAtParts(recovery.Application, pn+uint64(i), s.slab[i*s.mtu:(i+1)*s.mtu:(i+1)*s.mtu],','''startAt:=i*s.mtu
 if congestion.ControllerGroups{startAt=int(prepared)}
 prepared += wireSize
 d, err := s.packetAtParts(recovery.Application, pn+uint64(i), s.slab[startAt:startAt+s.mtu:startAt+s.mtu],''')
edit(p,'s.batch[i] = d','s.batch[i] = d\n populated=i+1')
edit(p,'if out.Accepted == n && n < count && out.Blocked == NotBlocked {','s.recordGroup(false,out.Accepted)\n if out.Accepted == n && n < count && out.Blocked == NotBlocked {')
# Use one outstanding operation object's completion notification repeatedly.
# Cancellation still waits until the owner has stopped accessing the buffer.
p=T/'stream_port_linux.go'
edit(p,'type StreamPort struct {','type StreamPort struct {\n admission atomic.Pointer[AdmissionLedger]')
edit(p,'return c.serviceCalls(q)','q.DatagramAdmission();c.admission.Store(&q.groupAdmission);return c.serviceCalls(q)')
edit(p,'type ownerCall struct {','var ownerCallPool = sync.Pool{New:func()any{return &ownerCall{done:make(chan struct{},1)}}}\n\ntype ownerCall struct {')
edit(p,'r := &ownerCall{run: f, done: make(chan struct{})}','''r := ownerCallPool.Get().(*ownerCall)
 r.run=f
 defer func(){r.run=nil;r.err=nil;ownerCallPool.Put(r)}()''')
edit(p,'close(r.done)','r.done <- struct{}{}',3)
# Reserve from the connection ledger immediately before ownership transfer.
# Existing TX flow and reliable storage checks are preserved.
edit(p,'available, e := q.WriteAvailable(uint64(id))','available, e := q.ReserveStreamWrite(uint64(id),uint64(len(parts[part])-off))')
edit(p,'if e = q.Write(uint64(id), data, false, free); e != nil {','if e = q.Write(uint64(id), data, false, free); e != nil {\n q.ReleaseStreamWrite(uint64(k))')
# A fast pre-read hint from the same ledger; if there is no credit the
# existing owner-call wait handles the real per-stream flow-control check.
# Admission is atomic at ownership transfer, not while a source is idle.
files[p]=get(p)+r'''
func(c *StreamPort) TryReadGrant(maximum int)int{
 if a:=c.admission.Load();a!=nil{return int(min(uint64(maximum),a.Available()))};return 0
}
func(c *StreamPort) ReadGrant(ctx context.Context,id int64,maximum int)(int,error){
 var n int
 e:=c.call(ctx,func(q *Session)error{var e error;n,e=q.StreamReadLimit(uint64(id),maximum);if e==nil&&n==0{return stream.ErrBlocked};return e});return n,e
}
'''
p=C/'stream_linux.go'
files[p]=get(p)+r'''
// Read-side hint for a routed source. A source may block while reading, so
// the actual shared reservation is made only when its data is submitted.
func(s *StreamConn) MQStreamGrantEnabled()bool{return transport.GroupAdmissionEnabled()}
func(s *StreamConn) MQStreamReadGrant(maximum int)(int,error){
 if e:=s.wctx.Err();e!=nil{return 0,OperationError(s.wctx,e)}
 if n:=s.port.TryReadGrant(maximum);n>0{return n,nil}
 ctx,done:=s.wd.Begin(s.wctx);defer done()
 n,e:=s.port.ReadGrant(ctx,s.id,maximum);return n,OperationError(ctx,e)
}
'''
# Hook the already-unwrapped destination, preserving accounting and
# handshake transitions. Limit the source Read itself, not the shared TUN.
p=F/'copy.go'
edit(p,'func copyExtended(session *CopySession, destination N.ExtendedWriter, source N.ExtendedReader) (n int64, err error) {','''func copyExtended(session *CopySession, destination N.ExtendedWriter, source N.ExtendedReader) (n int64, err error) {
 if grant,ok:=destination.(interface{MQStreamReadGrant(int)(int,error);MQStreamGrantEnabled()bool});ok&&grant.MQStreamGrantEnabled(){return copyGrantedStream(session,destination,source,grant)}''')
files[p]=get(p)+r'''
// Ready extent is not a rate policy. It prevents holding a grant while
// waiting for a source to produce bytes. Native socket and TUN sources use
// the same group writer. Unsupported or idle sources retain a safe one-read
// fallback: no reservation of the entire connection while waiting for input.
func copyGrantedStream(session *CopySession,destination N.ExtendedWriter,source N.ExtendedReader,grant interface{MQStreamReadGrant(int)(int,error)})(n int64,err error){
 options:=session.options.ReadWaitOptions
 pooled:=max(1,buf.MaxPooledBufferSize-options.FrontHeadroom-options.RearHeadroom)
 group,groupOK:=destination.(interface{MQReserveReadyGroup(int)(N.MQReadyGroup,error)})
 first:=true
 var blocks []*buf.Buffer
 probe:=mqReadyStreamProbe(session.source)
 if probe==nil{probe=mqReadyStreamProbe(source)}
 for{
  ready:=0;if probe!=nil{ready=probe()}
  var ticket N.MQReadyGroup
  var limit int
  var e error
  if groupOK&&ready>0{
   ticket,e=group.MQReserveReadyGroup(ready);if e!=nil{return n,e};limit=ticket.Limit()
  }else{limit,e=grant.MQStreamReadGrant(pooled);if e!=nil{return n,e}}
  if limit<=0{if ticket!=nil{ticket.Cancel()};return n,io.ErrShortBuffer}
  blocks=blocks[:0]
  total:=0;var readErr error
  for total<limit{
   // Pooled is the storage granularity, NOT a logical group limit.
   k:=min(pooled,limit-total);b:=options.NewBufferSize(k)
   size,re:=source.Read(b.FreeBytes()[:k])
   if size<0||size>k{b.Release();readErr=io.ErrShortBuffer;break}
   if size>0{b.Truncate(size);options.PostReturn(b);blocks=append(blocks,b);total+=size}else{b.Release()}
   if re!=nil{readErr=re;break}
   if size==0{readErr=io.ErrNoProgress;break}
   // Never wait to fill an advertised group. A short read ends this turn.
   if size<k||ticket==nil{break}
  }
  if ticket!=nil{
   if total>0{e=ticket.Submit(blocks)}else{ticket.Cancel()}
  }else if total>0{
   if w,ok:=destination.(interface{MQWriteReadyBlocks([]*buf.Buffer)error});ok{e=w.MQWriteReadyBlocks(blocks)}else{e=destination.WriteBuffer(blocks[0])}
  }
  clear(blocks)
  if e!=nil{if first{e=N.ReportHandshakeFailure(session.originSource,e)};return n,e}
  if total>0{n+=int64(total);if e=session.Transfer(int64(total));e!=nil{return n,e};first=false}
  if readErr!=nil{if errors.Is(readErr,io.EOF){return n,nil};return n,readErr}
 }
}
'''
# Avoid another eventfd syscall when this same readiness notification is
# already pending. The consumer clears flags under the very same life lock.
p=T/'loop_linux.go'
edit(p,'l.wakePrimary = true\n\treturn l.signalLocked()','''if l.finished||l.stopping.Load(){return ErrLoopClosed}
 if l.wakePrimary{return nil}
 l.wakePrimary = true
 e:=l.signalLocked();if e!=nil{l.wakePrimary=false};return e''')
p=T/'shared_loop_linux.go'
edit(p,'''if !m.wakePending {
		m.wakePending = true
		l.wakeMembers = append(l.wakeMembers, m)
	}
	return l.signalLocked()''','''if m.wakePending{return nil}
 m.wakePending=true;l.wakeMembers=append(l.wakeMembers,m)
 e:=l.signalLocked();if e!=nil{m.wakePending=false;l.wakeMembers[len(l.wakeMembers)-1]=nil;l.wakeMembers=l.wakeMembers[:len(l.wakeMembers)-1]};return e''')
new(T/'group_admission_test.go',r'''//go:build linux && (amd64 || arm64)

package transport

import (
 "sync"
 "testing"
)
func TestGroupAdmissionShared(t *testing.T){
 a:=new(AdmissionLedger)
 a.update(100,60,0)
 if k:=a.reserveStream(80);k!=80{t.Fatal(k)}
 if !a.ReserveDatagram(60,false)||a.ReserveDatagram(21,false)||a.Available()!=20{t.Fatal("double grant",a.Available())}
 if k:=a.reserveStream(100);k!=20{t.Fatal(k)}
 a.update(0,0,100);if a.Available()!=0||a.ReserveDatagram(1,true)||a.reserveStream(1)!=0{t.Fatal("zero grant")}
 a.ReleaseDatagram(60);a.update(80,0,20);if a.Available()!=60{t.Fatal(a.Available())}
 a.releaseStream(20);if a.Available()!=80{t.Fatal(a.Available())}
}
func TestGroupAdmissionAtomicDatagram(t *testing.T){
 a:=new(AdmissionLedger);a.update(100,0,0)
 if !a.ReserveDatagram(200,true)||a.Available()!=0||a.reserveStream(1)!=0{t.Fatal("atomic datagram")}
 a.ReleaseDatagram(200);if a.Available()!=100{t.Fatal(a.Available())}
 if a.reserveStream(50)!=50||a.ReserveDatagram(100,true){t.Fatal("mixed overcommit")}
}
func TestGroupAdmissionPrefix(t *testing.T){
 a:=new(AdmissionLedger);a.update(100,50,0);a.reserveStream(50)
 if n:=a.ReserveDatagramGroup(func(free uint64,atomicPayload bool)uint64{if free!=100||atomicPayload{t.Fatal(free,atomicPayload)};return 75});n!=75{t.Fatal(n)}
 if a.Available()!=25{t.Fatal(a.Available())};a.ReleaseDatagram(75);if a.Available()!=100{t.Fatal(a.Available())}
 a.update(0,0,50);if n:=a.ReserveDatagramGroup(func(uint64,bool)uint64{t.Fatal("zero grant callback");return 0});n!=0{t.Fatal(n)}
}
func TestGroupAdmissionConcurrent(t *testing.T){
 a:=new(AdmissionLedger);a.update(1000,1000,0);var w sync.WaitGroup
 for i:=0;i<32;i++{w.Add(2);go func(){defer w.Done();a.reserveStream(100)}();go func(){defer w.Done();a.ReserveDatagram(100,false)}()};w.Wait()
 if a.stream+a.datagram!=2000||a.Available()!=0{t.Fatal(a.stream,a.datagram)}
}
''')
# Packetize across already committed STREAM blocks, writing directly into the
# same ciphertext slab. Never cross an ACK hole or wait for more bytes.
p=ROOT/'modules/mirzaquic-purego/stream/tx.go'
files[p]=get(p)+r'''

// UnackedSpan extends only across the current contiguous unacked interval.
// This is an offset/length query, not an additional buffer.
func(t *TX) UnackedSpan(start,end uint64,maximum int)(int,error){
 if start>end||end>t.sent||maximum<0||t.aborted{return 0,wire.ErrInvalid}
 a,b:=t.ack.gap(start,end);if a!=start{return 0,wire.ErrInvalid}
 return int(min(uint64(maximum),b-a)),nil
}
func(t *TX) AppendUnacked(dst []byte,start,end uint64)([]byte,error){
 if start>end||end>t.sent||t.aborted{return nil,wire.ErrInvalid}
 a,b:=t.ack.gap(start,end);if a!=start||b!=end{return nil,wire.ErrInvalid}
 i:=t.head+sort.Search(len(t.blocks)-t.head,func(i int)bool{return t.blocks[t.head+i].end()>start})
 for start<end{
  if i>=len(t.blocks)||t.blocks[i].offset>start||t.blocks[i].end()<=start{return nil,wire.ErrInvalid}
  o:=t.blocks[i];stop:=min(end,o.end());dst=append(dst,o.data[start-o.offset:stop-o.offset]...);start=stop;i++
 };return dst,nil
}
'''
p=T/'send_linux.go'
edit(p,'func (s *Sender) packetAtParts(sp recovery.Space, pn uint64, b []byte, frame wire.Frame, ack, prefix []byte, mtu int, pad bool) (Datagram, error) {','''func (s *Sender) packetAtParts(sp recovery.Space, pn uint64, b []byte, frame wire.Frame, ack, prefix []byte, mtu int, pad bool) (Datagram, error) {
 return s.packetAtRange(sp,pn,b,frame,ack,prefix,mtu,pad,nil,0)
}
func (s *Sender) packetAtRange(sp recovery.Space, pn uint64, b []byte, frame wire.Frame, ack, prefix []byte, mtu int, pad bool, tx *stream.TX, length int) (Datagram, error) {''')
edit(p,'n := len(ack)\n\tif len(prefix) != 0 {','''n := len(ack)
 if tx!=nil{
  if sp!=recovery.Application||!frame.IsStream()||frame.Type&6!=6||length<=0||len(ack)!=0||len(prefix)!=0{return d,wire.ErrInvalid}
  n=wire.VarintLen(frame.Type)+wire.VarintLen(frame.StreamID)+wire.VarintLen(frame.Offset)+wire.VarintLen(uint64(length))+length
 }else if len(prefix) != 0 {''')
edit(p,'if len(ack) > 0 {\n\t\tb = append(b, ack...)','''if tx!=nil{
  for _,v:=range [...]uint64{frame.Type,frame.StreamID,frame.Offset,uint64(length)}{b,err=wire.AppendVarint(b,v);if err!=nil{return d,err}}
  b,err=tx.AppendUnacked(b,frame.Offset,frame.Offset+uint64(length));if err!=nil{return d,err}
 }else if len(ack) > 0 {
  b = append(b, ack...)''')
edit(p,'next := off + uint64(len(data))\n\t\tlast := fin && next == end','''length:=len(data)
 var spanTX *stream.TX
 if dynamic&&length>0&&length<maxData&&off+uint64(length)<end{
  length,err=t.tx.UnackedSpan(off,end,maxData);if err!=nil{return SendResult{},err}
  if length>len(data){spanTX=t.tx}
 }
 next := off + uint64(length)
 last := fin && next == end''')
edit(p,'size := uint64(s.plannedSize(sp, framePlainLen(f)))\n\t\tblocked = s.batchBlocked','''plainSize:=framePlainLen(f)
 if spanTX!=nil{plainSize+=length-len(data)+wire.VarintLen(uint64(length))-wire.VarintLen(uint64(len(data)))}
 size := uint64(s.plannedSize(sp, plainSize))
 blocked = s.batchBlocked''')
edit(p,'d, err := s.packet(sp, pn+uint64(n), s.slab[startAt:startAt+s.mtu:startAt+s.mtu], f, nil)','''d, err := s.packetAtRange(sp,pn+uint64(n),s.slab[startAt:startAt+s.mtu:startAt+s.mtu],f,nil,nil,s.mtu,sp==recovery.Initial,spanTX,length)''')
edit(p,'Length: uint64(len(data)), FIN: last','Length: uint64(length), FIN: last')
new(ROOT/'modules/mirzaquic-purego/stream/tx_span_test.go',r'''package stream
import("bytes";"testing")
func TestTXSpanAcrossOwnedBlocks(t *testing.T){
 c,_:=NewCredit(100);b:=NewBudget(100);x,_:=NewTX(c,b,100)
 for _,s:=range []string{"abcd","efgh","ijkl"}{if e:=x.Commit([]byte(s),false,nil);e!=nil{t.Fatal(e)}}
 n,e:=x.UnackedSpan(2,12,8);if e!=nil||n!=8{t.Fatal(n,e)}
 out,e:=x.AppendUnacked(make([]byte,0,8),2,10);if e!=nil||!bytes.Equal(out,[]byte("cdefghij")){t.Fatal(string(out),e)}
 if e=x.Ack(6,2,false);e!=nil{t.Fatal(e)}
 n,e=x.UnackedSpan(2,12,10);if e!=nil||n!=4{t.Fatal(n,e)}
 if _,e=x.AppendUnacked(nil,2,10);e==nil{t.Fatal("crossed ack hole")}
 if e=x.Ack(0,6,false);e!=nil{t.Fatal(e)}
 out,e=x.AppendUnacked(nil,8,12);if e!=nil||string(out)!="ijkl"{t.Fatal(string(out),e)}
 x.Abort();if b.Used()!=0{t.Fatal(b.Used())}
}
''')


# Shared raw TUN has not routed traffic yet. Size only the ready read turn
# by the current controller quantum, NOT by momentary free CWND. Routed
# admission is unchanged, so zero credit still stops the selected flow.
p=T/'admission_linux.go'
edit(p,'g.PrefetchBytes = min(g.PrefetchBytes, int(min(g.Quantum, uint64(DatagramPrefetchSafety))))','''if congestion.ControllerGroups {
        g.PrefetchBytes = int(min(g.Quantum, uint64(DatagramPrefetchSafety)))
        } else {
        g.PrefetchBytes = min(g.PrefetchBytes, int(min(g.Quantum, uint64(DatagramPrefetchSafety))))
        }''')
edit(p,'q.ingressGrant.value.Store(v)','if q.ingressGrant.value.Load()!=v{q.ingressGrant.value.Store(v)}')
p=T/'tun_quantum_test.go'
# Previous test expects the old behavior when controller groups are disabled.
# Test both policies regardless of the CI environment flag.
edit(p,'import "testing"','import ("testing";"mirzaquic/purego/congestion")')
edit(p,'g := DatagramGrant{PrefetchBytes: 960000, Quantum: 480000, MTU: 1200}','old:=congestion.ControllerGroups;defer func(){congestion.ControllerGroups=old}();congestion.ControllerGroups=false\n g := DatagramGrant{PrefetchBytes: 960000, Quantum: 480000, MTU: 1200}')
edit(p,'g.Quantum = 0','congestion.ControllerGroups=true\n check(rawIngressGrantValue(g,true),400,480000)\n g.PrefetchBytes=0\n check(rawIngressGrantValue(g,true),400,480000)\n g.PrefetchBytes=240000\n g.Quantum = 0')

# Count unsent STREAM bytes incrementally on the connection owner. Do not
# include retransmission bytes or in-flight reliable storage in this budget.
# Sender's standalone API/tests may directly Commit TX; tracking is enabled
# only for Session, where all application writes go through Session.Write.
p=T/'send_linux.go'
edit(p,'type Sender struct {','type Sender struct {\n trackFresh bool\n pendingFresh uint64')
edit(p,'func (s *Sender) flushSource(','func (s *Sender) advanceFresh(t *source,next uint64,kind uint8){\n if s.trackFresh&&kind==refStream{\n  delta:=next-t.fresh;if next<t.fresh||delta>s.pendingFresh{panic("fresh STREAM accounting")};s.pendingFresh-=delta\n };t.fresh=next\n}\nfunc (s *Sender) flushSource(')
edit(p,'t.fresh = end','s.advanceFresh(t,end,kind)')
edit(p,'t.fresh = next','s.advanceFresh(t,next,kind)')
p=T/'session_linux.go'
edit(p,'s.controlSent = q.controlAccepted','s.controlSent = q.controlAccepted\n s.trackFresh=true')
edit(p,'return t.tx.Commit(b, fin, release)','if e:=t.tx.Commit(b,fin,release);e!=nil{return e};q.s.pendingFresh+=uint64(len(b));return nil')
edit(p,'t.tx.Abort()\n\treturn nil','if src:=q.s.streams[id];src!=nil{q.s.advanceFresh(src,t.tx.Sent(),refStream)}\n t.tx.Abort()\n\treturn nil')
# Clear only live Engine descriptors, not every slot retained from a large
# previous turn. PN, crypto, congestion and accepted-prefix validation stay.
p=T/'engine_linux.go'
edit(p,'defer clear(e.tx[:])','defer func(){clear(e.tx[:n])}()')

# A routed Go TUN TCP source knows how many contiguous bytes it can deliver
# without waiting. Use this ready extent instead of forcing the entire
# logical grant through the pool's physical size. For other sources retain
# the existing read sizing; no artificial wait-to-fill and no extra buffer.
p=ROOT/'trace-deps/sing-tun/stack_go_conn.go'
files[p]=get(p)+r'''
// MQStreamReadyBytes is an advisory snapshot for a routed reader. It does
// not change TCP receive credit, consume data, or wait for a group to fill.
func(c *GoConn) MQStreamReadyBytes()int{
 tail:=c.consumedTail.Load();available:=c.receiveAvailable.Load()
 if available<=tail{return 0}
 return int(min(available-tail,uint64(^uint(0)>>1)))
}
'''
# These tests run with the actual core in CI; they cover both skip accounting
# and fresh bytes across writes, partial send, abort and direct commits.
new(T/'group_efficiency_test.go',r'''//go:build linux && (amd64 || arm64)
package transport
import("testing";"mirzaquic/purego/stream")
func TestGroupAdmissionSnapshot(t *testing.T){
 a:=new(AdmissionLedger);a.update(100,50,0);a.update(100,50,0)
 if a.updates!=2||a.grantChanges!=1||a.budgetChanges!=1||a.Available()!=150{t.Fatal(a.updates,a.grantChanges,a.budgetChanges,a.Available())}
 if a.reserveStream(50)!=50||a.Available()!=100{t.Fatal(a.Available())}
 a.update(100,50,50);if a.budgetChanges!=1{t.Fatal(a.budgetChanges)}
 a.update(100,50,20);if a.budgetChanges!=2||a.Available()!=130{t.Fatal(a.budgetChanges,a.Available())}
 if !a.ReserveDatagram(100,false)||a.Available()!=30{t.Fatal(a.Available())}
 a.ReleaseDatagram(100);if a.Available()!=130{t.Fatal(a.Available())}
}
func TestGroupAdmissionFreshAccounting(t *testing.T){
 c,_:=stream.NewCredit(1000);b:=stream.NewBudget(1000);tx,_:=stream.NewTX(c,b,1000);tx2,_:=stream.NewTX(c,b,1000)
 s:=&Sender{trackFresh:true,streams:make(map[uint64]*source)}
 if e:=s.RegisterStream(0,tx);e!=nil{t.Fatal(e)};if e:=s.RegisterStream(4,tx2);e!=nil{t.Fatal(e)}
 q:=&Session{s:s,streams:map[uint64]*appStream{0:{tx:tx},4:{tx:tx2}}}
 if e:=q.Write(0,[]byte("abcdefghij"),false,nil);e!=nil{t.Fatal(e)}
 if e:=q.Write(4,[]byte("123456"),false,nil);e!=nil{t.Fatal(e)}
 if q.pendingStreamBytes()!=16{t.Fatal(q.pendingStreamBytes())}
 s.advanceFresh(s.streams[0],4,refStream);if q.pendingStreamBytes()!=12{t.Fatal(q.pendingStreamBytes())}
 if e:=tx.Ack(0,4,false);e!=nil{t.Fatal(e)};if q.pendingStreamBytes()!=12{t.Fatal("ACK must not double release",q.pendingStreamBytes())}
 if e:=q.Reset(0,0);e!=nil{t.Fatal(e)};if q.pendingStreamBytes()!=6{t.Fatal(q.pendingStreamBytes())}
 s.advanceFresh(s.streams[4],6,refStream);if q.pendingStreamBytes()!=0{t.Fatal(q.pendingStreamBytes())}
 if e:=q.Write(4,nil,true,nil);e!=nil||q.pendingStreamBytes()!=0{t.Fatal(e,q.pendingStreamBytes())}
}
''')

# Explicit ownership interface in sing, with no transport dependency.
new(ROOT/'trace-deps/sing/common/network/mq_ready_group.go',r'''package network
import "github.com/sagernet/sing/common/buf"
// Only the selected transport may reserve this ticket. Submit consumes all
// supplied buffers even on failure. Cancel returns unused read credit.
type MQReadyGroup interface {
 Limit() int
 Submit([]*buf.Buffer) error
 Cancel()
}
''')
# TCP socket ready extent; no extra worker, wait-to-fill or fixed group size.
# A zero/unknown extent uses the original bounded blocking read, not a held
# ticket. Only unwrap already selected native TCP sources; no TLS bypass.
new(F/'mq_ready_linux.go',r'''//go:build linux
package bufio
import(
 "fmt"
 "io"
 "net"
 "os"
 "syscall"
 N "github.com/sagernet/sing/common/network"
 "golang.org/x/sys/unix"
)
// Only use a wrapper's explicitly replaceable reader or syscall interface.
// Never replace the actual Read or bypass its handshake/accounting contract.
func mqReadyStreamProbe(source any)func()int{
 if source==nil{return nil}
 report:=func(kind string){if os.Getenv("MQ_GRANT_SUMMARY")=="1"{fmt.Fprintf(os.Stderr,"MQSTREAM_READY source=%T probe=%s\n",source,kind)}}
 if ready,ok:=source.(interface{MQStreamReadyBytes()int});ok{report("ready-interface");return func()int{return max(0,ready.MQStreamReadyBytes())}}
 reader,ok:=source.(io.Reader);if !ok{return nil}
 unwrapped:=N.UnwrapReader(reader)
 if ready,ok:=unwrapped.(interface{MQStreamReadyBytes()int});ok{report("unwrapped-ready-interface");return func()int{return max(0,ready.MQStreamReadyBytes())}}
 // Wait for socket readiness without consuming data. Only an actual TCPConn
 // reached through replaceable wrappers may wait; other syscall readers may
 // already have buffered application bytes and must remain advisory.
 var raw syscall.RawConn
 wait:=false
 if tcp,ok:=unwrapped.(*net.TCPConn);ok{
  var e error;raw,e=tcp.SyscallConn();if e!=nil{return nil};wait=true
 }else{
  _,raw=N.SyscallConnForRead(reader)
  if raw==nil{return nil}
  streamSocket:=false
  if e:=raw.Control(func(fd uintptr){v,x:=unix.GetsockoptInt(int(fd),unix.SOL_SOCKET,unix.SO_TYPE);streamSocket=x==nil&&v==unix.SOCK_STREAM});e!=nil||!streamSocket{return nil}
 }
 if raw==nil{return nil}
 if wait{report("tcp-readiness")}else{report("socket-advisory")}
 return func()int{
  n:=0
  if !wait{
   _=raw.Control(func(fd uintptr){v,e:=unix.IoctlGetInt(int(fd),unix.TIOCINQ);if e==nil{n=max(0,v)}});return n
  }
  e:=raw.Read(func(fd uintptr)bool{
   v,x:=unix.IoctlGetInt(int(fd),unix.TIOCINQ);if x!=nil{return true};if v>0{n=v;return true}
   // Zero can mean no input yet or EOF. PEEK is nonconsuming and distinguishes
   // them; the real read below will deliver any terminal error/EOF.
   var one [1]byte
   for{
    k,_,err:=unix.Recvfrom(int(fd),one[:],unix.MSG_PEEK|unix.MSG_DONTWAIT)
    if err==unix.EINTR{continue};if err==unix.EAGAIN{return false}
    if err==nil&&k>0{n=k;if size,x:=unix.IoctlGetInt(int(fd),unix.TIOCINQ);x==nil{n=max(n,size)}}
    return true
   }
  });if e!=nil{return 0};return n
 }
}
''')
new(F/'mq_ready_other.go',r'''//go:build !linux
package bufio
import("io";N "github.com/sagernet/sing/common/network")
func mqReadyStreamProbe(source any)func()int{
 if ready,ok:=source.(interface{MQStreamReadyBytes()int});ok{return func()int{return max(0,ready.MQStreamReadyBytes())}}
 if reader,ok:=source.(io.Reader);ok{if ready,ok:=N.UnwrapReader(reader).(interface{MQStreamReadyBytes()int});ok{return func()int{return max(0,ready.MQStreamReadyBytes())}}};return nil
}
''')
# Charge actual storage (one physical block, not a shortened slice). On a
# partial grant/flow window, copy only the accepted prefix as a fallback.
# This avoids sharing a physical allocation across independently charged TX
# blocks and avoids undercharging the remaining backing storage.
p=ROOT/'modules/mirzaquic-purego/stream/tx.go'
edit(p,'release func([]byte)\n}', 'release func([]byte)\n charge uint64\n}')
edit(p,'func (t *TX) Commit(data []byte, fin bool, release func([]byte)) error {','''func (t *TX) Commit(data []byte, fin bool, release func([]byte)) error {
 return t.CommitSized(data,fin,release,uint64(cap(data)))
}
func (t *TX) CommitSized(data []byte, fin bool, release func([]byte),charge uint64) error {
 if charge<uint64(cap(data)){return wire.ErrInvalid}''')
edit(p,'t.budget.reserve(uint64(cap(data)))','t.budget.reserve(charge)')
edit(p,'owned{t.sent, data, release}','owned{offset:t.sent,data:data,release:release,charge:charge}')
edit(p,'t.budget.release(uint64(cap(o.data)))','t.budget.release(o.charge)')
p=T/'session_linux.go'
files[p]=get(p)+r'''
func(q *Session) WriteSized(id uint64,b []byte,release func([]byte),charge uint64)error{
 if q.closed!=nil{return q.closed};t:=q.streams[id]
 if t==nil||t.tx==nil||t.released{return ErrStreamState}
 if e:=t.tx.CommitSized(b,false,release,charge);e!=nil{return e}
 q.s.pendingFresh+=uint64(len(b));if reportGroupGrant{q.s.groupStoragePeak=max(q.s.groupStoragePeak,q.txBudget.Used())};return nil
}
'''
p=T/'stream_port_linux.go'
files[p]=get(p)+r'''
// A single owner call for an entire group, unless flow control or storage
// requires waiting for a later owner turn. No extra packet queue.
type OwnedStreamBlock struct{Data []byte;Charge uint64;Release func()}
func(c *StreamPort) AcquireReadGroup(ctx context.Context,id int64,maximum int)(*ReadTicket,error){
 if maximum<=0{return nil,stream.ErrBlocked};var ticket *ReadTicket
 e:=c.call(ctx,func(q *Session)error{
  n,e:=q.WriteAvailable(uint64(id));if e!=nil{return e}
  ticket=q.groupAdmission.reserveRead(min(n,uint64(maximum)));if ticket==nil{return stream.ErrBlocked};return nil
 });if e!=nil{if ticket!=nil{ticket.Cancel()};return nil,e};return ticket,nil
}
func(c *StreamPort) WriteReadGroup(ctx context.Context,id int64,ticket *ReadTicket,blocks []OwnedStreamBlock)(int,error){
 if ticket!=nil{defer ticket.Cancel()}
 defer func(){for i:=range blocks{if blocks[i].Release!=nil{blocks[i].Release();blocks[i].Release=nil}}}()
 var requested uint64;for _,b:=range blocks{requested+=uint64(len(b.Data))}
 if ticket!=nil{if requested>uint64(ticket.Limit()){return 0,stream.ErrFlowControl};ticket.Trim(requested)}
 total,part,off:=0,0,0
 for part<len(blocks){
  e:=c.call(ctx,func(q *Session)error{
   start:=total
   for part<len(blocks){
    b:=&blocks[part];if off==len(b.Data){if b.Release!=nil{b.Release();b.Release=nil};part++;off=0;continue}
    available,e:=q.WriteAvailable(uint64(id));if e!=nil{return e}
    k:=int(min(uint64(len(b.Data)-off),available))
    if ticket==nil{available,e=q.ReserveStreamWrite(uint64(id),uint64(k));if e!=nil{return e};k=int(available)}
    if k==0{if total!=start{return nil};return stream.ErrBlocked}
    data:=b.Data[off:off+k:off+k];charge:=uint64(k);var release func([]byte)
    transfer:=k==len(b.Data)-off&&b.Release!=nil&&b.Charge<=q.txBudget.Available()
    if transfer{charge=b.Charge;free:=b.Release;release=func([]byte){free()}}else{copyData:=make([]byte,k);copy(copyData,data);data=copyData}
    if ticket!=nil&&!ticket.consume(&q.groupAdmission,uint64(k)){return stream.ErrFlowControl}
    if e=q.WriteSized(uint64(id),data,release,charge);e!=nil{if ticket!=nil{ticket.restore(uint64(k))}else{q.ReleaseStreamWrite(uint64(k))};if total!=start&&errors.Is(e,stream.ErrBlocked){return nil};return e}
    if reportGroupGrant{if transfer{q.s.groupOwnedBytes+=uint64(k)}else{q.s.groupCopiedBytes+=uint64(k)}}
    if transfer{b.Release=nil};off+=k;total+=k
   };return nil
  });if e!=nil{return total,e}
 };return total,nil
}
'''
p=C/'stream_linux.go'
files[p]=get(p)+r'''
type readyReadGroup struct{s *StreamConn;t *transport.ReadTicket}
func(g *readyReadGroup) Limit()int{return g.t.Limit()}
func(g *readyReadGroup) Cancel(){g.t.Cancel()}
func(s *StreamConn) MQReserveReadyGroup(maximum int)(N.MQReadyGroup,error){
 ctx,done:=s.wd.Begin(s.wctx);defer done()
 t,e:=s.port.AcquireReadGroup(ctx,s.id,maximum);if e!=nil{return nil,OperationError(ctx,e)}
 return &readyReadGroup{s:s,t:t},nil
}
func(g *readyReadGroup) Submit(buffers []*buf.Buffer)error{defer g.Cancel();return g.s.submitReadyBlocks(g.t,buffers)}
func(s *StreamConn) MQWriteReadyBlocks(buffers []*buf.Buffer)error{return s.submitReadyBlocks(nil,buffers)}
func(s *StreamConn) submitReadyBlocks(t *transport.ReadTicket,buffers []*buf.Buffer)error{
 s.wmu.Lock();defer s.wmu.Unlock()
 if s.writeClosed{for _,b:=range buffers{b.Release()};return net.ErrClosed}
 blocks:=make([]transport.OwnedStreamBlock,len(buffers))
 for i,b:=range buffers{data:=b.Bytes();blocks[i]=transport.OwnedStreamBlock{Data:data,Charge:uint64(cap(data)+b.Start()),Release:b.Release}}
 ctx,done:=s.wd.Begin(s.wctx);defer done()
 _,e:=s.port.WriteReadGroup(ctx,s.id,t,blocks);return OperationError(ctx,e)
}
'''
# A single owner-local send decision for a packetization turn. Engine retains
# final independent validation and commits only the physically accepted prefix.
p=T/'send_linux.go'
a=get(p).index('func (s *Sender) batchBlocked(');b=get(p).index('\n// Header is written',a)
files[p]=get(p)[:a]+r'''type packetGroupGrant struct{available,quantum uint64;pacingBlocked bool}
func(s *Sender) packetGroupGrant(now time.Duration)packetGroupGrant{
 c:=s.e.rec.Controller();at,ok:=s.e.pacer.Deadline()
 return packetGroupGrant{c.Available(s.e.Flight()),c.PacingConfig().Quantum,ok&&now<at}
}
func(s *Sender) groupBlocked(g packetGroupGrant,bytes,packet uint64)Blocked{
 if bytes>g.available||packet>g.available-bytes{s.e.rec.Controller().MarkCWNDLimited();return CongestionWindow}
 if g.pacingBlocked{return PacingDeadline}
 if bytes!=0&&(bytes>=g.quantum||packet>g.quantum-bytes){return BatchQuantum};return NotBlocked
}
func(s *Sender) batchBlocked(now time.Duration,bytes,packet uint64)Blocked{return s.groupBlocked(s.packetGroupGrant(now),bytes,packet)}
'''+get(p)[b:]
# Anchors are base formatted code, after earlier generator edits.
edit(p,'var prepared uint64\n\tblocked := NotBlocked','groupGrant:=s.packetGroupGrant(now)\n var prepared uint64\n\tblocked := NotBlocked',2)
edit(p,'s.batchBlocked(now, prepared, size)','s.groupBlocked(groupGrant,prepared,size)')
edit(p,'s.batchBlocked(now, prepared, wireSize)','s.groupBlocked(groupGrant,prepared,wireSize)')
# New tests: shared reservation, shrink to zero, exact storage accounting and
# release of unused reservation. No real network or external dependency.
new(T/'group_ready_test.go',r'''//go:build linux && (amd64 || arm64)
package transport
import "testing"
func TestGroupAdmissionReadyTicket(t *testing.T){
 a:=new(AdmissionLedger);a.update(100,50,0);r:=a.reserveRead(120)
 if r==nil||r.Limit()!=120||a.Available()!=30{t.Fatal(r,a.Available())}
 if a.ReserveDatagram(31,false){t.Fatal("overcommit")};if !a.ReserveDatagram(30,false){t.Fatal("datagram blocked")}
 a.update(0,0,0);if a.Available()!=0||a.reserveRead(1)!=nil{t.Fatal("zero grant")}
 r.Trim(80);if a.reading!=80{t.Fatal(a.reading)}
 if !r.consume(a,60)||a.reading!=20||a.stream!=60{t.Fatal("consume")}
 r.restore(10);if a.reading!=30||a.stream!=50{t.Fatal("rollback")}
 r.Cancel();r.Cancel();if a.reading!=0||a.stream!=50{t.Fatal("cancel")}
 a.ReleaseDatagram(30);a.update(100,0,50);if a.Available()!=50{t.Fatal(a.Available())}
}
func TestGroupAdmissionReadyCrossConnection(t *testing.T){
 a,b:=new(AdmissionLedger),new(AdmissionLedger);a.update(50,0,0);r:=a.reserveRead(50)
 if r.consume(b,1){t.Fatal("foreign ticket")};r.Cancel();if a.Available()!=50{t.Fatal(a.Available())}
}
''')
new(ROOT/'modules/mirzaquic-purego/stream/tx_sized_test.go',r'''package stream
import("testing";"errors")
func TestSizedStorageOwnership(t *testing.T){
 c,_:=NewCredit(200);budget:=NewBudget(100);tx,_:=NewTX(c,budget,200)
 b:=make([]byte,20,20);released:=0
 if e:=tx.CommitSized(b,false,func([]byte){released++},80);e!=nil{t.Fatal(e)}
 if budget.Used()!=80{t.Fatal(budget.Used())}
 if e:=tx.CommitSized(b,false,nil,30);!errors.Is(e,ErrBlocked){t.Fatal(e)}
 if e:=tx.Ack(0,10,false);e!=nil||budget.Used()!=80{t.Fatal(e,budget.Used())}
 if e:=tx.Ack(10,10,false);e!=nil||budget.Used()!=0||released!=1{t.Fatal(e,budget.Used(),released)}
 if e:=tx.CommitSized(b,false,func([]byte){released++},80);e!=nil{t.Fatal(e)}
 tx.Abort();if budget.Used()!=0||released!=2{t.Fatal(budget.Used(),released)}
}
''')

# Shared raw TUN may not synchronously wait for a routed UDP grant.
# Reuse the already present NAT queue and its existing route worker; do not
# enlarge the NAT queue or invent a timer/rate policy.
NROOT=ROOT/'trace-deps/sing/common/network'
p=NROOT/'direct.go'
edit(p,'type ReadWaitOptions struct {','''type MQPacketGrantSource interface{MQReadGrant(int)(int,error)}
type ReadWaitOptions struct {
 MQGrantSource MQPacketGrantSource''')
p=ROOT/'sing-box/route/mq_direct.go'
edit(p,'options := N.NewReadWaitOptions(source, destination)','''options := N.NewReadWaitOptions(source, destination)
 if N.MQControllerGroups(){
  if g,ok:=writer.(N.MQPacketGrantSource);ok{options.MQGrantSource=g}else if g,ok:=destination.(N.MQPacketGrantSource);ok{options.MQGrantSource=g}
 }''')
p=ROOT/'trace-deps/sing-tun/udp_nat.go'
edit(p,'func (c *UDPNatConn) WaitReadPackets() (buffers []*buf.Buffer, destinations []M.Socksaddr, err error) {','''func (c *UDPNatConn) WaitReadPackets() (buffers []*buf.Buffer, destinations []M.Socksaddr, err error) {
 return c.mqWaitReadPackets(0)
}
func (c *UDPNatConn) mqWaitReadPackets(limit int) (buffers []*buf.Buffer, destinations []M.Socksaddr, err error) {''')
edit(p,'batchSize := max(1, options.BatchSize)','batchSize := max(1, options.BatchSize)\n if limit>0{batchSize=limit}')
p=ROOT/'trace-deps/sing-tun/mq_direct.go'
edit(p,'"context"','"context"\n "errors"\n "time"')
edit(p,'func (c *UDPNatConn) MQRunDirectBatch(ctx context.Context, o N.ReadWaitOptions, sink N.MQDirectSink, renew func() error) (bool, error) {','''func (c *UDPNatConn) MQRunDirectBatch(ctx context.Context, o N.ReadWaitOptions, sink N.MQDirectSink, renew func() error) (bool, error) {
 if o.MQGrantSource!=nil{return c.mqRunGranted(ctx,o,sink,renew)}''')
files[p]=get(p)+r'''
// Run in the existing routed worker. The TUN engine only enqueues ready
// UDP data; it never blocks on a downstream QUIC congestion window.
func(c *UDPNatConn) mqRunGranted(ctx context.Context,o N.ReadWaitOptions,sink N.MQDirectSink,renew func()error)(bool,error){
 c.mqDirectMu.Lock();if c.mqDirect!=nil||c.isClosed(){c.mqDirectMu.Unlock();return false,nil};c.readWaitOptions.Store(&o);c.mqDirectMu.Unlock()
 fmt.Fprintln(os.Stderr,"MQDIRECT source=nat attached=1 grant_worker=1")
 report:=os.Getenv("MQ_GRANT_SUMMARY")=="1";var groups,packets,grants,waitNS uint64;maxGroup:=0
 if report{defer func(){fmt.Fprintf(os.Stderr,"MQNAT_GRANT grants=%d groups=%d packets=%d max_group=%d grant_wait_ns=%d\n",grants,groups,packets,maxGroup,waitNS)}()}
 for{
  if e:=ctx.Err();e!=nil{return true,e}
  // maximum is not a group policy: the writer's native controller selects it.
  var start time.Time;if report{start=time.Now()}
  n,e:=o.MQGrantSource.MQReadGrant(int(^uint(0)>>1));if report{grants++;waitNS+=uint64(time.Since(start))};if e!=nil{return true,e}
  if n<=0{return true,errors.New("invalid native packet grant")}
  b,a,e:=c.mqWaitReadPackets(n)
  if e!=nil{if errors.Is(e,os.ErrDeadlineExceeded)&&renew!=nil{if e=renew();e==nil{continue}};return true,e}
  if report{groups++;packets+=uint64(len(b));maxGroup=max(maxGroup,len(b))}
  if e=sink(b,a);e!=nil&&!N.IsPacketTooBig(e){return true,e}
 }
}
'''

# No independent NAT staging queue for a selected native UDP writer. The
# existing direct handoff tries the SAME transport admission ledger once.
# Unaccepted unreliable packets remain caller-owned; the adapter releases
# them and records rejection, never stalls the common TUN engine on Grant.
p=B/'owned_linux.go'
edit(p,'ledger *transport.AdmissionLedger','ledger *transport.AdmissionLedger\n directCalls,directAccepted,directRejected uint64\n directRejectReason [5]uint64\n peakStorageCharge int')
edit(p,'func (w *BatchWriter) SubmitOwned(ctx context.Context, p []OwnedPacket) (int, error) {','''func (w *BatchWriter) SubmitOwned(ctx context.Context, p []OwnedPacket) (int,error) {
 return w.submitOwnedMode(ctx,p,false)
}
func (w *BatchWriter) TrySubmitOwned(ctx context.Context,p []OwnedPacket)(int,error){
 return w.submitOwnedMode(ctx,p,true)
}
func (w *BatchWriter) submitOwnedMode(ctx context.Context, p []OwnedPacket, direct bool) (int, error) {''')
edit(p,'r.admitted += uint64(n)','''if direct{r.directCalls++;r.directAccepted+=uint64(n);denied:=uint64(len(p)-total-n);r.directRejected+=denied;r.directRejectReason[rejectReason]+=denied}
 r.peakStorageCharge=max(r.peakStorageCharge,r.used)
 r.admitted += uint64(n)''')
# The single attempt returns after publishing accepted ownership and waking
# the owner. It must not enter the ordinary wait-for-room loop.
edit(p,'\t\tif n == 0 {\n\t\t\tstart := time.Now()','''        if direct{return total,nil}
        if n == 0 {
            start := time.Now()''')
edit(p,'if r.admitted != 0 || r.waits != 0 {','''if r.directCalls!=0{fmt.Fprintf(os.Stderr,"MQDATAGRAM_DIRECT groups=%d accepted=%d rejected=%d other=%d no_credit=%d prefix_credit=%d slots=%d legacy=%d peak_storage_charge=%d slot_capacity=%d\\n",r.directCalls,r.directAccepted,r.directRejected,r.directRejectReason[0],r.directRejectReason[1],r.directRejectReason[2],r.directRejectReason[3],r.directRejectReason[4],r.peakStorageCharge,cap(r.slots))}
 if r.admitted != 0 || r.waits != 0 {''')
files[p]=get(p)+r'''
func(c *Client) TrySubmitOwned(ctx context.Context,p []OwnedPacket)(int,error){return c.writer.TrySubmitOwned(ctx,p)}
func(w *BatchWriter) RecordDirectRejected(n int){
 if n<=0{return};w.mu.Lock();r:=w.owned;w.mu.Unlock();if r==nil{return}
 r.mu.Lock();r.directCalls++;r.directRejected+=uint64(n);r.directRejectReason[0]+=uint64(n);r.mu.Unlock()
}
func(c *Client) RecordDirectRejected(n int){c.writer.RecordDirectRejected(n)}
'''
p=ROOT/'sing-box/protocol/tuic/mirza_owned_tx.go'
edit(p,'func (p *mirzaPacketConn) mqWriteOwned(buffers []*buf.Buffer, destinations []M.Socksaddr) error {','''func (p *mirzaPacketConn) mqWriteOwned(buffers []*buf.Buffer,destinations []M.Socksaddr)error{
 return p.mqWriteOwnedMode(buffers,destinations,false)
}
// Only selected direct packet writers expose this method. Ordinary UDP APIs
// retain their previous blocking and deadline behavior.
var mqDirectAdmission=os.Getenv("MQ_UNIFIED_GRANT")=="1"
func(p *mirzaPacketConn) MQDirectReadyEnabled()bool{return mqOwnedTX&&mqControllerGroups&&mqDirectAdmission}
func(p *mirzaPacketConn) MQWritePacketBatchReady(buffers []*buf.Buffer,destinations []M.Socksaddr)error{
 if !p.MQDirectReadyEnabled(){return p.WritePacketBatch(buffers,destinations)}
 return p.mqWriteOwnedMode(buffers,destinations,true)
}
func(s *mirzaSession) trySubmitOwned(ctx context.Context,p []mq.OwnedPacket)(int,error){
 if s.serverWriter!=nil{return s.serverWriter.TrySubmitOwned(ctx,p)};return s.conn.TrySubmitOwned(ctx,p)
}
func(s *mirzaSession) rejectDirect(n int){if s.serverWriter!=nil{s.serverWriter.RecordDirectRejected(n)}else{s.conn.RecordDirectRejected(n)}}
func (p *mirzaPacketConn) mqWriteOwnedMode(buffers []*buf.Buffer, destinations []M.Socksaddr,direct bool) error {''')
edit(p,'p.wmu.Lock()\n\tdefer p.wmu.Unlock()','''if !direct{p.wmu.Lock();defer p.wmu.Unlock()}''')
edit(p,'accepted, e := p.s.submitOwned(ctx, x.owned[:n])','''var accepted int;var e error
 if direct{accepted,e=p.s.trySubmitOwned(ctx,x.owned[:n])}else{accepted,e=p.s.submitOwned(ctx,x.owned[:n])}''')
edit(p,'if accepted != n {\n\t\t\treturn io.ErrShortWrite\n\t\t}','''if accepted != n {
   // TrySubmitOwned accounts for the rejected suffix of this group. Any
   // remaining groups (only a legacy workspace fallback) are also rejected.
   if direct{if rest:=len(buffers)-pos-(n-accepted);rest>0{p.s.rejectDirect(rest)};return nil}
   return io.ErrShortWrite
  }''')
p=ROOT/'sing-box/route/mq_direct.go'
edit(p,'var ids []uint32','''// Do not unwrap or bypass a different batch writer: only the writer
 // actually selected by CreatePacketBatchWriter may use this direct API.
 readyWriter,readyOK:=writer.(interface{MQDirectReadyEnabled()bool;MQWritePacketBatchReady([]*buf.Buffer,[]M.Socksaddr)error})
 readyOK=readyOK&&readyWriter.MQDirectReadyEnabled()
 if readyOK{options.MQGrantSource=nil;if os.Getenv("MQ_GRANT_SUMMARY")=="1"{fmt.Fprintln(os.Stderr,"MQDATAGRAM_DIRECT attached=1")}}
 var ids []uint32''')
edit(p,'err := writer.WritePacketBatch(buffers, addresses)','''var err error
 if readyOK{err=readyWriter.MQWritePacketBatchReady(buffers,addresses)}else{err=writer.WritePacketBatch(buffers,addresses)}''')
# NAT's warning is rate-limited; report the actual cumulative queue-drop
# counter once on shutdown instead of treating its first warning as a total.
p=ROOT/'trace-deps/sing-tun/udp_nat.go'
edit(p,'\t\ts.cleanup.clear()\n\t})\n\treturn nil\n}', '\t\ts.cleanup.clear()\n\t\ts.mqReportDrops()\n\t})\n\treturn nil\n}')
p=ROOT/'trace-deps/sing-tun/mq_direct.go'
files[p]=get(p)+r'''
func(s *UDPNat) mqReportDrops(){if os.Getenv("MQ_GRANT_SUMMARY")=="1"{fmt.Fprintf(os.Stderr,"MQNAT_DROP_TOTAL packets=%d\n",s.droppedPackets.total.Load())}}
'''
# Count the complete accepted prefix and preserve caller ownership on
# refusal. CI tests real generated bridge, not merely a stand-in ledger.
new(B/'group_direct_test.go',r'''//go:build linux && (amd64 || arm64)
package tuicbridge
import("context";"testing";"time";"mirzaquic/purego/transport")
func TestGroupAdmissionDirectPrefix(t *testing.T){
 w:=NewBatchWriter();w.owned.enableGrant();if e:=w.Bind(func()error{return nil});e!=nil{t.Fatal(e)}
 w.owned.publishGrant(transport.DatagramGrant{PrefetchBytes:4800,MTU:1200})
 payloads:=make([]ownedTestPayload,6);packets:=make([]OwnedPacket,6)
 for i:=range packets{payloads[i].data=make([]byte,1100);packets[i]=ownedTestPacket(&payloads[i])}
 ctx,cancel:=context.WithTimeout(context.Background(),time.Second);defer cancel()
 n,e:=w.TrySubmitOwned(ctx,packets);if e!=nil||n!=4{t.Fatal(n,e)}
 if w.owned.directCalls!=1||w.owned.directAccepted!=4||w.owned.directRejected!=2{t.Fatal("wrong accounting")}
 // Suffix must not be owned or released by the ring.
 w.Closed(nil);for i:=range payloads{want:=int32(0);if i<n{want=1};if payloads[i].released.Load()!=want{t.Fatal(i)}}
}
func TestGroupAdmissionDirectZero(t *testing.T){
 w:=NewBatchWriter();w.owned.enableGrant();if e:=w.Bind(func()error{return nil});e!=nil{t.Fatal(e)}
 p:=&ownedTestPayload{data:make([]byte,1100)}
 ctx,cancel:=context.WithTimeout(context.Background(),time.Second);defer cancel()
 n,e:=w.TrySubmitOwned(ctx,[]OwnedPacket{ownedTestPacket(p)});if e!=nil||n!=0{t.Fatal(n,e)}
 if w.owned.directRejected!=1||p.released.Load()!=0{t.Fatal("zero credit ownership")};w.Closed(nil)
}
''')
new(F/'mq_ready_linux_test.go',r'''//go:build linux
package bufio
import("io";"net";"testing";"time")
// A real TCP connection wrapped in the same transparent extended adapter.
// Readiness waits for the first ready byte, does not consume, and detects EOF.
func TestMQReadyWrappedTCP(t *testing.T){
 l,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer l.Close()
 c,e:=net.Dial("tcp4",l.Addr().String());if e!=nil{t.Fatal(e)};defer c.Close()
 peer,e:=l.Accept();if e!=nil{t.Fatal(e)};defer peer.Close()
 _=peer.SetReadDeadline(time.Now().Add(time.Second));_=c.SetWriteDeadline(time.Now().Add(time.Second))
 probe:=mqReadyStreamProbe(NewExtendedReader(peer));if probe==nil{t.Fatal("wrapped TCP probe missing")}
 done:=make(chan error,1);go func(){_,e:=c.Write([]byte("abcdef"));done<-e}()
 n:=probe();if n<=0||n>6{t.Fatal(n)}
 b:=make([]byte,6);if _,e=io.ReadFull(peer,b);e!=nil||string(b)!="abcdef"{t.Fatal(e,string(b))};if e=<-done;e!=nil{t.Fatal(e)}
 if e=c.Close();e!=nil{t.Fatal(e)};if n=probe();n!=0{t.Fatal("EOF",n)}
}
''')


# Packet IDs remain association-local and wrap at 16 bits, as required by TUIC.
# Direct unreliable writes do not acquire a lock that may be held during a
# blocking legacy write. All writers allocate IDs from the same atomic counter.
# The owned path takes an entire ID range with one atomic operation per group.
p=ROOT/'sing-box/protocol/tuic/mirza_packet.go'
if '"sync/atomic"' not in get(p):edit(p,'"sync"','"sync"\n "sync/atomic"')
regex(p,r'(?m)^\s*seq\s+uint16\s*$','\n seq atomic.Uint32')
src=get(p);src,count=re.subn(r'p\.seq\+\+\s*\n(\s*)([^\n]*Sequence:\s*)p\.seq\b',r'\1\2uint16(reserveMirzaPacketIDs(&p.seq,1)+1)',src);assert count==2,count;files[p]=src
assert not re.search(r'(?<!&)\bp\.seq\b',get(p)), 'unconverted sequence reference'
p=ROOT/'sing-box/protocol/tuic/mirza_owned_tx.go'
edit(p,'for i := 0; i < n; i++ {','seqBase:=reserveMirzaPacketIDs(&p.seq,uint32(n))\n for i := 0; i < n; i++ {')
regex(p,r'p\.seq\+\+\s*\n\s*slot\.Association', 'slot.Association')
edit(p,'slot.Sequence = p.seq','slot.Sequence = uint16(seqBase+uint32(i)+1)')
assert not re.search(r'(?<!&)\bp\.seq\b',get(p)), 'unconverted owned sequence reference'

# The same helper is used by ordinary single writes and owned groups.
files[ROOT/'sing-box/protocol/tuic/mirza_packet.go']=get(ROOT/'sing-box/protocol/tuic/mirza_packet.go')+r'''
func reserveMirzaPacketIDs(seq *atomic.Uint32,n uint32)uint32{return seq.Add(n)-n}
'''
new(ROOT/'sing-box/protocol/tuic/mirza_sequence_test.go',r'''//go:build with_mirzaquic_purego && linux && (amd64 || arm64)
package tuic
import("sync";"sync/atomic";"testing")
func TestMirzaPacketSequence(t *testing.T){
 var seq atomic.Uint32;seq.Store(65534)
 base:=reserveMirzaPacketIDs(&seq,3)
 if uint16(base+1)!=65535||uint16(base+2)!=0||uint16(base+3)!=1{t.Fatal(base)}
 seq.Store(0);var wg sync.WaitGroup;ids:=make(chan uint16,2048)
 for i:=0;i<32;i++{wg.Add(1);go func(){defer wg.Done();base:=reserveMirzaPacketIDs(&seq,64);for k:=uint32(1);k<=64;k++{ids<-uint16(base+k)}}()};wg.Wait();close(ids)
 seen:=make(map[uint16]bool);for id:=range ids{if seen[id]{t.Fatal("duplicate packet ID",id)};seen[id]=true};if len(seen)!=2048{t.Fatal(len(seen))}
}
''')

# Isolated credit tests run with the actual generated ledger in CI. The
# existing Engine test additionally checks blocked send and PTO exceptions.
new(T/'group_prepare_test.go',r'''//go:build linux && (amd64 || arm64)
package transport
import("testing";"mirzaquic/purego/congestion")
func TestGroupAdmissionPreparationIndependent(t *testing.T){
 c,n:=groupPreparation(100);if c!=100||n!=100{t.Fatal(c,n)}
 a:=new(AdmissionLedger);a.updateWindow(c,n,0,0)
 if a.sendWindow!=0||a.sendWindowZero!=1||a.Available()!=200{t.Fatal(a.sendWindow,a.Available())}
 if !a.ReserveDatagram(100,false){t.Fatal("full CWND must not prohibit bounded preparation")}
 ticket:=a.reserveRead(80);if ticket==nil||ticket.Limit()!=80||a.Available()!=20{t.Fatal(ticket,a.Available())}
 if a.ReserveDatagram(21,false){t.Fatal("overcommit")}
 // Shrinking a preparation grant does not discard already reserved data.
 a.updateWindow(0,0,0,0);if a.Available()!=0||a.ReserveDatagram(1,true){t.Fatal("zero preparation grant")}
 ticket.Cancel();a.ReleaseDatagram(100)
 a.updateWindow(c,n,0,50);if a.Available()!=200||a.sendWindow!=50{t.Fatal(a.Available(),a.sendWindow)}
}
func TestGroupAdmissionPreparationCeiling(t *testing.T){
 const capBytes=uint64(congestion.GroupMemorySafety)
 for _,q:=range []uint64{0,1,capBytes/2,capBytes-1,capBytes,^uint64(0)}{
  c,n:=groupPreparation(q);if c+n>capBytes||c>q||n>q||c!=min(q,capBytes){t.Fatal(q,c,n)}
 }
}
''')

# Exercise the real engine as well: preparation never authorizes a send
# through a full congestion window. No mock controller is used here.
new(T/'group_prepare_engine_test.go',r'''//go:build linux && (amd64 || arm64)
package transport
import("testing";"time")
func TestGroupAdmissionPrepareBlockedSend(t *testing.T){
 f:=&fakeIO{limit:64};e,err:=New(f,100*time.Millisecond,0,settings());if err!=nil{t.Fatal(err)}
 p:=packets(11);now:=time.Duration(0)
 for i:=0;i<10;i++{
  if at,ok:=e.pacer.Deadline();ok&&at>now{now=at}
  r,x:=e.Send(now,p[i:i+1]);if x!=nil||r.Accepted!=1{t.Fatal(i,r,x)}
 }
 if e.Flight()!=12000||e.Window()!=12000{t.Fatal(e.Flight(),e.Window())}
 c,n:=groupPreparation(e.Pacing().Quantum);a:=new(AdmissionLedger);a.updateWindow(c,n,0,0)
 if !a.ReserveDatagram(100,false){t.Fatal("preparation denied at full flight")}
 calls:=f.calls;r,x:=e.Send(now,p[10:]);if x!=nil||r.Accepted!=0||r.Blocked!=CongestionWindow||f.calls!=calls{t.Fatal("preparation bypassed congestion control",r,x)}
 a.ReleaseDatagram(100)
}
''')

new(T/'group_ready_udp_test.go',r'''//go:build linux && (amd64 || arm64)
package transport
import("testing";"mirzaquic/purego/congestion")
func TestGroupAdmissionReadyUDP(t *testing.T){
 const ceiling=uint64(congestion.GroupMemorySafety)
 a:=new(AdmissionLedger);a.updateWindow(100,100,0,0)
 if a.Available()!=200||a.ReadyAvailable()!=ceiling||a.readyLimit!=ceiling{t.Fatal(a.Available(),a.ReadyAvailable(),a.readyLimit)}
 if n:=a.ReserveDatagramGroup(func(free uint64,_ bool)uint64{return free});n!=200{t.Fatal(n)}
 if a.Available()!=0{t.Fatal("pull credit exceeded")}
 if n:=a.ReserveReadyDatagramGroup(func(free uint64,atomic bool)uint64{if free!=ceiling-200||atomic{t.Fatal(free,atomic)};return 200});n!=200{t.Fatal(n)}
 a.updateWindow(50,50,0,0)
 if a.Available()!=0||a.datagram!=400||a.ReadyAvailable()!=ceiling-400{t.Fatal("window shrink discarded/blocked staged data")}
 a.ReleaseDatagram(400);if a.Available()!=100||a.ReadyAvailable()!=ceiling{t.Fatal(a.Available(),a.ReadyAvailable())}
 a.updateWindow(0,0,0,0);if a.ReadyAvailable()!=0{t.Fatal("inactive storage")}
 if n:=a.ReserveReadyDatagramGroup(func(uint64,bool)uint64{t.Fatal("inactive grant");return 0});n!=0{t.Fatal(n)}
}
func TestGroupAdmissionReadyUDPCeiling(t *testing.T){
 const ceiling=uint64(congestion.GroupMemorySafety)
 a:=new(AdmissionLedger);a.updateWindow(100,100,0,0)
 if a.readyLimit!=ceiling||a.Available()!=200{t.Fatal(a.readyLimit,a.Available())}
 if n:=a.ReserveReadyDatagramGroup(func(free uint64,_ bool)uint64{return free});n!=ceiling{t.Fatal(n)}
 if n:=a.reserveStream(1);n!=0{t.Fatal(n)}
 if n:=a.ReserveReadyDatagramGroup(func(uint64,bool)uint64{t.Fatal("overflow");return 0});n!=0{t.Fatal(n)}
 a.ReleaseDatagram(ceiling)
 if a.Available()!=200||a.ReadyAvailable()!=ceiling{t.Fatal(a.Available(),a.ReadyAvailable())}
}
func TestGroupAdmissionReadySharedAndRetire(t *testing.T){
 const ceiling=uint64(congestion.GroupMemorySafety)
 a:=new(AdmissionLedger);a.updateWindow(512,512,256,0)
 ticket:=a.reserveRead(256);if ticket==nil{t.Fatal("read ticket")}
 // 100 received packets fit in storage, even with no send credit.
 const packet=uint64(2048)
 if n:=a.ReserveReadyDatagramGroup(func(free uint64,atomic bool)uint64{if free!=ceiling-512||atomic{t.Fatal(free,atomic)};return 100*packet});n!=100*packet{t.Fatal(n)}
 // Only the accepted prefix is retired. A zero send retires nothing.
 a.ReleaseDatagram(70*packet)
 if a.datagram!=30*packet||a.ReadyAvailable()!=ceiling-512-30*packet{t.Fatal(a.datagram,a.ReadyAvailable())}
 a.updateWindow(1,1,256,0)
 if a.datagram!=30*packet||a.ReadyAvailable()!=ceiling-512-30*packet{t.Fatal("window shrink discarded suffix")}
 a.ReleaseDatagram(30*packet);ticket.Cancel();a.releaseStream(256)
 if a.ReadyAvailable()!=ceiling{t.Fatal(a.ReadyAvailable())}
}
''')

new(B/'group_storage_test.go',r'''//go:build linux && (amd64 || arm64)
package tuicbridge
import("testing";"unsafe")
type mqStorageTestPayload struct{ownedTestPayload;raw int}
func(p *mqStorageTestPayload)RawCap()int{return p.raw}
func TestGroupAdmissionPhysicalCharge(t *testing.T){
 r:=newOwnedRing();r.enableGrant()
 p:=&mqStorageTestPayload{raw:2048};p.data=make([]byte,1100)
 x:=ownedTestPacket(&p.ownedTestPayload);x.Payload=p
 want:=2048+int(unsafe.Sizeof(x))
 if n:=r.charge(x);n!=want{t.Fatal(n,want)}
 // No change in charge while data is owned by the ring.
 if n:=r.charge(x);n!=want{t.Fatal(n,want)}
}
''')

# The ring is a storage queue; the controller grants a wire-byte send turn.
# Build only a conservative candidate prefix, never remove an unsent suffix.
# Include the crossing packet (possibly only its first fragment will fit).
p=B/'owned_linux.go'
edit(p,'n := min(netbatch.BatchSize, r.count)','n := min(netbatch.BatchSize, r.count)\n filled:=0')
regex(p,r'if congestion\.ControllerGroups\s*\{\s*n\s*=\s*r\.count\s*\}',r'''if congestion.ControllerGroups {
 n=groupViewPrefix(r.count,r.cursor,q.DatagramLogicalBudget(),func(i int)int{
  // Copy each selected descriptor in the same pass used to count it.
  if i>=len(r.view){r.view=growGroupSlice(r.view,i+1)}
  x:=&r.slots[(r.head+i)%len(r.slots)]
  payload:=x.Payload.Bytes()
  r.view[i]=Packet{Association:x.Association,Sequence:x.Sequence,Address:x.Address[:x.AddressLen],Payload:payload}
  filled=i+1
  return len(payload)
 })
 r.viewFull+=uint64(r.count);r.viewSelected+=uint64(n);r.viewCalls++
 }''')
# The zero-credit and malformed-cursor conservative fallbacks can leave an
# unvisited prefix; populate that suffix with the existing snapshot loop.
edit(p,'for i := 0; i < n; i++ {\n\t\t\tx := &r.slots[(r.head+i)%len(r.slots)]','for i := filled; i < n; i++ {\n\t\t\tx := &r.slots[(r.head+i)%len(r.slots)]')
edit(p,'directRejectReason [5]uint64','directRejectReason [5]uint64\n viewFull,viewSelected,viewCalls uint64')
edit(p,'if r.admitted != 0 || r.waits != 0 {','''if r.viewCalls!=0{fmt.Fprintf(os.Stderr,"MQVIEW full=%d selected=%d calls=%d\\n",r.viewFull,r.viewSelected,r.viewCalls)}
 if r.admitted != 0 || r.waits != 0 {''')
# Avoid growing/checking the three packetizer scratch arrays on every packet
# when the existing workspace suffices. Clear only written borrowed views.
p=B/'batch_linux.go'
edit(p,'b.reserve(n + 1)','if n>=len(b.parts){b.reserve(n+1)}')
edit(p,'defer func() { clear(b.parts[:]) }()','')
edit(p,'if e != nil || n == 0 {\n\t\treturn transport.SendResult{}, e\n\t}', '''defer clear(b.parts[:n])
 if e != nil || n == 0 {return transport.SendResult{},e}''')
new(B/'group_view.go',r'''//go:build linux && (amd64 || arm64)
package tuicbridge

import "mirzaquic/purego/tuicwire"

// A full application datagram needs at least its payload plus one TUIC
// header. QUIC protection, framing and later fragments can only add bytes.
// This is an upper bound on the candidate count, NOT a new send policy.
// Keep the first candidate even for a zero budget so the existing owner
// can report its true block reason, handle errors, and preserve the cursor.
func groupViewPrefix(count int,c Cursor,budget uint64,payloadLen func(int)int)int{
 if count<=0{return 0}
 if c.packet!=0{return count}
 if budget==0{return 1}
 var lower uint64
 for i:=0;i<count;i++{
  size:=payloadLen(i)
  if i==0&&c.fragment!=0{
   if c.chunk<=0||c.fragment<0||c.fragment>size/c.chunk{return count}
   size-=c.fragment*c.chunk
  }
  lower+=uint64(size)+uint64(tuicwire.FixedPacketHeader+1)
  if lower>=budget{return i+1}
 }
 return count
}
''')
new(B/'group_view_test.go',r'''//go:build linux && (amd64 || arm64)
package tuicbridge
import("testing";"bytes";"math/rand")
func TestGroupAdmissionViewPrefixEquivalence(t *testing.T){
 rng:=rand.New(rand.NewSource(42));addr:=[]byte{1,127,0,0,1,0,53}
 for k:=0;k<200;k++{
  p:=make([]Packet,1+rng.Intn(80));for i:=range p{size:=rng.Intn(5000);if i%17==0{size=0};p[i]=Packet{Association:1,Sequence:uint16(i),Address:addr,Payload:bytes.Repeat([]byte{byte(i)},size)}}
  var cursor Cursor;var orig,small Batch
  wire:=func(n int)uint64{return uint64(n+32)}
  // Some trials start in the middle of a fragmented datagram.
  if k%2==0{p[0].Payload=make([]byte,3500);n,e:=orig.prepareGroup(p,cursor,1200,100000,wire);if e!=nil||n==0{t.Fatal(n,e)};if e=orig.commit(&cursor,n,1);e!=nil{t.Fatal(e)};clear(orig.parts[:n])}
  for _,budget:=range []uint64{0,1,1100,1200,5000,100000,2000000}{
   n:=groupViewPrefix(len(p),cursor,budget,func(i int)int{return len(p[i].Payload)})
   if n<1||n>len(p){t.Fatal(n)}
   a,e:=orig.prepareGroup(p,cursor,1200,budget,wire);b,f:=small.prepareGroup(p[:n],cursor,1200,budget,wire)
   if a!=b||(e==nil)!=(f==nil){t.Fatal(k,budget,n,a,b,e,f)}
   for i:=0;i<a;i++{if orig.after[i]!=small.after[i]||!bytes.Equal(orig.parts[i].Header,small.parts[i].Header)||!bytes.Equal(orig.parts[i].Payload,small.parts[i].Payload){t.Fatal("changed fragment/commit cursor",k,budget,i)}}
   clear(orig.parts[:a]);clear(small.parts[:b])
  }
 }
}
''')
# Diagnostic-only CPU profile. No listener or extra port; ordinary runs do
# not start a profiler. run() returns on graceful SIGTERM and flushes file.
p=ROOT/'sing-box/cmd/sing-box/cmd_run.go'
edit(p,'func run() error {','''func run() error {
 stopProfile,profileErr:=mqStartCPUProfile();if profileErr!=nil{return profileErr};defer stopProfile()''')
new(ROOT/'sing-box/cmd/sing-box/mq_cpu_profile.go',r'''package main
import("os";"runtime/pprof")
func mqStartCPUProfile()(func(),error){
 path:=os.Getenv("MQ_CPU_PROFILE");if path==""{return func(){},nil}
 f,e:=os.OpenFile(path,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600);if e!=nil{return nil,e}
 if e=pprof.StartCPUProfile(f);e!=nil{_ = f.Close();return nil,e}
 return func(){pprof.StopCPUProfile();_ = f.Close()},nil
}
''')

# J: the receive-side hint uses storage availability, not send preparation.
# The hint is NOT a reservation: the exact owned charge still enters the
# same ledger, and the per-socket producer waits for space if necessary.
new(B/'group_udp_read.go',r'''//go:build linux && (amd64 || arm64)
package tuicbridge
import "unsafe"
func readyUDPReadCount(maximum,slots,mtu int,free uint64)int{
 if maximum<=0||slots<=0||free==0{return 0}
 // This is an upper read-turn hint, not a byte reservation. Actual charge
 // is enforced atomically after read, including large packets and races.
 charge:=uint64(max(1,mtu))+uint64(unsafe.Sizeof(OwnedPacket{}))
 return min(maximum,slots,int(max(uint64(1),free/charge)))
}
''')
new(B/'group_udp_read_test.go',r'''//go:build linux && (amd64 || arm64)
package tuicbridge
import("testing";"unsafe")
func TestGroupAdmissionReadyReadHint(t *testing.T){
 charge:=uint64(1452)+uint64(unsafe.Sizeof(OwnedPacket{}))
 for _,x:=range []struct{maximum,slots int;free uint64;want int}{
  {1024,2000,0,0},{1024,2000,charge-1,1},{1024,2000,charge*400,400},
  {1024,3,charge*400,3},{1024,2000,charge*2000,1024},{0,1,charge,0},{1,0,charge,0},
 }{if n:=readyUDPReadCount(x.maximum,x.slots,1452,x.free);n!=x.want{t.Fatal(x,n)}}
}
''')
# Keep the original recv buffer capacity and packet boundaries. Transfer the
# big backing allocation unchanged unless the retained block is >=4x the
# requested payload+headroom. One measured copy trades CPU for storage.
# Only the already-specialized Mirza granted Linux reader is changed.
p=F/'packet_batch_grant_linux.go'
regex(p,r'w\.mqOutBuffers\[i\] = w\.buffers\[i\]\s*\n\s*w\.buffers\[i\] = nil', '''original:=w.buffers[i];b:=original
  if N.MQControllerGroups(){
   old:=b.RawCap();b=mqCompactReadyPacket(w.options,b)
   if b!=original{
    w.mqCompactPackets++;w.mqCompactBytes+=uint64(b.Len());w.mqCompactSaved+=uint64(old-b.RawCap())
    mqResetReadyScratch(w.options,original);w.mqScratchReused++
   }
  }
  if b==original{w.buffers[i]=nil;w.iovecs[i]=unix.Iovec{};w.msgvec[i]=mmsghdr{}}
  w.mqOutBuffers[i]=b''')
# N is already imported by the controller-groups overlay.
new(F/'mq_udp_compact_linux.go',r'''//go:build linux
package bufio
import(
 "github.com/sagernet/sing/common/buf"
 N "github.com/sagernet/sing/common/network"
)
// Compact only the transferred packet. The caller retains the original
// receive scratch on a successful copy; no alias to that scratch escapes.
func mqCompactReadyPacket(o N.ReadWaitOptions,b *buf.Buffer)*buf.Buffer{
 need:=max(1,b.Len())+o.FrontHeadroom+o.RearHeadroom
 if need>b.RawCap()/4{return b}
 small:=o.NewBufferSize(max(1,b.Len()))
 // The pool may round up; never copy without a real backing-size gain.
 if small.RawCap()>=b.RawCap(){small.Release();return b}
 copy(small.Extend(b.Len()),b.Bytes())
 o.PostReturn(small)
 return small
}
// Restore precisely the same layout as NewPacketBuffer, without allocating.
func mqResetReadyScratch(o N.ReadWaitOptions,b *buf.Buffer){
 // PostReturn restored rear headroom; preserve the original logical
 // capacity, not the larger rounded-up pool backing size.
 capacity:=b.Start()+b.Len()+b.FreeLen()
 b.Reset();b.Reserve(b.RawCap()-capacity)
 if o.FrontHeadroom>0{b.Resize(o.FrontHeadroom,0)}
 if o.RearHeadroom>0{b.Reserve(o.RearHeadroom)}
}
''')
p=F/'packet_batch_mmsg.go'
edit(p,'type syscallPacketBatchReadWaiter struct {','type syscallPacketBatchReadWaiter struct {\n mqCompactPackets,mqCompactBytes,mqCompactSaved uint64')
p=F/'packet_batch_grant_linux.go'
# Stats live on the existing reader and are emitted only at flow close.
edit(p,'descriptors_built=%d", w.mqSyscalls, w.mqRequested, w.mqReceived, w.mqBuilds)', 'descriptors_built=%d compact_packets=%d compact_bytes=%d compact_saved=%d", w.mqSyscalls, w.mqRequested, w.mqReceived, w.mqBuilds,w.mqCompactPackets,w.mqCompactBytes,w.mqCompactSaved)')
new(F/'mq_udp_compact_linux_test.go',r'''//go:build linux
package bufio
import("bytes";"testing";N "github.com/sagernet/sing/common/network")
func TestMQCompactReadyPacket(t *testing.T){
 o:=N.ReadWaitOptions{FrontHeadroom:32,RearHeadroom:16}
 for _,n:=range []int{0,1,1100,3500,10000}{
  b:=o.NewBufferSize(16384);want:=bytes.Repeat([]byte{0x73},n)
  copy(b.Extend(n),want);o.PostReturn(b);old:=b.RawCap()
  x:=mqCompactReadyPacket(o,b)
  if !bytes.Equal(x.Bytes(),want)||x.Start()<o.FrontHeadroom||x.FreeLen()<o.RearHeadroom{t.Fatal(n,"payload/headroom")}
  if n==1100&&(x==b||x.RawCap()>=old){t.Fatal("not compacted",old,x.RawCap())}
  if n==10000&&x!=b{t.Fatal("unnecessary copy")}
  if x!=b{capacity:=b.Start()+b.Len()+b.FreeLen();mqResetReadyScratch(o,b);if b.Len()!=0||b.Start()!=o.FrontHeadroom||b.FreeLen()!=capacity-o.FrontHeadroom-o.RearHeadroom{t.Fatal("scratch layout")};b.Release()}
  x.Release()
 }
}
''')
# Native QUIC already requests GSO and GRO on both endpoints. Report the
# effective socket setup and real packet/syscall counters, not just flags.
p=ROOT/'modules/mirzaquic-purego/netbatch/batch_linux.go'
edit(p,'return b, enabled, nil','mqReportOffload(gso,gro,enabled)\n return b, enabled, nil')
new(ROOT/'modules/mirzaquic-purego/netbatch/mq_offload_linux.go',r'''//go:build linux && (amd64 || arm64)
package netbatch
import("fmt";"os")
func mqReportOffload(gso,gro,enabled bool){if os.Getenv("MQ_GRANT_SUMMARY")=="1"{fmt.Fprintf(os.Stderr,"MQSOCKET_OFFLOAD gso_requested=%t gro_requested=%t gro_enabled=%t\n",gso,gro,enabled)}}
''')
p=T/'loop_linux.go'
edit(p,'return l.runSessions(ctx, h)','defer l.mqReportBatchIO()\n return l.runSessions(ctx,h)')
new(T/'mq_batch_io_linux.go',r'''//go:build linux && (amd64 || arm64)
package transport
import("fmt";"os")
func(l *Loop)mqReportBatchIO(){
 if os.Getenv("MQ_GRANT_SUMMARY")!="1"{return};s,ok:=l.SharedBatchStats();if !ok{return}
 fmt.Fprintf(os.Stderr,"MQSOCKET_IO send_calls=%d sent_packets=%d recv_calls=%d recv_packets=%d gso_messages=%d gso_packets=%d gro_packets=%d gso_fallbacks=%d\n",s.SendCalls,s.SentPackets,s.ReceiveCalls,s.ReceivedPackets,s.GSOMessages,s.GSOPackets,s.GROPackets,s.GSOFallbacks)
}
''')

# Record effective TUN offload, fallback and the actual frames/syscalls.
# Offload setup remains the kernel-supported upstream ioctl implementation.
p=ROOT/'trace-deps/sing-tun/stack_go_io_linux.go'
edit(p,'type goLinuxIO struct {','type goLinuxIO struct {\n mqIOStats mqTunIOCounters')
edit(p,'offloadErr := setUDPOffload(nativeTun.rawFileDescriptor())','offloadErr := setUDPOffload(nativeTun.rawFileDescriptor())\n mqTunOffloadSetup(offloadErr)')
edit(p,'func (o *goLinuxIO) readBurst(frames []goFrame, options N.ReadWaitOptions) (int, bool, error) {','''func (o *goLinuxIO) readBurst(frames []goFrame, options N.ReadWaitOptions) (int, bool, error) {
 var mqReads,mqFrames,mqGSO uint64
 if mqTunIOReport{defer func(){o.mqIOStats.reads.Add(mqReads);o.mqIOStats.frames.Add(mqFrames);o.mqIOStats.gso.Add(mqGSO)}()}''')
edit(p,'n, _, errno := unix.RawSyscall(unix.SYS_READ, uintptr(o.tunFd), uintptr(unsafe.Pointer(&scratch[0])), uintptr(len(scratch)))','n, _, errno := unix.RawSyscall(unix.SYS_READ, uintptr(o.tunFd), uintptr(unsafe.Pointer(&scratch[0])), uintptr(len(scratch)))\n mqReads++')
edit(p,'packet := scratch[:n]','packet := scratch[:n]\n mqFrames++')
edit(p,'meta := goFrameMeta(virtioOptions)','meta := goFrameMeta(virtioOptions)\n if meta.gsoType==goUDPGSOType{mqGSO++}')
edit(p,'func (o *goLinuxIO) writePacketBatch(frames []goUDPFrame) error {','''func (o *goLinuxIO) writePacketBatch(frames []goUDPFrame) error {
 var mqWrites,mqWritten,mqCoalesced,mqFallback uint64
 if mqTunIOReport{defer func(){o.mqIOStats.writes.Add(mqWrites);o.mqIOStats.written.Add(mqWritten);o.mqIOStats.coalesced.Add(mqCoalesced);o.mqIOStats.fallback.Add(mqFallback)}()}''')
edit(p,'errno := o.transmitFrame(segments[:end-index+1], meta)','errno := o.transmitFrame(segments[:end-index+1], meta)\n mqWrites++\n if errno==0{mqWritten+=uint64(end-index);if end-index>1{mqCoalesced+=uint64(end-index)}}')
edit(p,'o.device.udpTransmitDisabled.Store(true)','o.device.udpTransmitDisabled.Store(true)\n mqFallback++')
edit(p,'func (o *goLinuxIO) close() error {','func (o *goLinuxIO) close() error {\n defer o.mqReportTunIO()')
new(ROOT/'trace-deps/sing-tun/mq_io_linux.go',r'''//go:build linux
package tun
import("fmt";"os";"sync/atomic")
var mqTunIOReport=os.Getenv("MQ_GRANT_SUMMARY")=="1"
type mqTunIOCounters struct{reads,frames,gso,writes,written,coalesced,fallback atomic.Uint64}
func mqTunOffloadSetup(e error){if mqTunIOReport{fmt.Fprintf(os.Stderr,"MQTUN_OFFLOAD udp_setup_ok=%t error=%v\n",e==nil,e)}}
func(o *goLinuxIO)mqReportTunIO(){if !mqTunIOReport{return};s:=&o.mqIOStats;fmt.Fprintf(os.Stderr,"MQTUN_IO vnet_header=%t udp_tx_disabled=%t reads=%d frames=%d udp_gso_frames=%d write_calls=%d written_packets=%d coalesced_packets=%d fallbacks=%d\n",o.device.vnetHeader,o.device.udpTransmitDisabled.Load(),s.reads.Load(),s.frames.Load(),s.gso.Load(),s.writes.Load(),s.written.Load(),s.coalesced.Load(),s.fallback.Load())}
''')

# Feed the real read-buffer backing capacity to the same controller. This
# avoids requesting 1024 x 16 KiB just because the wire MTU is small.
# Read hints remain non-reserving, and actual admission is still atomic.
p=B/'owned_grant_linux.go'
edit(p,'func (r *ownedRing) readLimit(maximum int) int {','''func (r *ownedRing) readLimit(maximum int) int {return r.readLimitSized(maximum,0)}
func (r *ownedRing) readLimitSized(maximum,storage int) int {''')
edit(p,'readyUDPReadCount(maximum,r.slotLimit-r.count,r.mtu,r.ledger.ReadyAvailable())','readyUDPReadCount(maximum,r.slotLimit-r.count,max(r.mtu,storage),r.ledger.ReadyAvailable())')
edit(p,'func (w *BatchWriter) IngressLimit(ctx context.Context, maximum int) (int, error) {','''func (w *BatchWriter) IngressLimit(ctx context.Context, maximum int) (int,error){return w.IngressLimitSized(ctx,maximum,0)}
func (w *BatchWriter) IngressLimitSized(ctx context.Context, maximum,storage int) (int, error) {''')
edit(p,'n := r.readLimit(maximum)','n := r.readLimitSized(maximum,storage)')
files[p]=get(p)+r'''
func(c *Client)IngressLimitSized(ctx context.Context,maximum,storage int)(int,error){return c.writer.IngressLimitSized(ctx,maximum,storage)}
'''
p=ROOT/'sing-box/protocol/tuic/mirza_read_grant.go'
files[p]=get(p)+r'''
func(p *mirzaPacketConn)MQReadGrantSized(maximum,storage int)(int,error){
 if p.s.serverWriter!=nil{return p.s.serverWriter.IngressLimitSized(p.ctx,maximum,storage)}
 return p.s.conn.IngressLimitSized(p.ctx,maximum,storage)
}
'''
p=F/'packet_batch_mmsg.go'
edit(p,'mqCompactPackets,mqCompactBytes,mqCompactSaved uint64','mqCompactPackets,mqCompactBytes,mqCompactSaved uint64\n mqReadStorage int')
edit(p,'func (w *syscallPacketBatchReadWaiter) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {','''func (w *syscallPacketBatchReadWaiter) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
 w.mqReadStorage=0''')
p=F/'packet_batch_grant_linux.go'
files[p]=get(p)+r'''
func(w *syscallPacketBatchReadWaiter)MQReadStorageSize()int{
 if w.mqReadStorage==0{b:=w.options.NewPacketBuffer();w.mqReadStorage=b.RawCap();b.Release()}
 return w.mqReadStorage
}
'''
p=F/'copy_direct.go'
edit(p,'limit, err = grantWriter.MQReadGrant(maximum)','''if sw,ok:=grantWriter.(interface{MQReadGrantSized(int,int)(int,error)});ok{
    if sr,ok:=source.(interface{MQReadStorageSize()int});ok{limit,err=sw.MQReadGrantSized(maximum,sr.MQReadStorageSize())}else{limit,err=grantWriter.MQReadGrant(maximum)}
 }else{limit,err=grantWriter.MQReadGrant(maximum)}''')


# K: preserve the original sing idle-release contract, but avoid returning
# receive scratch to the allocator after every compacted datagram. The reader
# owns retained scratch until EAGAIN, timeout or close. No extra payload queue.
p=F/'packet_batch_mmsg.go'
edit(p,'mqReadStorage int','mqReadStorage int\n mqScratchReused,mqScratchAllocated,mqReadReprobes,mqTruncated uint64')
# Only specialized granted reads use this diagnostic; actual allocation policy
# remains the same. The helper is installed by rx-reuse.py.
edit(p,'buffer = w.options.NewPacketBuffer()','buffer = w.options.NewPacketBuffer()\n if w.mqReadLimit>0&&N.MQControllerGroups(){w.mqScratchAllocated++}')
# Upstream releases unused receive storage before parking. Keep that behavior.
# Once the raw read callback returns false, a new callback must probe before
# rebuilding the released workspace, including on spurious readiness.
regex(p,r'w\.releaseBuffers\(\)\s*\n(\s*)return false', 'w.releaseBuffers()\n if w.mqReadLimit>0&&N.MQControllerGroups(){w.probe=true;w.mqReadReprobes++}\n return false',2)
p=F/'packet_batch_grant_linux.go'
# mqDirty is computed by the original rx-reuse callback. It rebuilds the
# returned prefix and possibly touched boundary before the next syscall.
# Retained scratch remains valid, so clear only transferred pointers (above).
edit(p,'clear(w.iovecs[:w.readN])\n\tclear(w.msgvec[:w.readN])','// MQReadGrantedPackets clears only transferred descriptors; retained scratch is still owned by this reader.')
edit(p,'compact_saved=%d", w.mqSyscalls, w.mqRequested, w.mqReceived, w.mqBuilds,w.mqCompactPackets,w.mqCompactBytes,w.mqCompactSaved)', 'compact_saved=%d scratch_reused=%d scratch_allocated=%d read_reprobes=%d", w.mqSyscalls, w.mqRequested, w.mqReceived, w.mqBuilds,w.mqCompactPackets,w.mqCompactBytes,w.mqCompactSaved,w.mqScratchReused,w.mqScratchAllocated,w.mqReadReprobes)')
new(F/'mq_udp_scratch_linux_test.go',r'''//go:build linux
package bufio
import("bytes";"net";"testing";"time"; N "github.com/sagernet/sing/common/network")
func TestMQGrantedScratchReuse(t *testing.T){
 old:=N.MQIngressHint;N.MQIngressHint=func()(int,int){return 64,100000};defer func(){N.MQIngressHint=old}()
 rx,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if e!=nil{t.Fatal(e)};defer rx.Close()
 tx,e:=net.DialUDP("udp4",nil,rx.LocalAddr().(*net.UDPAddr));if e!=nil{t.Fatal(e)};defer tx.Close()
 raw,e:=rx.SyscallConn();if e!=nil{t.Fatal(e)}
 w:=&syscallPacketBatchReadWaiter{rawConn:raw};w.InitializeReadWaiter(N.ReadWaitOptions{BatchSize:8,FrontHeadroom:32,RearHeadroom:16});defer w.releaseBuffers()
 if e=rx.SetReadDeadline(time.Now().Add(3*time.Second));e!=nil{t.Fatal(e)}
 send:=func(b []byte){t.Helper();if _,e:=tx.Write(b);e!=nil{t.Fatal(e)}}
 first:=bytes.Repeat([]byte{0x12},1100);second:=bytes.Repeat([]byte{0x34},1100)
 send(first);a,_,e:=w.MQReadGrantedPackets(8);if e!=nil||len(a)!=1{t.Fatal(e,len(a))};held:=a[0];defer held.Release()
 scratch:=w.buffers[0];allocated:=w.mqScratchAllocated
 if scratch==nil||scratch==held||scratch.Len()!=0{t.Fatal("scratch ownership")}
 send(second);b,_,e:=w.MQReadGrantedPackets(8);if e!=nil||len(b)!=1{t.Fatal(e,len(b))}
 if w.buffers[0]!=scratch||w.mqScratchAllocated!=allocated||!bytes.Equal(held.Bytes(),first)||!bytes.Equal(b[0].Bytes(),second){b[0].Release();t.Fatal("scratch reuse or retained payload changed")};b[0].Release()
 // Non-compacted buffer ownership still transfers; do not retain its slot.
 large:=bytes.Repeat([]byte{0x56},10000);send(large);c,_,e:=w.MQReadGrantedPackets(8);if e!=nil||len(c)!=1{t.Fatal(e,len(c))};if c[0]!=scratch||w.buffers[0]!=nil||!bytes.Equal(c[0].Bytes(),large){c[0].Release();t.Fatal("large packet transfer")};c[0].Release()
 if e=rx.SetReadDeadline(time.Now().Add(20*time.Millisecond));e!=nil{t.Fatal(e)}
 if _,_,e=w.MQReadGrantedPackets(8);e==nil{t.Fatal("expected idle timeout")}
 for _,x:=range w.buffers{if x!=nil{t.Fatal("retained scratch after idle")}}
}
''')
# Always release receiver-owned scratch on the existing copy's terminal path.
# Output buffers have transferred to the destination and are not released here.
p=F/'packet_batch_grant_linux.go'
files[p]=get(p)+r'''
func(w *syscallPacketBatchReadWaiter)MQReleaseReadScratch(){
 w.releaseBuffers();w.mqPrepared=0;w.mqDirty=0
 clear(w.mqOutBuffers);clear(w.mqOutAddresses)
}
'''
p=F/'copy_direct.go'
edit(p,'fmt.Fprintln(os.Stderr, "MQGRANT_READ attached=1")','''fmt.Fprintln(os.Stderr, "MQGRANT_READ attached=1")
 if closer,ok:=source.(interface{MQReleaseReadScratch()});ok{defer closer.MQReleaseReadScratch()}''')
# Do not silently forward truncated datagrams. Preserve the existing receive
# buffer size; valid messages in a returned vector keep their original order.
p=F/'packet_batch_grant_linux.go'
edit(p,'for i := 0; i < w.readN; i++ {','''accepted:=0
 for i := 0; i < w.readN; i++ {
  if N.MQControllerGroups()&&w.msgvec[i].msgHdr.Flags&unix.MSG_TRUNC!=0{
   mqResetReadyScratch(w.options,w.buffers[i]);w.mqTruncated++;continue
  }''')
edit(p,'w.mqOutBuffers[i]=b','w.mqOutBuffers[accepted]=b')
edit(p,'w.mqOutAddresses[i] = w.destinations[i]','w.mqOutAddresses[accepted]=w.destinations[i]\n accepted++')
edit(p,'return w.mqOutBuffers, w.mqOutAddresses, nil','''if accepted==0{return nil,nil,N.ErrPacketTooBig}
 return w.mqOutBuffers[:accepted],w.mqOutAddresses[:accepted],nil''')
edit(p,'read_reprobes=%d", w.mqSyscalls','read_reprobes=%d truncated=%d", w.mqSyscalls')
edit(p,'w.mqScratchAllocated,w.mqReadReprobes)','w.mqScratchAllocated,w.mqReadReprobes,w.mqTruncated)')
p=F/'mq_udp_scratch_linux_test.go'
edit(p,'"bytes";"net";','"bytes";"errors";"net";')
edit(p,'if e=rx.SetReadDeadline(time.Now().Add(20*time.Millisecond));e!=nil{t.Fatal(e)}','''// Oversize relative to the upstream receive buffer: never forward its
 // truncated contents as a valid datagram. The following packet survives.
 send(bytes.Repeat([]byte{0xab},40000));send(second)
 good,_,e:=w.MQReadGrantedPackets(8)
 if errors.Is(e,N.ErrPacketTooBig){good,_,e=w.MQReadGrantedPackets(8)}
 if e!=nil||len(good)!=1||!bytes.Equal(good[0].Bytes(),second){t.Fatal("truncation handling",e,len(good))};good[0].Release()
 if w.mqTruncated!=1{t.Fatal("truncated counter",w.mqTruncated)}
 if e=rx.SetReadDeadline(time.Now().Add(20*time.Millisecond));e!=nil{t.Fatal(e)}''')

# All anchors validated before writing. gofmt is also a Go parser check.
for p,s in files.items():p.write_text(s)
sp.check_call(['gofmt','-w',*[str(p) for p in files]])
print('MQ_UNIFIED_DATA_PATH=APPLIED',len(files),flush=True)
