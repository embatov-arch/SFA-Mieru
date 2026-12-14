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
 current,next,stream,datagram,peak uint64
 updates,zero,streamRes,datagramRes,grantChanges,budgetChanges uint64
 freeSnapshot atomic.Uint64
}
func groupPreparation(quantum,available uint64)(current,next uint64){
 ceiling:=uint64(congestion.GroupMemorySafety)
 current=min(quantum,available,ceiling)
 next=min(quantum,available-current,ceiling-current)
 return
}
func(a *AdmissionLedger) freeLocked()uint64{
 limit:=a.current+a.next
 if a.stream>=limit{return 0}
 if a.datagram>=limit-a.stream{return 0}
 return limit-a.stream-a.datagram
}
func(a *AdmissionLedger) update(current,next,stream uint64){
 a.mu.Lock();defer a.mu.Unlock()
 a.updates++;if current+next==0{a.zero++}
 if a.current==current&&a.next==next&&a.stream==stream{return}
 if a.current!=current||a.next!=next{a.grantChanges++}
 a.budgetChanges++
 a.current,a.next,a.stream=current,next,stream
 a.peak=max(a.peak,a.stream+a.datagram)
 a.publishFreeLocked()
}
func(a *AdmissionLedger) publishFreeLocked(){a.freeSnapshot.Store(a.freeLocked())}
// Advisory snapshot; reservations are still checked atomically under mu.
func(a *AdmissionLedger) Available()uint64{return a.freeSnapshot.Load()}
func(a *AdmissionLedger) reserveStream(n uint64)uint64{
 a.mu.Lock();defer a.mu.Unlock()
 n=min(n,a.freeLocked());if n!=0{a.stream+=n;a.streamRes++;a.peak=max(a.peak,a.stream+a.datagram);a.publishFreeLocked()};return n
}
func(a *AdmissionLedger) releaseStream(n uint64){
 a.mu.Lock();defer a.mu.Unlock();if n>a.stream{panic("stream grant accounting")};a.stream-=n;a.publishFreeLocked()
}
func(a *AdmissionLedger) ReserveDatagram(n uint64,atomicPayload bool)bool{
 a.mu.Lock();defer a.mu.Unlock()
 free:=a.freeLocked()
 // One indivisible application datagram may need several wire fragments.
 // It cannot enter on a zero grant or when another payload is staged.
 if n==0||free==0||n>free&&(!atomicPayload||a.stream!=0||a.datagram!=0||n>uint64(congestion.GroupMemorySafety)){return false}
 a.datagram+=n;a.datagramRes++;a.peak=max(a.peak,a.stream+a.datagram);a.publishFreeLocked();return true
}
// Reserve an entire prefix under one lock, rather than one lock per packet.
// The callback owns existing ring descriptors and returns the total charge.
func(a *AdmissionLedger) ReserveDatagramGroup(prepare func(uint64,bool)uint64)uint64{
 a.mu.Lock();defer a.mu.Unlock();free:=a.freeLocked();if free==0{return 0}
 atomicPayload:=a.stream==0&&a.datagram==0
 n:=prepare(free,atomicPayload)
 if n>free&&(!atomicPayload||n>uint64(congestion.GroupMemorySafety)){panic("datagram group overcommit")}
 if n!=0{a.datagram+=n;a.datagramRes++;a.peak=max(a.peak,a.stream+a.datagram);a.publishFreeLocked()};return n
}
func(a *AdmissionLedger) ReleaseDatagram(n uint64){
 a.mu.Lock();defer a.mu.Unlock();if n>a.datagram{panic("datagram grant accounting")};a.datagram-=n;a.publishFreeLocked()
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
 fmt.Fprintf(os.Stderr,"MQGROUP_GRANT current=%d next=%d pending_stream=%d pending_datagram=%d peak_staged=%d updates=%d grant_changes=%d budget_changes=%d zero=%d stream_reservations=%d datagram_reservations=%d stream_groups=%d stream_packets=%d stream_max_group=%d datagram_groups=%d datagram_packets=%d datagram_max_group=%d quic_declared_lost=%d quic_spurious_ack=%d\n",a.current,a.next,a.stream,a.datagram,a.peak,a.updates,a.grantChanges,a.budgetChanges,a.zero,a.streamRes,a.datagramRes,q.s.streamGroups,q.s.streamPackets,q.s.streamMaxGroup,q.s.datagramGroups,q.s.datagramPackets,q.s.datagramMaxGroup,q.s.declaredLost,q.s.spuriousAck)
}
''')
p=T/'session_linux.go'
edit(p,'type Session struct {','type Session struct {\n groupAdmission AdmissionLedger')
edit(p,'q.closed = reason','q.reportGroupAdmission()\n q.closed = reason')
p=T/'admission_linux.go'
edit(p,'type DatagramGrant struct {','type GroupGrant struct {\n Current,Next uint64\n Ledger *AdmissionLedger')
edit(p,'const DatagramPrefetchSafety = congestion.GroupMemorySafety','type DatagramGrant = GroupGrant\n\nconst DatagramPrefetchSafety = congestion.GroupMemorySafety')
# Preserve the legacy function signature for callers and unit tests, but
# the active group path has only one preparation policy.
regex(p,r'if congestion\.ControllerGroups \{\s*q\.publishIngressHint\(g\)\s*\}',r'''if congestion.ControllerGroups {
 g.Current,g.Next=groupPreparation(g.Quantum,g.Available)
 g.PrefetchBytes=int(g.Current+g.Next)
 q.groupAdmission.update(g.Current,g.Next,q.pendingStreamBytes())
 g.Ledger=&q.groupAdmission
 q.publishIngressHint(g)
 }''')
# UDP admission uses the same ledger as STREAM, not a second rate-derived cap.
p=B/'owned_linux.go'
edit(p,'type ownedRing struct {','type ownedRing struct {\n ledger *transport.AdmissionLedger')
edit(p,'r.used -= r.charge(*x)','charge:=r.charge(*x)\n r.used -= charge\n releasedCharge+=uint64(charge)')
edit(p,'for i := 0; i < retired; i++ {\n\t\t\tx := &r.slots[r.head]','var releasedCharge uint64\n for i := 0; i < retired; i++ {\n\t\t\tx := &r.slots[r.head]')
edit(p,'c.packet = 0\n\t\tr.cursor = c','if r.ledger!=nil&&releasedCharge!=0{r.ledger.ReleaseDatagram(releasedCharge)}\n c.packet = 0\n\t\tr.cursor = c')
edit(p,'n := 0\n\t\tfor total+n < len(p) {','''n := 0
 admit:=func(free uint64,atomicPayload bool)uint64{
 var charged uint64
 for total+n<len(p){''')
edit(p,'if !r.canAdmit(charge) {\n\t\t\t\tbreak\n\t\t\t}','''if r.ledger==nil{if !r.canAdmit(charge){break}}else{
 if r.count>=r.slotLimit{break}
 if uint64(charge)>free-charged&&(!atomicPayload||n!=0||uint64(charge)>uint64(transport.DatagramPrefetchSafety)){break}
 }''')
edit(p,'mqtrace.Mark(mqtrace.QuicQueued, x.Payload.Bytes())\n\t\t}\n\t\tr.admitted += uint64(n)','''mqtrace.Mark(mqtrace.QuicQueued, x.Payload.Bytes())
 charged+=uint64(charge)
 if r.ledger!=nil&&charged>=free{break}
 }
 return charged
 }
 if r.ledger!=nil{r.ledger.ReserveDatagramGroup(admit)}else{admit(0,false)}
 r.admitted += uint64(n)''')
edit(p,'r.used = 0','if r.ledger!=nil{r.ledger.ReleaseDatagram(uint64(r.used))}\n r.used = 0')
# Revoke stale preparation credit before releasing a physically sent prefix.
edit(p,'out, err := scratch.Send(q, now, r.view[:n], &c)','out, err := scratch.Send(q, now, r.view[:n], &c)\n if r.ledger!=nil&&(out.Accepted>0||err!=nil){r.publishGrant(q.DatagramAdmission())}')
p=B/'owned_grant_linux.go'
edit(p,'old := r.credit','old := r.credit\n if g.Ledger!=nil{r.ledger=g.Ledger}')
edit(p,'if r.credit > old {','if r.credit > old || r.ledger!=nil&&r.ledger.Available()>0 {')
edit(p,'if r.count >= r.slotLimit || r.credit <= 0 {','if r.count >= r.slotLimit || r.credit <= 0 {') # anchor check
edit(p,'free := r.credit - r.used','free := r.credit - r.used\n if r.ledger!=nil{free=int(r.ledger.Available())}')
# Unify logical group workspace. Physical sendmmsg/GSO limits remain in the
# existing Engine/netbatch code. Pack ciphertext by actual wire length, not
# MTU-sized slots: tiny STREAM tails do not inflate the slab.
p=T/'send_linux.go'
edit(p,'func (s *Sender) Notify(ev recovery.Event) {','func (s *Sender) Notify(ev recovery.Event) {\n if reportGroupGrant&&ev.Space==recovery.Application{if ev.Kind==recovery.Lost&&ev.Packet.InFlight{s.declaredLost++};if ev.Kind==recovery.Acked&&ev.Spurious{s.spuriousAck++}}')
edit(p,'type Sender struct {','type Sender struct {\n streamGroups,streamPackets,streamMaxGroup,datagramGroups,datagramPackets,datagramMaxGroup,declaredLost,spuriousAck uint64')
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
// Logical QUIC groups may contain several pooled reads. The pool size is
// only physical storage granularity; it does not set a pacing quantum.
func copyGrantedStream(session *CopySession,destination N.ExtendedWriter,source N.ExtendedReader,grant interface{MQStreamReadGrant(int)(int,error)})(n int64,err error){
 options:=session.options.ReadWaitOptions
 maximum:=max(1,buf.MaxPooledBufferSize-options.FrontHeadroom-options.RearHeadroom)
 first:=true
 for{
  limit,e:=grant.MQStreamReadGrant(maximum);if e!=nil{return n,e};if limit<=0||limit>maximum{return n,io.ErrShortBuffer}
  buffer:=options.NewBufferSize(limit)
  size,readErr:=source.Read(buffer.FreeBytes()[:limit]);if size<0||size>limit{buffer.Release();return n,io.ErrShortBuffer}
  if size>0{
   buffer.Truncate(size);options.PostReturn(buffer)
   if e=destination.WriteBuffer(buffer);e!=nil{if first{e=N.ReportHandshakeFailure(session.originSource,e)};return n,e}
   n+=int64(size);if e=session.Transfer(int64(size));e!=nil{return n,e};first=false
  }else{buffer.Release()}
  if readErr!=nil{if errors.Is(readErr,io.EOF){return n,nil};return n,readErr}
  if size==0{return n,io.ErrNoProgress}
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
 c,n:=groupPreparation(100,160);if c!=100||n!=60{t.Fatal(c,n)};a.update(c,n,0)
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
p=F/'copy.go'
edit(p,'maximum:=max(1,buf.MaxPooledBufferSize-options.FrontHeadroom-options.RearHeadroom)\n first:=true\n for{','''pooled:=max(1,buf.MaxPooledBufferSize-options.FrontHeadroom-options.RearHeadroom)
 ready,hasReady:=session.source.(interface{MQStreamReadyBytes()int})
 if !hasReady{ready,hasReady=source.(interface{MQStreamReadyBytes()int})}
 first:=true
 for{
  maximum:=pooled
  if hasReady{maximum=max(maximum,ready.MQStreamReadyBytes())}''')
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

# All anchors validated before writing. gofmt is also a Go parser check.
for p,s in files.items():p.write_text(s)
sp.check_call(['gofmt','-w',*[str(p) for p in files]])
print('MQ_UNIFIED_DATA_PATH=APPLIED',len(files),flush=True)
