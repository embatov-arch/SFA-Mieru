#!/usr/bin/env python3
"""Separate the controller's raw TUN turn from its TX prefetch allowance.
The same native quantum decides the TUN turn. No new queue or timer.
Add per-engine timing counters only in the experimental build.
"""
import pathlib, subprocess as sp, re
ROOT=pathlib.Path(__file__).resolve().parent.parent
T=ROOT/'modules/mirzaquic-purego/transport'
U=ROOT/'trace-deps/sing-tun'
files={}
def get(p): return files.get(p,p.read_text())
def edit(p,a,b):
 s=get(p);assert s.count(a)==1,(str(p),a,s.count(a));files[p]=s.replace(a,b)
def regex(p,a,b):
 s,n=re.subn(a,lambda _:b,get(p),flags=re.M|re.S);assert n==1,(str(p),a,n);files[p]=s
p=T/'admission_linux.go'
edit(p,'func ingressGrantValue(g DatagramGrant) uint64 {','''// TUN reads the current logical turn, not the next turn's storage credit.
// This is a controller-owned projection of the SAME admission snapshot.
var tunQuantum = os.Getenv("MQ_TUN_QUANTUM") == "1"

func rawIngressGrantValue(g DatagramGrant, single bool) uint64 {
    if single && g.Quantum > 0 {
        g.PrefetchBytes = min(g.PrefetchBytes, int(min(g.Quantum, uint64(DatagramPrefetchSafety))))
    }
    return ingressGrantValue(g)
}

func ingressGrantValue(g DatagramGrant) uint64 {''')
edit(p,'v := ingressGrantValue(g)','v := rawIngressGrantValue(g, tunQuantum)')
p=T/'tun_quantum_test.go'
assert not p.exists()
p.write_text(r'''//go:build linux && (amd64 || arm64)
package transport
import "testing"
func TestControllerRawTUNQuantum(t *testing.T) {
    g:=DatagramGrant{PrefetchBytes:960000,Quantum:480000,MTU:1200}
    check:=func(v uint64,p,b uint64){t.Helper();if v>>32!=p||uint64(uint32(v))!=b{t.Fatal(v,p,b)}}
    check(rawIngressGrantValue(g,false),800,960000)
    check(rawIngressGrantValue(g,true),400,480000)
    g.PrefetchBytes=240000
    check(rawIngressGrantValue(g,true),200,240000)
    g.Quantum=0
    check(rawIngressGrantValue(g,true),200,240000)
}
''')
# All counters belong to the existing engine goroutine. No per-packet timer.
p=U/'stack_go_engine.go'
if '"fmt"' not in get(p): edit(p,'import (\n','import (\n\t"fmt"\n')
edit(p,'type goEngine struct {','''type goEngine struct {
    mqTunTurns, mqTunFrames, mqTunReads, mqTunBacklogReads uint64
    mqTunTurnNS, mqTunTurnMaxNS, mqTunReadNS, mqTunReadMaxNS uint64
    mqTunGapNS, mqTunGapMaxNS, mqTunGapOver1ms uint64
    mqTunFlushNS, mqTunFlushMaxNS, mqTunPendingTurns uint64
    mqTunLastRead time.Time
    mqTunBacklog bool''')
edit(p,'defer close(e.exitSignal)','''defer close(e.exitSignal)
    defer func(){
        if e.mqTunTurns!=0 {fmt.Fprintf(os.Stderr,"MQTUN_STATS turns=%d frames=%d reads=%d backlog_reads=%d turn_ns=%d turn_max_ns=%d read_ns=%d read_max_ns=%d backlog_gap_ns=%d backlog_gap_max_ns=%d backlog_gap_over_1ms=%d flush_ns=%d flush_max_ns=%d pending_turns=%d\\n",e.mqTunTurns,e.mqTunFrames,e.mqTunReads,e.mqTunBacklogReads,e.mqTunTurnNS,e.mqTunTurnMaxNS,e.mqTunReadNS,e.mqTunReadMaxNS,e.mqTunGapNS,e.mqTunGapMaxNS,e.mqTunGapOver1ms,e.mqTunFlushNS,e.mqTunFlushMaxNS,e.mqTunPendingTurns)}
    }()''')
edit(p,'func (e *goEngine) processBurst() error {','''func (e *goEngine) processBurst() error {
    mqStart:=time.Now()
    e.mqTunTurns++
    defer func(){
        n:=uint64(time.Since(mqStart));e.mqTunTurnNS+=n;e.mqTunTurnMaxNS=max(e.mqTunTurnMaxNS,n)
        if e.tunPending {e.mqTunPendingTurns++}
    }()''')
# This defer executes before the duration defer above, so turn time includes NAT handoff.
regex(p,r'defer e\.flushNatBatch\(\)', '''defer func(){
            at:=time.Now();e.flushNatBatch();n:=uint64(time.Since(at));e.mqTunFlushNS+=n;e.mqTunFlushMaxNS=max(e.mqTunFlushMaxNS,n)
        }()''')
edit(p,'count, drained, err := e.platformIO.readBurst(e.frames[:min(remaining, len(e.frames))], *e.packetReadOptions.Load())','''mqReadStart:=time.Now()
        if e.mqTunBacklog && !e.mqTunLastRead.IsZero(){
            gap:=uint64(mqReadStart.Sub(e.mqTunLastRead));e.mqTunBacklogReads++;e.mqTunGapNS+=gap;e.mqTunGapMaxNS=max(e.mqTunGapMaxNS,gap);if gap>uint64(time.Millisecond){e.mqTunGapOver1ms++}
        }
        count, drained, err := e.platformIO.readBurst(e.frames[:min(remaining, len(e.frames))], *e.packetReadOptions.Load())
        e.mqTunLastRead=time.Now();e.mqTunBacklog=err==nil && count>0 && !drained
        elapsed:=uint64(e.mqTunLastRead.Sub(mqReadStart));e.mqTunReadNS+=elapsed;e.mqTunReadMaxNS=max(e.mqTunReadMaxNS,elapsed);e.mqTunReads++;if count>0 {e.mqTunFrames+=uint64(count)}''')
for p,s in files.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,files),str(T/'tun_quantum_test.go')])
print('MQ_TUN_QUANTUM_PATCH=OK',flush=True)
