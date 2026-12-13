#!/usr/bin/env python3
"""One controller-owned lookahead: prepare next group while current group drains.
The existing ring is the only asynchronous ownership boundary. No new queue,
worker, timer, pacing rule, or transmit credit. A/B selected once at startup.
"""
import pathlib, subprocess as sp
ROOT=pathlib.Path(__file__).resolve().parent.parent
T=ROOT/'modules/mirzaquic-purego/transport'
p=T/'admission_linux.go'
s=p.read_text()
def replace(a,b):
 global s
 assert s.count(a)==1,(p,a,s.count(a))
 s=s.replace(a,b)
replace('"sync/atomic"','"sync/atomic"\n\t"os"')
replace('func datagramPrefetch(interval, quantum, available uint64) int {','''// Group overlap is prefetch only; actual packet transmission still spends the
// original controller's CWND, quantum and pacing budget exactly once.
var grantOverlap = os.Getenv("MQ_GRANT_OVERLAP") == "1"

func overlapPrefetch(quantum, available uint64) int {
    ceiling := uint64(DatagramPrefetchSafety)
    quantum = min(ceiling,max(uint64(1),quantum))
    // One currently scheduled quantum plus the next permitted quantum.
    // Subtract before addition so neither credit nor arithmetic can overflow.
    return int(quantum + min(ceiling-quantum,min(quantum,available)))
}

func datagramPrefetch(interval, quantum, available uint64) int {
    if congestion.ControllerGroups && grantOverlap {
        return overlapPrefetch(quantum,available)
    }''')
p.write_text(s)
p=T/'grant_overlap_test.go'
assert not p.exists()
p.write_text(r'''//go:build linux && (amd64 || arm64)
package transport
import "testing"
func TestControllerGrantOverlap(t *testing.T){
    for _,x:=range []struct{q,a uint64;want int}{
        {0,0,1},{65536,0,65536},{65536,1000,66536},
        {65536,65536,131072},{65536,1<<30,131072},
        {1<<20,1<<20,2<<20},{(2<<20)-1,^uint64(0),2<<20},
        {^uint64(0),^uint64(0),DatagramPrefetchSafety},
    }{if n:=overlapPrefetch(x.q,x.a);n!=x.want{t.Fatal(x,n)}}
}
''')
sp.check_call(['gofmt','-w',str(T/'admission_linux.go'),str(p)])
print('MQ_GRANT_OVERLAP_PATCH=OK',flush=True)
