//go:build linux && cgo && with_ngtcp2

package tuicnative

import("testing";"time")
func TestHopOptions(t *testing.T){
    r,lo,hi,e:=parseHopOptions([]string{"2000:2010","443"},0,0)
    if e!=nil||lo!=30*time.Second||hi!=lo{t.Fatal(r,lo,hi,e)}
    for i:=0;i<1000;i++{p:=pickHopPort(r);if p!=443&&(p<2000||p>2010){t.Fatal(p)}}
    for _,bad:=range []string{"0","100:99","65536","1:2:3"}{
        if _,_,_,e:=parseHopOptions([]string{bad},0,0);e==nil{t.Fatal("accepted",bad)}
    }
    if _,_,_,e:=parseHopOptions([]string{"443"},time.Second,0);e==nil{t.Fatal("accepted invalid interval")}
}
