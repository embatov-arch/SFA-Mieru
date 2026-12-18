//go:build linux && cgo && with_ngtcp2

package tuicnative

import (
    "context"
    "errors"
    "math/rand/v2"
    "strconv"
    "strings"
    "time"
)

// Low-frequency control-plane scheduling, following Steer's range-weighted
// choice and old/current socket overlap. Packet IO stays entirely in ngtcp2.
type hopRange struct {first,last uint16}
func parseHopOptions(ports []string,min,max time.Duration)([]hopRange,time.Duration,time.Duration,error){
    if len(ports)==0 {
        if min!=0||max!=0{return nil,0,0,errors.New("hop_interval requires server_ports")}
        return nil,0,0,nil
    }
    if min==0&&max==0{min=30*time.Second;max=min}else if max==0{max=min}
    if min<5*time.Second||max<min{return nil,0,0,errors.New("invalid port hopping interval")}
    var out []hopRange
    for _,v:=range ports {
        parts:=strings.Split(v,":")
        if len(parts)>2{return nil,0,0,errors.New("invalid server_ports range")}
        lo,err:=strconv.ParseUint(parts[0],10,16)
        if err!=nil||lo==0{return nil,0,0,errors.New("invalid hop port")}
        hi:=lo
        if len(parts)==2 {
            hi,err=strconv.ParseUint(parts[1],10,16)
            if err!=nil||hi<lo{return nil,0,0,errors.New("invalid hop port range")}
        }
        out=append(out,hopRange{uint16(lo),uint16(hi)})
    }
    return out,min,max,nil
}
func pickHopPort(ranges []hopRange)uint16{
    var total uint64
    for _,r:=range ranges{total+=uint64(r.last)-uint64(r.first)+1}
    n:=rand.Uint64N(total)
    for _,r:=range ranges{
        size:=uint64(r.last)-uint64(r.first)+1
        if n<size{return r.first+uint16(n)}
        n-=size
    }
    return ranges[0].first
}
func (s *mirzaSession) hopLoop(){
    c:=s.owner
    interval:=func()time.Duration{
        if c.hopMin==c.hopMax{return c.hopMin}
        return c.hopMin+time.Duration(rand.Uint64N(uint64(c.hopMax-c.hopMin)+1))
    }
    timer:=time.NewTimer(interval())
    defer timer.Stop()
    for {
        select{
        case <-s.ctx.Done():return
        case <-s.conn.Done():return
        case <-timer.C:
        }
        target:=s.hopPeer
        target.Port=pickHopPort(c.hopPorts)
        ctx,cancel:=context.WithTimeout(s.ctx,10*time.Second)
        raw,err:=c.dialer.DialContext(ctx,"udp",target)
        if err==nil {
            file,e:=mirzaSocketFile(raw)
            // Only the duplicated descriptor belongs to the event loop.
            // Every hop passed through the original policy-aware dialer.
            _=raw.Close()
            if e==nil{_ = s.conn.RotateSocket(file)}
        }
        cancel()
        timer.Reset(interval())
    }
}
