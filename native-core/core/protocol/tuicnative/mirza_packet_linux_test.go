//go:build linux && cgo && with_ngtcp2

package tuicnative

import (
 "bytes"
 "context"
 "errors"
 "net/netip"
 "testing"

 "github.com/sagernet/sing/common/buf"
 M "github.com/sagernet/sing/common/metadata"
 N "github.com/sagernet/sing/common/network"
)

func TestMirzaWholeJumboPacket(t *testing.T) {
 s:=&mirzaSession{}
 p:=&mirzaPacketConn{s:s,ctx:context.Background(),ready:make(chan struct{},1)}
 payload:=make([]byte,8500)
 for i:=range payload{payload[i]=byte(i)}
 addr:=M.SocksaddrFromNetIP(netip.MustParseAddrPort("192.0.2.1:443"))
 enqueue:=func(){
  s.udpMem.Add(int64(len(payload)))
  p.enqueue(&mirzaPacket{parts:[][]byte{payload[:4000],payload[4000:]},size:len(payload),addr:addr,charge:int64(len(payload))})
 }
 enqueue()
 p.InitializeReadWaiter(N.ReadWaitOptions{})
 b,dst,err:=p.WaitReadPacket()
 if err!=nil{t.Fatal(err)}
 defer b.Release()
 if dst!=addr||!bytes.Equal(b.Bytes(),payload){t.Fatal("jumbo datagram truncated")}
 enqueue()
 small:=buf.NewSize(4096);defer small.Release()
 if _,err=p.ReadPacket(small);!errors.Is(err,N.ErrPacketTooBig){t.Fatalf("short buffer must reject entire packet: %v",err)}
 if s.udpMem.Load()!=0{t.Fatal("datagram budget leaked")}
}
