//go:build linux && cgo && with_zeptun && with_zeptun_native

package zeptun

import (
 "context"
 "io"
 "net"
 "net/netip"
 "testing"
 "time"

 "github.com/sagernet/sing-box/adapter"
 "github.com/sagernet/sing-box/option"
 "github.com/sagernet/sing/common/buf"
 N "github.com/sagernet/sing/common/network"
)

type echoRouter struct{adapter.Router}
func(e echoRouter) RouteConnectionEx(ctx context.Context,c net.Conn,m adapter.InboundContext,onClose N.CloseHandlerFunc){
 _,err:=io.Copy(c,c);onClose(err);_ = c.Close()
}
func(e echoRouter) RoutePacketConnectionEx(ctx context.Context,c N.PacketConn,m adapter.InboundContext,onClose N.CloseHandlerFunc){
 for{
  b:=buf.NewSize(65535)
  d,err:=c.ReadPacket(b);if err!=nil{b.Release();onClose(err);return}
  if err=c.WritePacket(b,d);err!=nil{onClose(err);return}
 }
}
func TestRouterProviderTCPUDP(t *testing.T){
 p:=NewRouterProvider(context.Background(),echoRouter{},"test",1);defer p.Stop()
 f:=Flow{Protocol:6,Source:netip.MustParseAddrPort("198.18.0.1:1234"),Destination:netip.MustParseAddrPort("198.19.0.2:5201")}
 token:=Token{ID:1}
 if p.OpenStream(token,f)!=Proxy{t.Fatal("stream open")}
 if p.WriteStream(token,[][]byte{[]byte("ping")})!=4{t.Fatal("stream write")}
 b:=make([]byte,32)
 until:=time.Now().Add(time.Second)
 for{
  n:=p.ReadStream(token,b);if n==4{if string(b[:n])!="ping"{t.Fatal("stream data")};break}
  if n!=StreamWouldBlock||time.Now().After(until){t.Fatal("stream read",n)}
  time.Sleep(time.Millisecond)
 }
 p.CloseStream(token)
 f.Protocol=17
 if p.OpenUDP(token,f,nil,0)!=Proxy||!p.SendUDP(token,[]byte("abcdefgh"),4){t.Fatal("UDP open/send")}
 for _,want:=range []string{"abcd","efgh"}{
  until=time.Now().Add(time.Second)
  for{
   d,ok:=p.ReceiveUDP(0,b);if ok{if string(b[:d.Size])!=want{t.Fatal("UDP segmentation")};break}
   if time.Now().After(until){t.Fatal("UDP read timeout")}
   time.Sleep(time.Millisecond)
  }
 }
 p.CloseUDP(token)
}
func TestNativeTunRejectsUnsupportedRoute(t *testing.T){
 if _,_,err:=nativeTunConfig(option.TunInboundOptions{AutoRedirect:true});err==nil{t.Fatal("auto redirect must not be silently ignored")}
}

func TestNativeRouteMapping(t *testing.T){
 r,err:=nativeRouteConfig(option.TunInboundOptions{AutoRoute:true,StrictRoute:true,IPRoute2TableIndex:2023,IPRoute2RuleIndex:9010,
  IncludeUID:[]uint32{1000},ExcludeUIDRange:[]string{"2000:2999"},IncludeInterface:[]string{"eth0"}})
 if err!=nil{t.Fatal(err)}
 if r["auto_route"]!=true||r["auto_redirect"]!=false||r["table"]!=2023||r["rule_priority"]!=9010||r["fwmark"]!=zeptunRouteMark||r["strict"]!=true{t.Fatalf("bad route mapping: %v",r)}
 if got:=r["exclude_uid"].([]string);len(got)!=1||got[0]!="2000-2999"{t.Fatalf("bad UID mapping: %v",got)}
 if _,err:=nativeRouteConfig(option.TunInboundOptions{AutoRoute:true,IPRoute2TableIndex:254});err==nil{t.Fatal("reserved table accepted")}
 if _,err:=nativeRouteConfig(option.TunInboundOptions{AutoRoute:true,ExcludeUIDRange:[]string{"3:1"}});err==nil{t.Fatal("invalid UID range accepted")}
 if _,err:=nativeRouteConfig(option.TunInboundOptions{StrictRoute:true});err==nil{t.Fatal("route filters ignored")}
}
