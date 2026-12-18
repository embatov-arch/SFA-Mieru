//go:build linux && cgo && with_ngtcp2

package tuicnative

import (
    "bytes"
    "net/netip"
    "testing"
    M "github.com/sagernet/sing/common/metadata"
)
func TestHY2Wire(t *testing.T){
    dst:=M.SocksaddrFromNetIP(netip.MustParseAddrPort("192.0.2.1:443"))
    req,err:=hy2TCPRequest(dst)
    if err!=nil||!bytes.Equal(req,append([]byte{0x44,1,13},append([]byte("192.0.2.1:443"),0)...)){t.Fatalf("TCP request %x %v",req,err)}
    b:=append([]byte{0,0,0,1,0,2,0,1,13},[]byte("192.0.2.1:443")...)
    b=append(b,1,2,3)
    f,err:=parseHY2Packet(b)
    if err!=nil||f.id!=1||f.seq!=2||f.addr!=dst||!bytes.Equal(f.data,[]byte{1,2,3}){t.Fatalf("packet %v %v",f,err)}
    b[7]=0
    if _,err=parseHY2Packet(b);err==nil{t.Fatal("bad fragment accepted")}
}
