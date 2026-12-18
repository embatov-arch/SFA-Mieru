//go:build linux && cgo && with_ngtcp2

package tuicnative

import (
    "context"
    "errors"
    "net"
    "strconv"

    M "github.com/sagernet/sing/common/metadata"
    mq "github.com/shenaba/2s-ui/core/transport/ngtcp2"
)

// Only address conversion remains in Go. The protocol wire codec is Steer C.
func hy2TCPRequest(dst M.Socksaddr)([]byte,error){
    if !dst.IsValid(){return nil,errors.New("invalid Hysteria2 target")}
    host,port,e:=net.SplitHostPort(dst.String())
    if e!=nil{return nil,e}
    p,e:=strconv.ParseUint(port,10,16)
    if e!=nil{return nil,e}
    return mq.Hysteria2TCPRequest(host,uint16(p))
}
type hy2Packet struct {
    id uint32
    seq uint16
    index,total int
    addr M.Socksaddr
    data []byte
}
func parseHY2Packet(b []byte)(hy2Packet,error){
    v,e:=mq.ParseHysteria2Datagram(b)
    if e!=nil{return hy2Packet{},e}
    host,port,e:=net.SplitHostPort(v.Address)
    if e!=nil||host==""{return hy2Packet{},errors.New("invalid Hysteria2 address")}
    if _,e=strconv.ParseUint(port,10,16);e!=nil{return hy2Packet{},e}
    addr:=M.ParseSocksaddr(v.Address)
    if !addr.IsValid(){return hy2Packet{},errors.New("invalid Hysteria2 address")}
    return hy2Packet{v.ID,v.Sequence,int(v.Fragment),int(v.Count),addr,v.Data},nil
}
func (p *mirzaPacketConn) writeHY2(ctx context.Context,data []byte,dst M.Socksaddr)(int,error){
    p.seq++
    if p.seq==0 {p.seq=1}
    if e:=p.s.conn.SendHysteria2Datagram(ctx,p.id,p.seq,dst.String(),data);e!=nil{return 0,mirzaOperationError(ctx,e)}
    return len(data),nil
}
