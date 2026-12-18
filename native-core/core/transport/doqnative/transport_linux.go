//go:build linux && cgo && with_ngtcp2

// Package doqnative implements RFC 9250 on Mirza's shared ngtcp2 engine.
// DNS rules, cache and dialer policy remain in sing-box. There is no
// separate resolver, QUIC implementation or DNS packet listener.
package doqnative

import (
 "context"
 "encoding/binary"
 "errors"
 "io"
 "net"
 "os"

 "github.com/sagernet/sing-box/adapter"
 "github.com/sagernet/sing-box/common/dialer"
 C "github.com/sagernet/sing-box/constant"
 "github.com/sagernet/sing-box/dns"
 "github.com/sagernet/sing-box/dns/transport"
 "github.com/sagernet/sing-box/log"
 "github.com/sagernet/sing-box/option"
 M "github.com/sagernet/sing/common/metadata"
 N "github.com/sagernet/sing/common/network"
 mDNS "github.com/miekg/dns"
 mq "github.com/shenaba/2s-ui/core/transport/ngtcp2"
)

func Register(r *dns.TransportRegistry){dns.RegisterTransport[option.RemoteTLSDNSServerOptions](r,C.DNSTypeQUIC,New)}

type session struct{raw net.Conn;conn *mq.EventConn}
func(s *session) alive()bool{
 if s==nil{return false}
 select{case <-s.conn.Done():return false;default:return true}
}
func(s *session) close(){s.conn.Close();_ = s.raw.Close()}

type Transport struct{
 dns.TransportAdapter
 dialer N.Dialer
 addr M.Socksaddr
 ca,host string
 pool *transport.ConnPool[*session]
}
func New(ctx context.Context,logger log.ContextLogger,tag string,o option.RemoteTLSDNSServerOptions)(adapter.DNSTransport,error){
 d,err:=dns.NewRemoteDialer(ctx,o.RemoteDNSServerOptions)
 if err!=nil{return nil,err}
 var tls option.OutboundTLSOptions
 if o.TLS!=nil{tls=*o.TLS}
 tls.Enabled=true
 if err=mq.ValidateOptions(&tls,option.QUICOptions{});err!=nil{return nil,err}
 if len(tls.ALPN)>0&&(len(tls.ALPN)!=1||tls.ALPN[0]!="doq"){return nil,errors.New("native DoQ requires doq ALPN")}
 host:=tls.ServerName;if host==""{host=o.Server}
 if host==""||net.ParseIP(host)!=nil{return nil,errors.New("native DoQ requires verified DNS server_name")}
 ca:=tls.CertificatePath;if ca==""{ca=mq.DefaultCA()}
 if _,err=os.Stat(ca);err!=nil{return nil,err}
 addr:=o.DNSServerAddressOptions.Build();if addr.Port==0{addr.Port=853}
 if !addr.IsValid(){return nil,errors.New("invalid DoQ server address")}
 t:=&Transport{TransportAdapter:dns.NewTransportAdapterWithRemoteOptions(C.DNSTypeQUIC,tag,o.RemoteDNSServerOptions),dialer:d,addr:addr,ca:ca,host:host,
 pool:transport.NewConnPool(transport.ConnPoolOptions[*session]{Mode:transport.ConnPoolSingle,IsAlive:func(s *session)bool{return s.alive()},Close:func(s *session,_ error){if s!=nil{s.close()}}})}
 logger.Info("native DNS-over-QUIC enabled (ngtcp2)")
 return t,nil
}
func(t *Transport) Start(stage adapter.StartStage,scope *adapter.Scope)error{
 if stage!=adapter.StartStateStart{return nil}
 scope.Add(t.pool.Close)
 return dialer.InitializeDetour(t.dialer)
}
func(t *Transport) Reset(){t.pool.Reset()}
func(t *Transport) dial(ctx context.Context)(*session,error){
 raw,err:=t.dialer.DialContext(ctx,N.NetworkUDP,t.addr)
 if err!=nil{return nil,err}
 file,err:=mq.ConnectedUDPFile(raw)
 if err!=nil{raw.Close();return nil,err}
 c,err:=mq.DialEventFile(ctx,file,t.ca,t.host,"doq",mq.BBR)
 if err!=nil{raw.Close();return nil,err}
 return &session{raw,c},nil
}
func(t *Transport) Exchange(ctx context.Context,msg *mDNS.Msg)(*mDNS.Msg,error){
 var err error
 for attempt:=0;attempt<2;attempt++{
  var s *session
  s,_,err=t.pool.Acquire(ctx,t.dial)
  if err!=nil{return nil,err}
  var reply *mDNS.Msg
  reply,err=exchange(ctx,s.conn,msg)
  alive:=s.alive()
  t.pool.Release(s,alive)
  if err==nil{return reply,nil}
  if ctx.Err()!=nil||alive{return nil,err}
 }
 return nil,err
}
func(t *Transport) ExchangeAsync(ctx context.Context,msg *mDNS.Msg,callback func(*mDNS.Msg,error)){
 go func(){callback(t.Exchange(ctx,msg))}()
}
func exchange(ctx context.Context,c *mq.EventConn,msg *mDNS.Msg)(*mDNS.Msg,error){
 id,err:=c.Open(ctx,false);if err!=nil{return nil,err}
 success:=false
 defer func(){if success{_ = c.Finish(id)}else{_ = c.Abort(id,3)}}()
 stream:=mq.ContextStream{Conn:c,ID:id,Context:ctx}
 // RFC 9250: ID zero on wire, one length-prefixed message per direction,
 // FIN after the query and response. Restore the caller's ID afterward.
 // PackBuffer may allocate a separate slice when compression reduces Len.
 // Frame the actual returned bytes, even for queries with repeated names.
 query:=msg.Copy()
 query.Id=0
 query.Compress=true
 wire,err:=query.Pack()
 if err!=nil{return nil,err}
 if len(wire)>65535{return nil,errors.New("DoQ message exceeds 16-bit length")}
 frame:=make([]byte,2+len(wire))
 binary.BigEndian.PutUint16(frame,uint16(len(wire)))
 copy(frame[2:],wire)
 if n,e:=stream.Write(frame);e!=nil{return nil,e}else if n!=len(frame){return nil,io.ErrShortWrite}
 if err=c.CloseWrite(ctx,id);err!=nil{return nil,err}
 reply,err:=transport.ReadMessage(stream);if err!=nil{return nil,err}
 if !reply.Response||reply.Id!=0{return nil,errors.New("invalid DoQ response")}
 var tail [1]byte
 n,err:=stream.Read(tail[:])
 if n!=0||err!=io.EOF{if err!=nil&&err!=io.EOF{return nil,err};return nil,errors.New("unexpected data after DoQ response")}
 reply.Id=msg.Id;success=true;return reply,nil
}
var _ adapter.DNSTransport=(*Transport)(nil)
