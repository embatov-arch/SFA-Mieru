//go:build linux && cgo && with_ngtcp2

package doqnative

import (
 "context"
 "errors"
 "net"
 "net/url"
 "os"
 "strings"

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

func RegisterHTTP3(r *dns.TransportRegistry){
 dns.RegisterTransport[option.RemoteHTTPSDNSServerOptions](r,C.DNSTypeHTTP3,NewHTTP3)
}

type HTTP3Transport struct{
 dns.TransportAdapter
 dialer N.Dialer
 addr M.Socksaddr
 ca,host,authority,path,method string
 pool *transport.ConnPool[*session]
}

func NewHTTP3(ctx context.Context,logger log.ContextLogger,tag string,o option.RemoteHTTPSDNSServerOptions)(adapter.DNSTransport,error){
 d,err:=dns.NewRemoteDialer(ctx,o.RemoteDNSServerOptions)
 if err!=nil{return nil,err}
 var tls option.OutboundTLSOptions
 if o.TLS!=nil{tls=*o.TLS}
 tls.Enabled=true
 if err=mq.ValidateOptions(&tls,option.QUICOptions{});err!=nil{return nil,err}
 if len(tls.ALPN)>0&&(len(tls.ALPN)!=1||tls.ALPN[0]!="h3"){return nil,errors.New("native DoH3 requires h3 ALPN")}
 host:=tls.ServerName;if host==""{host=o.Server}
 if host==""||net.ParseIP(host)!=nil{return nil,errors.New("native DoH3 requires verified DNS server_name")}
 ca:=tls.CertificatePath;if ca==""{ca=mq.DefaultCA()}
 if _,err=os.Stat(ca);err!=nil{return nil,err}
 addr:=o.DNSServerAddressOptions.Build();if addr.Port==0{addr.Port=443}
 if !addr.IsValid(){return nil,errors.New("invalid DoH3 address")}
 headers:=o.Headers.Build()
 authority:=headers.Get("Host")
 headers.Del("Host")
 for name:=range headers{
  if !strings.EqualFold(name,"Accept")&&!strings.EqualFold(name,"Content-Type"){return nil,errors.New("native DoH3 custom header not implemented: "+name)}
 }
 if authority==""{authority=host;if addr.Port!=443{authority=M.ParseSocksaddrHostPort(host,addr.Port).String()}}
 if strings.ContainsAny(authority,"\x00\r\n /?#"){return nil,errors.New("invalid DoH3 authority")}
 path:=o.Path;if path==""{path="/dns-query"}
 u,err:=url.ParseRequestURI(path)
 if err!=nil||u.Host!=""||!strings.HasPrefix(path,"/"){return nil,errors.New("invalid DoH3 path")}
 method:=strings.ToUpper(o.Method);if method==""{method="POST"}
 if method!="GET"&&method!="POST"{return nil,errors.New("native DoH3 requires GET or POST")}
 t:=&HTTP3Transport{TransportAdapter:dns.NewTransportAdapterWithRemoteOptions(C.DNSTypeHTTP3,tag,o.RemoteDNSServerOptions),dialer:d,addr:addr,ca:ca,host:host,authority:authority,path:path,method:method,
 pool:transport.NewConnPool(transport.ConnPoolOptions[*session]{Mode:transport.ConnPoolSingle,IsAlive:func(s *session)bool{return s.alive()},Close:func(s *session,_ error){if s!=nil{s.close()}}})}
 logger.Info("native DNS-over-HTTP/3 enabled (ngtcp2/nghttp3)")
 return t,nil
}
func(t *HTTP3Transport) Start(stage adapter.StartStage,scope *adapter.Scope)error{
 if stage!=adapter.StartStateStart{return nil}
 scope.Add(t.pool.Close)
 return dialer.InitializeDetour(t.dialer)
}
func(t *HTTP3Transport) Reset(){t.pool.Reset()}
func(t *HTTP3Transport) dial(ctx context.Context)(*session,error){
 raw,err:=t.dialer.DialContext(ctx,N.NetworkUDP,t.addr)
 if err!=nil{return nil,err}
 file,err:=mq.ConnectedUDPFile(raw)
 if err!=nil{raw.Close();return nil,err}
 c,err:=mq.DialDoH3(ctx,file,t.ca,t.host)
 if err!=nil{raw.Close();return nil,err}
 return &session{raw,c},nil
}
func(t *HTTP3Transport) Exchange(ctx context.Context,msg *mDNS.Msg)(*mDNS.Msg,error){
 query:=msg.Copy();query.Id=0;query.Compress=true
 wire,err:=query.Pack();if err!=nil{return nil,err}
 for attempt:=0;attempt<2;attempt++{
  var s *session
  s,_,err=t.pool.Acquire(ctx,t.dial)
  if err!=nil{return nil,err}
  var data []byte
  data,err=s.conn.ExchangeDoH3(ctx,t.authority,t.path,t.method,wire)
  alive:=s.alive();t.pool.Release(s,alive)
  if err==nil{
   reply:=new(mDNS.Msg)
   if err=reply.Unpack(data);err!=nil{return nil,err}
   if !reply.Response||reply.Id!=0{return nil,errors.New("invalid DoH3 response")}
   reply.Id=msg.Id;return reply,nil
  }
  if ctx.Err()!=nil||alive{return nil,err}
 }
 return nil,err
}
func(t *HTTP3Transport) ExchangeAsync(ctx context.Context,msg *mDNS.Msg,callback func(*mDNS.Msg,error)){
 go func(){callback(t.Exchange(ctx,msg))}()
}
var _ adapter.DNSTransport=(*HTTP3Transport)(nil)
