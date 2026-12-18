//go:build linux && cgo && with_zeptun && with_zeptun_native

package zeptun

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "net/netip"
 "runtime"
 "strconv"
 "strings"
 "syscall"
 "time"

 "github.com/sagernet/sing-box/adapter"
 "github.com/sagernet/sing-box/adapter/inbound"
 C "github.com/sagernet/sing-box/constant"
 "github.com/sagernet/sing-box/log"
 "github.com/sagernet/sing-box/option"
 "github.com/sagernet/sing/service"
)

func RegisterInbound(r *inbound.Registry){inbound.Register[option.TunInboundOptions](r,C.TypeTun,NewInbound)}
type Inbound struct{
 inbound.Adapter
 router adapter.Router
 logger log.ContextLogger
 config []byte
 workers int
 platform nativeTunPlatform
 platformOptions option.TunInboundOptions
}
func NewInbound(ctx context.Context,r adapter.Router,logger log.ContextLogger,tag string,o option.TunInboundOptions)(adapter.Inbound,error){
 // Legacy subscription stack selectors all use the native Zeptun stack.
 if o.Stack=="mixed"||o.Stack=="system"||o.Stack=="gvisor"{o.Stack="zeptun"}
 if platform:=service.FromContext[adapter.PlatformInterface](ctx);platform!=nil&&platform.UsePlatformInterface(){
  if runtime.GOOS!="android"{return nil,errors.New("Zeptun native platform FD currently supports Android only")}
  native,ok:=platform.(nativeTunPlatform)
  if !ok||!platform.UsePlatformAutoDetectInterfaceControl(){return nil,errors.New("Zeptun requires native platform FD and protect interface")}
  config,err:=nativePlatformConfig(o)
  if err!=nil{return nil,err}
  if o.MTU==0{o.MTU=9000}
  return &Inbound{Adapter:inbound.NewAdapter(C.TypeTun,tag),router:r,logger:logger,config:config,workers:1,platform:native,platformOptions:o},nil
 }
 // Platform proxy settings only apply when an OS VPN provider owns the FD.
 o.Platform=nil
 config,workers,err:=nativeTunConfig(o)
 if err!=nil{return nil,err}
 if o.AutoRoute {
  nm:=service.FromContext[adapter.NetworkManager](ctx)
  if nm==nil{return nil,errors.New("Zeptun auto_route requires NetworkManager for socket loop protection")}
  if nm.DefaultOptions().RoutingMark!=0{return nil,errors.New("Zeptun auto_route owns the egress mark; remove route.default_mark and per-outbound routing_mark")}
  // Reuse the existing socket-control hook (all ordinary dialers), not
  // sing-tun's routing engine. The same mark bypasses Zeptun's TUN table.
  if err:=nm.RegisterAutoRedirectOutputMark(zeptunRouteMark);err!=nil{return nil,err}
 }
 return &Inbound{Adapter:inbound.NewAdapter(C.TypeTun,tag),router:r,logger:logger,config:config,workers:workers},nil
}
// The Android platform owns VPN policy and opens a duplicate of its FD.
// No sing-tun device object or second TCP/IP stack is created.
type nativeTunPlatform interface {
 OpenNativeTunFD(option.TunInboundOptions)(int,error)
 AutoDetectInterfaceControl(int)error
}
type protectedRouterProvider struct{
 *RouterProvider
 platform nativeTunPlatform
}
func(p *protectedRouterProvider) ProtectSocket(fd int)bool{return p.platform.AutoDetectInterfaceControl(fd)==nil}

func nativePlatformConfig(o option.TunInboundOptions)([]byte,error){
 if o.AutoRedirect||o.NetNs!=""||o.IPRoute2TableIndex!=0||o.IPRoute2RuleIndex!=0||len(o.IncludeUID)+len(o.ExcludeUID)+len(o.IncludeUIDRange)+len(o.ExcludeUIDRange)+len(o.IncludeAndroidUser)+len(o.IncludeInterface)+len(o.ExcludeInterface)>0{
  return nil,errors.New("Zeptun Android: unsupported Linux routing options")
 }
 // Route and app exclusions, DNS and HTTP proxy options are passed to
 // VpnService.Builder by the platform adapter, not installed again in Zeptun.
 local:=o
 local.AutoRoute=false;local.StrictRoute=false
 local.RouteAddress=nil;local.RouteExcludeAddress=nil
 local.IncludePackage=nil;local.ExcludePackage=nil
 local.DNSMode="disabled";local.DNSAddress=nil;local.Platform=nil
 local.MultiQueue=false
 config,_,err:=nativeTunConfig(local)
 if err!=nil{return nil,err}
 var doc map[string]any
 if err=json.Unmarshal(config,&doc);err!=nil{return nil,err}
 doc["preset"]="mobile"
 tun:=doc["tun"].(map[string]any)
 tun["configure"]=false;tun["offload"]=false
 return json.Marshal(doc)
}

func nativeTunConfig(o option.TunInboundOptions)([]byte,int,error){
 // Map the supported route options to Zeptun's own Linux netlink engine.
 // Unsupported legacy semantics must still fail closed.
 raw,err:=json.Marshal(o);if err!=nil{return nil,0,err}
 var fields map[string]json.RawMessage
 if err=json.Unmarshal(raw,&fields);err!=nil{return nil,0,err}
 allowed:=map[string]bool{"interface_name":true,"mtu":true,"address":true,"dns_mode":true,"udp_timeout":true,"udp_nat_max":true,"multi_queue":true,"stack":true,
 "auto_route":true,"iproute2_table_index":true,"iproute2_rule_index":true,"strict_route":true,"route_address":true,"route_exclude_address":true,
 "include_interface":true,"exclude_interface":true,"include_uid":true,"include_uid_range":true,"exclude_uid":true,"exclude_uid_range":true}
 for key,value:=range fields{
  if !allowed[key]&&string(value)!="null"&&string(value)!="false"&&string(value)!="0"&&string(value)!="\"\""&&string(value)!="[]"&&string(value)!="{}"{
   return nil,0,fmt.Errorf("Zeptun native profile: unsupported option %s",key)
  }
 }
 if o.Stack!=""&&o.Stack!="zeptun"&&o.Stack!="go"{return nil,0,errors.New("Zeptun replaces the old stack; omit stack")}
 if o.DNSMode!=""&&o.DNSMode!="disabled"{return nil,0,errors.New("Zeptun: use dns_mode disabled and Router DNS rules")}
 if len(o.Address)==0{return nil,0,errors.New("Zeptun requires TUN addresses")}
 route,err:=nativeRouteConfig(o)
 if err!=nil{return nil,0,err}
 name:=o.InterfaceName;if name==""{name="zeptun0"};if len(name)>=16{return nil,0,errors.New("Zeptun interface name too long")}
 mtu:=o.MTU;if mtu==0{mtu=9000};if mtu<1280||mtu>65535{return nil,0,errors.New("Zeptun MTU outside supported range")}
 workers:=1;if o.MultiQueue{workers=2}
 timeout:=time.Duration(o.UDPTimeout);if timeout==0{timeout=C.UDPTimeout}
 if timeout<time.Millisecond||timeout/time.Millisecond>time.Duration(^uint32(0)){return nil,0,errors.New("Zeptun invalid UDP timeout")}
 addrs:=make([]string,0,len(o.Address));for _,a:=range o.Address{addrs=append(addrs,a.String())}
 stack:=map[string]any{"mode":"userspace","udp_idle_timeout_ms":uint32(timeout/time.Millisecond)}
 if o.UDPNATMax!=0{stack["max_udp_sessions"]=o.UDPNATMax}
 doc:=map[string]any{"preset":"desktop",
 "tun":map[string]any{"name":name,"mtu":mtu,"queues":workers,"multi_queue":o.MultiQueue,"offload":true,"jumbo":true,"configure":true,"address":addrs},
 "stack":stack,"handler":map[string]any{"kind":"direct"},
 "route":route,
 "io":map[string]any{"backend":"auto","workers":workers,"elastic":"off","monitor_network":false},
 "dns":map[string]any{"hijack":false,"fake_ip":false,"systemd_resolved":false},"log_level":"info"}
 b,err:=json.Marshal(doc);return b,workers,err
}
// Mark used by Zeptun's inverse-fwmark route and the existing dialer hook.
const zeptunRouteMark uint32 = 0x2022

func nativeRouteConfig(o option.TunInboundOptions)(map[string]any,error){
 r:=map[string]any{"auto_route":o.AutoRoute,"auto_redirect":false}
 if !o.AutoRoute {
  if o.StrictRoute||o.IPRoute2TableIndex!=0||o.IPRoute2RuleIndex!=0||len(o.RouteAddress)+len(o.RouteExcludeAddress)+len(o.IncludeInterface)+len(o.ExcludeInterface)+len(o.IncludeUID)+len(o.ExcludeUID)+len(o.IncludeUIDRange)+len(o.ExcludeUIDRange)>0 {
   return nil,errors.New("Zeptun route filters require auto_route")
  }
  return r,nil
 }
 // Do not touch the kernel's main/local/default routing tables.
 table:=o.IPRoute2TableIndex;if table==0{table=2022}
 priority:=o.IPRoute2RuleIndex;if priority==0{priority=9000}
 if table<1||uint64(table)>uint64(^uint32(0))||table>=252&&table<=255{return nil,errors.New("Zeptun invalid or reserved routing table")}
 // Zeptun owns a contiguous range of rule priorities. Keep it away
 // from the kernel local/main/default rules.
 if priority<1||priority>32000{return nil,errors.New("Zeptun invalid routing rule priority")}
 r["table"]=table;r["rule_priority"]=priority;r["fwmark"]=zeptunRouteMark;r["strict"]=o.StrictRoute
 prefixes:=func(ps []netip.Prefix)[]string{out:=make([]string,0,len(ps));for _,p:=range ps{out=append(out,p.Masked().String())};return out}
 r["include"]=prefixes(o.RouteAddress);r["exclude"]=prefixes(o.RouteExcludeAddress)
 r["include_interface"]=append([]string{},o.IncludeInterface...);r["exclude_interface"]=append([]string{},o.ExcludeInterface...)
 uidList:=func(ids []uint32, ranges []string)([]string,error){
  out:=make([]string,0,len(ids)+len(ranges))
  for _,id:=range ids{out=append(out,strconv.FormatUint(uint64(id),10))}
  for _,v:=range ranges{
   parts:=strings.FieldsFunc(v,func(r rune)bool{return r==':'||r=='-'})
   if len(parts)!=2||v!=parts[0]+":"+parts[1]&&v!=parts[0]+"-"+parts[1]{return nil,fmt.Errorf("Zeptun invalid UID range %q",v)}
   a,e:=strconv.ParseUint(parts[0],10,32);if e!=nil{return nil,e}
   b,e:=strconv.ParseUint(parts[1],10,32);if e!=nil||b<a{return nil,fmt.Errorf("Zeptun invalid UID range %q",v)}
   out=append(out,fmt.Sprintf("%d-%d",a,b))
  }
  return out,nil
 }
 inc,err:=uidList(o.IncludeUID,o.IncludeUIDRange);if err!=nil{return nil,err}
 exc,err:=uidList(o.ExcludeUID,o.ExcludeUIDRange);if err!=nil{return nil,err}
 r["include_uid"]=inc;r["exclude_uid"]=exc
 return r,nil
}

func(t *Inbound) Start(stage adapter.StartStage,scope *adapter.Scope)error{
 if stage!=adapter.StartStatePostStart{return nil}
 p:=NewRouterProvider(scope.Context(),t.router,t.Tag(),t.workers)
 var provider TransportProvider=p
 config:=t.config
 fd:=-1
 if t.platform!=nil{
  var err error
  fd,err=t.platform.OpenNativeTunFD(t.platformOptions)
  if err!=nil{p.Stop();return err}
  if fd<0{p.Stop();return errors.New("Zeptun: invalid VPN descriptor")}
  var doc map[string]any
  if err=json.Unmarshal(config,&doc);err!=nil{_ = syscall.Close(fd);p.Stop();return err}
  doc["tun"].(map[string]any)["fd"]=fd
  config,err=json.Marshal(doc)
  if err!=nil{_ = syscall.Close(fd);p.Stop();return err}
  provider=&protectedRouterProvider{RouterProvider:p,platform:t.platform}
 }
 engine,err:=StartProvider(config,provider)
 if err!=nil{if fd>=0{_ = syscall.Close(fd)};p.Stop();return err}
 p.RunWake(engine)
 scope.Add(func()error{
  p.Stop();p.JoinWake()
  err:=engine.Close()
  // Zeptun's external FD queue does not own the platform duplicate.
  if fd>=0{err=errors.Join(err,syscall.Close(fd))}
  return err
 })
 t.logger.Info("native Zeptun TUN started (Router compatibility bridge)")
 return nil
}
var _ adapter.Inbound=(*Inbound)(nil)
