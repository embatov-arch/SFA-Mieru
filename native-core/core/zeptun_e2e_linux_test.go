//go:build linux && cgo && with_zeptun && with_zeptun_native && with_ngtcp2

package core

import (
 "bytes"
 "encoding/json"
 "fmt"
 "io"
 "net"
 "os"
 "os/exec"
 "path/filepath"
 "testing"
 "time"
)

// Run only in fresh, isolated network namespaces from the CI script.
// No host routes or running services are touched.
func TestZeptunNetworkServer(t *testing.T){
 if os.Getenv("MIRZA_ZEPTUN_ROLE")!="server"{t.Skip("requires isolated E2E namespace")}
 target:="198.19.0.2:5201"
 listener,e:=net.Listen("tcp",target);if e!=nil{t.Fatal(e)};defer listener.Close()
 pc,e:=net.ListenPacket("udp",target);if e!=nil{t.Fatal(e)};defer pc.Close()
 go func(){for{c,err:=listener.Accept();if err!=nil{return};go func(){defer c.Close();_,_=io.Copy(c,c)}()}}()
 go func(){b:=make([]byte,65535);for{
  n,a,err:=pc.ReadFrom(b);if err!=nil{return}
  fmt.Fprintf(os.Stderr,"UDP_TRACE echo.recv len=%d\n",n)
  sent,err:=pc.WriteTo(b[:n],a)
  fmt.Fprintf(os.Stderr,"UDP_TRACE echo.send len=%d err=%v\n",sent,err)
 }}()
 dir:=os.Getenv("MIRZA_ZEPTUN_TEST_DIR")
 config:=map[string]any{
  "log":map[string]any{"level":"debug"},
  "inbounds":[]any{map[string]any{"type":"hysteria2","tag":"hy-server","listen":"198.18.1.2","listen_port":5443,
    "users":[]any{map[string]any{"name":"test","password":"test-password"}},
    "tls":map[string]any{"enabled":true,"alpn":[]string{"h3"},"certificate_path":filepath.Join(dir,"cert.pem"),"key_path":filepath.Join(dir,"key.pem")}}},
  "outbounds":[]any{map[string]any{"type":"direct","tag":"direct"}},
  "route":map[string]any{"final":"direct"},
 }
 config["inbounds"]=append(config["inbounds"].([]any),map[string]any{
  "type":"tuic","tag":"tuic-server","listen":"198.18.1.2","listen_port":5444,
  "users":[]any{map[string]any{"name":"test","password":"test-password","uuid":"12345678-1234-4321-8123-123456789abc"}},
  "tls":map[string]any{"enabled":true,"alpn":[]string{"h3"},"certificate_path":filepath.Join(dir,"cert.pem"),"key_path":filepath.Join(dir,"key.pem")}})
 b,e:=json.Marshal(config);if e!=nil{t.Fatal(e)}
 c:=NewCore();if e=c.Start(b);e!=nil{t.Fatal(e)};defer c.Stop()
 inbound,ok:=c.GetInstance().Inbound().Get("hy-server");if !ok{t.Fatal("missing Hysteria2 inbound")}
 native,ok:=inbound.(interface{NativeServerActive()bool});if !ok||!native.NativeServerActive(){t.Fatalf("native Hysteria2 listener inactive: %T",inbound)}
 fmt.Fprintln(os.Stderr,"NATIVE_HY2_ACTIVE=1")
 tuic,ok:=c.GetInstance().Inbound().Get("tuic-server");if !ok{t.Fatal("missing TUIC inbound")}
 native,ok=tuic.(interface{NativeServerActive()bool});if !ok||!native.NativeServerActive(){t.Fatalf("native TUIC listener inactive: %T",tuic)}
 fmt.Fprintln(os.Stderr,"NATIVE_TUIC_ACTIVE=1")
 if e=os.WriteFile(filepath.Join(dir,"ready"),[]byte("ready"),0600);e!=nil{t.Fatal(e)}
 // The driver ends the isolated server after the client exits.
 time.Sleep(90*time.Second)
}
func TestZeptunNetworkClient(t *testing.T){
 if os.Getenv("MIRZA_ZEPTUN_ROLE")!="client"{t.Skip("requires isolated E2E namespace")}
 dir:=os.Getenv("MIRZA_ZEPTUN_TEST_DIR")
 for _,outbound:=range []string{"direct","hy2","tuic-native","tuic-quic"}{t.Run(outbound,func(t *testing.T){
  outbounds:=[]any{map[string]any{"type":"direct","tag":"direct","routing_mark":4660}}
  if outbound=="hy2"{outbounds=append(outbounds,map[string]any{
    "type":"hysteria2","tag":"hy2","server":"198.18.1.2","server_port":5443,
    "password":"test-password","disable_chrome_parrot":true,
    "tls":map[string]any{"enabled":true,"server_name":"t.example.com","alpn":[]string{"h3"},"certificate_path":filepath.Join(dir,"cert.pem")},
   })}
  if outbound=="tuic-native"||outbound=="tuic-quic"{
   outbounds=append(outbounds,map[string]any{
    "type":"tuic","tag":outbound,"server":"198.18.1.2","server_port":5444,
    "password":"test-password","uuid":"12345678-1234-4321-8123-123456789abc","udp_relay_mode":outbound[5:],
    "tls":map[string]any{"enabled":true,"server_name":"t.example.com","alpn":[]string{"h3"},"certificate_path":filepath.Join(dir,"cert.pem")}})
  }
  b,e:=json.Marshal(map[string]any{
   "log":map[string]any{"level":"debug"},
   "inbounds":[]any{map[string]any{"type":"tun","tag":"tun-in","interface_name":"btun","address":[]string{"198.18.2.1/30"},"mtu":9000,"dns_mode":"disabled"}},
   "outbounds":outbounds,"route":map[string]any{"final":outbound},
  });if e!=nil{t.Fatal(e)}
  c:=NewCore();if e=c.Start(b);e!=nil{t.Fatal(e)};defer c.Stop()
  if out,e:=exec.Command("ip","route","replace","198.19.0.2/32","dev","btun").CombinedOutput();e!=nil{t.Fatalf("route: %v %s",e,out)}
  // Both directions, 1200-byte and jumbo datagrams; TCP half-close.
  conn,e:=net.DialTimeout("tcp","198.19.0.2:5201",8*time.Second);if e!=nil{t.Fatal(e)}
  defer conn.Close()
  if e=conn.SetDeadline(time.Now().Add(10*time.Second));e!=nil{t.Fatal(e)}
  data:=bytes.Repeat([]byte("Zeptun native stream "),4096)
  done:=make(chan error,1)
  go func(){_,e:=conn.Write(data);if e==nil{e=conn.(*net.TCPConn).CloseWrite()};done<-e}()
  reply,e:=io.ReadAll(conn);if e!=nil{t.Fatal(e)}
  if e=<-done;e!=nil{t.Fatal(e)};if !bytes.Equal(reply,data){t.Fatalf("TCP mismatch %d/%d",len(reply),len(data))}
  udp,e:=net.DialTimeout("udp","198.19.0.2:5201",3*time.Second);if e!=nil{t.Fatal(e)};defer udp.Close()
  if e=udp.SetDeadline(time.Now().Add(10*time.Second));e!=nil{t.Fatal(e)}
  for _,n:=range []int{1200,4096,4097,8500}{
   payload:=bytes.Repeat([]byte{byte(n)},n)
   sent,err:=udp.Write(payload);if err!=nil{t.Fatal(err)}
   fmt.Fprintf(os.Stderr,"UDP_TRACE client.send len=%d requested=%d\n",sent,n)
   dst:=make([]byte,65535);got,e:=udp.Read(dst);if e!=nil{t.Fatalf("UDP %d bytes: %v",n,e)}
   fmt.Fprintf(os.Stderr,"UDP_TRACE client.recv len=%d expected=%d\n",got,n)
   if !bytes.Equal(payload,dst[:got]){t.Fatalf("UDP mismatch %d/%d",got,n)}
  }
 })}
}
