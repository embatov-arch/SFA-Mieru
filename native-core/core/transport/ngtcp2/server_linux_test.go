//go:build linux && cgo && with_ngtcp2

package transport

import (
 "bytes"
 "context"
 "crypto/ecdsa"
 "crypto/elliptic"
 "crypto/rand"
 "crypto/x509"
 "encoding/pem"
 "errors"
 "fmt"
 "io"
 "math/big"
 "net"
 "os"
 "path/filepath"
 "testing"
 "time"
 "sync"
)

// Both ends use the same C engine. The fixture supplies authentication and
// echoes application bytes; no legacy server or proxy implementation.
func TestNativeHysteria2ServerJumbo(t *testing.T){
 for _,mode:=range []string{"plain","salamander","gecko"}{
  t.Run(mode,func(t *testing.T){testNativeHysteria2Server(t,mode)})
 }
}

// A test-only UDP forwarding port simulates a second advertised server port
// and its NAT mapping. The production server continues to use one socket.
func testHopPort(t *testing.T,target *net.UDPAddr)(*net.UDPAddr,func()){
 return testPacketRelay(t,target,0)
}
func testPacketRelay(t *testing.T,target *net.UDPAddr,dropEvery int)(*net.UDPAddr,func()){
 t.Helper()
 var sent,dropped [2]int
 front,err:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if err!=nil{t.Fatal(err)}
 up,err:=net.DialUDP("udp4",nil,target);if err!=nil{front.Close();t.Fatal(err)}
 var mu sync.Mutex
 var peer *net.UDPAddr
 var wg sync.WaitGroup;wg.Add(2)
 go func(){defer wg.Done();var b [65536]byte;for{
  n,a,e:=front.ReadFromUDP(b[:]);if e!=nil{return}
  sent[0]++
  if dropEvery>0&&sent[0]%dropEvery==0{dropped[0]++;continue}
  mu.Lock();peer=a;mu.Unlock()
  if _,e=up.Write(b[:n]);e!=nil{return}
 }}()
 go func(){defer wg.Done();var b [65536]byte;for{
  n,e:=up.Read(b[:]);if e!=nil{return}
  sent[1]++
  if dropEvery>0&&sent[1]%dropEvery==0{dropped[1]++;continue}
  mu.Lock();a:=peer;mu.Unlock()
  if a!=nil{if _,e=front.WriteToUDP(b[:n],a);e!=nil{return}}
 }}()
 return front.LocalAddr().(*net.UDPAddr),func(){front.Close();up.Close();wg.Wait()
  if dropEvery>0{
   t.Logf("UDP packets per direction %v, dropped %v",sent,dropped)
   if dropped[0]==0||dropped[1]==0{t.Error("expected packet loss in both directions")}
  }
 }
}
func testNativeHysteria2Server(t *testing.T,mode string){
 obfs:="";if mode!="plain"{obfs="test-obfs-secret"}
 gecko:=mode=="gecko"
 brutal:=mode!="plain"
 const serverTX=uint64(10000000)
 const serverRX=uint64(20000000)
 const clientRX=uint64(30000000)

 key,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
 cert:=&x509.Certificate{SerialNumber:big.NewInt(1),DNSNames:[]string{"native.test"},IPAddresses:[]net.IP{net.IPv4(127,0,0,1)},NotBefore:time.Now().Add(-time.Hour),NotAfter:time.Now().Add(time.Hour),KeyUsage:x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},IsCA:true,BasicConstraintsValid:true}
 der,err:=x509.CreateCertificate(rand.Reader,cert,cert,&key.PublicKey,key);if err!=nil{t.Fatal(err)}
 keyDER,err:=x509.MarshalPKCS8PrivateKey(key);if err!=nil{t.Fatal(err)}
 certPath,keyPath:=filepath.Join(t.TempDir(),"cert.pem"),filepath.Join(t.TempDir(),"key.pem")
 if err=os.WriteFile(certPath,pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:der}),0600);err!=nil{t.Fatal(err)}
 if err=os.WriteFile(keyPath,pem.EncodeToMemory(&pem.Block{Type:"PRIVATE KEY",Bytes:keyDER}),0600);err!=nil{t.Fatal(err)}
 socket,err:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if err!=nil{t.Fatal(err)}
 defer socket.Close()
 fd,err:=socket.File();if err!=nil{t.Fatal(err)}
 server,err:=NewServerListener(fd,certPath,keyPath,8,32*1024*1024);if err!=nil{t.Fatal(err)}
 var opts Options;profile:="conservative";if gecko{profile="aggressive"}
 if err=opts.SetBBRProfile(profile);err!=nil{t.Fatal(err)}
 if err=server.ConfigureOptions(opts);err!=nil{server.Close();t.Fatal(err)}
 if obfs!=""{if err=server.ConfigureObfs(obfs,gecko,512,1200);err!=nil{server.Close();t.Fatal(err)}}
 ctx,cancel:=context.WithTimeout(context.Background(),25*time.Second)
 type stream struct{request ServerTCPRequest;accepted bool}
 type state struct{streams map[int64]*stream;rasm map[uint32]*Hysteria2Reassembly;seq uint16}
 states:=map[uint64]*state{}
 done:=make(chan error,1)
 go func(){
  defer server.Close()
  defer func(){for _,st:=range states{for _,r:=range st.rasm{r.Close()}}}()
  for ctx.Err()==nil{
   if _,e:=server.Step();e!=nil{done<-e;return}
   if e:=server.Visit(func(s ServerSession)error{
    pass,pending,e:=s.AuthRequest()
    if pending {
     allow:=e==nil&&pass=="test-secret"
     var tx,rx uint64;if brutal{tx=serverTX;rx=serverRX}
     if e=s.ReplyAuth(allow,true,tx,rx,!brutal);e!=nil{return e}
     if allow{
      want:=uint64(0);if brutal{want=serverTX}
      if s.BrutalRate()!=want{return fmt.Errorf("server Brutal rate %d want %d",s.BrutalRate(),want)}
     }
    }
    if !pending&&e!=nil{return e}
    st:=states[s.ID()];if st==nil{st=&state{streams:map[int64]*stream{},rasm:map[uint32]*Hysteria2Reassembly{}};states[s.ID()]=st}
    for {id,ok,e:=s.NextStream();if e!=nil{return e};if !ok{break};st.streams[id]=&stream{}}
    for id,v:=range st.streams{
     if !v.accepted{
      addr,ready,e:=s.ReadRequest(id,&v.request);if e!=nil{return e};if !ready{continue}
      if addr!="192.0.2.1:443"{return fmt.Errorf("wrong TCP destination %s",addr)}
      ok,e:=s.ReplyTCP(id,true,"");if e!=nil{return e};if !ok{return errors.New("fixture response backpressure")};v.accepted=true
     }
     var b [16384]byte
     n,e:=s.Read(id,b[:]);if e!=nil&&e!=io.EOF{return e}
     if n>0 {ok,e:=s.Write(id,b[:n],false);if e!=nil{return e};if !ok{return errors.New("fixture TCP backpressure")}}
     if e==io.EOF {if e=s.Finish(id);e!=nil{return e};delete(st.streams,id)}
    }
    for{
     var b [2048]byte;n,e:=s.ReceiveDatagram(b[:]);if e!=nil{return e};if n==0{break}
     p,e:=ParseHysteria2Datagram(b[:n]);if e!=nil{return e}
     data:=p.Data
     if p.Count>1{
      ras:=st.rasm[p.ID];if ras==nil{ras=&Hysteria2Reassembly{};st.rasm[p.ID]=ras}
      var ready bool;data,ready=ras.Feed(b[:n],uint64(time.Now().UnixMilli()));if !ready{continue}
     }
     st.seq++;if st.seq==0{st.seq++}
     ok,e:=s.SendHysteria2(p.ID,st.seq,p.Address,data);if e!=nil{return e};if !ok{return errors.New("fixture UDP backpressure")}
    }
    return nil
   });e!=nil{done<-e;return}
   // Only the test fixture uses a short sleep; real owner can poll WaitState.
   time.Sleep(time.Millisecond)
  }
  done<-nil
 }()
 defer func(){cancel();if e:=<-done;e!=nil{t.Error(e)}}()
 dial:=func(password string)(*EventConn,error){
  udp,e:=net.DialUDP("udp4",nil,socket.LocalAddr().(*net.UDPAddr));if e!=nil{return nil,e}
  file,e:=ConnectedUDPFile(udp);_ = udp.Close();if e!=nil{return nil,e}
  serverName:="native.test";if gecko{serverName="127.0.0.1"}
  c,e:=DialEventFileWithMode(ctx,file,certPath,serverName,"h3",BBR,obfs,gecko,512,1200,true)
  if e!=nil{return nil,e}
  var tx,rx uint64;if brutal{tx=serverRX*2;rx=clientRX}
  ok,e:=c.AuthenticateHysteria2(ctx,password,tx,rx,false)
  if e!=nil||!ok{c.Close();if e==nil{e=errors.New("UDP not enabled")};return nil,e}
  return c,nil
 }
 // Auth failure must not grant access. Then two authenticated connections
 // on the same UDP port, with identical Hysteria2 UDP session IDs.
 if bad,e:=dial("bad-secret");e==nil{bad.Close();t.Fatal("invalid password accepted")}
 for client:=0;client<2;client++{
  c,e:=dial("test-secret");if e!=nil{t.Fatal(e)}
  defer c.Close()
  id,e:=c.Open(ctx,false);if e!=nil{t.Fatal(e)}
  request,e:=Hysteria2TCPRequest("192.0.2.1",443);if e!=nil{t.Fatal(e)}
  if _,e=c.Write(ctx,id,request);e!=nil{t.Fatal(e)}
  if e=c.WaitHysteria2Response(ctx,id);e!=nil{t.Fatal(e)}
  payload:=[]byte("native server TCP")
  if _,e=c.Write(ctx,id,payload);e!=nil{t.Fatal(e)}
  got:=make([]byte,len(payload));if _,e=io.ReadFull(ContextStream{Conn:c,ID:id,Context:ctx},got);e!=nil||!bytes.Equal(got,payload){t.Fatalf("TCP echo: %v",e)}
  // Hop to a different destination UDP port while the same TCP stream
  // is alive. The forwarder gives the native server a different source
  // address/port, exactly the rebinding a redirected hop may produce.
  alternate,closeHop:=testHopPort(t,socket.LocalAddr().(*net.UDPAddr))
  defer closeHop()
  hop,e:=net.DialUDP("udp4",nil,alternate);if e!=nil{t.Fatal(e)}
  hopFD,e:=ConnectedUDPFile(hop);_ = hop.Close();if e!=nil{t.Fatal(e)}
  if e=c.RotateSocket(hopFD);e!=nil{t.Fatal(e)}
  payload=[]byte("same QUIC stream after hop")
  if _,e=c.Write(ctx,id,payload);e!=nil{t.Fatal(e)}
  got=make([]byte,len(payload));if _,e=io.ReadFull(ContextStream{Conn:c,ID:id,Context:ctx},got);e!=nil||!bytes.Equal(got,payload){t.Fatalf("TCP after hop: %v",e)}
  if e=c.CloseWrite(ctx,id);e!=nil{t.Fatal(e)}
  for i,size:=range []int{1200,4096,4097,8500,65507}{
   wire:=make([]byte,size);for j:=range wire{wire[j]=byte(client+j*31)}
   if e=c.SendHysteria2Datagram(ctx,7,uint16(i+1),"192.0.2.1:443",wire);e!=nil{t.Fatal(e)}
   var ras Hysteria2Reassembly
   for{
    var frame [2048]byte;n,e:=c.ReceiveDatagram(ctx,frame[:]);if e!=nil{ras.Close();t.Fatal(e)}
    p,e:=ParseHysteria2Datagram(frame[:n]);if e!=nil{ras.Close();t.Fatal(e)}
    data:=p.Data
    if p.Count>1{var ready bool;data,ready=ras.Feed(frame[:n],uint64(time.Now().UnixMilli()));if !ready{continue}}
    ras.Close();if p.ID!=7||!bytes.Equal(data,wire){t.Fatalf("native UDP length %d/%d",len(data),size)};break
   }
  }
 }
}
