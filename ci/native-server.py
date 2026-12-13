#!/usr/bin/env python3
"""Use native MirzaQUIC on BOTH sides of the UDP saturation experiment.
Applied after direct-path.py, to the disposable sing-box checkout only.
This experimental inbound accepts authenticated TUIC DATAGRAM and control
streams. TCP CONNECT and UDP-over-STREAM are not implemented here: fail closed.
"""
import pathlib, subprocess as sp
ROOT=pathlib.Path(__file__).resolve().parent.parent
P=ROOT/'sing-box/protocol/tuic'
files={}
def get(p):return files.get(p,p.read_text())
def edit(p,a,b,n=1):
    s=get(p);assert s.count(a)==n,(str(p),a,s.count(a),n);files[p]=s.replace(a,b)
# Do not instantiate the original sing-quic service at all. Retain the real
# listener, TLS configuration, auth user metadata and router in Inbound.
p=P/'inbound.go'
edit(p,'\tqtls "github.com/sagernet/sing-quic"\n','')
edit(p,'\t"github.com/sagernet/sing-quic/tuic"\n','')
edit(p,'server       *tuic.Service[int]','server       *mirzaNativeService')
s=get(p);a=s.index('\tvar udpTimeout time.Duration\n');b=s.index('\tvar userList []int\n',a)
files[p]=s[:a]+'''    service, err := newMirzaNativeService(ctx,inbound,options.CongestionControl,time.Duration(options.AuthTimeout),options.ZeroRTTHandshake)
    if err!=nil{return nil,err}
'''+s[b:]
# Reuse the same association, packetizer, fragment store, direct pipe and
# underlying native writer as the client. No duplicate TUIC packet format.
p=P/'mirza_session.go'
edit(p,'type mirzaSession struct {\n','type mirzaSession struct {\n\tserverWriter *mq.BatchWriter\n\tserverGate chan struct{}\n')
files[p]=get(p)+'''
func(s *mirzaSession) writePacketBatch(ctx context.Context,p []mq.Packet)(mq.WriteResult,error){
    if s.serverWriter==nil{return s.conn.WriteBatch(ctx,p)}
    select{case s.serverGate<-struct{}{}:case <-ctx.Done():return mq.WriteResult{},ctx.Err()}
    defer func(){<-s.serverGate}()
    return s.serverWriter.WriteBatch(ctx,p)
}
'''
p=P/'mirza_packet.go'
edit(p,'p.s.conn.WriteBatch(ctx,','p.s.writePacketBatch(ctx,',2)
edit(p,'delete(p.s.packets, p.id)\n\t\tp.s.mu.Unlock()\n\t\tif p.s.active() {','if p.s.packets[p.id]==p{delete(p.s.packets,p.id)}\n\t\tp.s.mu.Unlock()\n        if p.s.serverWriter!=nil{return}\n\t\tif p.s.active() {')
p=P/'mirza_direct.go'
edit(p,'fmt.Fprintln(os.Stderr, "MQDIRECT source=client-mirza attached=1")','''if p.s.serverWriter!=nil{fmt.Fprintln(os.Stderr,"MQDIRECT source=server-mirza attached=1")}else{fmt.Fprintln(os.Stderr,"MQDIRECT source=client-mirza attached=1")}''')
p=P/'mirza_native_server.go'
assert not p.exists()
files[p]=r'''//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package tuic

import (
    "context"
    "crypto/subtle"
    "crypto/tls"
    "encoding/binary"
    "errors"
    "fmt"
    "math/rand/v2"
    "net"
    "os"
    "time"

    "github.com/sagernet/sing/common/auth"
    M "github.com/sagernet/sing/common/metadata"
    "mirzaquic/purego/congestion"
    "mirzaquic/purego/handshake"
    "mirzaquic/purego/stream"
    "mirzaquic/purego/transport"
    mq "mirzaquic/purego/tuicbridge"
    "mirzaquic/purego/tuicwire"
)

type mirzaNativeUser struct{ index int; password string }

type mirzaNativeService struct {
    ctx context.Context
    inbound *Inbound
    users map[[16]byte]mirzaNativeUser
    cc congestion.Algorithm
    authTimeout time.Duration
    loop *transport.Loop
    done chan struct{}
}

func newMirzaNativeService(ctx context.Context,h *Inbound,cc string,timeout time.Duration,early bool)(*mirzaNativeService,error){
    if early{return nil,errors.New("native TUIC saturation inbound: 0-RTT unsupported")}
    alg:=congestion.BBRAlgorithm
    switch cc{case "","bbr":case "cubic":alg=congestion.CubicAlgorithm;case "new_reno":alg=congestion.RenoAlgorithm;default:return nil,errors.New("unknown congestion controller")}
    if timeout<=0{timeout=3*time.Second}
    return &mirzaNativeService{ctx:ctx,inbound:h,cc:alg,authTimeout:timeout},nil
}
func(s *mirzaNativeService) UpdateUsers(indices []int,ids [][16]byte,passwords []string){
    s.users=make(map[[16]byte]mirzaNativeUser,len(ids))
    for i,id:=range ids{s.users[id]=mirzaNativeUser{indices[i],passwords[i]}}
}
func(s *mirzaNativeService) Start(conn net.PacketConn)error{
    socket,ok:=conn.(*net.UDPConn);if !ok{return errors.New("MirzaQUIC requires original UDP listener")}
    tc,e:=s.inbound.tlsConfig.STDConfig();if e!=nil{return e};tc=tc.Clone()
    tc.MinVersion=tls.VersionTLS13
    if len(tc.NextProtos)==0{tc.NextProtos=[]string{"h3"}}
    const budget=384*1024*1024
    cfg:=transport.EstablishSettings{TLS:tc,Congestion:congestion.Settings{Algorithm:s.cc,Payload:1452,RTT:100*time.Millisecond,Random:rand.Uint32N},InitialRTT:100*time.Millisecond,Timeout:15*time.Second,MTU:1452,AckRanges:128,CryptoWindow:65536,CryptoBudget:stream.NewBudget(1<<20),TXBudget:stream.NewBudget(budget),RXBudget:stream.NewBudget(budget),GSO:true,GRO:true}
    for _,kv:=range [][2]uint64{{handshake.InitialMaxData,64<<20},{handshake.InitialMaxStreamDataBidiLocal,4<<20},{handshake.InitialMaxStreamDataBidiRemote,4<<20},{handshake.InitialMaxStreamDataUni,65536},{handshake.InitialMaxStreamsBidi,256},{handshake.InitialMaxStreamsUni,256},{handshake.MaxUDPPayloadSize,1452},{handshake.MaxDatagramFrameSize,65535},{handshake.MaxAckDelay,25},{handshake.MaxIdleTimeout,60000}}{
        v,err:=handshake.UintParameter(kv[0],kv[1]);if err!=nil{return err};cfg.Parameters=append(cfg.Parameters,v)
    }
    origin:=time.Now()
    l,e:=transport.NewServerLoop(socket,transport.ServerSettings{Establish:cfg,MaxConnections:256,Accepted:s.accept},func()time.Duration{return time.Since(origin)})
    if e!=nil{return e};s.loop=l;s.done=make(chan struct{})
    fmt.Fprintln(os.Stderr,"MIRZAQUIC_NATIVE_SERVER=OK")
    go func(){defer close(s.done);if e:=l.Run(s.ctx,transport.LoopHooks{});e!=nil&&!errors.Is(e,context.Canceled){fmt.Fprintln(os.Stderr,"MIRZAQUIC_NATIVE_SERVER_STOP",e)}}()
    return nil
}
func(s *mirzaNativeService) Close()error{
    if s.loop==nil{return nil};e:=s.loop.Close();<-s.done;return e
}

// Native auth uses precisely the TUIC v5 TLS exporter; only authenticated
// associations may enter the real sing-box router. State below is owner-local.
func(s *mirzaNativeService) authenticate(info *transport.HandshakeInfo,b []byte)(int,error){
    if len(b)!=50||b[0]!=5||b[1]!=0{return 0,errors.New("invalid TUIC authentication command")}
    var id [16]byte;copy(id[:],b[2:18]);u,ok:=s.users[id];if !ok{return 0,errors.New("unknown TUIC user")}
    token,e:=info.TLS.ExportKeyingMaterial(string(id[:]),[]byte(u.password),32);if e!=nil{return 0,e};defer clear(token)
    if subtle.ConstantTimeCompare(token,b[18:50])!=1{return 0,errors.New("invalid TUIC token")}
    return u.index,nil
}
func(s *mirzaNativeService) accept(info transport.HandshakeInfo,h *transport.SharedSession)(transport.SessionCallbacks,transport.LoopHooks,error){
    ctx,cancel:=context.WithCancel(s.ctx)
    writer:=mq.NewBatchWriter();if e:=writer.Bind(h.Wake);e!=nil{cancel();return transport.SessionCallbacks{},transport.LoopHooks{},e}
    session:=&mirzaSession{ctx:ctx,cancel:cancel,owner:&mirzaClient{udpBudget:24<<20},packets:make(map[uint16]*mirzaPacketConn),serverWriter:writer,serverGate:make(chan struct{},1)}
    peer:=M.SocksaddrFromNetIP(info.Peer)
    var authenticated bool
    var user int
    var failure error
    var release []uint64
    controls:=make(map[uint64][]byte)
    timeout:=time.AfterFunc(s.authTimeout,func(){_ = h.Close()})
    callback:=transport.SessionCallbacks{
        Data:func(id uint64,b []byte){
            if failure!=nil{return}
            if id&3!=2{failure=errors.New("native UDP experiment does not accept TCP CONNECT");return}
            if _,ok:=controls[id];!ok&&len(controls)>=32{failure=errors.New("too many pending TUIC commands");return}
            x:=controls[id];if len(b)>50-len(x){failure=errors.New("oversized TUIC control command");return};controls[id]=append(x,b...)
        },
        FIN:func(id uint64){
            if failure!=nil{return};b:=controls[id];delete(controls,id);defer clear(b)
            if len(b)<2||b[0]!=5{failure=errors.New("invalid TUIC control stream");return}
            switch b[1]{
            case 0:
                if authenticated{failure=errors.New("duplicate TUIC authentication");return}
                u,e:=s.authenticate(&info,b);if e!=nil{failure=e;return};user=u;authenticated=true;timeout.Stop();fmt.Fprintln(os.Stderr,"MIRZAQUIC_NATIVE_AUTH=OK")
            case 3:
                if !authenticated||len(b)!=4{failure=errors.New("invalid TUIC dissociate");return}
                association:=binary.BigEndian.Uint16(b[2:4]);session.mu.Lock();p:=session.packets[association];delete(session.packets,association);session.mu.Unlock();if p!=nil{p.closeLocal()}
            default:failure=errors.New("unsupported TUIC control command in UDP experiment");return
            }
            release=append(release,id)
        },
        Reset:func(id,code uint64){delete(controls,id);failure=errors.New("TUIC control stream reset")},
        Datagram:func(b []byte){
            if !authenticated||failure!=nil{return}
            if len(b)==2&&b[0]==5&&b[1]==4{return}
            id,_,_,index,encoded,_,e:=tuicwire.Parse(b);if e!=nil{return}
            session.mu.Lock();p:=session.packets[id];created:=false
            var destination M.Socksaddr
            if p==nil{
                if index!=0{session.mu.Unlock();return};destination=mirzaDecodeAddress(encoded);if !destination.IsValid(){session.mu.Unlock();return}
                pctx,pcancel:=context.WithCancel(ctx)
                p=&mirzaPacketConn{s:session,id:id,ctx:pctx,cancel:pcancel,ready:make(chan struct{},1),fragments:make(map[uint16]*mirzaPacket)}
                session.packets[id]=p;created=true
            }
            session.mu.Unlock()
            p.input(b)
            if created{
                // Route/resolve/dial only on association creation, not in the
                // QUIC owner or on every packet. Existing direct handoff is
                // installed by the normal sing-box connection manager.
                go s.inbound.NewPacketConnectionEx(auth.ContextWithUser(p.ctx,user),p,peer,destination,func(error){_ = p.Close()})
            }
        },
        DatagramFlush:session.mqFlushDirect,
    }
    hooks:=transport.LoopHooks{
        Work:func(q *transport.Session,_ time.Duration)error{
            if failure!=nil{return failure};for _,id:=range release{if e:=q.Release(id);e!=nil{return e}};release=release[:0];return nil
        },
        Datagrams:writer.Datagrams,
        Closed:func(e error){
            timeout.Stop();writer.Closed(e);cancel();session.mu.Lock();packets:=session.packets;session.packets=nil;session.mu.Unlock()
            for _,p:=range packets{p.closeLocal()}
            fmt.Fprintf(os.Stderr,"MIRZAQUIC_NATIVE_SERVER_DROPS=%d\n",session.udpDrops.Load())
        },
    }
    return callback,hooks,nil
}
'''
for p,s in files.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,files)])
print('MIRZAQUIC_NATIVE_INBOUND_FILES='+str(len(files)),flush=True)
