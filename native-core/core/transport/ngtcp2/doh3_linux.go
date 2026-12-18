//go:build linux && cgo && with_ngtcp2

package transport

/*
#include <stdlib.h>
#include <ngtcp2/ngtcp2.h>
#include "engine.h"
*/
import "C"

import (
    "context"
    "encoding/base64"
    "errors"
    "net/url"
    "os"
    "strings"
    "unsafe"
)

// DialDoH3 uses the same native QUIC event loop and TLS verification as DoQ.
func DialDoH3(ctx context.Context, file *os.File, ca, host string) (*EventConn,error) {
    raw,err:=newFileWithH3Mode(file,ca,host,"h3",BBR,"",false,0,0,3)
    if err!=nil{return nil,err}
    return dialEventRaw(ctx,raw)
}

// ExchangeDoH3 multiplexes a DNS message on an independently owned HTTP/3
// stream. Only DNS wire bytes cross the Go/C boundary.
func(c *EventConn) ExchangeDoH3(ctx context.Context, authority,path,method string,wire []byte)([]byte,error){
    if len(wire)<12||len(wire)>65535||authority==""||strings.ContainsAny(authority+path,"\x00\r\n"){
        return nil,errors.New("invalid native DoH3 request")
    }
    u,err:=url.ParseRequestURI(path)
    if err!=nil||u.Host!=""||!strings.HasPrefix(path,"/"){return nil,errors.New("invalid native DoH3 path")}
    post:=method=="POST"
    if !post{
        if method!="GET"{return nil,errors.New("native DoH3 requires GET or POST")}
        q:=u.Query();q.Set("dns",base64.RawURLEncoding.EncodeToString(wire));u.RawQuery=q.Encode()
        path=u.RequestURI();wire=nil
    }
    a,p:=C.CString(authority),C.CString(path)
    defer C.free(unsafe.Pointer(a));defer C.free(unsafe.Pointer(p))
    c.mu.Lock();defer c.mu.Unlock()
    var id C.int64_t
    var usePost C.int
    if post{usePost=1}
    for{
        if err=c.stateLocked(ctx);err!=nil{return nil,err}
        id=C.mq_doh_start(c.raw.engine,a,p,usePost,ptr(wire),C.size_t(len(wire)))
        if id>=0{c.signalLocked();break}
        if id!=C.int64_t(C.NGTCP2_ERR_STREAM_ID_BLOCKED){return nil,errors.New("native DoH3 stream open failed")}
        if err=c.waitLocked(ctx);err!=nil{return nil,err}
    }
    success:=false
    defer func(){
        if c.stateLocked(context.Background())==nil{
            if success{_ = C.mq_finish(c.raw.engine,id)}else{_ = C.mq_doh_cancel(c.raw.engine,id)}
            c.signalLocked();c.cond.Broadcast()
        }
    }()
    for{
        if err=c.stateLocked(ctx);err!=nil{return nil,err}
        n:=int(C.mq_doh_result(c.raw.engine,id))
        if n<0{return nil,errors.New("native DoH3 invalid HTTP status, content type or body")}
        if n>0{
            reply:=make([]byte,n)
            if int(C.mq_read(c.raw.engine,id,ptr(reply),C.size_t(n)))!=n{return nil,errors.New("native DoH3 incomplete response")}
            success=true
            return reply,nil
        }
        if err=c.waitLocked(ctx);err!=nil{return nil,err}
    }
}
