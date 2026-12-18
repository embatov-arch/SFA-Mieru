//go:build linux && with_ngtcp2 && cgo

package transport

/*
#include <ngtcp2/ngtcp2.h>
#include <stdlib.h>
#include "engine.h"
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"strings"
	"unsafe"
)

// EventConn serializes native operations and waits on socket, native expiry
// or an application wakeup. No per-stream transport goroutine or tick.
// Calls must not use the underlying Conn directly after construction.
type EventConn struct {
	mu                sync.Mutex
	cond              *sync.Cond
	raw               *Conn
	wake              C.int
	sleeping, closing bool
	err               error
	done              chan struct{}
	rotation *socketRotation
}

type socketRotation struct {file *os.File;done chan error}

func DialEvent(ctx context.Context, sock *net.UDPConn, ca, host, alpn string, cc CongestionControl) (*EventConn, error) {
	raw, e := New(sock, ca, host, alpn, cc)
	if e != nil {
		return nil, e
	}
	return dialEventRaw(ctx, raw)
}

func DialEventFile(ctx context.Context, file *os.File, ca, host, alpn string, cc CongestionControl) (*EventConn, error) {
	raw, e := NewFile(file, ca, host, alpn, cc)
	if e != nil {
		return nil, e
	}
	return dialEventRaw(ctx, raw)
}
func DialEventFileWithSalamander(ctx context.Context,file *os.File,ca,host,alpn string,cc CongestionControl,password string)(*EventConn,error){
    raw,e:=NewFileWithSalamander(file,ca,host,alpn,cc,password)
    if e!=nil{return nil,e}
    return dialEventRaw(ctx,raw)
}
func DialEventFileWithObfs(ctx context.Context,file *os.File,ca,host,alpn string,cc CongestionControl,password string,gecko bool,minp,maxp int)(*EventConn,error){
    raw,e:=NewFileWithObfs(file,ca,host,alpn,cc,password,gecko,minp,maxp)
    if e!=nil{return nil,e}
    return dialEventRaw(ctx,raw)
}
func DialEventFileWithMode(ctx context.Context,file *os.File,ca,host,alpn string,cc CongestionControl,password string,gecko bool,minp,maxp int,http3 bool)(*EventConn,error){
    raw,err:=NewFileWithMode(file,ca,host,alpn,cc,password,gecko,minp,maxp,http3)
    if err!=nil{return nil,err}
    return dialEventRaw(ctx,raw)
}
func dialEventRaw(ctx context.Context, raw *Conn) (*EventConn, error) {
	var e error
	w := C.mq_wake_new()
	if w < 0 {
		raw.Close()
		return nil, errors.New("eventfd failed")
	}
	c := &EventConn{raw: raw, wake: w, done: make(chan struct{})}
	c.cond = sync.NewCond(&c.mu)
	go c.loop()
	c.mu.Lock()
	for !c.rawReadyLocked() {
		if e = c.waitLocked(ctx); e != nil {
			break
		}
	}
	c.mu.Unlock()
	if e != nil {
		c.Close()
		return nil, e
	}
	return c, nil
}
func (c *EventConn) rawReadyLocked() bool { return !c.closing && c.err == nil && c.raw.Ready() }
func (c *EventConn) stateLocked(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if c.err != nil {
		return c.err
	}
	if c.closing {
		return net.ErrClosed
	}
	return nil
}
func (c *EventConn) waitLocked(ctx context.Context) error {
	if e := c.stateLocked(ctx); e != nil {
		return e
	}
	// Only actual caller cancellation wakes this waiter; no periodic timer.
	stop := context.AfterFunc(ctx, func() { c.mu.Lock(); c.cond.Broadcast(); c.mu.Unlock() })
	c.cond.Wait()
	stop()
	return c.stateLocked(ctx)
}
func (c *EventConn) signalLocked() {
	if c.sleeping && C.mq_wake_signal(c.wake) != 0 {
		c.err = errors.New("eventfd signal failed")
	}
}
// RotateSocket transfers ownership of a protected, connected UDP fd.
// The event-loop owner switches descriptors after poll has returned; no
// other goroutine can close a descriptor still in a native poll call.
func (c *EventConn) RotateSocket(file *os.File) error {
    if file==nil{return errors.New("missing hop socket")}
    c.mu.Lock()
    if err:=c.stateLocked(context.Background());err!=nil{
        c.mu.Unlock();file.Close();return err
    }
    if c.rotation!=nil{c.mu.Unlock();file.Close();return errors.New("socket rotation already pending")}
    r:=&socketRotation{file:file,done:make(chan error,1)}
    c.rotation=r;c.signalLocked();c.mu.Unlock()
    return <-r.done
}
func (c *EventConn) applyRotationLocked(){
    r:=c.rotation
    if r==nil{return}
    c.rotation=nil
    if C.mq_rotate_socket(c.raw.engine,C.int(r.file.Fd()))!=0{
        r.file.Close();r.done<-errors.New("native port hop socket rejected");return
    }
    if c.raw.previous!=nil{c.raw.previous.Close()}
    c.raw.previous=c.raw.file;c.raw.file=r.file
    r.done<-nil
}
func (c *EventConn) loop() {
	c.mu.Lock()
	defer func() {
		c.closing = true
		if r:=c.rotation;r!=nil{c.rotation=nil;r.file.Close();r.done<-net.ErrClosed}
		c.raw.Close()
		C.mq_wake_close(c.wake)
		c.cond.Broadcast()
		c.mu.Unlock()
		close(c.done)
	}()
	for !c.closing && c.err == nil {
		c.applyRotationLocked()
		rv := C.mq_step(c.raw.engine, 0)
		if rv < 0 {
			c.err = errors.New("native QUIC processing failed")
			break
		}
		if rv > 0 {
			c.cond.Broadcast()
			c.mu.Unlock()
			c.mu.Lock()
			continue
		}
		var write C.int
		timeout := C.mq_wait_state(c.raw.engine, &write)
		fd := C.int(c.raw.file.Fd())
		prev:=C.int(-1)
		if c.raw.previous!=nil{prev=C.int(c.raw.previous.Fd())}
		c.sleeping = true
		c.mu.Unlock()
		rv = C.mq_poll_fds_with_previous(fd,prev,c.wake,write,timeout)
		c.mu.Lock()
		c.sleeping = false
		if rv < 0 {
			c.err = errors.New("native socket poll failed")
		}
	}
}
func (c *EventConn) Close() {
	c.mu.Lock()
	if !c.closing {
		c.closing = true
		c.signalLocked()
		c.cond.Broadcast()
	}
	c.mu.Unlock()
	<-c.done
}
func (c *EventConn) Export(ctx context.Context, label, info, out []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.stateLocked(ctx); e != nil {
		return e
	}
	return c.raw.Export(label, info, out)
}
func (c *EventConn) Open(ctx context.Context, uni bool) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	u := C.int(0)
	if uni {
		u = 1
	}
	for {
		if e := c.stateLocked(ctx); e != nil {
			return 0, e
		}
		id := int64(C.mq_open(c.raw.engine, u))
		if id >= 0 {
			return id, nil
		}
		if id != int64(C.NGTCP2_ERR_STREAM_ID_BLOCKED) {
			return 0, fmt.Errorf("open stream: %d", id)
		}
		if e := c.waitLocked(ctx); e != nil {
			return 0, e
		}
	}
}

// Write accepts data as the existing shared budget permits, then waits for ACK
// only if admission runs out. It never waits for a complete previous write.
func (c *EventConn) Write(ctx context.Context, id int64, data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	total := 0
	for total < len(data) {
		if e := c.stateLocked(ctx); e != nil {
			return total, e
		}
		b := data[total:]
		n := int64(C.mq_write_some(c.raw.engine, C.int64_t(id), ptr(b), C.size_t(len(b)), 0))
		if n < 0 {
			return total, errors.New("stream write failed")
		}
		if n > 0 {
			total += int(n)
			c.signalLocked()
			continue
		}
		if e := c.waitLocked(ctx); e != nil {
			return total, e
		}
	}
	return total, nil
}
func (c *EventConn) CloseWrite(ctx context.Context, id int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if e := c.stateLocked(ctx); e != nil {
			return e
		}
		ok, e := c.raw.Write(id, nil, true)
		if e != nil {
			return e
		}
		if ok {
			c.signalLocked()
			return nil
		}
		if e = c.waitLocked(ctx); e != nil {
			return e
		}
	}
}
func (c *EventConn) Read(ctx context.Context, id int64, b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if e := c.stateLocked(ctx); e != nil {
			return 0, e
		}
		n, e := c.raw.Read(id, b)
		if n > 0 {
			c.signalLocked()
			return n, e
		}
		if e != nil {
			return n, e
		}
		if e = c.waitLocked(ctx); e != nil {
			return 0, e
		}
	}
}
func (c *EventConn) Release(ctx context.Context, id int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if e := c.stateLocked(ctx); e != nil {
			return e
		}
		rv := C.mq_release(c.raw.engine, C.int64_t(id))
		if rv < 0 {
			return errors.New("unknown stream")
		}
		if rv == 1 {
			c.cond.Broadcast()
			return nil
		}
		if e := c.waitLocked(ctx); e != nil {
			return e
		}
	}
}
func (c *EventConn) Abort(id int64, code uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.stateLocked(context.Background()); e != nil {
		return e
	}
	if rv := C.mq_abort(c.raw.engine, C.int64_t(id), C.uint64_t(code)); rv != 0 {
		return fmt.Errorf("shutdown stream: %d", rv)
	}
	c.signalLocked()
	c.cond.Broadcast()
	return nil
}
func (c *EventConn) SendDatagram(ctx context.Context, b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if e := c.stateLocked(ctx); e != nil {
			return e
		}
		ok, e := c.raw.SendDatagram(b)
		if e != nil {
			return e
		}
		if ok {
			c.signalLocked()
			return nil
		}
		if e = c.waitLocked(ctx); e != nil {
			return e
		}
	}
}
func (c *EventConn) ReceiveDatagram(ctx context.Context, b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if e := c.stateLocked(ctx); e != nil {
			return 0, e
		}
		n, e := c.raw.ReceiveDatagram(b)
		if n > 0 {
			c.cond.Broadcast()
			return n, e
		}
		if e != nil {
			return n, e
		}
		if e = c.waitLocked(ctx); e != nil {
			return 0, e
		}
	}
}

// ContextStream adapts a native stream to ordinary Go readers/writers. Its
// context is the operation/lifetime supplied by the calling protocol.
type ContextStream struct {
	Conn    *EventConn
	ID      int64
	Context context.Context
}

func (s ContextStream) Read(b []byte) (int, error)  { return s.Conn.Read(s.Context, s.ID, b) }
func (s ContextStream) Write(b []byte) (int, error) { return s.Conn.Write(s.Context, s.ID, b) }

var _ io.ReadWriter = ContextStream{}

func (c *EventConn) Done() <-chan struct{} { return c.done }
func (c *EventConn) MaxDatagramSize() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing || c.err != nil {
		return 0
	}
	return int(C.mq_max_datagram(c.raw.engine))
}
func (c *EventConn) StopRead(id int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.stateLocked(context.Background()); e != nil {
		return e
	}
	if rv := C.mq_stop_read(c.raw.engine, C.int64_t(id)); rv != 0 {
		return fmt.Errorf("stop read: %d", rv)
	}
	c.signalLocked()
	c.cond.Broadcast()
	return nil
}
func (c *EventConn) Finish(id int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.stateLocked(context.Background()); e != nil {
		return e
	}
	if rv := C.mq_finish(c.raw.engine, C.int64_t(id)); rv != 0 {
		return fmt.Errorf("finish stream: %d", rv)
	}
	c.signalLocked()
	c.cond.Broadcast()
	return nil
}

// AuthenticateHysteria2 creates HTTP/3 on the existing QUIC connection.
// Only nghttp3 owns HTTP/QPACK state. It does not open a second UDP socket.
func (c *EventConn) AuthenticateHysteria2(ctx context.Context,password string,txBPS,rxBPS uint64,debug bool) (bool,error) {
    if password=="" || strings.IndexByte(password,0)>=0 {return false,errors.New("invalid Hysteria2 password")}
    c.mu.Lock()
    defer c.mu.Unlock()
    if err:=c.stateLocked(ctx);err!=nil{return false,err}
    pass:=C.CString(password)
    var d C.int
    if debug {d=1}
    rc:=C.mq_h3_start(c.raw.engine,pass,C.uint64_t(txBPS),C.uint64_t(rxBPS),d)
    C.free(unsafe.Pointer(pass))
    if rc!=0{return false,errors.New("native Hysteria2 HTTP/3 setup failed")}
    c.signalLocked()
    for {
        if err:=c.stateLocked(ctx);err!=nil{return false,err}
        var udp C.int
        switch C.mq_h3_status(c.raw.engine,&udp) {
        case 1:return udp==1,nil
        case -1:return false,errors.New("Hysteria2 HTTP/3 authentication failed")
        }
        if err:=c.waitLocked(ctx);err!=nil{return false,err}
    }
}

// SendTUICDatagram queues one complete TUIC v5 packet with a serialized destination.
func (c *EventConn) SendTUICDatagram(ctx context.Context, sid, seq uint16, addr, data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if err := c.stateLocked(ctx); err != nil {
			return err
		}
		switch C.mq_tuic_send(c.raw.engine, C.uint16_t(sid), C.uint16_t(seq), ptr(addr), C.size_t(len(addr)), ptr(data), C.size_t(len(data))) {
		case 1:
			c.signalLocked()
			return nil
		case 0:
			c.signalLocked()
		default:
			return errors.New("TUIC DATAGRAM cannot be framed for current path")
		}
		if err := c.waitLocked(ctx); err != nil {
			return err
		}
	}
}
