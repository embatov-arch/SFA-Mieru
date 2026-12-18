//go:build linux && with_ngtcp2 && cgo

package transport

/*
#include <stdlib.h>
#include "engine.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"unsafe"
)

type CongestionControl int

const (
	Reno CongestionControl = iota
	Cubic
	BBR
)

// Conn is single-owner. Calls must not run concurrently.
type Conn struct {
	ticket   *TUICResumption
	engine   *C.mq_engine
	file     *os.File
	previous *os.File
}

func ptr(b []byte) *C.uint8_t { return (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(b))) }
func New(socket *net.UDPConn, ca, host, alpn string, cc CongestionControl) (*Conn, error) {
	file, err := socket.File()
	if err != nil {
		return nil, err
	}
	return NewFile(file, ca, host, alpn, cc)
}

// NewFile takes ownership of an already duplicated connected UDP socket.
func NewFile(file *os.File, ca, host, alpn string, cc CongestionControl) (*Conn, error) {
	return NewFileWithSalamander(file, ca, host, alpn, cc, "")
}

// NewFileWithSalamander takes ownership of the same connected UDP socket.
func NewFileWithSalamander(file *os.File, ca, host, alpn string, cc CongestionControl, password string) (*Conn, error) {
	return NewFileWithObfs(file, ca, host, alpn, cc, password, false, 0, 0)
}
func NewFileWithObfs(file *os.File, ca, host, alpn string, cc CongestionControl, password string, gecko bool, minp, maxp int) (*Conn, error) {
	return NewFileWithMode(file, ca, host, alpn, cc, password, gecko, minp, maxp, false)
}
func NewFileWithMode(file *os.File, ca, host, alpn string, cc CongestionControl, password string, gecko bool, minp, maxp int, http3 bool) (*Conn, error) {
	mode := 0
	if http3 {
		mode = 1
	}
	return newFileWithH3Mode(file, ca, host, alpn, cc, password, gecko, minp, maxp, mode)
}
func newFileWithH3Mode(file *os.File, ca, host, alpn string, cc CongestionControl, password string, gecko bool, minp, maxp, h3Mode int) (*Conn, error) {
	return newFileTLS(file, ca, host, alpn, cc, password, gecko, minp, maxp, h3Mode, false, false, Options{})
}
func newFileTLS(file *os.File, ca, host, alpn string, cc CongestionControl, password string, gecko bool, minp, maxp, h3Mode int, insecure, browser bool, opts Options) (*Conn, error) {
	return newFileTLSECH(file, ca, host, alpn, cc, password,
		gecko, minp, maxp, h3Mode, insecure, browser, opts, nil)
}

func newFileTLSECH(file *os.File, ca, host, alpn string, cc CongestionControl, password string, gecko bool, minp, maxp, h3Mode int, insecure, browser bool, opts Options, ech []byte) (*Conn, error) {
	var skip, profile C.int
	if insecure {
		skip = 1
	}
	if browser {
		profile = 1
	}
	a, h, l := C.CString(ca), C.CString(host), C.CString(alpn)
	defer C.free(unsafe.Pointer(a))
	defer C.free(unsafe.Pointer(h))
	defer C.free(unsafe.Pointer(l))
	if len(password) > 128 || strings.IndexByte(password, 0) >= 0 {
		file.Close()
		return nil, errors.New("invalid Salamander password")
	}
	p := C.CString(password)
	defer C.free(unsafe.Pointer(p))
	var mode C.int
	if gecko {
		mode = 1
	}
	if minp < 0 || maxp < 0 || minp > 2048 || maxp > 2048 {
		file.Close()
		return nil, errors.New("invalid Gecko packet size")
	}
	h3 := C.int(h3Mode)
	engine := C.mq_new_tls_ech(C.int(file.Fd()), a, h, l, C.int(cc), p, mode, C.uint(minp), C.uint(maxp), h3, skip, profile, opts.native(), ptr(ech), C.size_t(len(ech)))
	if engine == nil {
		file.Close()
		return nil, errors.New("native QUIC init failed")
	}
	return &Conn{engine: engine, file: file}, nil
}
func (c *Conn) Ready() bool { return C.mq_ready(c.engine) == 1 }
func (c *Conn) Step(waitMS int) error {
	if C.mq_step(c.engine, C.int(waitMS)) < 0 {
		return errors.New("QUIC event loop failed")
	}
	return nil
}
func (c *Conn) Export(label, context, out []byte) error {
	if C.mq_export(c.engine, ptr(label), C.size_t(len(label)), ptr(context), C.size_t(len(context)), ptr(out), C.size_t(len(out))) != 0 {
		return errors.New("TLS exporter failed")
	}
	return nil
}
func (c *Conn) OpenStream(uni bool) (int64, error) {
	u := C.int(0)
	if uni {
		u = 1
	}
	id := int64(C.mq_open(c.engine, u))
	if id < 0 {
		return 0, fmt.Errorf("open stream: %d", id)
	}
	return id, nil
}
func (c *Conn) Write(id int64, data []byte, fin bool) (bool, error) {
	f := C.int(0)
	if fin {
		f = 1
	}
	n := C.mq_write(c.engine, C.int64_t(id), ptr(data), C.size_t(len(data)), f)
	if n < 0 {
		return false, errors.New("stream write failed")
	}
	return n == 1, nil
}
func (c *Conn) Read(id int64, data []byte) (int, error) {
	n := int(C.mq_read(c.engine, C.int64_t(id), ptr(data), C.size_t(len(data))))
	if n == -2 {
		return 0, io.EOF
	}
	if n < 0 {
		return 0, errors.New("stream read failed")
	}
	return n, nil
}
func (c *Conn) SendDatagram(data []byte) (bool, error) {
	n := C.mq_send_datagram(c.engine, ptr(data), C.size_t(len(data)))
	if n < 0 {
		return false, errors.New("DATAGRAM write failed")
	}
	return n == 1, nil
}
func (c *Conn) ReceiveDatagram(data []byte) (int, error) {
	n := int(C.mq_recv_datagram_out(c.engine, ptr(data), C.size_t(len(data))))
	if n < 0 {
		return 0, errors.New("DATAGRAM read failed")
	}
	return n, nil
}
func (c *Conn) ReleaseStream(id int64) bool { return C.mq_release(c.engine, C.int64_t(id)) == 1 }
func (c *Conn) AckBytes() uint64            { return uint64(C.mq_ack_bytes(c.engine)) }
func (c *Conn) RXDrops() uint64             { return uint64(C.mq_rx_drops(c.engine)) }
func (c *Conn) Close() {
	if c.engine != nil {
		if c.ticket != nil {
			c.ticket.save(c)
		}
		C.mq_free(c.engine)
		c.engine = nil
		c.file.Close()
		if c.previous != nil {
			c.previous.Close()
			c.previous = nil
		}
	}
}

func (c *Conn) MaxPending() uint64 { return uint64(C.mq_max_pending(c.engine)) }

func (o Options) native() C.mq_options {
	v := C.mq_options{idle: C.uint64_t(o.idle), keep: C.uint64_t(o.keep), stream: C.uint64_t(o.stream), connection: C.uint64_t(o.connection), streams: C.uint64_t(o.streams), packet: C.uint16_t(o.packet)}
	if o.fixed {
		v.fixed = 1
	}
	v.profile = C.int(o.profile)
	return v
}
func (l *ServerListener) ConfigureOptions(o Options) error {
	if C.mq_configure(l.raw, o.native()) != 0 {
		return errors.New("invalid listener state or QUIC window exceeds session budget")
	}
	return nil
}
