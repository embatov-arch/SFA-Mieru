//go:build with_ngtcp2 && cgo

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
	engine *C.mq_engine
	file   *os.File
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
	a, h, l := C.CString(ca), C.CString(host), C.CString(alpn)
	defer C.free(unsafe.Pointer(a))
	defer C.free(unsafe.Pointer(h))
	defer C.free(unsafe.Pointer(l))
	engine := C.mq_new(C.int(file.Fd()), a, h, l, C.int(cc))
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
		C.mq_free(c.engine)
		c.engine = nil
		c.file.Close()
	}
}

func (c *Conn) MaxPending() uint64 { return uint64(C.mq_max_pending(c.engine)) }
