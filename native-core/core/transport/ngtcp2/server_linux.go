//go:build linux && cgo && with_ngtcp2

package transport

/*
#include <stdlib.h>
#include "engine.h"
*/
import "C"

import (
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"unsafe"
)

// ServerListener owns the supplied duplicated UDP descriptor. All methods,
// including borrowed sessions, must run on one serialized event-loop owner.
type ServerListener struct {
	realmHandle       uintptr
	certificateHandle uintptr
	raw               *C.mq_server_listener
	file              *os.File
}

func NewServerListener(file *os.File, cert, key string, maxSessions, sessionBudget int) (*ServerListener, error) {
	if file == nil {
		return nil, errors.New("missing native server UDP descriptor")
	}
	if maxSessions <= 0 || sessionBudget < 16*1024*1024 || strings.ContainsAny(cert+key, "\x00") {
		file.Close()
		return nil, errors.New("invalid native server configuration")
	}
	c, k := C.CString(cert), C.CString(key)
	defer C.free(unsafe.Pointer(c))
	defer C.free(unsafe.Pointer(k))
	raw := C.mq_server_listener_new(C.int(file.Fd()), c, k, C.size_t(maxSessions), C.size_t(sessionBudget))
	if raw == nil {
		file.Close()
		return nil, errors.New("native QUIC listener initialization failed")
	}
	return &ServerListener{raw: raw, file: file}, nil
}

// ConfigureObfs must be called before the first Step. Both modes use the
// existing native Steer codec, not a second socket or a Go packet wrapper.
func (l *ServerListener) ConfigureObfs(password string, gecko bool, minp, maxp int) error {
	if l.raw == nil || password == "" || strings.IndexByte(password, 0) >= 0 || minp < 0 || maxp < 0 || minp > 2048 || maxp > 2048 {
		return errors.New("invalid native server obfuscation")
	}
	p := C.CString(password)
	defer C.free(unsafe.Pointer(p))
	var mode C.int
	if gecko {
		mode = 1
	}
	if C.mq_server_listener_obfs(l.raw, p, mode, C.uint(minp), C.uint(maxp)) != 0 {
		return errors.New("native server obfuscation initialization failed")
	}
	return nil
}
func (l *ServerListener) Close() {
	l.SetRealmInterceptor(nil)
	if l.raw != nil {
		C.mq_server_listener_free(l.raw)
		l.raw = nil
		_ = l.file.Close()
		l.releaseCertificate()
	}
}
func (l *ServerListener) Step() (int, error) {
	if l.raw == nil {
		return 0, os.ErrClosed
	}
	n := int(C.mq_server_listener_step(l.raw))
	if n < 0 {
		return 0, errors.New("native listener I/O failed")
	}
	return n, nil
}
func (l *ServerListener) WaitState() (int, bool) {
	var write C.int
	n := int(C.mq_server_listener_wait(l.raw, &write))
	return n, write != 0
}

// Visit borrows each active session. Do not retain it after the callback.
func (l *ServerListener) Visit(fn func(ServerSession) error) error {
	if l.raw == nil {
		return os.ErrClosed
	}
	for s := C.mq_server_listener_first(l.raw); s != nil; s = C.mq_server_listener_next(s) {
		if err := fn(ServerSession{s, C.mq_server_slot_engine(s)}); err != nil {
			return err
		}
	}
	return nil
}

// ServerWake is a listener eventfd. Poll may run without the listener
// lock; Signal is safe from a routed flow. Close only after Poll returns.
type ServerWake struct{ fd C.int }

func NewServerWake() (*ServerWake, error) {
	fd := C.mq_wake_new()
	if fd < 0 {
		return nil, errors.New("native server eventfd failed")
	}
	return &ServerWake{fd}, nil
}
func (w *ServerWake) Signal() { _ = C.mq_wake_signal(w.fd) }
func (w *ServerWake) Close()  { C.mq_wake_close(w.fd) }
func (l *ServerListener) Poll(w *ServerWake, timeout int, wantWrite bool) error {
	var write C.int
	if wantWrite {
		write = 1
	}
	if C.mq_poll_fds(C.int(l.file.Fd()), w.fd, write, C.int(timeout)) < 0 {
		return errors.New("native server poll failed")
	}
	return nil
}

type ServerSession struct {
	slot *C.mq_server_slot
	raw  *C.mq_engine
}

func (s ServerSession) Authenticated() bool { return C.mq_server_authenticated(s.raw) == 1 }
func (s ServerSession) PeerAddr() (*net.UDPAddr, error) {
	var a C.struct_mq_server_addr
	if C.mq_server_peer(s.raw, &a) != 0 {
		return nil, errors.New("native server missing peer")
	}
	ip := make(net.IP, 16)
	for i := range ip {
		ip[i] = byte(a.ip[i])
	}
	zone := ""
	if a.scope != 0 {
		zone = strconv.FormatUint(uint64(a.scope), 10)
	}
	if a.family == 4 {
		ip = ip[:4]
	}
	return &net.UDPAddr{IP: ip, Port: int(a.port), Zone: zone}, nil
}
func (s ServerSession) StopRead(id int64) error {
	if C.mq_stop_read(s.raw, C.int64_t(id)) != 0 {
		return errors.New("native server stop read failed")
	}
	return nil
}
func (s ServerSession) ID() uint64         { return uint64(C.mq_server_slot_id(s.slot)) }
func (s ServerSession) Drop()              { C.mq_server_slot_drop(s.slot) }
func (s ServerSession) BrutalRate() uint64 { return uint64(C.mq_server_brutal_rate(s.raw)) }
func (s ServerSession) AuthRequest() (password string, pending bool, err error) {
	var b [1025]C.char
	switch C.mq_server_auth_request(s.raw, &b[0], C.size_t(len(b))) {
	case 0:
		return "", false, nil
	case 1:
		return C.GoString(&b[0]), true, nil
	case -2:
		return "", true, errors.New("invalid Hysteria2 auth request")
	default:
		return "", false, errors.New("native server auth failed")
	}
}
func (s ServerSession) ReplyAuth(allow, udp bool, tx, rx uint64, ignoreClient bool) error {
	var a, u, i C.int
	if allow {
		a = 1
	}
	if udp {
		u = 1
	}
	if ignoreClient {
		i = 1
	}
	if C.mq_server_auth_reply(s.raw, a, u, C.uint64_t(tx), C.uint64_t(rx), i) != 0 {
		return errors.New("native server auth reply failed")
	}
	return nil
}
func (s ServerSession) NextStream() (int64, bool, error) {
	id := int64(C.mq_server_next_stream(s.raw))
	if id == -2 {
		return 0, false, nil
	}
	if id < 0 {
		return 0, false, errors.New("native server stream accept failed")
	}
	return id, true, nil
}

type ServerTCPRequest struct {
	state C.struct_hy2_tcp_request_stream
}

func (s ServerSession) ReadRequest(id int64, state *ServerTCPRequest) (string, bool, error) {
	var dest C.struct_hy2_tcp_req
	switch C.mq_server_tcp_request(s.raw, C.int64_t(id), &state.state, &dest) {
	case 0:
		return "", false, nil
	case 1:
		return C.GoString(&dest.addr[0]), true, nil
	default:
		return "", false, errors.New("invalid Hysteria2 TCP request")
	}
}
func (s ServerSession) ReplyTCP(id int64, ok bool, message string) (bool, error) {
	if strings.IndexByte(message, 0) >= 0 {
		return false, errors.New("invalid Hysteria2 response")
	}
	var code C.int
	if ok {
		code = 1
	}
	m := C.CString(message)
	defer C.free(unsafe.Pointer(m))
	var b [4120]byte
	n := int(C.hy2_tcp_reply(ptr(b[:]), C.size_t(len(b)), code, m, 0))
	if n == 0 {
		return false, errors.New("invalid Hysteria2 response")
	}
	return s.Write(id, b[:n], false)
}
func (s ServerSession) Read(id int64, b []byte) (int, error) {
	n := int(C.mq_read(s.raw, C.int64_t(id), ptr(b), C.size_t(len(b))))
	if n == -2 {
		return 0, io.EOF
	}
	if n < 0 {
		return 0, errors.New("native server stream read failed")
	}
	return n, nil
}
func (s ServerSession) Write(id int64, b []byte, fin bool) (bool, error) {
	var f C.int
	if fin {
		f = 1
	}
	n := C.mq_write(s.raw, C.int64_t(id), ptr(b), C.size_t(len(b)), f)
	if n < 0 {
		return false, errors.New("native server stream write failed")
	}
	return n == 1, nil
}
func (s ServerSession) Finish(id int64) error {
	if C.mq_finish(s.raw, C.int64_t(id)) != 0 {
		return errors.New("native server stream finish failed")
	}
	return nil
}
func (s ServerSession) Abort(id int64, code uint64) error {
	if C.mq_abort(s.raw, C.int64_t(id), C.uint64_t(code)) != 0 {
		return errors.New("native server stream abort failed")
	}
	return nil
}
func (s ServerSession) ReceiveDatagram(b []byte) (int, error) {
	n := int(C.mq_recv_datagram_out(s.raw, ptr(b), C.size_t(len(b))))
	if n < 0 {
		return 0, errors.New("native server DATAGRAM read failed")
	}
	return n, nil
}
func (s ServerSession) SendHysteria2(sid uint32, seq uint16, addr string, b []byte) (bool, error) {
	if addr == "" || strings.IndexByte(addr, 0) >= 0 {
		return false, errors.New("invalid Hysteria2 address")
	}
	a := C.CString(addr)
	defer C.free(unsafe.Pointer(a))
	n := C.mq_hy2_send(s.raw, C.uint32_t(sid), C.uint16_t(seq), a, ptr(b), C.size_t(len(b)))
	if n < 0 {
		return false, errors.New("native server DATAGRAM send failed")
	}
	return n == 1, nil
}
