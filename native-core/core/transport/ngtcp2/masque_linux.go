//go:build linux && cgo && with_ngtcp2

package transport

/*
#include <stdlib.h>
#include "engine.h"
*/
import "C"

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unsafe"
)

// MASQUETunnel owns a dedicated HTTP/3 CONNECT-IP session on the common
// ngtcp2 engine. Capsules are read separately from native IP datagrams.
// No device or routing configuration is implicitly created by this API.
type MASQUETunnel struct {
	conn   *EventConn
	stream int64
}

func DialMASQUE(ctx context.Context, file *os.File, ca, host, authority, path, user, password string) (*MASQUETunnel, error) {
	return dialMASQUE(ctx, file, ca, host, authority, path, user, password, false)
}

// CONNECTUDP binds an RFC 9298 request to one remote destination.
type CONNECTUDP struct{ tunnel *MASQUETunnel }

func DialConnectUDP(ctx context.Context, file *os.File, ca, host, authority, target string, port uint16, user, password string) (*CONNECTUDP, error) {
	if target == "" || port == 0 || strings.ContainsAny(target, "/[]\x00\r\n") || target == "." || target == ".." {
		file.Close()
		return nil, errors.New("invalid CONNECT-UDP target")
	}
	path := "/.well-known/masque/udp/" + strings.ReplaceAll(url.PathEscape(target), ":", "%3A") + "/" + strconv.Itoa(int(port)) + "/"
	tunnel, err := dialMASQUE(ctx, file, ca, host, authority, path, user, password, true)
	if err != nil {
		return nil, err
	}
	return &CONNECTUDP{tunnel}, nil
}

func dialMASQUE(ctx context.Context, file *os.File, ca, host, authority, path, user, password string, udp bool) (*MASQUETunnel, error) {
	if authority == "" {
		authority = host
	}
	if path == "" {
		path = "/.well-known/masque/ip/*/*/"
	}
	for _, v := range []string{authority, path, user, password} {
		if strings.ContainsAny(v, "\x00\r\n") {
			file.Close()
			return nil, errors.New("invalid MASQUE header")
		}
	}
	if strings.Contains(user, ":") {
		file.Close()
		return nil, errors.New("invalid MASQUE username")
	}
	authorization := ""
	if user != "" || password != "" {
		authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
	}
	raw, err := newFileWithH3Mode(file, ca, host, "h3", BBR, "", false, 0, 0, 2)
	if err != nil {
		return nil, err
	}
	c, err := dialEventRaw(ctx, raw)
	if err != nil {
		return nil, err
	}
	id, err := c.startMASQUE(ctx, authority, path, authorization, udp)
	if err != nil {
		c.Close()
		return nil, err
	}
	return &MASQUETunnel{c, id}, nil
}
func (c *EventConn) startMASQUE(ctx context.Context, authority, path, authorization string, udp bool) (int64, error) {
	var mode C.int
	if udp {
		mode = 1
	}
	a, p, b := C.CString(authority), C.CString(path), C.CString(authorization)
	defer C.free(unsafe.Pointer(a))
	defer C.free(unsafe.Pointer(p))
	defer C.free(unsafe.Pointer(b))
	c.mu.Lock()
	defer c.mu.Unlock()
	var id int64
	for {
		if err := c.stateLocked(ctx); err != nil {
			return 0, err
		}
		id = int64(C.mq_masque_start(c.raw.engine, a, p, b, mode))
		if id >= 0 {
			c.signalLocked()
			break
		}
		if id != -2 {
			return 0, errors.New("MASQUE peer does not support extended CONNECT with HTTP Datagrams")
		}
		c.signalLocked()
		if err := c.waitLocked(ctx); err != nil {
			return 0, err
		}
	}
	for {
		if err := c.stateLocked(ctx); err != nil {
			return 0, err
		}
		switch C.mq_masque_status(c.raw.engine) {
		case 1:
			return id, nil
		case -1:
			return 0, errors.New("MASQUE CONNECT rejected")
		}
		if err := c.waitLocked(ctx); err != nil {
			return 0, err
		}
	}
}

// ReadCapsules reads the reliable HTTP DATA body, including address
// assignment and advertised routes. Caller must apply RFC 9484 policy.
func (t *MASQUETunnel) ReadCapsules(ctx context.Context, b []byte) (int, error) {
	return t.conn.Read(ctx, t.stream, b)
}
func (t *MASQUETunnel) SendIP(ctx context.Context, b []byte) error {
	c := t.conn
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if e := c.stateLocked(ctx); e != nil {
			return e
		}
		switch C.mq_masque_send(c.raw.engine, ptr(b), C.size_t(len(b))) {
		case 1:
			c.signalLocked()
			return nil
		case -1:
			return errors.New("MASQUE packet invalid, tunnel closed or exceeds path MTU")
		}
		if e := c.waitLocked(ctx); e != nil {
			return e
		}
	}
}
func (t *MASQUETunnel) ReceiveIP(ctx context.Context, b []byte) (int, error) {
	return t.receive(ctx, b, false)
}
func (t *MASQUETunnel) receive(ctx context.Context, b []byte, udp bool) (int, error) {
	c := t.conn
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if e := c.stateLocked(ctx); e != nil {
			return 0, e
		}
		n := int(C.mq_masque_receive(c.raw.engine, ptr(b), C.size_t(len(b))))
		if n > 0 {
			c.cond.Broadcast()
			if udp {
				n--
			}
			return n, nil
		}
		if n < 0 {
			return 0, errors.New("MASQUE tunnel closed or receive buffer too small")
		}
		if e := c.waitLocked(ctx); e != nil {
			return 0, e
		}
	}
}
func (t *MASQUETunnel) Done() <-chan struct{} { return t.conn.Done() }
func (t *MASQUETunnel) Close()                { t.conn.Close() }

func (t *CONNECTUDP) Send(ctx context.Context, b []byte) error { return t.tunnel.SendIP(ctx, b) }
func (t *CONNECTUDP) Receive(ctx context.Context, b []byte) (int, error) {
	return t.tunnel.receive(ctx, b, true)
}
func (t *CONNECTUDP) Done() <-chan struct{} { return t.tunnel.Done() }
func (t *CONNECTUDP) Close()                { t.tunnel.Close() }
