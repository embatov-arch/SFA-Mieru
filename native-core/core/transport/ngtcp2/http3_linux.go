//go:build linux && cgo && with_ngtcp2

package transport

/*
#include <ngtcp2/ngtcp2.h>
#include "engine.h"
*/
import "C"

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/http/httpguts"
)

func DialHTTP3(ctx context.Context, file *os.File, ca, host string) (*EventConn, error) {
	return DialHTTP3WithOptions(ctx, file, ca, host, false, Options{})
}

func DialHTTP3WithOptions(
	ctx context.Context,
	file *os.File,
	ca, host string,
	insecure bool,
	opts Options,
) (*EventConn, error) {
	raw, err := newFileTLS(
		file, ca, host, "h3", BBR,
		"", false, 0, 0, 5,
		insecure, false, opts,
	)
	if err != nil {
		return nil, err
	}
	return dialEventRaw(ctx, raw)
}

func DialHTTP3WithECH(
	ctx context.Context,
	file *os.File,
	ca, host string,
	insecure bool,
	opts Options,
	ech []byte,
) (*EventConn, error) {
	raw, err := newFileTLSECH(
		file, ca, host, "h3", BBR,
		"", false, 0, 0, 5,
		insecure, false, opts, ech,
	)
	if err != nil {
		return nil, err
	}
	return dialEventRaw(ctx, raw)
}

func (l *ServerListener) ConfigureHTTP3() error {
	if C.mq_http_server(l.raw) != 0 {
		return errors.New("HTTP/3 listener configuration failed")
	}
	return nil
}

// HTTP3Message carries the initial field section. Request and response
// bodies are read separately so flow control follows application reads.
type HTTP3Message struct {
	ID                      int64
	Method, Authority, Path string
	Status                  int
	Header                  http.Header
}

func (m HTTP3Message) encode(length int) ([]byte, error) {
	var fields []byte
	add := func(key, value string) bool {
		if len(key) > 65535 || len(value) > 65535 || len(fields)+4+len(key)+len(value) > 65536 || !httpguts.ValidHeaderFieldValue(value) {
			return false
		}
		fields = binary.BigEndian.AppendUint16(fields, uint16(len(key)))
		fields = binary.BigEndian.AppendUint16(fields, uint16(len(value)))
		fields = append(fields, key...)
		fields = append(fields, value...)
		return true
	}
	if m.Status != 0 {
		if m.Status < 200 || m.Status > 599 || !add(":status", strconv.Itoa(m.Status)) {
			return nil, errors.New("invalid HTTP/3 status")
		}
	} else {
		if !httpguts.ValidHeaderFieldName(m.Method) || m.Authority == "" || !httpguts.ValidHostHeader(m.Authority) || !strings.HasPrefix(m.Path, "/") || !add(":method", m.Method) || !add(":scheme", "https") || !add(":authority", m.Authority) || !add(":path", m.Path) {
			return nil, errors.New("invalid HTTP/3 request")
		}
	}
	for k, values := range m.Header {
		k = strings.ToLower(k)
		if !httpguts.ValidHeaderFieldName(k) {
			return nil, errors.New("invalid HTTP/3 header name")
		}
		switch k {
		case "connection", "transfer-encoding", "upgrade", "keep-alive", "proxy-connection", "host":
			return nil, errors.New("forbidden HTTP/3 header")
		case "content-length":
			continue
		}
		for _, v := range values {
			if !add(k, v) {
				return nil, errors.New("invalid HTTP/3 header or field section too large")
			}
		}
	}
	if m.Status != 204 && m.Status != 304 && !add("content-length", strconv.Itoa(length)) {
		return nil, errors.New("HTTP/3 field section too large")
	}
	return fields, nil
}

func readHTTP3Fields(p *C.mq_engine, id int64) (*HTTP3Message, error) {
	n := int(C.mq_http_fields(p, C.int64_t(id), nil, 0))
	if n < 0 {
		return nil, errors.New("HTTP/3 stream closed before headers")
	}
	if n == 0 {
		return nil, nil
	}
	b := make([]byte, n)
	if int(C.mq_http_fields(p, C.int64_t(id), ptr(b), C.size_t(n))) != n {
		return nil, errors.New("HTTP/3 header read failed")
	}
	m := &HTTP3Message{ID: id, Header: make(http.Header)}
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, io.ErrUnexpectedEOF
		}
		k, v := int(binary.BigEndian.Uint16(b)), int(binary.BigEndian.Uint16(b[2:]))
		if 4+k+v > len(b) {
			return nil, io.ErrUnexpectedEOF
		}
		key, val := string(b[4:4+k]), string(b[4+k:4+k+v])
		b = b[4+k+v:]
		switch key {
		case ":method":
			m.Method = val
		case ":authority":
			m.Authority = val
		case ":path":
			m.Path = val
		case ":status":
			m.Status, _ = strconv.Atoi(val)
		case ":scheme":
			if val != "https" {
				return nil, errors.New("unexpected HTTP/3 scheme")
			}
		default:
			m.Header.Add(key, val)
		}
	}
	return m, nil
}

// NextHTTP3Request is nonblocking and must be called within Visit. Read
// the body with ServerSession.Read until EOF before submitting a response.
func (s ServerSession) NextHTTP3Request() (*HTTP3Message, error) {
	id := int64(C.mq_http_next(s.raw))
	if id == -2 {
		return nil, nil
	}
	if id < 0 {
		return nil, errors.New("HTTP/3 request failed")
	}
	return readHTTP3Fields(s.raw, id)
}

func (s ServerSession) RespondHTTP3(id int64, status int, headers http.Header, body []byte) error {
	if status < 200 || ((status == 204 || status == 304) && len(body) != 0) {
		return errors.New("invalid HTTP/3 response")
	}
	fields, err := (HTTP3Message{Status: status, Header: headers}).encode(len(body))
	if err != nil {
		return err
	}
	if C.mq_http_submit(s.raw, C.int64_t(id), ptr(fields), C.size_t(len(fields)), ptr(body), C.size_t(len(body))) < 0 {
		return errors.New("HTTP/3 response submission failed")
	}
	return nil
}

type http3ResponseBody struct {
	c    *EventConn
	ctx  context.Context
	id   int64
	once sync.Once
}

func (b *http3ResponseBody) Read(buf []byte) (int, error) {
	n, err := b.c.Read(b.ctx, b.id, buf)
	if err == io.EOF {
		b.once.Do(func() { b.c.Finish(b.id) })
	}
	return n, err
}
func (b *http3ResponseBody) Close() error {
	b.once.Do(func() {
		b.c.mu.Lock()
		defer b.c.mu.Unlock()
		b.c.cancelHTTPLocked(b.id)
	})
	return nil
}
func (c *EventConn) cancelHTTPLocked(id int64) {
	if c.raw.engine != nil {
		C.mq_http_cancel(c.raw.engine, C.int64_t(id))
		c.signalLocked()
		c.cond.Broadcast()
	}
}

// RequestHTTP3 multiplexes requests on one verified connection. The caller
// must close the returned body, including on non-success HTTP statuses.
func (c *EventConn) RequestHTTP3(ctx context.Context, m HTTP3Message, body []byte) (*HTTP3Message, io.ReadCloser, error) {
	if m.Status != 0 {
		return nil, nil, errors.New("request includes status")
	}
	fields, err := m.encode(len(body))
	if err != nil {
		return nil, nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var id int64
	for {
		if e := c.stateLocked(ctx); e != nil {
			return nil, nil, e
		}
		id = int64(C.mq_http_submit(c.raw.engine, -1, ptr(fields), C.size_t(len(fields)), ptr(body), C.size_t(len(body))))
		if id >= 0 {
			break
		}
		if id != int64(C.NGTCP2_ERR_STREAM_ID_BLOCKED) {
			return nil, nil, errors.New("HTTP/3 request submission failed")
		}
		if e := c.waitLocked(ctx); e != nil {
			return nil, nil, e
		}
	}
	c.signalLocked()
	for {
		if err = c.stateLocked(ctx); err != nil {
			break
		}
		var response *HTTP3Message
		response, err = readHTTP3Fields(c.raw.engine, id)
		if err != nil {
			break
		}
		if response != nil {
			return response, &http3ResponseBody{c: c, ctx: ctx, id: id}, nil
		}
		if err = c.waitLocked(ctx); err != nil {
			break
		}
	}
	c.cancelHTTPLocked(id)
	return nil, nil, err
}
