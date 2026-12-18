//go:build linux && cgo && with_ngtcp2

package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
)

var ErrHTTP3NoCachedConn = errors.New("no cached HTTP/3 connection")

type HTTP3DialFunc func(context.Context, string) (*EventConn, error)

type HTTP3Client struct {
	mu       sync.Mutex
	dial     HTTP3DialFunc
	sessions map[string]*http3Session
	closed   bool
}

type http3Session struct {
	conn   *EventConn
	active int
}

func NewHTTP3Client(dial HTTP3DialFunc) *HTTP3Client {
	return &HTTP3Client{
		dial:     dial,
		sessions: make(map[string]*http3Session),
	}
}

func (t *HTTP3Client) acquire(
	ctx context.Context, addr string, cached bool,
) (*http3Session, error) {
	t.mu.Lock()

	if t.closed {
		t.mu.Unlock()
		return nil, net.ErrClosed
	}

	if s := t.sessions[addr]; s != nil {
		select {
		case <-s.conn.Done():
			delete(t.sessions, addr)
		default:
			s.active++
			t.mu.Unlock()
			return s, nil
		}
	}

	t.mu.Unlock()

	if cached {
		return nil, ErrHTTP3NoCachedConn
	}

	conn, err := t.dial(ctx, addr)
	if err != nil {
		return nil, err
	}

	t.mu.Lock()

	if t.closed {
		t.mu.Unlock()
		conn.Close()
		return nil, net.ErrClosed
	}

	if s := t.sessions[addr]; s != nil {
		select {
		case <-s.conn.Done():
			delete(t.sessions, addr)
		default:
			s.active++
			t.mu.Unlock()
			conn.Close()
			return s, nil
		}
	}

	s := &http3Session{conn: conn, active: 1}
	t.sessions[addr] = s
	t.mu.Unlock()
	return s, nil
}

func (t *HTTP3Client) release(s *http3Session) {
	t.mu.Lock()
	s.active--
	t.mu.Unlock()
}

type pooledHTTP3Body struct {
	io.ReadCloser
	once    sync.Once
	release func()
}

func (b *pooledHTTP3Body) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.once.Do(b.release)
	}
	return n, err
}

func (b *pooledHTTP3Body) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.release)
	return err
}

func (t *HTTP3Client) RoundTrip(
	req *http.Request,
) (*http.Response, error) {
	return t.roundTrip(req, false)
}

func (t *HTTP3Client) RoundTripCached(
	req *http.Request,
) (*http.Response, error) {
	return t.roundTrip(req, true)
}

func (t *HTTP3Client) roundTrip(
	req *http.Request, cached bool,
) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}

	if req.URL == nil || req.URL.Scheme != "https" {
		return nil, errors.New("HTTP/3 requires HTTPS")
	}

	addr := req.URL.Host
	if req.URL.Port() == "" {
		addr = net.JoinHostPort(req.URL.Hostname(), "443")
	}

	s, err := t.acquire(req.Context(), addr, cached)
	if err != nil {
		return nil, err
	}

	var body []byte
	if req.Body != nil {
		const limit = 16 << 20
		body, err = io.ReadAll(io.LimitReader(req.Body, limit+1))
		if err == nil && len(body) > limit {
			err = errors.New("native HTTP/3 request body exceeds buffer limit")
		}
		if err != nil {
			t.release(s)
			return nil, err
		}
	}

	authority := req.Host
	if authority == "" {
		authority = req.URL.Host
	}

	msg, responseBody, err := s.conn.RequestHTTP3(
		req.Context(),
		HTTP3Message{
			Method:    req.Method,
			Authority: authority,
			Path:      req.URL.RequestURI(),
			Header:    req.Header.Clone(),
		},
		body,
	)

	if err != nil {
		t.release(s)
		return nil, err
	}

	length := int64(-1)
	if value := msg.Header.Get("Content-Length"); value != "" {
		if n, err := strconv.ParseInt(value, 10, 64); err == nil && n >= 0 {
			length = n
		}
	}

	return &http.Response{
		StatusCode:    msg.Status,
		Status:        strconv.Itoa(msg.Status) + " " + http.StatusText(msg.Status),
		Proto:         "HTTP/3.0",
		ProtoMajor:    3,
		ProtoMinor:    0,
		Header:        msg.Header,
		ContentLength: length,
		Request:       req,
		Body: &pooledHTTP3Body{
			ReadCloser: responseBody,
			release:    func() { t.release(s) },
		},
		TLS: &tls.ConnectionState{
			Version:            tls.VersionTLS13,
			NegotiatedProtocol: "h3",
			HandshakeComplete:  true,
		},
	}, nil
}

func (t *HTTP3Client) CloseIdleConnections() {
	t.mu.Lock()
	var closing []*EventConn
	for addr, s := range t.sessions {
		if s.active == 0 {
			delete(t.sessions, addr)
			closing = append(closing, s.conn)
		}
	}
	t.mu.Unlock()

	for _, conn := range closing {
		conn.Close()
	}
}

func (t *HTTP3Client) Close() error {
	t.mu.Lock()
	t.closed = true
	sessions := t.sessions
	t.sessions = nil
	t.mu.Unlock()

	for _, s := range sessions {
		s.conn.Close()
	}
	return nil
}
