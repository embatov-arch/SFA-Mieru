//go:build linux && (amd64 || arm64)

package tuicbridge

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"mirzaquic/purego/netbatch"
	"mirzaquic/purego/transport"
)

var ErrConnectedSocket = errors.New("tuic: connected UDP socket required")

// Client joins the existing connected-socket owner, TLS exporter and borrowed
// UDP writer. It does not own the dialer socket; close it only after Done.
// This is the UDP client core, not yet a net.Conn or a sing-box outbound.
// It creates exactly one Run goroutine, no per-packet worker or second queue.
type Client struct {
	loop      *transport.Loop
	writer    *BatchWriter
	done      chan struct{}
	reason    error // published by closing done, owner-local until then
	opsMu     sync.Mutex
	ops       []*ownerCall
	opsClosed error
	wake      func() error
	retire    map[uint64]struct{}
	batchGate chan struct{}
}

// DialConnected borrows the original connected UDP socket. The setup context
// limits establishment and authentication STREAM acknowledgement; lifetime
// controls the subsequent connection independently. QUIC acknowledgement
// does not prove that the TUIC server has accepted the account credentials.
// Callbacks in cfg run on the QUIC owner and must not block or call Client.Close.
func DialConnected(setup, lifetime context.Context, socket *net.UDPConn, cfg transport.EstablishSettings, user [16]byte, password string) (*Client, error) {
	if setup == nil || lifetime == nil || socket == nil {
		return nil, ErrConnectedSocket
	}
	if err := setup.Err(); err != nil {
		return nil, err
	}
	if err := lifetime.Err(); err != nil {
		return nil, err
	}
	peer, ok := socket.RemoteAddr().(*net.UDPAddr)
	if !ok || peer == nil {
		return nil, ErrConnectedSocket
	}
	start := time.Now()
	l, err := transport.NewClientLoop(socket, transport.ClientSettings{MaxConnections: 1, GSO: cfg.GSO, GRO: cfg.GRO, PMTU: cfg.MTU > 1200}, func() time.Duration { return time.Since(start) })
	if err != nil {
		return nil, err
	}
	c := &Client{loop: l, writer: NewBatchWriter(), done: make(chan struct{}), retire: make(map[uint64]struct{}), batchGate: make(chan struct{}, 1)}
	ready := make(chan struct{})
	var auth [50]byte
	auth[0] = 5
	copy(auth[2:18], user[:])
	var id uint64
	var tlsReady, opened, committed, released bool
	hooks := transport.LoopHooks{
		Closed: func(e error) {
			if e == nil {
				e = transport.ErrSessionClosed
			}
			c.reason = e
			c.closeCalls(e)
			c.writer.Closed(e)
			clear(auth[:])
			// A shared loop otherwise remains alive with zero connections.
			// One connected socket has exactly one session in this client.
			_ = l.Close()
		},
		Work: func(q *transport.Session, _ time.Duration) error {
			if released {
				return c.serviceCalls(q)
			}
			if !tlsReady {
				return nil
			}
			if !opened {
				var e error
				id, e = q.Open(true)
				if errors.Is(e, transport.ErrStreamLimit) {
					return nil
				}
				if e != nil {
					return e
				}
				opened = true
			}
			if !committed {
				if q.Available(id) < uint64(len(auth)) {
					return nil
				}
				if e := q.Write(id, auth[:], true, nil); e != nil {
					return e
				}
				committed = true
			}
			// Release succeeds only after data and FIN are acknowledged.
			// Retry on existing receive/readiness events, not a polling timer.
			if e := q.Release(id); e != nil {
				if errors.Is(e, transport.ErrStreamState) {
					return nil
				}
				return e
			}
			clear(auth[:])
			released = true
			close(ready)
			return nil
		},
		Datagrams: c.writer.Datagrams,
	}
	h, err := l.Dial(peer.AddrPort(), cfg, hooks, func(info transport.HandshakeInfo, _ *transport.SharedSession) error {
		state := info.TLS
		key, e := state.ExportKeyingMaterial(string(user[:]), []byte(password), 32)
		password = ""
		if e != nil {
			return e
		}
		copy(auth[18:], key)
		clear(key)
		tlsReady = true
		return nil
	})
	if err != nil {
		_ = l.Close()
		return nil, err
	}
	c.wake = h.Wake
	if err = c.writer.Bind(c.wake); err != nil {
		_ = l.Close()
		return nil, err
	}
	go func() {
		e := l.Run(lifetime, transport.LoopHooks{})
		if c.reason == nil {
			c.reason = e
		}
		if c.reason == nil {
			c.reason = transport.ErrSessionClosed
		}
		c.closeCalls(c.reason)
		c.writer.Closed(c.reason)
		close(c.done)
	}()
	select {
	case <-ready:
		if e := setup.Err(); e != nil {
			c.Close()
			return nil, e
		}
		select {
		case <-c.done:
			return nil, c.reason
		default:
		}
		return c, nil
	case <-c.done:
		return nil, c.reason
	case <-setup.Done():
		c.Close()
		return nil, setup.Err()
	}
}

// WriteBatch borrows caller-owned buffers until completion or cancellation.
// A concurrent submission receives ErrWriterBusy, never a hidden queue.
func (c *Client) WriteBatch(ctx context.Context, packets []Packet) (WriteResult, error) {
	if e := c.enterBatch(ctx); e != nil {
		return WriteResult{}, e
	}
	defer c.leaveBatch()
	return c.writer.WriteBatch(ctx, packets)
}

// Done closes only after the owner has stopped using the original socket.
func (c *Client) Done() <-chan struct{} { return c.done }

// Err is nil while running, and the terminal reason after Done closes.
func (c *Client) Err() error {
	select {
	case <-c.done:
		return c.reason
	default:
		return nil
	}
}

// Close joins the sole owner. Never invoke it from an owner callback.
// It deliberately does not close or duplicate the caller-owned UDP socket.
func (c *Client) Close() { _ = c.loop.Close(); <-c.done }

// AuditStats is a snapshot only after the QUIC owner has stopped.
// Never read owner-local native counters concurrently with packet processing.
func (c *Client) AuditStats() (transport.LoopStats, netbatch.Counters, bool) {
	select {
	case <-c.done:
		b, ok := c.loop.SharedBatchStats()
		return c.loop.Stats(), b, ok
	default:
		return transport.LoopStats{}, netbatch.Counters{}, false
	}
}
