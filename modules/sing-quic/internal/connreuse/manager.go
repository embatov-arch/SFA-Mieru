package connreuse

import (
	"context"
	"sync"
)

// Manager owns only transport reuse and a single shared connection attempt.
// Protocol-specific dialing, authentication and session maps stay with T.
type Manager[T any] struct {
	mu      sync.Mutex
	conn    *T
	pending *offer[T]
}
type offer[T any] struct {
	done      chan struct{}
	cancel    context.CancelCauseFunc
	conn      *T
	err       error
	discarded bool
	cause     error
}

func (m *Manager[T]) Current() *T {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.conn
}
func (m *Manager[T]) Offer(ctx, lifetime context.Context, active func(*T) bool, dial func(context.Context) (*T, error), closeConn func(*T, error)) (*T, error) {
	m.mu.Lock()
	if c := m.conn; c != nil && active(c) {
		m.mu.Unlock()
		return c, nil
	}
	p := m.pending
	if p == nil {
		if lifetime == nil {
			lifetime = context.Background()
		}
		offerCtx, cancel := context.WithCancelCause(lifetime)
		p = &offer[T]{done: make(chan struct{}), cancel: cancel}
		m.pending = p
		m.mu.Unlock()
		go m.complete(p, offerCtx, dial, closeConn)
	} else {
		m.mu.Unlock()
	}
	select {
	case <-p.done:
		return p.conn, p.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (m *Manager[T]) complete(p *offer[T], ctx context.Context, dial func(context.Context) (*T, error), closeConn func(*T, error)) {
	conn, err := dial(ctx)
	p.cancel(nil)
	m.mu.Lock()
	discard := p.discarded
	if discard {
		if p.cause != nil {
			err = p.cause
		}
		p.err = err
	} else {
		p.conn, p.err = conn, err
		if err == nil {
			m.conn = conn
		}
	}
	if m.pending == p {
		m.pending = nil
	}
	close(p.done)
	m.mu.Unlock()
	if discard && conn != nil {
		closeConn(conn, err)
	}
}
func (m *Manager[T]) Close(err error, closeConn func(*T, error)) {
	m.mu.Lock()
	conn, p := m.conn, m.pending
	m.conn = nil
	if p != nil {
		p.discarded = true
		p.cause = err
	}
	m.mu.Unlock()
	if p != nil {
		p.cancel(err)
	}
	if conn != nil {
		closeConn(conn, err)
	}
}
