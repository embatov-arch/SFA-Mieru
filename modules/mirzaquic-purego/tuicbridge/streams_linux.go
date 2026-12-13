//go:build linux && (amd64 || arm64)

package tuicbridge

import (
	"context"
	"errors"
	"mirzaquic/purego/stream"
	"mirzaquic/purego/transport"
	"net"
	"sync/atomic"
)

// ownerCall retains only the current application operation; payload remains
// with the caller until that operation returns or transfers ownership to TX.
// No new owner, polling timer or packet queue.
type ownerCall struct {
	run  func(*transport.Session) error
	done chan struct{}
	err  error
}

func (c *Client) cancelCall(r *ownerCall, e error) {
	c.opsMu.Lock()
	defer c.opsMu.Unlock()
	for i, v := range c.ops {
		if v == r {
			copy(c.ops[i:], c.ops[i+1:])
			c.ops[len(c.ops)-1] = nil
			c.ops = c.ops[:len(c.ops)-1]
			r.err = e
			close(r.done)
			return
		}
	}
}
func (c *Client) call(ctx context.Context, f func(*transport.Session) error) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	r := &ownerCall{run: f, done: make(chan struct{})}
	c.opsMu.Lock()
	if c.opsClosed != nil {
		e := c.opsClosed
		c.opsMu.Unlock()
		return e
	}
	c.ops = append(c.ops, r)
	c.opsMu.Unlock()
	if e := c.wake(); e != nil {
		c.cancelCall(r, e)
	}
	select {
	case <-r.done:
	case <-ctx.Done():
		c.cancelCall(r, ctx.Err())
		<-r.done
	}
	return r.err
}
func (c *Client) serviceCalls(q *transport.Session) error {
	c.opsMu.Lock()
	defer c.opsMu.Unlock()
	// Retry only on existing readiness events; no timer or busy loop.
	n := 0
	for _, r := range c.ops {
		e := r.run(q)
		if errors.Is(e, stream.ErrBlocked) || errors.Is(e, transport.ErrStreamLimit) {
			c.ops[n] = r
			n++
			continue
		}
		r.err = e
		close(r.done)
	}
	clear(c.ops[n:])
	c.ops = c.ops[:n]
	for id := range c.retire {
		e := q.Release(id)
		if e == nil || !errors.Is(e, transport.ErrStreamState) {
			delete(c.retire, id)
		}
	}
	return nil
}
func (c *Client) closeCalls(e error) {
	c.opsMu.Lock()
	defer c.opsMu.Unlock()
	if c.opsClosed == nil {
		c.opsClosed = e
	}
	for _, r := range c.ops {
		r.err = c.opsClosed
		close(r.done)
	}
	clear(c.ops)
	c.ops = nil
	clear(c.retire)
}
func (c *Client) enterBatch(ctx context.Context) error {
	select {
	case c.batchGate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return c.reason
	}
}
func (c *Client) leaveBatch() { <-c.batchGate }
func (c *Client) SendDatagram(ctx context.Context, b []byte) error {
	if e := c.enterBatch(ctx); e != nil {
		return e
	}
	defer c.leaveBatch()
	return c.writer.WriteRaw(ctx, b)
}
func (c *Client) Open(ctx context.Context, uni bool) (int64, error) {
	var id uint64
	e := c.call(ctx, func(q *transport.Session) error { var e error; id, e = q.Open(uni); return e })
	return int64(id), e
}
func (c *Client) Read(ctx context.Context, id int64, b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	var n int
	e := c.call(ctx, func(q *transport.Session) error { var e error; n, e = q.ReadStream(uint64(id), b); return e })
	return n, e
}

// Standard net.Conn.Write cannot retain the caller's mutable slice after
// returning. Copy exactly once into the existing reliable TX ownership store.
func (c *Client) Write(ctx context.Context, id int64, b []byte) (int, error) {
	return c.write(ctx, id, b, nil)
}

// WriteOwned transfers original caller storage, including on failure. The
// release callback is invoked once after all accepted ranges are ACKed/aborted.
func (c *Client) WriteOwned(ctx context.Context, id int64, b []byte, release func()) (int, error) {
	if release == nil {
		return c.Write(ctx, id, b)
	}
	var refs atomic.Int64
	refs.Store(1)
	drop := func() {
		if refs.Add(-1) == 0 {
			release()
		}
	}
	defer drop()
	return c.write(ctx, id, b, func() func([]byte) { refs.Add(1); return func([]byte) { drop() } })
}
func (c *Client) write(ctx context.Context, id int64, b []byte, own func() func([]byte)) (int, error) {
	total := 0
	for len(b) > 0 {
		var n int
		e := c.call(ctx, func(q *transport.Session) error {
			available, e := q.WriteAvailable(uint64(id))
			if e != nil {
				return e
			}
			if available == 0 {
				return stream.ErrBlocked
			}
			k := int(min(uint64(len(b)), available, 65536))
			data := b[:k:k]
			var free func([]byte)
			if own == nil {
				data = append(make([]byte, 0, k), data...)
			} else {
				free = own()
			}
			if e = q.Write(uint64(id), data, false, free); e != nil {
				if free != nil {
					free(data)
				}
				return e
			}
			n = k
			return nil
		})
		total += n
		b = b[n:]
		if e != nil {
			return total, e
		}
	}
	return total, nil
}
func (c *Client) CloseWrite(ctx context.Context, id int64) error {
	return c.call(ctx, func(q *transport.Session) error { return q.Write(uint64(id), nil, true, nil) })
}
func (c *Client) StopRead(id int64) error {
	return c.call(context.Background(), func(q *transport.Session) error { return q.StopReading(uint64(id), 0) })
}
func (c *Client) Release(ctx context.Context, id int64) error {
	return c.call(ctx, func(q *transport.Session) error {
		e := q.Release(uint64(id))
		if errors.Is(e, transport.ErrStreamState) {
			return stream.ErrBlocked
		}
		return e
	})
}
func (c *Client) Finish(id int64) error             { return c.finish(id, false, 0) }
func (c *Client) Abort(id int64, code uint64) error { return c.finish(id, true, code) }
func (c *Client) finish(id int64, abort bool, code uint64) error {
	if id < 0 {
		return net.ErrClosed
	}
	return c.call(context.Background(), func(q *transport.Session) error {
		var e error
		if abort {
			e = q.Reset(uint64(id), code)
		} else {
			e = q.Write(uint64(id), nil, true, nil)
		}
		if e != nil && !errors.Is(e, stream.ErrClosed) {
			return e
		}
		if id&2 == 0 {
			if e = q.StopReading(uint64(id), code); e != nil {
				return e
			}
		}
		c.retire[uint64(id)] = struct{}{}
		return nil
	})
}
