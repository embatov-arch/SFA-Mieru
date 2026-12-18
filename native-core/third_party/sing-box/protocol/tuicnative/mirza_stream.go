//go:build linux && with_ngtcp2 && cgo

package tuicnative

import (
	"bytes"
	"context"
	"net"
	"os"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// Explicit net.Conn deadlines, not transport polling. Each direction has
// at most one timer and only when its caller sets a nonzero deadline.
type mirzaDeadline struct {
	mu    sync.Mutex
	at    time.Time
	timer *time.Timer
	epoch uint64
	ops   map[*mirzaDeadlineOp]struct{}
}
type mirzaDeadlineOp struct{ cancel context.CancelCauseFunc }

func (d *mirzaDeadline) begin(parent context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(parent)
	op := &mirzaDeadlineOp{cancel: cancel}
	d.mu.Lock()
	if d.ops == nil {
		d.ops = make(map[*mirzaDeadlineOp]struct{})
	}
	d.ops[op] = struct{}{}
	if !d.at.IsZero() && !time.Now().Before(d.at) {
		cancel(os.ErrDeadlineExceeded)
	}
	d.mu.Unlock()
	return ctx, func() { d.mu.Lock(); delete(d.ops, op); d.mu.Unlock(); cancel(nil) }
}
func (d *mirzaDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.at = t
	d.epoch++
	epoch := d.epoch
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	if t.IsZero() {
		return
	}
	fire := func() {
		for op := range d.ops {
			op.cancel(os.ErrDeadlineExceeded)
		}
	}
	if !time.Now().Before(t) {
		fire()
		return
	}
	d.timer = time.AfterFunc(time.Until(t), func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.epoch == epoch {
			fire()
			d.timer = nil
		}
	})
}
func (d *mirzaDeadline) stop() { d.set(time.Time{}) }
func mirzaOperationError(ctx context.Context, e error) error {
	if e != nil {
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
	}
	return e
}

type mirzaStream struct {
	s                *mirzaSession
	id               int64
	dst              M.Socksaddr
	rctx, wctx       context.Context
	rcancel, wcancel context.CancelCauseFunc
	rd, wd           mirzaDeadline
	wmu              sync.Mutex
	writeClosed      bool
	once             sync.Once
}

func (c *mirzaClient) DialConn(ctx context.Context, dst M.Socksaddr) (net.Conn, error) {
	s, e := c.acquire(ctx)
	if e != nil {
		return nil, e
	}
	id, e := s.conn.Open(ctx, false)
	if e != nil {
		c.release(s)
		return nil, e
	}
	var header bytes.Buffer
	if c.hysteria2 {
		request,err:=hy2TCPRequest(dst)
		if err!=nil{_ = s.conn.Abort(id,0);c.release(s);return nil,err}
		header.Write(request)
	} else {
		header.Write([]byte{5,1})
		if e=addressSerializer.WriteAddrPort(&header,dst);e!=nil {
			_ = s.conn.Abort(id,0);c.release(s);return nil,e
		}
	}
	if _,e=s.conn.Write(ctx,id,header.Bytes());e!=nil {
		_ = s.conn.Abort(id,0);c.release(s);return nil,e
	}
	if c.hysteria2 {
		if e=s.conn.WaitHysteria2Response(ctx,id);e!=nil {
			_ = s.conn.Abort(id,0);c.release(s);return nil,e
		}
	}
	rctx, rcancel := context.WithCancelCause(s.ctx)
	wctx, wcancel := context.WithCancelCause(s.ctx)
	return &mirzaStream{s: s, id: id, dst: dst, rctx: rctx, wctx: wctx, rcancel: rcancel, wcancel: wcancel}, nil
}
func (s *mirzaStream) Read(b []byte) (int, error) {
	ctx, done := s.rd.begin(s.rctx)
	defer done()
	n, e := s.s.conn.Read(ctx, s.id, b)
	return n, mirzaOperationError(ctx, e)
}
func (s *mirzaStream) Write(b []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.writeClosed {
		return 0, net.ErrClosed
	}
	ctx, done := s.wd.begin(s.wctx)
	defer done()
	n, e := s.s.conn.Write(ctx, s.id, b)
	return n, mirzaOperationError(ctx, e)
}
func (s *mirzaStream) CloseWrite() error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.writeClosed {
		return nil
	}
	ctx, done := s.wd.begin(s.wctx)
	defer done()
	e := s.s.conn.CloseWrite(ctx, s.id)
	if e == nil {
		s.writeClosed = true
	}
	return mirzaOperationError(ctx, e)
}
func (s *mirzaStream) CloseRead() error { s.rcancel(net.ErrClosed); return s.s.conn.StopRead(s.id) }
func (s *mirzaStream) Close() error {
	var e error
	s.once.Do(func() {
		s.rcancel(net.ErrClosed)
		s.wcancel(net.ErrClosed)
		s.rd.stop()
		s.wd.stop()
		e = s.s.conn.Finish(s.id)
		s.s.owner.release(s.s)
	})
	return e
}
func (s *mirzaStream) LocalAddr() net.Addr                { return s.s.raw.LocalAddr() }
func (s *mirzaStream) RemoteAddr() net.Addr               { return s.dst }
func (s *mirzaStream) SetDeadline(t time.Time) error      { s.rd.set(t); s.wd.set(t); return nil }
func (s *mirzaStream) SetReadDeadline(t time.Time) error  { s.rd.set(t); return nil }
func (s *mirzaStream) SetWriteDeadline(t time.Time) error { s.wd.set(t); return nil }

var _ net.Conn = (*mirzaStream)(nil)
