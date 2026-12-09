package udpcommon

import (
	"context"
	"io"
	"os"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type BatchReader[T any] struct {
	ctx          context.Context
	queue        <-chan *T
	deadline     func() chan struct{}
	take         func(*T) (*buf.Buffer, M.Socksaddr)
	options      N.ReadWaitOptions
	buffers      []*buf.Buffer
	destinations []M.Socksaddr
}

func NewBatchReader[T any](
	ctx context.Context,
	queue <-chan *T,
	deadline func() chan struct{},
	take func(*T) (*buf.Buffer, M.Socksaddr),
) *BatchReader[T] {
	return &BatchReader[T]{
		ctx:      ctx,
		queue:    queue,
		deadline: deadline,
		take:     take,
	}
}

func (r *BatchReader[T]) InitializeReadWaiter(
	options N.ReadWaitOptions,
) bool {
	r.options = options
	return false
}

func (r *BatchReader[T]) appendPacket(p *T) {
	buffer, destination := r.take(p)

	buffer = r.options.Copy(buffer)

	r.buffers = append(r.buffers, buffer)
	r.destinations = append(r.destinations, destination)
}

func (r *BatchReader[T]) WaitReadPackets() (
	[]*buf.Buffer, []M.Socksaddr, error,
) {
	clear(r.buffers)
	clear(r.destinations)
	r.buffers = r.buffers[:0]
	r.destinations = r.destinations[:0]

	limit := min(max(r.options.BatchSize, 1), 64)

	select {
	case p, ok := <-r.queue:
		if !ok {
			return nil, nil, io.ErrClosedPipe
		}
		r.appendPacket(p)
	case <-r.ctx.Done():
		return nil, nil, io.ErrClosedPipe
	case <-r.deadline():
		return nil, nil, os.ErrDeadlineExceeded
	}

	for len(r.buffers) < limit {
		select {
		case p, ok := <-r.queue:
			if !ok {
				return r.buffers, r.destinations, nil
			}
			r.appendPacket(p)
		default:
			return r.buffers, r.destinations, nil
		}
	}

	return r.buffers, r.destinations, nil
}
