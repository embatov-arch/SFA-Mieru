package udpcommon

import (
	"sync"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
)

// Each wire message type has its own pool; objects never cross protocol types.
type Pool[T any] struct{ pool sync.Pool }

func (p *Pool[T]) Get() *T {
	if v := p.pool.Get(); v != nil {
		return v.(*T)
	}
	return new(T)
}
func (p *Pool[T]) Put(v *T) {
	var zero T
	*v = zero
	p.pool.Put(v)
}

func Pack(data *buf.Buffer, headerSize int, header func(*buf.Buffer, int)) *buf.Buffer {
	length := data.Len()
	out := buf.NewSize(headerSize + length)
	header(out, length)
	common.Must(common.Error(out.Write(data.Bytes())))
	return out
}

// The callback must consume/copy bytes before returning. Payload length is
// captured before extending the header (Hysteria and TUIC encode that length).
func WithPacked(data *buf.Buffer, headerSize int, header func(*buf.Buffer, int), send func([]byte) error) error {
	if data.Start() >= headerSize {
		length := data.Len()
		h := buf.With(data.ExtendHeader(headerSize))
		defer data.Advance(headerSize)
		header(h, length)
		return send(data.Bytes())
	}
	out := Pack(data, headerSize, header)
	defer out.Release()
	return send(out.Bytes())
}

// Join borrows the fragment buffers. The caller releases all fragments once.
func Join[T any](parts []*T, data func(*T) *buf.Buffer) *buf.Buffer {
	length := 0
	for _, p := range parts {
		length += data(p).Len()
	}
	if length == 0 {
		return nil
	}
	out := buf.NewSize(length)
	for _, p := range parts {
		common.Must(common.Error(out.Write(data(p).Bytes())))
	}
	return out
}

func Deliver[T any](queue chan *T, message *T, release func(*T)) {
	if message == nil {
		return
	}
	select {
	case queue <- message:
	default:
		release(message)
	}
}
