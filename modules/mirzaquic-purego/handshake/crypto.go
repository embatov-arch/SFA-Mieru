package handshake

import (
	"fmt"
	"mirzaquic/purego/wire"
)

type fragment struct {
	offset uint64
	data   []byte
}

func (f fragment) end() uint64 { return f.offset + uint64(len(f.data)) }

// CryptoRX retains only missing, out-of-order bytes. In-order bytes are passed
// directly to the consumer. The receive window is an explicit connection policy,
// not an additional throughput queue. The consumer must consume synchronously.
type CryptoRX struct {
	next, window uint64
	fragments    []fragment
}

func NewCryptoRX(window uint64) CryptoRX { return CryptoRX{window: window} }
func (r *CryptoRX) Offset() uint64       { return r.next }
func (r *CryptoRX) Push(offset uint64, b []byte, consume func([]byte) error) error {
	if offset > wire.MaxVarint || uint64(len(b)) > wire.MaxVarint-offset {
		return wire.ErrInvalid
	}
	end := offset + uint64(len(b))
	if end <= r.next {
		return nil
	}
	if end-r.next > r.window {
		return fmt.Errorf("CRYPTO_BUFFER_EXCEEDED")
	}
	if offset < r.next {
		b = b[r.next-offset:]
		offset = r.next
	}
	for len(b) > 0 {
		if offset == r.next {
			// Consume only up to the first buffered interval, then drain that interval.
			n := len(b)
			if len(r.fragments) > 0 && r.fragments[0].offset-offset < uint64(n) {
				n = int(r.fragments[0].offset - offset)
			}
			if n > 0 {
				if e := consume(b[:n]); e != nil {
					return e
				}
				r.next += uint64(n)
			}
			for len(r.fragments) > 0 && r.fragments[0].offset == r.next {
				f := r.fragments[0]
				if e := consume(f.data); e != nil {
					return e
				}
				r.next = f.end()
				copy(r.fragments, r.fragments[1:])
				r.fragments[len(r.fragments)-1] = fragment{}
				r.fragments = r.fragments[:len(r.fragments)-1]
			}
			if end <= r.next {
				return nil
			}
			b = b[r.next-offset:]
			offset = r.next
			continue
		}
		// Insert only portions not already stored. Existing fragments never move
		// their payload, only descriptors. No duplicate data allocation.
		i := 0
		for i < len(r.fragments) && r.fragments[i].end() <= offset {
			i++
		}
		if i < len(r.fragments) && r.fragments[i].offset <= offset {
			n := r.fragments[i].end() - offset
			if n >= uint64(len(b)) {
				return nil
			}
			offset += n
			b = b[n:]
			continue
		}
		n := len(b)
		if i < len(r.fragments) && r.fragments[i].offset-offset < uint64(n) {
			n = int(r.fragments[i].offset - offset)
		}
		f := fragment{offset, append([]byte(nil), b[:n]...)}
		r.fragments = append(r.fragments, fragment{})
		copy(r.fragments[i+1:], r.fragments[i:])
		r.fragments[i] = f
		offset += uint64(n)
		b = b[n:]
	}
	return nil
}
