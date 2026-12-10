package udpcommon

import (
	"errors"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// BorrowPacked returns a view into the caller's buffer, including the header.
// The caller must retain that buffer until the synchronous send returns.
// The original payload view is restored before returning.
func BorrowPacked(data *buf.Buffer, size int, header func(*buf.Buffer, int)) []byte {
	if data.Start() < size {
		return nil
	}
	length := data.Len()
	h := buf.With(data.ExtendHeader(size))
	defer data.Advance(size)
	header(h, length)
	return data.Bytes()
}

// WriteBatch sends consecutive packets in bounded groups and consumes every
// input buffer. The single-packet path retains existing fragmentation and
// insufficient-headroom behavior. Only an unaccepted packet can be retried.
func WriteBatch(
	buffers []*buf.Buffer,
	destinations []M.Socksaddr,
	pack func(*buf.Buffer, M.Socksaddr) []byte,
	send func([][]byte) (int, error),
	single func(*buf.Buffer, M.Socksaddr) error,
) error {
	pos := 0
	defer func() { buf.ReleaseMulti(buffers[pos:]) }()
	if len(buffers) != len(destinations) {
		return errors.New("invalid UDP batch")
	}

	var group [32][]byte
	var tooBig error
	for pos < len(buffers) {
		count := 0
		if pack != nil && send != nil {
			for count < len(group) && pos+count < len(buffers) {
				wire := pack(buffers[pos+count], destinations[pos+count])
				if wire == nil {
					break
				}
				group[count] = wire
				count++
			}
		}
		if count > 0 {
			n, err := send(group[:count])
			clear(group[:count])
			if n < 0 || n > count {
				return errors.New("invalid QUIC batch result")
			}
			buf.ReleaseMulti(buffers[pos : pos+n])
			pos += n
			if err == nil {
				if n != count {
					return errors.New("incomplete QUIC batch")
				}
				continue
			}
			var sizeErr *quic.DatagramTooLargeError
			if !errors.As(err, &sizeErr) || n == count {
				return err
			}
			// Retry only the first rejected packet through the old path.
		}
		index := pos
		pos++
		if err := single(buffers[index], destinations[index]); err != nil {
			if N.IsPacketTooBig(err) {
				tooBig = err
				continue
			}
			return err
		}
	}
	return tooBig
}
