package udpcommon

import (
	"errors"
	"sync/atomic"

	"github.com/sagernet/quic-go"
)

// NextID reserves zero for unfragmented packets and wraps at the wire width.
func NextID(counter *atomic.Uint32) uint16 {
	for {
		old := counter.Load()
		next := old + 1
		if next == 0 || next > 65535 {
			next = 1
		}
		if counter.CompareAndSwap(old, next) {
			return uint16(next)
		}
	}
}

// Send retains the caller's ownership of the original packet. QUIC supplies
// the current maximum DATAGRAM payload, including the protocol header.
// A fragment is released immediately after its synchronous send completes.
func Send[T any](message *T, payload []byte, headerSize func(*T) int, send func(*T) error, nextID func() uint16, fragment func(*T, []byte, uint16, uint8, uint8) *T, release func(*T)) error {
	err := send(message)
	if err == nil {
		return nil
	}
	var tooLarge *quic.DatagramTooLargeError
	if !errors.As(err, &tooLarge) {
		return err
	}
	limit := tooLarge.MaxDatagramPayloadSize - int64(headerSize(message))
	if limit <= 0 || limit >= int64(len(payload)) {
		return err
	}
	count := (int64(len(payload)) + limit - 1) / limit
	if count > 255 {
		return err
	}
	id := nextID()
	// Use the largest header (the first one for TUIC) for a conservative split.
	// No additional queue or retry of a partly transmitted UDP datagram.
	for index := int64(0); index < count; index++ {
		size := min(int(limit), len(payload))
		part := fragment(message, payload[:size], id, uint8(index), uint8(count))
		sendErr := send(part)
		release(part)
		if sendErr != nil {
			return sendErr
		}
		payload = payload[size:]
	}
	return nil
}
