// Package tuicwire handles TUIC v5 wire metadata without retaining payloads.
// It intentionally has no QUIC state, queues, network I/O or timers.
package tuicwire

import (
	"encoding/binary"
	"errors"
)

const FixedPacketHeader = 10
const MaxAddress = 259
const MaxPacketHeader = FixedPacketHeader + MaxAddress

var ErrPacket = errors.New("tuic: invalid packet header or fragment size")

// FragmentPlan uses the larger of first and continuation address overheads,
// matching the legacy TUIC adapter. Empty UDP datagrams use one fragment.
func FragmentPlan(payload, limit, firstAddress, nextAddress int) (chunk, total int, err error) {
	if payload < 0 || payload > 65535 || firstAddress < 1 || firstAddress > MaxAddress || nextAddress < 1 || nextAddress > MaxAddress || limit <= FixedPacketHeader+max(firstAddress, nextAddress) {
		return 0, 0, ErrPacket
	}
	chunk = min(65535, limit-FixedPacketHeader-max(firstAddress, nextAddress))
	total = max(1, (payload+chunk-1)/chunk)
	if total > 255 {
		return 0, 0, ErrPacket
	}
	return chunk, total, nil
}

// Header writes into caller-owned memory. addr is the existing TUIC
// AddressSerializer encoding; no new address conversion or payload copy.
// Continuations must use the single-byte empty address (0xff).
func Header(dst []byte, association, sequence uint16, total, index int, addr []byte, payloadLen int) ([]byte, error) {
	if total < 1 || total > 255 || index < 0 || index >= total || payloadLen < 0 || payloadLen > 65535 || !validAddress(addr, index) || cap(dst) < FixedPacketHeader+len(addr) {
		return nil, ErrPacket
	}
	dst = dst[:FixedPacketHeader+len(addr)]
	dst[0], dst[1] = 5, 2
	binary.BigEndian.PutUint16(dst[2:4], association)
	binary.BigEndian.PutUint16(dst[4:6], sequence)
	dst[6], dst[7] = byte(total), byte(index)
	binary.BigEndian.PutUint16(dst[8:10], uint16(payloadLen))
	copy(dst[10:], addr)
	return dst, nil
}
func validAddress(b []byte, index int) bool {
	if len(b) == 0 {
		return false
	}
	if index != 0 {
		return len(b) == 1 && b[0] == 0xff
	}
	switch b[0] {
	case 0:
		return len(b) >= 5 && int(b[1])+4 == len(b) && b[1] != 0
	case 1:
		return len(b) == 7
	case 2:
		return len(b) == 19
	}
	return false
}

// Parse returns borrowed serialized address and payload slices. The callback
// must consume them synchronously or transfer to its existing owning buffer.
func Parse(b []byte) (association, sequence uint16, total, index int, addr, payload []byte, err error) {
	if len(b) < FixedPacketHeader+1 || b[0] != 5 || b[1] != 2 {
		err = ErrPacket
		return
	}
	total, index = int(b[6]), int(b[7])
	size := int(binary.BigEndian.Uint16(b[8:10]))
	if total < 1 || index >= total || size > len(b)-FixedPacketHeader-1 {
		err = ErrPacket
		return
	}
	off := len(b) - size
	addr = b[10:off:off]
	if !validAddress(addr, index) {
		err = ErrPacket
		addr = nil
		return
	}
	association, sequence = binary.BigEndian.Uint16(b[2:4]), binary.BigEndian.Uint16(b[4:6])
	payload = b[off:len(b):len(b)]
	return
}
