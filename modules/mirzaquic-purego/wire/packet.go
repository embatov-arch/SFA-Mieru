// Package wire implements QUIC v1 packet framing and protection primitives.
// Algorithms follow ngtcp2 (lib/ngtcp2_conv.c, lib/ngtcp2_pkt.c) and RFC 9000.
package wire

import (
	"encoding/binary"
	"errors"
)

const MaxVarint uint64 = 1<<62 - 1

var (
	ErrInvalid     = errors.New("quic: invalid packet or integer")
	ErrTruncated   = errors.New("quic: truncated packet")
	ErrUnsupported = errors.New("quic: unsupported packet type or version")
)

func VarintLen(v uint64) int {
	switch {
	case v < 1<<6:
		return 1
	case v < 1<<14:
		return 2
	case v < 1<<30:
		return 4
	case v <= MaxVarint:
		return 8
	default:
		return 0
	}
}
func AppendVarint(dst []byte, v uint64) ([]byte, error) {
	switch VarintLen(v) {
	case 1:
		return append(dst, byte(v)), nil
	case 2:
		return binary.BigEndian.AppendUint16(dst, uint16(v)|0x4000), nil
	case 4:
		return binary.BigEndian.AppendUint32(dst, uint32(v)|0x80000000), nil
	case 8:
		return binary.BigEndian.AppendUint64(dst, v|0xc000000000000000), nil
	}
	return dst, ErrInvalid
}
func ReadVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, ErrTruncated
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, ErrTruncated
	}
	switch n {
	case 1:
		return uint64(b[0]), n, nil
	case 2:
		return uint64(binary.BigEndian.Uint16(b) & 0x3fff), n, nil
	case 4:
		return uint64(binary.BigEndian.Uint32(b) & 0x3fffffff), n, nil
	default:
		return binary.BigEndian.Uint64(b) & MaxVarint, n, nil
	}
}

// DecodePacketNumber is the ngtcp2 packet-number reconstruction algorithm.
// largest == -1 denotes a packet number space with no received packets.
func DecodePacketNumber(largest int64, truncated uint32, n int) (uint64, error) {
	if largest < -1 || largest >= int64(MaxVarint) || n < 1 || n > 4 {
		return 0, ErrInvalid
	}
	expected := uint64(largest + 1)
	win := uint64(1) << (8 * n)
	half := win / 2
	mask := win - 1
	if uint64(truncated) > mask {
		return 0, ErrInvalid
	}
	candidate := (expected &^ mask) | uint64(truncated)
	if candidate+half <= expected && candidate <= MaxVarint-win {
		candidate += win
	} else if candidate > expected+half && candidate >= win {
		candidate -= win
	}
	if candidate > MaxVarint {
		return 0, ErrInvalid
	}
	return candidate, nil
}

type Kind uint8

const (
	Initial Kind = iota
	ZeroRTT
	Handshake
	Retry
	Short
	VersionNegotiation
)

// Header aliases the input buffer. End is the length of this packet, not the UDP datagram.
// PNOffset locates the protected packet number. It is -1 for Retry/VN.
type Header struct {
	Kind              Kind
	Version           uint32
	DCID, SCID, Token []byte
	PNOffset, End     int
}

func ParseHeader(b []byte, shortCIDLen int) (Header, error) {
	h := Header{PNOffset: -1}
	if len(b) < 1 {
		return h, ErrTruncated
	}
	if b[0]&0x80 == 0 {
		if shortCIDLen < 0 || shortCIDLen > 20 {
			return h, ErrInvalid
		}
		if len(b) < 1+shortCIDLen+1 {
			return h, ErrTruncated
		}
		h.Kind = Short
		h.DCID = b[1 : 1+shortCIDLen]
		h.PNOffset = 1 + shortCIDLen
		h.End = len(b)
		return h, nil
	}
	if len(b) < 7 {
		return h, ErrTruncated
	}
	h.Version = binary.BigEndian.Uint32(b[1:5])
	i := 5
	d := int(b[i])
	i++
	if d > 20 {
		return h, ErrInvalid
	}
	if len(b)-i < d+1 {
		return h, ErrTruncated
	}
	h.DCID = b[i : i+d]
	i += d
	s := int(b[i])
	i++
	if s > 20 {
		return h, ErrInvalid
	}
	if len(b)-i < s {
		return h, ErrTruncated
	}
	h.SCID = b[i : i+s]
	i += s
	if h.Version == 0 {
		if len(b)-i < 4 || (len(b)-i)%4 != 0 {
			return h, ErrInvalid
		}
		h.Kind = VersionNegotiation
		h.End = len(b)
		return h, nil
	}
	if h.Version != 1 {
		return h, ErrUnsupported
	}
	h.Kind = Kind((b[0] >> 4) & 3)
	if h.Kind == Retry {
		if len(b)-i <= 16 {
			return h, ErrTruncated
		}
		h.Token = b[i : len(b)-16]
		h.End = len(b)
		return h, nil
	}
	if h.Kind == Initial {
		l, n, e := ReadVarint(b[i:])
		if e != nil {
			return h, e
		}
		i += n
		if l > uint64(len(b)-i) {
			return h, ErrTruncated
		}
		h.Token = b[i : i+int(l)]
		i += int(l)
	}
	l, n, e := ReadVarint(b[i:])
	if e != nil {
		return h, e
	}
	i += n
	if l < 1 {
		return h, ErrInvalid
	}
	if l > uint64(len(b)-i) {
		return h, ErrTruncated
	}
	h.PNOffset = i
	h.End = i + int(l)
	return h, nil
}

// AppendHeader appends an unprotected v1 header, including the truncated PN.
// payloadLen includes the plaintext frames only; the 16-byte AEAD tag is added here.
func AppendHeader(dst []byte, kind Kind, dcid, scid, token []byte, pn uint64, pnLen, payloadLen int) ([]byte, int, error) {
	if len(dcid) > 20 || len(scid) > 20 || pn > MaxVarint || pnLen < 1 || pnLen > 4 || payloadLen < 0 || uint64(payloadLen) > MaxVarint-20 {
		return dst, 0, ErrInvalid
	}
	if kind != Short && kind != Initial && kind != Handshake && kind != ZeroRTT {
		return dst, 0, ErrUnsupported
	}
	if kind != Initial && len(token) != 0 || kind == Short && len(scid) != 0 {
		return dst, 0, ErrInvalid
	}
	start := len(dst)
	if kind == Short {
		dst = append(dst, 0x40|byte(pnLen-1))
		dst = append(dst, dcid...)
	} else {
		dst = append(dst, 0xc0|byte(kind<<4)|byte(pnLen-1), 0, 0, 0, 1, byte(len(dcid)))
		dst = append(dst, dcid...)
		dst = append(dst, byte(len(scid)))
		dst = append(dst, scid...)
		if kind == Initial {
			dst, _ = AppendVarint(dst, uint64(len(token)))
			dst = append(dst, token...)
		}
		dst, _ = AppendVarint(dst, uint64(payloadLen)+uint64(pnLen)+16)
	}
	offset := len(dst) - start
	for i := pnLen - 1; i >= 0; i-- {
		dst = append(dst, byte(pn>>uint(i*8)))
	}
	return dst, offset, nil
}
