package wire

// Packet protection follows ngtcp2 crypto/shared.c and RFC 9001. Use Go's
// standard cryptographic primitives; never implement AES or GCM in this module.
import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"
)

var initialSalt = [...]byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

func extract(h func() hash.Hash, salt, secret []byte) []byte {
	m := hmac.New(h, salt)
	m.Write(secret)
	return m.Sum(nil)
}

// All QUIC labels used here require at most one HKDF digest block.
func expandLabel(h func() hash.Hash, secret []byte, label string, n int) []byte {
	label = "tls13 " + label
	info := []byte{byte(n >> 8), byte(n), byte(len(label))}
	info = append(info, label...)
	info = append(info, 0, 1)
	m := hmac.New(h, secret)
	m.Write(info)
	return m.Sum(nil)[:n]
}
func InitialSecrets(dcid []byte) (client, server []byte) {
	s := extract(sha256.New, initialSalt[:], dcid)
	return expandLabel(sha256.New, s, "client in", 32), expandLabel(sha256.New, s, "server in", 32)
}

type Suite uint16

const (
	AES128GCM Suite = 0x1301
	AES256GCM Suite = 0x1302
)

type Keys struct {
	aead  cipher.AEAD
	hp    cipher.Block
	iv    [12]byte
	nonce [12]byte
	mask  [16]byte
}

// Keys are owned by one connection event loop. They are NOT concurrency-safe.
func NewKeys(suite Suite, secret []byte) (*Keys, error) {
	var h func() hash.Hash
	var n int
	switch suite {
	case AES128GCM:
		h = sha256.New
		n = 16
	case AES256GCM:
		h = sha512.New384
		n = 32
	default:
		return nil, ErrUnsupported
	}
	if len(secret) != h().Size() {
		return nil, ErrInvalid
	}
	a, e := aes.NewCipher(expandLabel(h, secret, "quic key", n))
	if e != nil {
		return nil, e
	}
	g, e := cipher.NewGCM(a)
	if e != nil {
		return nil, e
	}
	hp, e := aes.NewCipher(expandLabel(h, secret, "quic hp", n))
	if e != nil {
		return nil, e
	}
	k := &Keys{aead: g, hp: hp}
	copy(k.iv[:], expandLabel(h, secret, "quic iv", 12))
	return k, nil
}
func (k *Keys) makeNonce(pn uint64) {
	k.nonce = k.iv
	binary.BigEndian.PutUint64(k.nonce[4:], binary.BigEndian.Uint64(k.nonce[4:])^pn)
}
func maskBits(b byte) byte {
	if b&0x80 != 0 {
		return 0x0f
	}
	return 0x1f
}

// Seal protects a complete unprotected packet in place, using caller-provided capacity.
// Caller is responsible for unique PN per key and AEAD usage limits. No key updates yet.
func (k *Keys) Seal(packet []byte, pnOffset int, pn uint64) ([]byte, error) {
	if pnOffset < 1 || pnOffset >= len(packet) || pn > MaxVarint {
		return nil, ErrInvalid
	}
	n := int(packet[0]&3) + 1
	head := pnOffset + n
	if head > len(packet) || len(packet)-pnOffset < 4 {
		return nil, ErrTruncated
	}
	if cap(packet)-len(packet) < k.aead.Overhead() {
		return nil, ErrTruncated
	}
	var trunc uint64
	for _, v := range packet[pnOffset:head] {
		trunc = trunc<<8 | uint64(v)
	}
	if trunc != pn&((uint64(1)<<uint(n*8))-1) {
		return nil, ErrInvalid
	}
	k.makeNonce(pn)
	packet = k.aead.Seal(packet[:head], k.nonce[:], packet[head:], packet[:head])
	k.hp.Encrypt(k.mask[:], packet[pnOffset+4:pnOffset+20])
	packet[0] ^= k.mask[0] & maskBits(packet[0])
	for i := 0; i < n; i++ {
		packet[pnOffset+i] ^= k.mask[i+1]
	}
	return packet, nil
}

// Open removes protection in place. On authentication error the packet must be discarded.
// The caller passes a single packet (bounded by Header.End), not a coalesced datagram.
// The caller owns duplicate detection, key phase, reserved/fixed bit policy and key limits.
func (k *Keys) Open(packet []byte, pnOffset int, largest int64) (plaintext []byte, pn uint64, err error) {
	if pnOffset < 1 || pnOffset > len(packet) || len(packet)-pnOffset < 20 {
		return nil, 0, ErrTruncated
	}
	k.hp.Encrypt(k.mask[:], packet[pnOffset+4:pnOffset+20])
	packet[0] ^= k.mask[0] & maskBits(packet[0])
	n := int(packet[0]&3) + 1
	head := pnOffset + n
	var trunc uint32
	for i := 0; i < n; i++ {
		packet[pnOffset+i] ^= k.mask[i+1]
		trunc = trunc<<8 | uint32(packet[pnOffset+i])
	}
	pn, err = DecodePacketNumber(largest, trunc, n)
	if err != nil {
		return nil, 0, err
	}
	k.makeNonce(pn)
	plaintext, err = k.aead.Open(packet[head:head], k.nonce[:], packet[head:], packet[:head])
	return
}
