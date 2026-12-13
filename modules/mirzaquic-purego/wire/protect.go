package wire

// Packet protection follows ngtcp2 crypto/shared.c and RFC 9001. Use Go's
// standard AES-GCM and x/crypto ChaCha20-Poly1305 primitives.
import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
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
	AES128GCM        Suite = 0x1301
	AES256GCM        Suite = 0x1302
	ChaCha20Poly1305 Suite = 0x1303
)

var ErrAuthentication = errors.New("quic packet authentication failed")
var ErrKeyLimit = errors.New("quic AEAD limit reached")

// Header protection is unchanged across 1-RTT key updates (RFC 9001 §6).
type Keys struct {
	aead      cipher.AEAD
	hp        cipher.Block
	hpChaCha  [32]byte
	suite     Suite
	secret    [48]byte
	iv, nonce [12]byte
	mask      [16]byte
	encrypted uint64
}

func suiteHash(suite Suite) (func() hash.Hash, int, error) {
	switch suite {
	case AES128GCM:
		return sha256.New, 16, nil
	case AES256GCM:
		return sha512.New384, 32, nil
	case ChaCha20Poly1305:
		return sha256.New, 32, nil
	default:
		return nil, 0, ErrUnsupported
	}
}

// Keys are owned by one connection event loop. They are NOT concurrency-safe.
func NewKeys(suite Suite, secret []byte) (*Keys, error) { return deriveKeys(suite, secret, nil) }
func deriveKeys(suite Suite, secret []byte, old *Keys) (*Keys, error) {
	h, n, e := suiteHash(suite)
	if e != nil {
		return nil, e
	}
	if len(secret) != h().Size() {
		return nil, ErrInvalid
	}
	key := expandLabel(h, secret, "quic key", n)
	k := &Keys{suite: suite}
	if suite == ChaCha20Poly1305 {
		k.aead, e = chacha20poly1305.New(key)
	} else {
		var block cipher.Block
		block, e = aes.NewCipher(key)
		if e == nil {
			k.aead, e = cipher.NewGCM(block)
		}
	}
	if e != nil {
		return nil, e
	}
	if old != nil {
		k.hp, k.hpChaCha = old.hp, old.hpChaCha
	} else {
		hp := expandLabel(h, secret, "quic hp", n)
		if suite == ChaCha20Poly1305 {
			copy(k.hpChaCha[:], hp)
		} else {
			k.hp, e = aes.NewCipher(hp)
			if e != nil {
				return nil, e
			}
		}
	}
	copy(k.secret[:], secret)
	copy(k.iv[:], expandLabel(h, secret, "quic iv", 12))
	return k, nil
}
func (k *Keys) Next() (*Keys, error) {
	h, _, e := suiteHash(k.suite)
	if e != nil {
		return nil, e
	}
	return deriveKeys(k.suite, expandLabel(h, k.secret[:h().Size()], "quic ku", h().Size()), k)
}
func (k *Keys) Suite() Suite { return k.suite }
func (k *Keys) Remaining() uint64 {
	if k.suite == ChaCha20Poly1305 {
		return MaxVarint + 1 - k.encrypted
	}
	return (1 << 23) - k.encrypted
}
func (k *Keys) headerMask(sample []byte) {
	if k.suite != ChaCha20Poly1305 {
		k.hp.Encrypt(k.mask[:], sample)
		return
	}
	// RFC 9001 §5.4.4: LE counter (4 bytes), 96-bit nonce (12 bytes).
	c, e := chacha20.NewUnauthenticatedCipher(k.hpChaCha[:], sample[4:16])
	if e != nil {
		panic(e)
	}
	c.SetCounter(binary.LittleEndian.Uint32(sample[:4]))
	clear(k.mask[:])
	c.XORKeyStream(k.mask[:5], k.mask[:5])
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
// Caller is responsible for unique transmitted PN per key. Each encryption counts toward the AEAD limit.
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
	if k.Remaining() == 0 {
		return nil, ErrKeyLimit
	}
	k.encrypted++
	k.makeNonce(pn)
	packet = k.aead.Seal(packet[:head], k.nonce[:], packet[head:], packet[:head])
	k.headerMask(packet[pnOffset+4 : pnOffset+20])
	packet[0] ^= k.mask[0] & maskBits(packet[0])
	for i := 0; i < n; i++ {
		packet[pnOffset+i] ^= k.mask[i+1]
	}
	return packet, nil
}

// unprotectHeader runs exactly once; HP is shared by all generations.
func (k *Keys) unprotectHeader(packet []byte, pnOffset int, largest int64) (head int, pn uint64, err error) {
	if pnOffset < 1 || pnOffset > len(packet) || len(packet)-pnOffset < 20 {
		return 0, 0, ErrTruncated
	}
	k.headerMask(packet[pnOffset+4 : pnOffset+20])
	packet[0] ^= k.mask[0] & maskBits(packet[0])
	n := int(packet[0]&3) + 1
	head = pnOffset + n
	var trunc uint32
	for i := 0; i < n; i++ {
		packet[pnOffset+i] ^= k.mask[i+1]
		trunc = trunc<<8 | uint32(packet[pnOffset+i])
	}
	pn, err = DecodePacketNumber(largest, trunc, n)
	return
}
func (k *Keys) openPayload(packet []byte, head int, pn uint64) ([]byte, error) {
	k.makeNonce(pn)
	p, e := k.aead.Open(packet[head:head], k.nonce[:], packet[head:], packet[:head])
	if e != nil {
		return nil, ErrAuthentication
	}
	return p, nil
}

// Open removes protection in place. On authentication error discard the packet.
func (k *Keys) Open(packet []byte, pnOffset int, largest int64) ([]byte, uint64, error) {
	head, pn, e := k.unprotectHeader(packet, pnOffset, largest)
	if e != nil {
		return nil, 0, e
	}
	p, e := k.openPayload(packet, head, pn)
	return p, pn, e
}
