package wire

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func hx(s string) []byte {
	b, e := hex.DecodeString(s)
	if e != nil {
		panic(e)
	}
	return b
}
func TestVarint(t *testing.T) {
	for _, v := range []uint64{0, 63, 64, 16383, 16384, 1<<30 - 1, 1 << 30, MaxVarint} {
		b, e := AppendVarint(nil, v)
		if e != nil {
			t.Fatal(e)
		}
		got, n, e := ReadVarint(b)
		if e != nil || got != v || n != VarintLen(v) {
			t.Fatal(v, got, n, e)
		}
		for i := 0; i < len(b); i++ {
			if _, _, e := ReadVarint(b[:i]); e == nil {
				t.Fatal("accepted truncated")
			}
		}
	}
	if _, e := AppendVarint(nil, MaxVarint+1); e == nil {
		t.Fatal("overflow")
	}
	v, n, e := ReadVarint([]byte{0x40, 1})
	if e != nil || v != 1 || n != 2 {
		t.Fatal(v, n, e)
	}
}
func TestNumber(t *testing.T) {
	v, e := DecodePacketNumber(0xa82f30ea, 0x9b32, 2)
	if e != nil || v != 0xa82f9b32 {
		t.Fatal(v, e)
	}
	v, e = DecodePacketNumber(-1, 0, 1)
	if e != nil || v != 0 {
		t.Fatal(v, e)
	}
}
func TestRFC9001ServerInitial(t *testing.T) {
	c, s := InitialSecrets(hx("8394c8f03e515708"))
	if !bytes.Equal(c, hx("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")) || !bytes.Equal(s, hx("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b")) {
		t.Fatal("initial secret")
	}
	key, e := NewKeys(AES128GCM, s)
	if e != nil {
		t.Fatal(e)
	}
	payload := hx("02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304")
	expected := hx("cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee")
	p, off, e := AppendHeader(make([]byte, 0, 1500), Initial, nil, hx("f067a5502a4262b5"), nil, 1, 2, len(payload))
	if e != nil {
		t.Fatal(e)
	}
	p = append(p, payload...)
	p, e = key.Seal(p, off, 1)
	if e != nil || !bytes.Equal(p, expected) {
		t.Fatalf("RFC mismatch %x %v", p, e)
	}
	h, e := ParseHeader(p, 0)
	if e != nil || h.PNOffset != off || h.End != len(p) {
		t.Fatal(h, e)
	}
	got, pn, e := key.Open(p, h.PNOffset, -1)
	if e != nil || pn != 1 || !bytes.Equal(got, payload) {
		t.Fatal(pn, e)
	}
	bad := append([]byte(nil), expected...)
	bad[len(bad)-1] ^= 1
	if _, _, e = key.Open(bad, off, -1); e == nil {
		t.Fatal("accepted tampered packet")
	}
}
func TestShortAndCoalesced(t *testing.T) {
	k, _ := NewKeys(AES256GCM, make([]byte, 48))
	for _, kind := range []Kind{Initial, Handshake, ZeroRTT, Short} {
		for n := 1; n <= 4; n++ {
			p, off, e := AppendHeader(make([]byte, 0, 1500), kind, []byte{1, 2}, nil, nil, 55, n, 40)
			if e != nil {
				t.Fatal(e)
			}
			p = append(p, make([]byte, 40)...)
			p, e = k.Seal(p, off, 55)
			if e != nil {
				t.Fatal(e)
			}
			orig := len(p)
			if kind != Short {
				p = append(p, 0xff, 0xff)
			}
			h, e := ParseHeader(p, 2)
			if e != nil || h.End != orig {
				t.Fatal(h, e)
			}
			plain, pn, e := k.Open(p[:h.End], h.PNOffset, 54)
			if e != nil || pn != 55 || len(plain) != 40 {
				t.Fatal(pn, e)
			}
		}
	}
}
func FuzzParseHeader(f *testing.F) {
	f.Add([]byte{0xc0, 0, 0, 0, 1, 0, 0, 0, 1, 0}, uint8(0))
	f.Fuzz(func(t *testing.T, b []byte, n uint8) {
		h, e := ParseHeader(b, int(n))
		if e == nil && (h.End > len(b) || h.PNOffset >= h.End) {
			t.Fatal(h)
		}
	})
}
func BenchmarkSealOpen(b *testing.B) {
	k, _ := NewKeys(AES128GCM, make([]byte, 32))
	p := make([]byte, 0, 1500)
	b.ReportAllocs()
	b.SetBytes(1200)
	for i := 0; i < b.N; i++ {
		p = p[:0]
		p, off, _ := AppendHeader(p, Short, []byte{1, 2, 3, 4, 5, 6, 7, 8}, nil, nil, uint64(i), 4, 1200)
		p = p[:len(p)+1200]
		p, e := k.Seal(p, off, uint64(i))
		if e != nil {
			b.Fatal(e)
		}
		_, _, e = k.Open(p, off, int64(i)-1)
		if e != nil {
			b.Fatal(e)
		}
	}
}
