package wire

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestRFC9001ChaCha20(t *testing.T) {
	secret := hx("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
	k, e := NewKeys(ChaCha20Poly1305, secret)
	if e != nil {
		t.Fatal(e)
	}
	next, e := k.Next()
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(next.secret[:32], hx("1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9")) || next.hpChaCha != k.hpChaCha {
		t.Fatal("wrong key update derivation")
	}
	p := append(make([]byte, 0, 21), hx("4200bff401")...)
	p, e = k.Seal(p, 1, 654360564)
	if e != nil || !bytes.Equal(p, hx("4cfe4189655e5cd55c41f69080575d7999c25a5bfb")) {
		t.Fatalf("RFC A.5 mismatch %x %v", p, e)
	}
	b, pn, e := k.Open(p, 1, 654360563)
	if e != nil || pn != 654360564 || !bytes.Equal(b, []byte{1}) {
		t.Fatal(b, pn, e)
	}
	// The final ChaCha counter value is valid for one block (5-byte HP mask).
	k.headerMask(append([]byte{255, 255, 255, 255}, make([]byte, 12)...))
}
func phasePacket(t *testing.T, p *KeyPhases, pn uint64) []byte {
	t.Helper()
	b, off, e := AppendHeader(make([]byte, 0, 64), Short, nil, nil, nil, pn, 4, 1)
	if e != nil {
		t.Fatal(e)
	}
	b, e = p.Seal(append(b, 1), off, pn)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestKeyPhases(t *testing.T) {
	for _, suite := range []Suite{AES128GCM, AES256GCM, ChaCha20Poly1305} {
		t.Run(fmt.Sprintf("%04x", suite), func(t *testing.T) {
			h, _, _ := suiteHash(suite)
			cs, ss := bytes.Repeat([]byte{1}, h().Size()), bytes.Repeat([]byte{2}, h().Size())
			key := func(b []byte) *Keys {
				k, e := NewKeys(suite, b)
				if e != nil {
					t.Fatal(e)
				}
				return k
			}
			c, e := NewKeyPhases(key(ss), key(cs))
			if e != nil {
				t.Fatal(e)
			}
			s, e := NewKeyPhases(key(cs), key(ss))
			if e != nil {
				t.Fatal(e)
			}
			retention := 30 * time.Millisecond
			open := func(p *KeyPhases, b []byte, largest int64, next, expected, g uint64, at time.Duration) {
				t.Helper()
				x, n, gen, e := p.Open(b, 1, largest, at, retention, next)
				if e != nil || n != expected || gen != g || !bytes.Equal(x, []byte{1}) {
					t.Fatal(n, gen, e, x)
				}
			}
			if !errors.Is(c.Initiate(true, 0, 0), ErrKeyUpdatePending) {
				t.Fatal("update without ACK")
			}
			open(s, phasePacket(t, c, 0), -1, 0, 0, 0, 0)
			open(c, phasePacket(t, s, 0), -1, 1, 0, 0, 0)
			if e = c.AckReceived(0, 0, 0, retention); e != nil {
				t.Fatal(e)
			}
			if !errors.Is(c.Initiate(false, 1, 0), ErrKeyUpdatePending) {
				t.Fatal("unconfirmed update")
			}
			late := phasePacket(t, c, 1)
			expired := phasePacket(t, c, 2)
			if e = c.Initiate(true, 3, time.Millisecond); e != nil {
				t.Fatal(e)
			}
			forged := phasePacket(t, c, 3)
			forged[len(forged)-1] ^= 1
			if _, _, _, e = s.Open(forged, 1, 0, time.Millisecond, retention, 1); !errors.Is(e, ErrAuthentication) {
				t.Fatal(e)
			}
			if a, b := s.Generations(); a != 0 || b != 0 {
				t.Fatal("unauthenticated update")
			}
			open(s, phasePacket(t, c, 3), 0, 1, 3, 1, 2*time.Millisecond)
			if a, b := s.Generations(); a != 1 || b != 1 {
				t.Fatal(a, b)
			}
			open(s, late, 3, 1, 1, 0, 3*time.Millisecond)
			// Reply is immediately protected with the new generation, before ACK.
			open(c, phasePacket(t, s, 1), 0, 4, 1, 1, 4*time.Millisecond)
			if e = c.AckReceived(3, 0, 4*time.Millisecond, retention); !errors.Is(e, ErrKeyUpdate) {
				t.Fatal("old phase ACK", e)
			}
			if e = c.AckReceived(3, 1, 4*time.Millisecond, retention); e != nil {
				t.Fatal(e)
			}
			s.AckSent(3)
			c.AckSent(1)
			if !errors.Is(c.Initiate(true, 4, 5*time.Millisecond), ErrKeyUpdatePending) {
				t.Fatal("updated before 3 PTO")
			}
			s.Expire(33 * time.Millisecond)
			if s.Deadline() != NoKeyDeadline || s.previous != nil {
				t.Fatal("old key retained")
			}
			if _, _, _, e = s.Open(expired, 1, 3, 33*time.Millisecond, retention, 2); !errors.Is(e, ErrAuthentication) {
				t.Fatal("expired key accepted", e)
			}
			if e = c.Initiate(true, 4, 35*time.Millisecond); e != nil {
				t.Fatal(e)
			}
			open(s, phasePacket(t, c, 4), 3, 2, 4, 2, 36*time.Millisecond)
			open(c, phasePacket(t, s, 2), 1, 5, 2, 2, 37*time.Millisecond)
			if a, b := c.Generations(); a != 2 || b != 2 {
				t.Fatal(a, b)
			}
		})
	}
}
func TestKeyUsageLimit(t *testing.T) {
	for _, suite := range []Suite{AES128GCM, AES256GCM} {
		h, _, _ := suiteHash(suite)
		k, _ := NewKeys(suite, make([]byte, h().Size()))
		k.encrypted = (1 << 23) - 1
		p := make([]byte, 0, 64)
		p, off, _ := AppendHeader(p, Short, nil, nil, nil, 0, 4, 1)
		p = append(p, 1)
		if _, e := k.Seal(p, off, 0); e != nil || k.Remaining() != 0 {
			t.Fatal(e, k.Remaining())
		}
		p, off, _ = AppendHeader(p[:0], Short, nil, nil, nil, 1, 4, 1)
		p = append(p, 1)
		if _, e := k.Seal(p, off, 1); !errors.Is(e, ErrKeyLimit) {
			t.Fatal(e)
		}
		n, e := k.Next()
		if e != nil || n.Remaining() != 1<<23 {
			t.Fatal(e)
		}
	}
}
func BenchmarkKeyPhaseSealOpen(b *testing.B) {
	for _, suite := range []Suite{AES128GCM, ChaCha20Poly1305} {
		name := "AES"
		if suite == ChaCha20Poly1305 {
			name = "ChaCha20"
		}
		b.Run(name, func(b *testing.B) {
			key := func(x byte) *Keys { k, _ := NewKeys(suite, bytes.Repeat([]byte{x}, 32)); return k }
			c, _ := NewKeyPhases(key(1), key(2))
			s, _ := NewKeyPhases(key(2), key(1))
			p := make([]byte, 0, 1500)
			b.ReportAllocs()
			b.SetBytes(1200)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				pn := uint64(i)
				p, off, _ := AppendHeader(p[:0], Short, nil, nil, nil, pn, 4, 1200)
				p = p[:len(p)+1200]
				p, e := c.Seal(p, off, pn)
				if e != nil {
					b.Fatal(e)
				}
				if _, _, _, e = s.Open(p, off, int64(i)-1, 0, time.Second, 0); e != nil {
					b.Fatal(e)
				}
			}
		})
	}
}

func TestSimultaneousKeyUpdate(t *testing.T) {
	key := func(b byte) *Keys { k, _ := NewKeys(AES128GCM, bytes.Repeat([]byte{b}, 32)); return k }
	a, _ := NewKeyPhases(key(2), key(1))
	b, _ := NewKeyPhases(key(1), key(2))
	pto := 30 * time.Millisecond
	for _, p := range []*KeyPhases{a, b} {
		if e := p.AckReceived(0, 0, 0, pto); e != nil {
			t.Fatal(e)
		}
		if e := p.Initiate(true, 1, 0); e != nil {
			t.Fatal(e)
		}
	}
	ap, bp := phasePacket(t, a, 1), phasePacket(t, b, 1)
	if _, _, _, e := a.Open(bp, 1, -1, 0, pto, 2); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e := b.Open(ap, 1, -1, 0, pto, 2); e != nil {
		t.Fatal(e)
	}
	for _, p := range []*KeyPhases{a, b} {
		if rx, tx := p.Generations(); rx != 1 || tx != 1 {
			t.Fatal(rx, tx)
		}
	}
	// A peer bypassing its own ACK gate cannot advance twice before the
	// responder acknowledges any packet in the current peer generation.
	if e := a.advanceWrite(2); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e := b.Open(phasePacket(t, a, 2), 1, 1, time.Millisecond, pto, 2); !errors.Is(e, ErrKeyUpdate) {
		t.Fatal(e)
	}
	if rx, tx := b.Generations(); rx != 1 || tx != 1 {
		t.Fatal("illegal generation promoted", rx, tx)
	}
}
