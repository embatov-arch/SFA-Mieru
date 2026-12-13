package stream

import (
	"bytes"
	"errors"
	"math/rand"
	"mirzaquic/purego/wire"
	"testing"
)

func credit(t testing.TB, n uint64) *Credit {
	t.Helper()
	c, e := NewCredit(n)
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func tx(t testing.TB, c *Credit, b *Budget, n uint64) *TX {
	t.Helper()
	s, e := NewTX(c, b, n)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func rx(t testing.TB, c *Credit, b *Budget, n uint64) *RX {
	t.Helper()
	s, e := NewRX(c, b, n)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func ok(t testing.TB, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func TestTXOwnershipAndACK(t *testing.T) {
	c, b := credit(t, 100), NewBudget(100)
	s := tx(t, c, b, 100)
	n := 0
	release := func([]byte) { n++ }
	a := []byte("abcdefghij")
	z := []byte("klmnopqrst")
	ok(t, s.Commit(a, false, release))
	ok(t, s.Commit(z, true, release))
	if c.Used() != 20 || b.Used() != 20 || s.Done() {
		t.Fatal("accounting")
	}
	ok(t, s.Ack(10, 10, true))
	if n != 0 || s.Acked() != 0 || s.Done() {
		t.Fatal("released across gap")
	}
	ok(t, s.Ack(3, 3, false))
	off, p, e := s.Unacked(0, 20)
	ok(t, e)
	if off != 0 || string(p) != "abc" || &p[0] != &a[0] {
		t.Fatal("unexpected retransmit or copy")
	}
	off, p, e = s.Unacked(3, 20)
	ok(t, e)
	if off != 6 || string(p) != "ghij" {
		t.Fatal(off, string(p))
	}
	ok(t, s.Ack(0, 3, false))
	ok(t, s.Ack(6, 4, false))
	ok(t, s.Ack(0, 20, true))
	if n != 2 || b.Used() != 0 || c.Used() != 20 || !s.Done() {
		t.Fatal("ACK completion")
	}
}
func TestTXFlowAndAbort(t *testing.T) {
	c, b := credit(t, 8), NewBudget(8)
	a, z := tx(t, c, b, 6), tx(t, c, b, 8)
	released := 0
	ok(t, a.Commit(make([]byte, 4, 8), false, func([]byte) { released++ }))
	if !errors.Is(z.Commit([]byte{1}, false, nil), ErrBlocked) || z.Sent() != 0 || c.Used() != 4 {
		t.Fatal("local budget")
	}
	if !errors.Is(a.Commit(make([]byte, 3), false, nil), ErrFlowControl) {
		t.Fatal("stream limit")
	}
	a.Abort()
	a.Abort()
	if released != 1 || b.Used() != 0 || c.Used() != 4 {
		t.Fatal("abort credit")
	}
	ok(t, z.Commit(make([]byte, 4), false, nil))
	if z.Available() != 0 {
		t.Fatal("connection flow")
	}
	ok(t, c.Raise(16))
	ok(t, z.Commit(nil, true, nil))
	ok(t, z.Ack(0, 4, false))
	if z.Done() || !z.FINPending() {
		t.Fatal("FIN not yet acked")
	}
	ok(t, z.Ack(4, 0, true))
	if !z.Done() {
		t.Fatal("FIN")
	}
}
func TestRXOutOfOrder(t *testing.T) {
	c, b := credit(t, 20), NewBudget(20)
	s := rx(t, c, b, 20)
	var got []byte
	consume := func(p []byte) { got = append(got, p...) }
	ok(t, s.Push(8, []byte("ijkl"), true, consume))
	ok(t, s.Push(6, []byte("ghij"), false, consume))
	ok(t, s.Push(8, []byte("ijkl"), true, consume))
	if b.Used() != 6 || c.Used() != 12 || s.Done() {
		t.Fatal("OOO accounting")
	}
	ok(t, s.Push(0, []byte("abcdefghij"), false, consume))
	if string(got) != "abcdefghijkl" || b.Used() != 0 || !s.Done() {
		t.Fatal(string(got), b.Used(), s.Done())
	}
	if !errors.Is(s.Push(12, []byte("m"), false, consume), ErrFinalSize) || !errors.Is(s.Reset(11), ErrFinalSize) {
		t.Fatal("final size")
	}
	ok(t, s.Reset(12))
}
func TestRXSharedFlowAndBudget(t *testing.T) {
	c, b := credit(t, 20), NewBudget(3)
	a, z := rx(t, c, b, 20), rx(t, c, b, 20)
	consume := func([]byte) {}
	ok(t, a.Push(7, []byte("abc"), false, consume))
	if !errors.Is(z.Push(2, []byte("d"), false, consume), ErrBlocked) || z.High() != 0 || c.Used() != 10 {
		t.Fatal("budget failure must be atomic")
	}
	if !errors.Is(z.Reset(11), ErrFlowControl) {
		t.Fatal("connection flow control")
	}
	ok(t, a.Reset(12))
	if b.Used() != 0 || c.Used() != 12 {
		t.Fatal("reset accounting")
	}
	ok(t, z.Reset(8))
	if c.Used() != 20 {
		t.Fatal("reset connection credit")
	}
	if !errors.Is(z.Push(wire.MaxVarint, []byte{1}, false, consume), wire.ErrInvalid) {
		t.Fatal("offset overflow")
	}
}
func TestACKRandomized(t *testing.T) {
	for seed := int64(0); seed < 20; seed++ {
		r := rand.New(rand.NewSource(seed))
		var a ackSet
		var seen [512]bool
		for i := 0; i < 500; i++ {
			x := r.Intn(len(seen))
			y := x + r.Intn(len(seen)-x+1)
			a.add(uint64(x), uint64(y))
			for j := x; j < y; j++ {
				seen[j] = true
			}
			p := 0
			for p < len(seen) && seen[p] {
				p++
			}
			if a.prefix != uint64(p) {
				t.Fatal(seed, i, p, a.prefix)
			}
			for j := 0; j < len(seen); j++ {
				start, end := a.gap(uint64(j), uint64(j+1))
				if (start == end) != seen[j] {
					t.Fatal(seed, i, j, start, end)
				}
			}
		}
	}
}
func TestRXRandomized(t *testing.T) {
	for seed := int64(0); seed < 100; seed++ {
		r := rand.New(rand.NewSource(seed))
		data := make([]byte, 8192)
		r.Read(data)
		c, b := credit(t, 8192), NewBudget(8192)
		s := rx(t, c, b, 8192)
		var got []byte
		consume := func(p []byte) { got = append(got, p...) }
		for i := 0; i < 200; i++ {
			x := r.Intn(len(data))
			y := min(len(data), x+1+r.Intn(250))
			ok(t, s.Push(uint64(x), data[x:y], y == len(data), consume))
		}
		ok(t, s.Push(0, data, true, consume))
		if !bytes.Equal(got, data) || !s.Done() || c.Used() != 8192 || b.Used() != 0 {
			t.Fatal(seed, len(got), b.Used())
		}
	}
}
func BenchmarkTXCommitACK(b *testing.B) {
	c, mem := credit(b, wire.MaxVarint), NewBudget(65536)
	s := tx(b, c, mem, wire.MaxVarint)
	p := make([]byte, 16384)
	b.ReportAllocs()
	b.SetBytes(int64(len(p)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		off := s.Sent()
		if e := s.Commit(p, false, nil); e != nil {
			b.Fatal(e)
		}
		if e := s.Ack(off, uint64(len(p)), false); e != nil {
			b.Fatal(e)
		}
	}
}
func BenchmarkRXInOrder(b *testing.B) {
	c, mem := credit(b, wire.MaxVarint), NewBudget(65536)
	s := rx(b, c, mem, wire.MaxVarint)
	p := make([]byte, 1200)
	consume := func([]byte) {}
	b.ReportAllocs()
	b.SetBytes(int64(len(p)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if e := s.Push(s.Offset(), p, false, consume); e != nil {
			b.Fatal(e)
		}
	}
}
