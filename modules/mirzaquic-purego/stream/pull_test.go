package stream

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestPullStreamBudgetAndCredit(t *testing.T) {
	c, _ := NewCredit(16)
	b := NewBudget(16)
	r, _ := NewRX(c, b, 16)
	if e := r.Buffer(3, []byte("def"), true); e != nil {
		t.Fatal(e)
	}
	var out [8]byte
	if n, e := r.ReadBuffered(out[:]); n != 0 || !errors.Is(e, ErrBlocked) {
		t.Fatal(n, e)
	}
	if e := r.Buffer(0, []byte("abc"), false); e != nil {
		t.Fatal(e)
	}
	if r.Offset() != 0 || b.Used() != 6 || r.Done() {
		t.Fatal("premature credit", r.Offset(), b.Used(), r.Done())
	}
	if n, e := r.ReadBuffered(out[:2]); n != 2 || e != nil || !bytes.Equal(out[:2], []byte("ab")) || b.Used() != 6 {
		t.Fatal(n, e, b.Used())
	}
	if e := r.Buffer(1, []byte("bcde"), false); e != nil || b.Used() != 6 {
		t.Fatal(e, b.Used())
	}
	if n, e := r.ReadBuffered(out[:]); n != 4 || e != nil || string(out[:4]) != "cdef" || b.Used() != 0 || !r.Done() {
		t.Fatal(n, e, b.Used())
	}
	if n, e := r.ReadBuffered(out[:]); n != 0 || !errors.Is(e, io.EOF) {
		t.Fatal(n, e)
	}
}
