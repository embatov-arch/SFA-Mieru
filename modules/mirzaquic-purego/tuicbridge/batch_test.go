//go:build linux && (amd64 || arm64)

package tuicbridge

import (
	"bytes"
	"errors"
	"mirzaquic/purego/tuicwire"
	"testing"
)

func TestBorrowedBatchPartial(t *testing.T) {
	addr := []byte{1, 127, 0, 0, 1, 0, 53}
	a := bytes.Repeat([]byte{0x11}, 2500)
	z := []byte{0x22}
	p := []Packet{{Association: 1, Sequence: 7, Address: addr, Payload: a}, {Association: 2, Sequence: 8, Address: addr, Payload: z}, {Association: 3, Sequence: 9, Address: addr}}
	var b Batch
	var c Cursor
	n, e := b.prepare(p, c, 1100)
	if e != nil || n != 5 {
		t.Fatal(n, e)
	}
	for i := 0; i < 3; i++ {
		h := b.parts[i].Header
		if h[6] != 3 || int(h[7]) != i || &b.parts[i].Payload[0] != &a[i*1083] {
			t.Fatal("wrong borrowed fragment", i)
		}
	}
	if e = b.commit(&c, n, 1); e != nil || c.Completed() != 0 || c.fragment != 1 {
		t.Fatal(c, e)
	}
	// The next send must start at fragment 1, even if PMTU grows.
	n, e = b.prepare(p, c, 1400)
	if e != nil || n != 4 || b.parts[0].Header[7] != 1 || &b.parts[0].Payload[0] != &a[1083] {
		t.Fatal(n, e)
	}
	if e = b.commit(&c, n, 0); e != nil || c.fragment != 1 {
		t.Fatal("zero progress changed cursor", c, e)
	}
	if e = b.commit(&c, n, 3); e != nil || c.Completed() != 2 {
		t.Fatal(c, e)
	}
	n, e = b.prepare(p, c, 1100)
	if e != nil || n != 1 || len(b.parts[0].Payload) != 0 {
		t.Fatal(n, e)
	}
	if e = b.commit(&c, n, 1); e != nil || !c.Done(p) {
		t.Fatal(c, e)
	}
	if e = b.commit(&c, n, 2); !errors.Is(e, ErrBatchState) {
		t.Fatal(e)
	}
}

func TestBatchMTUAndCapacity(t *testing.T) {
	addr := []byte{1, 127, 0, 0, 1, 0, 53}
	p := []Packet{{Address: addr, Payload: make([]byte, 65535)}, {Address: addr, Payload: make([]byte, 65535)}}
	var b Batch
	var c Cursor
	n, e := b.prepare(p, c, 1100)
	if e != nil || n != 64 {
		t.Fatal(n, e)
	}
	if e = b.commit(&c, n, 1); e != nil {
		t.Fatal(e)
	}
	if _, e = b.prepare(p, c, 900); !errors.Is(e, ErrFragmentMTU) {
		t.Fatal(e)
	}
	if !c.DiscardCurrent(p) || c.Completed() != 1 {
		t.Fatal(c)
	}
	n, e = b.prepare(p, c, 900)
	if e != nil || n != 64 {
		t.Fatal(n, e)
	}
	if e = b.commit(&c, n, n); e != nil || c.Done(p) {
		t.Fatal(c, e)
	}
	n, e = b.prepare(p, c, 900)
	if e != nil || n != 11 {
		t.Fatal(n, e)
	}
	if e = b.commit(&c, n, n); e != nil || !c.Done(p) {
		t.Fatal(c, e)
	}
}

func TestBatchNoHeaderAllocation(t *testing.T) {
	var b Batch
	p := []Packet{{Address: []byte{1, 127, 0, 0, 1, 0, 53}, Payload: make([]byte, 3000)}}
	// The empty continuation address must not allocate per fragment.
	if n := testing.AllocsPerRun(1000, func() {
		k, e := b.prepare(p, Cursor{}, 1100)
		if e != nil || k != 3 {
			panic("prepare")
		}
		clear(b.parts[:])
	}); n != 0 {
		t.Fatal("allocations", n)
	}
	if _, e := tuicwire.Header(nil, 0, 0, 1, 0, p[0].Address, 0); e == nil {
		t.Fatal("expected short buffer error")
	}
}
