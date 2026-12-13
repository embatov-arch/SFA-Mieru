package tuicwire

import (
	"bytes"
	"testing"
)

func TestTUICHeaderAndBorrowedPayload(t *testing.T) {
	var backing [MaxPacketHeader]byte
	addr := []byte{1, 127, 0, 0, 1, 0, 53}
	h, e := Header(backing[:0], 0x1234, 0xabcd, 2, 0, addr, 3)
	want := []byte{5, 2, 0x12, 0x34, 0xab, 0xcd, 2, 0, 0, 3, 1, 127, 0, 0, 1, 0, 53}
	if e != nil || !bytes.Equal(h, want) {
		t.Fatal(h, e)
	}
	packet := append(bytes.Clone(h), 1, 2, 3)
	a, s, total, index, address, payload, e := Parse(packet)
	if e != nil || a != 0x1234 || s != 0xabcd || total != 2 || index != 0 || !bytes.Equal(address, addr) || !bytes.Equal(payload, []byte{1, 2, 3}) {
		t.Fatal(a, s, total, index, address, payload, e)
	}
	if &payload[0] != &packet[len(h)] || &address[0] != &packet[10] {
		t.Fatal("payload copied")
	}
	if n := testing.AllocsPerRun(1000, func() {
		_, e := Header(backing[:0], 1, 2, 1, 0, addr, 3)
		if e != nil {
			panic(e)
		}
	}); n != 0 {
		t.Fatal("header allocs", n)
	}
	h, e = Header(backing[:0], 1, 2, 2, 1, []byte{0xff}, 0)
	if e != nil {
		t.Fatal(e)
	}
	_, _, _, _, _, payload, e = Parse(h)
	if e != nil || len(payload) != 0 {
		t.Fatal(payload, e)
	}
	for _, bad := range [][]byte{{}, {0xff}, {1, 127, 0, 0, 1}, {0, 2, 'a', 0, 53}} {
		if _, e := Header(backing[:0], 1, 2, 1, 0, bad, 0); e == nil {
			t.Fatal("accepted bad address", bad)
		}
	}
	if _, e := Header(make([]byte, 0, 1), 1, 2, 1, 0, addr, 0); e == nil {
		t.Fatal("allocated rather than rejected small header buffer")
	}
}
func TestFragmentPlan(t *testing.T) {
	for _, v := range []struct{ n, limit, chunk, total int }{{0, 1100, 1083, 1}, {1083, 1100, 1083, 1}, {1084, 1100, 1083, 2}, {65535, 1100, 1083, 61}} {
		c, n, e := FragmentPlan(v.n, v.limit, 7, 1)
		if e != nil || c != v.chunk || n != v.total {
			t.Fatal(v, c, n, e)
		}
	}
	if _, _, e := FragmentPlan(65535, 20, 7, 1); e == nil {
		t.Fatal("too many fragments accepted")
	}
}
