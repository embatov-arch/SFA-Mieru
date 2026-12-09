package udpcommon

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/buf"
)

type testPacket struct {
	data         []byte
	id           uint16
	index, total uint8
}

func makeTestFragment(_ *testPacket, p []byte, id uint16, i, n uint8) *testPacket {
	return &testPacket{p, id, i, n}
}
func TestDynamicSend(t *testing.T) {
	p := &testPacket{data: bytes.Repeat([]byte{7}, 3000), total: 1}
	for _, limit := range []int64{4000, 1010, 1510} {
		calls, ids, releases := 0, 0, 0
		var joined []byte
		err := Send(p, p.data, func(*testPacket) int { return 10 }, func(m *testPacket) error {
			calls++
			if int64(len(m.data)+10) > limit {
				return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: limit}
			}
			if m != p && (m.id != 9 || int(m.index) != calls-2) {
				t.Fatal("wrong ID/index")
			}
			joined = append(joined, m.data...)
			return nil
		}, func() uint16 { ids++; return 9 }, makeTestFragment, func(m *testPacket) {
			if m == p {
				t.Fatal("original released")
			}
			releases++
		})
		if err != nil || !bytes.Equal(joined, p.data) {
			t.Fatalf("limit=%d err=%v", limit, err)
		}
		if limit >= 3010 {
			if calls != 1 || ids != 0 || releases != 0 {
				t.Fatal("unexpected fragmentation")
			}
		} else if ids != 1 || releases != calls-1 {
			t.Fatal("fragment release mismatch")
		}
	}
}
func TestDynamicSendLimitsAndFailure(t *testing.T) {
	p := &testPacket{data: make([]byte, 300), total: 1}
	for _, limit := range []int64{10, 11} {
		failure := &quic.DatagramTooLargeError{MaxDatagramPayloadSize: limit}
		if err := Send(p, p.data, func(*testPacket) int { return 10 }, func(*testPacket) error { return failure }, func() uint16 { t.Fatal("invalid split assigned ID"); return 0 }, makeTestFragment, func(*testPacket) { t.Fatal("unexpected release") }); !errors.Is(err, failure) {
			t.Fatal(err)
		}
	}
	calls, released := 0, 0
	failure := errors.New("send failure")
	err := Send(p, p.data, func(*testPacket) int { return 10 }, func(m *testPacket) error {
		calls++
		if m == p {
			return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 110}
		}
		if calls == 3 {
			return failure
		}
		return nil
	}, func() uint16 { return 1 }, makeTestFragment, func(*testPacket) { released++ })
	if !errors.Is(err, failure) || calls != 3 || released != 2 {
		t.Fatalf("calls=%d released=%d err=%v", calls, released, err)
	}
}
func TestNextIDWrap(t *testing.T) {
	var n atomic.Uint32
	n.Store(65534)
	for _, want := range []uint16{65535, 1, 2} {
		if got := NextID(&n); got != want {
			t.Fatalf("got %d want %d", got, want)
		}
	}
}
func TestBufferHeadroomAndPool(t *testing.T) {
	b := buf.NewSize(64)
	defer b.Release()
	b.Resize(32, 0)
	_, _ = b.Write([]byte{1, 2, 3})
	header := func(out *buf.Buffer, size int) { binary.BigEndian.PutUint16(out.Extend(2), uint16(size)) }
	for _, data := range []*buf.Buffer{b, buf.As([]byte{1, 2, 3})} {
		if err := WithPacked(data, 2, header, func(wire []byte) error {
			if !bytes.Equal(wire, []byte{0, 3, 1, 2, 3}) {
				t.Fatalf("wrong wire %x", wire)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(data.Bytes(), []byte{1, 2, 3}) {
			t.Fatal("payload view not restored")
		}
	}
	var p Pool[testPacket]
	v := p.Get()
	v.id = 55
	v.data = []byte{8}
	p.Put(v)
	w := p.Get()
	if w.id != 0 || w.data != nil {
		t.Fatal("stale message")
	}
	p.Put(w)
}
func TestReassembleOutOfOrderAndDuplicate(t *testing.T) {
	released := map[*testPacket]int{}
	d := NewDefragger(func(p *testPacket) { released[p]++ })
	a, b, c := &testPacket{data: []byte("a")}, &testPacket{data: []byte("b")}, &testPacket{data: []byte("c")}
	duplicate := &testPacket{data: []byte("x")}
	invalid := &testPacket{}
	combine := func(parts []*testPacket) *testPacket {
		out := &testPacket{}
		for _, p := range parts {
			out.data = append(out.data, p.data...)
		}
		return out
	}
	if d.Feed(c, 42, 2, 3, combine) != nil || d.Feed(duplicate, 42, 2, 3, combine) != nil || d.Feed(invalid, 42, 3, 3, combine) != nil || d.Feed(a, 42, 0, 3, combine) != nil {
		t.Fatal("early output")
	}
	got := d.Feed(b, 42, 1, 3, combine)
	if got == nil || string(got.data) != "abc" {
		t.Fatal("wrong assembly")
	}
	for _, p := range []*testPacket{a, b, c, duplicate, invalid} {
		if released[p] != 1 {
			t.Fatal("incorrect release")
		}
	}
	if d.Feed(got, 0, 0, 1, combine) != got || released[got] != 0 {
		t.Fatal("unfragmented message ownership")
	}
}
