package wire

import (
	"bytes"
	"testing"
)

func TestFramesRoundtrip(t *testing.T) {
	p := []byte("abc")
	fs := []Frame{
		{Type: FramePadding, Padding: 3}, {Type: FramePing}, {Type: FrameResetStream, StreamID: 12, ErrorCode: 999, FinalSize: 33}, {Type: FrameStopSending, StreamID: 12, ErrorCode: 17},
		{Type: FrameCrypto, Offset: 16384, Data: p}, {Type: FrameNewToken, Data: p},
		{Type: 8, StreamID: 4, Data: p}, {Type: 9, StreamID: 4, Data: p}, {Type: 10, StreamID: 4, Data: p}, {Type: 11, StreamID: 4, Data: p},
		{Type: 12, StreamID: 4, Offset: 100, Data: p}, {Type: 13, StreamID: 4, Offset: 100, Data: p}, {Type: 14, StreamID: 4, Offset: 100, Data: p}, {Type: 15, StreamID: 4, Offset: 100, Data: p},
		{Type: FrameMaxData, Value: 1234}, {Type: FrameMaxStreamData, StreamID: 4, Value: 5555}, {Type: FrameMaxStreamsBidi, Value: 1 << 60}, {Type: FrameMaxStreamsUni, Value: 6}, {Type: FrameDataBlocked, Value: 4}, {Type: FrameStreamDataBlocked, StreamID: 4, Value: 64}, {Type: FrameStreamsBlockedBidi, Value: 23}, {Type: FrameStreamsBlockedUni, Value: 31},
		{Type: FrameNewConnectionID, Value: 3, RetirePriorTo: 2, Data: p, ResetToken: make([]byte, 16)}, {Type: FrameRetireConnectionID, Value: 1}, {Type: FramePathChallenge, Data: []byte("abcdefgh")}, {Type: FramePathResponse, Data: []byte("abcdefgh")}, {Type: FrameConnectionClose, ErrorCode: 0x100, Trigger: 6, Data: p}, {Type: FrameApplicationClose, ErrorCode: 5, Data: p}, {Type: FrameHandshakeDone}, {Type: FrameDatagram, Data: p}, {Type: FrameDatagramLen, Data: p},
	}
	for _, f := range fs {
		b, e := AppendFrame(make([]byte, 0, 128), f)
		if e != nil {
			t.Fatalf("type %x: %v", f.Type, e)
		}
		g, n, e := ParseFrame(b)
		if e != nil || n != len(b) {
			t.Fatalf("type %x n=%d err=%v", f.Type, n, e)
		}
		c, e := AppendFrame(make([]byte, 0, 128), g)
		if e != nil || !bytes.Equal(b, c) {
			t.Fatalf("type %x roundtrip %x -> %x err=%v", f.Type, b, c, e)
		}
		if g.Type != f.Type || g.StreamID != f.StreamID || g.Offset != f.Offset || g.Value != f.Value || g.ErrorCode != f.ErrorCode || g.FinalSize != f.FinalSize || g.Trigger != f.Trigger || g.RetirePriorTo != f.RetirePriorTo || !bytes.Equal(g.Data, f.Data) || !bytes.Equal(g.ResetToken, f.ResetToken) || g.Padding != f.Padding {
			t.Fatalf("field mismatch: %+v %+v", f, g)
		}
	}
}
func TestAck(t *testing.T) {
	ranges := []AckRange{{90, 100}, {70, 80}, {0, 10}}
	ecn := [3]uint64{1, 2, 3}
	for _, counts := range []*[3]uint64{nil, &ecn} {
		b, e := AppendAck(make([]byte, 0, 64), 12, ranges, counts)
		if e != nil {
			t.Fatal(e)
		}
		f, n, e := ParseFrame(b)
		if e != nil || n != len(b) || f.Ack.Delay != 12 || f.Ack.RangeCount != 2 {
			t.Fatalf("%+v %d %v", f, n, e)
		}
		it := f.Ack.Iterator()
		for _, want := range ranges {
			got, ok, e := it.Next()
			if e != nil || !ok || got != want {
				t.Fatalf("%+v %v %v want %+v", got, ok, e, want)
			}
		}
		if _, ok, e := it.Next(); ok || e != nil {
			t.Fatal(ok, e)
		}
		if counts != nil && f.Ack.ECN != ecn {
			t.Fatal(f.Ack.ECN)
		}
		c, e := AppendFrame(make([]byte, 0, 64), f)
		if e != nil || !bytes.Equal(c, b) {
			t.Fatal(c, e)
		}
		for i := 0; i < len(b); i++ {
			if _, _, e := ParseFrame(b[:i]); e == nil {
				t.Fatalf("accepted truncated ACK %x", b[:i])
			}
		}
	}
	if _, e := AppendAck(nil, 0, []AckRange{{10, 12}, {8, 9}}, nil); e == nil {
		t.Fatal("adjacent ranges accepted")
	}
	invalid := [][]byte{{2, 0, 0, 0, 1}, {2, 1, 0, 1, 0, 0, 0}, {2, 5, 0, 1, 0, 0, 4}, {2, 5, 0, 63, 0}, {0x40, 0x01}}
	for _, b := range invalid {
		if _, _, e := ParseFrame(b); e == nil {
			t.Fatalf("accepted %x", b)
		}
	}
}
func TestFramesInPacket(t *testing.T) {
	b := make([]byte, 0, 128)
	for _, f := range []Frame{{Type: FramePadding, Padding: 3}, {Type: FramePing}, {Type: FrameDatagramLen, Data: []byte("abc")}, {Type: 15, StreamID: 4, Offset: 10, Data: []byte("def")}} {
		var e error
		b, e = AppendFrame(b, f)
		if e != nil {
			t.Fatal(e)
		}
	}
	for _, want := range []uint64{0, 1, 0x31, 15} {
		f, n, e := ParseFrame(b)
		if e != nil || f.Type != want {
			t.Fatal(f, n, e)
		}
		if len(f.Data) > 0 {
			f.Data[0] = 'X'
			if !bytes.Contains(b[:n], []byte("X")) {
				t.Fatal("data was copied")
			}
		}
		b = b[n:]
	}
	if len(b) != 0 {
		t.Fatal(b)
	}
}
func TestFrameBounds(t *testing.T) {
	for _, f := range []Frame{{Type: FrameCrypto, Offset: MaxVarint, Data: []byte{1}}, {Type: 15, Offset: MaxVarint + 1}, {Type: FrameNewConnectionID, Value: 1, RetirePriorTo: 2, Data: []byte{1}, ResetToken: make([]byte, 16)}, {Type: FrameMaxStreamsBidi, Value: 1<<60 + 1}} {
		if b, e := AppendFrame([]byte{0xff}, f); e == nil || !bytes.Equal(b, []byte{0xff}) {
			t.Fatalf("invalid frame %+v: %x %v", f, b, e)
		}
	}
	for _, b := range [][]byte{{0x06, 0, 3, 1}, {0x31, 3, 1}, {0x18, 1, 0, 0}, {0x1a, 1}, {0x07, 0}, {0x0e, 0, 0, 3, 1}} {
		if _, _, e := ParseFrame(b); e == nil {
			t.Fatalf("accepted invalid %x", b)
		}
	}
}
func TestFrameAllocs(t *testing.T) {
	data := make([]byte, 1100)
	buf := make([]byte, 0, 1500)
	f := Frame{Type: 15, StreamID: 4, Offset: 1234, Data: data}
	n := testing.AllocsPerRun(1000, func() {
		b, e := AppendFrame(buf[:0], f)
		if e != nil {
			panic(e)
		}
		g, _, e := ParseFrame(b)
		if e != nil || len(g.Data) != 1100 {
			panic("parse")
		}
	})
	if n != 0 {
		t.Fatalf("allocs: %v", n)
	}
}
func BenchmarkStreamFrame(b *testing.B) {
	data := make([]byte, 1100)
	buf := make([]byte, 0, 1500)
	f := Frame{Type: 15, StreamID: 4, Offset: 1234, Data: data}
	b.ReportAllocs()
	b.SetBytes(1100)
	for i := 0; i < b.N; i++ {
		p, e := AppendFrame(buf[:0], f)
		if e != nil {
			b.Fatal(e)
		}
		g, _, e := ParseFrame(p)
		if e != nil || len(g.Data) != 1100 {
			b.Fatal(e)
		}
	}
}
func FuzzFrame(f *testing.F) {
	for _, b := range [][]byte{{0}, {1}, {2, 0, 0, 0, 0}, {0x31, 2, 1, 2}, {0x0f, 1, 0, 1, 2}, {0xff}, {0x18, 0, 0, 0}} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		g, n, e := ParseFrame(b)
		if e != nil {
			return
		}
		if n <= 0 || n > len(b) {
			t.Fatal(n)
		}
		p, e := AppendFrame(make([]byte, 0, n), g)
		if e != nil {
			t.Fatal(e)
		}
		h, m, e := ParseFrame(p)
		if e != nil || m != len(p) || h.Type != g.Type {
			t.Fatal(h, m, e)
		}
	})
}
