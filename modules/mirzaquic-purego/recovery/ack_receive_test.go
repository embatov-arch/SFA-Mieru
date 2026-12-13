package recovery

import (
	"math/rand"
	"mirzaquic/purego/wire"
	"testing"
	"time"
)

func TestReceiveAckSchedule(t *testing.T) {
	a, _ := NewAckTracker(8, 25*time.Millisecond, 3)
	var buf [128]byte
	if ok, e := a.Record(0, 0, false); !ok || e != nil || a.Deadline() != NoTime {
		t.Fatal(ok, e, a.Deadline())
	}
	if ok, e := a.Record(1, time.Millisecond, true); !ok || e != nil || a.Deadline() != 26*time.Millisecond {
		t.Fatal(ok, e, a.Deadline())
	}
	b, _, e := a.AppendACK(buf[:0], time.Millisecond, 128, false, true)
	if e != nil || len(b) != 0 {
		t.Fatal(b, e)
	}
	a.Record(2, 2*time.Millisecond, true)
	if a.Deadline() != 2*time.Millisecond {
		t.Fatal(a.Deadline())
	}
	b, token, e := a.AppendACK(buf[:0], 3*time.Millisecond, 128, false, true)
	if e != nil {
		t.Fatal(e)
	}
	f, n, e := wire.ParseFrame(b)
	if e != nil || n != len(b) || f.Ack.Largest != 2 || f.Ack.FirstRange != 2 || f.Ack.Delay != 125 {
		t.Fatal(f, n, e)
	}
	a.Record(4, 4*time.Millisecond, true)
	if a.Commit(token) || a.Deadline() != 2*time.Millisecond {
		t.Fatal("stale ACK cleared new pending data")
	}
	b, token, e = a.AppendACK(buf[:0], 4*time.Millisecond, 128, false, true)
	if e != nil {
		t.Fatal(e)
	}
	f, _, _ = wire.ParseFrame(b)
	if f.Ack.RangeCount != 1 {
		t.Fatal(f.Ack)
	}
	if !a.Commit(token) || a.Deadline() != NoTime || a.Commit(token) {
		t.Fatal("ACK commit")
	}
	if ok, e := a.Record(4, 5*time.Millisecond, true); ok || e != nil || a.Deadline() != NoTime {
		t.Fatal(ok, e)
	}
	a.Record(3, 6*time.Millisecond, true)
	b, token, e = a.AppendACK(buf[:0], 6*time.Millisecond, 128, false, true)
	if e != nil {
		t.Fatal(e)
	}
	f, _, _ = wire.ParseFrame(b)
	if f.Ack.Largest != 4 || f.Ack.FirstRange != 4 || f.Ack.RangeCount != 0 {
		t.Fatal(f.Ack)
	}
	if !a.Commit(token) {
		t.Fatal("commit")
	}
}
func TestReceiveAckRanges(t *testing.T) {
	for seed := int64(0); seed < 20; seed++ {
		a, _ := NewAckTracker(1024, 0, 3)
		p := rand.New(rand.NewSource(seed)).Perm(256)
		var seen [256]bool
		for _, n := range p {
			if a.Seen(uint64(n)) {
				t.Fatal("new packet already seen")
			}
			a.Record(uint64(n), 0, true)
			seen[n] = true
			for i, want := range seen {
				if a.Seen(uint64(i)) != want {
					t.Fatal(seed, n, i)
				}
			}
		}
		if len(a.ranges) != 1 || a.ranges[0] != (wire.AckRange{Smallest: 0, Largest: 255}) {
			t.Fatal(a.ranges)
		}
	}
	a, _ := NewAckTracker(2, 0, 3)
	a.Record(0, 0, true)
	a.Record(2, 0, true)
	a.Record(4, 0, true)
	if len(a.ranges) != 2 || !a.Seen(0) || a.Seen(1) || a.Seen(3) {
		t.Fatal(a.ranges, a.floor)
	}
	a.Record(3, 0, true)
	if len(a.ranges) != 1 || a.ranges[0].Smallest != 2 {
		t.Fatal(a.ranges)
	}
	if ok, _ := a.Record(0, 0, true); ok {
		t.Fatal("retired packet accepted")
	}
	a.Record(1, 0, true)
	if a.ranges[0].Smallest != 1 {
		t.Fatal(a.ranges)
	}
}
func TestReceiveAckFrameBudget(t *testing.T) {
	a, _ := NewAckTracker(128, 0, 3)
	for i := 0; i < 100; i++ {
		a.Record(uint64(i*2), 0, true)
	}
	var buf [256]byte
	for limit := 0; limit <= 256; limit++ {
		b, _, e := a.AppendACK(buf[:0], 0, limit, true, false)
		if e != nil {
			if limit >= 6 {
				t.Fatal(limit, e)
			}
			continue
		}
		if len(b) > limit {
			t.Fatal(limit, len(b))
		}
		f, n, e := wire.ParseFrame(b)
		if e != nil || n != len(b) || f.Ack.Largest != 198 || f.Ack.Delay != 0 {
			t.Fatal(limit, f, n, e)
		}
	}
}
func BenchmarkReceiveAck(b *testing.B) {
	a, _ := NewAckTracker(128, 0, 3)
	var buf [32]byte
	a.Record(0, 0, true)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a.Record(uint64(i+1), 0, true)
		_, token, e := a.AppendACK(buf[:0], 0, len(buf), true, false)
		if e != nil {
			b.Fatal(e)
		}
		a.Commit(token)
	}
}
