package congestion

import (
	"math"
	"testing"
	"time"
)

func ms(n int) time.Duration { return time.Duration(n) * time.Millisecond }
func TestRateSampler(t *testing.T) {
	var s Sampler
	p0 := s.OnSent(ms(1), 1000, 1000)
	p1 := s.OnSent(ms(2), 1000, 2000)
	if p0.ID != 0 || p1.ID != 1 || p1.FirstSent != ms(1) || p1.InFlight != 2000 {
		t.Fatal(p0, p1)
	}
	// ACK newest first. The older packet increases delivered but cannot replace
	// the sample selected from the newest globally assigned packet ID.
	s.OnAcked(p1, ms(2), ms(11), 1000)
	s.OnAcked(p0, ms(1), ms(11), 1000)
	if !s.EndACK(ms(10)) || s.Rate != 200000 || s.Sample.Interval != ms(10) || s.Sample.LastID != 1 {
		t.Fatal(s)
	}
	p2 := s.OnSent(ms(12), 1000, 1000)
	s.OnAcked(p2, ms(12), ms(13), 1000)
	if s.EndACK(ms(10)) || s.Rate != 200000 || s.Sample.Valid {
		t.Fatal(s)
	}
	s.MarkAppLimited(1000)
	p3 := s.OnSent(ms(20), 1000, 1000)
	if !p3.AppLimited || p3.Delivered != 3000 {
		t.Fatal(p3)
	}
	s.OnLost(1000)
	s.OnAcked(p3, ms(20), ms(30), 1000)
	if !s.EndACK(ms(10)) || !s.Sample.AppLimited || s.AppLimitedUntil != 4000 {
		t.Fatal(s)
	}
	p4 := s.OnSent(ms(31), 1000, 1000)
	if p4.Lost != 1000 {
		t.Fatal(p4)
	}
	s.OnAcked(p4, ms(31), ms(41), 1000)
	s.EndACK(ms(10))
	if s.AppLimitedUntil != 0 {
		t.Fatal(s)
	}
	s.ResetRateSample()
	if s.Rate != 0 || s.Sample.HasPrior {
		t.Fatal(s)
	}
	s.Reset()
	if s.OnSent(ms(42), 1000, 1000).ID != 5 || s.Delivered != 0 || s.Lost != 0 {
		t.Fatal(s)
	}
}
func TestSendElapsedDominates(t *testing.T) {
	// First establish an epoch, then use a packet sent in a compressed ACK train.
	var s Sampler
	p := s.OnSent(0, 1000, 1000)
	s.OnAcked(p, 0, ms(10), 1000)
	s.EndACK(ms(10))
	a := s.OnSent(ms(12), 1000, 1000)
	b := s.OnSent(ms(18), 1000, 2000)
	// Normally ACK elapsed >= send elapsed with valid monotonic clocks. A synthetic
	// compression sample can have the earlier delivery timestamp newer than
	// first-sent timestamp, after ACKs during a send flight.
	s.OnAcked(a, ms(12), ms(21), 1000)
	s.EndACK(ms(9))
	c := s.OnSent(ms(31), 1000, 2000)
	s.OnAcked(b, ms(18), ms(32), 1000)
	s.OnAcked(c, ms(31), ms(32), 1000)
	if !s.EndACK(ms(9)) || s.Sample.SendElapsed != ms(19) || s.Sample.AckElapsed != ms(11) || s.Sample.Interval != ms(19) || s.Rate != 105263 {
		t.Fatal(s)
	}
}
func TestReno(t *testing.T) {
	r, e := NewReno(1200)
	if e != nil {
		t.Fatal(e)
	}
	if r.CWND != 12000 || r.Pacing != (Pacing{42666, 12000}) {
		t.Fatal(r)
	}
	r.OnAck(1200, ms(1), false, ms(20))
	if r.CWND != 13200 || r.Pacing.Interval != 775757 {
		t.Fatal(r)
	}
	r.OnAck(1200, ms(2), true, ms(20))
	if r.CWND != 13200 {
		t.Fatal(r)
	}
	r.OnCongestion(ms(2), ms(30), ms(20))
	if r.CWND != 6600 || r.SSThresh != 6600 {
		t.Fatal(r)
	}
	r.OnCongestion(ms(3), ms(31), ms(20))
	r.OnAck(1200, ms(30), false, ms(20))
	if r.CWND != 6600 {
		t.Fatal(r)
	}
	r.OnAck(1200, ms(31), false, ms(20))
	if r.CWND != 6818 || r.pendingAdd != 1200 {
		t.Fatal(r)
	}
	r.OnAck(1200, ms(32), false, ms(20))
	if r.CWND != 7029 || r.pendingAdd != 2602 {
		t.Fatal(r)
	}
	r.OnPersistentCongestion(ms(20))
	if r.CWND != 2400 || r.recovering {
		t.Fatal(r)
	}
	r.OnAck(1200, ms(33), false, ms(20))
	if r.CWND != 3600 {
		t.Fatal(r)
	}
	if _, e := NewReno(0); e == nil {
		t.Fatal("bad payload")
	}
	if InitialWindow(1452) != 14520 || InitialWindow(2000) != 14720 {
		t.Fatal("initial window")
	}
}
func TestPacing(t *testing.T) {
	p := BBRInitialPacing(12000, 1200, 0)
	if p != (Pacing{30806, 12000}) {
		t.Fatal(p)
	}
	p = BBRRatePacing(p, 125000000, 1200, 277, false)
	if p.Interval != 2987 || p.Quantum != 65536 {
		t.Fatal(p)
	}
	if q := BBRRatePacing(p, 1000, 1200, 100, false); q.Interval != p.Interval {
		t.Fatal(q)
	}
	q := BBRRatePacing(p, 1000, 1200, 100, true)
	if q.Interval != 1034343434 || q.Quantum != 2400 {
		t.Fatal(q)
	}
	var pacer Pacer
	if !pacer.Ready(0) {
		t.Fatal("initial")
	}
	pacer.Sent(ms(1), 1000, 1024*1000)
	if d, ok := pacer.Deadline(); !ok || d != ms(2) {
		t.Fatal(d, ok)
	}
	if pacer.Ready(ms(1)) || !pacer.Ready(ms(3)) {
		t.Fatal("readiness")
	}
	pacer.Sent(ms(3), 1000, 1024*1000)
	if d, _ := pacer.Deadline(); d != 3500*time.Microsecond {
		t.Fatal(d)
	}
	if !pacer.Ready(3500 * time.Microsecond) {
		t.Fatal("not ready")
	}
	pacer.Sent(3500*time.Microsecond, 1000, 1024*1000)
	if d, _ := pacer.Deadline(); d != ms(4) {
		t.Fatal(d)
	}
	pacer.Reset()
	if _, ok := pacer.Deadline(); ok {
		t.Fatal("reset")
	}
	if mulDiv(math.MaxUint64, 1000, 1000) != math.MaxUint64 {
		t.Fatal("overflow")
	}
}
func TestMaxFilter(t *testing.T) {
	f := NewMaxFilter(10)
	for _, x := range []struct{ ts, v, best uint64 }{{0, 100, 100}, {3, 80, 100}, {6, 60, 100}, {10, 40, 100}, {11, 30, 80}, {14, 20, 60}, {17, 10, 30}, {28, 5, 5}, {29, 500, 500}} {
		f.Update(x.v, x.ts)
		if f.Best() != x.best {
			t.Fatal(x, f)
		}
	}
}
func BenchmarkRateSampler(b *testing.B) {
	var s Sampler
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		at := time.Duration(i) * time.Microsecond
		p := s.OnSent(at, 1200, 1200)
		s.OnAcked(p, at, at+ms(1), 1200)
		s.EndACK(ms(1))
	}
}
