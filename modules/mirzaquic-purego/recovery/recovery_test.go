package recovery

import (
	"mirzaquic/purego/wire"
	"testing"
	"time"
)

func ms(n int) time.Duration { return time.Duration(n) * time.Millisecond }
func sent(t *testing.T, r *Recovery, sp Space, n uint64, at time.Duration, probe bool) {
	t.Helper()
	if e := r.Sent(sp, Packet{Number: n, Tag: n, Sent: at, Size: 1200, AckEliciting: true, InFlight: true, PMTUProbe: probe}); e != nil {
		t.Fatal(e)
	}
}
func ackOne(n uint64) wire.AckFrame { return wire.AckFrame{Largest: n} }
func TestRTT(t *testing.T) {
	r := NewRTT(0)
	if r.PTO(0) != 999*time.Millisecond {
		t.Fatal(r)
	}
	if !r.Update(ms(100), ms(20), ms(25), false) || r.Smoothed != ms(100) || r.Variance != ms(50) {
		t.Fatal(r)
	}
	if !r.Update(ms(140), ms(20), ms(25), true) || r.Smoothed != 102500*time.Microsecond || r.Variance != 42500*time.Microsecond {
		t.Fatal(r)
	}
	if r.Update(ms(105), ms(20), ms(25), false) {
		t.Fatal("bad pre-confirmation sample")
	}
	if r.LossDelay() != 157500*time.Microsecond {
		t.Fatal(r.LossDelay())
	}
}
func TestAckLossSpurious(t *testing.T) {
	r := New(ms(100), ms(25), 1200)
	for i := uint64(0); i < 5; i++ {
		sent(t, r, Application, i, ms(1), false)
	}
	var ev []Event
	f := func(e Event) { ev = append(ev, e) }
	a, e := r.Ack(Application, ackOne(4), ms(101), 0, true, true, f)
	if e != nil || a.AckBytes != 1200 || a.LostBytes != 2400 || r.Flight != 2400 || !a.RTTSampled {
		t.Fatal(a, e, r.Flight)
	}
	if len(ev) != 3 || ev[1].Packet.Number != 0 || ev[2].Packet.Number != 1 {
		t.Fatal(ev)
	}
	if r.Timer(true) != (Timer{LossTimer, Application, 113500 * time.Microsecond}) {
		t.Fatal(r.Timer(true))
	}
	a, e = r.Ack(Application, ackOne(0), ms(105), 0, true, true, f)
	if e != nil || a.SpuriousPackets != 1 || a.AckBytes != 0 || r.Flight != 2400 {
		t.Fatal(a, e, r.Flight)
	}
	a, e = r.DetectLost(Application, ms(120), f)
	if e != nil || a.LostBytes != 2400 || r.Flight != 0 {
		t.Fatal(a, e, r.Flight)
	}
	if r.Timer(true).Kind != NoTimer {
		t.Fatal(r.Timer(true))
	}
	if e = r.RetireLost(Application, ms(120), f); e != nil || len(r.spaces[Application].entries) != 0 {
		t.Fatal(e)
	}
}
func TestAdaptiveThreshold(t *testing.T) {
	r := New(ms(100), 0, 1200)
	for i := uint64(0); i < 100; i++ {
		sent(t, r, Application, i, 0, false)
	}
	a, e := r.Ack(Application, ackOne(99), ms(100), 0, true, true, nil)
	if e != nil || a.LostPackets != 51 || r.Flight != 48*1200 {
		t.Fatal(a, e, r.Flight)
	}
}
func TestPTOAndSpaces(t *testing.T) {
	r := New(ms(100), ms(25), 1200)
	sent(t, r, Initial, 0, ms(1), false)
	sent(t, r, Application, 0, ms(2), false)
	if r.Timer(false) != (Timer{PTOTimer, Initial, ms(301)}) {
		t.Fatal(r.Timer(false))
	}
	r.ProbeSent()
	if r.Flight != 2400 || r.Timer(false).At != ms(601) {
		t.Fatal(r.Flight, r.Timer(false))
	}
	if e := r.Discard(Initial, nil); e != nil || r.Flight != 1200 || r.PTOCount != 0 {
		t.Fatal(e, r.Flight)
	}
	if r.Timer(false).Kind != NoTimer || r.Timer(true).At != ms(327) {
		t.Fatal(r.Timer(true))
	}
	r.ProbeSent()
	a, e := r.Ack(Application, ackOne(0), ms(50), 0, true, true, nil)
	if e != nil || a.AckBytes != 1200 || r.PTOCount != 0 || r.Flight != 0 {
		t.Fatal(a, e)
	}
}
func TestMalformedAndDuplicateACK(t *testing.T) {
	r := New(ms(100), 0, 1200)
	for i := uint64(0); i < 4; i++ {
		sent(t, r, Application, i, 0, false)
	}
	bad := []wire.AckFrame{{Largest: 4}, {Largest: 3, FirstRange: 4}, {Largest: 3, RangeCount: 1, Ranges: []byte{2, 0}}, {Largest: 3, Ranges: []byte{0}}}
	for _, a := range bad {
		if _, e := r.Ack(Application, a, ms(100), 0, true, true, nil); e == nil || r.Flight != 4800 {
			t.Fatal(a, e, r.Flight)
		}
	}
	a := wire.AckFrame{Largest: 3, FirstRange: 1, RangeCount: 1, Ranges: []byte{0, 0}}
	x, e := r.Ack(Application, a, ms(100), 0, true, true, nil)
	if e != nil || x.AckPackets != 3 || r.Flight != 1200 {
		t.Fatal(x, e, r.Flight)
	}
	x, e = r.Ack(Application, a, ms(100), 0, true, true, nil)
	if e != nil || x.AckPackets != 0 || r.Flight != 1200 {
		t.Fatal(x, e)
	}
}
func TestProbeLoss(t *testing.T) {
	r := New(ms(100), 0, 1200)
	sent(t, r, Application, 0, 0, true)
	for i := uint64(1); i < 4; i++ {
		sent(t, r, Application, i, 0, false)
	}
	a, e := r.Ack(Application, ackOne(3), ms(100), 0, true, true, nil)
	if e != nil || a.LostBytes != 1200 || a.CongestionLostBytes != 0 || r.Flight != 2400 {
		t.Fatal(a, e, r.Flight)
	}
}
func BenchmarkSentAck(b *testing.B) {
	r := New(ms(100), 0, 1200)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		n := uint64(i)
		at := time.Duration(i) * time.Microsecond
		if e := r.Sent(Application, Packet{Number: n, Sent: at, Size: 1200, AckEliciting: true, InFlight: true}); e != nil {
			b.Fatal(e)
		}
		if _, e := r.Ack(Application, ackOne(n), at+ms(1), 0, true, true, nil); e != nil {
			b.Fatal(e)
		}
	}
}
