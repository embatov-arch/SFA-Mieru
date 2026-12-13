package recovery

import (
	"mirzaquic/purego/congestion"
	"mirzaquic/purego/wire"
	"testing"
)

func TestECNValidation(t *testing.T) {
	e := ecnValidation{enabled: true, sent: 4}
	if e.validate([3]uint64{2, 0, 0}, true, 2) || !e.capable || e.failed {
		t.Fatal(e)
	}
	if !e.validate([3]uint64{2, 0, 1}, true, 1) || e.failed {
		t.Fatal(e)
	}
	if e.validate([3]uint64{2, 0, 1}, true, 0) {
		t.Fatal("duplicate CE")
	}
	if e.validate([3]uint64{2, 0, 1}, true, 1) || !e.failed {
		t.Fatal("bleached ECN accepted", e)
	}
	for _, v := range []struct {
		p       [3]uint64
		present bool
	}{{[3]uint64{}, false}, {[3]uint64{5, 0, 0}, true}, {[3]uint64{0, 1, 0}, true}} {
		x := ecnValidation{enabled: true, sent: 4}
		x.validate(v.p, v.present, 1)
		if !x.failed {
			t.Fatal(v, x)
		}
	}
}
func TestECNTracker(t *testing.T) {
	a, e := NewAckTracker(8, 0, 3)
	if e != nil {
		t.Fatal(e)
	}
	for i, mark := range []uint8{2, 1, 3, 2} {
		if _, e = a.RecordECN(uint64(i), ms(1), true, mark); e != nil {
			t.Fatal(e)
		}
	}
	if added, _ := a.RecordECN(0, ms(1), true, 3); added {
		t.Fatal("duplicate")
	}
	b, _, e := a.AppendACK(make([]byte, 0, 128), ms(1), 128, true, true)
	if e != nil {
		t.Fatal(e)
	}
	f, _, e := wire.ParseFrame(b)
	if e != nil || f.Type != wire.FrameAckECN || f.Ack.ECN != [3]uint64{2, 1, 1} {
		t.Fatal(f, e)
	}
}
func TestECNCongestionWithoutLoss(t *testing.T) {
	r, e := NewControlled(ms(20), ms(25), congestion.Settings{Algorithm: congestion.RenoAlgorithm, Payload: 1200})
	if e != nil {
		t.Fatal(e)
	}
	r.EnableECN(true)
	if !r.MarkECT0(0) || r.MarkECT0(10) {
		t.Fatal("validation budget")
	}
	if e = r.Sent(Application, Packet{Number: 0, Size: 1200, Sent: ms(1), AckEliciting: true, InFlight: true, ECT0: true}); e != nil {
		t.Fatal(e)
	}
	before := r.Controller().Window()
	out, e := r.AckECN(Application, wire.AckFrame{Largest: 0, ECN: [3]uint64{0, 0, 1}}, true, ms(21), 0, true, true, nil)
	if e != nil || out.LostBytes != 0 || r.Flight != 0 || r.Controller().Window() >= before || !r.ecn.capable {
		t.Fatal(out, e, r.Controller().Window(), r.ecn)
	}
}
