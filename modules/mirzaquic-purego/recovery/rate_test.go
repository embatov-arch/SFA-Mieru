package recovery

import (
	"mirzaquic/purego/wire"
	"testing"
)

func TestRateAcrossSpacesAndLateACK(t *testing.T) {
	r := New(ms(100), 0, 1200)
	sent(t, r, Initial, 0, ms(1), false)
	for n := uint64(0); n < 5; n++ {
		sent(t, r, Application, n, ms(2), false)
	}
	var id uint64
	_, e := r.Ack(Application, ackOne(4), ms(102), 0, true, true, func(ev Event) {
		if ev.Kind == Acked {
			id = ev.Packet.Rate.ID
		}
	})
	if e != nil || id != 5 || r.Rate.Delivered != 1200 || r.Rate.Lost != 2400 || r.Rate.Rate != 11881 {
		t.Fatal(e, id, r.Rate)
	}
	_, e = r.Ack(Application, ackOne(0), ms(103), 0, true, true, nil)
	if e != nil || r.Rate.Delivered != 2400 || r.Rate.Lost != 2400 || r.Rate.Sample.LastID != 5 {
		t.Fatal(e, r.Rate)
	}
	_, e = r.Ack(Application, ackOne(0), ms(104), 0, true, true, nil)
	if e != nil || r.Rate.Delivered != 2400 {
		t.Fatal(e, r.Rate)
	}
	if e = r.Discard(Initial, nil); e != nil || r.Rate.Lost != 2400 {
		t.Fatal(e, r.Rate)
	}
	// ACK-only packets do not enter the delivery-rate sampler.
	e = r.Sent(Application, Packet{Number: 5, Sent: ms(105), Size: 40})
	if e != nil {
		t.Fatal(e)
	}
	_, e = r.Ack(Application, wire.AckFrame{Largest: 5}, ms(106), 0, true, true, nil)
	if e != nil || r.Rate.Delivered != 2400 {
		t.Fatal(e, r.Rate)
	}
}
