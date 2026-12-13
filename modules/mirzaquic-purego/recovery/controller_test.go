package recovery

import (
	"mirzaquic/purego/congestion"
	"mirzaquic/purego/wire"
	"testing"
)

func TestControlledRecovery(t *testing.T) {
	for _, algo := range []congestion.Algorithm{congestion.RenoAlgorithm, congestion.CubicAlgorithm, congestion.BBRAlgorithm, congestion.BrutalAlgorithm} {
		t.Run(string(algo), func(t *testing.T) {
			prng := congestion.NewPCG32(9)
			r, err := NewControlled(ms(100), 0, congestion.Settings{Algorithm: algo, Payload: 1200, Target: 1000000, Random: prng.Bounded})
			if err != nil {
				t.Fatal(err)
			}
			c := r.Controller()
			initial := c.Window()
			for i := uint64(0); i < 5; i++ {
				sent(t, r, Application, i, ms(1), false)
			}
			res, err := r.Ack(Application, wire.AckFrame{Largest: 4, FirstRange: 4}, ms(101), 0, true, true, nil)
			if err != nil || res.DeliveredBytes != 6000 || res.CongestionAckPackets != 5 || r.Flight != 0 || r.Rate.Delivered != 6000 || r.Rate.Rate != 60000 {
				t.Fatal(res, err, r.Flight, r.Rate)
			}
			if c.Window() <= initial || c.PacingConfig().Interval == 0 {
				t.Fatal(algo, c.Window(), initial, c.PacingConfig())
			}
			w := c.Window()
			res, err = r.Ack(Application, wire.AckFrame{Largest: 4, FirstRange: 4}, ms(102), 0, true, true, nil)
			if err != nil || res.DeliveredBytes != 0 || c.Window() != w || r.Rate.Delivered != 6000 {
				t.Fatal(res, err, c.Window(), w)
			}
		})
	}
}
func TestControlledLossAndLateACK(t *testing.T) {
	r, err := NewControlled(ms(100), 0, congestion.Settings{Algorithm: congestion.CubicAlgorithm, Payload: 1200})
	if err != nil {
		t.Fatal(err)
	}
	for i := uint64(0); i < 5; i++ {
		sent(t, r, Application, i, ms(1), false)
	}
	c := r.Controller()
	initial := c.Window()
	res, err := r.Ack(Application, ackOne(4), ms(101), 0, true, true, nil)
	if err != nil || res.CongestionLostPackets != 2 || r.congestionLost != 2 || c.Window() >= initial {
		t.Fatal(res, err, r.congestionLost, c.Window())
	}
	w := c.Window()
	res, err = r.Ack(Application, ackOne(0), ms(102), 0, true, true, nil)
	if err != nil || res.DeliveredBytes != 1200 || res.AckBytes != 0 || r.congestionLost != 1 || c.Window() != w {
		t.Fatal(res, err, r.congestionLost, c.Window(), w)
	}
	res, err = r.Ack(Application, ackOne(1), ms(103), 0, true, true, nil)
	if err != nil || r.congestionLost != 0 || c.Window() < initial || r.Rate.Delivered != 3600 {
		t.Fatal(res, err, r.congestionLost, c.Window(), r.Rate)
	}
}
func TestConfirmedLossDoesNotUndo(t *testing.T) {
	r, err := NewControlled(ms(100), 0, congestion.Settings{Algorithm: congestion.CubicAlgorithm, Payload: 1200})
	if err != nil {
		t.Fatal(err)
	}
	for i := uint64(0); i < 5; i++ {
		sent(t, r, Application, i, ms(1), false)
	}
	_, err = r.Ack(Application, ackOne(4), ms(101), 0, true, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := r.Controller().Window()
	if err = r.RetireLost(Application, ms(101), nil); err != nil {
		t.Fatal(err)
	}
	_, err = r.Ack(Application, ackOne(0), ms(102), 0, true, true, nil)
	if err != nil || r.congestionLost != 0 || r.Controller().Window() != w {
		t.Fatal(err, r.congestionLost, r.Controller().Window(), w)
	}
}
