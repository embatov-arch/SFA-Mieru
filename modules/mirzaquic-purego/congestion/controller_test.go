package congestion

import (
	"testing"
	"time"
)

func TestCubicIntegerRoot(t *testing.T) {
	for _, n := range []uint64{0, 1, 7, 8, 9, 26, 27, 28, 64, 1000, 1 << 30, 1 << 60, ^uint64(0)} {
		x := cubicRoot(n)
		if x != 0 && x > n/x/x {
			t.Fatalf("root %d too high for %d", x, n)
		}
		y := x + 1
		if y <= n/y/y {
			t.Fatalf("root %d too low for %d", x, n)
		}
	}
}
func TestCubicLossAndUndo(t *testing.T) {
	s := &Sampler{}
	c, e := NewCubic(1200, s)
	if e != nil {
		t.Fatal(e)
	}
	rtt := 20 * time.Millisecond
	c.OnACK(BBRAck{BytesDelivered: 12000, RTT: rtt, LargestSent: 0}, rtt, rtt)
	before := c.CWND
	if before != 24000 {
		t.Fatal(before)
	}
	s.Sample.Delivered = before
	c.OnCongestion(rtt, 2*rtt, rtt, before, 1200)
	if c.CWND != 16800 || c.SSThresh != 16800 || c.current.k == 0 {
		t.Fatal(c.CWND, c.SSThresh, c.current.k)
	}
	c.OnCongestion(rtt, 3*rtt, rtt, before, 1200)
	if c.CWND != 16800 {
		t.Fatal("double reduction")
	}
	c.OnACK(BBRAck{BytesDelivered: 1200, RTT: rtt, LargestSent: rtt}, 3*rtt, rtt)
	if c.CWND != 16800 {
		t.Fatal("recovery growth")
	}
	c.OnSpuriousCongestion(rtt)
	if c.CWND != before || c.SSThresh != unlimited {
		t.Fatal("undo", c.CWND, c.SSThresh)
	}
	c.OnCongestion(3*rtt, 4*rtt, rtt, before, 1200)
	loss := c.CWND
	c.OnLossConfirmed()
	c.OnSpuriousCongestion(rtt)
	if c.CWND != loss {
		t.Fatal("restored confirmed loss")
	}
	c.OnPersistentCongestion(rtt)
	if c.CWND != 2400 {
		t.Fatal(c.CWND)
	}
}
func TestCubicHyStart(t *testing.T) {
	s := &Sampler{Delivered: 100}
	c, _ := NewCubic(1200, s)
	now := time.Millisecond
	ack := func(round bool, rtt time.Duration) {
		p := uint64(0)
		if round {
			p = s.Delivered
			s.Delivered += 100
		}
		now += time.Millisecond
		c.OnACK(BBRAck{BytesDelivered: 1200, PacketDelivered: p, RTT: rtt, LargestSent: now - 1}, now, rtt)
	}
	ack(true, 20*time.Millisecond)
	for i := 0; i < 7; i++ {
		ack(false, 20*time.Millisecond)
	}
	ack(true, 30*time.Millisecond)
	for i := 0; i < 7; i++ {
		ack(false, 30*time.Millisecond)
	}
	if c.cssRound != 1 {
		t.Fatalf("CSS round %d", c.cssRound)
	}
	w := c.CWND
	ack(false, 30*time.Millisecond)
	if c.CWND-w != 300 {
		t.Fatal("CSS growth", c.CWND-w)
	}
	ack(false, 19*time.Millisecond)
	if c.cssRound != 0 {
		t.Fatal("false positive not cleared")
	}
	ack(true, 20*time.Millisecond)
	for i := 0; i < 7; i++ {
		ack(false, 20*time.Millisecond)
	}
	ack(true, 30*time.Millisecond)
	for i := 0; i < 7; i++ {
		ack(false, 30*time.Millisecond)
	}
	if c.cssRound != 1 {
		t.Fatal("CSS reentry", c.cssRound)
	}
	for i := 0; i < 4; i++ {
		ack(true, 30*time.Millisecond)
	}
	if c.CWND != c.SSThresh || c.current.epoch == noStamp {
		t.Fatal("HyStart exit", c.CWND, c.SSThresh)
	}
	w = c.CWND
	ack(true, 30*time.Millisecond)
	if c.CWND < w {
		t.Fatal("CA shrink")
	}
}
func TestCubicAppLimited(t *testing.T) {
	s := &Sampler{}
	c, _ := NewCubic(1200, s)
	w := c.CWND
	s.Sample.AppLimited = true
	c.OnACK(BBRAck{BytesDelivered: 1200, LargestSent: 0}, time.Second, time.Millisecond)
	if c.CWND != w {
		t.Fatal("app limited grows")
	}
	c.CWNDLimited = true
	c.OnACK(BBRAck{BytesDelivered: 1200, LargestSent: 0}, time.Second, time.Millisecond)
	if c.CWND != w+1200 {
		t.Fatal("CWND limited ignored")
	}
}
func TestBrutalModel(t *testing.T) {
	b, e := NewBrutal(1200, 10000000)
	if e != nil {
		t.Fatal(e)
	}
	if b.CWND != 10240 || b.Rate() != 10000000 {
		t.Fatal(b.CWND, b.Rate())
	}
	b.OnFeedback(time.Second, 20*time.Millisecond, 40, 9)
	if b.Rate() != 10000000 {
		t.Fatal("small sample")
	}
	b.OnFeedback(time.Second, 20*time.Millisecond, 50, 1)
	if b.Rate() != 11111111 || b.CWND != 444444 {
		t.Fatal(b.Rate(), b.CWND)
	}
	b.OnFeedback(7*time.Second, 20*time.Millisecond, 10, 90)
	if n, d := b.AckRatio(); n != 4 || d != 5 {
		t.Fatal(n, d)
	}
	if b.Rate() != 12500000 || b.CWND != 500000 {
		t.Fatal(b.Rate(), b.CWND)
	}
	b.OnFeedback(13*time.Second, 20*time.Millisecond, 100, 0)
	if b.Rate() != 10000000 || b.CWND != 400000 {
		t.Fatal("expired", b.Rate(), b.CWND)
	}
}
func TestSingleController(t *testing.T) {
	for _, a := range []Algorithm{RenoAlgorithm, CubicAlgorithm, BBRAlgorithm, BrutalAlgorithm} {
		s := &Sampler{}
		r := NewPCG32(42)
		c, e := NewController(Settings{Algorithm: a, Payload: 1200, Target: 10000000, Random: r.Bounded}, s)
		if e != nil {
			t.Fatal(e)
		}
		n := 0
		for _, p := range []bool{c.reno != nil, c.cubic != nil, c.bbr != nil, c.brutal != nil} {
			if p {
				n++
			}
		}
		if n != 1 || c.Algorithm() != a || c.Available(c.Window()) != 0 || c.PacingConfig().Interval == 0 {
			t.Fatal(a, n)
		}
		c.OnTransmit(0, 0)
		p := s.OnSent(0, 1200, 1200)
		s.OnAcked(p, 0, time.Millisecond, 1200)
		s.EndACK(time.Millisecond)
		c.OnPacketAcked(p, 1200, 0, time.Millisecond)
		c.OnFeedback(Feedback{Ack: BBRAck{BytesDelivered: 1200, RTT: time.Millisecond, LargestSent: 0}, Now: time.Millisecond, SmoothedRTT: time.Millisecond, AckedPackets: 1})
		if c.Window() == 0 {
			t.Fatal(a)
		}
		s.OnLost(1200)
		c.OnPacketLost(p, 1200, 0, 2*time.Millisecond)
		c.OnCongestion(time.Millisecond, 2*time.Millisecond, time.Millisecond, 0, 1200)
		c.OnLossConfirmed()
		c.OnPersistentCongestion(0, time.Millisecond)
		var pacer Pacer
		pc := c.PacingConfig()
		pacer.Sent(2*time.Millisecond, pc.Quantum, pc.Interval)
		if _, ok := pacer.Deadline(); !ok {
			t.Fatal(a)
		}
	}
	if _, e := NewController(Settings{Algorithm: "bad", Payload: 1200}, &Sampler{}); e == nil {
		t.Fatal("invalid algorithm accepted")
	}
}
