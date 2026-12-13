package congestion

import (
	"testing"
	"time"
)

func testBBR(t *testing.T) (*BBR, *Sampler) {
	t.Helper()
	s := &Sampler{}
	p := NewPCG32(42)
	b, e := NewBBR(1200, s, 20*time.Millisecond, 0, p.Bounded)
	if e != nil {
		t.Fatal(e)
	}
	return b, s
}

// Synthetic round input, not a network throughput benchmark. Feed a complete
// round with stable bandwidth after the first sample, as bbr_update_round sees it.
func bbrRound(b *BBR, now time.Duration, rate uint64) {
	s := b.Rate
	prior := s.Delivered
	s.Delivered += 12000
	s.Rate = rate
	s.Sample = Sample{PriorDelivered: prior, Delivered: 12000, HasPrior: true, Valid: true}
	b.OnACK(BBRAck{BytesDelivered: 12000, PacketDelivered: prior, RTT: 20 * time.Millisecond, LargestSent: now - time.Millisecond}, now)
}
func TestBBRStateCycle(t *testing.T) {
	b, _ := testBBR(t)
	if b.State != BBRStartup || b.CWND != 12000 || b.Pacing.Quantum != 12000 {
		t.Fatalf("initial: %+v", b)
	}
	for i := 1; i <= 3; i++ {
		bbrRound(b, time.Duration(i)*20*time.Millisecond, 10_000_000)
		if b.State != BBRStartup {
			t.Fatalf("early startup exit round %d", i)
		}
	}
	b.Flight = 10_000_000
	bbrRound(b, 80*time.Millisecond, 10_000_000)
	if b.State != BBRDrain || !b.fullBWReached || b.pacingGain != 50 {
		t.Fatalf("drain: %v", b.State)
	}
	b.Flight = 0
	bbrRound(b, 100*time.Millisecond, 10_000_000)
	if b.State != BBRProbeCruise {
		t.Fatalf("cruise: %v", b.State)
	}
	// Force the timer to expire; the refill round is still distinct from UP.
	bbrRound(b, 4*time.Second, 10_000_000)
	if b.State != BBRProbeRefill {
		t.Fatalf("refill: %v", b.State)
	}
	bbrRound(b, 4020*time.Millisecond, 10_000_000)
	if b.State != BBRProbeUp || b.pacingGain != 125 || b.cwndGain != 225 || !b.probeSample {
		t.Fatalf("up: %v", b.State)
	}
	for i := 1; i <= 3; i++ {
		bbrRound(b, 4020*time.Millisecond+time.Duration(i)*20*time.Millisecond, 10_000_000)
	}
	if b.State != BBRProbeDown {
		t.Fatalf("down: %v", b.State)
	}
	bbrRound(b, 4100*time.Millisecond, 10_000_000)
	if b.State != BBRProbeCruise {
		t.Fatalf("cruise again: %v", b.State)
	}
	bbrRound(b, 5200*time.Millisecond, 10_000_000)
	if b.State != BBRProbeRTT || b.probeDone == noStamp {
		t.Fatalf("probe RTT: %v", b.State)
	}
	if b.CWND > max(b.bdp/2, b.minPipe()) {
		t.Fatal("probe cwnd")
	}
	bbrRound(b, 5420*time.Millisecond, 10_000_000)
	if b.State != BBRProbeCruise {
		t.Fatalf("probe exit: %v", b.State)
	}
}
func TestBBRLossAndUndo(t *testing.T) {
	b, s := testBBR(t)
	b.State = BBRProbeUp
	b.probeSample = true
	b.fullBWReached = true
	b.bdp = 100000
	b.CWND = 180000
	b.inflightLong = 200000
	s.OnLost(3000)
	b.OnPacketLost(Snapshot{InFlight: 100000, Lost: 0}, 1200, time.Second)
	if b.State != BBRProbeDown || !b.prevTooHigh || b.inflightLong >= 200000 {
		t.Fatalf("loss: state=%d bound=%d", b.State, b.inflightLong)
	}
	b.OnCongestion(100*time.Millisecond, time.Second)
	if !b.inRecovery {
		t.Fatal("recovery not entered")
	}
	b.OnSpuriousCongestion()
	if b.State != BBRProbeRefill || b.inRecovery || b.inflightLong != 200000 || b.CWND != 180000 {
		t.Fatalf("undo: state=%d bound=%d cwnd=%d", b.State, b.inflightLong, b.CWND)
	}
	b.Flight = 1500
	b.OnPersistentCongestion()
	if b.CWND != 4800 {
		t.Fatal(b.CWND)
	}
}
func TestBBRShortTermBounds(t *testing.T) {
	b, s := testBBR(t)
	b.State = BBRProbeCruise
	b.fullBWReached = true
	b.maxBW = 10_000_000
	b.CWND = 100000
	b.bwLatest = 5_000_000
	b.inflightLatest = 20000
	b.lossInRound = true
	b.lossRoundDelivered = 0
	s.Rate = 4_000_000
	s.Sample = Sample{PriorDelivered: 0, Delivered: 1000}
	b.maxBWFilter.Update(10_000_000, 0)
	b.updateSignals(BBRAck{PacketDelivered: 0, BytesDelivered: 1000})
	if b.bwShort != 7_000_000 || b.inflightShort != 70000 || b.lossInRound {
		t.Fatalf("bounds %d %d", b.bwShort, b.inflightShort)
	}
}
func TestBBRBDPAndPacing(t *testing.T) {
	b, _ := testBBR(t)
	b.bw = 100_000_000
	b.minRTT = 20 * time.Millisecond
	if v := b.bdpMultiple(200); v != 4_000_000 {
		t.Fatal(v)
	}
	b.Pacing = BBRRatePacing(b.Pacing, b.bw, b.Payload, 100, true)
	if b.Pacing.Interval != 10343 || b.Pacing.Quantum != 65536 {
		t.Fatal(b.Pacing)
	}
	b.inflightLong = 100000
	if b.headroom() != 85000 {
		t.Fatal(b.headroom())
	}
	if v := b.quantize(1); v != 3*65536 {
		t.Fatal(v)
	}
}
func TestBBRIdleRestart(t *testing.T) {
	b, s := testBBR(t)
	b.State = BBRProbeCruise
	b.fullBWReached = true
	b.bw = 10_000_000
	b.Flight = 0
	s.MarkAppLimited(0)
	b.OnTransmit(time.Second)
	if !b.idleRestart || b.extraStart != time.Second {
		t.Fatal("idle restart")
	}
}
func TestPCGProbeSequence(t *testing.T) {
	p := NewPCG32(42) // Expected from the pinned PCG oneseq XSH-RR recurrence.
	for _, want := range []uint32{3270867926, 1795671209, 1924641435} {
		if got := p.Uint32(); got != want {
			t.Fatalf("pcg %d want %d", got, want)
		}
	}
}
func BenchmarkBBRACK(b *testing.B) {
	s := &Sampler{}
	p := NewPCG32(42)
	cc, _ := NewBBR(1200, s, 20*time.Millisecond, 0, p.Bounded)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		bbrRound(cc, time.Duration(i+1)*time.Millisecond, 10_000_000)
	}
}
