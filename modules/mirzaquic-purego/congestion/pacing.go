package congestion

import (
	"math"
	"time"
)

// Interval is ngtcp2's pacing_interval_m: nanoseconds per byte scaled by 2^10.
// Quantum is a byte budget per batch, not a rate limit on the connection.
type Pacing struct{ Interval, Quantum uint64 }

const msQ10 = uint64(time.Millisecond) << 10
const secQ10 = uint64(time.Second) << 10

// InitialWindow follows ngtcp2_cc_compute_initcwnd (bytes).
// Payload sizes must be valid UDP datagram sizes (<=65527 bytes).
func InitialWindow(payload uint64) uint64 { return min(10*payload, max(2*payload, 14720)) }

// SendQuantum follows the source's one-millisecond batching budget, capped at
// 64 KiB with a floor determined by the controller (10 MSS Reno/CUBIC, 2 BBR).
func SendQuantum(interval, payload, floorPackets uint64) uint64 {
	if interval == 0 {
		interval = 1
	}
	return max(min(uint64(64*1024), msQ10/interval), floorPackets*payload)
}

func windowInterval(cwnd uint64, rtt time.Duration, gain uint64) uint64 {
	if rtt <= 0 {
		rtt = time.Millisecond
	}
	if cwnd == 0 || gain == 0 {
		return 1
	}
	// The two sequential integer divisions match the native formula.
	return max(1, mulDiv(uint64(rtt), 1024*100, gain)/cwnd)
}
func WindowPacing(cwnd, payload uint64, slowStart bool, rtt time.Duration) Pacing {
	gain := uint64(125)
	if slowStart {
		gain = 200
	}
	interval := windowInterval(cwnd, rtt, gain)
	return Pacing{interval, SendQuantum(interval, payload, 10)}
}

// BBRInitialPacing and BBRRatePacing are the arithmetic from bbr_init_pacing_rate
// and bbr_set_pacing_rate_with_gain. Gain/state choices belong to BBR itself.
func BBRInitialPacing(cwnd, payload uint64, rtt time.Duration) Pacing {
	return Pacing{windowInterval(cwnd, rtt, 277), 10 * payload}
}
func BBRRatePacing(current Pacing, bw, payload, gain uint64, fullBW bool) Pacing {
	if bw != 0 && gain != 0 {
		interval := max(1, secQ10*100*100/gain/bw/99)
		if fullBW || interval < current.Interval {
			current.Interval = interval
		}
	}
	current.Quantum = SendQuantum(current.Interval, payload, 2)
	return current
}

// Pacer follows conn_pacing_pkt_tx_allowed and conn_update_pkt_tx_time.
// It schedules one deadline for the bytes actually sent in a batch. It does
// not sleep, start timers, or own a goroutine. Zero value is ready to send.
type Pacer struct {
	next, compensation time.Duration
	scheduled          bool
}

func durationAdd(a, b time.Duration) time.Duration {
	if b > time.Duration(math.MaxInt64)-a {
		return time.Duration(math.MaxInt64)
	}
	return a + b
}
func (p *Pacer) Deadline() (time.Duration, bool) { return p.next, p.scheduled }
func (p *Pacer) Ready(now time.Duration) bool {
	if !p.scheduled {
		return true
	}
	if now < p.next {
		return false
	}
	p.compensation = durationAdd(p.compensation, now-p.next)
	p.scheduled = false
	return true
}
func (p *Pacer) Sent(now time.Duration, bytes, interval uint64) {
	if bytes == 0 {
		return
	}
	wait := time.Duration(min(mulDiv(bytes, interval, 1024), uint64(math.MaxInt64)))
	d := min(wait/2, p.compensation)
	p.compensation -= d
	p.next = durationAdd(now, wait-d)
	p.scheduled = true
}
func (p *Pacer) Reset() { *p = Pacer{} }
