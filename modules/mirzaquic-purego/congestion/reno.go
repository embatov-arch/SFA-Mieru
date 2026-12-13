package congestion

import (
	"errors"
	"math"
	"time"
)

// Reno is a direct port of the pinned ngtcp2_cc.c Reno callbacks, including
// integer remainder accounting and pacing updates. No extra send queue.
type Reno struct {
	Payload, CWND, SSThresh uint64
	Pacing                  Pacing
	pendingAdd              uint64
	recoveryAt              time.Duration
	recovering              bool
}

func NewReno(payload uint64) (*Reno, error) {
	if payload == 0 || payload > 65527 {
		return nil, errors.New("invalid UDP payload size")
	}
	r := &Reno{Payload: payload, CWND: InitialWindow(payload), SSThresh: math.MaxUint64}
	r.ResetController()
	return r, nil
}

// ResetController matches reno_cc_reset. A connection/path reset must restore
// its CWND/SSThresh/recovery epoch separately.
func (r *Reno) ResetController() {
	r.pendingAdd = 0
	r.Pacing = Pacing{windowInterval(r.CWND, time.Millisecond, 200), 10 * r.Payload}
}
func (r *Reno) inRecovery(sent time.Duration) bool { return r.recovering && sent <= r.recoveryAt }
func (r *Reno) pace(rtt time.Duration) {
	r.Pacing = WindowPacing(r.CWND, r.Payload, r.CWND < r.SSThresh, rtt)
}
func (r *Reno) OnAck(size uint64, sent time.Duration, appLimited bool, rtt time.Duration) {
	if r.inRecovery(sent) || appLimited {
		return
	}
	if r.CWND < r.SSThresh {
		r.CWND = satAdd(r.CWND, size)
	} else {
		// Valid packet sizes are bounded by UDP. Use the original integer
		// remainder with the congestion window BEFORE the increment.
		m := satAdd(r.Payload*size, r.pendingAdd)
		r.pendingAdd = m % r.CWND
		r.CWND = satAdd(r.CWND, m/r.CWND)
	}
	r.pace(rtt)
}
func (r *Reno) OnCongestion(sent, now, rtt time.Duration) {
	if r.inRecovery(sent) {
		return
	}
	r.recovering = true
	r.recoveryAt = now
	r.CWND = max(r.CWND/2, 2*r.Payload)
	r.SSThresh = r.CWND
	r.pendingAdd = 0
	r.pace(rtt)
}
func (r *Reno) OnPersistentCongestion(rtt time.Duration) {
	r.CWND = 2 * r.Payload
	r.recovering = false
	r.pace(rtt)
}
