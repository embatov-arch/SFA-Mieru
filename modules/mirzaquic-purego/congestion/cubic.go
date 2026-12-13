package congestion

// CUBIC and HyStart++ port from ngtcp2 lib/ngtcp2_cc.c,
// commit 6a22a4d7a111f6b52391910e40ad3681a09cfb9c.
// Copyright (c) 2018 ngtcp2 contributors. MIT: ../wire/NGTCP2-LICENSE.txt.
import (
	"errors"
	"math/bits"
	"time"
)

type cubicVars struct {
	prior, wMax, k, wEst, pending, pendingEst uint64
	epoch, appStart, appDuration              time.Duration
}

func newCubicVars() cubicVars { return cubicVars{epoch: noStamp, appStart: noStamp} }

type Cubic struct {
	Payload, CWND, SSThresh          uint64
	Pacing                           Pacing
	Rate                             *Sampler
	CWNDLimited                      bool
	current, undo                    cubicVars
	undoCWND, undoSSThresh           uint64
	nextRound                        uint64
	currentMin, lastMin, cssBaseline time.Duration
	samples, cssRound                uint64
	recoveryAt                       time.Duration
}

func NewCubic(payload uint64, rate *Sampler) (*Cubic, error) {
	if payload == 0 || payload > 65527 || rate == nil {
		return nil, errors.New("invalid CUBIC settings")
	}
	c := &Cubic{Payload: payload, CWND: InitialWindow(payload), SSThresh: unlimited, Rate: rate, recoveryAt: -1}
	c.ResetController()
	return c, nil
}
func (c *Cubic) ResetController() {
	c.current = newCubicVars()
	c.clearUndo()
	c.nextRound = 0
	c.CWNDLimited = false
	c.currentMin = noStamp
	c.lastMin = noStamp
	c.cssBaseline = noStamp
	c.samples = 0
	c.cssRound = 0
	c.Pacing = Pacing{windowInterval(c.CWND, time.Millisecond, 200), 10 * c.Payload}
}
func (c *Cubic) clearUndo()                         { c.undo = newCubicVars(); c.undoCWND = 0; c.undoSSThresh = 0 }
func (c *Cubic) inRecovery(sent time.Duration) bool { return sent >= 0 && sent <= c.recoveryAt }
func (c *Cubic) pace(rtt time.Duration) {
	c.Pacing = WindowPacing(c.CWND, c.Payload, c.CWND < c.SSThresh, rtt)
}

// Integer cube root, same bitwise algorithm as ngtcp2_cbrt.
func cubicRoot(n uint64) uint64 {
	var y uint64
	for s := 63; s > 0; s -= 3 {
		y <<= 1
		b := 3*y*(y+1) + 1
		if n>>uint(s) >= b {
			n -= b << uint(s)
			y++
		}
	}
	y <<= 1
	if n >= 3*y*(y+1)+1 {
		y++
	}
	return y
}
func (c *Cubic) curve(t time.Duration) uint64 {
	elapsed := max(0, t-c.current.epoch)
	tx := mulDiv(uint64(elapsed), 1024, uint64(time.Second))
	neg := tx < c.current.k
	d := tx - c.current.k
	if neg {
		d = c.current.k - tx
	}
	d = min(d, 3600<<10)
	delta := mulDiv(((d*d)>>10)*d>>10, c.Payload*4, 10) >> 10
	if neg {
		if c.current.wMax < delta {
			return 0
		}
		return c.current.wMax - delta
	}
	return satAdd(c.current.wMax, delta)
}

// Quotient and remainder for (a*b+pending)/den without overflowing 64 bits.
func cubicIncrement(a, b, pending, den uint64) (uint64, uint64) {
	hi, lo := bits.Mul64(a, b)
	lo, carry := bits.Add64(lo, pending, 0)
	hi, overflow := bits.Add64(hi, 0, carry)
	if overflow != 0 || hi >= den {
		return unlimited, 0
	}
	return bits.Div64(hi, lo, den)
}
func (c *Cubic) OnACK(a BBRAck, now, smoothed time.Duration) {
	if a.BytesDelivered == 0 || c.inRecovery(a.LargestSent) {
		return
	}
	app := c.Rate.Sample.AppLimited && !c.CWNDLimited
	round := a.PacketDelivered >= c.nextRound
	if round {
		c.nextRound = c.Rate.Delivered
		c.CWNDLimited = false
	}
	if c.CWND < c.SSThresh {
		if !app {
			inc := a.BytesDelivered
			if c.cssRound != 0 {
				inc /= 4
			}
			c.CWND = satAdd(c.CWND, inc)
			c.pace(smoothed)
		}
		if round {
			c.lastMin = c.currentMin
			c.currentMin = noStamp
			c.samples = 0
			if c.cssRound != 0 {
				c.cssRound++
			}
		}
		if a.RTT > 0 {
			c.currentMin = min(c.currentMin, a.RTT)
		}
		c.samples++
		if c.cssRound != 0 {
			if c.currentMin < c.cssBaseline {
				c.cssBaseline = noStamp
				c.cssRound = 0
				return
			}
			if c.cssRound >= 5 {
				c.current.epoch = now
				c.current.wMax = c.CWND
				c.SSThresh = c.CWND
				c.current.prior = c.CWND
				c.current.wEst = c.CWND
				c.pace(smoothed)
			}
			return
		}
		if c.samples >= 8 && c.currentMin != noStamp && c.lastMin != noStamp {
			threshold := max(4*time.Millisecond, min(c.lastMin/8, 16*time.Millisecond))
			if c.currentMin >= durationAdd(c.lastMin, threshold) {
				c.cssBaseline = c.currentMin
				c.cssRound = 1
			}
		}
		return
	}
	if app {
		if c.current.appStart == noStamp {
			c.current.appStart = now
		}
		return
	}
	if c.current.appStart != noStamp {
		c.current.appDuration = durationAdd(c.current.appDuration, max(0, now-c.current.appStart))
		c.current.appStart = noStamp
	}
	t := max(0, now-c.current.appDuration)
	wc := c.curve(t)
	wn := c.curve(durationAdd(t, max(0, smoothed)))
	target := max(c.CWND, min(wn, mulDiv(c.CWND, 3, 2)))
	m, p := cubicIncrement(a.BytesDelivered, c.Payload, c.current.pendingEst, c.CWND)
	c.current.pendingEst = p
	if c.current.wEst < c.current.prior {
		m = mulDiv(m, 9, 17)
	}
	c.current.wEst = satAdd(c.current.wEst, m)
	if c.current.wEst > wc {
		c.CWND = c.current.wEst
	} else {
		m, p = cubicIncrement(target-c.CWND, a.BytesDelivered, c.current.pending, c.CWND)
		c.current.pending = p
		c.CWND = satAdd(c.CWND, m)
	}
	c.pace(smoothed)
}
func (c *Cubic) OnCongestion(sent, now, smoothed time.Duration, flight, lost uint64) {
	if c.inRecovery(sent) {
		return
	}
	if c.undoCWND < c.CWND {
		c.undo = c.current
		c.undoCWND = c.CWND
		c.undoSSThresh = c.SSThresh
	}
	c.recoveryAt = now
	c.current.epoch = now
	c.current.appStart = noStamp
	c.current.appDuration = 0
	c.current.pending = 0
	c.current.pendingEst = 0
	if c.CWND < c.current.wMax {
		c.current.wMax = mulDiv(c.CWND, 17, 20)
	} else {
		c.current.wMax = c.CWND
	}
	c.current.wMax = max(c.current.wMax, 2*c.Payload)
	c.SSThresh = mulDiv(c.CWND, 7, 10)
	if c.Rate.Sample.Delivered < c.CWND/2+c.CWND%2 {
		c.SSThresh = min(c.SSThresh, max(c.Rate.Sample.Delivered, satAdd(flight, lost)))
	}
	c.SSThresh = max(c.SSThresh, 2*c.Payload)
	c.current.prior = c.CWND
	c.CWND = c.SSThresh
	c.current.wEst = c.CWND
	c.current.k = cubicRoot(mulDiv(c.current.wMax-c.CWND, 10<<30, 4*c.Payload))
	c.pace(smoothed)
}
func (c *Cubic) OnSpuriousCongestion(rtt time.Duration) {
	c.recoveryAt = -1
	if c.CWND < c.undoCWND {
		c.current = c.undo
		c.CWND = c.undoCWND
		c.SSThresh = c.undoSSThresh
		c.pace(rtt)
	}
	c.clearUndo()
}
func (c *Cubic) OnPersistentCongestion(rtt time.Duration) {
	c.ResetController()
	c.CWND = 2 * c.Payload
	c.recoveryAt = -1
	c.pace(rtt)
}
func (c *Cubic) OnLossConfirmed() { c.clearUndo() }
