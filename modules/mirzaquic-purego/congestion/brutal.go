package congestion

// Adaptation of sing-quic hysteria/congestion/brutal.go (2c66a5f5ee95).
// Copyright (C) 2022 nekohasekai <contact-sagernet@sekai.icu>.
// SPDX-License-Identifier: GPL-3.0-or-later
// Preserve ACK-ratio and window model; replace the private token bucket with
// the shared fixed-point pacing scheduler. Not a byte-exact pacing port.
import (
	"errors"
	"time"
)

type brutalSlot struct {
	second    int64
	ack, lost uint64
}
type Brutal struct {
	Payload, Target, CWND uint64
	Pacing                Pacing
	slots                 [5]brutalSlot
	ratioNum, ratioDen    uint64
}

func NewBrutal(payload, target uint64) (*Brutal, error) {
	if payload == 0 || payload > 65527 || target == 0 {
		return nil, errors.New("invalid Brutal settings")
	}
	b := &Brutal{Payload: payload, Target: target, ratioNum: 1, ratioDen: 1}
	b.update(0)
	return b, nil
}
func (b *Brutal) AckRatio() (uint64, uint64) { return b.ratioNum, b.ratioDen }
func (b *Brutal) Rate() uint64               { return mulDiv(b.Target, b.ratioDen, b.ratioNum) }
func (b *Brutal) update(rtt time.Duration) {
	rate := b.Rate()
	interval := max(1, secQ10/max(1, rate))
	b.Pacing = Pacing{interval, SendQuantum(interval, b.Payload, 10)}
	if rtt <= 0 {
		b.CWND = 10240
		return
	}
	b.CWND = mulDiv(rate, uint64(rtt), uint64(time.Second)/2)
}

// OnFeedback consumes existing recovery counters, not a second packet list.
// Count each newly acknowledged/lost packet according to the connection's
// notification policy (including any spurious ACK handled by that policy).
func (b *Brutal) OnFeedback(now, rtt time.Duration, acked, lost uint64) {
	if now < 0 {
		return
	}
	s := int64(now / time.Second)
	slot := &b.slots[s%5]
	if slot.second != s {
		*slot = brutalSlot{second: s}
	}
	slot.ack = satAdd(slot.ack, acked)
	slot.lost = satAdd(slot.lost, lost)
	var a, l uint64
	for _, p := range b.slots {
		if p.second >= s-5 && p.second <= s {
			a = satAdd(a, p.ack)
			l = satAdd(l, p.lost)
		}
	}
	total := satAdd(a, l)
	b.ratioNum, b.ratioDen = 1, 1
	if total >= 50 {
		if a < mulDiv(total, 4, 5)+boolUint(total%5 != 0) {
			b.ratioNum, b.ratioDen = 4, 5
		} else {
			b.ratioNum, b.ratioDen = a, total
		}
	}
	b.update(rtt)
}
