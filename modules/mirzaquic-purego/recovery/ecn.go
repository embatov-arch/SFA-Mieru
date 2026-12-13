package recovery

import (
	"mirzaquic/purego/congestion"
)

// Single validated application path; no separate packet list or timer.
// First ten marked packets are the bounded RFC 9000 validation sample.
type ecnValidation struct {
	enabled, capable, failed bool
	sent, lost               uint64
	peer                     [3]uint64
}

func (r *Recovery) EnableECN(enabled bool) {
	// These algorithms have an existing explicit congestion response.
	// Brutal's loss-ratio model is not a CE controller; BBR2 needs dedicated
	// ECN response/undo integration before enabling its outgoing markings.
	if r.controller == nil {
		return
	}
	a := r.controller.Algorithm()
	r.ecn.enabled = enabled && (a == congestion.RenoAlgorithm || a == congestion.CubicAlgorithm)
}
func (r *Recovery) MarkECT0(prepared uint64) bool {
	e := &r.ecn
	return e.enabled && !e.failed && (e.capable || e.sent+prepared < 10)
}

// Called only for a new largest ACK, after authenticated packet accounting.
// On failure ECN is disabled, not the QUIC connection. ECT(1) is never sent.
// Counts are cumulative; reordered ACKs cannot roll back the baseline.
func (e *ecnValidation) validate(peer [3]uint64, present bool, newly uint64) bool {
	if !e.enabled || e.failed {
		return false
	}
	if !present {
		if newly != 0 {
			e.failed = true
		}
		return false
	}
	if peer[0] < e.peer[0] || peer[1] < e.peer[1] || peer[2] < e.peer[2] || peer[1] != 0 || peer[0] > e.sent || peer[2] > e.sent-peer[0] {
		e.failed = true
		return false
	}
	if (peer[0]-e.peer[0])+(peer[2]-e.peer[2]) < newly {
		e.failed = true
		return false
	}
	ce := peer[2] > e.peer[2]
	if newly != 0 {
		e.capable = true
	}
	e.peer = peer
	return ce && e.capable
}
