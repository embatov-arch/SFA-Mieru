//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package tuic

import (
	"fmt"
	"os"
	"sync/atomic"
)

// Diagnostic counters only. No queue, timer, worker or new payload ownership.
// Application counters are aggregated per client session; native counters
// are sampled only after the sole owner has exited.
type pathAuditCounters struct {
	txCalls, txPackets, txBytes, txAccepted, txSingles atomic.Uint64
	rxCalls, rxPackets, rxBytes, rxSingles             atomic.Uint64
	rxFragments, rxFragmentBytes                       atomic.Uint64
}

func (s *mirzaSession) reportPathAudit() {
	a := &s.audit
	fmt.Fprintf(os.Stderr, "MQBOUNDARY tx_calls=%d tx_packets=%d tx_bytes=%d tx_accepted=%d tx_single_calls=%d rx_calls=%d rx_packets=%d rx_bytes=%d rx_single_calls=%d rx_fragments=%d rx_fragment_bytes=%d demux_drops=%d\n", a.txCalls.Load(), a.txPackets.Load(), a.txBytes.Load(), a.txAccepted.Load(), a.txSingles.Load(), a.rxCalls.Load(), a.rxPackets.Load(), a.rxBytes.Load(), a.rxSingles.Load(), a.rxFragments.Load(), a.rxFragmentBytes.Load(), s.udpDrops.Load())
	l, b, ok := s.conn.AuditStats()
	fmt.Fprintf(os.Stderr, "MQNATIVE valid=%t loop=%+v batch=%+v\n", ok, l, b)
}
