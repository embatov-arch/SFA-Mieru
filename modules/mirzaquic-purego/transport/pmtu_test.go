//go:build linux && (amd64 || arm64)

package transport

import (
	"mirzaquic/purego/recovery"
	"testing"
)

func TestPathMTUDiscoveryEvents(t *testing.T) {
	p := pathMTU{enabled: true, confirmed: true, limit: 1472}
	current := basePayload
	if p.canProbe(current) {
		t.Fatal("probe before normal traffic ACK")
	}
	normal := recovery.Packet{Number: 1, Size: 1200, AckEliciting: true, InFlight: true}
	p.event(current, recovery.Event{Kind: recovery.Acked, Space: recovery.Application, Packet: normal})
	if !p.canProbe(current) || p.candidate(current) != 1472 {
		t.Fatal("candidate not armed or exceeds peer ceiling")
	}
	p.sent(2)
	if p.canProbe(current) {
		t.Fatal("second outstanding probe")
	}
	probe := recovery.Packet{Number: 2, Size: 1472, AckEliciting: true, InFlight: true, PMTUProbe: true}
	wrong := probe
	wrong.Number = 3
	p.event(current, recovery.Event{Kind: recovery.Acked, Space: recovery.Application, Packet: wrong})
	if p.proposed != 0 || !p.inFlight {
		t.Fatal("unrelated ACK changed path")
	}
	p.event(current, recovery.Event{Kind: recovery.Acked, Space: recovery.Application, Packet: probe})
	if p.proposed != 1472 || p.inFlight || p.canProbe(current) {
		t.Fatal("confirmed probe not applied exactly once")
	}
}
func TestPathMTUProbeLossAndCeiling(t *testing.T) {
	p := pathMTU{enabled: true, confirmed: true, ready: true, limit: 1472}
	for i := uint64(0); i < probeAttempts; i++ {
		size := p.candidate(basePayload)
		p.sent(i)
		p.event(basePayload, recovery.Event{Kind: recovery.Lost, Space: recovery.Application, Packet: recovery.Packet{Number: i, Size: uint64(size), PMTUProbe: true}})
		if p.proposed != 0 {
			t.Fatal("loss promoted MTU")
		}
		p.event(basePayload, recovery.Event{Kind: recovery.Acked, Space: recovery.Application, Packet: recovery.Packet{AckEliciting: true}})
	}
	if p.limit >= 1472 || p.candidate(basePayload) >= 1472 {
		t.Fatal("failed size retried without bound")
	}
	p.reject(p.candidate(basePayload), true)
	if p.limit >= 1471 {
		t.Fatal("EMSGSIZE did not reduce ceiling")
	}
}
func TestPathMTUAtBase(t *testing.T) {
	p := pathMTU{enabled: true, confirmed: true, ready: true, limit: 1200}
	if p.canProbe(1200) || p.candidate(1200) != 0 {
		t.Fatal("probe above configured cap")
	}
}
