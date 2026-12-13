package recovery

import (
	"testing"
	"time"

	"mirzaquic/purego/wire"
)

func TestPureACKHistoryDoesNotGrow(t *testing.T) {
	r := New(time.Millisecond, time.Millisecond, 1200)
	for i := uint64(0); i < 100000; i++ {
		if e := r.Sent(Application, Packet{Number: i, Sent: time.Duration(i) * time.Microsecond, Size: 40}); e != nil {
			t.Fatal(e)
		}
	}
	s := &r.spaces[Application]
	if len(s.entries) != 0 || s.next != 100000 || r.Flight != 0 || r.Timer(true).At != NoTime {
		t.Fatalf("pure ACK metadata: len=%d next=%d flight=%d timer=%+v", len(s.entries), s.next, r.Flight, r.Timer(true))
	}
	// Acknowledging an untracked pure ACK is valid, never an unsent PN.
	if _, e := r.Ack(Application, wire.AckFrame{Largest: 99999}, time.Second, 0, true, true, nil); e != nil {
		t.Fatal(e)
	}
	if _, e := r.Ack(Application, wire.AckFrame{Largest: 100000}, time.Second, 0, true, true, nil); e == nil {
		t.Fatal("accepted unsent PN")
	}
}

func TestACKHistoryPreservesLargestRTTSample(t *testing.T) {
	r := New(time.Millisecond, time.Millisecond, 1200)
	if e := r.Sent(Application, Packet{Number: 0, Sent: time.Millisecond, Size: 1200, InFlight: true, AckEliciting: true}); e != nil {
		t.Fatal(e)
	}
	if e := r.Sent(Application, Packet{Number: 1, Sent: 2 * time.Millisecond, Size: 40}); e != nil {
		t.Fatal(e)
	}
	if len(r.spaces[Application].entries) != 2 {
		t.Fatal("missing relevant ACK metadata")
	}
	out, e := r.Ack(Application, wire.AckFrame{Largest: 1, FirstRange: 1}, 4*time.Millisecond, 0, true, true, nil)
	if e != nil || !out.RTTSampled || r.RTT.Latest != 2*time.Millisecond || out.AckPackets != 2 || r.Flight != 0 {
		t.Fatalf("RTT sample: %+v RTT=%+v err=%v", out, r.RTT, e)
	}
	if len(r.spaces[Application].entries) != 0 {
		t.Fatal("ACKed history retained")
	}
}

func TestACKPrefixRetiresAfterOlderPacketAcknowledged(t *testing.T) {
	r := New(time.Millisecond, time.Millisecond, 1200)
	for i := uint64(0); i < 3; i++ {
		p := Packet{Number: i, Sent: time.Duration(i) * time.Millisecond, Size: 40}
		if i != 1 {
			p.InFlight = true
			p.AckEliciting = true
		}
		if e := r.Sent(Application, p); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := r.Ack(Application, wire.AckFrame{Largest: 0}, 4*time.Millisecond, 0, true, true, nil); e != nil {
		t.Fatal(e)
	}
	s := &r.spaces[Application]
	if len(s.entries)-s.head != 1 || s.entries[s.head].p.Number != 2 || r.Flight != 40 {
		t.Fatalf("history prefix: %+v flight=%d", s, r.Flight)
	}
}

func TestExpiredLossRetirementKeepsFlight(t *testing.T) {
	r := New(time.Millisecond, time.Millisecond, 1200)
	for i := uint64(0); i < 4; i++ {
		if e := r.Sent(Application, Packet{Number: i, Sent: time.Millisecond, Size: 1200, InFlight: true, AckEliciting: true}); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := r.Ack(Application, wire.AckFrame{Largest: 3}, 2*time.Millisecond, 0, true, true, nil); e != nil {
		t.Fatal(e)
	}
	s := &r.spaces[Application]
	if s.lostEntries == 0 {
		t.Fatal("test must produce loss")
	}
	old, flight := s.lostEntries, r.Flight
	if e := r.RetireExpired(Application, 2*time.Millisecond, nil); e != nil || s.lostEntries != old {
		t.Fatalf("premature retirement: %v", e)
	}
	retired := 0
	if e := r.RetireExpired(Application, 10*time.Second, func(ev Event) {
		if ev.Kind == Retired {
			retired++
		}
	}); e != nil {
		t.Fatal(e)
	}
	if s.lostEntries != 0 || retired != old || r.Flight != flight {
		t.Fatalf("lost=%d retired=%d expected=%d flight=%d expected=%d", s.lostEntries, retired, old, r.Flight, flight)
	}
}
