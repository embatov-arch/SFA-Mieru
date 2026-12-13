//go:build linux && (amd64 || arm64)

package transport

import (
	"mirzaquic/purego/recovery"
	"net"
	"testing"
	"time"
)

func TestTimerRetainsEarlierDeadline(t *testing.T) {
	s, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	origin := time.Now()
	l, e := newReadiness(s, func() time.Duration { return time.Since(origin) })
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	now := l.now()
	first := now + time.Second
	if e = l.arm(first, now); e != nil {
		t.Fatal(e)
	}
	if e = l.arm(first+time.Second, now); e != nil {
		t.Fatal(e)
	}
	if l.armedAt != first || l.stats.TimerArms != 1 {
		t.Fatalf("later deadline rearmed: %v %+v", l.armedAt, l.stats)
	}
	earlier := now + time.Millisecond
	if e = l.arm(earlier, now); e != nil {
		t.Fatal(e)
	}
	if l.armedAt != earlier || l.stats.TimerArms != 2 {
		t.Fatalf("earlier deadline not armed: %v %+v", l.armedAt, l.stats)
	}
	if e = l.arm(recovery.NoTime, now); e != nil {
		t.Fatal(e)
	}
	if l.armedAt != recovery.NoTime || l.stats.TimerArms != 3 {
		t.Fatalf("idle disarm: %v %+v", l.armedAt, l.stats)
	}
}
