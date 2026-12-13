//go:build linux && (amd64 || arm64)

package transport

import (
	"bytes"
	"crypto/tls"
	"errors"
	"mirzaquic/purego/wire"
	"os"
	"testing"
)

func TestSessionKeyUpdateUDP(t *testing.T) {
	var got []byte
	c, s, now := makeSessionPair(t, SessionCallbacks{}, SessionCallbacks{Data: func(_ uint64, b []byte) { got = append(got, b...) }}, 0)
	suite := c.s.driver.ConnectionState().CipherSuite
	t.Logf("negotiated TLS suite 0x%04x", suite)
	if os.Getenv("MQ_EXPECT_TLS_CHACHA") == "1" && suite != tls.TLS_CHACHA20_POLY1305_SHA256 {
		t.Fatal("ChaCha20 not negotiated")
	}
	id, e := c.q.Open(false)
	if e != nil {
		t.Fatal(e)
	}
	if e = c.q.Write(id, []byte("before"), false, nil); e != nil {
		t.Fatal(e)
	}
	untilSession(t, c, s, now, func() bool { return c.q.streams[id].tx.Acked() == 6 })
	if e = c.q.UpdateKeys(now()); e != nil {
		t.Fatal(e)
	}
	if e = c.q.UpdateKeys(now()); !errors.Is(e, wire.ErrKeyUpdatePending) {
		t.Fatal("second update without ACK", e)
	}
	if e = c.q.Write(id, []byte("after"), false, nil); e != nil {
		t.Fatal(e)
	}
	untilSession(t, c, s, now, func() bool { return c.q.streams[id].tx.Acked() == 11 })
	if !bytes.Equal(got, []byte("beforeafter")) {
		t.Fatal(string(got))
	}
	for _, p := range []*sessionPeer{c, s} {
		if a, b := p.s.driver.ApplicationKeys().Generations(); a != 1 || b != 1 {
			t.Fatal(a, b)
		}
	}
	// Both peers expire their old read keys through the existing deadline, not
	// an independent timer. No manual rekey of the reverse direction needed.
	untilSession(t, c, s, now, func() bool {
		return c.s.driver.ApplicationKeys().Deadline() == wire.NoKeyDeadline && s.s.driver.ApplicationKeys().Deadline() == wire.NoKeyDeadline
	})
	untilSession(t, c, s, now, func() bool {
		if _, g := c.s.driver.ApplicationKeys().Generations(); g == 2 {
			return true
		}
		e := c.q.UpdateKeys(now())
		if e == nil {
			return true
		}
		if !errors.Is(e, wire.ErrKeyUpdatePending) {
			t.Fatal(e)
		}
		return false
	})
	if e = c.q.Write(id, []byte("again"), true, nil); e != nil {
		t.Fatal(e)
	}
	untilSession(t, c, s, now, func() bool { return c.q.streams[id].tx.Done() })
	if !bytes.Equal(got, []byte("beforeafteragain")) {
		t.Fatal(string(got))
	}
	for _, p := range []*sessionPeer{c, s} {
		if a, b := p.s.driver.ApplicationKeys().Generations(); a != 2 || b != 2 {
			t.Fatal(a, b)
		}
	}
	// The new phase has not installed a second socket/engine or packet-number space.
	if c.s.e.Flight() > c.s.e.Window() {
		t.Fatal("flight")
	}
}
