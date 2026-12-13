//go:build linux && (amd64 || arm64)

package transport

import (
	"errors"
	"mirzaquic/purego/recovery"
	"mirzaquic/purego/wire"
	"testing"
)

func TestPeerCIDAndToken(t *testing.T) {
	s := &Sender{remote: []byte("original")}
	h := &establishing{s: s}
	f := wire.Frame{Type: wire.FrameNewConnectionID, Value: 1, Data: []byte("spare"), ResetToken: make([]byte, 16)}
	if e := h.handle(recovery.Application, f); e != nil {
		t.Fatal(e)
	}
	if e := h.handle(recovery.Application, f); e != nil {
		t.Fatal(e)
	}
	f.Value = 2
	f.Data = []byte("another")
	if e := h.handle(recovery.Application, f); !errors.Is(e, ErrProtocol) {
		t.Fatalf("CID limit: %v", e)
	}
	f.RetirePriorTo = 1
	if e := h.handle(recovery.Application, f); !errors.Is(e, wire.ErrUnsupported) {
		t.Fatalf("retirement: %v", e)
	}
	token := wire.Frame{Type: wire.FrameNewToken, Data: []byte("token")}
	if e := h.handle(recovery.Application, token); e != nil {
		t.Fatal(e)
	}
	q := &Session{s: s}
	if e := q.Handle(recovery.Application, token); e != nil {
		t.Fatal(e)
	}
	h.server = true
	if e := h.handle(recovery.Application, token); !errors.Is(e, ErrProtocol) {
		t.Fatal(e)
	}
	s.remote = nil
	f.Value = 1
	f.RetirePriorTo = 0
	if e := s.recordPeerCID(f, nil); !errors.Is(e, ErrProtocol) {
		t.Fatal(e)
	}
}
func TestInitialCandidateZeroSourceCID(t *testing.T) {
	dcid := []byte("original-cid")
	header, _, e := wire.AppendHeader(nil, wire.Initial, dcid, nil, nil, 0, 4, 1100)
	if e != nil {
		t.Fatal(e)
	}
	plainLen := 1200 - len(header) - 16
	b, off, e := wire.AppendHeader(make([]byte, 0, 1200), wire.Initial, dcid, nil, nil, 0, 4, plainLen)
	if e != nil {
		t.Fatal(e)
	}
	headerLen := len(b)
	b, e = wire.AppendFrame(b, wire.Frame{Type: wire.FrameCrypto, Data: []byte("test-crypto")})
	if e != nil {
		t.Fatal(e)
	}
	b = append(b, make([]byte, plainLen-(len(b)-headerLen))...)
	secret, _ := wire.InitialSecrets(dcid)
	k, e := wire.NewKeys(wire.AES128GCM, secret)
	if e != nil {
		t.Fatal(e)
	}
	b, e = k.Seal(b, off, 0)
	if e != nil {
		t.Fatal(e)
	}
	if len(b) != 1200 {
		t.Fatal(len(b))
	}
	h, ok := initialCandidate(b)
	if !ok || len(h.SCID) != 0 {
		t.Fatal("valid zero-SCID Initial was rejected")
	}
}
