package hysteria2

import (
	"bytes"
	"errors"
	"github.com/sagernet/sing-quic/internal/udpcommon"
	"testing"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/buf"
)

func TestUDPRefactorUnfragmented(t *testing.T) {
	m := &udpMessage{sessionID: 7, fragmentTotal: 1, destination: "127.0.0.1:53", data: buf.As(make([]byte, 1300))}
	calls := 0
	err := sendUDPMessage(m, func(v *udpMessage) error {
		calls++
		if v.packetID != 0 || v.fragmentTotal != 1 || v.sessionID != 7 {
			t.Fatal("changed unfragmented header")
		}
		return nil
	}, func() uint16 { t.Fatal("unnecessary Packet ID"); return 0 })
	if err != nil || calls != 1 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}

func TestUDPRefactorFragmented(t *testing.T) {
	payload := bytes.Repeat([]byte{0x61, 0x62, 0x63}, 1000)
	m := &udpMessage{sessionID: 7, fragmentTotal: 1, destination: "127.0.0.1:53", data: buf.As(payload), referenced: true}
	limit := m.headerSize() + 1000
	calls, ids := 0, 0
	var received []byte
	err := sendUDPMessage(m, func(v *udpMessage) error {
		calls++
		if calls == 1 {
			return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(limit)}
		}
		if v.packetID != 42 || v.sessionID != 7 || v.fragmentTotal != 3 || v.fragmentID != uint8(calls-2) {
			t.Fatal("wrong fragment header")
		}
		if v.headerSize()+v.data.Len() > limit {
			t.Fatal("oversized fragment")
		}
		received = append(received, v.data.Bytes()...)
		return nil
	}, func() uint16 { ids++; return 42 })
	if err != nil || calls != 4 || ids != 1 || !bytes.Equal(payload, received) || !m.referenced {
		t.Fatalf("calls=%d ids=%d err=%v", calls, ids, err)
	}
}

func TestUDPRefactorFragmentLimit(t *testing.T) {
	m := &udpMessage{fragmentTotal: 1, destination: "127.0.0.1:53", data: buf.As(make([]byte, 300))}
	tooLarge := &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(m.headerSize() + 1)}
	calls := 0
	err := sendUDPMessage(m, func(*udpMessage) error { calls++; return tooLarge }, func() uint16 { t.Fatal("invalid fragment count"); return 0 })
	if !errors.Is(err, tooLarge) || calls != 1 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}

func TestUDPRefactorHeadroom(t *testing.T) {
	payload := []byte{1, 2, 3, 4, 5}
	m := &udpMessage{sessionID: 11, packetID: 42, fragmentTotal: 1, destination: "127.0.0.1:53"}
	buffer := buf.NewSize(128 + len(payload))
	defer buffer.Release()
	buffer.Resize(128, 0)
	if _, err := buffer.Write(payload); err != nil {
		t.Fatal(err)
	}
	m.data = buffer
	original := &buffer.Bytes()[0]
	expected := udpcommon.Pack(m.data, m.headerSize(), m.writeHeader)
	defer expected.Release()
	failure := errors.New("send failure")
	err := udpcommon.WithPacked(m.data, m.headerSize(), m.writeHeader, func(data []byte) error {
		if !bytes.Equal(data, expected.Bytes()) {
			t.Fatal("header mismatch")
		}
		if &data[m.headerSize()] != original {
			t.Fatal("payload copied despite headroom")
		}
		return failure
	})
	if !errors.Is(err, failure) || buffer.Start() != 128 || !bytes.Equal(buffer.Bytes(), payload) {
		t.Fatal("payload view not restored")
	}
	// No headroom: the fallback still produces identical bytes.
	m.data = buf.As(payload)
	if err := udpcommon.WithPacked(m.data, m.headerSize(), m.writeHeader, func(data []byte) error {
		if !bytes.Equal(data, expected.Bytes()) {
			t.Fatal("fallback mismatch")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
