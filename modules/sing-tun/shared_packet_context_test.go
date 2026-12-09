package tun

import (
	"bytes"
	"encoding/binary"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
)

// Use real IPv4/IPv6 headers, including an IPv4 fragment and IPv6 Fragment header.
func sharedContextPacket(version int, fragment bool, nonFirst bool) []byte {
	size := 20
	if version == 6 {
		size = 40
		if fragment {
			size += 8
		}
	}
	packet := make([]byte, size+16, size+80)
	if version == 4 {
		packet[0] = 0x45
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
		packet[8], packet[9] = 64, 17
		copy(packet[12:16], []byte{192, 0, 2, 1})
		copy(packet[16:20], []byte{198, 51, 100, 2})
		if fragment {
			flags := uint16(0x2000)
			if nonFirst {
				flags |= 2
			}
			binary.BigEndian.PutUint16(packet[6:8], flags)
		}
	} else {
		packet[0], packet[6], packet[7] = 0x60, 17, 64
		binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)-40))
		packet[8], packet[24] = 0x20, 0x20
		packet[23], packet[39] = 1, 2
		if fragment {
			packet[6], packet[40] = 44, 17
			offset := uint16(1)
			if nonFirst {
				offset |= 16
			}
			binary.BigEndian.PutUint16(packet[42:44], offset)
		}
	}
	binary.BigEndian.PutUint16(packet[size:size+2], 12345)
	binary.BigEndian.PutUint16(packet[size+2:size+4], 443)
	binary.BigEndian.PutUint16(packet[size+4:size+6], 16)
	copy(packet[size+8:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	return packet
}

func TestSharedPacketContext(t *testing.T) {
	for _, version := range []int{4, 6} {
		for _, mode := range []int{0, 1, 2} {
			packet := sharedContextPacket(version, mode != 0, mode == 2)
			parsed, ok := parseForwardPacket(packet)
			if !ok {
				t.Fatalf("parse IPv%d mode %d", version, mode)
			}
			expected := bytes.Clone(packet)
			wantTransport := bytes.Clone(parsed.transport)
			key := parsed.flowKey()
			held := retainPacket(packet, &parsed, &ForwardFrameMeta{dataValid: true})
			clear(packet) // TUN can reuse the original receive buffer.
			if !bytes.Equal(held.parsed.network, expected) || !bytes.Equal(held.parsed.transport, wantTransport) || held.parsed.flowKey() != key || !held.meta.dataValid {
				t.Fatalf("retained context changed: IPv%d mode %d", version, mode)
			}
			if (held.parsed.transport == nil) != (parsed.transport == nil) {
				t.Fatal("transport presence changed")
			}
			copyPacket := bytes.Clone(held.parsed.network)
			held.parsed.rebind(copyPacket)
			if !bytes.Equal(held.parsed.transport, wantTransport) {
				t.Fatal("rebound transport differs")
			}
			if held.parsed.transport != nil {
				held.parsed.transport[0] ^= 0xff
				if bytes.Equal(copyPacket, expected) {
					t.Fatal("transport does not reference new packet")
				}
			}
		}
	}
}

func TestSharedNATContext(t *testing.T) {
	for _, address := range []string{"192.0.2.1:12345", "[2001:db8::1]:12345"} {
		source := M.ParseSocksaddr(address)
		engine := &goEngine{}
		stack := &Go{}
		for _, hasPacket := range []bool{false, true} {
			data := &goUDPUserData{engine: engine}
			var packet, expected []byte
			if hasPacket {
				version := 4
				if source.IsIPv6() {
					version = 6
				}
				packet = sharedContextPacket(version, false, false)
				parsed, ok := parseForwardPacket(packet)
				if !ok {
					t.Fatal("parse")
				}
				data.parsed = &parsed
				data.meta = ForwardFrameMeta{dataValid: true}
				expected = bytes.Clone(packet)
			}
			ok, _, w, _ := stack.prepareUDPConnection(source, M.Socksaddr{}, data)
			if !ok {
				t.Fatal("prepare UDP session")
			}
			writer := w.(*GoPacketConn)
			if writer != data.created || writer.ipVersion != goIPVersion(source.Addr) {
				t.Fatal("session context mismatch")
			}
			clear(packet)
			if !bytes.Equal(writer.snapshot, expected) || writer.snapshotMeta.dataValid != hasPacket {
				t.Fatal("snapshot ownership mismatch")
			}
			if !hasPacket && writer.snapshot != nil {
				t.Fatal("unexpected synthetic session snapshot")
			}
		}
	}
}
